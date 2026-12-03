"""Industrial run engine: plans, DAGs, retries, checkpoints, resume, undo."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from uuid import uuid4

from . import breakers, budgets, consent, obs, planner, policy, policy_store, sandbox
from .db import canonical, connect, get_setting, json_load, row_to_dict, utc_now
from .errors import (
    BudgetExceededError,
    FencingRejectedError,
    LeaseLostError,
    RunConflictError,
    UncertainOutcomeError,
)
from .ledger import (
    LedgerProofError,
    _has_checkpoint_table,
    append_step,
    checkpoint_run,
    get_steps,
    verify_run,
)
from .tools import ToolContext, ToolResult, apply_undo, get_tool

RISK_ORDER = planner.RISK_ORDER
# A provider-supplied Retry-After is honoured only up to this many seconds
# in-process; longer outages are carried by the persisted breaker instead of
# blocking the run for minutes.
RETRY_SLEEP_CEILING_SECONDS = 5.0
FINAL_STATES = ("completed", "failed", "rejected", "denied", "undone", "cancelled", "undo_failed")
# A claim that races another writer is retried a bounded number of times with
# exponential backoff; after that the caller gets a typed conflict, never a
# spin on "database is locked".
LOCK_RETRY_ATTEMPTS = 4
LOCK_RETRY_BASE_SECONDS = 0.05
LEASE_MIN_SECONDS = 5
RECOVERED_PREFIX = "needs_review: "


def _update_state(
    conn: sqlite3.Connection,
    run_id: str,
    state: str,
    error: Optional[str] = None,
    fencing_token: Optional[int] = None,
) -> None:
    now = utc_now()
    if error is None:
        sql = "UPDATE runs SET state = ?, updated_at = ? WHERE id = ?"
        values: List[Any] = [state, now, run_id]
    else:
        sql = "UPDATE runs SET state = ?, error = ?, updated_at = ? WHERE id = ?"
        values = [state, error, now, run_id]
    if fencing_token is not None:
        sql += " AND fencing_token = ?"
        values.append(int(fencing_token))
    cursor = conn.execute(sql, tuple(values))
    if state in FINAL_STATES:
        conn.execute(
            "UPDATE runs SET lease_owner = NULL, lease_until = NULL WHERE id = ?",
            (run_id,),
        )
    if fencing_token is None:
        conn.commit()
    else:
        _commit_fenced(
            cursor, conn, run_id, int(fencing_token), "state {}".format(state)
        )


def _lease_owner() -> str:
    return "{}:{}".format(os.getpid(), uuid4().hex[:8])


def _lease_seconds(conn: sqlite3.Connection) -> int:
    raw = get_setting(conn, "runtime.lease_seconds", "60") or 60
    try:
        seconds = int(float(raw))
    except (TypeError, ValueError):
        seconds = 60
    return max(seconds, LEASE_MIN_SECONDS)


def _lease_until(conn: sqlite3.Connection) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=_lease_seconds(conn))).replace(
        microsecond=0
    ).isoformat()


def _is_lock_error(exc: sqlite3.OperationalError) -> bool:
    text = str(exc).lower()
    return "locked" in text or "busy" in text


def _write_with_retry(
    conn: sqlite3.Connection, action: Callable[[], Any], what: str
) -> Any:
    """Run a write that may race another process for the database lock.

    The claim is retried a bounded number of times with exponential backoff;
    after that the caller sees :class:`RunConflictError` instead of a spin or a
    bare ``sqlite3.OperationalError``.
    """
    delay = LOCK_RETRY_BASE_SECONDS
    last: Optional[sqlite3.OperationalError] = None
    for attempt in range(1, LOCK_RETRY_ATTEMPTS + 1):
        try:
            return action()
        except sqlite3.OperationalError as exc:
            if not _is_lock_error(exc):
                raise
            last = exc
            if attempt == LOCK_RETRY_ATTEMPTS:
                break
            # A failed write can leave an uncommitted transaction open; undo it
            # so the retry applies the action exactly once, not on top of the
            # half-open attempt.
            with contextlib.suppress(sqlite3.Error):
                conn.rollback()
            time.sleep(delay)
            delay = min(delay * 2, 0.8)
    raise RunConflictError(
        "{} was blocked by another writer after {} attempts: {}".format(
            what, LOCK_RETRY_ATTEMPTS, last
        )
    )


def _claim_run(conn: sqlite3.Connection, run_id: str, owner: str) -> Optional[int]:
    """Take the run's lease and return the new fencing token, or ``None``.

    The token is incremented by the same conditional UPDATE that takes the
    lease, so a takeover invalidates every write the previous owner had in
    flight: a write is accepted only while the run still carries its token.
    """
    now = utc_now()
    until = _lease_until(conn)

    def claim() -> sqlite3.Cursor:
        cursor = conn.execute(
            """
            UPDATE runs
            SET state = 'running', lease_owner = ?, lease_until = ?,
                fencing_token = fencing_token + 1, updated_at = ?
            WHERE id = ? AND state IN ('approved', 'running')
              AND (lease_owner IS NULL OR lease_owner = ? OR lease_until IS NULL OR lease_until < ?)
            """,
            (owner, until, now, run_id, owner, now),
        )
        conn.commit()
        return cursor

    cursor = _write_with_retry(conn, claim, "claiming run {}".format(run_id))
    if cursor.rowcount != 1:
        return None
    row = conn.execute(
        "SELECT fencing_token, trace_id FROM runs WHERE id = ?", (run_id,)
    ).fetchone()
    token = int(row["fencing_token"])
    append_step(
        conn,
        run_id,
        "lease.claimed",
        {"owner": owner, "lease_until": until, "fencing_token": token},
        fencing_token=token,
    )
    obs.incr(conn, "runtime.lease_claims")
    obs.audit(
        conn,
        "run.claimed",
        actor="agent",
        target=run_id,
        detail={"owner": owner, "lease_until": until, "fencing_token": token},
        trace_id=row["trace_id"],
    )
    return token


def _beat(conn: sqlite3.Connection, sql: str, params: tuple) -> sqlite3.Cursor:
    cursor = conn.execute(sql, params)
    conn.commit()
    return cursor


def _heartbeat(
    conn: sqlite3.Connection,
    run_id: str,
    owner: str,
    fencing_token: Optional[int] = None,
) -> None:
    """Renew the lease; a failed renewal raises before the next step runs."""
    until = _lease_until(conn)
    if fencing_token is None:
        sql = "UPDATE runs SET lease_until = ? WHERE id = ? AND lease_owner = ?"
        params: tuple = (until, run_id, owner)
    else:
        sql = (
            "UPDATE runs SET lease_until = ? WHERE id = ? AND lease_owner = ? "
            "AND fencing_token = ?"
        )
        params = (until, run_id, owner, int(fencing_token))
    try:
        cursor = _write_with_retry(
            conn,
            lambda: _beat(conn, sql, params),
            "renewing the lease for {}".format(run_id),
        )
    except RunConflictError as exc:
        raise LeaseLostError(
            "run lease for {} could not be renewed: {}".format(run_id, exc)
        ) from exc
    if cursor.rowcount != 1:
        with contextlib.suppress(sqlite3.Error):
            obs.incr(conn, "runtime.lease_lost")
            obs.audit(
                conn,
                "run.lease_lost",
                actor="agent",
                target=run_id,
                detail={"owner": owner, "fencing_token": fencing_token},
            )
        raise LeaseLostError("run lease lost for {}".format(run_id))
    obs.incr(conn, "runtime.lease_renewals")


def _release_lease(
    conn: sqlite3.Connection, run_id: str, fencing_token: Optional[int] = None
) -> None:
    if fencing_token is None:
        conn.execute(
            "UPDATE runs SET lease_owner = NULL, lease_until = NULL WHERE id = ?",
            (run_id,),
        )
    else:
        cursor = conn.execute(
            "UPDATE runs SET lease_owner = NULL, lease_until = NULL "
            "WHERE id = ? AND fencing_token = ?",
            (run_id, int(fencing_token)),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            _note_fencing_rejection(conn, run_id, int(fencing_token))
            raise FencingRejectedError(
                "run {} refused to release a lease held under stale fencing token {}".format(
                    run_id, fencing_token
                )
            )
    conn.commit()


def _note_fencing_rejection(
    conn: sqlite3.Connection, run_id: str, fencing_token: int
) -> None:
    """Count a rejected stale write without masking the rejection itself."""
    with contextlib.suppress(sqlite3.Error):
        obs.incr(conn, "runtime.fencing_rejections")
    obs.get_logger().warning(
        "run %s rejected stale fencing token %s", run_id, fencing_token
    )


def _require_fence(conn: sqlite3.Connection, run_id: str, fencing_token: int) -> None:
    row = conn.execute(
        "SELECT fencing_token FROM runs WHERE id = ?", (run_id,)
    ).fetchone()
    if row is None:
        raise KeyError("run not found: {}".format(run_id))
    current = int(row["fencing_token"])
    if current != int(fencing_token):
        _note_fencing_rejection(conn, run_id, fencing_token)
        raise FencingRejectedError(
            "run {} rejected stale fencing token {} (current {})".format(
                run_id, fencing_token, current
            )
        )


def _commit_fenced(
    cursor: sqlite3.Cursor,
    conn: sqlite3.Connection,
    run_id: str,
    fencing_token: int,
    what: str,
) -> None:
    """Commit a conditional write, or reject it and undo only that statement."""
    if cursor.rowcount == 1:
        conn.commit()
        return
    conn.rollback()
    _note_fencing_rejection(conn, run_id, fencing_token)
    raise FencingRejectedError(
        "run {} refused a {} from stale fencing token {}".format(
            run_id, what, fencing_token
        )
    )


def _db_file(conn: sqlite3.Connection) -> Optional[str]:
    for row in conn.execute("PRAGMA database_list").fetchall():
        if row["name"] == "main" and row["file"]:
            return row["file"]
    return None


def _kill_process_group(proc: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            proc.kill()
    else:  # pragma: no cover - Windows
        proc.kill()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:  # pragma: no cover
        pass


def _run_isolated(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    step: Dict[str, Any],
    timeout: float,
    allow_network: bool = True,
) -> Optional[ToolResult]:
    file_db = _db_file(conn)
    if not file_db:
        return None
    step_key = "{}:{}".format(run_id, step["id"])
    command = [
        sys.executable,
        "-m",
        "daythread.tool_runner",
        "--db",
        file_db,
        "--home",
        str(home),
        "--run-id",
        run_id,
        "--tool",
        step["tool"],
        "--args",
        json.dumps(step["args"], ensure_ascii=False),
        "--idempotency-key",
        step_key,
    ]
    command = sandbox.wrap(command, conn, Path(home), allow_network=allow_network)
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        cwd=str(Path(__file__).resolve().parent.parent),
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        raise TimeoutError("isolated step timed out after {:.1f}s".format(timeout))
    lines = [line for line in stdout.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError(
            "isolated tool produced no output: {}".format(stderr[-500:].strip())
        )
    try:
        payload = json.loads(lines[-1])
    except ValueError:
        raise RuntimeError("isolated tool returned invalid JSON: {}".format(lines[-1][:200]))
    if not payload.get("ok"):
        raise RuntimeError(payload.get("error", "isolated tool failed"))
    result = payload.get("result") or {}
    return ToolResult(
        summary=str(result.get("summary", "")),
        undo=result.get("undo"),
        irreversible=bool(result.get("irreversible", False)),
        no_op=bool(result.get("no_op", False)),
        data=result.get("data") or {},
    )


def _run_with_timeout(fn, ctx, args, timeout: float):
    """Enforce a wall-clock timeout when running on the main thread.

    Signal-based timeouts are safe for the CLI. Server requests run in worker
    threads; they fall back to no timeout because a signal alarm is process-wide.
    """
    if not hasattr(signal, "SIGALRM") or threading.current_thread() is not threading.main_thread():
        return fn(ctx, args)

    def _raise(signum, frame):
        raise TimeoutError("step timed out after {:.1f}s".format(timeout))

    previous = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        return fn(ctx, args)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _update_checkpoint(
    conn: sqlite3.Connection,
    run_id: str,
    checkpoint: Dict[str, Any],
    fencing_token: Optional[int] = None,
) -> None:
    sql = "UPDATE runs SET checkpoint = ?, updated_at = ? WHERE id = ?"
    params: tuple = (canonical(checkpoint), utc_now(), run_id)
    if fencing_token is not None:
        sql += " AND fencing_token = ?"
        params += (int(fencing_token),)
    cursor = conn.execute(sql, params)
    if fencing_token is None:
        conn.commit()
        return
    _commit_fenced(cursor, conn, run_id, fencing_token, "checkpoint write")


def _default_budget(conn: sqlite3.Connection, override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    budget = budgets.run_limits(conn)
    if override:
        budget.update(
            {
                name: value
                for name, value in override.items()
                if name in budgets.LIMITS and value is not None
            }
        )
    return budget


# The gate has no authenticated user yet: the actor that proposes a run is `agent`,
# the same label `obs.audit(..., actor="agent")` writes for the proposal below. Wiring
# a real principal is slice c/d2; this slice only threads what the runtime knows today.
POLICY_PRINCIPAL = "agent"


def policy_request(step: Dict[str, Any], taint: str) -> policy.Request:
    """Build the authorization request for one planned step.

    `resource` stays `None` on purpose: extracting it from tool arguments belongs to
    `#54` a/b, so this slice must not guess targets.
    """
    spec = get_tool(step["tool"])
    return policy.Request(
        principal=POLICY_PRINCIPAL,
        capability=spec.capability,
        tool=step["tool"],
        risk=spec.risk,
        context={"taint": taint},
    )


def _policy_rules(
    conn: sqlite3.Connection,
) -> "tuple[tuple[policy.Rule, ...], Optional[int], Optional[str]]":
    """Rules the gate must use, or a fail-closed error instead of a fallback.

    An active persisted version replaces the legacy ``policy.<risk>`` rules; with no
    active version the legacy rules are compiled exactly as before. Anything that
    prevents reading the active version — a version-store error, a document that no
    longer validates, or unreadable JSON — is an error, never a reason to silently
    evaluate legacy settings. A missing ``policy.active_version`` pointer with stored
    versions still present is exactly that case: the pointer was deleted, so falling
    back to legacy would widen the gate while the activated documents sit untouched.
    """
    try:
        version, rules = policy_store.load_active(conn)
        stored = None
        if version is None:
            # Probe inside the same try: a missing ``policy_versions`` table must
            # land in the deny path, never in the legacy fallback.
            stored = conn.execute("SELECT 1 FROM policy_versions LIMIT 1").fetchone()
    except (ValueError, sqlite3.Error) as exc:
        return (), None, str(exc)
    if version is not None:
        return rules, version, None
    if stored is not None:
        return (
            (),
            None,
            "policy.active_version is unset but stored policy versions exist",
        )
    # Outside the except: a genuine legacy install, and a ValueError from compiling
    # legacy rules is a bug to surface, not a policy load failure to blame.
    return policy.compile_legacy(policy.load_policy(conn)), None, None


def _decisions(
    conn: sqlite3.Connection,
    steps: List[Dict[str, Any]],
    taint: str = "trusted",
) -> List[Dict[str, Any]]:
    rules, policy_version, policy_error = _policy_rules(conn)
    items = []
    for step in steps:
        request = policy_request(step, taint)
        if policy_error is not None:
            # The policy engine could not answer. A gate that cannot read its rules
            # denies: it never falls back to an older, less restricted view.
            items.append(
                {
                    "id": step["id"],
                    "tool": step["tool"],
                    "risk": request.risk,
                    "decision": "deny",
                    "rule_id": None,
                    "reason": "policy unavailable: {}".format(policy_error),
                    "specificity": 0,
                    "policy_version": policy_version,
                    "policy_error": policy_error,
                }
            )
            continue
        verdict = policy.evaluate(rules, request)
        # A standing consent can only narrow an `ask`: policy `deny` is never
        # consulted for consent, and an unmatched grant leaves the verdict as is.
        decision, consent_id = consent.authorize(conn, step, verdict.decision)
        item = {
            "id": step["id"],
            "tool": step["tool"],
            "risk": request.risk,
            "decision": decision,
            "rule_id": verdict.rule_id,
            "reason": verdict.reason,
            "specificity": verdict.specificity,
            "policy_version": policy_version,
        }
        if consent_id:
            item["consent_id"] = consent_id
            item["reason"] = "standing consent {}".format(consent_id)
        items.append(item)
    return items


def _aggregate(decisions: List[Dict[str, Any]]) -> Dict[str, str]:
    if any(item["decision"] == "deny" for item in decisions):
        return {"decision": "deny", "state": "denied", "risk": _max_risk(decisions)}
    if any(item["decision"] == "ask" for item in decisions):
        return {"decision": "ask", "state": "pending_approval", "risk": _max_risk(decisions)}
    return {"decision": "allow", "state": "approved", "risk": _max_risk(decisions)}


def _max_risk(decisions: List[Dict[str, Any]]) -> str:
    risk = "read"
    for item in decisions:
        if RISK_ORDER[item["risk"]] > RISK_ORDER[risk]:
            risk = item["risk"]
    return risk


def _policy_summary(decisions: List[Dict[str, Any]], decision: str) -> str:
    """One line `dt show` can print: the verdict and the rules that produced it."""
    rule_ids = [item["rule_id"] for item in decisions if item.get("rule_id")]
    ordered = list(dict.fromkeys(rule_ids))
    return "{} ({})".format(decision, ", ".join(ordered) if ordered else "no rule")


def propose_plan(
    conn: sqlite3.Connection,
    home: Path,
    steps: List[Dict[str, Any]],
    intent: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    budget: Optional[Dict[str, Any]] = None,
    parent_run: Optional[str] = None,
    force_approval: bool = False,
    taint: str = "trusted",
) -> Dict[str, Any]:
    normalized = planner.validate(steps)
    if taint not in ("trusted", "untrusted"):
        raise ValueError("taint must be trusted or untrusted")

    if idempotency_key:
        existing = conn.execute(
            "SELECT id FROM runs WHERE idempotency_key = ?", (idempotency_key,)
        ).fetchone()
        if existing:
            return get_run(conn, existing["id"])

    decisions = _decisions(conn, normalized, taint)
    aggregate = _aggregate(decisions)
    if (force_approval or taint == "untrusted") and aggregate["state"] == "approved":
        if any(item["risk"] != "read" for item in decisions):
            aggregate = {
                "decision": "ask",
                "state": "pending_approval",
                "risk": aggregate["risk"],
            }
    # Only the explicit override is stored; the rest of the envelope is read
    # live at execution time so `dt budget set` affects the next run.
    run_budget = dict(budget or {})
    run_id = uuid4().hex
    now = utc_now()
    trace_id = obs.new_trace_id()
    single = len(normalized) == 1
    tool_name = normalized[0]["tool"] if single else "plan"
    args = normalized[0]["args"] if single else {"steps": normalized}
    plan = {"steps": normalized}
    intent_text = intent or (
        "{} {}".format(tool_name, _compact(args))
        if single
        else "plan with {} steps".format(len(normalized))
    )

    try:
        conn.execute(
            """
            INSERT INTO runs(
                id, intent, tool, args, state, risk, decision, created_at, updated_at,
                plan, budget, checkpoint, trace_id, idempotency_key, parent_run, taint
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                intent_text,
                tool_name,
                canonical(args),
                aggregate["state"],
                aggregate["risk"],
                aggregate["decision"],
                now,
                now,
                canonical(plan),
                canonical(run_budget),
                canonical({"completed": []}),
                trace_id,
                idempotency_key,
                parent_run,
                taint,
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        existing = conn.execute(
            "SELECT id FROM runs WHERE idempotency_key = ?", (idempotency_key,)
        ).fetchone()
        if existing:
            return get_run(conn, existing["id"])
        raise

    append_step(
        conn,
        run_id,
        "proposed" if single else "plan",
        {
            "tool": tool_name,
            "args": args,
            "intent": intent,
            "risk": aggregate["risk"],
            "taint": taint,
            "steps": normalized if not single else None,
            "consent_id": decisions[0].get("consent_id") if single else None,
        },
    )
    append_step(
        conn,
        run_id,
        "policy",
        {
            "risk": aggregate["risk"],
            "decision": aggregate["decision"],
            "decisions": decisions,
            "principal": POLICY_PRINCIPAL,
            "context": {"taint": taint},
            "policy_version": decisions[0].get("policy_version") if decisions else None,
            "rule_ids": list(
                dict.fromkeys(item["rule_id"] for item in decisions if item.get("rule_id"))
            ),
            # Without this a fail-closed deny and a legacy deny look identical at
            # step level (no version, no rule ids) — the indistinguishability that
            # the Security seat cited.
            "policy_error": decisions[0].get("policy_error") if decisions else None,
            "summary": _policy_summary(decisions, aggregate["decision"]),
        },
    )
    obs.audit(
        conn,
        "run.proposed",
        actor="agent",
        target=run_id,
        detail={"intent": intent_text, "risk": aggregate["risk"], "decision": aggregate["decision"]},
        trace_id=trace_id,
    )
    obs.incr(conn, "runs.created")

    if aggregate["state"] == "approved":
        return execute_run(conn, home, run_id)
    if aggregate["state"] == "denied":
        obs.incr(conn, "runs.denied")
        append_step(conn, run_id, "denied", {"reason": "policy", "decisions": decisions})
    else:
        obs.incr(conn, "runs.pending_approval")
    return get_run(conn, run_id)


def propose(
    conn: sqlite3.Connection,
    home: Path,
    tool_name: str,
    args: Dict[str, Any],
    intent: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    taint: str = "trusted",
) -> Dict[str, Any]:
    return propose_plan(
        conn,
        home,
        [{"id": "s1", "tool": tool_name, "args": args}],
        intent=intent,
        idempotency_key=idempotency_key,
        taint=taint,
    )


def get_run(conn: sqlite3.Connection, run_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        raise KeyError("run not found: {}".format(run_id))
    run = row_to_dict(row)
    run["args"] = json_load(run["args"])
    run["plan"] = json_load(run["plan"]) if run.get("plan") else {
        "steps": [
            {
                "id": "s1",
                "tool": run["tool"],
                "args": run["args"],
                "depends_on": [],
                "max_attempts": 2,
            }
        ]
    }
    run["budget"] = json_load(run.get("budget") or "{}")
    run["checkpoint"] = json_load(run.get("checkpoint") or "{}")
    run["steps"] = get_steps(conn, run_id)
    return run


def list_runs(conn: sqlite3.Connection, limit: int = 20, offset: int = 0) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM runs ORDER BY created_at DESC LIMIT ? OFFSET ?",
        (max(int(limit), 0), max(int(offset), 0)),
    ).fetchall()
    runs = []
    for row in rows:
        run = row_to_dict(row)
        run["args"] = json_load(run["args"])
        runs.append(run)
    return runs


def stale_runs(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Runs in ``running`` whose lease has expired (or was never written)."""
    rows = conn.execute(
        """
        SELECT * FROM runs
        WHERE state = 'running' AND (lease_until IS NULL OR lease_until < ?)
        ORDER BY updated_at ASC
        """,
        (utc_now(),),
    ).fetchall()
    runs = []
    for row in rows:
        run = row_to_dict(row)
        run["args"] = json_load(run["args"])
        run["plan"] = json_load(run["plan"]) if run.get("plan") else None
        run["budget"] = json_load(run.get("budget") or "{}")
        run["checkpoint"] = json_load(run.get("checkpoint") or "{}")
        runs.append(run)
    return runs


def pending_runs(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM runs WHERE state = 'pending_approval' ORDER BY created_at ASC"
    ).fetchall()
    runs = []
    for row in rows:
        run = row_to_dict(row)
        run["args"] = json_load(run["args"])
        runs.append(run)
    return runs


def approve(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    approver: str = "user",
    standing: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] != "pending_approval":
        raise ValueError("run {} is {}, not pending_approval".format(run_id, run["state"]))
    approval_detail: Dict[str, Any] = {"approver": approver}
    if standing is not None:
        # The grant and the state change are written in one transaction: either
        # the user approved and the consent exists, or neither happened. A bad
        # standing request therefore leaves the run pending with no grant.
        prepared = consent.prepare(
            conn,
            action=str(standing.get("action") or ""),
            resource=str(standing.get("resource") or ""),
            principal=str(standing.get("principal") or approver),
            connector=str(standing.get("connector") or "local"),
            scopes=standing.get("scopes"),
            note=standing.get("note"),
            expires_in=standing.get("expires_in"),
            expires_at=standing.get("expires_at"),
            allow_wildcard=bool(standing.get("allow_wildcard")),
            allow_destructive=bool(standing.get("allow_destructive")),
        )
        consent.insert(conn, prepared)
        cursor = conn.execute(
            "UPDATE runs SET state = 'approved', updated_at = ?"
            " WHERE id = ? AND state = 'pending_approval'",
            (utc_now(), run_id),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            raise ValueError("run {} is not pending_approval".format(run_id))
        conn.commit()
        consent.announce(conn, prepared, actor=approver)
        approval_detail["consent_id"] = prepared["id"]
    else:
        _update_state(conn, run_id, "approved")
    append_step(conn, run_id, "approval", approval_detail)
    obs.audit(conn, "run.approved", actor=approver, target=run_id, detail={"risk": run["risk"], **approval_detail}, trace_id=run.get("trace_id"))
    obs.incr(conn, "approvals.approved")
    execute_run(conn, home, run_id)
    return get_run(conn, run_id)


def reject(conn: sqlite3.Connection, run_id: str, approver: str = "user") -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] != "pending_approval":
        raise ValueError("run {} is {}, not pending_approval".format(run_id, run["state"]))
    append_step(conn, run_id, "rejection", {"approver": approver})
    _update_state(conn, run_id, "rejected")
    obs.audit(conn, "run.rejected", actor=approver, target=run_id, trace_id=run.get("trace_id"))
    obs.incr(conn, "approvals.rejected")
    return get_run(conn, run_id)


def execute_run(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    connect_factory: Optional[Callable[[], sqlite3.Connection]] = None,
) -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] not in ("approved", "running"):
        raise ValueError("run {} is {}, not executable".format(run_id, run["state"]))
    owner = _lease_owner()
    fencing_token = _claim_run(conn, run_id, owner)
    if fencing_token is None:
        raise ValueError("run {} is locked by another executor".format(run_id))
    steps = planner.toposort(run["plan"]["steps"])
    single = len(steps) == 1
    if not single:
        append_step(
            conn,
            run_id,
            "plan.started",
            {"steps": [step["id"] for step in steps]},
            fencing_token=fencing_token,
        )

    checkpoint = run["checkpoint"] or {"completed": []}
    completed = set(checkpoint.get("completed", []))
    budget = _default_budget(conn, run["budget"] or {})
    db_file = _db_file(conn)
    keeper: Optional[_LeaseKeeper] = None
    if db_file:
        keeper = _LeaseKeeper(
            connect_factory or (lambda: connect(Path(db_file))),
            run_id,
            owner,
            fencing_token,
            interval=max(_lease_seconds(conn) / 3.0, 0.5),
        ).start()
    try:
        for step in steps:
            if keeper is not None:
                keeper.check()
            if step["id"] in completed:
                continue
            if not set(step["depends_on"]).issubset(completed):
                return _fail_run(
                    conn,
                    run_id,
                    "dependency not satisfied for {}".format(step["id"]),
                    fencing_token=fencing_token,
                )
            if len(completed) >= int(budget["max_steps"]):
                return _fail_run(
                    conn,
                    run_id,
                    "max_steps budget exceeded",
                    fencing_token=fencing_token,
                )
            if _elapsed_seconds(run["created_at"]) > int(budget["max_seconds"]):
                return _fail_run(
                    conn,
                    run_id,
                    "max_seconds budget exceeded",
                    fencing_token=fencing_token,
                )
            try:
                budgets.check(conn, run, step)
            except BudgetExceededError as exc:
                budgets.record_exceeded(conn, run, exc)
                dimension = (exc.details or {}).get("dimension", "unknown")
                return _fail_run(
                    conn,
                    run_id,
                    "budget_exceeded:{}: {}".format(dimension, exc),
                    fencing_token=fencing_token,
                )
            if get_run(conn, run_id)["state"] == "cancelled":
                append_step(
                    conn,
                    run_id,
                    "cancelled",
                    {"reason": "between steps"},
                    fencing_token=fencing_token,
                )
                _release_lease(conn, run_id, fencing_token)
                return get_run(conn, run_id)
            started = time.monotonic()
            charged = True
            try:
                _execute_step(
                    conn,
                    home,
                    run,
                    step,
                    single,
                    budget,
                    connect_factory=connect_factory,
                    fencing_token=fencing_token,
                )
                _heartbeat(conn, run_id, owner, fencing_token)
            except LeaseLostError:
                # Lease loser: do not write to the ledger/DB and do not clear a
                # lease now held by the new owner. Leave the run "running" for
                # that owner to pick up.
                charged = False
                raise
            except UncertainOutcomeError as exc:
                _fail_run(
                    conn,
                    run_id,
                    "{}: {}".format(type(exc).__name__, exc),
                    fencing_token=fencing_token,
                )
                raise
            except Exception as exc:  # noqa: BLE001 - record and stop the run
                return _fail_run(
                    conn,
                    run_id,
                    "{}: {}".format(type(exc).__name__, exc),
                    fencing_token=fencing_token,
                )
            finally:
                # Measured, not claimed: a step that raises or times out still
                # spends a call, a step and its wall clock. Charging only on
                # success let a marker-writing failure cost nothing while the
                # documentation promised it was counted.
                if charged:
                    budgets.charge_step(conn, run, step, time.monotonic() - started)
            if keeper is not None:
                keeper.check()
            completed.add(step["id"])
            checkpoint["completed"] = sorted(completed)
            _update_checkpoint(conn, run_id, checkpoint, fencing_token=fencing_token)

        if _elapsed_seconds(run["created_at"]) > int(budget["max_seconds"]):
            return _fail_run(
                conn,
                run_id,
                "max_seconds budget exceeded",
                completed=completed,
                fencing_token=fencing_token,
            )
        _update_state(conn, run_id, "completed", fencing_token=fencing_token)
        _release_lease(conn, run_id, fencing_token)
        if single:
            append_step(
                conn,
                run_id,
                "run.completed",
                {"step_id": steps[0]["id"], "fencing_token": fencing_token},
                fencing_token=fencing_token,
            )
        else:
            append_step(
                conn,
                run_id,
                "plan.completed",
                {"steps": sorted(completed), "fencing_token": fencing_token},
                fencing_token=fencing_token,
            )
        # Completion closes the trailing checkpoint window after the last
        # step, so a finished run is provable without waiting for an append.
        # A database that has not migrated to v19 has no checkpoint table and
        # folds no window here: the step chain is still complete and
        # `dt ledger --verify` still reports it, so this is a documented no-op
        # rather than a crash on the rollback path.  A window whose rows no
        # longer match their stored hashes is refused; that must not turn a
        # completed run into a failed one or skip the audit record below -
        # `dt ledger --verify` reports the break.
        if _has_checkpoint_table(conn):
            try:
                checkpoint_run(conn, run_id, final=True)
            except LedgerProofError as exc:
                obs.incr(conn, "ledger.checkpoint_refused")
                obs.audit(
                    conn,
                    "ledger.checkpoint_refused",
                    actor="agent",
                    target=run_id,
                    detail={"reason": str(exc)},
                    trace_id=run.get("trace_id"),
                )
        obs.incr(conn, "runs.completed")
        obs.audit(
            conn,
            "run.completed",
            actor="agent",
            target=run_id,
            detail={"steps": sorted(completed), "fencing_token": fencing_token},
            trace_id=run.get("trace_id"),
        )
        return get_run(conn, run_id)
    finally:
        if keeper is not None:
            keeper.stop()


def _retry_delay(attempt: int, wait_hint: Optional[float]) -> float:
    """In-process retry sleep: full-jitter backoff, bounded by the hint cap.

    A provider's ``Retry-After`` must not block the run for minutes - the
    persisted breaker already carries a long outage - and an explicit ``0`` is a
    value, not "no hint".
    """
    delay = breakers.backoff_delay(attempt)
    if wait_hint is not None:
        delay = min(max(delay, wait_hint), RETRY_SLEEP_CEILING_SECONDS)
    return delay


def _probe_connect_factory(
    conn: sqlite3.Connection, home: Path
) -> Callable[[], sqlite3.Connection]:
    """Open a fresh connection to the database file this run actually holds.

    ``sqlite3`` connections are thread-affine, so the heartbeat cannot share the
    caller's; the factory is injectable (``execute_run(..., connect_factory=)``)
    so the worker-thread path can be tested without patching the module.

    The default path is read back from the caller's live connection
    (``_db_file``, so a ``--db`` override is honoured) rather than rebuilt from
    ``home``: a renewal aimed at a different file opens an empty database, and
    its "no such table" is indistinguishable from a missed beat - which is
    exactly how a live probe could lose its lease to a second caller.  Only an
    in-memory database, which no other executor can open, falls back to the
    CLI's default file name.
    """
    from .db import connect

    path = _db_file(conn)
    if path:
        return lambda: connect(Path(path))
    return lambda: connect(Path(home) / "daythread.db")


class _LeaseKeeper:
    """Renew a run lease in the background while the executor works.

    The keeper beats every ``interval`` seconds on its own connection (sqlite3
    connections are thread-affine).  A failed renewal is remembered, and the
    executor calls :meth:`check` before each step, so a slow step loses the
    lease safely instead of letting two owners fork the run.
    """

    def __init__(
        self,
        connect_factory: Callable[[], sqlite3.Connection],
        run_id: str,
        owner: str,
        fencing_token: int,
        interval: float,
        heartbeat: Optional[Callable[..., None]] = None,
    ) -> None:
        self._connect = connect_factory
        self._run_id = run_id
        self._owner = owner
        self._token = int(fencing_token)
        self._interval = max(float(interval), 0.05)
        self._heartbeat = heartbeat or _heartbeat
        self._stopped = threading.Event()
        self._lost: Optional[BaseException] = None
        self._thread = threading.Thread(
            target=self._loop,
            name="dt-lease-{}".format(run_id[:8]),
            daemon=True,
        )

    def start(self) -> "_LeaseKeeper":
        self._thread.start()
        return self

    def check(self) -> None:
        if self._lost is not None:
            raise self._lost

    def stop(self) -> None:
        self._stopped.set()
        if self._thread.is_alive():
            self._thread.join(timeout=min(self._interval, 5.0) + 0.5)

    def _loop(self) -> None:
        while not self._stopped.wait(self._interval):
            conn = None
            try:
                conn = self._connect()
                self._heartbeat(conn, self._run_id, self._owner, self._token)
            except (LeaseLostError, RunConflictError) as exc:
                self._lost = exc if isinstance(exc, LeaseLostError) else LeaseLostError(
                    "run lease for {} could not be renewed: {}".format(self._run_id, exc)
                )
                return
            except Exception as exc:  # noqa: BLE001 - an unrenewable lease is lost
                self._lost = LeaseLostError(
                    "run lease for {} could not be renewed: {}".format(self._run_id, exc)
                )
                return
            finally:
                if conn is not None:
                    conn.close()


def _execute_step(
    conn: sqlite3.Connection,
    home: Path,
    run: Dict[str, Any],
    step: Dict[str, Any],
    single: bool,
    budget: Dict[str, Any],
    connect_factory: Optional[Callable[[], sqlite3.Connection]] = None,
    fencing_token: Optional[int] = None,
) -> None:
    spec = get_tool(step["tool"])
    # The seconds dimension is bounded during the step, not only before the
    # next one: cap the step's own timeout at what is left in the tightest
    # envelope. Without this a step could run arbitrarily past the cap and the
    # overshoot would only surface as the next step's budget_exceeded.
    allowance = budgets.remaining_seconds(conn, run)
    deadline = None if allowance is None else time.monotonic() + allowance
    step_key = "{}:{}".format(run["id"], step["id"])
    if fencing_token is not None:
        _require_fence(conn, run["id"], fencing_token)
    existing = conn.execute(
        "SELECT * FROM idempotency WHERE key = ?", (step_key,)
    ).fetchone()
    if existing and existing["status"] == "done":
        append_step(
            conn,
            run["id"],
            "executed" if single else "step.succeeded",
            {
                "step_id": step["id"],
                "tool": step["tool"],
                "attempt": 0,
                "summary": "skipped: idempotency hit",
                "undo": None,
                "irreversible": False,
                "data": json_load(existing["result"]) if existing["result"] else {},
                "idempotent_hit": True,
            },
            fencing_token=fencing_token,
        )
        return
    if existing and not spec.idempotent and existing["status"] in ("started", "failed"):
        raise UncertainOutcomeError(
            "step {} has an uncertain external outcome; review before resume".format(step["id"])
        )

    if not spec.idempotent and not existing:
        if fencing_token is None:
            conn.execute(
                "INSERT INTO idempotency(key, run_id, step_key, status, ts) VALUES(?, ?, ?, 'started', ?)",
                (step_key, run["id"], step["id"], utc_now()),
            )
            conn.commit()
        else:
            cursor = conn.execute(
                """
                INSERT INTO idempotency(key, run_id, step_key, status, ts)
                SELECT ?, ?, ?, 'started', ?
                WHERE EXISTS (SELECT 1 FROM runs WHERE id = ? AND fencing_token = ?)
                """,
                (
                    step_key,
                    run["id"],
                    step["id"],
                    utc_now(),
                    run["id"],
                    int(fencing_token),
                ),
            )
            _commit_fenced(cursor, conn, run["id"], fencing_token, "idempotency start")

    max_attempts = min(int(step.get("max_attempts", 1)), max(1, int(budget.get("max_retries", 1)) + 1))
    breaker_key = breakers.key_for(spec.name, step.get("args") or {})
    last_error: Optional[Exception] = None
    for attempt in range(1, max_attempts + 1):
        try:
            _, probe_owner = breakers.admit(conn, breaker_key)
        except breakers.BreakerOpenError as exc:
            underlying = None if last_error is None else "{}: {}".format(
                type(last_error).__name__, last_error
            )
            append_step(
                conn,
                run["id"],
                "execution_failed" if single else "step.failed",
                {
                    "step_id": step["id"],
                    "tool": step["tool"],
                    "attempt": attempt,
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                    "error_class": breakers.NON_RETRYABLE,
                    "underlying_error": underlying,
                },
                fencing_token=fencing_token,
            )
            obs.incr(conn, "steps.failed")
            if underlying is None:
                raise
            # Keep the real tool error visible in run["error"]: the breaker
            # opening mid-step must not replace it with a 503.
            raise breakers.BreakerOpenError(
                breaker_key, exc.next_probe_at, underlying=underlying
            ) from last_error
        if fencing_token is not None:
            # A retry sleep can outlive the lease; never start the side effect
            # under a token a newer claim has already replaced.
            _require_fence(conn, run["id"], fencing_token)
        if deadline is not None and time.monotonic() >= deadline:
            # No seconds left: another attempt would only start past the cap.
            # Surface the attempt that exhausted the allowance instead of
            # reporting a 0.1 s stub attempt as the failure.
            if last_error is not None:
                raise last_error
            raise TimeoutError(
                "budget: seconds allowance exhausted before the step could run"
            )
        append_step(
            conn,
            run["id"],
            "execution_started" if single else "step.started",
            {"step_id": step["id"], "tool": step["tool"], "attempt": attempt},
            fencing_token=fencing_token,
        )
        ctx = ToolContext(conn=conn, home=Path(home), run_id=run["id"], idempotency_key=step_key)
        timeout = float(
            step.get("timeout_seconds")
            or get_setting(conn, "runtime.step_timeout_seconds", "60")
            or 60
        )
        if deadline is not None:
            # Each attempt (and each retry) gets the time still left, so retries
            # cannot spend a fresh allowance past the same cap.
            timeout = min(timeout, max(deadline - time.monotonic(), 0.1))
        # A half-open probe holds a lease; renew it while the call runs so a
        # tool budget larger than the lease cannot admit a second probe.  The
        # connection factory is only resolved when a probe was admitted, and it
        # defaults to the file this run holds (never a guessed name under home).
        factory = connect_factory
        if probe_owner is not None and factory is None:
            factory = _probe_connect_factory(conn, Path(home))
        lease = (
            breakers.ProbeHeartbeat(factory, breaker_key, probe_owner)
            if probe_owner is not None
            else contextlib.nullcontext()
        )
        try:
            with lease:
                result = None
                if spec.isolated:
                    result = _run_isolated(
                        conn,
                        Path(home),
                        run["id"],
                        step,
                        max(timeout, 0.1),
                        allow_network=spec.network,
                    )
                if result is None:
                    result = _run_with_timeout(
                        spec.handler, ctx, step["args"], max(timeout, 0.1)
                    )
        except Exception as exc:  # noqa: BLE001 - recorded per attempt
            last_error = exc
            error_class = breakers.classify(exc)
            append_step(
                conn,
                run["id"],
                "execution_failed" if single else "step.failed",
                {
                    "step_id": step["id"],
                    "tool": step["tool"],
                    "attempt": attempt,
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                    "error_class": error_class,
                },
                fencing_token=fencing_token,
            )
            obs.incr(conn, "steps.failed")
            wait_hint = breakers.retry_after(exc)
            breakers.record_failure(
                conn,
                breaker_key,
                error_class,
                retry_after_seconds=wait_hint,
                owner=probe_owner,
            )
            retryable = error_class == breakers.RETRYABLE or (
                error_class == breakers.UNCERTAIN and spec.idempotent
            )
            if attempt < max_attempts and spec.idempotent and retryable:
                obs.incr(conn, "retry.attempts.{}".format(error_class))
                time.sleep(_retry_delay(attempt, wait_hint))
                continue
            if not spec.idempotent:
                if fencing_token is None:
                    conn.execute(
                        "UPDATE idempotency SET status = 'failed', ts = ? WHERE key = ?",
                        (utc_now(), step_key),
                    )
                    conn.commit()
                else:
                    cursor = conn.execute(
                        """
                        UPDATE idempotency SET status = 'failed', ts = ?
                        WHERE key = ? AND EXISTS (
                            SELECT 1 FROM runs WHERE id = ? AND fencing_token = ?
                        )
                        """,
                        (utc_now(), step_key, run["id"], int(fencing_token)),
                    )
                    _commit_fenced(
                        cursor, conn, run["id"], fencing_token, "idempotency failure"
                    )
            raise

        payload = {
            "step_id": step["id"],
            "tool": step["tool"],
            "attempt": attempt,
            "summary": result.summary,
            "undo": result.undo,
            "irreversible": result.irreversible,
            "no_op": bool(result.no_op),
            "data": result.data,
        }
        if spec.idempotent:
            if fencing_token is None:
                conn.execute(
                    "INSERT OR REPLACE INTO idempotency(key, run_id, step_key, status, result, ts) VALUES(?, ?, ?, 'done', ?, ?)",
                    (step_key, run["id"], step["id"], canonical(payload), utc_now()),
                )
                conn.commit()
            else:
                cursor = conn.execute(
                    """
                    INSERT OR REPLACE INTO idempotency(key, run_id, step_key, status, result, ts)
                    SELECT ?, ?, ?, 'done', ?, ?
                    WHERE EXISTS (SELECT 1 FROM runs WHERE id = ? AND fencing_token = ?)
                    """,
                    (
                        step_key,
                        run["id"],
                        step["id"],
                        canonical(payload),
                        utc_now(),
                        run["id"],
                        int(fencing_token),
                    ),
                )
                _commit_fenced(cursor, conn, run["id"], fencing_token, "idempotency result")
        else:
            if fencing_token is None:
                conn.execute(
                    "UPDATE idempotency SET status = 'done', result = ?, ts = ? WHERE key = ?",
                    (canonical(payload), utc_now(), step_key),
                )
                conn.commit()
            else:
                cursor = conn.execute(
                    """
                    UPDATE idempotency SET status = 'done', result = ?, ts = ?
                    WHERE key = ? AND EXISTS (
                        SELECT 1 FROM runs WHERE id = ? AND fencing_token = ?
                    )
                    """,
                    (
                        canonical(payload),
                        utc_now(),
                        step_key,
                        run["id"],
                        int(fencing_token),
                    ),
                )
                _commit_fenced(cursor, conn, run["id"], fencing_token, "idempotency result")
        append_step(
            conn,
            run["id"],
            "executed" if single else "step.succeeded",
            payload,
            fencing_token=fencing_token,
        )
        obs.incr(conn, "steps.succeeded")
        breakers.record_success(conn, breaker_key, owner=probe_owner)
        return
    if last_error:
        raise last_error


def _uncertain_non_idempotent_steps(
    conn: sqlite3.Connection, run: Dict[str, Any]
) -> List[str]:
    """Return non-idempotent steps whose external outcome is not known."""
    uncertain = []
    for step in (run.get("plan") or {}).get("steps", []):
        try:
            spec = get_tool(step["tool"])
        except KeyError:
            continue
        if spec.idempotent:
            continue
        row = conn.execute(
            "SELECT status FROM idempotency WHERE key = ?",
            ("{}:{}".format(run["id"], step["id"]),),
        ).fetchone()
        if row is not None and row["status"] in ("started", "failed"):
            uncertain.append(step["id"])
    return uncertain


def resume_run(conn: sqlite3.Connection, home: Path, run_id: str) -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] not in ("failed", "paused", "running", "approved"):
        raise ValueError("run {} is {}, cannot resume".format(run_id, run["state"]))
    if run["state"] in ("failed", "paused"):
        uncertain = _uncertain_non_idempotent_steps(conn, run)
        if uncertain:
            raise ValueError(
                "run {} has an uncertain external outcome for non-idempotent step(s) {}; "
                "refusing to resume. Verify the external side effect, then inspect "
                "`dt show {}` and `dt ledger {} --verify`; start a new run if a retry "
                "is needed.".format(run_id, ", ".join(uncertain), run_id, run_id)
            )
    append_step(conn, run_id, "resumed", {"from_state": run["state"]})
    _update_state(conn, run_id, "approved")
    obs.incr(conn, "runs.resumed")
    execute_run(conn, home, run_id)
    return get_run(conn, run_id)


def recover_stale_runs(
    conn: sqlite3.Connection,
    run_id: Optional[str] = None,
    dry_run: bool = False,
) -> List[Dict[str, Any]]:
    """Take over runs whose lease expired and make them safe to resume.

    A run with no uncertain external step becomes ``paused`` and can be
    resumed.  A run whose non-idempotent step was started (or failed) without a
    recorded result becomes ``failed`` with a ``needs_review:`` error: the
    runtime never retries a step whose external outcome it cannot prove.
    Recovery bumps the fencing token, so an executor that comes back after its
    lease expired cannot write to the run it lost.
    """
    stale = stale_runs(conn)
    if run_id is not None:
        stale = [run for run in stale if run["id"] == run_id]
    results: List[Dict[str, Any]] = []
    for run in stale:
        uncertain = _uncertain_non_idempotent_steps(conn, run)
        if dry_run:
            results.append(
                {
                    "id": run["id"],
                    "state": "running",
                    "action": "would_recover",
                    "needs_review": bool(uncertain),
                    "lease_owner": run.get("lease_owner"),
                    "lease_until": run.get("lease_until"),
                }
            )
            continue
        target = "failed" if uncertain else "paused"
        error = None
        if uncertain:
            error = RECOVERED_PREFIX + (
                "uncertain external outcome for non-idempotent step(s) {}; verify "
                "the external side effect before resuming".format(", ".join(uncertain))
            )
        now = utc_now()
        cursor = conn.execute(
            """
            UPDATE runs
            SET state = ?, error = ?, recovered = 1, lease_owner = NULL,
                lease_until = NULL, fencing_token = fencing_token + 1, updated_at = ?
            WHERE id = ? AND state = 'running'
              AND (lease_until IS NULL OR lease_until < ?)
            """,
            (target, error, now, run["id"], now),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            continue
        conn.commit()
        token = int(
            conn.execute(
                "SELECT fencing_token FROM runs WHERE id = ?", (run["id"],)
            ).fetchone()["fencing_token"]
        )
        try:
            append_step(
                conn,
                run["id"],
                "run.recovered",
                {
                    "previous_owner": run.get("lease_owner"),
                    "previous_lease_until": run.get("lease_until"),
                    "state": target,
                    "needs_review": bool(uncertain),
                    "fencing_token": token,
                },
                fencing_token=token,
            )
        except FencingRejectedError:
            # A resume claimed the run between the takeover and this append; the
            # new owner's ledger is authoritative, so recovery writes no step
            # into it. The audit row below still records the takeover.
            pass
        obs.incr(conn, "runtime.recovered_runs")
        obs.audit(
            conn,
            "run.recovered",
            actor="system",
            target=run["id"],
            detail={
                "state": target,
                "needs_review": bool(uncertain),
                "previous_owner": run.get("lease_owner"),
                "fencing_token": token,
            },
            trace_id=run.get("trace_id"),
        )
        results.append(
            {
                "id": run["id"],
                "state": target,
                "recovered": 1,
                "needs_review": bool(uncertain),
                "error": error,
                "fencing_token": token,
            }
        )
    return results


def cancel_run(conn: sqlite3.Connection, run_id: str, actor: str = "user") -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] in FINAL_STATES:
        raise ValueError("run {} is already {}".format(run_id, run["state"]))
    append_step(conn, run_id, "cancelled", {"actor": actor})
    _update_state(conn, run_id, "cancelled")
    _release_lease(conn, run_id)
    obs.audit(conn, "run.cancelled", actor=actor, target=run_id, trace_id=run.get("trace_id"))
    obs.incr(conn, "runs.cancelled")
    return get_run(conn, run_id)


def _mark_undone_noop(
    conn: sqlite3.Connection, run_id: str, no_ops: List[Dict[str, Any]]
) -> None:
    """A run whose only writes were no-ops is already at its baseline."""
    conn.execute(
        "UPDATE idempotency SET status = 'undone' WHERE run_id = ?", (run_id,)
    )
    conn.commit()
    _update_state(conn, run_id, "undone")
    append_step(
        conn,
        run_id,
        "undone",
        {"steps": 0, "no_op_steps": [step["id"] for step in no_ops]},
    )
    obs.incr(conn, "runs.undone")
    run = get_run(conn, run_id)
    obs.audit(
        conn,
        "run.undone",
        actor="user",
        target=run_id,
        detail={"steps": 0, "no_op_steps": len(no_ops)},
        trace_id=run.get("trace_id"),
    )


def undo_run(conn: sqlite3.Connection, home: Path, run_id: str) -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] != "completed":
        raise ValueError("run {} is {}, only completed runs can be undone".format(run_id, run["state"]))
    verified, errors = verify_run(conn, run_id)
    if not verified:
        raise ValueError(
            "run {} ledger failed verification; refusing to undo before any "
            "external call: {}".format(run_id, "; ".join(errors[:3]) or "unknown error")
        )

    candidates = []
    no_ops = []
    for step in get_steps(conn, run_id):
        if step["kind"] in ("executed", "step.succeeded"):
            payload = step["payload"]
            if payload.get("idempotent_hit"):
                continue
            if payload.get("no_op"):
                no_ops.append(step)
                continue
            if payload.get("irreversible"):
                raise ValueError("run {} contains an irreversible step".format(run_id))
            if not payload.get("undo"):
                raise ValueError("run {} has a step without an undo recipe".format(run_id))
            candidates.append((step, payload["undo"]))

    if not candidates:
        if no_ops:
            _mark_undone_noop(conn, run_id, no_ops)
            return get_run(conn, run_id)
        raise ValueError("run {} has no reversible steps".format(run_id))

    ctx = ToolContext(conn=conn, home=Path(home), run_id=run_id)
    undone = 0
    try:
        for step, recipe in reversed(candidates):
            summary = apply_undo(ctx, recipe)
            append_step(
                conn,
                run_id,
                "undo.step",
                {
                    "undone_step": step["id"] if "step_id" not in step["payload"] else step["payload"]["step_id"],
                    "summary": summary,
                    "idempotency_key": recipe.get("idempotency_key"),
                },
            )
            undone += 1
    except Exception as exc:  # noqa: BLE001 - record partial undo
        append_step(
            conn,
            run_id,
            "undo.failed",
            {"error": str(exc), "error_type": type(exc).__name__},
        )
        _update_state(conn, run_id, "undo_failed", error=str(exc))
        obs.incr(conn, "runs.undo_failed")
        raise

    conn.execute("UPDATE idempotency SET status = 'undone' WHERE run_id = ?", (run_id,))
    conn.commit()
    _update_state(conn, run_id, "undone")
    append_step(conn, run_id, "undone", {"steps": undone})
    obs.incr(conn, "runs.undone")
    obs.audit(conn, "run.undone", actor="user", target=run_id, detail={"steps": undone}, trace_id=run.get("trace_id"))
    return get_run(conn, run_id)


def _fail_run(
    conn: sqlite3.Connection,
    run_id: str,
    error: str,
    completed: Optional[set] = None,
    fencing_token: Optional[int] = None,
) -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if completed is not None:
        _update_checkpoint(
            conn,
            run_id,
            {"completed": sorted(completed)},
            fencing_token=fencing_token,
        )
    _update_state(conn, run_id, "failed", error=error, fencing_token=fencing_token)
    _release_lease(conn, run_id, fencing_token)
    payload: Dict[str, Any] = {"error": error}
    if fencing_token is not None:
        payload["fencing_token"] = int(fencing_token)
    append_step(conn, run_id, "run.failed", payload, fencing_token=fencing_token)
    obs.incr(conn, "runs.failed")
    obs.audit(conn, "run.failed", actor="agent", target=run_id, detail={"error": error}, trace_id=run.get("trace_id"))
    return get_run(conn, run_id)


def _elapsed_seconds(created_at: str) -> float:
    try:
        delta = datetime.now(timezone.utc) - datetime.fromisoformat(created_at)
        return max(delta.total_seconds(), 0.0)
    except (TypeError, ValueError):
        return 0.0


def _compact(args: Dict[str, Any]) -> str:
    return " ".join("{}={}".format(key, args[key]) for key in sorted(args))

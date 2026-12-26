"""Industrial run engine: plans, DAGs, retries, checkpoints, resume, undo."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import math
import os
import posixpath
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple
from uuid import uuid4

from . import (
    approvals,
    breakers,
    budgets,
    canary,
    consent,
    controls,
    dlp,
    events,
    guardrails,
    net,
    obs,
    otel,
    outbound,
    planner,
    policy,
    policy_store,
    recordings,
    sandbox,
    timers,
)
from . import (
    taint as taint_store,
)
from .db import canonical, connect, get_setting, json_load, row_to_dict, utc_now
from .determinism import Clock, IdSource, uninjected_sources
from .errors import (
    ApprovalScopeError,
    ApprovalStaleError,
    BudgetChargeFailedError,
    BudgetExceededError,
    FencingRejectedError,
    LeaseLostError,
    PolicyDeniedError,
    RunConflictError,
    UncertainOutcomeError,
    ValidationError,
)
from .ledger import (
    LedgerProofError,
    _has_checkpoint_table,
    append_step,
    capture_appends,
    checkpoint_run,
    get_steps,
    verify_run,
)
from .sandbox_profile import SandboxProfile
from .tools import ToolContext, ToolResult, apply_undo, get_tool

RISK_ORDER = planner.RISK_ORDER
# A provider-supplied Retry-After is honoured only up to this many seconds
# in-process; longer outages are carried by the persisted breaker instead of
# blocking the run for minutes.
RETRY_SLEEP_CEILING_SECONDS = 5.0
FINAL_STATES = (
    "completed",
    "failed",
    "rejected",
    "denied",
    "undone",
    "cancelled",
    "undo_failed",
    "compensated",
    "compensation_failed",
    "timed_out",
)
TOOL_CALL_STATUSES = (
    "proposed",
    "pending_approval",
    "denied",
    "completed",
    "refused",
    "malformed",
    "ignored",
)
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
    prior = None
    if state in FINAL_STATES:
        row = conn.execute(
            "SELECT state FROM runs WHERE id = ?", (run_id,)
        ).fetchone()
        prior = row["state"] if row is not None else None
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
    # #105: the stream learns every transition from this one choke point, so a
    # resumed or cancelled run is visible without polling.  The insert joins the
    # caller's open transaction when there is one; otherwise it commits now.
    events.emit_safely(
        conn,
        "run",
        {"run_id": run_id, "state": state},
        commit=not conn.in_transaction,
    )
    if state in FINAL_STATES and prior not in FINAL_STATES:
        otel.finish_run(conn, run_id, state, error=error)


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


def _already_charged(conn: sqlite3.Connection, run_id: str, step_id: str) -> bool:
    """True when this run/step already has a ``steps`` ledger row.

    A replayed step must be charged once even if the executor that ran it was
    killed after the charge but before it could advance the checkpoint (#280).
    """
    row = conn.execute(
        "SELECT 1 FROM cost_ledger WHERE run_id = ? AND step_id = ?"
        " AND dimension = 'steps' LIMIT 1",
        (run_id, step_id),
    ).fetchone()
    return row is not None


def _launch_events(conn: sqlite3.Connection, run_id: str) -> int:
    """How many step launches the ledger already shows for this run (#291).

    A failed step never enters ``completed`` and the checkpoint was written
    only after a success, so a resumed serial segment used to start counting
    from zero and relaunch past ``max_steps``.  Every launch starts with an
    ``attempt == 1`` event; retries within the same launch are attempt 2+ and
    must not spend the cap twice.
    """
    started = {"execution_started", "step.started"}
    count = 0
    for event in get_steps(conn, run_id):
        if event.get("kind") not in started:
            continue
        if (event.get("payload") or {}).get("attempt") == 1:
            count += 1
    return count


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


class _IsolatedRun(NamedTuple):
    """One isolated execution: its tool result and the plan it ran under."""

    result: ToolResult
    record: Dict[str, Any]


class _TimerFired(TimeoutError):
    """The runtime's own step timer fired, not a tool-raised ``TimeoutError``.

    Only this subclass marks the kill as the runtime's, so an in-step budget
    kill and a plain step timeout are told apart without reading the message.
    """


def _step_temp_dir(home: Path, step_key: str) -> Path:
    """A private temp directory for one isolated step, under the run's home."""
    base = Path(home).resolve() / "tmp" / "steps"
    base.mkdir(parents=True, exist_ok=True)
    label = "".join(char if char.isalnum() else "-" for char in step_key)[:48]
    return Path(tempfile.mkdtemp(prefix="step-{}-".format(label), dir=str(base)))


def _drop_step_temp(step_temp: Optional[Path]) -> None:
    if step_temp is not None:
        shutil.rmtree(str(step_temp), ignore_errors=True)


_WINDOWS_LAUNCHER_FAILURE = re.compile(
    r"sandbox_windows: (\S+) failed \(Win32 error (\d+)\)"
)
_LAUNCH_FAILED = 125  # daythread.sandbox_windows._LAUNCH_FAILED


def _sandbox_violation(
    backend: str, tool: str, returncode: int, stderr: str
) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Classify only the two backend-reported denial shapes.

    A normal non-zero exit, timeout, empty output, invalid JSON, ``ok:false``,
    a wrap refusal, or the ``none`` backend is a tool failure, never a
    violation.
    """
    if (
        backend == "landlock"
        and hasattr(signal, "SIGSYS")
        and returncode == -signal.SIGSYS
    ):
        return "syscall", {"backend": "landlock", "tool": tool, "signal": "SIGSYS"}
    if backend == "job-object" and returncode == _LAUNCH_FAILED:
        for line in stderr.splitlines():
            match = _WINDOWS_LAUNCHER_FAILURE.fullmatch(line)
            if match:
                return "launcher", {
                    "backend": "job-object",
                    "tool": tool,
                    "api": match.group(1),
                    "win32_error": int(match.group(2)),
                }
    return None


def _record_sandbox_violation(
    conn: sqlite3.Connection,
    run_id: str,
    step: Dict[str, Any],
    backend: str,
    returncode: int,
    stderr: str,
) -> None:
    violation = _sandbox_violation(backend, step["tool"], returncode, stderr)
    if violation is None:
        return
    kind, detail = violation
    step_key = "{}:{}".format(run_id, step["id"])
    conn.execute(
        "INSERT INTO sandbox_violations(run_id, step_id, kind, detail, created_at) "
        "VALUES(?, ?, ?, ?, ?)",
        (
            run_id,
            step["id"],
            kind,
            json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            utc_now(),
        ),
    )
    conn.commit()
    obs.audit(
        conn,
        "sandbox.violation",
        actor="agent",
        target=step_key,
        detail=obs.redact(dict(detail)),
    )
    obs.incr(conn, "sandbox.denials.{}".format(kind))


def _parse_progress_event(line: str) -> Optional[Dict[str, Any]]:
    try:
        payload = json.loads(line)
    except ValueError:
        return None
    if isinstance(payload, dict) and set(payload) == {"daythread_progress"}:
        entry = payload.get("daythread_progress")
        if isinstance(entry, dict):
            return entry
    return None


def _terminate_isolated(proc: subprocess.Popen, grace: float = 2.0) -> None:
    """Ask the isolated tool to unwind, then kill its group and reap it."""
    try:
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except OSError:
                proc.terminate()
        else:  # pragma: no cover - Windows
            proc.terminate()
    except Exception:  # noqa: BLE001 - best effort cleanup
        pass
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
    except Exception:  # noqa: BLE001 - already gone
        pass
    try:
        proc.wait(timeout=2)
    except Exception:  # noqa: BLE001 - best effort
        pass


def _run_isolated(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    step: Dict[str, Any],
    timeout: float,
    allow_network: bool = True,
    profile: Optional[SandboxProfile] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Optional[_IsolatedRun]:
    file_db = _db_file(conn)
    if not file_db:
        return None
    step_key = "{}:{}".format(run_id, step["id"])
    # The step's own temp directory, passed to the plan instead of read from
    # ``TMPDIR``: an environment variable must not become a grant root.
    step_temp = (
        _step_temp_dir(home, step_key)
        if sandbox.backend(conn) not in ("", "none", "off")
        else None
    )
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
    try:
        plan = sandbox.wrap_plan(
            command,
            conn,
            Path(home),
            profile=profile,
            allow_network=allow_network,
            step_temp=step_temp,
            # The child always opens ``--db``; hand the plan the file so the
            # seatbelt policy can grant it and docker/landlock can refuse a
            # write surface that cannot host it.
            run_db=Path(file_db),
        )
    except ValidationError as exc:
        # A refusal is evidence too, and it must never look like a start.
        _drop_step_temp(step_temp)
        obs.incr(conn, "sandbox.denials.unsupported")
        detail = {"backend": sandbox.backend(conn), "tool": step["tool"], "error": str(exc)}
        obs.audit(conn, "sandbox.unsupported", actor="agent", target=step_key,
                  detail=obs.redact(detail))
        raise
    sandbox.note_fallback(conn, plan, step_key, step["tool"])
    proc = subprocess.Popen(
        list(plan.argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        cwd=str(Path(__file__).resolve().parent.parent),
        # The plan owns the child environment once a backend is selected: base
        # names plus ``profile.env_allow``, nothing else from this process.
        env=plan.environment() or {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    obs.incr(conn, "sandbox.starts.{}".format(plan.backend))
    stdout_lines: List[str] = []
    stderr_chunks: List[str] = []

    def _read_stdout() -> None:
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                text = raw.rstrip("\n")
                if not text.strip():
                    continue
                entry = _parse_progress_event(text)
                if entry is not None:
                    if on_progress is not None:
                        try:
                            on_progress(entry)
                        except Exception:  # noqa: BLE001 - display must not stop the tool
                            pass
                    continue
                stdout_lines.append(text)
        except Exception:  # noqa: BLE001 - best effort reader
            pass

    def _read_stderr() -> None:
        try:
            assert proc.stderr is not None
            stderr_chunks.append(proc.stderr.read())
        except Exception:  # noqa: BLE001 - best effort reader
            pass

    out_thread = threading.Thread(target=_read_stdout, daemon=True)
    err_thread = threading.Thread(target=_read_stderr, daemon=True)
    out_thread.start()
    err_thread.start()
    timed_out = False
    try:
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_isolated(proc)
    finally:
        _drop_step_temp(step_temp)
    out_thread.join(timeout=2)
    err_thread.join(timeout=2)
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream:
                stream.close()
        except Exception:  # noqa: BLE001 - best effort cleanup
            pass
    if timed_out:
        raise _TimerFired("isolated step timed out after {:.1f}s".format(timeout))
    stdout = "\n".join(stdout_lines)
    stderr = "".join(stderr_chunks)
    _record_sandbox_violation(
        conn, run_id, step, plan.backend, proc.returncode, stderr
    )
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
    progress = result.get("progress")
    tool_result = ToolResult(
        summary=str(result.get("summary", "")),
        undo=result.get("undo"),
        irreversible=bool(result.get("irreversible", False)),
        no_op=bool(result.get("no_op", False)),
        data=result.get("data") or {},
        progress=progress if isinstance(progress, dict) else None,
    )
    return _IsolatedRun(result=tool_result, record=plan.record())


def _run_with_timeout(fn, ctx, args, timeout: float):
    """Enforce a wall-clock timeout when running on the main thread.

    Signal-based timeouts are safe for the CLI. Server requests run in worker
    threads; they fall back to no timeout because a signal alarm is process-wide.
    """
    if not hasattr(signal, "SIGALRM") or threading.current_thread() is not threading.main_thread():
        return fn(ctx, args)

    def _raise(signum, frame):
        raise _TimerFired("step timed out after {:.1f}s".format(timeout))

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


# The DLP mode is a setting, not a schema column. `ask` is the default because a
# finding is a reason for a human to look, not proof of intent; `block` is the
# strict opt-in and `redact_preview` only redacts the approval preview.
DLP_MODE_SETTING = "dlp.mode"
DLP_MODES = ("block", "ask", "redact_preview")
DEFAULT_DLP_MODE = "ask"
CONTROL_SCOPED_TOOLS = ("message.send", "connector.call", "connector.sync", "mcp.call")


def _payload_text(step: Dict[str, Any]) -> str:
    """The text DLP scans: the step arguments, canonically encoded."""
    return canonical({"args": step.get("args") or {}})


def _join_reasons(*parts: Optional[str]) -> str:
    return "; ".join(part for part in parts if part)


def _audit_outbound_blocked(
    conn: sqlite3.Connection, step: Dict[str, Any], detail: Dict[str, Any]
) -> None:
    """Append one hash-only audit row for a denied outbound target."""
    value = detail.get("value")
    value_sha256 = (
        hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]
        if value is not None
        else None
    )
    obs.audit(
        conn,
        "outbound.blocked",
        actor="agent",
        target=step["id"],
        detail={
            "step_id": step["id"],
            "tool": step["tool"],
            "kind": detail.get("kind"),
            "decision": "deny",
            "reason": detail.get("reason") or detail.get("error"),
            "matched": detail.get("matched"),
            "value_sha256": value_sha256,
        },
    )


def _outbound_decided(
    conn: sqlite3.Connection,
    step: Dict[str, Any],
    effect: Optional[str],
    detail: Optional[Dict[str, Any]],
) -> "tuple[Optional[str], Optional[Dict[str, Any]]]":
    """Emit the counter (and deny audit) for one gate decision.

    A telemetry fault fails closed to deny; earlier committed telemetry stays.
    """
    if effect is None and detail is None:
        return None, None
    decision = "deny" if effect == "deny" else ("ask" if effect == "ask" else "allow")
    info = detail or {}
    try:
        obs.incr(
            conn,
            {
                "allow": "outbound.allowed",
                "ask": "outbound.asked",
                "deny": "outbound.blocked",
            }[decision],
        )
        if decision == "deny":
            _audit_outbound_blocked(conn, step, info)
    except Exception:
        return "deny", {
            "kind": info.get("kind") or None,
            "value": info.get("value") or None,
            "decision": "deny",
            "reason": "outbound telemetry failed",
            "matched": None,
        }
    return effect, detail


def _outbound_gate(
    conn: sqlite3.Connection, step: Dict[str, Any]
) -> "tuple[Optional[str], Optional[Dict[str, Any]]]":
    """Classify the step's declared target; `deny`/`ask` cannot be widened."""
    try:
        # `extract_target` keys its table on the tool names (`message.send`,
        # `connector.call`, `mcp.call`), not on the ToolSpec capability.
        target = outbound.extract_target(
            str(step.get("tool") or ""), step.get("args") or {}
        )
    except Exception:
        return _outbound_decided(
            conn, step, "deny", {"error": "outbound target extraction failed"}
        )
    if not target:
        args = step.get("args") or {}
        tool = str(step.get("tool") or "")
        # An absent target key is "no target" (the policy test fixtures use empty
        # args); a key that is present but unparsable is an unknown target and
        # therefore at most ask. `declared_target` reads the same shape
        # `extract_target` does, including `mcp.call`'s nested `arguments`.
        if outbound.declared_target(tool, args):
            return _outbound_decided(
                conn,
                step,
                "ask",
                {
                    "kind": None,
                    "value": None,
                    "decision": "ask",
                    "reason": "unparsable target",
                    "matched": None,
                },
            )
        return None, None
    if not isinstance(target, dict):
        return _outbound_decided(
            conn,
            step,
            "ask",
            {
                "kind": None,
                "value": None,
                "decision": "ask",
                "reason": "unparsable target",
                "matched": None,
            },
        )
    kind, value = target.get("kind"), target.get("value")
    if kind is None or value is None:
        return _outbound_decided(
            conn,
            step,
            "ask",
            {
                "kind": None,
                "value": None,
                "decision": "ask",
                "reason": "unparsable target",
                "matched": None,
            },
        )
    try:
        result = outbound.classify(conn, str(kind), str(value))
    except Exception:
        result = {
            "decision": "deny",
            "reason": "outbound classification failed",
            "matched": None,
        }
    decision = result.get("decision") if isinstance(result, dict) else None
    if decision not in ("allow", "ask", "deny"):
        decision = "deny"
        reason = "outbound classification returned no decision"
        matched = None
    else:
        reason = str(result.get("reason") or decision)
        matched = result.get("matched")
    detail = {
        "kind": kind,
        "value": value,
        "decision": decision,
        "reason": reason,
        "matched": matched,
    }
    effect = "deny" if decision == "deny" else ("ask" if decision == "ask" else None)
    return _outbound_decided(conn, step, effect, detail)


def _audit_dlp_finding(
    conn: sqlite3.Connection,
    step: Dict[str, Any],
    mode: str,
    finding: Dict[str, Any],
) -> None:
    """Append one hash-only audit row for a DLP finding."""
    obs.audit(
        conn,
        "dlp.finding",
        actor="agent",
        target=step["id"],
        detail={
            "step_id": step["id"],
            "tool": step["tool"],
            "mode": mode,
            "kind": finding.get("kind"),
            "severity": finding.get("severity"),
            "span": finding.get("span"),
            "sha256": finding.get("sha256"),
            "detector": finding.get("detector"),
        },
    )


def _dlp_telemetry(
    conn: sqlite3.Connection,
    step: Dict[str, Any],
    mode: str,
    findings: List[Dict[str, Any]],
) -> bool:
    """Emit the scan counter and per-finding counters/rows for one gate call.

    Returns False when a telemetry write raised; the caller fails closed.
    Earlier committed writes are left in place.
    """
    try:
        obs.incr(conn, "dlp.scans")
        for finding in findings:
            severity = finding.get("severity")
            if severity == dlp.SEVERITY_SECRET:
                obs.incr(conn, "dlp.findings.secret")
            elif severity == dlp.SEVERITY_PII:
                obs.incr(conn, "dlp.findings.pii")
            _audit_dlp_finding(conn, step, mode, finding)
    except Exception:
        return False
    return True


def _dlp_gate(
    conn: sqlite3.Connection, step: Dict[str, Any]
) -> "tuple[Optional[str], Optional[Dict[str, Any]]]":
    """Scan the step payload and map findings through `dlp.mode`."""
    try:
        mode = (get_setting(conn, DLP_MODE_SETTING, DEFAULT_DLP_MODE) or "").strip().lower()
    except sqlite3.Error:
        return "deny", {"mode": None, "error": "dlp settings unavailable"}
    if mode not in DLP_MODES:
        return "deny", {"mode": mode, "error": "invalid dlp.mode {!r}".format(mode)}
    try:
        text = _payload_text(step)
        found = dlp.scan(text)
    except Exception:
        return "deny", {"mode": mode, "error": "dlp scan failed"}
    findings = found["findings"]
    count = found["count"]
    if not _dlp_telemetry(conn, step, mode, findings):
        if findings:
            return "deny", {
                "mode": mode,
                "count": count,
                "findings": findings,
                "error": "dlp telemetry failed",
            }
        return "deny", {"mode": mode, "error": "dlp telemetry failed"}
    if not count:
        return None, None
    try:
        preview = dlp.redact(text, findings)
    except Exception:
        return "deny", {
            "mode": mode,
            "count": count,
            "findings": findings,
            "error": "dlp redaction failed",
        }
    detail = {
        "mode": mode,
        "count": count,
        "findings": findings,
        "preview": preview,
    }
    if mode == "block":
        return "deny", detail
    if mode == "ask":
        return "ask", detail
    return None, detail


def _guardrail_gate(
    conn: sqlite3.Connection, step: Dict[str, Any], spec: Any, run_id: Optional[str] = None
) -> "tuple[Optional[str], Optional[Dict[str, Any]]]":
    """Apply the guardrail output policy to external steps; fail closed."""
    if spec.risk != "external":
        return None, None
    try:
        text = _payload_text(step)
        result = guardrails.policy(conn, text)
        findings, allowlisted = result["findings"], result["allowlisted"]
        action, mode = result["action"], result["mode"]
    except Exception:
        return "deny", {"error": "guardrail policy failed"}
    if not findings and not allowlisted:
        return None, None
    try:
        record_action = "warn" if action == "allow" else action
        guardrails.record(
            conn,
            list(findings) + list(allowlisted),
            "output",
            record_action,
            run_id=run_id,
            text=text,
        )
    except Exception:
        return "deny", {"error": "guardrail record failed"}
    detail = {"mode": mode, "count": len(findings), "allowlisted": len(allowlisted)}
    if action in ("block", "ask"):
        return ("deny" if action == "block" else "ask"), detail
    return None, detail


def _canary_gate(
    conn: sqlite3.Connection, step: Dict[str, Any], spec: Any, run_id: Optional[str] = None
) -> "tuple[Optional[str], Optional[Dict[str, Any]]]":
    if spec.risk != "external":
        return None, None
    try:
        if canary.mode(conn) == "off":
            return None, None
        text = _payload_text(step)
        findings = canary.find(conn, text)
    except Exception:
        return "deny", {"error": "canary check failed"}
    if not findings:
        return None, None
    try:
        guardrails.record(conn, findings, "output", "block", run_id=run_id, text=text)
    except Exception:
        return "deny", {"error": "canary record failed"}
    return "deny", {"count": len(findings)}


def _redact_canary_fields(
    conn: sqlite3.Connection,
    detail: Optional[Dict[str, Any]],
    fields: "tuple[str, ...]",
) -> Optional[Dict[str, Any]]:
    """Remove canary tokens from payload-bearing strings in a detail.

    DLP's entropy detector catches most canary tokens, but the token is random
    hex and can fall below the detector's threshold. The canary gate knows the
    exact token, so scrub any preview or outbound string that could echo it.
    Hiding a field whose redaction fails is safer than exposing it.
    """
    if detail is None:
        return None
    cleaned = dict(detail)
    for field in fields:
        value = detail.get(field)
        if not isinstance(value, str):
            continue
        try:
            findings = canary.find(conn, value)
        except Exception:
            cleaned[field] = None
            continue
        if not findings:
            continue
        try:
            cleaned[field] = dlp.redact(value, findings)
        except Exception:
            cleaned[field] = None
    return cleaned


def _control_denial(
    conn: sqlite3.Connection,
    spec: Any,
    step: Dict[str, Any],
    policy_version: Optional[int] = None,
    trace: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """The safe-mode/kill-switch denial for a step, if one applies.

    Safe mode is read-only: every step whose declared risk is not ``read`` is
    refused with a named :class:`PolicyDeniedError` before the run row exists,
    so a write cannot create its side effect and then be reported as a deny.
    The freeze check below stays external-only; a read-only plan keeps running
    during an external freeze.

    ``controls._safe_mode_state`` is used instead of the public
    ``safe_mode_enabled`` because the latter reports an unreadable flag as
    "on", while the gate must keep the "controls unreadable" reason distinct
    (and still fail closed).  A controls read that faults denies: the gate
    cannot prove the switch is open, so it must not let the step through.
    """
    try:
        safe_mode = controls._safe_mode_state(conn)
    except (controls.ControlStateUnavailable, sqlite3.Error) as exc:
        return "controls unreadable: {}".format(exc)
    if safe_mode and spec.risk != "read":
        reason = (
            "safe mode: local-only allows read-only tools only; {} (risk {}) is denied".format(
                spec.name, spec.risk
            )
        )
        _audit_policy_denied(
            conn,
            step,
            {
                "risk": spec.risk,
                "rule_id": None,
                "reason": reason,
                "policy_version": policy_version,
            },
            trace,
        )
        raise PolicyDeniedError(reason)
    if step.get("tool") not in CONTROL_SCOPED_TOOLS and spec.risk not in (
        "external",
        "destructive",
    ):
        return None
    try:
        return controls.gate_denial(conn)
    except Exception as exc:  # noqa: BLE001 - unknown controls state is a deny
        return "controls unreadable: {}".format(exc)


def _policy_payload(step: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The payload policy may read, or None when it is unreadable (never widening)."""
    args = step.get("args")
    if not isinstance(args, dict):
        return None
    if step.get("tool") not in ("connector.call", "mcp.call"):
        return args
    nested = args.get("arguments")
    if not nested:
        return {}
    if isinstance(nested, dict):
        return nested
    if not isinstance(nested, str):
        return None
    try:
        parsed = json.loads(nested)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _policy_context(step: Dict[str, Any]) -> Dict[str, str]:
    """Six step-declared dimensions; absent/malformed values are omitted, never ""."""
    try:
        payload = _policy_payload(step)
        if payload is None:
            return {}
        context: Dict[str, str] = {}
        for key in ("source", "time_window", "budget_state"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                context[key] = value.strip()
        recipient = payload.get("to")
        if isinstance(recipient, str):
            _, at, domain = recipient.strip().rpartition("@")
            if at and domain:
                try:
                    host = net._normalize_host(domain)
                except Exception:
                    host = ""
                if host:
                    context["recipient_domain"] = host
        url = outbound._url_from(payload)
        if url is not None:
            try:
                parts = urllib.parse.urlsplit(url.strip())
                if (parts.scheme or "").lower() in ("http", "https") and parts.hostname:
                    host = net._normalize_host(parts.hostname)
                    if host:
                        context["url_host"] = host
            except Exception:
                pass
        repo = payload.get("repo")
        if isinstance(repo, str):
            repo = repo.strip()
            if repo.count("/") == 1 and all(repo.split("/")):
                context["repo"] = repo
        return context
    except Exception:
        return {}


def policy_request(step: Dict[str, Any], taint: str) -> policy.Request:
    """Build the authorization request for one planned step.

    The outbound target, when the capability declares one, is the request's
    resource. Classification itself happens in `_decisions`, so this function
    never guesses a target it cannot see.
    """
    spec = get_tool(step["tool"])
    # `extract_target` reads the tool-name table; `spec.capability` is the
    # policy dimension (`messages.send`) and does not match its keys.
    try:
        target = outbound.extract_target(step["tool"], step.get("args") or {})
    except Exception:
        # The gate below records the hard denial; this request must still be
        # built so policy evaluation and the decision item stay explainable.
        target = None
    return policy.Request(
        principal=POLICY_PRINCIPAL,
        capability=spec.capability,
        tool=step["tool"],
        risk=spec.risk,
        resource=target.get("value") if isinstance(target, dict) else None,
        context={"taint": taint, **_policy_context(step)},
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


def _audit_policy_denied(
    conn: sqlite3.Connection,
    step: Dict[str, Any],
    item: Dict[str, Any],
    trace: Optional[Dict[str, Any]] = None,
) -> None:
    """Write one audit row for a denied gate step (#50 S1)."""
    detail: Dict[str, Any] = {
        "step_id": step["id"],
        "tool": step["tool"],
        "risk": item["risk"],
        "decision": "deny",
        "rule_id": item.get("rule_id"),
        "reason": item.get("reason"),
        "policy_version": item.get("policy_version"),
    }
    trace_id = None
    if trace is not None:
        trace_id = trace.get("trace_id")
        if trace.get("run_id") is not None:
            detail["run_id"] = trace["run_id"]
    obs.audit(
        conn,
        "policy.denied",
        actor="agent",
        target=step["id"],
        detail=detail,
        trace_id=trace_id,
    )


def _taint_chain(sources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """#53 S5: the source event behind each joined source, in reference order.

    Only the stored source rows name where the taint came from; payload text,
    message bodies and tool arguments never enter the chain. Missing
    references are not sources and stay visible only through ``taint_missing``.
    """
    return [
        {
            "entity_type": row.get("entity_type"),
            "entity_id": row.get("entity_id"),
            "taint": taint_store.normalize(row.get("taint")),
            "source_event_id": row.get("source_event_id"),
        }
        for row in sources
    ]


def _decisions(
    conn: sqlite3.Connection,
    steps: List[Dict[str, Any]],
    taint: str = "trusted",
    consult_consent: bool = True,
    trace: Optional[Dict[str, Any]] = None,
    count_taint: bool = False,
    run_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    rules, policy_version, policy_error = _policy_rules(conn)
    items = []
    for step in steps:
        # #355: the run-level flag is only one input. A step that names an
        # entity (webhook, connector item, message) joins that entity's taint;
        # a reference the store cannot answer for is untrusted, never trusted.
        step_taint, step_sources, step_missing = taint_store.effective(
            conn, taint, taint_store.references(step)
        )
        request = policy_request(step, step_taint)
        if policy_error is not None:
            # The policy engine could not answer. A gate that cannot read its rules
            # denies: it never falls back to an older, less restricted view.
            item = {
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
            if step_sources or step_missing or step_taint != taint_store.TRUSTED:
                item["effective_taint"] = step_taint
                item["taint_sources"] = taint_store.source_ids(step_sources)
                item["taint_chain"] = _taint_chain(step_sources)
                if step_missing:
                    item["taint_missing"] = step_missing
            if (
                count_taint
                and item["decision"] == "deny"
                and item.get("effective_taint") == taint_store.UNTRUSTED
            ):
                obs.incr(conn, "taint.denied")
            _audit_policy_denied(conn, step, item, trace)
            items.append(item)
            continue
        if trace is None:
            verdict = policy.evaluate(rules, request)
        else:
            attributes = {
                "run.id": str(trace.get("run_id") or ""),
                "step.id": str(step["id"]),
                "policy.risk": request.risk,
                "taint": step_taint,
            }
            with otel.span(
                conn,
                "policy.evaluate",
                trace_id=trace["trace_id"],
                parent_span_id=trace["parent_span_id"],
                attributes=attributes,
            ) as policy_span:
                verdict = policy.evaluate(rules, request)
                if policy_span is not None:
                    policy_span.set_attribute("policy.decision", verdict.decision)
                    policy_span.set_attribute("policy.rule_id", verdict.rule_id)
        spec = get_tool(step["tool"])
        outbound_effect, outbound_detail = _outbound_gate(conn, step)
        dlp_effect, dlp_detail = _dlp_gate(conn, step)
        guardrail_run_id = (trace or {}).get("run_id") or run_id
        guardrail_effect, guardrail_detail = _guardrail_gate(conn, step, spec, guardrail_run_id)
        canary_effect, canary_detail = _canary_gate(conn, step, spec, guardrail_run_id)
        if canary_effect == "deny":
            outbound_detail = _redact_canary_fields(
                conn, outbound_detail, ("value", "reason", "matched")
            )
            dlp_detail = _redact_canary_fields(conn, dlp_detail, ("preview",))
        control_reason = _control_denial(
            conn, spec, step, policy_version=policy_version, trace=trace
        )

        deny_reason = None
        ask_reason = None
        if outbound_effect == "deny":
            deny_reason = "outbound deny: {}".format(
                (outbound_detail or {}).get("reason")
            )
        elif outbound_effect == "ask":
            ask_reason = "outbound ask: {}".format(
                (outbound_detail or {}).get("reason")
            )
        if dlp_effect == "deny":
            dlp_info = dlp_detail or {}
            deny_reason = "dlp block: {}".format(
                dlp_info.get("error")
                or "{} finding(s)".format(dlp_info.get("count", 0))
            )
        elif dlp_effect == "ask":
            ask_reason = _join_reasons(
                ask_reason,
                "dlp ask: {}".format(
                    (dlp_detail or {}).get("error")
                    or "{} finding(s)".format((dlp_detail or {}).get("count", 0))
                ),
            )
        if guardrail_effect == "deny":
            gr_info = guardrail_detail or {}
            deny_reason = "guardrail block: {}".format(
                gr_info.get("error") or "{} finding(s)".format(gr_info.get("count", 0))
            )
        elif guardrail_effect == "ask":
            gr_info = guardrail_detail or {}
            ask_reason = _join_reasons(
                ask_reason,
                "guardrail ask: {}".format(
                    gr_info.get("error") or "{} finding(s)".format(gr_info.get("count", 0))
                ),
            )
        if canary_effect == "deny":
            info = canary_detail or {}
            deny_reason = "canary block: {}".format(info.get("error") or "{} finding(s)".format(info.get("count", 0)))
        if control_reason:
            deny_reason = str(control_reason)

        decision = verdict.decision
        consent_id = None
        if deny_reason is not None:
            # A deny from policy, outbound classification, DLP or a control is
            # final: consent is never even consulted, so it cannot lift it.
            decision = "deny"
            reason = deny_reason
        elif decision == "ask":
            if ask_reason is not None:
                # An unknown target or a DLP `ask` is at most `ask`: a standing
                # consent may not widen it to `allow`, so it is not consulted.
                reason = _join_reasons(verdict.reason, ask_reason)
            else:
                # A standing consent can only narrow an `ask`: policy `deny` is
                # never consulted for consent, and an unmatched grant leaves the
                # verdict as is.
                if consult_consent and step_taint == taint_store.TRUSTED:
                    decision, consent_id = consent.authorize(conn, step, decision)
                    reason = (
                        "standing consent {}".format(consent_id)
                        if consent_id
                        else verdict.reason
                    )
                else:
                    reason = verdict.reason
        elif decision == "deny":
            reason = verdict.reason
        elif ask_reason is not None:
            decision = "ask"
            reason = ask_reason
        else:
            reason = verdict.reason
        item = {
            "id": step["id"],
            "tool": step["tool"],
            "risk": request.risk,
            "decision": decision,
            "rule_id": verdict.rule_id,
            "reason": reason,
            "specificity": verdict.specificity,
            "policy_version": policy_version,
        }
        if step_taint == taint_store.UNTRUSTED and decision == "allow" and request.risk != "read":
            # An untrusted input may not carry an external action on its own.
            decision = "ask"
            reason = _join_reasons(reason, "taint untrusted: untrusted input")
            item["decision"] = "ask"
            item["reason"] = reason
            if count_taint:
                obs.incr(conn, "taint.forced_approvals")
        if step_sources or step_missing or step_taint != taint_store.TRUSTED:
            # A clean step keeps the decision shape it shipped with; the taint
            # evidence appears only when the join has something to say.
            item["effective_taint"] = step_taint
            item["taint_sources"] = taint_store.source_ids(step_sources)
            item["taint_chain"] = _taint_chain(step_sources)
            if step_missing:
                item["taint_missing"] = step_missing
        if consent_id:
            item["consent_id"] = consent_id
        if outbound_detail is not None:
            item["outbound"] = outbound_detail
        if dlp_detail is not None:
            item["dlp"] = dlp_detail
        if guardrail_detail is not None:
            item["guardrail"] = guardrail_detail
        if canary_detail is not None:
            item["canary"] = canary_detail
        if item["decision"] == "deny":
            _audit_policy_denied(conn, step, item, trace)
        if (
            count_taint
            and item["decision"] == "deny"
            and item.get("effective_taint") == taint_store.UNTRUSTED
        ):
            obs.incr(conn, "taint.denied")
        items.append(item)
    return items


def _run_taint(declared: str, decisions: List[Dict[str, Any]]) -> str:
    """The taint the join computed for a whole run: untrusted if any step is.

    The approval row is the durable record of what an approver relied on, so it
    must carry the joined value rather than the declared run flag (#355, #373).
    A step only carries `effective_taint` when the join was not plainly trusted,
    so this is a scan for untrusted evidence, not an average of flags.
    """
    if declared == taint_store.UNTRUSTED:
        return taint_store.UNTRUSTED
    if any(item.get("effective_taint") == taint_store.UNTRUSTED for item in decisions):
        return taint_store.UNTRUSTED
    return taint_store.TRUSTED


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
    summary = "{} ({})".format(decision, ", ".join(ordered) if ordered else "no rule")
    previews = [
        item["dlp"]["preview"]
        for item in decisions
        if item.get("dlp") and item["dlp"].get("preview")
    ]
    if previews:
        # The approval surface renders the summary even without --verbose. The
        # preview is already redacted and is the only payload text allowed here.
        summary = "{}; dlp preview: {}".format(summary, " | ".join(previews))
    return summary


def _redact_text(text: Optional[str]) -> Optional[str]:
    """Redact findings in a display string; a scan failure hides the text."""
    if not isinstance(text, str) or not text:
        return text
    try:
        found = dlp.scan(text)
    except Exception:
        return "[REDACTED]"
    if not found["count"]:
        return text
    try:
        return dlp.redact(text, found["findings"])
    except Exception:
        return "[REDACTED]"


def _redact_value(value: Any) -> Any:
    """Return a JSON value with every DLP finding redacted.

    Used only for the ledger preview, never for the run row: execution still
    needs the raw arguments. A value that cannot be scanned or re-parsed is
    replaced rather than stored raw, so a scanner error cannot leak it.
    """
    try:
        text = canonical(value)
        found = dlp.scan(text)
    except Exception:
        return {"redacted": True}
    if not found["count"]:
        return value
    try:
        return json.loads(dlp.redact(text, found["findings"]))
    except (TypeError, ValueError):
        return {"redacted": True}


_DISPLAY_SECRET_MARKERS = (
    "token",
    "secret",
    "password",
    "apikey",
    "authorization",
    "cookie",
)
# An approver must see who a message goes to; contact PII stays readable while
# secrets, credentials and card numbers are masked.
_DISPLAY_VISIBLE_PII = ("email", "phone")
# A secret can also sit inside a text field: a JSON preview in a summary
# string (where the inner quotes are escaped), `key=value`, or `key: value`.
# The text rules use the same marker vocabulary as the key-name rule, as a
# substring, so `client_secret` and `apiKey` are masked like `token`.
_DISPLAY_TEXT_KEY = (
    r"[A-Za-z0-9_.\-]*(?:token|secret|password|api[_-]?key|authorization|cookie)"
    r"[A-Za-z0-9_.\-]*"
)
_DISPLAY_JSON_PAIR = re.compile(
    r'(?i)((?:\\?)"' + _DISPLAY_TEXT_KEY + r'(?:\\?)"\s*:\s*)((?:\\?)")'
    r'(?:[^"\\]|\\.)*(?:\\?)"'
)
_DISPLAY_KEY_VALUE = re.compile(
    r"(?i)\b(" + _DISPLAY_TEXT_KEY + r")(\s*[:=]\s*)(\S+)"
)


def _is_secret_key(key: Any) -> bool:
    """Whether a mapping key names a credential, whatever its spelling."""
    normalised = re.sub(r"[^a-z0-9]", "", str(key).lower())
    return any(marker in normalised for marker in _DISPLAY_SECRET_MARKERS)


def _mask_json_pair(match: "re.Match[str]") -> str:
    prefix, quote = match.group(1), match.group(2)
    return "{}{}[redacted]{}".format(prefix, quote, quote)


def _mask_key_value(match: "re.Match[str]") -> str:
    return "{}{}[redacted]".format(match.group(1), match.group(2))


def _redact_display_text(text: Optional[str]) -> Optional[str]:
    """Redact DLP findings and key-named values in a display string."""
    return _redact_text_checked(text)[0]


def _redact_text_checked(text: Optional[str]) -> "tuple[Optional[str], str]":
    """Mask display text and report how it went: `ok`, `scan_failed` or `redact_failed`.

    A mapping-key caller needs the distinction: a scan fault means the key
    cannot be judged, and masking every key would break the object an approver
    reads, while failing to redact a known secret is a reason to hide the key
    as well.
    """
    if not isinstance(text, str) or not text:
        return text, "ok"
    try:
        found = dlp.scan(text)
    except Exception:
        return "[REDACTED]", "scan_failed"
    findings = [
        finding
        for finding in found["findings"]
        if finding.get("kind") not in _DISPLAY_VISIBLE_PII
    ]
    if findings:
        try:
            text = dlp.redact(text, findings)
        except Exception:
            return "[REDACTED]", "redact_failed"
    text = _DISPLAY_JSON_PAIR.sub(_mask_json_pair, text)
    return _DISPLAY_KEY_VALUE.sub(_mask_key_value, text), "ok"


def _redact_mapping(items: "List[Any]") -> "tuple[Dict[Any, Any], bool]":
    """Redact a mapping's keys and values, keeping the object valid.

    A secret can be a key as well as a value (``{"AKIA…": "v"}``); masking only
    values would print the raw key next to the finding that names it. Keys take
    the same text path as values. Two different keys can mask to the same
    marker, which would drop an entry from the object, so a repeated marker gets
    a ``#2``/``#3`` suffix; a literal key that already spells the marker keeps
    its name and a masked collision moves aside.

    A key the scanner could not judge is masked to ``[REDACTED]`` and its
    value is hidden with it: "unknown" is not "safe", and hiding only the key
    would still print the pair that could not be judged. Entry count is kept,
    so the ``#2`` rule above applies here too. The second value returned says a
    key could not be judged, so the caller can mark the preview incomplete with
    `dlp.error` from that status instead of re-scanning.
    """
    keyed = []
    taken = set()
    failed = False
    for key, item in items:
        shown = key
        unjudged = False
        if isinstance(key, str):
            shown, status = _redact_text_checked(key)
            if status != "ok":
                failed = True
                unjudged = True
                shown = "[REDACTED]"
        if shown == key:
            taken.add(key)
        keyed.append((key, shown, item, unjudged))
    result: Dict[Any, Any] = {}
    for key, shown, item, unjudged in keyed:
        candidate = shown
        if shown != key:
            suffix = 1
            while candidate in taken:
                suffix += 1
                candidate = "{}#{}".format(shown, suffix)
            taken.add(candidate)
        if unjudged or _is_secret_key(key):
            value: Any = "[REDACTED]" if unjudged else "[redacted]"
        else:
            value, value_failed = _redact_for_display_checked(item)
            failed = failed or value_failed
        result[candidate] = value
    return result, failed


def _redact_for_display_checked(value: Any) -> "tuple[Any, bool]":
    """`redact_for_display` plus whether a mapping key could not be judged."""
    if isinstance(value, dict):
        return _redact_mapping(list(value.items()))

    if isinstance(value, (list, tuple)):
        shown: List[Any] = []
        failed = False
        for item in value:
            copy, item_failed = _redact_for_display_checked(item)
            shown.append(copy)
            failed = failed or item_failed
        return shown, failed
    if isinstance(value, str):
        redacted, status = _redact_text_checked(value)
        failed = status != "ok"
        # A JSON preview carried as a string (`diff_json`, a DLP preview) must
        # still go through the key-name rule, so parse and redact the object.
        if isinstance(redacted, str) and redacted.lstrip()[:1] in ("{", "["):
            try:
                parsed = json.loads(redacted)
            except (TypeError, ValueError):
                return redacted, failed
            copy, inner_failed = _redact_for_display_checked(parsed)
            return canonical(copy), failed or inner_failed
        return redacted, failed
    return value, False


def redact_for_display(value: Any) -> Any:
    """Copy a stored value with secrets masked for a human reader.

    Approval previews and read-only surfaces (`/ui/approvals`,
    ``GET /v1/runs/{id}``, ``dt show/approve --json``) use this. It never
    replaces the stored row: execution still reads the raw arguments through
    `get_run`. Both the key-name rule and the DLP scanner apply, so a secret
    hidden in a body string is caught as well as one under ``token``. A key the
    scanner cannot judge is masked too; `display_run` reports that in
    `dlp.error`.
    """
    return _redact_for_display_checked(value)[0]


def _auto_intent(tool: Any, args: Any) -> Optional[str]:
    """The intent `propose_plan` derives from a single step's arguments."""
    if not isinstance(args, dict):
        return None
    try:
        return "{} {}".format(
            tool, " ".join("{}={}".format(key, args[key]) for key in sorted(args))
        )
    except Exception:
        return None


def _redact_diff_json_checked(value: Any) -> "tuple[Any, bool]":
    """Redact the approval's plan text, parsing it so key names still count.

    ``diff_json`` is a JSON *string*; handing it to the text redactor would
    only run the DLP patterns and let a key-named secret such as
    ``{"password": "hunter2"}`` through. Parse it, apply the full mapping
    redactor, and serialise it again; a non-JSON string keeps the text path.
    The flag reports a key that could not be judged, like its siblings.
    """
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return _redact_for_display_checked(value)
        shown, failed = _redact_for_display_checked(parsed)
        return canonical(shown), failed
    return _redact_for_display_checked(value)


def _redact_diff_json(value: Any) -> Any:
    """`_redact_diff_json_checked` without the fault flag."""
    return _redact_diff_json_checked(value)[0]


def _display_findings(run: Dict[str, Any]) -> "tuple[List[Dict[str, Any]], bool]":
    """The DLP findings a display copy masks, deduped and text-free.

    `display_run` hides a secret; an approver also needs to know which rule hid
    it. A finding carries kind, severity, detector, span and a truncated digest
    and never the match, so attaching the list to the display copy cannot echo
    the secret. Findings for the PII the reader is meant to see (email, phone)
    are left out: the marker must name only what it masked.
    """
    values: List[Any] = [run.get("plan"), run.get("args"), run.get("intent")]
    events = run.get("steps")
    if isinstance(events, list):
        values.extend(
            item.get("payload") for item in events if isinstance(item, dict)
        )
    approvals = run.get("approvals")
    if isinstance(approvals, list):
        values.extend(
            item.get("diff_json") for item in approvals if isinstance(item, dict)
        )
    found: List[Dict[str, Any]] = []
    failed = False
    for value in values:
        if value is None:
            continue
        try:
            scan = dlp.scan(value if isinstance(value, str) else canonical(value))
        except Exception:
            failed = True
            continue
        found.extend(
            finding
            for finding in scan["findings"]
            if finding.get("kind") not in _DISPLAY_VISIBLE_PII
        )
    unique: List[Dict[str, Any]] = []
    seen = set()
    for finding in found:
        # `plan` and `args` carry the same step arguments, so one match is
        # scanned more than once; keep the first (real) span per rule.
        key = (
            finding.get("kind"),
            finding.get("severity"),
            finding.get("detector"),
            finding.get("sha256"),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique, failed


def compensation_skips(
    events: Optional[List[Dict[str, Any]]],
) -> List[Dict[str, str]]:
    """The steps compensation deliberately left alone, read from the ledger.

    ``run.compensated`` carries ``skipped`` (``#380``); the state name alone
    reads as if the rollback was complete, and that list is the only record of
    the steps it could not undo.  The newest such step wins when a run
    compensated more than once, because each pass rewrites the skip set.

    A step the ledger skipped with ``reason: read_only`` needed no
    compensation, so it is not a skip: counting it made every ordinary plan
    read as a partial rollback although the compensation had finished
    (``#381``).  The ledger keeps the entry; only this reader drops it.
    """
    payload: Optional[Dict[str, Any]] = None
    for event in events or []:
        if not isinstance(event, dict) or event.get("kind") != "run.compensated":
            continue
        candidate = event.get("payload")
        payload = candidate if isinstance(candidate, dict) else {}
    if payload is None:
        return []
    skipped: List[Dict[str, str]] = []
    for item in payload.get("skipped") or []:
        if not isinstance(item, dict):
            continue
        reason = str(item.get("reason") or "irreversible")
        if reason == "read_only":
            continue
        step_id = str(item.get("step_id") or "").strip()
        if not step_id:
            continue
        skipped.append({"step_id": step_id, "reason": reason})
    return skipped


def display_run(run: Dict[str, Any]) -> Dict[str, Any]:
    """The read-only shape of a run: plan, args and ledger payloads redacted.

    `get_run` intentionally stays raw because execution reads it; every
    surface that shows a run to an approver or a reader goes through here.

    A copy that had to mask something also carries `redacted`, the deduped
    `findings` that fired, and a matching `dlp` object, so the UI and the CLI
    can say which rule hid a value without printing the value. A clean run
    gains none of those keys. If the scanner faults on a value **or on a
    mapping key**, the field is hidden anyway and `dlp.error` records that the
    marker is incomplete.
    """
    shown = dict(run)
    key_failed = False
    raw_args = shown.get("args")
    if "args" in shown:
        shown["args"], failed = _redact_for_display_checked(raw_args)
        key_failed = key_failed or failed
    if "intent" in shown:
        # The auto-derived intent mirrors the raw args (with DLP findings
        # already masked at storage), so rebuild it from the redacted copy
        # instead of re-parsing the `key=value` text.
        auto = _auto_intent(shown.get("tool"), raw_args)
        stored_auto = _redact_text(auto) if auto is not None else None
        if stored_auto is not None and shown.get("intent") == stored_auto:
            shown["intent"] = _auto_intent(shown.get("tool"), shown["args"])
        else:
            shown["intent"], failed = _redact_for_display_checked(
                shown.get("intent")
            )
            key_failed = key_failed or failed
    if "error" in shown:
        shown["error"], failed = _redact_for_display_checked(shown.get("error"))
        key_failed = key_failed or failed
    plan = shown.get("plan")
    if isinstance(plan, str):
        # `list_runs` returns the run row as stored, so its `plan` is still the
        # JSON text; a dict-only branch let the list endpoint through.
        shown["plan"], failed = _redact_for_display_checked(plan)
        key_failed = key_failed or failed
    elif isinstance(plan, dict) and isinstance(plan.get("steps"), list):
        steps = []
        for step in plan["steps"]:
            if isinstance(step, dict):
                args, failed = _redact_for_display_checked(step.get("args") or {})
                key_failed = key_failed or failed
                step = dict(step, args=args)
                if "compensate" in step:
                    # A recipe comes with the plan (MCP, --file) and can carry
                    # content in ``previous``; the display copy masks it too.
                    compensate, failed = _redact_for_display_checked(
                        step["compensate"]
                    )
                    key_failed = key_failed or failed
                    step["compensate"] = compensate
            steps.append(step)
        shown["plan"] = dict(plan, steps=steps)
    events = shown.get("steps")
    if isinstance(events, list):
        payload_events = []
        for event in events:
            if isinstance(event, dict):
                payload, failed = _redact_for_display_checked(event.get("payload"))
                key_failed = key_failed or failed
                event = dict(event, payload=payload)
            payload_events.append(event)
        shown["steps"] = payload_events
        # #381: `compensated` says the rollback finished; the skip list says
        # which step it could not undo, so every reader gets both.  Only runs
        # that carried their ledger with them (`get_run`) can answer; a list
        # row without steps keeps its plain state name.
        skipped = compensation_skips(payload_events)
        if run.get("state") == "compensated" or skipped:
            shown["compensation"] = {"complete": not skipped, "skipped": skipped}
    approvals = shown.get("approvals")
    if isinstance(approvals, list):
        # `diff_json` is the exact plan text the approval is bound to; a
        # reader gets the same masked view as the plan it mirrors.
        shown_approvals = []
        for item in approvals:
            if isinstance(item, dict):
                diff, failed = _redact_diff_json_checked(item.get("diff_json"))
                key_failed = key_failed or failed
                item = dict(item, diff_json=diff)
            shown_approvals.append(item)
        shown["approvals"] = shown_approvals
    findings, failed = _display_findings(run)
    if findings or failed or key_failed:
        shown["redacted"] = True
        shown["findings"] = findings
        shown["dlp"] = {"count": len(findings), "findings": findings}
        if failed or key_failed:
            shown["dlp"]["error"] = "preview redaction failed; a field was hidden"
    return shown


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
    id_source: Optional[IdSource] = None,
    clock: Optional[Clock] = None,
    on_failure: Optional[str] = None,
    allow_irreversible: bool = False,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    normalized = planner.validate(steps)
    if taint not in ("trusted", "untrusted"):
        raise ValueError("taint must be trusted or untrusted")
    policy_fields = planner.resolve_on_failure(
        normalized, on_failure, allow_irreversible=allow_irreversible
    )

    if idempotency_key:
        existing = conn.execute(
            "SELECT id FROM runs WHERE idempotency_key = ?", (idempotency_key,)
        ).fetchone()
        if existing:
            return get_run(conn, existing["id"])

    source = id_source or IdSource()
    run_id = source.run_id()
    trace_id = source.trace_id()
    run_meta = otel.begin_run(conn, trace_id)
    run_trace = otel.trace_from_meta(run_meta, run_id)
    decisions = _decisions(conn, normalized, taint, trace=run_trace, count_taint=True, run_id=run_id)
    aggregate = _aggregate(decisions)
    # #373: the approval row must say what the join decided, not what the caller
    # declared. `decisions` already carries the per-step join; collapse it once.
    run_taint = _run_taint(taint, decisions)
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
    # #284: every id and timestamp this row records comes from a source the
    # caller can replace; what was not replaced is stored on the run so a later
    # inspect can say why the ledger is not replayable byte for byte.
    now = (clock or Clock()).now()
    not_replayable = canonical(uninjected_sources(id_source, clock))
    single = len(normalized) == 1
    tool_name = normalized[0]["tool"] if single else "plan"
    args = normalized[0]["args"] if single else {"steps": normalized}
    plan = {"on_failure": policy_fields["on_failure"], "steps": normalized}
    intent_text = intent or (
        "{} {}".format(tool_name, _compact(args))
        if single
        else "plan with {} steps".format(len(normalized))
    )
    intent_text = _redact_text(intent_text) or ""

    plan_text = canonical(plan)
    try:
        conn.execute(
            """
            INSERT INTO runs(
                id, intent, tool, args, state, risk, decision, created_at, updated_at,
                plan, budget, checkpoint, trace_id, idempotency_key, parent_run, taint,
                not_replayable, on_failure, irreversible
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                plan_text,
                canonical(run_budget),
                canonical({"completed": []}),
                trace_id,
                idempotency_key,
                parent_run,
                taint,
                not_replayable,
                policy_fields["on_failure"],
                1 if policy_fields["irreversible"] else 0,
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

    has_dlp = any(item.get("dlp") for item in decisions)
    preview_args = _redact_value(args) if has_dlp else args
    preview_steps = normalized if not single else None
    if has_dlp and preview_steps is not None:
        preview_steps = _redact_value(preview_steps)
    proposed_payload = {
        "tool": tool_name,
        "args": preview_args,
        "intent": _redact_text(intent) if intent else intent,
        "risk": aggregate["risk"],
        "taint": taint,
        "steps": preview_steps,
        "consent_id": decisions[0].get("consent_id") if single else None,
    }
    if run_meta is not None:
        proposed_payload["otel"] = run_meta
    append_step(
        conn,
        run_id,
        "proposed" if single else "plan",
        proposed_payload,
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
    if aggregate["state"] == "pending_approval":
        # #354: bind the approval to the exact plan text an approver is about to
        # see. Execution recomputes this hash and refuses a plan that moved.
        approvals.request(
            conn,
            run_id,
            plan_text,
            action=tool_name,
            risk=aggregate["risk"],
            taint=run_taint,
            created_at=now,
        )
        conn.commit()

    obs.audit(
        conn,
        "run.proposed",
        actor="agent",
        target=run_id,
        detail={"intent": intent_text, "risk": aggregate["risk"], "decision": aggregate["decision"]},
        trace_id=trace_id,
    )
    obs.incr(conn, "runs.created")
    # #105: a newly proposed run is an event too; every later transition goes
    # through ``_update_state``, so the stream sees one ordered story.
    events.emit_safely(
        conn, "run", {"run_id": run_id, "state": aggregate["state"]}
    )

    if aggregate["state"] == "approved":
        return execute_run(conn, home, run_id, on_progress=on_progress)
    if aggregate["state"] == "denied":
        obs.incr(conn, "runs.denied")
        append_step(conn, run_id, "denied", {"reason": "policy", "decisions": decisions})
        otel.finish_run(conn, run_id, "denied")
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
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    return propose_plan(
        conn,
        home,
        [{"id": "s1", "tool": tool_name, "args": args}],
        intent=intent,
        idempotency_key=idempotency_key,
        taint=taint,
        on_progress=on_progress,
    )


def propose_tool_call(
    conn: sqlite3.Connection,
    home: Path,
    call: Any,
    *,
    model: str,
    allowlist: Any,
    intent: Optional[str] = None,
    taint: str = "untrusted",
) -> Dict[str, Any]:
    """Record model-returned tool calls and propose at most the first (#661).

    One provider reply may contain several parsed calls.  Every call gets one
    ``model_tool_calls`` row in provider order; calls after the first are
    recorded as ``ignored`` and never reach policy.  The first call is routed
    only through :func:`propose`, so approval and execution stay inside the
    runtime.  Model output is untrusted by default.  ``proposed`` is written
    only between row insert and :func:`propose`; a normal return never leaves
    it behind.
    """
    from . import tools as tool_registry

    if isinstance(call, dict):
        calls = [call]
    elif isinstance(call, (list, tuple)):
        calls = list(call)
    else:
        calls = []
    allowed = set()
    if isinstance(allowlist, (list, tuple)):
        allowed = {name for name in allowlist if isinstance(name, str)}

    entries: List[Dict[str, Any]] = []
    first_arguments: Any = None
    extra = 0
    for index, item in enumerate(calls):
        parsed = item if isinstance(item, dict) else {}
        raw_name = parsed.get("name")
        name = raw_name if isinstance(raw_name, str) else ""
        arguments = parsed.get("arguments")
        if isinstance(arguments, dict):
            args_hash = hashlib.sha256(
                canonical(arguments).encode("utf-8")
            ).hexdigest()
        else:
            args_hash = hashlib.sha256(
                canonical(str(arguments)).encode("utf-8")
            ).hexdigest()
        call_id = uuid4().hex
        created_at = utc_now()
        if index == 0:
            first_arguments = arguments
            if name not in allowed or name not in tool_registry.TOOLS:
                status = "refused"
            elif not isinstance(arguments, dict):
                status = "malformed"
            else:
                status = "proposed"
        else:
            status = "ignored"
            extra += 1
        conn.execute(
            "INSERT INTO model_tool_calls("
            "id, run_id, model, tool, args_hash, status, created_at"
            ") VALUES(?, ?, ?, ?, ?, ?, ?)",
            (call_id, None, str(model), name, args_hash, status, created_at),
        )
        entries.append({
            "id": call_id,
            "run_id": None,
            "model": str(model),
            "tool": name,
            "args_hash": args_hash,
            "status": status,
            "created_at": created_at,
        })
    conn.commit()

    if entries and entries[0]["status"] == "refused":
        obs.incr(conn, "model.tool_denials")
    elif entries and entries[0]["status"] == "malformed":
        obs.incr(conn, "model.tool_call_malformed")
    if extra:
        obs.incr(conn, "model.tool_call_ignored", extra)

    run: Optional[Dict[str, Any]] = None
    if entries and entries[0]["status"] == "proposed":
        first = entries[0]
        run = propose(
            conn,
            home,
            first["tool"],
            first_arguments,
            intent=intent or "model tool call: {}".format(first["tool"]),
            taint=taint,
        )
        first["run_id"] = run["id"]
        first["status"] = run["state"]
        conn.execute(
            "UPDATE model_tool_calls SET run_id = ?, status = ? WHERE id = ?",
            (run["id"], run["state"], first["id"]),
        )
        conn.commit()
        obs.incr(conn, "model.tool_calls")
    return {"run": run, "calls": entries}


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
    # #60: `waiting_on` is JSON text on the row; every reader (CLI, API, UI)
    # gets the decoded object instead of having to know the storage format.
    run["waiting_on"] = json_load(run["waiting_on"]) if run.get("waiting_on") else {}
    run["steps"] = get_steps(conn, run_id)
    try:
        run["approvals"] = approvals.for_run(conn, run_id)
    except sqlite3.OperationalError as exc:
        # A database opened before v30 applied has no table; the run is still
        # readable, and the approval row appears after `dt db migrate`. Any
        # other operational failure (notably "database is locked") is real and
        # must not be reported as "no approvals".
        if "no such table" not in str(exc).lower():
            raise
        run["approvals"] = []
    return run


def list_runs(
    conn: sqlite3.Connection,
    limit: int = 20,
    offset: int = 0,
    before: Optional[Tuple[str, str]] = None,
) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM runs"
    params: List[Any] = []
    if before is not None:
        sql += " WHERE (created_at < ? OR (created_at = ? AND id < ?))"
        params.extend([before[0], before[0], before[1]])
    sql += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
    params.extend([max(int(limit), 0), max(int(offset), 0)])
    rows = conn.execute(sql, params).fetchall()
    runs = []
    for row in rows:
        run = row_to_dict(row)
        run["args"] = json_load(run["args"])
        runs.append(run)
    return runs


def stale_runs(
    conn: sqlite3.Connection,
    limit: Optional[int] = None,
    after: Optional[Tuple[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Runs in ``running`` whose lease has expired (or was never written)."""
    sql = """
        SELECT * FROM runs
        WHERE state = 'running' AND (lease_until IS NULL OR lease_until < ?)
    """
    params: List[Any] = [utc_now()]
    if after is not None:
        sql += " AND (updated_at > ? OR (updated_at = ? AND id > ?))"
        params.extend([after[0], after[0], after[1]])
    sql += " ORDER BY updated_at ASC, id ASC"
    if limit is not None:
        sql += " LIMIT ?"
        params.append(max(int(limit), 0))
    rows = conn.execute(sql, params).fetchall()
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


def _derive_standing(
    run: Dict[str, Any], expires_in: Optional[str] = None
) -> Dict[str, Any]:
    """The consent a ``--scope standing`` decision should write for this run.

    The step's own (connector, action, resource) is the only target the gate
    already knows how to match, so it is what the grant names instead of a
    free-form pattern a caller could widen by hand.
    """
    steps = (run.get("plan") or {}).get("steps") or []
    if not steps:
        raise ValidationError(
            "scope standing needs a --standing grant: the run has no step to derive one from"
        )
    derived = consent.extract(steps[0])
    action = str(derived.get("action") or run.get("tool") or "")
    resource = str(derived.get("resource") or "")
    if not resource:
        raise ValidationError(
            "scope standing needs a --standing grant: {} carries no resource to bind".format(
                action or "the step"
            )
        )
    grant: Dict[str, Any] = {
        "action": action,
        "resource": resource,
        "connector": derived.get("connector") or "local",
    }
    if expires_in is not None:
        grant["expires_in"] = expires_in
    return grant


def approve(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    approver: str = "user",
    standing: Optional[Dict[str, Any]] = None,
    *,
    scope: Optional[str] = None,
    expires_in: Optional[str] = None,
    session_id: Optional[str] = None,
    note: Optional[str] = None,
    clock: Optional[Clock] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] != "pending_approval":
        raise ValueError("run {} is {}, not pending_approval".format(run_id, run["state"]))
    chosen = (
        scope
        or (approvals.STANDING if standing is not None else approvals.DEFAULT_SCOPE)
    )
    chosen = str(chosen).strip().lower()
    if chosen not in approvals.SCOPES:
        raise ValidationError(
            "unknown approval scope {!r}; use once, session, or standing".format(scope)
        )
    if chosen == approvals.SESSION and not str(session_id or "").strip():
        raise ValidationError(
            "scope session needs a session id; pass --session (or session in the API body)"
        )
    if chosen == approvals.STANDING and standing is None:
        standing = _derive_standing(run, expires_in=expires_in)
    # Re-run the gate before approving: a target that was unknown when the run
    # was proposed may have been deny-listed since, and a DLP mode may have
    # tightened. A hard deny is never approvable, so it wins over the approval.
    rechecked = _decisions(
        conn,
        run["plan"]["steps"],
        run.get("taint") or "trusted",
        consult_consent=False,
        trace=otel.trace_for_run(conn, run_id),
        run_id=run_id,
    )
    denied = next((item for item in rechecked if item["decision"] == "deny"), None)
    if denied is not None:
        raise ValueError(
            "run {} is denied by the gate: {}".format(run_id, denied["reason"])
        )
    # #373: the re-check computes the join again; the approval records that value.
    run_taint = _run_taint(run.get("taint") or "trusted", rechecked)
    binding = approvals.latest(conn, run_id)
    if binding is None:
        # A run proposed by a build before v29 has no record yet. Bind the plan
        # the approver is deciding on now instead of approving an unknown diff.
        plan_text = approvals.plan_text(conn, run_id)
        if plan_text is None:
            raise ValueError("run {} has no plan to bind".format(run_id))
        binding = approvals.request(
            conn,
            run_id,
            plan_text,
            action=run["tool"],
            risk=run["risk"],
            taint=run_taint,
        )
        conn.commit()
    elif binding["status"] == approvals.PENDING:
        if approvals.current_diff_hash(conn, run_id) != binding["diff_hash"]:
            approvals.mark_stale(conn, binding["id"])
            conn.commit()
            raise ApprovalStaleError(
                "approval {} for run {} is stale: the plan changed after it was "
                "requested; re-read the run and approve the new diff".format(
                    binding["id"], run_id
                )
            )
    elif binding["status"] in (approvals.STALE, approvals.EXPIRED):
        # The earlier refusal already told the approver this decision was
        # replaced (stale) or had run out (expired). Approving again is a
        # decision on what `dt show` prints now, so bind a fresh PENDING record
        # to that plan instead of reusing a hash/scope the approver never saw
        # (#443: an expired row would otherwise be silently left untouched).
        plan_text = approvals.plan_text(conn, run_id)
        if plan_text is None:
            raise ValueError("run {} has no plan to bind".format(run_id))
        binding = approvals.request(
            conn,
            run_id,
            plan_text,
            action=run["tool"],
            risk=run["risk"],
            taint=run_taint,
        )
        conn.commit()
    # #359: the window starts at the decision, not at the request: an approval
    # that sat unread for a day should not expire while the approver is looking
    # at it, and an approval that was never decided never expires at all.
    decided_at = clock.now() if clock is not None else utc_now()
    decided_moment = datetime.fromisoformat(str(decided_at).replace("Z", "+00:00"))
    expires_at = approvals.expiry_for(
        run["risk"], now=decided_moment, expires_in=expires_in
    )
    approval_detail: Dict[str, Any] = {
        "approver": approver,
        "approval_id": binding["id"],
        "diff_hash": binding["diff_hash"],
        "scope": chosen,
        "expires_at": expires_at,
    }
    if chosen == approvals.SESSION:
        approval_detail["session_id"] = session_id
    if note:
        approval_detail["note"] = note
    try:
        if standing is not None:
            # The grant, the state change, and the bound decision are written
            # in one transaction: either the user approved and the consent
            # exists, or neither happened. A bad standing request therefore
            # leaves the run pending with no grant.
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
            approval_detail["consent_id"] = prepared["id"]
        cursor = conn.execute(
            "UPDATE runs SET state = 'approved', updated_at = ?"
            " WHERE id = ? AND state = 'pending_approval'",
            (utc_now(), run_id),
        )
        if cursor.rowcount != 1:
            raise ValueError("run {} is not pending_approval".format(run_id))
        # The decision is persisted in the same transaction as the state flip:
        # a crash between them would leave `approved` with a pending binding
        # and let execute_run() run a plan nobody bound (#354).
        updated = approvals.mark_approved(
            conn,
            binding["id"],
            approver,
            decided_at,
            scope=chosen,
            session_id=session_id if chosen == approvals.SESSION else None,
            expires_at=expires_at,
            note=note,
        )
        if updated != 1:
            # The row stopped being pending between the read above and this
            # write (another decision, or a concurrent expiry). Roll the state
            # flip back instead of leaving `approved` with an unrecorded
            # decision (#443).
            raise ApprovalStaleError(
                "approval {} for run {} was no longer pending; the decision "
                "was not recorded".format(binding["id"], run_id)
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    if standing is not None:
        consent.announce(conn, prepared, actor=approver)
    append_step(conn, run_id, "approval", approval_detail)
    obs.audit(conn, "run.approved", actor=approver, target=run_id, detail={"risk": run["risk"], **approval_detail}, trace_id=run.get("trace_id"))
    obs.incr(conn, "approvals.approved")
    events.emit_safely(
        conn,
        "approval",
        {
            "run_id": run_id,
            "approval_id": binding["id"],
            "decision": "approved",
            "scope": chosen,
        },
    )
    otel.record_approval_wait(conn, run_id, "approved")
    execute_run(conn, home, run_id, session_id=session_id, on_progress=on_progress)
    return get_run(conn, run_id)


def reject(conn: sqlite3.Connection, run_id: str, approver: str = "user") -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if run["state"] != "pending_approval":
        raise ValueError("run {} is {}, not pending_approval".format(run_id, run["state"]))
    binding = approvals.latest(conn, run_id)
    if binding is not None and binding["status"] == approvals.PENDING:
        approvals.mark_rejected(conn, binding["id"], approver)
        conn.commit()
    append_step(conn, run_id, "rejection", {"approver": approver})
    otel.record_approval_wait(conn, run_id, "rejected")
    _update_state(conn, run_id, "rejected")
    obs.audit(conn, "run.rejected", actor=approver, target=run_id, trace_id=run.get("trace_id"))
    obs.incr(conn, "approvals.rejected")
    events.emit_safely(
        conn,
        "approval",
        {
            "run_id": run_id,
            "approval_id": binding["id"] if binding is not None else None,
            "decision": "rejected",
        },
    )
    return get_run(conn, run_id)


def _freeze_denial(conn: sqlite3.Connection, step: Dict[str, Any]) -> Optional[str]:
    """The between-steps safe-mode/kill-switch check for one planned step (#357).

    Safe mode is read-only, so it stops every non-read step, including a write
    planned before the mode was entered.  An ``external`` freeze still stops
    only an external step; a read-only plan keeps running, because flipping the
    switch must not turn a half-done local run into a failure it cannot resume.
    A missing controls table (older schema) is "not frozen"; any other read
    fault is a freeze, so this returns the denial instead of ``None``.
    """
    try:
        spec = get_tool(step["tool"])
    except Exception:  # noqa: BLE001 - an unknown tool is refused by the gate
        return None
    if spec.risk != "read":
        try:
            safe_mode = controls._safe_mode_state(conn)
        except (controls.ControlStateUnavailable, sqlite3.Error) as exc:
            return "controls unreadable: {}".format(exc)
        if safe_mode:
            return "safe mode: local-only allows read-only tools only ({} is {})".format(
                spec.name, spec.risk
            )
    external = spec.capability in ("message.send", "connector.call", "mcp.call") or spec.risk in (
        "external",
        "destructive",
    )
    if not external:
        return None
    try:
        return controls.gate_denial(conn)
    except Exception as exc:  # noqa: BLE001 - never fail open on a status read
        return "controls unreadable: {}".format(exc)


def _scope_refusal(
    binding: Dict[str, Any], session_id: Optional[str]
) -> Optional[tuple]:
    """Why this approval may not run here, or ``None`` when it may.

    ``once`` is spent by a completed run; ``session`` is presented with the
    session it was bound to.  A row written before #359 has no scope and reads
    as ``once`` with nothing consumed, which is what it did before the split.
    """
    scope = str(binding.get("scope") or approvals.DEFAULT_SCOPE)
    if scope == approvals.ONCE and approvals.is_consumed(binding):
        return (
            "consumed",
            "approval {} was already consumed by a completed run".format(
                binding["id"]
            ),
        )
    if scope == approvals.SESSION:
        bound = str(binding.get("session_id") or "")
        presented = str(session_id or "")
        if not presented or presented != bound:
            return (
                "session_mismatch",
                "approval {} is bound to session {!r}; this execution presents {!r}".format(
                    binding["id"], bound, presented
                ),
            )
    return None


def execute_run(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    connect_factory: Optional[Callable[[], sqlite3.Connection]] = None,
    clock: Optional[Clock] = None,
    session_id: Optional[str] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    # #284: step timing reads this clock instead of the wall clock directly, so
    # an injected clock makes the recorded step timestamps reproducible.
    clock = clock or Clock()
    run = get_run(conn, run_id)
    if run["state"] not in ("approved", "running"):
        raise ValueError("run {} is {}, not executable".format(run_id, run["state"]))
    # Claim before the stale check: the conditional UPDATE is the only
    # single-winner gate here, so one executor records the refusal and the
    # other sees an already-claimed run instead of duplicating the ledger step.
    owner = _lease_owner()
    fencing_token = _claim_run(conn, run_id, owner)
    if fencing_token is None:
        raise ValueError("run {} is locked by another executor".format(run_id))
    binding = approvals.latest(conn, run_id)
    # The one named exception to the fail-closed rule below: ``None`` means the
    # run carries no approval decision at all — either the gate auto-approved it
    # in ``propose_plan`` (no approval was requested) or it was proposed by a
    # pre-v29 build under the old boolean model. Both were approved without a
    # binding, so there is no decision to check. Pinned by
    # test_a_run_with_no_approval_record_still_executes_as_pre_v29.
    if binding is not None and binding["status"] in (
        approvals.APPROVED,
        approvals.STALE,
    ):
        current = approvals.current_diff_hash(conn, run_id)
        intact = approvals.diff_hash(binding["diff_json"]) == binding["diff_hash"]
        expired = approvals.is_expired(binding, clock.now())
        if (
            binding["status"] == approvals.STALE
            or not intact
            or expired
            or current != binding["diff_hash"]
        ):
            # #354: the plan moved, the stored binding is not self-consistent,
            # or the approver's window closed. Refuse before any step runs.
            if expired:
                approvals.mark_expired(conn, binding["id"])
                kind, reason = "approval.expired", "expired"
            else:
                approvals.mark_stale(conn, binding["id"])
                kind, reason = "approval.stale", "stale"
            conn.execute(
                "UPDATE runs SET state = 'pending_approval', lease_owner = NULL,"
                " lease_until = NULL, updated_at = ?"
                " WHERE id = ? AND fencing_token = ?",
                (utc_now(), run_id, fencing_token),
            )
            conn.commit()
            append_step(
                conn,
                run_id,
                kind,
                {
                    "approval_id": binding["id"],
                    "approved_diff_hash": binding["diff_hash"],
                    "current_diff_hash": current,
                    "reason": reason,
                },
                fencing_token=fencing_token,
            )
            raise ApprovalStaleError(
                "run {} was approved for diff {} but the plan is now {}; the "
                "approval is {} and the run is pending again".format(
                    run_id, binding["diff_hash"], current, reason
                )
            )
    # #359: the scope says how often the decision may be used. A consumed
    # ``once`` approval and a session-bound one presented from a different
    # session are refused before any step runs; the lease is released so the
    # run can still be executed the right way instead of looking locked.
    if binding is not None and binding["status"] == approvals.APPROVED:
        refusal = _scope_refusal(binding, session_id)
        if refusal is not None:
            reason, message = refusal
            conn.execute(
                "UPDATE runs SET lease_owner = NULL, lease_until = NULL, updated_at = ?"
                " WHERE id = ? AND fencing_token = ?",
                (utc_now(), run_id, fencing_token),
            )
            conn.commit()
            append_step(
                conn,
                run_id,
                "approval.scope_refused",
                {
                    "approval_id": binding["id"],
                    "scope": str(binding.get("scope") or approvals.DEFAULT_SCOPE),
                    "reason": reason,
                },
                fencing_token=fencing_token,
            )
            raise ApprovalScopeError(
                "run {} refused: {}; approve it again for the use you intend".format(
                    run_id, message
                )
            )
    if binding is not None and binding["status"] != approvals.APPROVED:
        # #443: any binding that is not an approved decision authorises
        # nothing. Stale and just-expired rows were refused above with their
        # own ledger step; this is the last guard that also catches a row left
        # expired by an earlier `dt resume` and `pending`/`rejected` replays.
        status = str(binding["status"])
        conn.execute(
            "UPDATE runs SET state = 'pending_approval', lease_owner = NULL,"
            " lease_until = NULL, updated_at = ?"
            " WHERE id = ? AND fencing_token = ?",
            (utc_now(), run_id, fencing_token),
        )
        conn.commit()
        append_step(
            conn,
            run_id,
            "approval.refused",
            {"approval_id": binding["id"], "status": status},
            fencing_token=fencing_token,
        )
        raise ApprovalStaleError(
            "run {} has approval {} in status {!r}; only an approved decision "
            "may execute; approve it again".format(run_id, binding["id"], status)
        )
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
        parallel = _max_parallel(conn)
        pending_steps = [step for step in steps if step["id"] not in completed]
        # #60: a durable wait is an ordering barrier — the steps after it must
        # not start while the run is suspended — so a plan that carries one runs
        # sequentially even when the parallel scheduler is enabled.
        if any(step["tool"] in timers.WAIT_TOOLS for step in pending_steps):
            parallel = 1
        if parallel > 1 and db_file and len(pending_steps) > 1:
            failure = _execute_parallel(
                conn,
                home,
                run,
                run_id,
                steps,
                completed,
                checkpoint,
                budget,
                single,
                connect_factory,
                fencing_token,
                keeper,
                parallel,
                _failure_policy(conn),
                clock,
                on_progress,
            )
            if failure is not None:
                return failure
        else:
            launches = int(checkpoint.get("launches") or 0)
            if not launches:
                # A checkpoint written before this counter existed: rebuild it
                # from the launches the ledger already holds.
                launches = _launch_events(conn, run_id)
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
                if step["tool"] in timers.WAIT_TOOLS:
                    # A wait step consumes no launch budget and runs no tool: it
                    # either fires now (a due timestamp, an answered task) or the
                    # run suspends here and resumes from this same checkpoint.
                    try:
                        paused = timers.on_step(
                            conn,
                            run,
                            step,
                            clock=clock,
                            fencing_token=fencing_token,
                        )
                    except ValidationError as exc:
                        # A wait step can refuse to continue (a human task that
                        # already expired, a question that cannot be asked
                        # again). The tool path below turns such a refusal into
                        # ``_fail_run``; without the same treatment here the
                        # exception escapes ``execute_run`` with the claim still
                        # held, and every later ``dt resume`` re-leases the run
                        # only to fail the same way.
                        return _fail_run(
                            conn,
                            run_id,
                            str(exc),
                            fencing_token=fencing_token,
                            home=home,
                        )
                    except BaseException:
                        _release_lease(conn, run_id, fencing_token)
                        raise
                    if paused is not None:
                        return paused
                    completed.add(step["id"])
                    checkpoint["completed"] = sorted(completed)
                    _update_checkpoint(
                        conn, run_id, checkpoint, fencing_token=fencing_token
                    )
                    continue
                if launches >= int(budget["max_steps"]):
                    return _fail_run(
                        conn,
                        run_id,
                        "budget_exceeded:steps: max_steps budget exceeded",
                        fencing_token=fencing_token,
                    )
                if _elapsed_seconds(run["created_at"]) > int(budget["max_seconds"]):
                    return _fail_run(
                        conn,
                        run_id,
                        "budget_exceeded:seconds: max_seconds budget exceeded",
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
                freeze_reason = _freeze_denial(conn, step)
                if freeze_reason is not None:
                    append_step(
                        conn,
                        run_id,
                        "cancelled",
                        {"reason": freeze_reason},
                        fencing_token=fencing_token,
                    )
                    return _fail_run(
                        conn,
                        run_id,
                        freeze_reason,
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
                # Count the launch before it happens: a crash mid-step must
                # not hand the next resume a free launch (#291).
                launches += 1
                checkpoint["launches"] = launches
                _update_checkpoint(
                    conn, run_id, checkpoint, fencing_token=fencing_token
                )
                started = time.monotonic()
                charged = True
                # Which outcome already stands, so the guarded charge below knows
                # whether a ledger failure is the whole story or must step aside:
                # ``step_failed`` means this block is returning ``_fail_run``'s
                # result, ``step_raised`` means an exception is propagating.
                step_failed = False
                step_raised = False
                charge = _StepCharge()
                try:
                    charge = _execute_step(
                        conn,
                        home,
                        run,
                        step,
                        single,
                        budget,
                        connect_factory=connect_factory,
                        fencing_token=fencing_token,
                        on_progress=on_progress,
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
                    step_raised = True
                    raise
                except BudgetExceededError as exc:
                    # The in-step seconds cap killed a step that had started.
                    # Leave the documented shape (audit + metric + the
                    # ``budget_exceeded:<dimension>`` error) and still charge
                    # the step in the ``finally`` below.
                    budgets.record_exceeded(conn, run, exc)
                    dimension = (exc.details or {}).get("dimension", "unknown")
                    step_failed = True
                    return _fail_run(
                        conn,
                        run_id,
                        "budget_exceeded:{}: {}".format(dimension, exc),
                        fencing_token=fencing_token,
                    )
                except Exception as exc:  # noqa: BLE001 - record and stop the run
                    step_failed = True
                    return _fail_run(
                        conn,
                        run_id,
                        "{}: {}".format(type(exc).__name__, exc),
                        fencing_token=fencing_token,
                        home=home,
                    )
                except BaseException:  # noqa: BLE001 - a charge must not swallow it
                    # ``step_failed``/``step_raised`` only covered ``Exception``,
                    # so a Ctrl-C or SystemExit reaching the ``finally`` with a
                    # failing charge was turned into ``return _fail_run(...)`` and
                    # the interrupt vanished.  Mark it raised and let it out: the
                    # guarded charge below then leaves the propagating exception
                    # alone.
                    step_raised = True
                    raise
                finally:
                    # Measured, not claimed: a step that raises or times out still
                    # spends a call, a step and its wall clock. Charging only on
                    # success let a marker-writing failure cost nothing while the
                    # documentation promised it was counted.
                    if charged:
                        try:
                            if not (
                                charge.replayed
                                and _already_charged(conn, run["id"], step["id"])
                            ):
                                budgets.charge_step(
                                    conn,
                                    run,
                                    step,
                                    charge.seconds
                                    if charge.seconds is not None
                                    else max(time.monotonic() - started, 0.0),
                                    egress_bytes=charge.egress_bytes,
                                    seconds_estimated=charge.estimated,
                                )
                        except Exception as charge_exc:  # noqa: BLE001
                            # The ledger write must never replace the step's own
                            # outcome (#281): a failed step keeps its error and a
                            # raised exception keeps propagating. Only a step that
                            # actually succeeded is failed by the charge, so the run
                            # ends terminal instead of stranding in "running".
                            _record_charge_failure(conn, run, step, charge_exc)
                            if not step_failed and not step_raised:
                                return _fail_run(
                                    conn,
                                    run_id,
                                    _charge_failure_text(charge_exc),
                                    fencing_token=fencing_token,
                                )
                if keeper is not None:
                    keeper.check()
                completed.add(step["id"])
                checkpoint["completed"] = sorted(completed)
                _update_checkpoint(conn, run_id, checkpoint, fencing_token=fencing_token)
        if _elapsed_seconds(run["created_at"]) > int(budget["max_seconds"]):
            return _fail_run(
                conn,
                run_id,
                "budget_exceeded:seconds: max_seconds budget exceeded",
                completed=completed,
                fencing_token=fencing_token,
            )
        _update_state(conn, run_id, "completed", fencing_token=fencing_token)
        if binding is not None and str(
            binding.get("scope") or approvals.DEFAULT_SCOPE
        ) == approvals.ONCE:
            # A once approval authorises exactly one completed run. Spending it
            # here (not at claim time) keeps a crash-and-resume legal: a paused
            # run has not completed, so its approval is still live.
            approvals.consume(conn, binding["id"])
            conn.commit()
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



class _StepCharge(NamedTuple):
    """What one step execution measured, so the caller charges it once.

    ``seconds`` is the wall clock of the attempt that actually did the work,
    read back from the idempotency payload when another executor already ran
    it (#280). ``estimated`` says the duration was not recorded - a done row
    written by a binary that did not measure it - so the charge is marked as
    an estimate rather than passed off as a measurement. ``replayed`` says the
    step was not executed here, only read back, which is what makes a second
    charge on the same done row a double charge.
    """

    egress_bytes: Optional[float] = None
    seconds: Optional[float] = None
    estimated: bool = False
    replayed: bool = False


MAX_PARALLEL_CAP = 8
FAILURE_POLICIES = ("fail_fast", "continue")


def _warn(message: str) -> None:
    sys.stderr.write("warning: {}\n".format(message))


def _max_parallel(conn: sqlite3.Connection) -> int:
    """Read ``runtime.max_parallel`` (default 1, clamped to 1..8)."""
    raw = get_setting(conn, "runtime.max_parallel", "1")
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        _warn("runtime.max_parallel is not an integer; using 1")
        return 1
    if value < 1:
        _warn("runtime.max_parallel {} is below 1; using 1".format(value))
        return 1
    if value > MAX_PARALLEL_CAP:
        _warn(
            "runtime.max_parallel {} exceeds {}; using {}".format(
                value, MAX_PARALLEL_CAP, MAX_PARALLEL_CAP
            )
        )
        return MAX_PARALLEL_CAP
    return value


def _failure_policy(conn: sqlite3.Connection) -> str:
    """Read ``runtime.failure_policy`` (``fail_fast`` or ``continue``)."""
    raw = (get_setting(conn, "runtime.failure_policy", "fail_fast") or "").strip()
    if raw in FAILURE_POLICIES:
        return raw
    _warn(
        "runtime.failure_policy {!r} is not one of {}; using fail_fast".format(
            raw, ", ".join(FAILURE_POLICIES)
        )
    )
    return "fail_fast"


def _canonical_commit_order(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Topological commit order, the step id breaking ties.

    The ledger order must be a function of the DAG and never of completion
    order, but a flat id sort is not progressable: an id that sorts before its
    own parent blocks the parent's replay, so the parent never completes and
    the run fails with a dependency error that never existed.  Emitting the
    ready set in id order keeps the order canonical and lets the executor
    always make progress.
    """
    by_id = {step["id"]: step for step in steps}
    placed: List[str] = []
    done: set = set()
    while len(placed) < len(by_id):
        ready = sorted(
            step_id
            for step_id, step in by_id.items()
            if step_id not in done and set(step["depends_on"]).issubset(done)
        )
        if not ready:  # defensive: a cycle, or a dependency outside the plan
            ready = sorted(step_id for step_id in by_id if step_id not in done)
        step_id = ready[0]
        placed.append(step_id)
        done.add(step_id)
    return [by_id[step_id] for step_id in placed]


def _step_usage_max(
    conn: sqlite3.Connection, run_id: str, dimension: str
) -> float:
    """The largest amount one step of this run has charged that dimension."""
    row = conn.execute(
        "SELECT MAX(total) FROM ("
        " SELECT step_id, SUM(amount) AS total FROM cost_ledger"
        " WHERE run_id = ? AND dimension = ? GROUP BY step_id"
        ")",
        (run_id, dimension),
    ).fetchone()
    return float(row[0] or 0.0)


def _launch_width(
    conn: sqlite3.Connection,
    run: Dict[str, Any],
    budget: Dict[str, Any],
    max_parallel: int,
) -> int:
    """How many steps one wave may launch while token spend is unmeasured (#290).

    ``tokens`` and ``cost_usd`` are charged by the model gateway while the step
    runs, after the launch decision, so a whole wave can be launched before any
    of those charges exists.  The largest per-step charge this run has already
    recorded is the only per-step expectation available; while there is none, a
    run that sets its own ``max_tokens``/``max_cost_usd`` launches one step at a
    time so the first measurement exists before a second unknown step shares
    the cap.  Once measured, the width is the remaining headroom divided by that
    per-step charge, and never below one: a serial run would start one step, so
    a parallel wave must not refuse the one step serial allows.
    """
    override = run.get("budget") or {}
    tightened = any(name in override for name in ("max_tokens", "max_cost_usd"))
    used = budgets.used(conn, run_id=str(run["id"]))
    widths = []
    for dimension, limit in (("tokens", "max_tokens"), ("cost_usd", "max_cost_usd")):
        cap = budget.get(limit)
        if cap is None:
            continue
        observed = _step_usage_max(conn, str(run["id"]), dimension)
        if observed <= 0:
            continue
        remaining = float(cap) - float(used.get(dimension, 0.0))
        widths.append(max(1, int(remaining // observed)))
    if not widths:
        return 1 if tightened else max_parallel
    return max(1, min([max_parallel] + widths))


def _execute_parallel(
    conn: sqlite3.Connection,
    home: Path,
    run: Dict[str, Any],
    run_id: str,
    steps: List[Dict[str, Any]],
    completed: set,
    checkpoint: Dict[str, Any],
    budget: Dict[str, Any],
    single: bool,
    connect_factory: Optional[Callable[[], sqlite3.Connection]],
    fencing_token: Optional[int],
    keeper: Optional["_LeaseKeeper"],
    max_parallel: int,
    failure_policy: str,
    clock: Optional[Clock] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Optional[Dict[str, Any]]:
    """Run ready-set steps concurrently and commit the ledger in canonical order.

    Workers execute one step each on their own connection (``sqlite3``
    connections are thread-affine) and *capture* the ledger appends they would
    make; the owning connection replays those appends in canonical step-id
    order once the step's commit turn arrives.  Completion order therefore
    never reaches the chain: the same plan produces the same ledger order at
    any parallelism.

    Failure policy: ``fail_fast`` stops launching and lets running steps
    finish; ``continue`` records the failure and proceeds on independent
    branches.  Steps that depend on a failed or cancelled step are marked
    skipped.  ``single`` is always false here (parallel needs more than one
    pending step).

    Only a file-backed database parallelises: an in-memory database has no
    file for a worker connection to open, so ``execute_run`` keeps such a run
    on the serial path.  Per-step timeouts keep their existing worker-thread
    fallback (SIGALRM is process-wide, so a worker does not arm it); isolated
    tools still enforce their timeout in the sandbox subprocess.
    """
    db_file = _db_file(conn)
    if not db_file:
        raise ValueError("parallel execution needs a file-backed database")
    factory = connect_factory or (lambda: connect(Path(db_file)))
    schedule = list(steps)
    commit_order = _canonical_commit_order(steps)
    pending = {step["id"] for step in steps if step["id"] not in completed}
    depends_on = {step["id"]: list(step.get("depends_on") or []) for step in steps}
    cancelled = threading.Event()
    outcomes: Dict[str, Dict[str, Any]] = {}
    scheduled_at: Dict[str, str] = {}
    groups: Dict[str, int] = {}
    failed: set = set()
    skipped: set = set()
    # Every step this run has ever launched, seeded from the checkpoint of the
    # segment that stopped: ``completed`` and ``failed`` (which also covers a
    # step with an uncertain outcome, see ``_fail_run``) plus the ids still in
    # ``running``.  It never shrinks, unlike ``completed`` and ``running_ids``:
    # a failed step leaves both of those after its replay, so a reservation
    # built only from live sets emptied itself and let the next wave launch
    # past ``max_steps`` (see ``guard``).  Seeding across segments matters just
    # as much: ``resume_run`` re-queues every step that is not ``completed``, so
    # seeding from ``completed`` alone handed each resume a fresh full cap and
    # four failing steps under ``continue`` spent 4.0 against a cap of 2 after
    # one resume.
    launched: set = set(completed) | set(checkpoint.get("failed") or [])
    launched |= set(checkpoint.get("running") or {})
    failure_note: Dict[str, str] = {}
    uncertain: Dict[str, BaseException] = {}
    running: Dict[Any, Dict[str, Any]] = {}
    running_ids: set = set()
    commit_pos = 0
    commit_seq = 0
    wave = 0
    # A charge that could not be booked for a step that otherwise succeeded
    # (#281, parallel path).  The replay runs on the owning connection after the
    # step already finished, so the run is failed once the drain is done instead
    # of aborted mid-commit: raising here would drop the remaining canonical
    # commits and leave the run "running" with its lease held.
    clock = clock or Clock()
    charge_failure: Optional[BaseException] = None
    charge_failed_step = False

    def worker(step: Dict[str, Any]) -> Dict[str, Any]:
        worker_conn = factory()
        try:
            with capture_appends() as events:
                started_at = clock.now()
                started = time.monotonic()
                error: Optional[BaseException] = None
                charge = _StepCharge()
                try:
                    charge = _execute_step(
                        worker_conn,
                        home,
                        run,
                        step,
                        single,
                        budget,
                        connect_factory=factory,
                        fencing_token=fencing_token,
                        on_progress=on_progress,
                    )
                except BaseException as exc:  # noqa: BLE001 - decision lives here
                    error = exc
                ended = time.monotonic()
                ended_at = clock.now()
        finally:
            worker_conn.close()
        return {
            "events": events,
            "error": error,
            "started": started,
            "ended": ended,
            "started_at": started_at,
            "ended_at": ended_at,
            "charge": charge,
        }

    def replay(step: Dict[str, Any], outcome: Dict[str, Any]) -> None:
        nonlocal commit_seq, charge_failure, charge_failed_step
        meta = {
            "scheduled_at": scheduled_at.get(step["id"]),
            "started_at": outcome["started_at"],
            "ended_at": outcome["ended_at"],
            "parallel_group": groups.get(step["id"], 0),
            "commit_seq": commit_seq,
        }
        for event in outcome["events"]:
            payload = dict(event["payload"])
            payload.update({key: value for key, value in meta.items() if value is not None})
            append_step(
                conn, run_id, event["kind"], payload, fencing_token=fencing_token
            )
            commit_seq += 1
        charge = outcome.get("charge") or _StepCharge()
        try:
            if not (
                charge.replayed and _already_charged(conn, run["id"], step["id"])
            ):
                budgets.charge_step(
                conn,
                run,
                step,
                charge.seconds
                if charge.seconds is not None
                else max(outcome["ended"] - outcome["started"], 0.0),
                egress_bytes=charge.egress_bytes,
                seconds_estimated=charge.estimated,
            )
        except Exception as charge_exc:  # noqa: BLE001 - recorded, never raised
            # The parallel path charges on the owning connection, after the step
            # already ran, and nothing between ``commit_ready()`` and
            # ``execute_run`` catches this.  Uncaught, the exact #281 defect
            # survived here: the ledger error escaped ``approve()``, the run
            # stayed "running" with its lease held, and no audit or metric
            # recorded the lost charge.  Record it and let the caller decide -
            # a failed step keeps its own error, a successful step fails the run.
            _record_charge_failure(conn, run, step, charge_exc)
            charge_failure = charge_exc
            if outcome["error"] is None:
                charge_failed_step = True

    def commit_ready() -> None:
        nonlocal commit_pos
        while commit_pos < len(commit_order):
            step = commit_order[commit_pos]
            step_id = step["id"]
            if step_id in skipped:
                # The reason follows the step's own deps, not the policy: a
                # step blocked by a failed dependency and a step that never
                # launched because the run was cancelled are different audit
                # facts even under the same policy.
                blocked = bool(set(step["depends_on"]) & (failed | skipped))
                append_step(
                    conn,
                    run_id,
                    "step.skipped",
                    {
                        "step_id": step_id,
                        "reason": "dependency failed" if blocked else "run cancelled",
                        "fencing_token": fencing_token,
                    },
                    fencing_token=fencing_token,
                )
                commit_pos += 1
                continue
            if step_id in completed:
                commit_pos += 1
                continue
            outcome = outcomes.pop(step_id, None)
            if outcome is None:
                break
            replay(step, outcome)
            if outcome["error"] is not None:
                failed.add(step_id)
                error = outcome["error"]
                if isinstance(error, BudgetExceededError):
                    budgets.record_exceeded(conn, run, error)
                    failure_note[step_id] = "budget_exceeded:{}: {}".format(
                        (error.details or {}).get("dimension", "unknown"), error
                    )
                else:
                    failure_note[step_id] = "{}: {}".format(
                        type(error).__name__, error
                    )
                if isinstance(outcome["error"], UncertainOutcomeError):
                    uncertain[step_id] = outcome["error"]
                checkpoint["failed"] = sorted(failed)
            else:
                completed.add(step_id)
                checkpoint["completed"] = sorted(completed)
            checkpoint["running"] = {
                step["id"]: fencing_token for step in schedule if step["id"] in running_ids
            }
            _update_checkpoint(conn, run_id, checkpoint, fencing_token=fencing_token)
            commit_pos += 1

    def guard(step: Dict[str, Any]) -> Optional[str]:
        """Return the reason that must stop launching new steps, or ``None``."""
        # ``steps`` is the one dimension the predictive budget does not
        # reserve (budgets.LEGACY_RUN_DIMENSIONS skips its run scope), so the
        # guard has to reserve it here.  Counting only committed steps let a
        # whole wave launch over the cap: the second and third step each saw
        # ``len(completed)`` still below the limit and the run then finished
        # "completed" with more steps than the envelope allows.  In-flight
        # steps count against the cap exactly like serial ones.
        #
        # Captured-but-unreplayed outcomes count too.  The done batch removes a
        # finished step from ``running_ids`` and parks its outcome in
        # ``outcomes`` until ``commit_ready`` replays it, and the replay can
        # stall behind an earlier step in commit order that has not finished.
        # In that window the finished step is in neither ``completed`` nor
        # ``running_ids``, so counting only those two launched one more step
        # over the cap.
        #
        # A *failed* step is in none of the three live sets once it is replayed,
        # so a reservation built from them emptied itself under
        # ``failure_policy=continue`` and the next wave launched past the cap
        # (four failing steps spent 4.0 against a cap of 2).  ``launched`` is
        # monotonic on purpose: the cap counts every step that was launched and
        # billed, whatever its outcome.
        if len(launched) >= int(budget["max_steps"]):
            return "max_steps budget exceeded"
        if _elapsed_seconds(run["created_at"]) > int(budget["max_seconds"]):
            return "max_seconds budget exceeded"
        # ``charge_step`` bills a parallel step when its rows replay, so every
        # launch decision in a wave otherwise reads the pre-wave total and the
        # whole wave can pass a cap it is about to break by a multiple (four
        # independent steps under ``max_tool_calls=1`` all launched).  Reserve
        # the worst case of the steps that are already launched and not yet
        # billed.  Only the dimensions ``charge_step`` charges at commit time
        # are reserved: tokens and cost are written by the model gateway while
        # the step runs, so they are already in the ledger and reserving their
        # worst case as well would make a parallel wave stricter than the same
        # steps run serially.
        #
        # An *unknown* tool's figure is a placeholder, not a bound: nothing in
        # the plan says the step will really send ``UNKNOWN_ESTIMATE`` bytes,
        # so charging that guess once per outstanding step made a parallel run
        # stricter than the same steps serially -- a 20-step / 50 ms run at
        # ``max_parallel=4`` aborted with ``budget_exceeded:egress_bytes``
        # while the tool measured zero (#361).  Only priced steps reserve
        # here; an unknown step is still checked against the measured total on
        # the next launch, and its estimate still flags the run for
        # confirmation (``budgets.check`` increments ``budget.unpriced_steps``).
        in_flight: Dict[str, float] = {}
        for item in schedule:
            if item["id"] not in running_ids and item["id"] not in outcomes:
                continue
            estimate = budgets.estimate_step(conn, item)
            if not estimate.get("known"):
                continue
            for dimension in ("tool_calls", "egress_bytes", "seconds"):
                in_flight[dimension] = in_flight.get(dimension, 0.0) + float(
                    estimate.get(dimension, 0.0)
                )
        try:
            budgets.check(conn, run, step, reserved=in_flight)
        except BudgetExceededError as exc:
            budgets.record_exceeded(conn, run, exc)
            dimension = (exc.details or {}).get("dimension", "unknown")
            return "budget_exceeded:{}: {}".format(dimension, exc)
        return None

    failure_reason: Optional[str] = None
    cancel_reason: Optional[str] = None

    with ThreadPoolExecutor(max_workers=max_parallel) as pool:
        while True:
            if keeper is not None:
                keeper.check()
            commit_ready()
            if cancel_reason is None and get_run(conn, run_id)["state"] == "cancelled":
                # Stop launching, but keep draining: a step that is already
                # running still produces its side effects, so its captured
                # ledger events must reach the chain before the run closes as
                # cancelled.  Returning here would drop them.
                cancel_reason = "between steps"
                cancelled.set()
            changed = True
            while changed:
                changed = False
                for step in schedule:
                    step_id = step["id"]
                    if (
                        step_id in completed
                        or step_id in skipped
                        or step_id in outcomes
                        or step_id in running_ids
                    ):
                        continue
                    if set(step["depends_on"]) & (failed | skipped):
                        skipped.add(step_id)
                        # A skipped step must leave ``pending``, otherwise the
                        # drain below reports "dependency not satisfied" and
                        # buries the failure that actually stopped the run.
                        pending.discard(step_id)
                        changed = True
            if cancelled.is_set() or failure_reason is not None:
                for step_id in list(pending):
                    if step_id not in running_ids:
                        skipped.add(step_id)
                        pending.discard(step_id)
            if not pending and not running:
                break
            if (
                failure_reason is None
                and not cancelled.is_set()
                and not charge_failed_step
            ):
                wave_started = False
                width = _launch_width(conn, run, budget, max_parallel)
                while len(running) < width:
                    ready = [
                        step
                        for step in schedule
                        if step["id"] in pending
                        and set(step["depends_on"]).issubset(completed)
                    ]
                    if not ready:
                        break
                    step = ready[0]
                    # The same between-steps check the serial path runs, and
                    # for the same reason: a plan approved before safe mode
                    # (or a freeze) was entered must not execute it.  It runs
                    # before ``pool.submit``, so a denied step never reaches a
                    # worker and cannot leave its side effect behind.  Only a
                    # file-backed database parallelises, so ``db_file`` (and
                    # therefore a live ``conn``) is always present here.
                    denial = _freeze_denial(conn, step)
                    if denial is not None:
                        append_step(
                            conn,
                            run_id,
                            "cancelled",
                            {"reason": denial},
                            fencing_token=fencing_token,
                        )
                        failure_reason = denial
                        cancelled.set()
                        break
                    reason = guard(step)
                    if reason is not None:
                        failure_reason = reason
                        cancelled.set()
                        break
                    if not wave_started:
                        wave += 1
                        wave_started = True
                    pending.discard(step["id"])
                    launched.add(step["id"])
                    scheduled_at[step["id"]] = clock.now()
                    groups[step["id"]] = wave
                    running_ids.add(step["id"])
                    checkpoint["running"] = {
                        item["id"]: fencing_token
                        for item in schedule
                        if item["id"] in running_ids
                    }
                    _update_checkpoint(
                        conn, run_id, checkpoint, fencing_token=fencing_token
                    )
                    future = pool.submit(worker, step)
                    running[future] = step
            commit_ready()
            if not running:
                if charge_failed_step:
                    # Nothing is in flight, so the run can close now: the final
                    # decision below turns the recorded charge failure into the
                    # run's error.  Steps still pending were never launched, and
                    # calling their absence "run cancelled" would mislabel it.
                    break
                if failure_reason is not None:
                    # The guard stopped the last launch (for example a
                    # ``max_steps`` trip with nothing in flight).  ``pending``
                    # still holds the step that was never launched, but its
                    # dependency is fine: reporting "dependency not satisfied"
                    # here would bury the budget failure that stopped the run.
                    break
                if pending:
                    blocked = next(
                        step["id"] for step in commit_order if step["id"] in pending
                    )
                    missing = [
                        dep
                        for dep in depends_on[blocked]
                        if dep not in completed
                    ]
                    detail = (
                        "dependency failed"
                        if set(missing) & (failed | skipped)
                        else "dependency not satisfied"
                    )
                    return _fail_run(
                        conn,
                        run_id,
                        "{} for {}".format(detail, blocked),
                        completed=completed,
                        failed=failed or None,
                        fencing_token=fencing_token,
                    )
                break
            done, _ = wait(
                list(running), timeout=0.05, return_when=FIRST_COMPLETED
            )
            for future in done:
                step = running.pop(future)
                running_ids.discard(step["id"])
                try:
                    outcome = future.result()
                except BaseException as exc:  # noqa: BLE001 - surfaced below
                    outcome = {
                        "events": [],
                        "error": exc,
                        "started": time.monotonic(),
                        "ended": time.monotonic(),
                        "started_at": clock.now(),
                        "ended_at": clock.now(),
                    }
                if isinstance(outcome["error"], LeaseLostError):
                    # Another owner holds the run: do not touch its ledger.
                    raise outcome["error"]
                outcomes[step["id"]] = outcome
                if outcome["error"] is not None:
                    failed.add(step["id"])
                    if failure_policy == "fail_fast":
                        cancelled.set()
            commit_ready()

    commit_ready()
    if uncertain:
        step_id = sorted(uncertain)[0]
        uncertain_exc = uncertain[step_id]
        _fail_run(
            conn,
            run_id,
            failure_note.get(step_id, "uncertain outcome"),
            completed=completed,
            failed=failed,
            fencing_token=fencing_token,
        )
        raise uncertain_exc
    if charge_failed_step and not failed and failure_reason is None:
        # A successful step's ledger write failed.  The serial path fails the run
        # right there; here the charge replays on the owning connection after the
        # step finished, so the run is failed once the drain is done - terminal,
        # with the stable code and the lease released.  A step that failed on its
        # own keeps its error: the charge failure never replaces it.
        assert charge_failure is not None  # implied by charge_failed_step
        return _fail_run(
            conn,
            run_id,
            _charge_failure_text(charge_failure),
            completed=completed,
            fencing_token=fencing_token,
        )
    if failure_reason is not None:
        return _fail_run(
            conn,
            run_id,
            failure_reason,
            completed=completed,
            failed=failed,
            fencing_token=fencing_token,
        )
    if failed:
        step_id = sorted(failed)[0]
        error = failure_note.get(step_id, "step failed: {}".format(step_id))
        if cancelled.is_set() and failure_policy == "fail_fast":
            error = "{} (fail_fast: {} step(s) not started)".format(
                error, len(skipped)
            )
        return _fail_run(
            conn,
            run_id,
            error,
            completed=completed,
            failed=failed,
            fencing_token=fencing_token,
            home=home,
        )
    if cancel_reason is not None:
        # The run stops here, so nothing is in flight any more: clear the
        # checkpoint's ``running`` map instead of leaving the launch-time copy
        # behind, and record what did complete before the cancel was observed.
        _update_checkpoint(
            conn,
            run_id,
            {"completed": sorted(completed), "running": {}},
            fencing_token=fencing_token,
        )
        append_step(
            conn,
            run_id,
            "cancelled",
            {"reason": cancel_reason},
            fencing_token=fencing_token,
        )
        _release_lease(conn, run_id, fencing_token)
        return get_run(conn, run_id)
    if len(completed) > int(budget["max_steps"]):
        # Defensive re-check before the run is closed as completed: a resumed
        # checkpoint can already carry more completed steps than the current
        # envelope allows, and calling that "completed" would hide it.
        return _fail_run(
            conn,
            run_id,
            "max_steps budget exceeded",
            completed=completed,
            failed=failed,
            fencing_token=fencing_token,
        )
    return None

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


def _measured_egress(data: Any) -> Optional[float]:
    """The byte count a tool reported for itself, or ``None`` if it did not.

    ``data["bytes_out"]`` is the only channel a tool has into the egress
    dimension (#279). Anything that is not a finite, non-negative number is
    treated as "not reported" so the ledger falls back to the worst-case table
    instead of trusting a malformed figure. ``math.isfinite`` is part of that
    guard: ``inf`` would pass ``>= 0`` and then fail the charge with a
    validation error instead of falling back (#294).
    """
    if not isinstance(data, dict):
        return None
    value = data.get("bytes_out")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    amount = float(value)
    if not math.isfinite(amount) or amount < 0:
        return None
    return amount


def _traced_step(fn):
    """Keep step-span plumbing out of the large execution function."""

    @functools.wraps(fn)
    def wrapper(conn, home, run, step, single, *args, **kwargs):
        with otel.step_scope(conn, run, step, single):
            return fn(conn, home, run, step, single, *args, **kwargs)

    return wrapper


@_traced_step
def _execute_step(
    conn: sqlite3.Connection,
    home: Path,
    run: Dict[str, Any],
    step: Dict[str, Any],
    single: bool,
    budget: Dict[str, Any],
    connect_factory: Optional[Callable[[], sqlite3.Connection]] = None,
    fencing_token: Optional[int] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> _StepCharge:
    """Run one step and return what it measured, so the caller charges it once.

    The charge carries the egress the tool reported, the wall clock of the
    attempt that did the work, and whether that duration is an estimate (#280).
    """
    correlation = otel.step_correlation()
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
        replayed = json_load(existing["result"]) if existing["result"] else {}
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
                "data": replayed,
                "idempotent_hit": True,
                **correlation,
            },
            fencing_token=fencing_token,
        )
        measured: Optional[float] = None
        if isinstance(replayed, dict):
            stored = replayed.get("duration_seconds")
            if stored is not None:
                try:
                    measured = max(float(stored), 0.0)
                except (TypeError, ValueError):
                    measured = None
        # A done row without a measured duration is booked as an estimate: a
        # silent 0 would make a real step look free (#280).
        return _StepCharge(
            egress_bytes=_measured_egress(
                (replayed or {}).get("data") if isinstance(replayed, dict) else None
            ),
            seconds=measured,
            estimated=measured is None,
            replayed=True,
        )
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
        sandbox_record: Optional[Dict[str, Any]] = None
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
        ctx = ToolContext(
            conn=conn,
            home=Path(home),
            run_id=run["id"],
            idempotency_key=step_key,
            on_progress=on_progress,
        )
        timeout = float(
            step.get("timeout_seconds")
            or get_setting(conn, "runtime.step_timeout_seconds", "60")
            or 60
        )
        # True when the cap, not the step's own timeout, is what bounds this
        # attempt: that distinction decides whether a timer kill is a budget
        # decision (recorded) or a plain timeout (unchanged).
        capped_by_budget = False
        if deadline is not None:
            # Each attempt (and each retry) gets the time still left, so retries
            # cannot spend a fresh allowance past the same cap.
            remaining = max(deadline - time.monotonic(), 0.1)
            if remaining <= timeout:
                timeout = remaining
                capped_by_budget = True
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
        attempt_started = time.monotonic()
        try:
            with lease:
                result = None
                try:
                    with otel.span(
                        conn,
                        "tool",
                        attributes={"tool.name": step["tool"]},
                    ):
                        if spec.isolated:
                            isolated = _run_isolated(
                                conn,
                                Path(home),
                                run["id"],
                                step,
                                max(timeout, 0.1),
                                allow_network=spec.network,
                                profile=spec.sandbox_profile,
                                on_progress=on_progress,
                            )
                            if isolated is not None:
                                result = isolated.result
                                sandbox_record = isolated.record
                        if result is None:
                            result = _run_with_timeout(
                                spec.handler, ctx, step["args"], max(timeout, 0.1)
                            )
                except _TimerFired as exc:
                    if not capped_by_budget:
                        # The step's own timeout fired: keep the documented
                        # plain-timeout shape and the existing retry policy.
                        raise TimeoutError(str(exc))
                    elapsed = time.monotonic() - attempt_started
                    raise BudgetExceededError(
                        "budget exceeded: seconds cap stopped step {} after "
                        "{:.3f}s (allowance {:.3f}s)".format(
                            step["id"], elapsed, float(allowance or 0.0)
                        ),
                        details={
                            "dimension": "seconds",
                            "scope": "in-step",
                            "step": step["id"],
                            "tool": step["tool"],
                            "allowance": round(float(allowance or 0.0), 6),
                            "elapsed": round(elapsed, 6),
                        },
                    ) from exc
        except Exception as exc:  # noqa: BLE001 - recorded per attempt
            last_error = exc
            budget_kill = isinstance(exc, BudgetExceededError)
            error_class = (
                breakers.NON_RETRYABLE if budget_kill else breakers.classify(exc)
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
                    "error_class": error_class,
                },
                fencing_token=fencing_token,
            )
            obs.incr(conn, "steps.failed")
            if budget_kill:
                # A budget decision is not a transient fault: another attempt
                # cannot restore the allowance, and it must not count toward the
                # breaker. The caller records the event and fails the run.
                raise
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

        measured_seconds = max(time.monotonic() - attempt_started, 0.0)
        payload = {
            "step_id": step["id"],
            "tool": step["tool"],
            "attempt": attempt,
            "summary": result.summary,
            # Canonical, fenced evidence of how long the step really took.
            # A resume that hits this done row charges this figure instead of
            # the ~0 s it spends reading it (#280).
            "duration_seconds": round(measured_seconds, 6),
            "undo": result.undo,
            "compensate": result.compensate or step.get("compensate"),
            "irreversible": result.irreversible or bool(step.get("irreversible")),
            "no_op": bool(result.no_op),
            "data": result.data,
        }
        if result.progress is not None:
            payload["progress"] = result.progress
        # #355: keep the joined taint and the entities it came from on the
        # executed step itself, so `dt run show` can print the chain.
        step_taint, step_sources, step_missing = taint_store.effective(
            conn, run.get("taint"), taint_store.references(step)
        )
        payload["effective_taint"] = step_taint
        payload["taint_sources"] = taint_store.source_ids(step_sources)
        if step_missing:
            payload["taint_missing"] = step_missing
        if step_sources or step_missing or step_taint != taint_store.TRUSTED:
            payload["taint_chain"] = _taint_chain(step_sources)
        # #53 S2: the final successful execution records its result once, after
        # any failed or retried attempt, before the step is marked done.  A
        # write failure is fatal so the step cannot run as trusted.
        if spec.returns_untrusted:
            entity_type = taint_store.RESULT_ENTITY_TYPES.get(step["tool"])
            if entity_type is None:
                raise RuntimeError(
                    "tool {} returns untrusted without a result entity type".format(
                        step["tool"]
                    )
                )
            try:
                taint_store.record(
                    conn,
                    entity_type,
                    step_key,
                    taint_store.UNTRUSTED,
                    source_event_id=step_key,
                )
                conn.commit()
            except sqlite3.Error as exc:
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
                    },
                    fencing_token=fencing_token,
                )
                obs.incr(conn, "steps.failed")
                raise
            payload["result_id"] = step_key
        final_untrusted = step_taint == taint_store.UNTRUSTED or bool(step_missing)
        obs.incr(
            conn,
            "taint.steps.untrusted" if final_untrusted else "taint.steps.trusted",
        )
        if final_untrusted and (step_sources or step_missing):
            obs.audit(
                conn,
                "taint.propagated",
                actor="agent",
                target=step_key,
                detail={
                    "tool": step["tool"],
                    "effective_taint": taint_store.UNTRUSTED,
                    "sources": [
                        _redact_text(entry) or ""
                        for entry in taint_store.source_ids(step_sources)
                    ],
                    "missing": len(step_missing),
                },
            )
        if sandbox_record is not None:
            # Only a step that really ran through a plan carries the block.
            payload["effective_sandbox"] = sandbox_record
        # Record the adapter response before the step is declared executed, so
        # replay reads evidence instead of repeating a cross-boundary call.
        # Losing that evidence must not abort the step: the marker travels with
        # the executed row and replay reports a missing recording for it.
        recording_error = recordings.record_step(
            conn,
            run["id"],
            step["id"],
            step["tool"],
            spec.risk,
            step.get("args") or {},
            result.data,
        )
        if recording_error is not None:
            payload["recording_error"] = recording_error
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
        executed_payload = dict(payload)
        if correlation:
            executed_payload.update(correlation)
        append_step(
            conn,
            run["id"],
            "executed" if single else "step.succeeded",
            executed_payload,
            fencing_token=fencing_token,
        )
        obs.incr(conn, "steps.succeeded")
        breakers.record_success(conn, breaker_key, owner=probe_owner)
        return _StepCharge(
            egress_bytes=_measured_egress(result.data),
            seconds=measured_seconds,
        )
    if last_error:
        raise last_error
    return _StepCharge()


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


def resume_run(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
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
    execute_run(conn, home, run_id, session_id=session_id)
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


# A refused external compensation is retryable: the human who approves it is
# the retry.  A missing recipe is not: the ledger must not be replayed each
# time an operator runs the command.
COMPENSATION_TERMINAL = (
    "compensation.succeeded",
    "compensation.not_compensable",
)
# Recipe kinds that reach outside the local machine.  A compensation that
# performs one is itself an external action, so the automatic path never runs
# it and the manual path needs the caller's explicit ``allow_external``.
EXTERNAL_COMPENSATION_PREFIXES = ("connector.", "mcp.")
# A recipe is an action of its own: the policy/taint gate runs on it, not only
# on the step that carried it (#380).  Unknown kinds are gated at the highest
# local tier so a new recipe kind cannot slip through as ``allow``.
RECIPE_RISK = {
    "file.write": "write",
    "calendar.restore": "write",
    "row.delete": "write",
    "row.update": "write",
    "facts.delete": "write",
}
# Reasons that need the caller's ``allow_recipe`` consent.  ``policy_denied``
# is absent on purpose: a denied tier cannot be approved away.
RECIPE_CONSENT_REASONS = ("policy_asks", "untrusted_run", "outside_step")


def _recipe_hash(recipe: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical(recipe).encode("utf-8")).hexdigest()


def _external_compensation(recipe: Dict[str, Any]) -> bool:
    kind = str(recipe.get("kind") or "")
    return kind.startswith(EXTERNAL_COMPENSATION_PREFIXES)


def _recipe_risk(recipe: Dict[str, Any]) -> str:
    kind = str(recipe.get("kind") or "")
    if kind.startswith(EXTERNAL_COMPENSATION_PREFIXES):
        return "external"
    return RECIPE_RISK.get(kind, "destructive")


def _normalise_recipe_path(value: Any) -> str:
    """The one spelling of a path that both the gate and the write use.

    POSIX treats ``notes/a.md``, ``./notes/a.md``, ``notes//a.md`` and
    ``notes/a.md/`` as one file, so those spellings are normalised before the
    comparator decides a recipe targets the step's own path - and the same
    value is what ``apply_undo`` executes (#380/F1).  Nothing else is
    rewritten: a backslash is a character in a file name on POSIX, and a
    leading or trailing space is part of the name, so those spellings name a
    different file and must be refused rather than equated.  An absolute path
    stays absolute and therefore never equals the relative path a handler
    records: a false mismatch only asks for consent.
    """
    text = str(value or "")
    return posixpath.normpath(text) if text else ""


def _recipe_effective_fields(recipe: Dict[str, Any]) -> Dict[str, Any]:
    """The ``{field: previous}`` mapping a ``row.update`` recipe restores.

    Handlers record either ``fields`` (a multi-column update) or ``field`` with
    ``previous`` (a single one); ``apply_undo`` treats both the same way.
    """
    fields = recipe.get("fields")
    if isinstance(fields, dict):
        return {str(key): value for key, value in fields.items()}
    field = recipe.get("field")
    if field:
        return {str(field): recipe.get("previous")}
    return {}


def _recipe_matches_step_undo(
    payload: Dict[str, Any], recipe: Dict[str, Any]
) -> bool:
    """True when the recipe reverses exactly what the step recorded it produced.

    The tool's own ``undo`` recipe is written by the handler that did the
    effect; a plan-supplied ``compensate`` is untrusted input.  A recipe that
    names a different path, row or fact acts on something this step did not
    produce and must not run without the operator's explicit consent.  Target
    equality is not enough: a recipe that rewrites the step's own file with
    different content (or a row with different fields) is a different action
    wearing the same target (#380/B1).
    """
    own = payload.get("undo")
    if not isinstance(own, dict) or own.get("kind") != recipe.get("kind"):
        return False
    kind = str(recipe.get("kind"))
    if kind == "calendar.restore":
        return recipe == own
    if recipe.get("expected") != own.get("expected"):
        return False
    if kind == "file.write":
        if _normalise_recipe_path(recipe.get("path")) != _normalise_recipe_path(
            own.get("path")
        ):
            return False
        return recipe.get("previous") == own.get("previous")
    if kind in ("row.delete", "row.update"):
        if str(recipe.get("table") or "") != str(own.get("table") or ""):
            return False
        if str(recipe.get("id") or "") != str(own.get("id") or ""):
            return False
        if kind == "row.update":
            return _recipe_effective_fields(recipe) == _recipe_effective_fields(own)
        return True
    if kind == "facts.delete":
        ids = {str(item) for item in (recipe.get("ids") or [])}
        own_ids = {str(item) for item in (own.get("ids") or [])}
        return bool(ids) and ids <= own_ids
    return False


def _executable_recipe(recipe: Dict[str, Any]) -> Dict[str, Any]:
    """The recipe with the path the gate approved, for execution (#380/F1).

    A plan recipe is admitted as this step's own undo only after both paths are
    normalised, so the write has to run on that same canonical value.  Running
    the raw string instead left the admitted path and the written path as two
    values: ``notes/a.md/`` was admitted as ``notes/a.md`` and then handed to
    the executor still spelled with the slash, and a backslash spelling could
    be admitted for a file the step never named.  The ledger keeps the hash of
    the plan's recipe, so the audit entry can still be recomputed from the plan.
    """
    if recipe.get("kind") != "file.write":
        return recipe
    return dict(recipe, path=_normalise_recipe_path(recipe.get("path")))


def _recipe_gate(
    conn: sqlite3.Connection,
    run: Dict[str, Any],
    payload: Dict[str, Any],
    recipe: Dict[str, Any],
) -> Optional[str]:
    """Why this recipe needs a human's consent, or None when it may run.

    An external recipe is already gated by ``allow_external`` above, which is
    the same explicit human consent; only a policy ``deny`` applies on top.
    """
    external = _external_compensation(recipe)
    decision = policy.decide(conn, _recipe_risk(recipe))
    if decision == "deny":
        return "policy_denied"
    if external:
        return None
    if decision == "ask":
        return "policy_asks"
    if (run.get("taint") or "trusted") == "untrusted":
        return "untrusted_run"
    if not _recipe_matches_step_undo(payload, recipe):
        return "outside_step"
    return None


def _compensation_control_denial(conn: sqlite3.Connection) -> Optional[str]:
    """Why the incident switch forbids a reverse write now, or None.

    Compensation deletes files, rows and facts.  Safe mode and the freeze are
    the switches an operator reaches for when they stop trusting a run, so both
    are asked *before* ``apply_undo`` in the compensation and the undo path
    (#380/B5).  ``--allow-recipe`` consents to a recipe; it cannot consent away
    a switch that was turned on afterwards.  Both reads fail closed.
    """
    if controls.safe_mode_enabled(conn):
        return "safe mode"
    if controls.frozen(conn, "all"):
        return "a freeze"
    return None


def _record_compensation(
    conn: sqlite3.Connection,
    run_id: str,
    step_id: str,
    status: str,
    recipe_hash: str,
    result: Any = None,
) -> None:
    """Keep the small index table in step with the ledger.

    The ledger is the evidence; this table is the resume read path.  Both are
    written, and a row that cannot be written must not lose the ledger entry,
    so the failure is recorded as a metric instead of aborting the run.
    """
    now = utc_now()
    try:
        conn.execute(
            """
            INSERT INTO compensations(id, run_id, step_id, status, recipe_hash, result, created_at, updated_at)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id, step_id) DO UPDATE SET
                status = excluded.status,
                result = excluded.result,
                updated_at = excluded.updated_at
            """,
            (
                "comp-" + uuid4().hex[:24],
                run_id,
                step_id,
                status,
                recipe_hash,
                canonical(result),
                now,
                now,
            ),
        )
        conn.commit()
    except sqlite3.OperationalError:
        obs.incr(conn, "compensation.index_failed")


def _compensation_targets(conn: sqlite3.Connection, run_id: str) -> List[Dict[str, Any]]:
    """Executed steps in reverse completion order, with their recipes.

    A step that already has a terminal compensation event is skipped, so a
    re-run resumes instead of applying the same recipe twice.
    """
    events = get_steps(conn, run_id)
    terminal = set()
    for event in events:
        if event["kind"] in COMPENSATION_TERMINAL:
            step_id = (event["payload"] or {}).get("step_id")
            if step_id:
                terminal.add(step_id)
    targets = []
    for event in events:
        if event["kind"] not in ("executed", "step.succeeded"):
            continue
        payload = event["payload"] or {}
        if payload.get("idempotent_hit") or payload.get("no_op"):
            continue
        step_id = payload.get("step_id") or event["id"]
        if step_id in terminal:
            continue
        targets.append({"step_id": step_id, "payload": payload})
    targets.reverse()
    return targets


def _compensation_skips(payload: Dict[str, Any], recipe: Optional[Dict[str, Any]]) -> Optional[str]:
    """Why this step needs no compensation, or None when it needs one."""
    if payload.get("irreversible"):
        return "irreversible"
    if recipe is not None:
        return None
    tool_name = payload.get("tool")
    if tool_name:
        try:
            spec = get_tool(tool_name)
        except KeyError:
            return None
        if spec.risk == "read":
            return "read_only"
    return None


def _set_compensation_failed(conn: sqlite3.Connection, run_id: str, error: str) -> Dict[str, Any]:
    _update_state(conn, run_id, "compensation_failed", error=error)
    obs.incr(conn, "runs.compensation_failed")
    obs.audit(
        conn,
        "compensation.failed",
        actor="agent",
        target=run_id,
        detail={"error": error},
        trace_id=(get_run(conn, run_id).get("trace_id")),
    )
    return get_run(conn, run_id)


def compensate_run(
    conn: sqlite3.Connection,
    home: Path,
    run_id: str,
    allow_external: bool = False,
    allow_recipe: bool = False,
    actor: str = "user",
    automatic: bool = False,
) -> Dict[str, Any]:
    """Compensate the succeeded steps of a failed run, newest first.

    ``automatic`` is the in-failure path: it may never perform an external
    compensation, because nobody is there to approve it.  A manual call is the
    human gate, and ``allow_external`` records that consent in the ledger.

    A recipe is a separate action from the step that carried it (#380): it is
    decided by the same policy/taint gate, and a recipe that targets something
    the step did not produce needs ``allow_recipe``.  ``allow_recipe`` cannot
    override a policy ``deny``.
    """
    run = get_run(conn, run_id)
    if run["state"] == "completed":
        raise ValueError(
            "run {} completed; use `dt undo {}` to roll it back".format(run_id, run_id)
        )
    if run["state"] not in ("failed", "compensated", "compensation_failed"):
        raise ValueError("run {} is {}, cannot compensate".format(run_id, run["state"]))
    verified, errors = verify_run(conn, run_id)
    if not verified:
        raise ValueError(
            "run {} ledger failed verification; refusing to compensate before "
            "any external call: {}".format(run_id, "; ".join(errors[:3]) or "unknown error")
        )

    targets = _compensation_targets(conn, run_id)
    if not targets:
        # Nothing left to compensate.  A run whose completed steps were all
        # compensated before a crash is compensated now; a run that failed
        # before any step ran stays failed - it has nothing to roll back, and
        # calling it compensated would hide the failure.
        executed = [
            event
            for event in get_steps(conn, run_id)
            if event["kind"] in ("executed", "step.succeeded")
            and not (event["payload"] or {}).get("no_op")
        ]
        if run["state"] == "failed" and executed:
            _update_state(conn, run_id, "compensated")
            append_step(conn, run_id, "run.compensated", {"steps": [], "skipped": []})
            obs.incr(conn, "runs.compensated")
        return get_run(conn, run_id)

    def _event_key(event: Dict[str, Any]) -> tuple:
        payload = event["payload"] or {}
        return (event["kind"], payload.get("step_id"), payload.get("reason"))

    seen_events = {
        _event_key(event)
        for event in get_steps(conn, run_id)
        if str(event["kind"]).startswith("compensation.")
    }

    def record(kind: str, payload: Dict[str, Any], status: Optional[str] = None, recipe_hash: str = "") -> None:
        # The reason is part of the key: a second attempt that is refused for a
        # different reason must be written, or a prior denial would swallow the
        # controls or policy denial and leave the ledger's last word on an
        # ``approved`` for a reverse write that never ran (#380/F2).
        key = (kind, payload.get("step_id"), payload.get("reason"))
        if key in seen_events:
            return
        append_step(conn, run_id, kind, payload)
        seen_events.add(key)
        if status is not None:
            _record_compensation(
                conn, run_id, payload.get("step_id") or "", status, recipe_hash, payload
            )

    applicable = []
    skipped = []
    refused = []
    for target in targets:
        step_id = target["step_id"]
        payload = target["payload"]
        recipe = payload.get("compensate") or payload.get("undo")
        reason = _compensation_skips(payload, recipe)
        if reason is not None:
            skipped.append({"step_id": step_id, "reason": reason})
            record("compensation.skipped", {"step_id": step_id, "reason": reason}, "skipped", "")
            continue
        if recipe is None:
            refused.append({"step_id": step_id, "reason": "not_compensable"})
            record(
                "compensation.not_compensable",
                {"step_id": step_id, "reason": "no compensate or undo recipe"},
                "not_compensable",
                "",
            )
            continue
        external = _external_compensation(recipe)
        if external and not allow_external:
            refused.append({"step_id": step_id, "reason": "external_requires_approval"})
            record(
                "compensation.denied",
                {
                    "step_id": step_id,
                    "reason": "external_requires_approval",
                    "recipe_kind": recipe.get("kind"),
                },
                "denied",
                _recipe_hash(recipe),
            )
            continue
        gate = _recipe_gate(conn, run, payload, recipe)
        if gate == "policy_denied":
            # A denied tier is not approvable: ``--allow-recipe`` is consent,
            # not a policy override.
            refused.append({"step_id": step_id, "reason": gate})
            record(
                "compensation.denied",
                {
                    "step_id": step_id,
                    "reason": gate,
                    "recipe_kind": recipe.get("kind"),
                },
                "denied",
                _recipe_hash(recipe),
            )
            continue
        if gate and not allow_recipe:
            refused.append({"step_id": step_id, "reason": gate})
            record(
                "compensation.denied",
                {
                    "step_id": step_id,
                    "reason": gate,
                    "recipe_kind": recipe.get("kind"),
                },
                "denied",
                _recipe_hash(recipe),
            )
            continue
        if external or gate:
            # The consent is recorded only once the gate admitted the recipe
            # (#380/B2).  The previous order wrote ``compensation.approved``
            # before evaluating policy, and a later ``denied`` for the same
            # step was deduped away - leaving the ledger's last word as
            # "approved" about an action the policy had just refused.
            consent_reason = gate or "allow_external"
            append_step(
                conn,
                run_id,
                "compensation.approved",
                {
                    "step_id": step_id,
                    "actor": actor,
                    "recipe_kind": recipe.get("kind"),
                    "reason": consent_reason,
                },
            )
            obs.audit(
                conn,
                "compensation.approved",
                actor=actor,
                target=run_id,
                detail={
                    "step_id": step_id,
                    "recipe_kind": recipe.get("kind"),
                    "reason": consent_reason,
                },
            )
        applicable.append((step_id, recipe))

    if refused:
        reasons = sorted({item["reason"] for item in refused})
        if reasons == ["external_requires_approval"]:
            error = (
                "run {} needs an external compensation for step(s) {}; review it, "
                "then run `dt compensate {} --allow-external`".format(
                    run_id, ", ".join(item["step_id"] for item in refused), run_id
                )
            )
        elif reasons == ["not_compensable"]:
            error = (
                "compensation.not_compensable: step(s) {} have no compensate or undo "
                "recipe; human action required".format(
                    ", ".join(item["step_id"] for item in refused)
                )
            )
        elif "policy_denied" in reasons:
            error = (
                "compensation.policy_denied: policy denies the recipe for step(s) {}; "
                "approval cannot override a deny".format(
                    ", ".join(
                        item["step_id"]
                        for item in refused
                        if item["reason"] == "policy_denied"
                    )
                )
            )
        else:
            error = (
                "compensation.denied: step(s) {} need explicit approval ({}); review "
                "the recipe, then run `dt compensate {} --allow-external` for an "
                "external recipe or `--allow-recipe` for the rest".format(
                    ", ".join(item["step_id"] for item in refused),
                    ", ".join(reasons),
                    run_id,
                )
            )
        return _set_compensation_failed(conn, run_id, error)

    if not applicable:
        # Every completed step needed no compensation (read-only or
        # irreversible): the run's local state did not change, so it stays
        # failed instead of claiming a rollback that never happened.
        return get_run(conn, run_id)

    control = _compensation_control_denial(conn)
    if control is not None:
        # The incident switch was turned on after the steps ran: refuse every
        # reverse write, name the switch, and leave the run retryable.  The
        # denial is not terminal, so releasing the switch and running
        # `dt compensate` again picks the same steps up.
        for step_id, recipe in applicable:
            record(
                "compensation.denied",
                {
                    "step_id": step_id,
                    "reason": "controls",
                    "denied_by": control,
                    "recipe_kind": recipe.get("kind"),
                },
                "denied",
                _recipe_hash(recipe),
            )
        return _set_compensation_failed(
            conn,
            run_id,
            "compensation.denied: {} blocks compensation (#380/B5); release the "
            "incident switch and run `dt compensate {}` again".format(
                control, run_id
            ),
        )

    ctx = ToolContext(conn=conn, home=Path(home), run_id=run_id)
    compensated = []
    for step_id, recipe in applicable:
        recipe_hash = _recipe_hash(recipe)
        undo = _executable_recipe(recipe)
        append_step(
            conn,
            run_id,
            "compensation.started",
            {"step_id": step_id, "recipe_hash": recipe_hash},
        )
        obs.incr(conn, "compensation.started")
        try:
            summary = apply_undo(ctx, undo)
        except Exception as exc:  # noqa: BLE001 - record and stop, never mask
            payload = {
                "step_id": step_id,
                "error": str(exc),
                "error_type": type(exc).__name__,
                "recipe_hash": recipe_hash,
            }
            append_step(conn, run_id, "compensation.failed", payload)
            _record_compensation(conn, run_id, step_id, "failed", recipe_hash, payload)
            obs.incr(conn, "compensation.failed")
            return _set_compensation_failed(
                conn,
                run_id,
                "compensation.failed: step {}: {}".format(step_id, exc),
            )
        payload = {"step_id": step_id, "summary": summary, "recipe_hash": recipe_hash}
        append_step(conn, run_id, "compensation.succeeded", payload)
        _record_compensation(conn, run_id, step_id, "succeeded", recipe_hash, payload)
        obs.incr(conn, "compensation.succeeded")
        compensated.append(step_id)

    _update_state(conn, run_id, "compensated")
    append_step(
        conn,
        run_id,
        "run.compensated",
        {
            "steps": compensated,
            "skipped": skipped,
            "external_approved": bool(applicable) and allow_external,
            "automatic": automatic,
        },
    )
    obs.incr(conn, "runs.compensated")
    obs.audit(
        conn,
        "run.compensated",
        actor=actor if not automatic else "agent",
        target=run_id,
        detail={"steps": compensated, "skipped": skipped},
        trace_id=run.get("trace_id"),
    )
    return get_run(conn, run_id)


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

    control = _compensation_control_denial(conn)
    if control is not None:
        raise ValueError(
            "{} blocks undo of run {} (#380/B5); release the incident switch "
            "and retry".format(control, run_id)
        )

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


def _charge_failure_text(exc: BaseException) -> str:
    """Run error text for a failed ledger write: stable code, then the cause."""
    return "{}: {}: {}".format(
        BudgetChargeFailedError.code, type(exc).__name__, exc
    )


def _record_charge_failure(
    conn: sqlite3.Connection,
    run: Dict[str, Any],
    step: Dict[str, Any],
    exc: BaseException,
) -> None:
    """Record a ledger write failure without letting the record replace it.

    The audit row and the metric are the only record of a charge that could not
    be booked.  Each write is guarded on its own: the same broken database that
    refused the charge (a full disk, a locked file) must not turn the record
    into a second exception that hides the step's real outcome.
    """
    run_id = str(run.get("id") or "")
    detail = {
        "step_id": str(step.get("id") or ""),
        "error": type(exc).__name__,
    }
    writes = (
        lambda: obs.audit(
            conn,
            "budget.charge_failed",
            actor="agent",
            target=run_id,
            detail=detail,
            trace_id=run.get("trace_id"),
        ),
        lambda: obs.incr(conn, "budget.charge_failed"),
    )
    try:
        # A failed ``record_usage`` can leave an open transaction behind; clearing
        # it keeps the record writes from failing on a transaction that was never
        # committed.
        conn.rollback()
    except Exception:  # noqa: BLE001 - the step's outcome outranks the record
        pass
    for write in writes:
        try:
            write()
        except Exception:  # noqa: BLE001 - the step's outcome outranks the record
            pass


def _fail_run(
    conn: sqlite3.Connection,
    run_id: str,
    error: str,
    completed: Optional[set] = None,
    failed: Optional[set] = None,
    fencing_token: Optional[int] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    run = get_run(conn, run_id)
    if completed is not None or failed:
        prior = run.get("checkpoint") or {}
        checkpoint: Dict[str, Any] = {"running": {}}
        if completed is not None:
            checkpoint["completed"] = sorted(completed)
        # A segment that stops without a failure of its own (the guard refused
        # the next launch because the cap was already spent) must not erase the
        # failed steps an earlier segment recorded: ``resume_run`` re-queues
        # everything that is not ``completed``, and a launch set seeded from a
        # checkpoint that lost ``failed`` hands the run a fresh cap again.
        merged_failed = set(prior.get("failed") or [])
        if failed:
            merged_failed |= set(failed)
        if merged_failed:
            checkpoint["failed"] = sorted(merged_failed)
        _update_checkpoint(
            conn,
            run_id,
            checkpoint,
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
    # Saga compensation (#59): a failed plan that can be compensated rolls its
    # completed steps back now, before anyone resumes or inspects a half-done
    # state.  The call is only made where the caller has the home dir the
    # recipes need; a failure to compensate is recorded, never re-raised over
    # the failure that caused it.
    if home is not None and (run.get("on_failure") or "stop") == "compensate":
        try:
            return compensate_run(
                conn, Path(home), run_id, actor="agent", automatic=True
            )
        except Exception as exc:  # noqa: BLE001 - keep the original failure visible
            return _set_compensation_failed(
                conn,
                run_id,
                "compensation.dispatch_failed: {}: {}".format(type(exc).__name__, exc),
            )
    return get_run(conn, run_id)


def _elapsed_seconds(created_at: str) -> float:
    try:
        delta = datetime.now(timezone.utc) - datetime.fromisoformat(created_at)
        return max(delta.total_seconds(), 0.0)
    except (TypeError, ValueError):
        return 0.0


def _compact(args: Dict[str, Any]) -> str:
    return " ".join("{}={}".format(key, args[key]) for key in sorted(args))

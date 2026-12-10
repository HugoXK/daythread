"""Replay: read a run back from the ledger, or dry-run it in a throwaway world.

This is the inspect slice of #56 (T07.2) plus the dry-run slice (T07.3). A
replay must answer "what did this run do, in what order, with which inputs and
recorded outputs" from the ledger alone: :func:`inspect_run` executes nothing
and writes nothing.

:func:`dry_run` re-executes the run's *local-only* steps in a fresh home and a
fresh database, reads every cross-boundary step from its recording instead of
calling it, and reports the side-effect diff (files, rows, outbound attempts).
The source run and its database are never touched and no socket is opened. A
model-mediated step (``brief.generate``) is a recorded boundary like a connector
call: its brief is read back from the recording, so a configured model provider
is not reachable from a dry-run.

The returned documents are JSON-serialisable and stable: the same recorded run
renders byte-identical output on every call, which is what letting a caller
diff two replays later depends on. Verify mode, the CLI surface and replay
audit events are #250.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import planner, recordings
from .db import connect, init_db
from .errors import LedgerCorruptError, NotFoundError, ValidationError, redact
from .obs import redact as redact_fields
from .tools import ToolContext, get_tool

MODES = ("inspect", "dry-run", "verify")
MAX_RUN_ID_LENGTH = 128
EXECUTED_KINDS = ("executed", "step.succeeded")
FAILED_KINDS = ("execution_failed", "step.failed")
DENIED_KINDS = ("denied",)
#: Tables a dry-run diff leaves out: each holds engine bookkeeping (an op log,
#: an audit row, a device id minted with a fresh UUID) rather than the effect the
#: replayed step had, so including them would bury the user-visible change and
#: make two replays of the same run disagree.
DIFF_EXCLUDED_TABLES = frozenset(
    "audit audit_checkpoints cost_ledger events idempotency meta metrics"
    " model_usage run_recordings run_steps runs schema_migrations settings"
    " sync_applied sync_conflicts sync_cursors sync_devices sync_erased sync_ops"
    " sync_reflected sync_state sync_versions".split()
)
#: The args that name what a suppressed outbound call would have touched.
_TARGET_ARGS = {
    "message.send": ("to",),
    "connector.sync": ("connector",),
    "connector.call": ("connector", "action"),
    "mcp.call": ("server", "tool"),
}


def _not_replayable(run: Dict[str, Any]) -> Dict[str, Any]:
    """The run's recorded sources-it-could-not-inject marker (#284)."""
    raw = run.get("not_replayable")
    if raw is None:
        return {"recorded": False, "sources": None}
    try:
        sources = json.loads(raw)
    except (TypeError, ValueError):
        sources = []
    if not isinstance(sources, list):
        sources = []
    return {"recorded": True, "sources": [str(name) for name in sources]}


def _checked_run_id(run_id: Any) -> str:
    if not isinstance(run_id, str):
        raise ValidationError("run_id must be a string")
    run_id = run_id.strip()
    if not run_id:
        raise ValidationError("run_id must not be empty")
    if len(run_id) > MAX_RUN_ID_LENGTH:
        raise ValidationError(
            "run_id is longer than {} characters".format(MAX_RUN_ID_LENGTH)
        )
    return run_id


def _payload(step: Dict[str, Any], run_id: str) -> Dict[str, Any]:
    """Return a step payload, refusing a row that cannot be read back.

    A payload that is well-formed JSON but not the object it was written as is
    corruption, not a step to skip. An executed or failed row with no usable
    ``step_id`` cannot be attributed to a plan step; dropping it silently made
    the run render with that step missing from ``outputs`` while ``trace`` and
    ``ledger_steps`` still counted it — the skinned trace this module refuses to
    emit (review of PR #252, seat 2, at `fee0ce39`).
    """
    payload = step.get("payload")
    if not isinstance(payload, dict):
        raise LedgerCorruptError(
            "run {} step {} payload is not an object".format(
                run_id, step.get("seq")
            ),
            details={"run_id": run_id, "seq": step.get("seq")},
        )
    if step.get("kind") in EXECUTED_KINDS + FAILED_KINDS:
        step_id = payload.get("step_id")
        if not isinstance(step_id, str) or not step_id.strip():
            raise LedgerCorruptError(
                "run {} step {} {} payload has no step_id".format(
                    run_id, step.get("seq"), step.get("kind")
                ),
                details={
                    "run_id": run_id,
                    "seq": step.get("seq"),
                    "kind": step.get("kind"),
                },
            )
    return payload


def _executed(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "step_id": payload.get("step_id"),
        "tool": payload.get("tool"),
        "attempt": payload.get("attempt"),
        "summary": payload.get("summary"),
        "no_op": bool(payload.get("no_op")),
        "data": payload.get("data"),
    }


def _failed(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "step_id": payload.get("step_id"),
        "tool": payload.get("tool"),
        "attempt": payload.get("attempt"),
        "error": payload.get("error"),
        "error_type": payload.get("error_type"),
        "error_class": payload.get("error_class"),
    }


def inspect_run(conn: sqlite3.Connection, run_id: str) -> Dict[str, Any]:
    """Reconstruct one run's plan, inputs, policy decisions and outputs.

    Reads ``runs`` and ``run_steps`` only. ``not_replayable`` is the run's
    recorded marker as ``{"recorded": bool, "sources": [...] | None}``: a run
    written before the marker existed has ``recorded=False`` (unlike a run that
    injected every source, which has ``recorded=True`` and ``sources=[]``).  A
    run that does not exist raises
    :class:`~daythread.errors.NotFoundError`; a step whose payload is not the
    object it was written as raises :class:`~daythread.errors.LedgerCorruptError`
    naming the sequence number instead of silently rendering a skinned trace.
    """
    run_id = _checked_run_id(run_id)
    # Imported here: runtime imports this module's siblings at import time, so a
    # module-level import would create a cycle.
    from .runtime import get_run

    try:
        run = get_run(conn, run_id)
    except KeyError:
        raise NotFoundError("run not found: {}".format(run_id)) from None

    steps: List[Dict[str, Any]] = run.get("steps") or []
    payloads = [_payload(step, run_id) for step in steps]

    outputs: Dict[str, List[Dict[str, Any]]] = {}
    failures: Dict[str, List[Dict[str, Any]]] = {}
    denials: List[Dict[str, Any]] = []
    for step, payload in zip(steps, payloads):
        kind = step.get("kind")
        if kind in EXECUTED_KINDS:
            item = _executed(payload)
            outputs.setdefault(item["step_id"], []).append(item)
        elif kind in FAILED_KINDS:
            item = _failed(payload)
            failures.setdefault(item["step_id"], []).append(item)
        elif kind in DENIED_KINDS:
            denials.append(
                {
                    "reason": payload.get("reason"),
                    "decisions": payload.get("decisions") or [],
                }
            )

    trace = [
        {
            "seq": step.get("seq"),
            "kind": step.get("kind"),
            "hash": step.get("hash"),
            "prev_hash": step.get("prev_hash"),
            "created_at": step.get("created_at"),
        }
        for step in steps
    ]

    return {
        "mode": "inspect",
        "run_id": run.get("id"),
        "intent": run.get("intent"),
        "risk": run.get("risk"),
        "state": run.get("state"),
        "decision": run.get("decision"),
        "plan": run.get("plan") or {"steps": []},
        "inputs": run.get("args") or {},
        "policy": {
            "decision": run.get("decision"),
            "denials": denials,
        },
        "outputs": outputs,
        "failures": failures,
        "trace": trace,
        "tool_calls": 0,
        "ledger_steps": len(steps),
        "not_replayable": _not_replayable(run),
    }


@dataclass
class ReplayContext:
    """The throwaway world one dry-run executes against.

    ``home`` and ``conn`` are fresh: no source file, row or setting is visible
    to the replayed steps, which is what keeps a dry-run from depending on the
    state it is supposed to measure.
    """

    run: Dict[str, Any]
    home: Path
    conn: sqlite3.Connection

    def idempotency_key(self, step_id: str) -> str:
        # The runtime keyed the original write the same way, so a replayed
        # write mints the same row id instead of a random one.
        return "{}:{}".format(self.run["id"], step_id)


def dry_run(conn: sqlite3.Connection, run_id: str) -> Dict[str, Any]:
    """Re-execute one run in a throwaway home and report its side effects.

    Local-only steps run again, against a fresh database and home, so the diff
    says what *this build* would change if it repeated the run. A step whose
    tool routes to a replay adapter is never called: its recording is the
    evidence, and an absent, corrupt or truncated recording stops the replay at
    that step with ``missing_recording`` instead of inventing a result. A local
    step that raises is reported as ``step_failed`` rather than escaping.

    ``status`` is ``identical`` when no file or row changed, ``different`` when
    one did, and one of ``not_replayable`` / ``missing_recording`` /
    ``step_failed`` when the replay was refused or stopped. Suppressed outbound
    calls are listed under ``diff.outbound`` with ``attempted: false``; they are
    evidence of what the run would have touched, not a difference.

    Bad input (a run id that is not a bounded string, a run that is still
    ``running``) raises a typed error. The plan itself is validated before
    anything executes, so a broken step cannot leave half its effects behind.
    """
    run_id = _checked_run_id(run_id)
    # Imported here: runtime imports this module's siblings at import time, so a
    # module-level import would create a cycle.
    from .runtime import get_run

    try:
        run = get_run(conn, run_id)
    except KeyError:
        raise NotFoundError("run not found: {}".format(run_id)) from None
    if run.get("state") == "running":
        raise ValidationError(
            "run {} is running; a dry-run needs the finished ledger".format(run_id)
        )

    plan = _checked_plan(run, run_id)
    not_replayable = _not_replayable(run)
    out: Dict[str, Any] = {
        "mode": "dry-run",
        "run_id": run["id"],
        "status": "identical",
        "steps": [],
        "diff": {"files": [], "rows": [], "outbound": []},
        "missing": None,
        "error": None,
        "not_replayable": not_replayable,
        "tool_calls": 0,
        "plan_steps": len(plan),
        "ledger_steps": len(run.get("steps") or []),
        "temp_home": None,
    }
    if not_replayable["recorded"] and not_replayable["sources"]:
        # A clock or uuid source the run could not inject means the ledger is
        # not a deterministic description of the run: refuse before executing.
        out["status"] = "not_replayable"
        return out

    root = Path(tempfile.mkdtemp(prefix="daythread-replay-"))
    out["temp_home"] = str(root)
    try:
        context = ReplayContext(
            run=run, home=root / "home", conn=connect(root / "replay.sqlite")
        )
        try:
            context.home.mkdir()
            init_db(context.conn)
            rows_before = _row_state(context.conn)
            for step, spec, adapter in plan:
                files_before = _file_state(context.home)
                entry: Dict[str, Any] = {
                    "step_id": step["id"],
                    "tool": step["tool"],
                    "adapter": adapter,
                }
                if adapter is not None:
                    recording = recordings.get_recording(
                        conn, run_id, step["id"], adapter
                    )
                    reason = _recording_problem(recording)
                    if reason is not None:
                        out["diff"]["rows"] = _row_diff(
                            rows_before, _row_state(context.conn)
                        )
                        out["steps"].append(dict(entry, source="missing"))
                        out["status"] = "missing_recording"
                        out["missing"] = {
                            "step_id": step["id"],
                            "adapter": adapter,
                            "reason": reason,
                        }
                        return out
                    out["steps"].append(dict(entry, source="recording"))
                    out["diff"]["outbound"].append(_outbound(step, adapter, recording))
                else:
                    try:
                        result = spec.handler(
                            ToolContext(
                                conn=context.conn,
                                home=context.home,
                                run_id=run["id"],
                                idempotency_key=context.idempotency_key(step["id"]),
                            ),
                            dict(step.get("args") or {}),
                        )
                    except Exception as exc:  # noqa: BLE001 - reported, not raised
                        out["diff"]["rows"] = _row_diff(
                            rows_before, _row_state(context.conn)
                        )
                        out["steps"].append(dict(entry, source="failed"))
                        out["status"] = "step_failed"
                        out["error"] = {
                            "step_id": step["id"],
                            "tool": step["tool"],
                            "error_type": type(exc).__name__,
                            "message": redact(str(exc)),
                        }
                        return out
                    out["tool_calls"] += 1
                    out["steps"].append(
                        dict(entry, source="executed", summary=result.summary)
                    )
                out["diff"]["files"].extend(
                    _file_diff(step["id"], files_before, _file_state(context.home))
                )
            out["diff"]["rows"] = _row_diff(rows_before, _row_state(context.conn))
            out["status"] = (
                "different" if out["diff"]["files"] or out["diff"]["rows"] else "identical"
            )
            return out
        finally:
            context.conn.close()
    finally:
        # Removed on every path, including the refusals above: a dry-run must
        # not leak a home, and the source run was never the place it worked.
        shutil.rmtree(root, ignore_errors=True)


def _checked_plan(
    run: Dict[str, Any], run_id: str
) -> List[Tuple[Dict[str, Any], Any, Any]]:
    """Validate the whole plan before the first step executes.

    A step without an id, a tool this build no longer has, or an external step
    with no adapter route cannot be replayed safely; refusing up front beats
    refusing after half the side effects landed.
    """
    plan = run.get("plan")
    raw = plan.get("steps") if isinstance(plan, dict) else None
    if not isinstance(raw, list):
        raise LedgerCorruptError(
            "run {} plan is not a step list".format(run_id),
            details={"run_id": run_id},
        )
    seen = set()
    prepared = []
    for step in raw:
        if not isinstance(step, dict):
            raise LedgerCorruptError(
                "run {} plan contains a non-object step".format(run_id),
                details={"run_id": run_id},
            )
        step_id = step.get("id")
        if not isinstance(step_id, str) or not step_id.strip():
            raise LedgerCorruptError(
                "run {} has a plan step without an id".format(run_id),
                details={"run_id": run_id},
            )
        if step_id in seen:
            raise LedgerCorruptError(
                "run {} has two plan steps with id {}".format(run_id, step_id),
                details={"run_id": run_id, "step_id": step_id},
            )
        seen.add(step_id)
        if not isinstance(step.get("args") or {}, dict):
            raise LedgerCorruptError(
                "run {} step {} args are not an object".format(run_id, step_id),
                details={"run_id": run_id, "step_id": step_id},
            )
        try:
            spec = get_tool(str(step.get("tool") or ""))
        except KeyError:
            raise LedgerCorruptError(
                "run {} step {} uses unknown tool {!r}".format(
                    run_id, step_id, step.get("tool")
                ),
                details={"run_id": run_id, "step_id": step_id},
            ) from None
        adapter = recordings.adapter_for_tool(spec.name, spec.risk)
        if adapter is None and spec.risk == "external":
            raise ValidationError(
                "run {} step {} is external but has no adapter route".format(
                    run_id, step_id
                ),
                details={"run_id": run_id, "step_id": step_id},
            )
        prepared.append(
            (dict(step, depends_on=list(step.get("depends_on") or [])), spec, adapter)
        )
    try:
        ordered = planner.toposort([step for step, _, _ in prepared])
    except (KeyError, ValueError) as exc:
        raise LedgerCorruptError(
            "run {} plan is not a valid dependency graph: {}".format(run_id, exc),
            details={"run_id": run_id},
        ) from None
    by_id = {step["id"]: (step, spec, adapter) for step, spec, adapter in prepared}
    return [by_id[step["id"]] for step in ordered]


def _recording_problem(recording: Any) -> Any:
    """Why a recording cannot stand in for the call, or ``None`` when it can."""
    if recording is None:
        return "absent"
    if recording["corrupt"]:
        return "corrupt"
    response = recording["response"]
    if isinstance(response, dict) and response.get("truncated") is True:
        # A partial response is not the step's result; replaying it would
        # report a side effect the original call never finished.
        return "truncated"
    return None


def _outbound(step: Dict[str, Any], adapter: str, recording: Dict[str, Any]) -> Dict[str, Any]:
    """One suppressed outbound call: named, redacted, and never attempted."""
    args = redact_fields(step.get("args") or {})
    parts = [
        str(args[name]) for name in _TARGET_ARGS.get(step["tool"], ()) if args.get(name)
    ]
    return {
        "step_id": step["id"],
        "adapter": adapter,
        "target": redact(":".join(parts), paths=False),
        "attempted": False,
        "suppressed": True,
        "request_hash": recording["request_hash"],
    }


def _file_state(home: Path) -> Dict[str, str]:
    state: Dict[str, str] = {}
    for path in home.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        state[path.relative_to(home).as_posix()] = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
    return state


def _file_diff(
    step_id: str, before: Dict[str, str], after: Dict[str, str]
) -> List[Dict[str, Any]]:
    entries = []
    for path in sorted(set(before) | set(after)):
        old, new = before.get(path), after.get(path)
        if old == new:
            continue
        if old is None:
            op = "added"
        elif new is None:
            op = "removed"
        else:
            op = "changed"
        entries.append(
            {
                "step_id": step_id,
                "path": path,
                "op": op,
                "sha256": old if new is None else new,
                "previous_sha256": old,
            }
        )
    return entries


def _row_state(conn: sqlite3.Connection) -> Dict[Tuple[str, Tuple[Any, ...]], str]:
    """One digest per row of every user table, keyed by (table, primary key)."""
    state: Dict[Tuple[str, Tuple[Any, ...]], str] = {}
    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    for (table,) in tables:
        if table.startswith("sqlite_") or table.startswith("facts_fts"):
            continue
        if table in DIFF_EXCLUDED_TABLES:
            continue
        columns = conn.execute('PRAGMA table_info("{}")'.format(table)).fetchall()
        keyed = [column["name"] for column in columns if column["pk"]]
        if not keyed:
            continue
        for row in conn.execute('SELECT * FROM "{}"'.format(table)):
            key = tuple(row[name] for name in keyed)
            state[(table, key)] = hashlib.sha256(repr(tuple(row)).encode("utf-8")).hexdigest()
    return state


def _row_diff(
    before: Dict[Tuple[str, Tuple[Any, ...]], str],
    after: Dict[Tuple[str, Tuple[Any, ...]], str],
) -> List[Dict[str, Any]]:
    entries = []
    keys = sorted(set(before) | set(after), key=lambda item: (item[0], repr(item[1])))
    for table, key in keys:
        old, new = before.get((table, key)), after.get((table, key))
        if old == new:
            continue
        op = "insert" if old is None else "delete" if new is None else "update"
        entries.append({"table": table, "pk": _pk(key), "op": op})
    return entries


def _pk(key: Tuple[Any, ...]) -> Any:
    if len(key) == 1:
        return _scalar(key[0])
    return [_scalar(value) for value in key]


def _scalar(value: Any) -> Any:
    return value if value is None or isinstance(value, (str, int, float)) else repr(value)

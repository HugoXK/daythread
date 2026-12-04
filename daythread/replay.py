"""Replay: read a run back from the ledger without executing anything.

This is the inspect slice of #56 (T07.2). A replay must answer "what did this
run do, in what order, with which inputs and recorded outputs" from the ledger
alone. Nothing in this module calls a tool adapter, opens a socket, consults
the wall clock, or writes to the database; dry-run, verify, the CLI surface and
the replay audit events are later slices.

The returned document is JSON-serialisable and stable: the same recorded run
renders byte-identical output on every call, which is what letting a caller
diff two replays later depends on.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List

from .errors import LedgerCorruptError, NotFoundError, ValidationError

MODES = ("inspect", "dry-run", "verify")
MAX_RUN_ID_LENGTH = 128
EXECUTED_KINDS = ("executed", "step.succeeded")
FAILED_KINDS = ("execution_failed", "step.failed")
DENIED_KINDS = ("denied",)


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

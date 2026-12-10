"""Durable waits: timer steps, human tasks, and crash-safe wakeups (#60).

The run row is the timer: a run that waits keeps its ledger, its checkpoint and
its approval, and only its ``state`` moves to ``waiting`` with a UTC ``wake_at``.
Waking is a conditional state flip, so exactly one executor can win it, and the
existing lease/fencing claim in :mod:`daythread.runtime` guards the execution
that follows.  ``dt tick`` catches up after downtime because it runs the same
scan; nothing here reads the wall clock when a caller injects one.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from . import events, human, obs
from .db import json_load, row_to_dict, utc_now
from .errors import FencingRejectedError, ValidationError, error_for_code
from .ledger import append_step

TIMER_TOOL = "wait.until"
HUMAN_TOOL = "human.input"
WAIT_TOOLS = (TIMER_TOOL, HUMAN_TOOL)

WAITING = "waiting"
WOKEN = "approved"


def _moment(value: Optional[datetime] = None) -> datetime:
    if value is None:
        return datetime.fromisoformat(utc_now()).astimezone(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _clock_moment(clock: Any = None, now: Optional[datetime] = None) -> datetime:
    """The moment a step observes: an injected clock wins over the wall clock."""
    if now is not None:
        return _moment(now)
    if clock is not None:
        try:
            return _moment(datetime.fromisoformat(str(clock.now())))
        except (TypeError, ValueError):
            pass
    return _moment()


def parse_at(value: Any, now: Optional[datetime] = None) -> datetime:
    """Parse ``wait.until``'s ``at``; a timestamp must carry its offset.

    A naive timestamp is refused instead of guessed: an 09:00 with no offset is
    a different instant on every device, and a wait that fires at the wrong hour
    is worse than a wait refused at planning time.
    """
    if value is None or not str(value).strip():
        raise ValidationError(
            "wait.until needs an `at` timestamp, e.g. 2026-12-10T09:00:00+08:00"
        )
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise ValidationError(
            "wait.until `at` must be an ISO timestamp with an offset "
            "(e.g. 2026-12-10T09:00:00+08:00); got {!r}".format(str(value))
        )
    if moment.tzinfo is None:
        raise ValidationError(
            "wait.until `at` needs a UTC offset or Z so the wait is the same "
            "instant on every device; got {!r}".format(str(value))
        )
    return moment.astimezone(timezone.utc)


def _wake_at(step: Dict[str, Any]) -> Optional[str]:
    args = step.get("args") or {}
    if step.get("tool") == TIMER_TOOL:
        return parse_at(args.get("at")).isoformat()
    return None


def waiting_runs(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM runs WHERE state = ? ORDER BY wake_at ASC, created_at ASC",
        (WAITING,),
    ).fetchall()
    runs: List[Dict[str, Any]] = []
    for row in rows:
        run = row_to_dict(row)
        run["waiting_on"] = json_load(run.get("waiting_on") or "{}")
        # `wait_reason` is the column; `wake_reason` is the same value under the
        # name the run view and the CLI use.
        run["wake_reason"] = run.get("wait_reason")
        runs.append(run)
    return runs


def count_waiting(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM runs WHERE state = ?", (WAITING,)
        ).fetchone()
    except sqlite3.OperationalError:
        return 0
    return int(row["n"] if row else 0)


def _refresh_gauge(conn: sqlite3.Connection) -> None:
    obs.set_metric(conn, "runtime.waiting_runs", float(count_waiting(conn)))


def _enter_waiting(
    conn: sqlite3.Connection,
    run_id: str,
    step: Dict[str, Any],
    wake_at: str,
    waiting_on: Dict[str, Any],
    reason: str,
    fencing_token: Optional[int],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    # A caller that injects a clock (a test, a replay) also stamps the pause
    # with that moment, so the whole run judges one timeline.
    now_iso = _moment(now).isoformat()
    # The lease is released with the state flip: a suspended run holds no
    # executor, so a crash between here and the wake cannot leave a phantom
    # claim, and the wake's own conditional flip is the only way back in.
    sql = (
        "UPDATE runs SET state = ?, wake_at = ?, waiting_on = ?, wait_reason = ?,"
        " lease_owner = NULL, lease_until = NULL, updated_at = ?"
        " WHERE id = ? AND state IN ('running', 'approved')"
    )
    params: List[Any] = [
        WAITING,
        wake_at,
        json.dumps(waiting_on, sort_keys=True, separators=(",", ":")),
        reason,
        now_iso,
        run_id,
    ]
    if fencing_token is not None:
        sql += " AND fencing_token = ?"
        params.append(int(fencing_token))
    cursor = conn.execute(sql, tuple(params))
    if cursor.rowcount != 1:
        conn.commit()
        raise FencingRejectedError(
            "run {} moved to another state while pausing for {}".format(run_id, reason)
        )
    conn.commit()
    append_step(
        conn,
        run_id,
        "run.waiting",
        {"step_id": step["id"], "reason": reason, "wake_at": wake_at},
        fencing_token=fencing_token,
    )
    obs.audit(
        conn,
        "run.waiting",
        actor="runtime",
        target=run_id,
        detail={"reason": reason, "wake_at": wake_at, "step_id": step["id"]},
    )
    events.emit_safely(
        conn,
        "run",
        {"run_id": run_id, "state": WAITING, "wake_at": wake_at},
    )
    _refresh_gauge(conn)
    return get_run_row(conn, run_id)


def get_run_row(conn: sqlite3.Connection, run_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        raise error_for_code("not_found", "run {} does not exist".format(run_id))
    run = row_to_dict(row)
    run["args"] = json_load(run["args"])
    run["plan"] = json_load(run["plan"]) if run.get("plan") else None
    run["budget"] = json_load(run.get("budget") or "{}")
    run["checkpoint"] = json_load(run.get("checkpoint") or "{}")
    run["waiting_on"] = json_load(run.get("waiting_on") or "{}")
    return run


def on_step(
    conn: sqlite3.Connection,
    run: Dict[str, Any],
    step: Dict[str, Any],
    now: Optional[datetime] = None,
    clock: Any = None,
    fencing_token: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Pause the run on a wait step, or return ``None`` when it is already due.

    ``None`` means the step is satisfied now: the caller records it as completed
    and keeps executing the rest of the plan in the same process.
    """
    moment = _clock_moment(clock, now)
    run_id = str(run["id"])
    tool = str(step.get("tool") or "")
    if tool == TIMER_TOOL:
        at = parse_at((step.get("args") or {}).get("at"), now=moment)
        if at <= moment:
            late = int((moment - at).total_seconds())
            append_step(
                conn,
                run_id,
                "run.waited",
                {"step_id": step["id"], "at": at.isoformat(), "late_by_seconds": max(0, late)},
                fencing_token=fencing_token,
            )
            return None
        return _enter_waiting(
            conn,
            run_id,
            step,
            at.isoformat(),
            {"step": step["id"], "tool": TIMER_TOOL, "at": at.isoformat()},
            "wait_until",
            fencing_token,
            now=moment,
        )
    if tool != HUMAN_TOOL:
        return None
    task = human.create(conn, run_id, str(step["id"]), step.get("args") or {}, now=moment)
    if task["status"] == human.ANSWERED:
        # The answer itself never enters the ledger; the consumed step records
        # that this run picked it up and which keys it carried, so the record
        # shows the wait was satisfied without storing the value.
        response = human.response_for(conn, run_id, str(step["id"])) or {}
        append_step(
            conn,
            run_id,
            "human_task.consumed",
            {
                "task_id": task["id"],
                "step_id": step["id"],
                "keys": sorted(response),
            },
            fencing_token=fencing_token,
        )
        return None
    if task["status"] == human.TIMED_OUT:
        raise ValidationError(
            "human task {} already timed out; run {} cannot continue".format(
                task["id"], run_id
            )
        )
    expires = task.get("expires_at")
    if expires is not None and datetime.fromisoformat(str(expires)) <= moment:
        human.expire(conn, now=moment, task_id=str(task["id"]))
        raise ValidationError(
            "human task {} expired at {} before the run could wait on it".format(
                task["id"], expires
            )
        )
    wake_at = str(expires or moment.isoformat())
    return _enter_waiting(
        conn,
        run_id,
        step,
        wake_at,
        {"step": step["id"], "tool": HUMAN_TOOL, "human_task": task["id"]},
        "human_input",
        fencing_token,
        now=moment,
    )


class _FixedClock:
    """A clock pinned to the moment the wake decision was made.

    When a caller injects ``now`` (a test, a replay, ``dt tick --now``), the run
    that resumes must judge its wait steps against that same moment: the wall
    clock would otherwise put the run back to sleep on a timer it was just told
    had come due.
    """

    def __init__(self, moment: datetime) -> None:
        self._moment = moment

    def now(self) -> str:
        return self._moment.isoformat()


def _wake_one(
    conn: sqlite3.Connection,
    home: Any,
    run_id: str,
    moment: datetime,
    manual: bool = False,
    execute: bool = True,
    clock: Any = None,
) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT id, state, wake_at, waiting_on, updated_at FROM runs WHERE id = ?",
        (run_id,),
    ).fetchone()
    if row is None:
        return None
    if row["state"] != WAITING or not row["wake_at"]:
        return None
    wake_at = datetime.fromisoformat(str(row["wake_at"]))
    if wake_at.tzinfo is None:
        wake_at = wake_at.replace(tzinfo=timezone.utc)
    if not manual and wake_at > moment:
        return None
    now_iso = moment.isoformat()
    sql = (
        "UPDATE runs SET state = ?, wake_at = NULL, waiting_on = NULL,"
        " wait_reason = NULL, updated_at = ?"
        " WHERE id = ? AND state = ? AND wake_at IS NOT NULL"
    )
    params: List[Any] = [WOKEN, now_iso, run_id, WAITING]
    if not manual:
        sql += " AND wake_at <= ?"
        params.append(now_iso)
    cursor = conn.execute(sql, tuple(params))
    if cursor.rowcount != 1:
        conn.commit()
        return None
    conn.commit()
    late = int((moment - wake_at).total_seconds())
    early = max(0, -late)
    detail = {
        "wake_at": wake_at.isoformat(),
        "late_by_seconds": max(0, late),
        "manual": bool(manual),
    }
    if early:
        detail["early_by_seconds"] = early
    append_step(conn, run_id, "run.woken", detail)
    obs.incr(conn, "runtime.wakeups")
    if late > 0:
        obs.incr(conn, "runtime.late_wakeups")
    obs.audit(conn, "run.woken", actor="scheduler", target=run_id, detail=detail)
    # A clock that moved back leaves ``updated_at`` in the future relative to
    # ``moment``; the wait still fires only because it was due, and the anomaly
    # is recorded rather than silently trusted.
    updated_at = datetime.fromisoformat(str(row["updated_at"]))
    if updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    if moment < updated_at:
        obs.audit(
            conn,
            "run.clock_anomaly",
            actor="scheduler",
            target=run_id,
            detail={"updated_at": row["updated_at"], "now": now_iso},
        )
    events.emit_safely(
        conn, "run", {"run_id": run_id, "state": WOKEN, "late_by_seconds": max(0, late)}
    )
    _refresh_gauge(conn)
    result: Dict[str, Any] = {
        "id": run_id,
        "late_by_seconds": max(0, late),
        "manual": bool(manual),
        "state": WOKEN,
    }
    if not execute:
        return result
    from . import runtime

    try:
        run = runtime.execute_run(conn, home, run_id, clock=clock)
    except (ValueError, ValidationError) as exc:
        result["state"] = get_run_row(conn, run_id)["state"]
        result["executed"] = False
        result["reason"] = str(exc)
        return result
    result["state"] = run["state"]
    result["executed"] = True
    return result


def wake_run(
    conn: sqlite3.Connection,
    home: Any,
    run_id: str,
    now: Optional[datetime] = None,
    manual: bool = False,
) -> Dict[str, Any]:
    """Wake one waiting run. ``manual`` is the explicit ``dt run wake`` path."""
    moment = _moment(now)
    run = get_run_row(conn, run_id)
    if run["state"] != WAITING:
        raise error_for_code(
            "conflict",
            "run {} is {}; only a waiting run can be woken".format(run_id, run["state"]),
        )
    waiting_on = run.get("waiting_on") or {}
    task_id = waiting_on.get("human_task") if isinstance(waiting_on, dict) else None
    if manual and task_id:
        # ``wake_at`` on a human wait is the question's expiry, not a timer: the
        # pins below would send the run into the future, the wait step would
        # expire the very question it was called to clear, and the task could
        # never be answered again. A question still pending is answered with
        # ``dt human answer``; that path resumes the run itself.
        try:
            task = human.get(conn, str(task_id))
        except Exception:
            task = None
        if task is not None and task["status"] == human.PENDING:
            raise error_for_code(
                "conflict",
                "run {} is waiting on human task {}; answer it with "
                "`dt human answer {}` instead of waking the run".format(
                    run_id, task_id, task_id
                ),
            )
    # A manual wake says "continue now", so the wait step at the front is
    # satisfied even when its own timestamp is still in the future. The resumed
    # run has to judge that step against the same moment, or the wall clock puts
    # it straight back to sleep on the timer a human just cleared. A human wait
    # carries no timer to clear: it resumes at the waking moment.
    pinned = moment
    if manual and not task_id and run.get("wake_at"):
        wake_at = datetime.fromisoformat(str(run["wake_at"]))
        if wake_at.tzinfo is None:
            wake_at = wake_at.replace(tzinfo=timezone.utc)
        pinned = max(pinned, wake_at)
    result = _wake_one(
        conn,
        home,
        run_id,
        moment,
        manual=manual,
        clock=_FixedClock(pinned) if (manual or now is not None) else None,
    )
    if result is None:
        raise error_for_code(
            "conflict", "run {} was already woken by another executor".format(run_id)
        )
    return result


def wake_due(
    conn: sqlite3.Connection,
    home: Any,
    now: Optional[datetime] = None,
    execute: bool = True,
) -> List[Dict[str, Any]]:
    """Wake every waiting run whose ``wake_at`` is due, and time out answers.

    Expired human tasks are closed first, so a run whose question expired
    transitions to ``timed_out`` instead of being woken to re-ask a question
    nobody answered.
    """
    moment = _moment(now)
    human.expire(conn, now=moment)
    rows = conn.execute(
        "SELECT id FROM runs WHERE state = ? AND wake_at IS NOT NULL AND wake_at <= ?"
        " ORDER BY wake_at ASC",
        (WAITING, moment.isoformat()),
    ).fetchall()
    woken: List[Dict[str, Any]] = []
    clock = _FixedClock(moment) if now is not None else None
    for row in rows:
        result = _wake_one(
            conn, home, str(row["id"]), moment, execute=execute, clock=clock
        )
        if result is not None:
            woken.append(result)
    _refresh_gauge(conn)
    return woken

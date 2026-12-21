"""Tasks: the user's own follow-through, separate from agent runs.

A task is durable, syncable user data (#77).  The table has no completion
timestamp or notes; status and ``updated_at`` are the whole lifecycle, so this
module deliberately exposes a small surface: list, create, complete/reopen and
edit the two user-owned fields.  Every write records one sync op in the same
transaction, which is what makes a task created on one device visible on the
next one.
"""

from __future__ import annotations

import sqlite3
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from . import syncops
from .db import row_to_dict, utc_now
from .errors import ValidationError

STATUSES = ("open", "done")
MAX_TITLE = 500


def _row(row: sqlite3.Row) -> Dict[str, Any]:
    return row_to_dict(row)


def get_task(conn: sqlite3.Connection, task_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if row is None:
        raise KeyError("task not found: {}".format(task_id))
    return _row(row)


def normalize_due(value: Any) -> Optional[str]:
    """Store date-only values verbatim; normalise instants to UTC.

    A due *date* means the whole local day, so turning it into midnight UTC
    would move it for anyone east or west of Greenwich.  A full timestamp is an
    instant and is stored in UTC so string comparisons stay meaningful.
    """
    text = str(value or "").strip()
    if not text:
        return None
    if len(text) == 10:
        try:
            date.fromisoformat(text)
        except ValueError:
            raise ValidationError("due must be an ISO date or timestamp")
        return text
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError("due must be an ISO date or timestamp")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def due_date(value: Any) -> Optional[date]:
    """The local calendar day a stored due value belongs to (#576 review).

    ``normalize_due`` keeps a date-only value verbatim and normalises a
    timestamp to a UTC instant, so a reader that wants the day has to apply the
    same split.  Slicing the first ten characters of an instant returns the UTC
    day: a task due ``2026-12-15T23:30:00+00:00`` is 07:30 on Dec 16 in
    Asia/Shanghai and would be counted as "Today" on Dec 15 all evening.  The
    tile, the badge and the row must all read the day through this helper so
    they cannot disagree.
    """
    text = str(value or "").strip()
    if not text:
        return None
    if len(text) == 10:
        try:
            return date.fromisoformat(text)
        except ValueError:
            return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone().date()


def list_tasks(
    conn: sqlite3.Connection,
    status: Optional[str] = None,
    include_done: bool = False,
    limit: Optional[int] = None,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    elif not include_done:
        clauses.append("status = 'open'")
    sql = "SELECT * FROM tasks"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    # Undated tasks sort last; overdue/due-soon tasks rise to the top.
    sql += (
        " ORDER BY CASE WHEN status = 'done' THEN 1 ELSE 0 END,"
        " CASE WHEN due IS NULL THEN 1 ELSE 0 END, due, created_at"
    )
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params.extend([max(0, int(limit)), max(0, int(offset))])
    return [_row(row) for row in conn.execute(sql, params).fetchall()]


def create_task(
    conn: sqlite3.Connection,
    title: str,
    due: Any = None,
    source_run: Optional[str] = None,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    title = " ".join(str(title or "").split())
    if not title:
        raise ValidationError("task title is required")
    if len(title) > MAX_TITLE:
        raise ValidationError("task title must be at most {} characters".format(MAX_TITLE))
    stored_due = normalize_due(due)
    identifier = str(task_id or uuid4().hex)
    now = utc_now()
    cursor = conn.execute(
        """
        INSERT OR IGNORE INTO tasks(id, title, status, due, source_run, created_at, updated_at)
        VALUES (?, ?, 'open', ?, ?, ?, ?)
        """,
        (identifier, title, stored_due, source_run, now, now),
    )
    if cursor.rowcount:
        syncops.record_row(conn, "tasks", identifier, "add")
        conn.commit()
    return get_task(conn, identifier)


def set_status(conn: sqlite3.Connection, task_id: str, status: str) -> Dict[str, Any]:
    if status not in STATUSES:
        raise ValidationError("task status must be open or done")
    task = get_task(conn, task_id)
    if task["status"] == status:
        return task
    conn.execute(
        "UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?",
        (status, utc_now(), task_id),
    )
    syncops.record_row(conn, "tasks", task_id)
    conn.commit()
    return get_task(conn, task_id)


def complete_task(conn: sqlite3.Connection, task_id: str) -> Dict[str, Any]:
    return set_status(conn, task_id, "done")


def reopen_task(conn: sqlite3.Connection, task_id: str) -> Dict[str, Any]:
    return set_status(conn, task_id, "open")


def update_task(
    conn: sqlite3.Connection,
    task_id: str,
    title: Optional[str] = None,
    due: Any = None,
    change_due: bool = False,
) -> Dict[str, Any]:
    task = get_task(conn, task_id)
    updates: Dict[str, Any] = {}
    if title is not None:
        cleaned = " ".join(str(title).split())
        if not cleaned:
            raise ValidationError("task title is required")
        if len(cleaned) > MAX_TITLE:
            raise ValidationError(
                "task title must be at most {} characters".format(MAX_TITLE)
            )
        updates["title"] = cleaned
    if change_due:
        updates["due"] = normalize_due(due)
    if not updates:
        return task
    assignments = ", ".join("{} = ?".format(name) for name in updates)
    conn.execute(
        "UPDATE tasks SET {}, updated_at = ? WHERE id = ?".format(assignments),
        list(updates.values()) + [utc_now(), task_id],
    )
    syncops.record_row(conn, "tasks", task_id)
    conn.commit()
    return get_task(conn, task_id)


def summary(
    conn: sqlite3.Connection, today: Optional[date] = None
) -> Dict[str, int]:
    """Counts for the dashboard; one scan, no per-section queries."""
    moment = today or datetime.now().astimezone().date()
    counts = {"open": 0, "overdue": 0, "today": 0, "upcoming": 0, "done": 0}
    for task in list_tasks(conn, include_done=True):
        if task["status"] == "done":
            counts["done"] += 1
            continue
        counts["open"] += 1
        day = due_date(task.get("due"))
        if day is None:
            continue
        if day < moment:
            counts["overdue"] += 1
        elif day == moment:
            counts["today"] += 1
        else:
            counts["upcoming"] += 1
    return counts

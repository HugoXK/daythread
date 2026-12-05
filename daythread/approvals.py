"""Approval records bound to the diff the approver was shown (#354).

An approval used to be a boolean: ``runtime.approve()`` flipped the run to
``approved`` and executed it.  Nothing tied the decision to the plan the
approver read, so a plan mutated between the request and the decision still ran
with the old approval's authority.

A row here records, at request time, the canonical plan text and its sha256 —
the *diff* an approver sees in ``dt show``.  The decision names the approver and
the time; execution recomputes the hash from ``runs.plan`` and refuses when it
no longer matches, marking the row ``stale`` instead of executing a plan nobody
approved.

``legacy=1`` rows are backfilled from pre-v30 ``approval`` ledger steps: the
ledger is evidence and is never rewritten, so the historical decision is copied
into this table with the plan text the run carried at migration time.
"""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from .db import row_to_dict, utc_now

#: A row with this flag was reconstructed from a pre-v30 ledger step, not
#: requested through :func:`request`.
LEGACY_FLAG = 1

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"
EXPIRED = "expired"
STALE = "stale"

_COLUMNS = (
    "id",
    "run_id",
    "step_id",
    "action",
    "resource",
    "diff_json",
    "diff_hash",
    "risk",
    "taint",
    "scope",
    "status",
    "expires_at",
    "decided_at",
    "approver",
    "receipt_json",
    "legacy",
    "created_at",
)


def diff_hash(diff_json: str) -> str:
    """The sha256 of the exact bytes stored in ``approvals.diff_json``."""
    return hashlib.sha256(diff_json.encode("utf-8")).hexdigest()


def _row(conn: sqlite3.Connection, approval_id: str) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM approvals WHERE id = ?", (approval_id,)
    ).fetchone()
    if row is None:
        raise KeyError("approval not found: {}".format(approval_id))
    return row_to_dict(row)


def for_run(conn: sqlite3.Connection, run_id: str) -> List[Dict[str, Any]]:
    """Every approval record for a run, oldest first."""
    rows = conn.execute(
        "SELECT * FROM approvals WHERE run_id = ? ORDER BY created_at ASC, rowid ASC",
        (run_id,),
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def latest(conn: sqlite3.Connection, run_id: str) -> Optional[Dict[str, Any]]:
    """The most recent record for a run, or ``None`` for an auto-approved run."""
    rows = conn.execute(
        "SELECT * FROM approvals WHERE run_id = ?"
        " ORDER BY created_at DESC, rowid DESC LIMIT 1",
        (run_id,),
    ).fetchall()
    return row_to_dict(rows[0]) if rows else None


def request(
    conn: sqlite3.Connection,
    run_id: str,
    plan_text: str,
    *,
    action: str,
    risk: str,
    taint: str,
    resource: str = "",
    step_id: Optional[str] = None,
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Record the diff a pending approval is requested for; caller commits."""
    approval_id = uuid4().hex
    conn.execute(
        """
        INSERT INTO approvals(
            id, run_id, step_id, action, resource, diff_json, diff_hash,
            risk, taint, scope, status, expires_at, decided_at, approver,
            receipt_json, legacy, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL, NULL, NULL, 0, ?)
        """,
        (
            approval_id,
            run_id,
            step_id,
            action,
            resource,
            plan_text,
            diff_hash(plan_text),
            risk,
            taint,
            PENDING,
            created_at or utc_now(),
        ),
    )
    return _row(conn, approval_id)


def plan_text(conn: sqlite3.Connection, run_id: str) -> Optional[str]:
    """The canonical plan text the run carries right now, or ``None`` if gone."""
    row = conn.execute("SELECT plan FROM runs WHERE id = ?", (run_id,)).fetchone()
    return None if row is None else row["plan"]


def current_diff_hash(conn: sqlite3.Connection, run_id: str) -> Optional[str]:
    """The hash of the plan the run carries right now, or ``None`` if gone."""
    text = plan_text(conn, run_id)
    return None if text is None else diff_hash(text)


def mark_approved(
    conn: sqlite3.Connection,
    approval_id: str,
    approver: str,
    decided_at: Optional[str] = None,
) -> None:
    """Bind the decision to the approver and the time; caller commits."""
    conn.execute(
        "UPDATE approvals SET status = ?, approver = ?, decided_at = ? WHERE id = ?",
        (APPROVED, approver, decided_at or utc_now(), approval_id),
    )


def mark_pending(conn: sqlite3.Connection, approval_id: str) -> None:
    """Reopen a stale row when the plan was restored to the bound diff."""
    conn.execute(
        "UPDATE approvals SET status = ?, decided_at = NULL, approver = NULL WHERE id = ?",
        (PENDING, approval_id),
    )


def mark_stale(conn: sqlite3.Connection, approval_id: str) -> None:
    conn.execute(
        "UPDATE approvals SET status = ? WHERE id = ?", (STALE, approval_id)
    )


def mark_expired(conn: sqlite3.Connection, approval_id: str) -> None:
    conn.execute(
        "UPDATE approvals SET status = ? WHERE id = ?", (EXPIRED, approval_id)
    )


def is_expired(
    binding: Dict[str, Any], now: Optional[datetime] = None
) -> bool:
    """Whether ``expires_at`` has passed; NULL never expires."""
    value = binding.get("expires_at")
    if not value:
        return False
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return True
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment <= (now or datetime.now(timezone.utc))


def mark_rejected(
    conn: sqlite3.Connection,
    approval_id: str,
    approver: str,
    decided_at: Optional[str] = None,
) -> None:
    """Record a refusal against the same diff the request named."""
    conn.execute(
        "UPDATE approvals SET status = ?, approver = ?, decided_at = ? WHERE id = ?",
        (REJECTED, approver, decided_at or utc_now(), approval_id),
    )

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
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union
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

#: How a decision may be used.  ``once`` authorises one completed run,
#: ``session`` authorises runs presented from the session it was bound to, and
#: ``standing`` also writes a consent row in the same transaction.
ONCE = "once"
SESSION = "session"
STANDING = "standing"
SCOPES = (ONCE, SESSION, STANDING)
DEFAULT_SCOPE = ONCE

#: A decision normally lives a day.  The per-risk override makes the riskiest
#: approvals short (an hour) and the read-only ones cheap to re-request.
DEFAULT_TTL_SECONDS = 24 * 60 * 60
RISK_TTL_SECONDS = {
    "read": 72 * 60 * 60,
    "write": DEFAULT_TTL_SECONDS,
    "external": DEFAULT_TTL_SECONDS,
    "destructive": 60 * 60,
}

_DURATIONS = (("d", 24 * 60 * 60), ("h", 60 * 60), ("m", 60), ("s", 1))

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


def ttl_seconds(risk: str, expires_in: Optional[str] = None) -> int:
    """The lifetime of a decision for ``risk``, or the explicit ``expires_in``.

    ``expires_in`` accepts the same durations consent grants use (``90s``,
    ``30m``, ``12h``, ``7d``).  Anything else is a programming error, so it
    raises ``ValueError`` instead of falling back to a default.
    """
    if expires_in is not None:
        text = str(expires_in).strip().lower()
        for unit, seconds in _DURATIONS:
            if text.endswith(unit) and text[:-1].isdigit():
                amount = int(text[:-1])
                if amount <= 0:
                    raise ValueError("expires_in must be a positive duration")
                return amount * seconds
        raise ValueError(
            "expires_in must look like 90s, 30m, 12h, or 7d (got {!r})".format(
                expires_in
            )
        )
    return RISK_TTL_SECONDS.get(str(risk or ""), DEFAULT_TTL_SECONDS)


def expiry_for(
    risk: str,
    now: Optional[datetime] = None,
    expires_in: Optional[str] = None,
) -> str:
    """The ISO timestamp a decision made at ``now`` expires at."""
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return (moment + timedelta(seconds=ttl_seconds(risk, expires_in))).isoformat()


def _as_datetime(value: Union[datetime, str, None]) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment


def receipt_payload(binding: Dict[str, Any]) -> Dict[str, Any]:
    """The fields a receipt proves, in a stable order.

    Only what the decision rests on: the canonical approval, the diff hash, and
    how the approval may be used.  Ledger bookkeeping (``created_at``,
    ``receipt_json``, ``legacy``) stays out so a receipt is a statement about
    the decision, not about the row.
    """
    return {
        "approval_id": str(binding.get("id") or ""),
        "run_id": str(binding.get("run_id") or ""),
        "step_id": binding.get("step_id"),
        "action": str(binding.get("action") or ""),
        "resource": str(binding.get("resource") or ""),
        "risk": str(binding.get("risk") or ""),
        "taint": str(binding.get("taint") or ""),
        "diff_hash": str(binding.get("diff_hash") or ""),
        "scope": str(binding.get("scope") or DEFAULT_SCOPE),
        "session_id": binding.get("session_id"),
        "status": str(binding.get("status") or ""),
        "approver": binding.get("approver"),
        "decided_at": binding.get("decided_at"),
        "expires_at": binding.get("expires_at"),
        "consumed_at": binding.get("consumed_at"),
    }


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
    *,
    scope: Optional[str] = None,
    session_id: Optional[str] = None,
    expires_at: Optional[str] = None,
    note: Optional[str] = None,
) -> int:
    """Bind the decision to the approver, the time, and how it may be used.

    ``scope``/``session_id``/``expires_at`` are optional so a caller from before
    #359 keeps working: a row written that way reads as ``once`` with no
    deadline, exactly like its pre-v38 behaviour.  Caller commits.

    Returns the number of rows updated.  ``0`` means the row was no longer
    pending (expired, stale, or already decided): the caller must treat the
    decision as unrecorded instead of flipping the run to ``approved`` (#443).

    When ``scope`` is given it is the new decision, so it replaces the old
    scope and drops a ``session_id`` the new scope does not grant.
    """
    if scope is None:
        cursor = conn.execute(
            "UPDATE approvals SET status = ?, approver = ?, decided_at = ?,"
            " scope = COALESCE(?, scope), session_id = COALESCE(?, session_id),"
            " expires_at = COALESCE(?, expires_at), note = COALESCE(?, note)"
            " WHERE id = ? AND status = ?",
            (
                APPROVED,
                approver,
                decided_at or utc_now(),
                scope,
                session_id,
                expires_at,
                note,
                approval_id,
                PENDING,
            ),
        )
    else:
        cursor = conn.execute(
            "UPDATE approvals SET status = ?, approver = ?, decided_at = ?,"
            " scope = ?, session_id = ?, expires_at = COALESCE(?, expires_at),"
            " note = COALESCE(?, note)"
            " WHERE id = ? AND status = ?",
            (
                APPROVED,
                approver,
                decided_at or utc_now(),
                scope,
                session_id,
                expires_at,
                note,
                approval_id,
                PENDING,
            ),
        )
    return cursor.rowcount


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
    binding: Dict[str, Any],
    now: Optional[Union[datetime, str]] = None,
) -> bool:
    """Whether ``expires_at`` has passed; NULL never expires.

    ``now`` may be a datetime or the ISO string an injected clock returns, so a
    test can move the clock without patching this module.
    """
    value = binding.get("expires_at")
    if not value:
        return False
    moment = _as_datetime(value)
    if moment is None:
        # An unreadable deadline fails closed: the decision is spent.
        return True
    anchor = _as_datetime(now) or datetime.now(timezone.utc)
    return moment <= anchor


def consume(
    conn: sqlite3.Connection,
    approval_id: str,
    now: Optional[str] = None,
) -> bool:
    """Spend a ``once`` approval; ``True`` only for the first caller.

    The conditional UPDATE is the single winner: two executors replaying the
    same approved run cannot both record a consumption.  Caller commits.
    """
    cursor = conn.execute(
        "UPDATE approvals SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
        (now or utc_now(), approval_id),
    )
    return cursor.rowcount == 1


def is_consumed(binding: Dict[str, Any]) -> bool:
    return bool(binding.get("consumed_at"))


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

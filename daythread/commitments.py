"""Commitment tracking: explicit confirmation, due scans, approval-gated follow-ups."""

from __future__ import annotations

import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from . import obs, runtime, syncops
from .db import canonical, json_load, row_to_dict, utc_now
from .errors import PolicyDeniedError, ValidationError

DEFAULT_POLICY = {"on_due": True, "followup_days": [1]}


def _now(now: Optional[datetime]) -> datetime:
    moment = now or datetime.now(timezone.utc)
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _parse_due(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    try:
        if len(text) == 10:
            parsed = datetime.combine(date.fromisoformat(text), datetime.min.time())
        else:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if not parsed.tzinfo:
        parsed = parsed.replace(tzinfo=timezone.utc)
    # Normalize every stored instant to UTC so lexicographic and SQLite string
    # comparisons mean the same instant regardless of the caller's offset.
    return parsed.astimezone(timezone.utc)


def _past_due(parsed: datetime, raw: Optional[str], moment: datetime) -> bool:
    # A date-only due date means "by the end of that day", so today is valid
    # even though midnight has already passed. A full timestamp must be future.
    if len(str(raw or "").strip()) == 10:
        return parsed.date() < moment.date()
    return parsed < moment


def _reached(parsed: datetime, raw: Optional[str], moment: datetime) -> bool:
    # A date-only due date is reached for the whole of that day; a timestamp is
    # reached once its instant (not its text) has passed.
    if len(str(raw or "").strip()) == 10:
        return parsed.date() <= moment.date()
    return parsed <= moment


def _row(row: sqlite3.Row) -> Dict[str, Any]:
    item = row_to_dict(row)
    item["needs_clarification"] = bool(item.get("needs_clarification"))
    item["reminder_policy"] = json_load(item.get("reminder_policy")) or dict(DEFAULT_POLICY)
    return item


def _get(conn: sqlite3.Connection, commitment_id: str) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM commitments WHERE id = ?", (commitment_id,)
    ).fetchone()
    if row is None:
        raise KeyError("commitment not found: {}".format(commitment_id))
    return _row(row)


def propose(
    conn: sqlite3.Connection,
    description: str,
    counterparty: Optional[str] = None,
    direction: str = "outbound",
    due_at: Optional[str] = None,
    now: Optional[datetime] = None,
    source: str = "user",
    fact_id: Optional[str] = None,
    run_id: Optional[str] = None,
    sensitivity: str = "normal",
) -> Dict[str, Any]:
    """Store a proposal. Nothing becomes active or reminder-eligible here."""
    description = str(description or "").strip()
    if not description:
        raise ValidationError("commitment description is required")
    if direction not in ("outbound", "inbound"):
        raise ValidationError("commitment direction must be outbound or inbound")
    if sensitivity not in ("normal", "sensitive", "secret", "health"):
        raise ValidationError("commitment sensitivity must be normal, sensitive, secret, or health")
    moment = _now(now)
    parsed = _parse_due(due_at)
    needs_clarification = bool(str(due_at or "").strip()) and parsed is None
    if parsed is not None and _past_due(parsed, due_at, moment):
        raise ValidationError("commitment due date is in the past")
    stored_due = parsed.isoformat() if parsed else None
    counterparty = str(counterparty).strip() if counterparty else None

    existing = conn.execute(
        """
        SELECT * FROM commitments
        WHERE description = ? AND COALESCE(counterparty, '') = COALESCE(?, '')
          AND COALESCE(due_at, '') = COALESCE(?, '')
        LIMIT 1
        """,
        (description, counterparty, stored_due),
    ).fetchone()
    if existing:
        if existing["direction"] != direction or existing["sensitivity"] != sensitivity:
            raise ValidationError(
                "A different commitment already uses this description, counterparty "
                "and date. Change the description or date to distinguish it."
            )
        return _row(existing)

    commitment_id = uuid4().hex
    stamp = utc_now()
    conn.execute(
        """
        INSERT INTO commitments(
            id, description, counterparty, direction, due_at, due_raw, status,
            needs_clarification, sensitivity, source, fact_id, run_id,
            reminder_policy, created_at, updated_at
        ) VALUES(?, ?, ?, ?, ?, ?, 'proposed', ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            commitment_id,
            description,
            counterparty,
            direction,
            stored_due,
            str(due_at) if needs_clarification else None,
            int(needs_clarification),
            sensitivity,
            source,
            fact_id,
            run_id,
            canonical(DEFAULT_POLICY),
            stamp,
            stamp,
        ),
    )
    syncops.record_row(conn, "commitments", commitment_id, "add")
    conn.commit()
    obs.incr(conn, "commitments.proposed")
    return _get(conn, commitment_id)


def confirm(
    conn: sqlite3.Connection,
    commitment_id: str,
    now: Optional[datetime] = None,
    due_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Only an explicit confirmation makes a commitment trackable."""
    moment = _now(now)
    item = _get(conn, commitment_id)
    if item["status"] != "proposed":
        raise ValidationError(
            "commitment {} is {}, not proposed".format(commitment_id, item["status"])
        )
    stored_due = item.get("due_at")
    clarification = bool(item.get("needs_clarification"))
    if due_at is not None:
        parsed = _parse_due(due_at)
        if parsed is None:
            raise ValidationError("commitment due date is ambiguous")
        if _past_due(parsed, due_at, moment):
            raise ValidationError("commitment due date is in the past")
        stored_due = parsed.isoformat()
        clarification = False
    elif stored_due:
        parsed = _parse_due(stored_due)
        if parsed is None:
            raise ValidationError("commitment due date is ambiguous")
        # A stored due date is a day-level fact; confirming it today is fine.
        if parsed.date() < moment.date():
            raise ValidationError("commitment due date is in the past")
    if clarification or not stored_due:
        raise ValidationError("commitment needs an unambiguous due date before confirmation")
    conn.execute(
        """
        UPDATE commitments
        SET status = 'active', due_at = ?, needs_clarification = 0,
            confirmed_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (stored_due, utc_now(), utc_now(), commitment_id),
    )
    syncops.record_row(conn, "commitments", commitment_id)
    conn.commit()
    obs.audit(conn, "commitment.confirm", target=commitment_id, detail={"status": "active"})
    obs.incr(conn, "commitments.confirmed")
    return _get(conn, commitment_id)


def list_commitments(
    conn: sqlite3.Connection, status: Optional[str] = None
) -> List[Dict[str, Any]]:
    if status:
        rows = conn.execute(
            "SELECT * FROM commitments WHERE status = ? ORDER BY created_at DESC",
            (status,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM commitments ORDER BY created_at DESC"
        ).fetchall()
    return [_row(row) for row in rows]


def snooze(
    conn: sqlite3.Connection,
    commitment_id: str,
    until: str,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    moment = _now(now)
    item = _get(conn, commitment_id)
    if item["status"] not in ("active", "snoozed"):
        raise ValidationError("only an active commitment can be snoozed")
    parsed = _parse_due(until)
    if parsed is None:
        raise ValidationError("snooze until must be an ISO date or timestamp")
    if parsed <= moment:
        raise ValidationError("snooze until must be in the future")
    conn.execute(
        "UPDATE commitments SET status = 'snoozed', snoozed_until = ?, updated_at = ? WHERE id = ?",
        (parsed.isoformat(), utc_now(), commitment_id),
    )
    syncops.record_row(conn, "commitments", commitment_id)
    conn.commit()
    obs.audit(conn, "commitment.snooze", target=commitment_id, detail={"status": "snoozed"})
    obs.incr(conn, "commitments.snoozed")
    return _get(conn, commitment_id)


def wake(
    conn: sqlite3.Connection, now: Optional[datetime] = None
) -> int:
    """Return snoozed commitments whose wake time has passed to active.

    ``snoozed_until`` may carry any UTC offset, so instants are compared after
    parsing: ``09:00+08:00`` and ``01:00+00:00`` are the same instant but sort
    far apart as strings.
    """
    moment = _now(now)
    woken = 0
    rows = conn.execute(
        """
        SELECT id, snoozed_until FROM commitments
        WHERE status = 'snoozed' AND snoozed_until IS NOT NULL
        """
    ).fetchall()
    for row in rows:
        scheduled = _parse_due(row["snoozed_until"])
        if scheduled is None or scheduled > moment:
            continue
        conn.execute(
            "UPDATE commitments SET status = 'active', snoozed_until = NULL, updated_at = ? WHERE id = ?",
            (utc_now(), row["id"]),
        )
        syncops.record_row(conn, "commitments", row["id"])
        woken += 1
    if woken:
        conn.commit()
    return woken


def drop(
    conn: sqlite3.Connection,
    commitment_id: str,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    item = _get(conn, commitment_id)
    if item["status"] == "dropped":
        return item
    conn.execute(
        "UPDATE commitments SET status = 'dropped', updated_at = ? WHERE id = ?",
        (utc_now(), commitment_id),
    )
    syncops.record_row(conn, "commitments", commitment_id)
    conn.commit()
    obs.audit(conn, "commitment.drop", target=commitment_id, detail={"status": "dropped"})
    obs.incr(conn, "commitments.dropped")
    return _get(conn, commitment_id)


def complete(
    conn: sqlite3.Connection,
    commitment_id: str,
    evidence_id: str,
    now: Optional[datetime] = None,
    source: str = "user",
) -> Dict[str, Any]:
    """Complete with evidence; a conflicting later claim needs review.

    ``source`` names who says it is done. Connector evidence is not proof of a
    human's local state: when it contradicts an active commitment it is routed
    to review instead of silently flipping the status.
    """
    if not str(evidence_id or "").strip():
        raise ValidationError("completion requires evidence")
    if source == "local":
        source = "user"
    if source not in ("user", "connector", "system"):
        raise ValidationError("completion source must be user, connector, or system")
    item = _get(conn, commitment_id)
    if item["status"] == "dropped":
        raise ValidationError("a dropped commitment cannot be completed")
    if item["status"] == "needs_review":
        return item
    connector_sourced = source == "connector" or str(evidence_id).startswith("connector:")
    if connector_sourced and item["status"] == "active":
        reason = "connector evidence needs review: {}".format(evidence_id)
        conn.execute(
            "UPDATE commitments SET status = 'needs_review', review_reason = ?, updated_at = ? WHERE id = ?",
            (reason, utc_now(), commitment_id),
        )
        syncops.record_row(conn, "commitments", commitment_id)
        conn.commit()
        obs.audit(conn, "commitment.needs_review", target=commitment_id, detail={"source": source})
        obs.incr(conn, "commitments.needs_review")
        return _get(conn, commitment_id)
    if item["status"] == "done":
        if item.get("completed_evidence_id") == evidence_id:
            return item
        reason = "conflicting completion evidence: {} then {}".format(
            item.get("completed_evidence_id"), evidence_id
        )
        conn.execute(
            "UPDATE commitments SET status = 'needs_review', review_reason = ?, updated_at = ? WHERE id = ?",
            (reason, utc_now(), commitment_id),
        )
        syncops.record_row(conn, "commitments", commitment_id)
        conn.commit()
        obs.audit(conn, "commitment.needs_review", target=commitment_id)
        obs.incr(conn, "commitments.needs_review")
        return _get(conn, commitment_id)
    conn.execute(
        """
        UPDATE commitments
        SET status = 'done', completed_evidence_id = ?, completed_source = ?,
            completed_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (evidence_id, str(source), utc_now(), utc_now(), commitment_id),
    )
    syncops.record_row(conn, "commitments", commitment_id)
    conn.commit()
    obs.audit(conn, "commitment.complete", target=commitment_id, detail={"status": "done"})
    obs.incr(conn, "commitments.completed")
    return _get(conn, commitment_id)


def scan_due(
    conn: sqlite3.Connection, now: Optional[datetime] = None
) -> List[Dict[str, Any]]:
    """Turn due commitments into candidates only; delivery stays budget-gated."""
    moment = _now(now)
    wake(conn, now=moment)
    rows = conn.execute(
        """
        SELECT * FROM commitments
        WHERE status = 'active' AND due_at IS NOT NULL
        """
    ).fetchall()
    created: List[Dict[str, Any]] = []
    from . import proactivity

    due_rows = []
    for row in rows:
        # The scan only needs the due fields; skip JSON decoding of the
        # reminder policy for every active commitment.
        if row["sensitivity"] in ("secret", "health"):
            continue
        due = _parse_due(row["due_at"])
        if due is None or not _reached(due, row["due_at"], moment):
            continue
        due_rows.append((due, row))
    due_rows.sort(key=lambda pair: pair[0])
    existing_keys = {
        (row["kind"], row["title"])
        for row in conn.execute(
            """
            SELECT kind, title FROM candidates
            WHERE date(created_at) = ?
              AND status IN ('new', 'delivered', 'accepted')
            """,
            (moment.date().isoformat(),),
        ).fetchall()
    }
    created_existing: List[tuple] = []
    entries = []
    for due, item in due_rows:
        kind = "commitment_due"
        title = "Commitment due: {}".format(item["description"])
        if due.date() < moment.date():
            kind = "commitment_followup"
            title = "Commitment follow-up: {}".format(item["description"])
        if (kind, title) in existing_keys:
            created_existing.append((kind, title))
            continue
        entries.append(
            {
                "kind": kind,
                "title": title,
                "body": {
                    "commitment_id": item["id"],
                    "due_at": item["due_at"],
                    "counterparty": item["counterparty"],
                },
                "relevance": 0.9,
                "urgency": 0.9 if kind == "commitment_due" else 0.6,
                "actionability": 0.7,
                "novelty": 0.5,
            }
        )
    with conn:
        created.extend(
            proactivity.add_candidates(conn, entries, now=moment, commit=False)
        )
    if created_existing:
        rows = {
            (row["kind"], row["title"]): row
            for row in conn.execute(
                """
                SELECT * FROM candidates
                WHERE date(created_at) = ?
                  AND status IN ('new', 'delivered', 'accepted')
                ORDER BY created_at
                """,
                (moment.date().isoformat(),),
            ).fetchall()
        }
        for key in created_existing:
            row = rows.get(key)
            if row is None:
                continue
            candidate = row_to_dict(row)
            candidate["body"] = json_load(candidate.get("body"))
            created.append(candidate)
    by_key = {(candidate["kind"], candidate["title"]): candidate for candidate in created}
    ordered = []
    seen_ids = set()
    for due, item in due_rows:
        kind = "commitment_due"
        title = "Commitment due: {}".format(item["description"])
        if due.date() < moment.date():
            kind = "commitment_followup"
            title = "Commitment follow-up: {}".format(item["description"])
        candidate = by_key.get((kind, title))
        if candidate is not None and candidate["id"] not in seen_ids:
            seen_ids.add(candidate["id"])
            ordered.append(candidate)
    return ordered

def propose_followup(
    conn: sqlite3.Connection,
    home: Path,
    commitment_id: str,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Propose the external send. It stays pending until a human approves it."""
    item = _get(conn, commitment_id)
    if item["status"] in ("dropped", "needs_review"):
        raise ValidationError("commitment is not eligible for a follow-up")
    if not item.get("counterparty"):
        raise ValidationError("commitment has no counterparty for a follow-up")
    body = "Following up on: {}.".format(item["description"])
    return runtime.propose(
        conn,
        Path(home),
        "message.send",
        {
            "to": item["counterparty"],
            "subject": "Following up: {}".format(item["description"])[:120],
            "body": body,
        },
        intent="commitment follow-up {}".format(commitment_id),
    )


def send_followup(
    conn: sqlite3.Connection,
    home: Path,
    commitment_id: str,
    run_id: str,
) -> Dict[str, Any]:
    """Send only an approved follow-up run, never an implicit one."""
    item = _get(conn, commitment_id)
    if item["status"] in ("dropped", "needs_review"):
        raise ValidationError("commitment is not eligible for a follow-up")
    run = runtime.get_run(conn, run_id)
    if run.get("state") != "approved":
        raise PolicyDeniedError(
            "commitment follow-up {} requires an approved run".format(run_id)
        )
    if str(run.get("intent") or "") != "commitment follow-up {}".format(commitment_id):
        raise PolicyDeniedError(
            "run {} is not the follow-up for commitment {}".format(run_id, commitment_id)
        )
    return runtime.execute_run(conn, Path(home), run_id)

"""Gate and review queue for extracted fact candidates (#72).

The model is not trusted to write facts.  It proposes a candidate::

    {
        "subject_type": "person",
        "subject_id": "maya",
        "predicate": "preference",
        "value": "oat milk",
        "confidence": 0.8,
        "evidence_span": {"start": 10, "end": 18} or "oat milk",
        "reason": "the speaker said so",   # optional
    }

:func:`validate_candidate` refuses an unknown predicate, a value that does not
fit the predicate, an out-of-range confidence and any span that is not exactly
present at the claimed offsets in the source text.  :func:`enqueue` stores only
validated candidates, as ``pending`` rows; when the operator has explicitly set
``extraction.auto_accept``, a high-confidence ``preference`` or ``note`` skips
the review queue through the same validation and accept transaction.  The
default is off.  :func:`accept` re-validates the stored payload, then writes the
fact, the quote from the source text as evidence (M05) and the candidate status
in one transaction; :func:`reject` writes only the status and an audit row.  A
candidate that is not accepted is never a fact, and nothing here calls a model
itself: the LLM producer and the extraction bench are later slices of #72.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import date
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from . import evidence as evidence_graph
from . import memory
from .db import canonical, get_setting, utc_now
from .errors import NotFoundError, ValidationError
from .obs import audit

#: Predicates a candidate may claim.  This starts as the deterministic
#: extractor's vocabulary so the model path widens recall on the same facts
#: instead of inventing predicates no reader knows; widening the list is a
#: deliberate change to this schema, never something the model chooses.
PREDICATES: Tuple[str, ...] = ("role", "preference", "deadline", "note")
STATUSES: Tuple[str, ...] = ("pending", "accepted", "rejected")
DEFAULT_LIST_LIMIT = 50
#: Auto-accept is opt-in and deliberately narrow: only predicates whose wrong
#: value is cheap to correct may skip review, and only at high confidence.
#: The setting is a conventional boolean; any other value keeps it off.
AUTO_ACCEPT_SETTING = "extraction.auto_accept"
AUTO_ACCEPT_PREDICATES: Tuple[str, ...] = ("preference", "note")
AUTO_ACCEPT_MIN_CONFIDENCE = 0.9
AUTO_ACCEPT_REVIEWER = "extraction.policy"

_FIELDS = (
    "subject_type",
    "subject_id",
    "predicate",
    "value",
    "confidence",
    "evidence_span",
    "reason",
)
_REQUIRED = _FIELDS[:-1]  # everything except ``reason``
_DEADLINE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _validate_confidence(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError("confidence must be a number between 0 and 1")
    number = float(value)
    if not 0.0 <= number <= 1.0:
        raise ValidationError("confidence must be between 0 and 1")
    return number


def _validate_value(predicate: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("value must be a non-empty string")
    if predicate == "deadline":
        if not _DEADLINE.match(value):
            raise ValidationError("a deadline value must be an ISO date (YYYY-MM-DD)")
        try:
            date.fromisoformat(value)
        except ValueError:
            raise ValidationError(
                "a deadline value must be a real calendar date (YYYY-MM-DD)"
            )
    return value


def _validate_fields(candidate: Any) -> Dict[str, Any]:
    """Check the candidate's shape and types; the span is checked separately."""
    if not isinstance(candidate, dict):
        raise ValidationError("a candidate must be a JSON object")
    unknown = sorted(set(candidate) - set(_FIELDS))
    if unknown:
        raise ValidationError(
            "unknown candidate field(s): {}".format(", ".join(str(name) for name in unknown))
        )
    missing = [name for name in _REQUIRED if name not in candidate]
    if missing:
        raise ValidationError("candidate is missing: {}".format(", ".join(missing)))
    subject_type = candidate["subject_type"]
    if not isinstance(subject_type, str) or subject_type not in memory.SUBJECT_TYPES:
        raise ValidationError(
            "subject_type must be one of {}".format(", ".join(memory.SUBJECT_TYPES))
        )
    subject_id = candidate["subject_id"]
    if not isinstance(subject_id, str) or not subject_id.strip():
        raise ValidationError("subject_id must be a non-empty string")
    predicate = candidate["predicate"]
    if not isinstance(predicate, str) or predicate not in PREDICATES:
        raise ValidationError(
            "predicate {!r} is not allowed; expected one of {}".format(
                predicate, ", ".join(PREDICATES)
            )
        )
    confidence = _validate_confidence(candidate["confidence"])
    reason = candidate.get("reason", "")
    if not isinstance(reason, str):
        raise ValidationError("reason must be a string")
    return {
        "subject_type": subject_type,
        "subject_id": subject_id,
        "predicate": predicate,
        "value": _validate_value(predicate, candidate["value"]),
        "confidence": confidence,
        "reason": reason,
    }


def _validate_span(span: Any, text: str) -> Dict[str, Any]:
    """Resolve a span to ``{start, end, quote}`` and prove it is in ``text``."""
    if not isinstance(text, str):
        raise ValidationError("the source text must be a string")
    if isinstance(span, str):
        if not span:
            raise ValidationError("evidence_span must not be empty")
        if not span.strip():
            raise ValidationError("evidence_span must cover some non-whitespace text")
        start = text.find(span)
        if start < 0:
            raise ValidationError("evidence_span does not occur in the source text")
        return {"start": start, "end": start + len(span), "quote": span}
    if isinstance(span, dict):
        start = span.get("start")
        end = span.get("end")
        for name, value in (("start", start), ("end", end)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError("evidence_span {} must be an integer".format(name))
        if not 0 <= start < end <= len(text):
            raise ValidationError("evidence_span offsets must be within the source text")
        actual = text[start:end]
        if not actual.strip():
            raise ValidationError("evidence_span must cover some non-whitespace text")
        quote = span.get("quote")
        if quote is not None:
            if not isinstance(quote, str):
                raise ValidationError("evidence_span quote must be a string")
            if quote != actual:
                raise ValidationError("evidence_span quote does not match the source text")
        return {"start": start, "end": end, "quote": actual}
    raise ValidationError("evidence_span must be offsets or an exact quote")


def _validate_stored_span(span: Any) -> Dict[str, Any]:
    """Re-check a stored span where the source text is no longer at hand."""
    if not isinstance(span, dict):
        raise ValidationError("stored evidence_span must be an object")
    start, end, quote = span.get("start"), span.get("end"), span.get("quote")
    if isinstance(start, bool) or isinstance(end, bool) or not isinstance(start, int) or not isinstance(end, int):
        raise ValidationError("stored evidence_span offsets must be integers")
    if start < 0 or end <= start or not isinstance(quote, str) or len(quote) != end - start:
        raise ValidationError("stored evidence_span is not a consistent span")
    if not quote.strip():
        raise ValidationError("stored evidence_span must cover some non-whitespace text")
    return {"start": start, "end": end, "quote": quote}


def validate_candidate(candidate: Any, text: str) -> Dict[str, Any]:
    """Return the normalized candidate, or raise ``ValidationError``.

    The returned dict is what the queue stores: the validated fields plus the
    resolved ``{start, end, quote}`` span.
    """
    fields = _validate_fields(candidate)
    span = _validate_span(candidate.get("evidence_span"), text)
    return dict(fields, evidence_span=span)


def _load_json(value: Any, field: str, candidate_id: str) -> Any:
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        raise ValidationError(
            "candidate {} has an unreadable {}".format(candidate_id, field)
        )


def _row(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "source_event_id": row["source_event_id"],
        "payload": _load_json(row["payload_json"], "payload_json", row["id"]),
        "status": row["status"],
        "confidence": row["confidence"],
        "evidence_span": _load_json(row["evidence_span"], "evidence_span", row["id"]),
        "model": row["model"],
        "created_at": row["created_at"],
        "reviewed_at": row["reviewed_at"],
        "reviewed_by": row["reviewed_by"],
        "fact_id": row["fact_id"],
    }


def get_candidate(conn: sqlite3.Connection, candidate_id: str) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM extraction_candidates WHERE id = ?", (candidate_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("extraction candidate not found: {}".format(candidate_id))
    return _row(row)


def list_candidates(
    conn: sqlite3.Connection,
    status: Optional[str] = None,
    limit: int = DEFAULT_LIST_LIMIT,
) -> List[Dict[str, Any]]:
    if status is not None and status not in STATUSES:
        raise ValidationError("status must be one of {}".format(", ".join(STATUSES)))
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValidationError("limit must be a positive integer")
    sql = "SELECT * FROM extraction_candidates"
    params: List[Any] = []
    if status is not None:
        sql += " WHERE status = ?"
        params.append(status)
    sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
    params.append(limit)
    return [_row(row) for row in conn.execute(sql, params)]


def _auto_accept_enabled(conn: sqlite3.Connection) -> bool:
    value = get_setting(conn, AUTO_ACCEPT_SETTING, "0") or "0"
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def enqueue(
    conn: sqlite3.Connection,
    text: str,
    candidate: Any,
    *,
    model: Optional[str] = None,
    source_event_id: Optional[str] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """Validate one candidate and store it, or raise.

    Nothing is written for an invalid candidate.  ``text`` is the exact source
    the span is checked against; only the resolved span is stored, not the
    whole text.  The row starts ``pending``.  When the operator has enabled
    ``extraction.auto_accept`` (off by default), a ``preference`` or ``note``
    at ``AUTO_ACCEPT_MIN_CONFIDENCE`` or above is accepted in the same
    transaction through the normal accept path; a failure leaves no candidate
    or fact behind when ``commit`` is true.
    """
    normalized = validate_candidate(candidate, text)
    if model is not None and (not isinstance(model, str) or not model):
        raise ValidationError("model must be a non-empty string or null")
    if source_event_id is not None and (
        not isinstance(source_event_id, str) or not source_event_id
    ):
        raise ValidationError("source_event_id must be a non-empty string or null")
    auto_accept = (
        _auto_accept_enabled(conn)
        and normalized["predicate"] in AUTO_ACCEPT_PREDICATES
        and normalized["confidence"] >= AUTO_ACCEPT_MIN_CONFIDENCE
    )
    candidate_id = uuid4().hex
    try:
        conn.execute(
            """
            INSERT INTO extraction_candidates(
                id, source_event_id, payload_json, status, confidence,
                evidence_span, model, created_at
            ) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)
            """,
            (
                candidate_id,
                source_event_id,
                canonical(normalized),
                normalized["confidence"],
                canonical(normalized["evidence_span"]),
                model,
                utc_now(),
            ),
        )
        if auto_accept:
            _accept(
                conn,
                candidate_id,
                reviewed_by=AUTO_ACCEPT_REVIEWER,
                commit=False,
                auto=True,
            )
    except Exception:
        if commit:
            conn.rollback()
        raise
    if commit:
        conn.commit()
    return get_candidate(conn, candidate_id)


def _reviewer(reviewed_by: Any) -> str:
    if not isinstance(reviewed_by, str) or not reviewed_by.strip():
        raise ValidationError("reviewed_by must be a non-empty string")
    return reviewed_by


def _accept(
    conn: sqlite3.Connection,
    candidate_id: str,
    *,
    reviewed_by: str,
    commit: bool,
    auto: bool,
) -> Dict[str, Any]:
    """Accept a pending candidate; ``auto`` records the policy as the reviewer."""
    reviewer = _reviewer(reviewed_by)
    row = get_candidate(conn, candidate_id)
    if row["status"] != "pending":
        raise ValidationError(
            "candidate {} is already {} and cannot be accepted".format(
                candidate_id, row["status"]
            )
        )
    payload = _validate_fields(row["payload"])
    span = _validate_stored_span(row["evidence_span"])
    if span != row["payload"].get("evidence_span"):
        raise ValidationError(
            "candidate {} does not match its stored evidence_span".format(candidate_id)
        )
    if payload["confidence"] != row["confidence"]:
        raise ValidationError(
            "candidate {} does not match its stored confidence".format(candidate_id)
        )
    metadata = {
        "candidate_id": candidate_id,
        "evidence_span": span,
        "model": row["model"],
    }
    if auto:
        metadata["auto_accepted"] = True
    try:
        fact = memory.add_fact(
            conn,
            payload["subject_type"],
            payload["subject_id"],
            payload["predicate"],
            payload["value"],
            confidence=payload["confidence"],
            source="extraction",
            created_by=reviewer,
            metadata=metadata,
            commit=False,
        )
        quote = evidence_graph.add_evidence(
            conn,
            source="extraction",
            kind="document",
            snippet=span["quote"],
            metadata={
                "candidate_id": candidate_id,
                "model": row["model"],
                "source_event_id": row["source_event_id"],
                "start": span["start"],
                "end": span["end"],
                "reason": payload["reason"],
            },
            commit=False,
        )
        evidence_graph.link(conn, fact["id"], quote["id"], relation="supports", commit=False)
        conn.execute(
            "UPDATE facts SET primary_evidence_id = ? WHERE id = ?",
            (quote["id"], fact["id"]),
        )
        cursor = conn.execute(
            """
            UPDATE extraction_candidates
               SET status = 'accepted', reviewed_at = ?, reviewed_by = ?, fact_id = ?
             WHERE id = ? AND status = 'pending'
            """,
            (utc_now(), reviewer, fact["id"], candidate_id),
        )
        if cursor.rowcount != 1:
            raise ValidationError(
                "candidate {} is no longer pending".format(candidate_id)
            )
        detail = {
            "fact_id": fact["id"],
            "subject_id": payload["subject_id"],
            "predicate": payload["predicate"],
            "model": row["model"],
        }
        if auto:
            detail["auto"] = True
        audit(
            conn,
            "extraction.accepted",
            actor=reviewer,
            target=candidate_id,
            detail=detail,
            commit=False,
        )
    except Exception:
        if commit:
            conn.rollback()
        raise
    if commit:
        conn.commit()
    return fact


def accept(
    conn: sqlite3.Connection,
    candidate_id: str,
    *,
    reviewed_by: str = "user",
    commit: bool = True,
) -> Dict[str, Any]:
    """Accept a pending candidate and return the fact it wrote.

    The fact, the document evidence row with the accepted quote, the
    fact/evidence link and the candidate status are one transaction: a failure
    anywhere leaves the candidate pending and writes no fact.
    """
    return _accept(
        conn,
        candidate_id,
        reviewed_by=reviewed_by,
        commit=commit,
        auto=False,
    )


def reject(
    conn: sqlite3.Connection,
    candidate_id: str,
    *,
    reviewed_by: str = "user",
    reason: str = "",
    commit: bool = True,
) -> Dict[str, Any]:
    """Reject a pending candidate; no fact or evidence row is written."""
    reviewer = _reviewer(reviewed_by)
    if not isinstance(reason, str):
        raise ValidationError("reason must be a string")
    row = get_candidate(conn, candidate_id)
    if row["status"] != "pending":
        raise ValidationError(
            "candidate {} is already {} and cannot be rejected".format(
                candidate_id, row["status"]
            )
        )
    try:
        cursor = conn.execute(
            """
            UPDATE extraction_candidates
               SET status = 'rejected', reviewed_at = ?, reviewed_by = ?
             WHERE id = ? AND status = 'pending'
            """,
            (utc_now(), reviewer, candidate_id),
        )
        if cursor.rowcount != 1:
            raise ValidationError(
                "candidate {} is no longer pending".format(candidate_id)
            )
        audit(
            conn,
            "extraction.rejected",
            actor=reviewer,
            target=candidate_id,
            detail={
                "predicate": (row["payload"] or {}).get("predicate"),
                "model": row["model"],
                "reason": reason,
            },
            commit=False,
        )
    except Exception:
        if commit:
            conn.rollback()
        raise
    if commit:
        conn.commit()
    return get_candidate(conn, candidate_id)

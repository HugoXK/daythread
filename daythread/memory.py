"""Living memory: structured facts, history, extraction, and tombstones."""

from __future__ import annotations

import atexit
import hashlib
import math
import os
import re
import sqlite3
from datetime import datetime, timezone
from time import perf_counter
from typing import Any, Dict, List, Optional, Sequence, Tuple, cast
from uuid import uuid4

from . import entities, obs, syncops
from . import evidence as evidence_graph
from . import sensitivity as sensitive_fields
from .db import canonical, get_setting, json_load, row_to_dict, transaction, utc_now
from .errors import DaythreadError, KeyUnavailable
from .ledger import append_event, event_append_lock

SUBJECT_TYPES = ("self", "person", "project", "org", "routine", "goal")
SENSITIVITIES = ("normal", "pii", "health", "secret")
TAINTS = ("trusted", "untrusted")

# Lifecycle settings (#74). Every read goes through ``_setting_float`` so a
# misconfigured value is clamped, never applied verbatim.
HALF_LIFE_SETTING = "memory.half_life_days"
ARCHIVE_THRESHOLD_SETTING = "memory.archive_threshold"
ARCHIVE_AFTER_SETTING = "memory.archive_after_days"

DEFAULT_HALF_LIFE_DAYS = 30.0
DEFAULT_ARCHIVE_THRESHOLD = 0.2
DEFAULT_ARCHIVE_AFTER_DAYS = 90.0
HALF_LIFE_BOUNDS = (1.0, 3650.0)
ARCHIVE_THRESHOLD_BOUNDS = (0.0, 1.0)
ARCHIVE_AFTER_BOUNDS = (0.0, 3650.0)
MIN_SCORE = 0.01
MAX_SCORE = 2.0

# Hybrid retrieval (#67). Every weight is a bounded constant: no fact value,
# tag, or caller input can push a component outside 0..1, so a malicious fact
# cannot boost itself.
SEARCH_FORMAT = "daythread.fact_search.v1"
RRF_K = 60
SEARCH_CANDIDATE_LIMIT = 200
SEARCH_LIMIT_DEFAULT = 20
SEARCH_RECENT_BACKFILL_MIN = 5
SEARCH_RECENT_LIMIT = 20
SUBJECT_CAP_DEFAULT = 2
SUBJECT_CAP_BOUNDS = (1.0, 10.0)
SEARCH_SUBJECT_CAP_SETTING = "memory.search_subject_cap"
SEARCH_SOURCE_WEIGHTS = {"lexical": 1.0, "filter": 0.9, "semantic": 0.8, "recent": 0.3}
SEARCH_SOURCES = ("lexical", "filter", "semantic", "recent")
# The fallback embedding is a hashed n-gram vector: unrelated text scores near
# zero and a paraphrase scores several tenths, so this floor keeps noise out of
# the candidate list while still admitting a match the lexical path missed.
SEARCH_SEMANTIC_MIN_SCORE = 0.2
SEARCH_WEIGHTS = {
    "rrf": 0.55,
    "confidence": 0.15,
    "recency": 0.15,
    "access": 0.10,
    "provenance": 0.05,
}
# Provenance quality is a bounded creator prior, not a content signal.
PROVENANCE_QUALITY = {
    "user": 1.0,
    "cli": 1.0,
    "import": 0.6,
    "tool": 0.6,
    "extractor": 0.5,
    "mcp": 0.5,
}

CONFLICT_MODES = ("keep", "merge", "time_range")


def _decrypt_fact_columns(conn: sqlite3.Connection, fact_id: str, sensitivity: str, enc_version: int, object_text: Any, metadata_text: Any) -> Tuple[Any, Any]:
    """Decrypt encrypted object/metadata; legacy enc_version=0 stays plaintext."""
    prefix = sensitive_fields.ENVELOPE_PREFIX
    if enc_version <= 0:
        for column, raw in (("object", object_text), ("metadata", metadata_text)):
            if isinstance(raw, str) and raw.startswith(prefix):
                raise sensitive_fields.DecryptionError(
                    "cannot decrypt {} for row {}".format(column, fact_id)
                )
        return object_text, metadata_text
    try:
        ring = sensitive_fields.keyring_for_connection(conn)
        key = ring.cached_key(sensitivity, enc_version)
        decrypted = []
        for column, raw in (("object", object_text), ("metadata", metadata_text)):
            if not isinstance(raw, str) or not raw.startswith(prefix):
                raise sensitive_fields.DecryptionError(
                    "cannot decrypt {} for row {}".format(column, fact_id)
                )
            decrypted.append(
                sensitive_fields.decrypt_field(
                    key,
                    raw,
                    table="facts",
                    column=column,
                    row_id=fact_id,
                    sensitivity=sensitivity,
                    version=enc_version,
                )
            )
        return decrypted[0], decrypted[1]
    except sensitive_fields.DecryptionError:
        raise
    except Exception:  # noqa: BLE001 - crypto/key failures fail closed
        raise sensitive_fields.DecryptionError(
            "cannot decrypt object for row {}".format(fact_id)
        ) from None


def _encrypt_fact_columns(conn: sqlite3.Connection, fact_id: str, sensitivity: str, object_text: str, metadata_text: str, *, commit: bool = True) -> Tuple[int, str, str]:
    """Encrypt facts.object and facts.metadata at the active partition version."""
    try:
        ring = sensitive_fields.keyring_for_connection(conn)
        version = ring.ensure_key(sensitivity, commit=commit)
        key = ring.cached_key(sensitivity, version)
        return (
            version,
            sensitive_fields.encrypt_field(
                key,
                object_text,
                table="facts",
                column="object",
                row_id=fact_id,
                sensitivity=sensitivity,
                version=version,
            ),
            sensitive_fields.encrypt_field(
                key,
                metadata_text,
                table="facts",
                column="metadata",
                row_id=fact_id,
                sensitivity=sensitivity,
                version=version,
            ),
        )
    except DaythreadError:
        raise
    except Exception:  # noqa: BLE001 - key failures never fall back to plaintext
        raise KeyUnavailable(
            "sensitive key unavailable for row {}".format(fact_id)
        ) from None


def decrypt_fact_columns(
    conn: sqlite3.Connection, record: Dict[str, Any]
) -> Dict[str, Any]:
    """Decrypt raw stored object/metadata fields in a fact row dict (export)."""
    enc_version = int(record.get("enc_version") or 0)
    prefix = sensitive_fields.ENVELOPE_PREFIX
    if enc_version <= 0 and not any(
        isinstance(record.get(column), str)
        and record.get(column, "").startswith(prefix)
        for column in ("object", "metadata")
    ):
        return record
    record["object"], record["metadata"] = _decrypt_fact_columns(
        conn, str(record.get("id")), record.get("sensitivity") or "normal",
        enc_version, record.get("object"), record.get("metadata"),
    )
    return record


def _row_to_fact(row: sqlite3.Row, conn: Optional[sqlite3.Connection] = None, plain: Optional[Tuple[Any, Any]] = None) -> Dict[str, Any]:
    fact = row_to_dict(row)
    if plain is not None:
        fact["object"], fact["metadata"] = plain
    else:
        if conn is not None:
            fact["object"], fact["metadata"] = _decrypt_fact_columns(
                conn,
                str(fact.get("id")),
                fact.get("sensitivity") or "normal",
                int(fact.get("enc_version") or 0),
                fact.get("object"),
                fact.get("metadata"),
            )
        fact["object"] = json_load(fact["object"])
    fact["provenance"] = json_load(fact["provenance"])
    fact["confidence"] = float(fact["confidence"])
    for key, default in (
        ("tags", []),
        ("metadata", {}),
        ("score", 1.0),
        ("importance", 0.5),
        ("decay_base", 1.0),
    ):
        if key in fact:
            if key == "metadata" and plain is not None:
                continue
            fact[key] = json_load(fact[key]) if key not in ("score", "importance", "decay_base") else float(fact[key])
        else:
            fact[key] = default
    for key in ("pinned", "decay_exempt"):
        fact[key] = bool(fact.get(key) or 0)
    for key in ("archived_at", "last_decayed_at", "last_decay_factor"):
        fact.setdefault(key, None)
    if fact["last_decay_factor"] is not None:
        fact["last_decay_factor"] = float(fact["last_decay_factor"])
    return fact


def _validate_common(subject_type: str, subject_id: str, predicate: str, confidence: float) -> None:
    if not isinstance(subject_type, str) or subject_type not in SUBJECT_TYPES:
        raise ValueError("subject_type must be one of {}".format(", ".join(SUBJECT_TYPES)))
    if (
        not isinstance(subject_id, str)
        or not subject_id
        or not isinstance(predicate, str)
        or not predicate
    ):
        raise ValueError("subject_id and predicate are required")
    if isinstance(confidence, bool):
        raise ValueError("confidence must be between 0 and 1")
    try:
        value = float(confidence)
    except (TypeError, ValueError):
        raise ValueError("confidence must be between 0 and 1")
    if not (0.0 <= value <= 1.0):
        raise ValueError("confidence must be between 0 and 1")


def _validate_importance(importance: Any) -> float:
    try:
        value = float(importance)
    except (TypeError, ValueError):
        raise ValueError("importance must be a number between 0 and 1")
    if isinstance(importance, bool) or not (0.0 <= value <= 1.0):
        raise ValueError("importance must be between 0 and 1")
    return value


def _parse_ts(value: Any) -> Optional[datetime]:
    """Parse a stored timestamp; ``None`` means unreadable, not fatal."""
    if isinstance(value, datetime):
        parsed = value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _age_days(anchor: Any, now: datetime) -> Optional[float]:
    parsed = _parse_ts(anchor)
    if parsed is None:
        return None
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return max((now - parsed).total_seconds() / 86400.0, 0.0)


def _decay_anchor(fact: Dict[str, Any]) -> Any:
    """The instant a fact's decay clock starts: last content/access touch.

    ``last_decayed_at`` is deliberately not used here, otherwise every decay
    run would reset the clock and a fact would never decay.
    """
    candidates = [_parse_ts(fact.get("updated_at")), _parse_ts(fact.get("last_accessed_at"))]
    known = [item for item in candidates if item is not None]
    return max(known) if known else None


def _setting_float(
    conn: sqlite3.Connection,
    key: str,
    default: float,
    bounds: Tuple[float, float],
) -> float:
    raw = get_setting(conn, key)
    try:
        value = float(raw) if raw is not None else default
    except (TypeError, ValueError):
        value = default
    if not math.isfinite(value):
        value = default
    low, high = bounds
    return min(max(value, low), high)


def _setting_bool(conn: sqlite3.Connection, key: str, default: bool = False) -> bool:
    raw = get_setting(conn, key)
    if raw is None:
        return bool(default)
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _clamped_override(
    value: float, default: float, bounds: Tuple[float, float]
) -> float:
    """Clamp an explicit threshold; an invalid value falls back to default."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = default
    if not math.isfinite(number):
        number = default
    low, high = bounds
    return min(max(number, low), high)


def _half_life(conn: sqlite3.Connection, half_life_days: Optional[float]) -> float:
    if half_life_days is None:
        return _setting_float(
            conn, HALF_LIFE_SETTING, DEFAULT_HALF_LIFE_DAYS, HALF_LIFE_BOUNDS
        )
    value = float(half_life_days)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("half_life_days must be a positive number")
    low, high = HALF_LIFE_BOUNDS
    return min(max(value, low), high)


def _score_for(base: float, age: Optional[float], half_life: float, importance: float) -> float:
    """``base * 0.5^(age/half_life) * importance``, floored at ``MIN_SCORE``."""
    factor = 1.0 if age is None else 0.5 ** (max(age, 0.0) / half_life)
    return round(max(float(base) * factor * float(importance), MIN_SCORE), 6)


def add_fact(
    conn: sqlite3.Connection,
    subject_type: str,
    subject_id: str,
    predicate: str,
    value: Any,
    confidence: float = 0.8,
    source: str = "user",
    created_by: str = "user",
    valid_from: Optional[str] = None,
    taint: str = "trusted",
    sensitivity: str = "normal",
    tags: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    supersedes: Optional[str] = None,
    importance: float = 0.5,
    pinned: bool = False,
    decay_exempt: bool = False,
    commit: bool = True,
) -> Dict[str, Any]:
    """Create a fact.

    ``commit`` is for callers that already own a transaction (the conflict
    resolver); the public default keeps the historical one-call-one-fact API.
    """
    _validate_common(subject_type, subject_id, predicate, confidence)
    if sensitivity not in SENSITIVITIES:
        raise ValueError("sensitivity must be one of {}".format(", ".join(SENSITIVITIES)))
    for name, flag in (("pinned", pinned), ("decay_exempt", decay_exempt)):
        if not isinstance(flag, bool):
            raise ValueError("{} must be a boolean".format(name))
    importance = _validate_importance(importance)
    if tags is not None and (
        not isinstance(tags, list)
        or not all(isinstance(tag, str) for tag in tags)
    ):
        raise ValueError("tags must be a list of strings")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if valid_from is not None:
        parsed_from = _parse_ts(valid_from)
        if parsed_from is None:
            raise ValueError("valid_from must be a valid timestamp")
        valid_from = parsed_from.isoformat()

    old: Optional[Dict[str, Any]] = None
    if supersedes:
        old = get_fact(conn, supersedes)
        if old["deleted_at"] or old["superseded_by"]:
            raise ValueError("cannot supersede an inactive fact: {}".format(supersedes))

    fact_id = uuid4().hex
    stored_object = canonical(value)
    stored_metadata = canonical(dict(metadata or {}))
    enc_version = 0
    if sensitivity in sensitive_fields.SENSITIVITIES:
        enc_version, stored_object, stored_metadata = _encrypt_fact_columns(
            conn, fact_id, sensitivity, stored_object, stored_metadata,
            commit=commit,
        )

    with event_append_lock():
        event = append_event(
            conn,
            source=source,
            kind="fact.added",
            payload={
                "subject_type": subject_type,
                "subject_id": subject_id,
                "predicate": predicate,
                "value": _event_value(value, sensitivity),
                "sensitivity": sensitivity,
                "supersedes": supersedes,
            },
            taint=taint,
            commit=commit,
        )
        now = utc_now()
        # Resolve the subject to its entity in the same transaction as the fact
        # (#69 slice B). Exact normalized match only: a new spelling creates a new
        # entity that the merge slice can join later, so a fact is never silently
        # filed under someone else's identity. ``subject_id`` stays as written.
        entity = entities.resolve_or_create(
            conn, subject_type, subject_id, source="write", commit=False
        )
        conn.execute(
            """
            INSERT INTO facts(
                id, subject_type, subject_id, entity_id, predicate, object, confidence,
                provenance, valid_from, valid_to, superseded_by, created_by,
                deleted_at, updated_at, recorded_at, sensitivity, tags, metadata,
                enc_version, score, last_accessed_at, supersedes, pinned, importance,
                archived_at, decay_exempt, last_decayed_at, last_decay_factor, decay_base
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL, ?)
            """,
            (
                fact_id,
                subject_type,
                subject_id,
                entity["id"],
                predicate,
                stored_object,
                float(confidence),
                canonical([event["id"]]),
                valid_from or now,
                created_by,
                now,
                now,
                sensitivity,
                canonical(list(tags or [])),
                stored_metadata,
                enc_version,
                _score_for(1.0, None, 1.0, importance),
                None,
                supersedes,
                1 if pinned else 0,
                importance,
                1 if decay_exempt else 0,
                1.0,
            ),
        )
        # Every fact gets evidence at creation time (#71). The snippet is the event
        # payload this fact was born from, clipped; for a sensitive fact the readable
        # snippet never leaves the fact table, only the hash and the source survive.
        if sensitivity in ("secret", "health"):
            snippet = "[redacted: sensitivity={}]".format(sensitivity)
        else:
            snippet = "{} = {}".format(predicate, canonical(value))
        evidence_row = evidence_graph.add_evidence(
            conn,
            source=source,
            kind="event",
            snippet=snippet,
            taint=taint,
            ts=now,
            metadata={
                "event_id": event["id"],
                "subject_id": subject_id,
                "predicate": predicate,
                "sensitivity": sensitivity,
            },
            commit=False,
        )
        evidence_graph.link(conn, fact_id, evidence_row["id"], commit=False)
        conn.execute(
            "UPDATE facts SET primary_evidence_id = ? WHERE id = ?",
            (evidence_row["id"], fact_id),
        )
        # One durable op per mutation (#77), in this same transaction: a fact
        # that lands without its op is invisible to every other device.
        syncops.record_row(conn, "facts", fact_id, "add", base_version=0)
        if commit:
            conn.commit()
        row = conn.execute("SELECT * FROM facts WHERE id = ?", (fact_id,)).fetchone()
        if sensitivity in sensitive_fields.SENSITIVITIES:
            fact = _row_to_fact(row, plain=(value, dict(metadata or {})))
        else:
            fact = _row_to_fact(row)

        if old is not None:
            assert supersedes is not None
            conn.execute(
                "UPDATE facts SET superseded_by = ?, valid_to = ?, updated_at = ? WHERE id = ?",
                (fact_id, now, now, supersedes),
            )
            syncops.record_row(conn, "facts", old["id"], "update")
            old_after = get_fact(conn, supersedes)
            _append_history(
                conn, supersedes, event["id"], "supersede", old, old_after,
                recorded_at=now,
            )
        _append_history(
            conn, fact_id, event["id"], "add", None, fact, recorded_at=now
        )
        if commit:
            conn.commit()
        # ``resolved_by`` says how write-time resolution placed this fact
        # (``alias``, ``canonical_name``, ``created``, ``created_without_alias``).
        # After a merge (#306) that is the difference between landing on the
        # joined entity and silently creating a second one for the old spelling,
        # so the caller gets it without a second query.
        return dict(fact, resolved_by=entity["resolved_by"])


def get_fact(conn: sqlite3.Connection, fact_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM facts WHERE id = ?", (fact_id,)).fetchone()
    if row is None:
        raise KeyError("fact not found: {}".format(fact_id))
    return _row_to_fact(row, conn)


def list_facts(
    conn: sqlite3.Connection,
    subject_type: Optional[str] = None,
    subject_id: Optional[str] = None,
    include_deleted: bool = False,
    include_superseded: bool = False,
    include_sensitive: bool = False,
    include_archived: bool = False,
    limit: Optional[int] = None,
    offset: int = 0,
    before: Optional[Tuple[str, str]] = None,
) -> List[Dict[str, Any]]:
    clauses = []
    params: List[Any] = []
    if subject_type:
        clauses.append("subject_type = ?")
        params.append(subject_type)
    if subject_id:
        clauses.append("subject_id = ?")
        params.append(subject_id)
    if not include_deleted:
        clauses.append("deleted_at IS NULL")
    if not include_superseded:
        clauses.append("superseded_by IS NULL")
    if not include_sensitive:
        clauses.append("sensitivity NOT IN ('secret', 'health')")
    if not include_archived:
        clauses.append("archived_at IS NULL")
    if before is not None:
        # #106: keyset, not offset. ``updated_at`` is second-resolution, so the
        # id is the tiebreaker and the order is total.
        clauses.append("(updated_at < ? OR (updated_at = ? AND id < ?))")
        params.extend([before[0], before[0], before[1]])
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    sql = "SELECT * FROM facts{} ORDER BY updated_at DESC, id DESC".format(where)
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params = list(params) + [max(int(limit), 0), max(int(offset), 0)]
    rows = conn.execute(sql, params).fetchall()
    return [_row_to_fact(row, conn) for row in rows]


def edit_fact(
    conn: sqlite3.Connection,
    fact_id: str,
    value: Any = None,
    confidence: Optional[float] = None,
    tags: Optional[List[str]] = None,
    sensitivity: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    predicate: Optional[str] = None,
    taint: Optional[str] = None,
    confirmed: bool = True,
) -> Dict[str, Any]:
    """Edit a fact in place.

    ``confirmed`` stamps ``metadata.user_confirmed``: the surfaces that carry a
    person's decision (CLI, API, UI) keep the default, while the importer passes
    ``confirmed=False`` so a re-import can tell an imported value from a value
    someone deliberately chose. ``taint`` can only move toward ``untrusted``.
    """
    before = get_fact(conn, fact_id)
    if before["deleted_at"]:
        raise ValueError("cannot edit a deleted fact")
    if sensitivity is not None and sensitivity not in SENSITIVITIES:
        raise ValueError("sensitivity must be one of {}".format(", ".join(SENSITIVITIES)))
    if predicate is not None and (
        not isinstance(predicate, str) or not predicate.strip()
    ):
        raise ValueError("predicate must not be empty")
    if taint is not None and taint not in TAINTS:
        raise ValueError("taint must be one of {}".format(", ".join(TAINTS)))
    if confirmed:
        metadata = dict(metadata) if metadata is not None else dict(before.get("metadata") or {})
        metadata["user_confirmed"] = {"at": utc_now(), "via": "edit"}
    if taint is not None and (before.get("metadata") or {}).get("taint") == "untrusted":
        # Monotonic: an edit cannot turn an untrusted row trusted again.
        taint = "untrusted"
    if taint is not None:
        metadata = dict(metadata) if metadata is not None else dict(before.get("metadata") or {})
        metadata["taint"] = taint

    explicit: List[Tuple[str, Any]] = []
    if value is not None:
        explicit.append(("object", canonical(value)))
    if predicate is not None:
        explicit.append(("predicate", predicate.strip()))
    if confidence is not None:
        if isinstance(confidence, bool):
            raise ValueError("confidence must be between 0 and 1")
        try:
            new_confidence = float(confidence)
        except (TypeError, ValueError):
            raise ValueError("confidence must be between 0 and 1")
        if not math.isfinite(new_confidence) or not (0.0 <= new_confidence <= 1.0):
            raise ValueError("confidence must be between 0 and 1")
        explicit.append(("confidence", new_confidence))
    if tags is not None:
        if not isinstance(tags, list) or not all(
            isinstance(tag, str) for tag in tags
        ):
            raise ValueError("tags must be a list of strings")
        explicit.append(("tags", canonical(tags)))
    if sensitivity is not None:
        explicit.append(("sensitivity", sensitivity))
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        explicit.append(("metadata", canonical(metadata)))

    final_sensitivity = sensitivity if sensitivity is not None else before["sensitivity"]
    stored: Dict[str, Any] = {}
    if final_sensitivity in sensitive_fields.SENSITIVITIES:
        final_metadata = metadata if metadata is not None else dict(before.get("metadata") or {})
        version, enc_obj, enc_meta = _encrypt_fact_columns(
            conn, fact_id, final_sensitivity,
            canonical(value if value is not None else before["object"]),
            canonical(dict(final_metadata)),
        )
        stored = {"object": enc_obj, "metadata": enc_meta, "enc_version": version}
    elif before["sensitivity"] in sensitive_fields.SENSITIVITIES:
        plain_obj = canonical(value) if value is not None else canonical(before["object"])
        plain_meta = (
            canonical(metadata) if metadata is not None
            else canonical(dict(before.get("metadata") or {}))
        )
        stored = {"object": plain_obj, "metadata": plain_meta, "enc_version": 0}

    event = append_event(
        conn,
        source="user",
        kind="fact.updated",
        payload={"fact_id": fact_id, "fields": [column for column, _ in explicit]},
        taint=taint or (metadata or before.get("metadata") or {}).get("taint", "trusted"),
    )
    updates: List[str] = []
    params: List[Any] = []
    order = [column for column, _ in explicit]
    values = {column: item for column, item in explicit}
    for column, item in stored.items():
        values[column] = item
        if column not in order:
            order.append(column)
    for column in order:
        updates.append("{} = ?".format(column))
        params.append(values[column])
    now = utc_now()
    updates.append("updated_at = ?")
    params.append(now)
    provenance = list(before["provenance"]) + [event["id"]]
    updates.append("provenance = ?")
    params.append(canonical(provenance))
    params.append(fact_id)
    conn.execute(
        "UPDATE facts SET {} WHERE id = ?".format(", ".join(updates)), params
    )
    if (
        final_sensitivity in sensitive_fields.SENSITIVITIES
        and before["sensitivity"] != final_sensitivity
    ):
        placeholder = "[redacted: sensitivity={}]".format(final_sensitivity)
        conn.execute(
            "UPDATE evidence SET snippet = ? WHERE id IN "
            "(SELECT evidence_id FROM fact_evidence WHERE fact_id = ?) AND snippet != ?",
            (placeholder, fact_id, placeholder),
        )
    syncops.record_row(conn, "facts", fact_id, "update", previous=before)
    conn.commit()
    after = get_fact(conn, fact_id)
    _append_history(conn, fact_id, event["id"], "update", before, after)
    conn.commit()
    return after


def delete_fact(conn: sqlite3.Connection, fact_id: str) -> Dict[str, Any]:
    fact = get_fact(conn, fact_id)
    if fact["deleted_at"]:
        return fact
    event = append_event(
        conn,
        source="user",
        kind="fact.deleted",
        payload={"fact_id": fact_id},
    )
    now = utc_now()
    conn.execute(
        "UPDATE facts SET deleted_at = ?, updated_at = ? WHERE id = ?",
        (now, now, fact_id),
    )
    # A tombstone must not leave a readable snippet behind (#71): blank the
    # snippets only this fact used, keep every content hash for the audit trail.
    evidence_graph.redact_fact(conn, fact_id)
    # A delete travels as an op with a version, never as "missing from the
    # payload": omission cannot outrank a tombstone, and a stale re-add loses
    # to it until it carries a strictly newer base version.
    syncops.record_tombstone(conn, "facts", fact_id, {"id": fact_id, "deleted_at": now})
    conn.commit()
    after = get_fact(conn, fact_id)
    _append_history(conn, fact_id, event["id"], "delete", fact, after)
    conn.commit()
    return after


def supersede_fact(
    conn: sqlite3.Connection,
    fact_id: str,
    value: Any,
    confidence: float = 0.9,
    source: str = "user",
) -> Dict[str, Any]:
    old = get_fact(conn, fact_id)
    return add_fact(
        conn,
        old["subject_type"],
        old["subject_id"],
        old["predicate"],
        value,
        confidence=confidence,
        source=source,
        supersedes=fact_id,
    )


# --------------------------------------------------------------------------- #
# Lifecycle: pinning, importance, archive tiers, and decay (#74)
# --------------------------------------------------------------------------- #


def _record_lifecycle(
    conn: sqlite3.Connection,
    fact: Dict[str, Any],
    action: str,
    event_kind: str,
    audit_action: str,
    detail: Optional[Dict[str, Any]] = None,
    before: Optional[Dict[str, Any]] = None,
    actor: str = "user",
    audit: bool = True,
) -> None:
    # commit=False keeps the row write, the event, the history row and the sync
    # op in one transaction: a lifecycle change that reaches the database
    # without its op is invisible to every peer and never travels in a delta.
    event = append_event(
        conn,
        source=actor,
        kind=event_kind,
        payload={"fact_id": fact["id"]},
        commit=False,
    )
    _append_history(conn, fact["id"], event["id"], action, before, fact)
    syncops.record_row(conn, "facts", fact["id"], "update")
    conn.commit()
    if audit:
        obs.audit(
            conn,
            audit_action,
            actor=actor,
            target=fact["id"],
            detail=detail or {},
        )


def pin_fact(conn: sqlite3.Connection, fact_id: str, pinned: bool = True) -> Dict[str, Any]:
    if not isinstance(pinned, bool):
        raise ValueError("pinned must be a boolean")
    fact = get_fact(conn, fact_id)
    if fact["deleted_at"]:
        raise ValueError("cannot pin a deleted fact")
    if bool(fact["pinned"]) == bool(pinned):
        return fact
    before = fact
    conn.execute("UPDATE facts SET pinned = ? WHERE id = ?", (1 if pinned else 0, fact_id))
    after = get_fact(conn, fact_id)
    _record_lifecycle(
        conn,
        after,
        "pin" if pinned else "unpin",
        "memory.pinned",
        "memory.pinned",
        {"pinned": bool(pinned)},
        before=before,
    )
    obs.set_metric(conn, "memory.pinned", float(lifecycle_stats(conn)["pinned"]))
    return after


def set_decay_exempt(
    conn: sqlite3.Connection, fact_id: str, exempt: bool = True
) -> Dict[str, Any]:
    if not isinstance(exempt, bool):
        raise ValueError("decay_exempt must be a boolean")
    fact = get_fact(conn, fact_id)
    if fact["deleted_at"]:
        raise ValueError("cannot change decay exemption on a deleted fact")
    if bool(fact["decay_exempt"]) == bool(exempt):
        return fact
    before = fact
    conn.execute(
        "UPDATE facts SET decay_exempt = ? WHERE id = ?", (1 if exempt else 0, fact_id)
    )
    after = get_fact(conn, fact_id)
    _record_lifecycle(
        conn,
        after,
        "decay_exempt" if exempt else "decay_exempt_off",
        "memory.decay_exempt",
        "memory.decay_exempt",
        {"decay_exempt": bool(exempt)},
        before=before,
    )
    return after


def set_importance(
    conn: sqlite3.Connection, fact_id: str, importance: float
) -> Dict[str, Any]:
    fact = get_fact(conn, fact_id)
    if fact["deleted_at"]:
        raise ValueError("cannot set importance on a deleted fact")
    value = _validate_importance(importance)
    half_life = _half_life(conn, None)
    age = (
        None
        if fact["archived_at"] or fact["pinned"] or fact["decay_exempt"]
        else _age_days(_decay_anchor(fact), datetime.now(timezone.utc))
    )
    score = _score_for(fact["decay_base"], age, half_life, value)
    conn.execute(
        "UPDATE facts SET importance = ?, score = ? WHERE id = ?",
        (value, score, fact_id),
    )
    after = get_fact(conn, fact_id)
    _record_lifecycle(
        conn,
        after,
        "importance",
        "memory.importance",
        "memory.importance",
        {"importance": value},
        before=fact,
    )
    return after


def archive_fact(
    conn: sqlite3.Connection, fact_id: str, reason: Optional[str] = None
) -> Dict[str, Any]:
    fact = get_fact(conn, fact_id)
    if fact["deleted_at"]:
        raise ValueError("cannot archive a deleted fact")
    if fact["archived_at"]:
        return fact
    before = fact
    conn.execute("UPDATE facts SET archived_at = ? WHERE id = ?", (utc_now(), fact_id))
    after = get_fact(conn, fact_id)
    _record_lifecycle(
        conn,
        after,
        "archive",
        "memory.archived",
        "memory.archived",
        {"reason": reason or ""},
        before=before,
    )
    obs.set_metric(conn, "memory.archived", float(lifecycle_stats(conn)["archived"]))
    return after


def restore_fact(conn: sqlite3.Connection, fact_id: str) -> Dict[str, Any]:
    fact = get_fact(conn, fact_id)
    if fact["deleted_at"]:
        raise ValueError("cannot restore a deleted fact")
    if not fact["archived_at"]:
        return fact
    before = fact
    now = utc_now()
    score = max(float(fact["importance"]), MIN_SCORE)
    conn.execute(
        """
        UPDATE facts SET archived_at = NULL, last_accessed_at = ?, decay_base = 1.0,
            score = ?, last_decayed_at = NULL, last_decay_factor = NULL
        WHERE id = ?
        """,
        (now, round(score, 6), fact_id),
    )
    after = get_fact(conn, fact_id)
    _record_lifecycle(
        conn,
        after,
        "restore",
        "memory.restored",
        "memory.restored",
        {},
        before=before,
    )
    obs.set_metric(conn, "memory.archived", float(lifecycle_stats(conn)["archived"]))
    return after


def decay(
    conn: sqlite3.Connection,
    half_life_days: Optional[float] = None,
    now: Optional[datetime] = None,
) -> int:
    """Recompute every unpinned fact's score from its decay base.

    Idempotent for a given ``now``: the result is recomputed from ``decay_base``
    and ``updated_at`` rather than multiplied into the previous score, so a
    retried maintenance run cannot over-decay a fact. Pinned and decay-exempt
    facts are untouched; unreadable timestamps are skipped and counted.
    """
    half_life = _half_life(conn, half_life_days)
    moment = now or datetime.now(timezone.utc)
    updated = 0
    skipped = 0
    for row in conn.execute(
        "SELECT * FROM facts WHERE deleted_at IS NULL"
    ).fetchall():
        fact = _row_to_fact(row, conn)
        if fact["archived_at"]:
            # The archive tier is a stable snapshot; restoring resets its clock.
            continue
        if fact["pinned"] or fact["decay_exempt"]:
            skipped += 1
            continue
        age = _age_days(_decay_anchor(fact), moment)
        if age is None:
            skipped += 1
            continue
        factor = 0.5 ** (age / half_life)
        score = max(float(fact["decay_base"]) * factor * fact["importance"], MIN_SCORE)
        conn.execute(
            "UPDATE facts SET score = ?, last_decayed_at = ?, last_decay_factor = ? WHERE id = ?",
            (round(score, 6), moment.replace(microsecond=0).isoformat(), round(factor, 6), fact["id"]),
        )
        updated += 1
    conn.commit()
    obs.incr(conn, "memory.decayed", updated)
    if skipped:
        obs.incr(conn, "memory.decay_skipped", skipped)
    return updated


def _open_conflict_fact_ids(
    conn: sqlite3.Connection, now: Optional[datetime] = None
) -> set:
    """Facts that currently belong to an open conflict cluster.

    Includes sensitive clusters so a secret conflict is protected too, and
    consults the persisted status so a cluster resolved as a time range is not
    held forever merely because its intervals still touch.
    """
    blocked = set()
    for cluster in list_conflict_clusters(conn, include_sensitive=True, now=now):
        if cluster["status"] == "open":
            blocked.update(cluster.get("member_ids") or [])
    return blocked


def archive_stale(
    conn: sqlite3.Connection,
    score_threshold: Optional[float] = None,
    min_age_days: Optional[float] = None,
    now: Optional[datetime] = None,
) -> int:
    """Move old, low-score, unpinned facts to the archive tier (never delete)."""
    threshold = (
        _setting_float(
            conn,
            ARCHIVE_THRESHOLD_SETTING,
            DEFAULT_ARCHIVE_THRESHOLD,
            ARCHIVE_THRESHOLD_BOUNDS,
        )
        if score_threshold is None
        else _clamped_override(
            score_threshold,
            DEFAULT_ARCHIVE_THRESHOLD,
            ARCHIVE_THRESHOLD_BOUNDS,
        )
    )
    min_age = (
        _setting_float(
            conn,
            ARCHIVE_AFTER_SETTING,
            DEFAULT_ARCHIVE_AFTER_DAYS,
            ARCHIVE_AFTER_BOUNDS,
        )
        if min_age_days is None
        else _clamped_override(
            min_age_days,
            DEFAULT_ARCHIVE_AFTER_DAYS,
            ARCHIVE_AFTER_BOUNDS,
        )
    )
    moment = now or datetime.now(timezone.utc)
    # An unresolved conflict is a question for the user, not stale data.  If
    # one member is archived the cluster silently disappears, so exclude every
    # member of every open cluster from this sweep.
    conflict_member_ids = _open_conflict_fact_ids(conn, now=moment)
    candidates = conn.execute(
        """
        SELECT * FROM facts
        WHERE deleted_at IS NULL AND superseded_by IS NULL
          AND archived_at IS NULL AND pinned = 0 AND decay_exempt = 0
          AND score <= ?
        """,
        (threshold,),
    ).fetchall()
    archived = 0
    held = 0
    stamp = moment.replace(microsecond=0).isoformat()
    for row in candidates:
        fact = _row_to_fact(row, conn)
        age = _age_days(_decay_anchor(fact), moment)
        if age is None or age < min_age:
            continue
        if fact["id"] in conflict_member_ids:
            # Counted only for rows that would otherwise have been archived, so
            # held_for_conflict never overstates what the hold actually saved.
            held += 1
            continue
        conn.execute("UPDATE facts SET archived_at = ? WHERE id = ?", (stamp, fact["id"]))
        after = get_fact(conn, fact["id"])
        _record_lifecycle(
            conn,
            after,
            "archive",
            "memory.archived",
            "memory.archived",
            {"reason": "stale"},
            before=fact,
            actor="scheduler",
            audit=False,
        )
        archived += 1
    conn.commit()
    if archived:
        obs.audit(
            conn,
            "memory.archived",
            actor="scheduler",
            detail={
                "count": archived,
                "threshold": threshold,
                "min_age_days": min_age,
                "held_for_conflict": held,
            },
        )
        obs.set_metric(conn, "memory.archived", float(lifecycle_stats(conn)["archived"]))
    return archived


def explain_score(
    conn: sqlite3.Connection,
    fact_id: str,
    now: Optional[datetime] = None,
    half_life_days: Optional[float] = None,
) -> Dict[str, Any]:
    """Deterministic score breakdown; never includes the fact's content."""
    started = perf_counter()
    fact = get_fact(conn, fact_id)
    half_life = _half_life(conn, half_life_days)
    moment = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    age = _age_days(_decay_anchor(fact), moment)
    if age is not None:
        # Quantise wall-clock age so two calls on unchanged data return the
        # same explanation instead of differing by microseconds.
        age = round(age, 3)
    exempt_reason = None
    if fact["archived_at"]:
        exempt_reason = "archived"
    elif fact["pinned"]:
        exempt_reason = "pinned"
    elif fact["decay_exempt"]:
        exempt_reason = "decay_exempt"
    factor = None if age is None else 0.5 ** (age / half_life)
    projected = _score_for(
        fact["decay_base"],
        None if exempt_reason is not None else age,
        half_life,
        fact["importance"],
    )
    obs.set_metric(
        conn,
        "memory.score_explain_ms",
        round((perf_counter() - started) * 1000.0, 3),
    )
    return {
        "fact_id": fact["id"],
        "formula": "score = base * 0.5^(age_days / half_life_days) * importance",
        "base": round(float(fact["decay_base"]), 6),
        "importance": round(float(fact["importance"]), 6),
        "age_days": None if age is None else round(age, 6),
        "half_life_days": round(half_life, 6),
        "decay_factor": None if factor is None else round(factor, 6),
        "score": round(float(fact["score"]), 6),
        "projected_score": projected,
        "pinned": bool(fact["pinned"]),
        "decay_exempt": bool(fact["decay_exempt"]),
        "archived": bool(fact["archived_at"]),
        "excluded_from_decay": exempt_reason is not None,
        "exclusion_reason": exempt_reason,
        "last_decayed_at": fact["last_decayed_at"],
        "last_decay_factor": (
            None if fact["last_decay_factor"] is None else round(fact["last_decay_factor"], 6)
        ),
        "timestamp_valid": age is not None,
    }


def lifecycle_stats(conn: sqlite3.Connection) -> Dict[str, int]:
    row = conn.execute(
        """
        SELECT
            SUM(CASE WHEN pinned = 1 AND deleted_at IS NULL THEN 1 ELSE 0 END) AS pinned,
            SUM(CASE WHEN archived_at IS NOT NULL AND deleted_at IS NULL THEN 1 ELSE 0 END) AS archived,
            COUNT(*) FILTER (WHERE deleted_at IS NULL) AS active
        FROM facts
        """
    ).fetchone()
    return {
        "pinned": int(row["pinned"] or 0),
        "archived": int(row["archived"] or 0),
        "active": int(row["active"] or 0),
    }


# --------------------------------------------------------------------------- #
# Conflict clusters, diff, suggestions, and resolution (#73)
# --------------------------------------------------------------------------- #


def _cluster_id(
    subject_type: str,
    subject_id: str,
    predicate: str,
    component: Optional[str] = None,
) -> str:
    suffix = "" if component is None else "|#{}".format(component)
    digest = hashlib.sha256(
        "|".join((subject_type, subject_id, predicate)).encode("utf-8")
        + suffix.encode("utf-8")
    ).hexdigest()
    return digest[:32]


def _stored_component_id(
    conn: sqlite3.Connection,
    key: Tuple[str, str, str],
    component: Sequence[Dict[str, Any]],
) -> Optional[str]:
    """Find the durable resolution that owns this component, if any.

    Components are indexed by position only while they are open. Once a
    resolution exists it must keep its ID even if an earlier disjoint component
    is resolved and disappears; otherwise the next component would collide with
    that resolution and overwrite it.
    """
    member_ids = {fact["id"] for fact in component}
    rows = conn.execute(
        """
        SELECT id FROM conflict_clusters
        WHERE subject_type = ? AND subject_id = ? AND predicate = ?
        ORDER BY created_at ASC
        """,
        key,
    ).fetchall()
    for row in rows:
        if member_ids & set(_cluster_member_ids(conn, row["id"])):
            return row["id"]
    return None


def _intervals_overlap(first: Dict[str, Any], second: Dict[str, Any]) -> bool:
    first_start = _parse_ts(first.get("valid_from"))
    first_end = _parse_ts(first.get("valid_to"))
    second_start = _parse_ts(second.get("valid_from"))
    second_end = _parse_ts(second.get("valid_to"))
    if first_start is not None and second_end is not None and first_start >= second_end:
        return False
    if second_start is not None and first_end is not None and second_start >= first_end:
        return False
    return True


def _overlap_components(facts: Sequence[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """Connected components of the interval-overlap graph."""
    remaining = list(facts)
    components: List[List[Dict[str, Any]]] = []
    while remaining:
        seed = remaining.pop(0)
        component = [seed]
        changed = True
        while changed:
            changed = False
            for candidate in list(remaining):
                if any(_intervals_overlap(candidate, member) for member in component):
                    component.append(candidate)
                    remaining.remove(candidate)
                    changed = True
        components.append(component)
    return components


def _fact_source(fact: Dict[str, Any]) -> Dict[str, Any]:
    metadata = fact.get("metadata") or {}
    evidence = metadata.get("evidence") if isinstance(metadata, dict) else None
    return {
        "path": metadata.get("source_path") if isinstance(metadata, dict) else None,
        "line": metadata.get("line") if isinstance(metadata, dict) else None,
        "evidence": evidence or [],
    }


def _variant(fact: Dict[str, Any], include_sensitive: bool) -> Dict[str, Any]:
    visible = include_sensitive or fact["sensitivity"] not in ("secret", "health")
    source = _fact_source(fact)
    return {
        "fact_id": fact["id"],
        "object": fact["object"] if visible else "[redacted]",
        "redacted": not visible,
        "confidence": fact["confidence"] if visible else None,
        "sensitivity": fact["sensitivity"],
        "taint": (fact.get("metadata") or {}).get("taint", "trusted"),
        "tags": list(fact["tags"]) if visible else [],
        "importance": fact["importance"] if visible else None,
        "valid_from": fact["valid_from"],
        "valid_to": fact["valid_to"],
        "updated_at": fact["updated_at"] if visible else None,
        "source_path": source["path"] if visible else None,
        "line": source["line"] if visible else None,
        "evidence": source["evidence"] if visible else [],
    }


def _suggestions(members: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Advisory only: every suggestion needs a user-confirmed resolution."""
    if not members:
        return []
    ordered = sorted(
        members,
        key=lambda fact: (fact["confidence"], fact["updated_at"], fact["id"]),
        reverse=True,
    )
    newest = ordered[0]
    objects: List[str] = []
    for fact in ordered:
        text = fact["object"] if isinstance(fact["object"], str) else canonical(fact["object"])
        if text not in objects:
            objects.append(text)
    suggestions: List[Dict[str, Any]] = [
        {
            "mode": "keep",
            "fact_id": newest["id"],
            "value": newest["object"],
            "label": "Keep the highest-confidence variant",
            "advisory": True,
            "requires_confirmation": True,
        },
        {
            "mode": "merge",
            "value": " | ".join(objects),
            "label": "Merge the distinct values",
            "advisory": True,
            "requires_confirmation": True,
        },
    ]
    starts = [_parse_ts(fact["valid_from"]) for fact in ordered]
    if all(start is not None for start in starts) and len(set(starts)) == len(starts):
        suggestions.append(
            {
                "mode": "time_range",
                "value": None,
                "label": "Keep every variant in its own time range",
                "advisory": True,
                "requires_confirmation": True,
            }
        )
    return suggestions


def _diff_lines(members: Sequence[Dict[str, Any]]) -> List[str]:
    lines = []
    for fact in sorted(members, key=lambda item: (item["updated_at"], item["id"])):
        source = _fact_source(fact)
        location = source["path"]
        if location and source["line"]:
            location = "{}:{}".format(location, source["line"])
        suffix = "  [{}]".format(location) if location else ""
        taint = (
            "untrusted"
            if (fact.get("metadata") or {}).get("taint") == "untrusted"
            else "trusted"
        )
        lines.append(
            "- object: {}  (fact {}, confidence {:.2f}, taint {}, {}){}".format(
                canonical(fact["object"]),
                fact["id"][:8],
                fact["confidence"],
                taint,
                fact["updated_at"],
                suffix,
            )
        )
        lines.append(
            "  valid: {} -> {}".format(
                fact["valid_from"] or "…", fact["valid_to"] or "…"
            )
        )
    return lines


def _resolution_is_sensitive(resolution: Dict[str, Any]) -> bool:
    state = resolution.get("member_state")
    if not isinstance(state, list):
        return False
    return any(
        isinstance(entry, dict) and entry.get("sensitivity") in ("secret", "health")
        for entry in state
    )


def _stored_resolution(conn: sqlite3.Connection, cluster_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT * FROM conflict_clusters WHERE id = ?", (cluster_id,)
    ).fetchone()
    if row is None:
        return None
    item = row_to_dict(row)
    item["resolution"] = json_load(item["resolution_json"])
    return item


def _cluster_member_ids(conn: sqlite3.Connection, cluster_id: str) -> List[str]:
    return [
        row["fact_id"]
        for row in conn.execute(
            "SELECT fact_id FROM conflict_members WHERE cluster_id = ? ORDER BY fact_id",
            (cluster_id,),
        ).fetchall()
    ]


def _mark_stale(conn: sqlite3.Connection, cluster_id: str) -> None:
    conn.execute(
        "UPDATE conflict_clusters SET status = 'stale' WHERE id = ? AND status = 'resolved'",
        (cluster_id,),
    )
    conn.commit()


def _member_state(conn: sqlite3.Connection, member_ids: Sequence[str]) -> List[Dict[str, Any]]:
    """Content-and-validity fingerprint used to detect edits after a decision."""
    state = []
    for member_id in sorted(member_ids):
        row = conn.execute(
            """
            SELECT id, object, valid_from, valid_to, updated_at, deleted_at,
                   superseded_by, confidence, sensitivity, archived_at
            FROM facts WHERE id = ?
            """,
            (member_id,),
        ).fetchone()
        state.append(dict(row) if row is not None else {"id": member_id, "missing": True})
    return state


def _cluster_is_stale(
    conn: sqlite3.Connection, cluster_id: str, resolution: Dict[str, Any]
) -> bool:
    """A deleted (or unexpectedly superseded) member makes a review stale.

    Members that this resolution deliberately superseded are expected to carry
    ``superseded_by`` and do not count.
    """
    expected = set(resolution.get("superseded_ids") or [])
    for member_id in _cluster_member_ids(conn, cluster_id):
        row = conn.execute(
            "SELECT deleted_at, superseded_by FROM facts WHERE id = ?", (member_id,)
        ).fetchone()
        if row is None or row["deleted_at"]:
            return True
        if row["superseded_by"] and member_id not in expected:
            return True
    recorded_state = resolution.get("member_state")
    if recorded_state is not None:
        current_ids = _cluster_member_ids(conn, cluster_id)
        if _member_state(conn, current_ids) != recorded_state:
            return True
    return False


def _build_cluster(
    conn: sqlite3.Connection,
    key: Tuple[str, str, str],
    members: Sequence[Dict[str, Any]],
    include_sensitive: bool,
    now: datetime,
    cluster_id: Optional[str] = None,
) -> Dict[str, Any]:
    subject_type, subject_id, predicate = key
    cluster_id = cluster_id or _cluster_id(*key)
    visible = [
        fact
        for fact in members
        if include_sensitive or fact["sensitivity"] not in ("secret", "health")
    ]
    restricted = len(visible) != len(members)
    readable = (
        list(members)
        if include_sensitive
        else [fact for fact in members if fact["sensitivity"] not in ("secret", "health")]
    )
    stored = _stored_resolution(conn, cluster_id)
    status = "open"
    stale = False
    if stored is not None and stored["status"] in ("resolved", "stale"):
        stale = stored["status"] == "stale" or _cluster_is_stale(
            conn, cluster_id, stored["resolution"]
        )
        recorded = set(stored["resolution"].get("member_ids") or [])
        if set(fact["id"] for fact in members) != recorded:
            # A variant appeared after the resolution: this is a new conflict
            # sharing the key, not the resolved one, so it must be reviewed.
            status = "open"
        else:
            status = "stale" if stale else "resolved"
            if stale:
                _mark_stale(conn, cluster_id)
    starts = [_parse_ts(fact["valid_from"]) for fact in members]
    known = [item for item in starts if item is not None]
    created = min(known).isoformat() if known else min(fact["updated_at"] for fact in members)
    age_days = None
    created_at = _parse_ts(created)
    if created_at is not None:
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        age_days = round(max((now - created_at).total_seconds() / 86400.0, 0.0), 3)
    resolution = stored["resolution"] if stored else None
    if (
        resolution
        and not include_sensitive
        and (restricted or _resolution_is_sensitive(resolution))
    ):
        # A stored merge value or free-text reason can contain the sensitive
        # variant. Keep the audit-shaped metadata, drop the content.
        resolution = {
            key: value
            for key, value in resolution.items()
            if key not in ("value", "reason", "member_state")
        }
        resolution["redacted"] = True
    return {
        "id": cluster_id,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "predicate": predicate,
        "status": status,
        "created_at": created,
        "age_days": age_days,
        "variants": [_variant(fact, include_sensitive) for fact in visible],
        "member_ids": sorted(fact["id"] for fact in members),
        "restricted": restricted,
        "diff": _diff_lines(readable),
        "suggestions": _suggestions(readable),
        "resolution": resolution,
    }


def list_conflict_clusters(
    conn: sqlite3.Connection,
    include_sensitive: bool = False,
    include_resolved: bool = False,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Derive open clusters from active facts; persisted resolutions stay durable."""
    clauses = ["deleted_at IS NULL", "superseded_by IS NULL", "archived_at IS NULL"]
    rows = conn.execute(
        "SELECT * FROM facts WHERE {} ORDER BY valid_from ASC, updated_at ASC".format(
            " AND ".join(clauses)
        )
    ).fetchall()
    groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for row in rows:
        fact = _row_to_fact(row, conn)
        key = (fact["subject_type"], fact["subject_id"], fact["predicate"])
        groups.setdefault(key, []).append(fact)

    moment = now or datetime.now(timezone.utc)
    clusters: List[Dict[str, Any]] = []
    for key, facts in groups.items():
        for index, component in enumerate(_overlap_components(facts)):
            if len({canonical(fact["object"]) for fact in component}) < 2:
                continue
            cluster_id = _stored_component_id(conn, key, component)
            if cluster_id is None:
                cluster_id = _cluster_id(*key, str(index))
                stored = _stored_resolution(conn, cluster_id)
                if stored is not None:
                    # A resolved component already owns this slot; keep the new
                    # disjoint one distinct instead of overwriting that history.
                    cluster_id = _cluster_id(
                        *key,
                        "alt:{}".format(min(fact["id"] for fact in component)),
                    )
            cluster = _build_cluster(
                conn,
                key,
                component,
                include_sensitive,
                moment,
                cluster_id=cluster_id,
            )
            if not include_sensitive and not cluster["variants"]:
                continue
            clusters.append(cluster)
    known = {cluster["id"] for cluster in clusters}
    for row in conn.execute(
        "SELECT * FROM conflict_clusters ORDER BY created_at ASC"
    ).fetchall():
        if row["id"] in known:
            continue
        stored = row_to_dict(row)
        member_ids = sorted(_cluster_member_ids(conn, stored["id"]))
        members = []
        for member_id in member_ids:
            member_row = conn.execute(
                "SELECT * FROM facts WHERE id = ?", (member_id,)
            ).fetchone()
            if member_row is not None:
                members.append(_row_to_fact(member_row, conn))
        resolution = json_load(stored["resolution_json"])
        if (
            not include_sensitive
            and resolution
            and _resolution_is_sensitive(resolution)
        ):
            resolution = {
                key: value
                for key, value in resolution.items()
                if key not in ("value", "reason", "member_state")
            }
            resolution["redacted"] = True
        if members:
            item = _build_cluster(
                conn,
                (stored["subject_type"], stored["subject_id"], stored["predicate"]),
                members,
                include_sensitive,
                moment,
                cluster_id=stored["id"],
            )
            if not include_sensitive and not item["variants"]:
                continue
            item["created_at"] = stored["created_at"]
            item["resolution"] = resolution
        else:
            item = {
                "id": stored["id"],
                "subject_type": stored["subject_type"],
                "subject_id": stored["subject_id"],
                "predicate": stored["predicate"],
                "status": stored["status"],
                "created_at": stored["created_at"],
                "age_days": None,
                "variants": [],
                "member_ids": member_ids,
                "restricted": False,
                "diff": [],
                "suggestions": [],
                "resolution": resolution,
            }
        parsed = _parse_ts(stored["created_at"])
        if parsed is not None:
            item["age_days"] = round(
                max((moment - parsed).total_seconds() / 86400.0, 0.0), 3
            )
        clusters.append(item)
    if not include_resolved:
        clusters = [cluster for cluster in clusters if cluster["status"] != "resolved"]
    clusters.sort(key=lambda item: (item["subject_type"], item["subject_id"], item["predicate"]))
    if clusters:
        ages = [item["age_days"] for item in clusters if item["age_days"] is not None]
        obs.set_metric(conn, "memory.conflict_clusters", float(len(clusters)))
        if ages:
            obs.set_metric(conn, "memory.conflict_age_days", float(max(ages)))
    else:
        obs.set_metric(conn, "memory.conflict_clusters", 0.0)
    return clusters


def get_conflict_cluster(
    conn: sqlite3.Connection,
    cluster_id: str,
    include_sensitive: bool = False,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    if not cluster_id:
        raise ValueError("cluster id is required")
    moment = now or datetime.now(timezone.utc)
    # One derivation path for open, stale and resolved clusters: a new variant
    # must reopen this ID, not hide behind the persisted snapshot.
    for cluster in list_conflict_clusters(
        conn,
        include_sensitive=include_sensitive,
        include_resolved=True,
        now=moment,
    ):
        if cluster["id"] == cluster_id:
            return cluster
    raise KeyError("conflict cluster not found: {}".format(cluster_id))


def resolve_conflict(
    conn: sqlite3.Connection,
    cluster_id: str,
    mode: str,
    fact_id: Optional[str] = None,
    value: Any = None,
    reason: str = "",
    include_sensitive: bool = False,
    actor: str = "user",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Apply one confirmed resolution transactionally and audit it.

    Nothing here runs automatically: every mode is a user-initiated choice
    recorded with its ledger event, fact history, resolution row and audit.

    ``time_range`` takes no boundaries from the caller: it keeps every variant in
    its own range, in the order of the members' **stored** ``valid_from`` values,
    which is what the writer's clock produced at ``add_fact`` time. That order is
    the contract, not an inference made from this request: two identical requests
    can only differ here when the stored rows differ. The rules are stated so a
    caller can predict the answer from ``GET /v1/conflicts/{id}``:

    * every member must carry a readable ``valid_from``;
    * the starts must be pairwise distinct — two variants that start at the same
      instant cannot be split, so the resolve is refused as ``validation_error``
      (HTTP 400) — a bad request, not the 409 race category — rather than pick an
      order neither row supports;
    * a member that already has a ``valid_to`` keeps it, a missing end becomes the
      next member's start, and the last member's open end stays open.

    The recorded resolution carries ``order`` (the applied order) and
    ``boundaries`` (``{fact_id: {"from": stored start, "to": end applied}}``), so
    the response says which boundaries were used instead of leaving the caller to
    re-derive them.
    """
    if mode not in CONFLICT_MODES:
        raise ValueError(
            "mode must be one of {}".format(", ".join(CONFLICT_MODES))
        )
    cluster = get_conflict_cluster(conn, cluster_id, include_sensitive=include_sensitive)
    if cluster["status"] == "resolved":
        raise ValueError("conflict cluster is already resolved: {}".format(cluster_id))
    if cluster["status"] == "stale":
        raise ValueError(
            "conflict cluster is stale; refresh it before resolving: {}".format(cluster_id)
        )
    if cluster["restricted"] and not include_sensitive:
        raise ValueError("cluster contains sensitive variants; pass include_sensitive=True")

    member_ids = list(cluster["member_ids"])
    facts = [get_fact(conn, member_id) for member_id in member_ids]
    by_id = {fact["id"]: fact for fact in facts}
    moment = now or datetime.now(timezone.utc)
    stamp = moment.replace(microsecond=0).isoformat()
    chosen: Optional[Dict[str, Any]] = None
    resolution: Dict[str, Any] = {
        "mode": mode,
        "reason": reason or "",
        "resolved_by": actor,
        "member_ids": member_ids,
        "resolved_at": stamp,
    }

    if mode == "keep":
        if not fact_id:
            raise ValueError("keep requires a fact id")
        if fact_id not in by_id:
            raise ValueError("fact {} is not a member of this cluster".format(fact_id))
        chosen = by_id[fact_id]
        if chosen["deleted_at"] or chosen["superseded_by"] or chosen["archived_at"]:
            raise ValueError("cannot keep an inactive fact: {}".format(fact_id))
        resolution["fact_id"] = fact_id

    if mode == "merge":
        if value is None or (isinstance(value, str) and not value.strip()):
            raise ValueError("merge requires a non-empty value")
        resolution["value"] = value

    if mode == "time_range":
        starts = [_parse_ts(fact["valid_from"]) for fact in facts]
        if any(start is None for start in starts):
            raise ValueError("time_range requires a valid_from on every member")
        if len(set(starts)) != len(starts):
            raise ValueError("time_range requires distinct valid_from timestamps")
        ordered = sorted(facts, key=lambda fact: _parse_ts(fact["valid_from"]))
        resolution["order"] = [fact["id"] for fact in ordered]

    merged_taint = (
        "untrusted"
        if any(
            (fact.get("metadata") or {}).get("taint") == "untrusted"
            for fact in facts
        )
        else "trusted"
    )
    with event_append_lock(), transaction(conn):
        event = append_event(
            conn,
            source="user",
            kind="conflict.resolved",
            payload={
                "cluster_id": cluster_id,
                "mode": mode,
                "fact_id": fact_id,
                "member_ids": member_ids,
                "reason": reason or "",
            },
            taint=merged_taint,
            commit=False,
        )
        resolution["event_id"] = event["id"]
        if mode == "merge":
            merged = add_fact(
                conn,
                facts[0]["subject_type"],
                facts[0]["subject_id"],
                facts[0]["predicate"],
                value,
                confidence=max(fact["confidence"] for fact in facts),
                source="user",
                sensitivity=max(
                    (fact["sensitivity"] for fact in facts),
                    key=lambda item: ("normal", "pii", "health", "secret").index(item),
                ),
                tags=sorted({tag for fact in facts for tag in fact["tags"]}),
                metadata={
                    "merged_from": member_ids,
                    "reason": reason or "",
                    "taint": merged_taint,
                },
                taint=merged_taint,
                commit=False,
            )
            chosen = merged
            resolution["fact_id"] = merged["id"]
            member_ids = sorted(set(member_ids) | {merged["id"]})
            resolution["member_ids"] = member_ids
        if mode == "time_range":
            ordered = sorted(facts, key=lambda fact: _parse_ts(fact["valid_from"]))
            boundaries: Dict[str, Optional[str]] = {}
            for position, fact in enumerate(ordered):
                # Fill a missing end from the next variant's start, but never
                # overwrite an end the user already set and never erase the
                # last variant's open end.  Splitting a timeline is additive.
                if position + 1 >= len(ordered) or fact["valid_to"]:
                    boundary = fact["valid_to"]
                else:
                    boundary = ordered[position + 1]["valid_from"]
                boundaries[fact["id"]] = boundary
                if fact["valid_to"] or position + 1 >= len(ordered):
                    continue
                before = dict(fact)
                conn.execute(
                    "UPDATE facts SET valid_to = ?, updated_at = ? WHERE id = ?",
                    (boundary, stamp, fact["id"]),
                )
                syncops.record_row(conn, "facts", fact["id"], "update", previous=before)
                after = get_fact(conn, fact["id"])
                _append_history(conn, fact["id"], event["id"], "resolve", before, after)
            resolution["valid_to"] = boundaries
            resolution["boundaries"] = {
                fact["id"]: {
                    "from": fact["valid_from"],
                    "to": boundaries.get(fact["id"]),
                }
                for fact in ordered
            }
        else:
            winner = chosen
            assert winner is not None
            superseded = []
            for fact in facts:
                if fact["id"] == winner["id"]:
                    continue
                superseded.append(fact["id"])
                before = dict(fact)
                conn.execute(
                    "UPDATE facts SET superseded_by = ?, valid_to = ?, updated_at = ? WHERE id = ?",
                    (winner["id"], stamp, stamp, fact["id"]),
                )
                syncops.record_row(conn, "facts", fact["id"], "update", previous=before)
                after = get_fact(conn, fact["id"])
                _append_history(conn, fact["id"], event["id"], "resolve", before, after)
            resolution["superseded_ids"] = superseded
        resolution["member_state"] = _member_state(conn, resolution["member_ids"])
        existing = _stored_resolution(conn, cluster_id)
        if existing is not None and existing.get("resolution"):
            prior = existing["resolution"]
            # A second resolution must not erase the first: keep every earlier
            # decision in the same record, oldest first.
            history = list(prior.get("history") or [])
            history.append(
                {key: value for key, value in prior.items() if key != "history"}
            )
            resolution["history"] = history
        created_at = existing["created_at"] if existing is not None else stamp
        conn.execute(
            """
            INSERT OR REPLACE INTO conflict_clusters(
                id, subject_type, subject_id, predicate, status, created_at,
                resolved_at, resolution_json
            ) VALUES (?, ?, ?, ?, 'resolved', ?, ?, ?)
            """,
            (
                cluster_id,
                cluster["subject_type"],
                cluster["subject_id"],
                cluster["predicate"],
                created_at,
                stamp,
                canonical(resolution),
            ),
        )
        conn.execute(
            "DELETE FROM conflict_members WHERE cluster_id = ?", (cluster_id,)
        )
        for member_id in resolution["member_ids"]:
            conn.execute(
                "INSERT OR REPLACE INTO conflict_members(cluster_id, fact_id) VALUES (?, ?)",
                (cluster_id, member_id),
            )

    obs.audit(
        conn,
        "conflict.resolved",
        actor=actor,
        target=cluster_id,
        detail={
            "mode": mode,
            "member_ids": member_ids,
            "chosen_fact_id": resolution.get("fact_id"),
            "reason": reason or "",
        },
    )
    obs.incr(conn, "memory.conflicts_resolved")
    obs.set_metric(
        conn,
        "memory.conflict_clusters",
        float(len(list_conflict_clusters(conn, include_sensitive=include_sensitive, now=moment))),
    )
    obs.set_metric(
        conn, "memory.conflict_age_days", float(cluster.get("age_days") or 0.0)
    )
    return get_conflict_cluster(
        conn, cluster_id, include_sensitive=include_sensitive, now=moment
    )


def conflicts(
    conn: sqlite3.Connection, include_archived: bool = False
) -> List[Dict[str, Any]]:
    """Legacy count view; ``list_conflict_clusters`` carries the workflow data."""
    archived = "" if include_archived else " AND archived_at IS NULL"
    rows = conn.execute(
        """
        SELECT subject_type, subject_id, predicate,
               COUNT(DISTINCT object) AS variants
        FROM facts
        WHERE deleted_at IS NULL AND superseded_by IS NULL{}
        GROUP BY subject_type, subject_id, predicate
        HAVING variants > 1
        ORDER BY variants DESC
        """.format(archived)
    ).fetchall()
    return [dict(row) for row in rows]


def history(conn: sqlite3.Connection, fact_id: str) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM fact_history WHERE fact_id = ? ORDER BY ts ASC, rowid ASC", (fact_id,)
    ).fetchall()
    entries = []
    for row in rows:
        item = dict(row)
        item["before"] = _history_decrypt(conn, fact_id, json_load(item["before"])) if item["before"] else None
        item["after"] = _history_decrypt(conn, fact_id, json_load(item["after"])) if item["after"] else None
        if not item.get("recorded_at"):
            item["recorded_at"] = item.get("ts")
        entries.append(item)
    return entries


# --------------------------------------------------------------------------- #
# Bitemporal queries (#70): valid time vs recorded time
# --------------------------------------------------------------------------- #

TIMELINES = ("valid", "recorded")


def parse_as_of(value: Any) -> datetime:
    """Parse an explicit as-of timestamp; malformed input is a clear ValueError."""
    if isinstance(value, str):
        text = value.strip()
    else:
        text = ""
    if not text:
        raise ValueError("timestamp is required and must be an ISO-8601 timestamp")
    parsed = _parse_ts(text)
    if parsed is None:
        raise ValueError(
            "invalid timestamp {!r}; expected ISO-8601 such as 2026-01-02T03:04:05Z".format(value)
        )
    return parsed


def _as_of_valid(
    conn: sqlite3.Connection,
    target: datetime,
    include_sensitive: bool,
    include_deleted: bool,
    include_archived: bool,
) -> List[Dict[str, Any]]:
    stamp = target.isoformat()
    bad = conn.execute(
        """
        SELECT id FROM facts
        WHERE valid_from IS NOT NULL AND valid_to IS NOT NULL
          AND valid_to < valid_from
        LIMIT 1
        """
    ).fetchone()
    if bad is not None:
        raise ValueError("fact {} has valid_to before valid_from".format(bad["id"]))
    clauses = ["valid_from IS NOT NULL", "valid_from <= ?", "(valid_to IS NULL OR valid_to > ?)"]
    params: List[Any] = [stamp, stamp]
    if not include_deleted:
        clauses.append("deleted_at IS NULL")
    if not include_archived:
        clauses.append("archived_at IS NULL")
    if not include_sensitive:
        clauses.append("sensitivity NOT IN ('secret', 'health')")
    rows = conn.execute(
        "SELECT * FROM facts WHERE {} ORDER BY updated_at DESC, id DESC".format(
            " AND ".join(clauses)
        ),
        params,
    ).fetchall()
    return [_row_to_fact(row, conn) for row in rows]


def _as_of_recorded(
    conn: sqlite3.Connection,
    target: datetime,
    include_sensitive: bool,
    include_deleted: bool,
    include_superseded: bool,
    include_archived: bool,
) -> List[Dict[str, Any]]:
    stamp = target.isoformat()
    latest_row = conn.execute(
        "SELECT MAX(recorded_at) AS latest FROM fact_history"
    ).fetchone()
    latest = latest_row["latest"] if latest_row is not None else None
    clauses: List[str] = ["(recorded_at IS NULL OR recorded_at <= ?)"]
    params: List[Any] = [stamp]
    if not include_deleted:
        clauses.append("deleted_at IS NULL")
    if not include_sensitive:
        clauses.append("sensitivity NOT IN ('secret', 'health')")
    where = " WHERE " + " AND ".join(clauses)
    rows = conn.execute(
        "SELECT * FROM facts{} ORDER BY updated_at DESC, id DESC".format(where),
        params,
    ).fetchall()
    snapshots: Dict[str, Optional[Dict[str, Any]]] = {}
    latest_parsed = _parse_ts(latest) if latest else None
    if latest is None or (latest_parsed is not None and target >= latest_parsed):
        known = {
            item["fact_id"]
            for item in conn.execute("SELECT DISTINCT fact_id FROM fact_history")
        }
        fast_current = True
    else:
        fast_current = False
        known = set()
        snap_rows = conn.execute(
            """
            SELECT fact_id, after FROM (
                SELECT fact_id, after,
                       ROW_NUMBER() OVER (
                           PARTITION BY fact_id
                           ORDER BY recorded_at DESC, ts DESC, rowid DESC
                       ) AS rn
                FROM fact_history
                WHERE recorded_at <= ?
            ) WHERE rn = 1
            """,
            (stamp,),
        ).fetchall()
        for item in snap_rows:
            if item["after"]:
                loaded = json_load(item["after"])
                if isinstance(loaded, dict):
                    if loaded.get("sensitivity") in sensitive_fields.SENSITIVITIES:
                        snapshots[item["fact_id"]] = (
                            _history_decrypt(conn, item["fact_id"], loaded)
                            if include_sensitive else None
                        )
                    else:
                        snapshots[item["fact_id"]] = loaded
    visible: List[Dict[str, Any]] = []
    for row in rows:
        fact_id = row["id"]
        incomplete = False
        state: Optional[Dict[str, Any]] = None
        if fast_current and fact_id in known:
            state = _row_to_fact(row, conn)
        elif not fast_current and fact_id in snapshots:
            if snapshots[fact_id] is None:
                continue
            state = _row_to_fact(cast(Any, snapshots[fact_id]))
            state["id"] = fact_id
        else:
            recorded_raw = row["recorded_at"] or row["updated_at"]
            if recorded_raw and recorded_raw > stamp:
                continue
            recorded = _parse_ts(row["recorded_at"]) or _parse_ts(
                row["updated_at"]
            )
            if recorded is None or recorded > target:
                continue
            incomplete = True
        if state is None:
            state = _row_to_fact(row, conn)
            incomplete = True
        if incomplete:
            state["history_incomplete"] = True
        if "recorded_at" not in state or state.get("recorded_at") is None:
            state["recorded_at"] = row["recorded_at"]
        # A tombstone is authoritative across every timeline. An earlier
        # recorded instant cannot revive a deleted fact.
        if row["deleted_at"]:
            state["deleted_at"] = row["deleted_at"]
        if state.get("deleted_at") and not include_deleted:
            continue
        if state.get("superseded_by") and not include_superseded:
            continue
        if state.get("archived_at") and not include_archived:
            continue
        if not include_sensitive and (
            state.get("sensitivity") in ("secret", "health")
            or row["sensitivity"] in ("secret", "health")
        ):
            continue
        visible.append(state)
    visible.sort(key=lambda item: (item.get("updated_at") or "", item.get("id") or ""), reverse=True)
    return visible


def as_of(
    conn: sqlite3.Connection,
    timestamp: str,
    timeline: str = "valid",
    include_sensitive: bool = False,
    include_deleted: bool = False,
    include_superseded: bool = False,
    include_archived: bool = False,
) -> List[Dict[str, Any]]:
    """Return the belief state at ``timestamp`` on the requested timeline.

    ``valid`` filters on ``valid_from <= t < valid_to`` (the real-world interval
    a fact holds). ``recorded`` replays ``fact_history`` rows whose
    ``recorded_at`` is at or before ``t`` and returns each fact's snapshot then.
    A fact with no usable history falls back to its current row and is marked
    ``history_incomplete``. Deleted facts stay deleted on both timelines.
    """
    target = parse_as_of(timestamp)
    if timeline not in TIMELINES:
        raise ValueError("timeline must be one of {}".format(", ".join(TIMELINES)))
    started = perf_counter()
    if timeline == "valid":
        facts = _as_of_valid(
            conn, target, include_sensitive, include_deleted, include_archived
        )
    else:
        facts = _as_of_recorded(
            conn,
            target,
            include_sensitive,
            include_deleted,
            include_superseded,
            include_archived,
        )
    elapsed_ms = (perf_counter() - started) * 1000.0
    row = conn.execute(
        "SELECT value FROM metrics WHERE name = ?", ("memory.as_of_queries",)
    ).fetchone()
    queries = (float(row["value"]) if row is not None else 0.0) + 1.0
    obs.set_metrics(
        conn,
        {"memory.as_of_queries": queries, "memory.as_of_ms": elapsed_ms},
    )
    return facts


# --------------------------------------------------------------------------- #
# Hybrid retrieval (#67): parse, fuse, rank, explain
# --------------------------------------------------------------------------- #


def parse_search_query(text: str) -> Dict[str, Any]:
    """Split a query into lexical terms and ``subject:``/``predicate:``/``tag:`` filters.

    Double quotes keep a phrase together; an unbalanced quote runs to the end of
    the input instead of raising. Only the three documented fields are filters,
    so a term such as ``http:`` stays lexical, and a ``field:value`` written
    inside double quotes stays a term because its prefix is quoted.
    """
    raw = text or ""
    terms: List[str] = []
    filters: Dict[str, List[str]] = {"subject": [], "predicate": [], "tag": []}

    def consume(token: str, quoted_prefix: bool) -> None:
        value = token.strip()
        if not value:
            return
        if quoted_prefix:
            terms.append(value)
            return
        lowered = value.lower()
        for field in ("subject", "predicate", "tag"):
            prefix = field + ":"
            if lowered.startswith(prefix) and len(value) > len(prefix):
                filters[field].append(value[len(prefix):].strip())
                return
        terms.append(value)

    token: List[str] = []
    quoted = False
    quoted_prefix = False
    for char in raw:
        if char == '"':
            quoted = not quoted
            continue
        if char.isspace() and not quoted:
            consume("".join(token), quoted_prefix)
            token = []
            quoted_prefix = False
            continue
        if not token:
            quoted_prefix = quoted
        token.append(char)
    consume("".join(token), quoted_prefix)
    return {"raw": raw, "terms": terms, "filters": filters}


def _like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _search_where(
    include_sensitive: bool, include_archived: bool, filters: Dict[str, List[str]]
) -> Tuple[str, List[Any]]:
    """Base restriction shared by every candidate list, filters included.

    Sensitivity is enforced here, before any candidate exists: a filtered row is
    never scored, so no ranker, cutoff, or explain output can leak it.
    """
    clauses = ["facts.deleted_at IS NULL", "facts.superseded_by IS NULL"]
    params: List[Any] = []
    if not include_archived:
        clauses.append("facts.archived_at IS NULL")
    if not include_sensitive:
        clauses.append("facts.sensitivity NOT IN ('secret', 'health')")
    for value in filters.get("subject", []):
        clauses.append("facts.subject_id = ?")
        params.append(value)
    for value in filters.get("predicate", []):
        clauses.append("facts.predicate = ?")
        params.append(value)
    for value in filters.get("tag", []):
        clauses.append("facts.tags LIKE ? ESCAPE '\\'")
        params.append("%" + _like_escape(canonical(value)) + "%")
    return " AND ".join(clauses), params


def _rrf_scores(source_lists: Dict[str, List[str]]) -> Dict[str, float]:
    """Weighted reciprocal rank fusion; identical inputs always give identical scores."""
    scores: Dict[str, float] = {}
    for source, ids in source_lists.items():
        weight = SEARCH_SOURCE_WEIGHTS.get(source, 0.0)
        for rank, fact_id in enumerate(ids, start=1):
            scores[fact_id] = scores.get(fact_id, 0.0) + weight / (RRF_K + rank)
    return scores


def _clamp01(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(number):
        return 0.0
    return min(max(number, 0.0), 1.0)


def _recency(
    updated_at: Any, now: datetime, half_life: float
) -> Tuple[float, Optional[float]]:
    age = _age_days(updated_at, now)
    if age is None:
        return 0.0, None
    return _clamp01(0.5 ** (max(age, 0.0) / half_life)), age


def _access(
    fact: Dict[str, Any], now: datetime, half_life: float
) -> Tuple[float, Optional[float], float]:
    """Half last-access freshness, half accumulated access boost (``decay_base``)."""
    freshness = 0.0
    access_age: Optional[float] = None
    if fact.get("last_accessed_at"):
        freshness, access_age = _recency(fact["last_accessed_at"], now, half_life)
    try:
        boost = _clamp01(float(fact.get("decay_base") or 1.0) - 1.0)
    except (TypeError, ValueError):
        boost = 0.0
    return _clamp01(0.5 * freshness + 0.5 * boost), access_age, boost


def _provenance_quality(fact: Dict[str, Any]) -> float:
    created = str(fact.get("created_by") or "")
    return _clamp01(PROVENANCE_QUALITY.get(created, 0.5))


def _candidate_sort_key(entry: Dict[str, Any]) -> Tuple[float, float, float, str]:
    """Score, then confidence, then ``updated_at``, then fact id: fully deterministic."""
    stamp = _parse_ts(entry.get("updated_at"))
    epoch = stamp.timestamp() if stamp is not None else float("-inf")
    return (
        -float(entry["score"]),
        -float(entry["confidence"]),
        -epoch,
        str(entry["fact_id"]),
    )


def _at_or_before(entry: Dict[str, Any], after_key: Tuple) -> bool:
    """Is ``entry`` at or before the cursor's sort key?

    The score is a rounded blend, so the cursor's key and a recomputed entry can
    differ in the last decimal purely from rounding. Compare the score with a
    small tolerance and fall through to the tie-breakers only when the scores
    are equal, so a boundary row is neither served twice nor skipped.
    """
    key = _candidate_sort_key(entry)
    delta = key[0] - after_key[0]
    if delta > 1e-9:
        return False
    if delta < -1e-9:
        return True
    return key[1:] <= after_key[1:]


def _semantic_candidates(
    conn: sqlite3.Connection,
    terms: List[str],
    where: str,
    params: Sequence[Any],
    limit: int,
    facts: Dict[str, Dict[str, Any]],
    skipped: set,
) -> List[str]:
    """Rank indexed facts by cosine to the query, when an index exists (#68 V3).

    The index is optional: without an ``embedding_meta`` row the source is
    simply absent, not degraded, because a store that has never been reindexed
    is the normal state and search must keep answering lexically.  Vectors are
    decoded defensively: a row whose blob does not match its dimension is
    corrupt, so it is skipped and counted rather than failing the read.
    Sensitivity, archive and filter restrictions are the same ``where`` clause
    the other sources use, applied before any vector is read.  Candidate ids
    are fetched as facts through that same clause again, so a fact that became
    secret, archived or filtered between the two reads cannot be returned; a
    vector whose stored content hash no longer describes the current fact is
    stale (an edit or reclassification since it was embedded) and is skipped
    too.  The store's populated model is read: a default-model meta row with no
    rows must not hide a populated custom index, ties prefer the default and
    then the alphabetically first model.
    """
    from . import vectors

    if not terms:
        return []
    meta_rows = conn.execute(
        "SELECT embedding_meta.model AS model, embedding_meta.dim AS dim,"
        " (SELECT COUNT(*) FROM fact_embeddings"
        "   WHERE fact_embeddings.model = embedding_meta.model) AS indexed"
        " FROM embedding_meta ORDER BY model ASC"
    ).fetchall()
    if not meta_rows:
        return []
    chosen = max(
        meta_rows,
        key=lambda row: (int(row["indexed"]), row["model"] == vectors.DEFAULT_MODEL),
    )
    model = chosen["model"]
    try:
        query_dim = int(chosen["dim"])
        query_vector = vectors.embed(" ".join(terms), model=model, dim=query_dim)
    except (TypeError, ValueError):
        return []
    rows = conn.execute(
        "SELECT fact_embeddings.fact_id AS fact_id, fact_embeddings.dim AS dim,"
        " fact_embeddings.vector AS vector,"
        " fact_embeddings.content_hash AS content_hash FROM fact_embeddings"
        " JOIN facts ON facts.id = fact_embeddings.fact_id"
        " WHERE fact_embeddings.model = ? AND " + where,
        [model] + list(params),
    ).fetchall()
    hashes: Dict[str, str] = {}
    dims: Dict[str, int] = {}
    scored: List[Tuple[float, str]] = []
    for item in rows:
        fact_id = item["fact_id"]
        try:
            row_dim = int(item["dim"])
            score = vectors.cosine(query_vector, item["vector"], dim=row_dim)
        except (TypeError, ValueError):
            skipped.add(fact_id)
            continue
        hashes[fact_id] = item["content_hash"]
        dims[fact_id] = row_dim
        if score >= SEARCH_SEMANTIC_MIN_SCORE:
            scored.append((score, fact_id))
    scored.sort(key=lambda pair: (-pair[0], pair[1]))
    ids = [fact_id for _, fact_id in scored[:limit]]
    if not ids:
        return []
    # Keep the same restrictions on the row that is returned, not only on the
    # id that was scored: one read for the ids, one for the facts they name.
    fetched: Dict[str, Dict[str, Any]] = {}
    _fetch_fact_rows(
        conn,
        "SELECT * FROM facts WHERE id IN ({}) AND ".format(
            ", ".join("?" for _ in ids)
        ) + where,
        list(ids) + list(params),
        fetched,
        skipped,
    )
    ranked: List[str] = []
    for fact_id in ids:
        fact = fetched.get(fact_id)
        if fact is None:
            continue
        try:
            expected = vectors.content_hash(
                vectors.fact_text(fact),
                model=model,
                dim=dims.get(fact_id, query_dim),
                sensitivity=fact.get("sensitivity") or "normal",
            )
        except (TypeError, ValueError):
            skipped.add(fact_id)
            continue
        if expected != hashes.get(fact_id):
            skipped.add(fact_id)
            continue
        facts[fact_id] = fact
        ranked.append(fact_id)
    return ranked


def _fetch_fact_rows(
    conn: sqlite3.Connection,
    sql: str,
    params: Sequence[Any],
    facts: Dict[str, Dict[str, Any]],
    skipped: set,
) -> List[str]:
    """Run one candidate query; a corrupt row is skipped and counted, never fatal."""
    ids: List[str] = []
    for row in conn.execute(sql, list(params)).fetchall():
        try:
            fact = _row_to_fact(row, conn)
        except (TypeError, ValueError, KeyError):
            row_id = row["id"] if "id" in row.keys() else None
            if row_id is not None:
                skipped.add(row_id)
            continue
        facts[fact["id"]] = fact
        ids.append(fact["id"])
    return ids


def _gather_candidates(
    conn: sqlite3.Connection,
    parsed: Dict[str, Any],
    where: str,
    params: Sequence[Any],
    limit: int,
) -> Tuple[Dict[str, List[str]], Dict[str, Dict[str, Any]], set, bool, Optional[str]]:
    facts: Dict[str, Dict[str, Any]] = {}
    skipped: set = set()
    lists: Dict[str, List[str]] = {}
    degraded = False
    reason: Optional[str] = None
    terms: List[str] = parsed["terms"]

    if terms:
        fts_ready = _fts_available(conn)
        ids: List[str] = []
        if fts_ready:
            match = " AND ".join(_fts_query(term) for term in terms)
            try:
                ids = _fetch_fact_rows(
                    conn,
                    "SELECT facts.* FROM facts JOIN facts_fts"
                    " ON facts_fts.rowid = facts.rowid"
                    " WHERE facts_fts MATCH ? AND " + where +
                    " ORDER BY bm25(facts_fts), julianday(facts.updated_at) DESC,"
                    " facts.id ASC LIMIT ?",
                    [match] + list(params) + [limit],
                    facts,
                    skipped,
                )
            except sqlite3.OperationalError:
                # A missing FTS table is unavailability; any other error is a
                # broken statement, which must surface instead of masquerading
                # as a degraded index (B3).
                if _fts_available(conn):
                    raise
                fts_ready = False
                ids = []
        if ids:
            lists["lexical"] = ids
        else:
            like_where = " OR ".join(
                "(facts.subject_id LIKE ? ESCAPE '\\'"
                " OR facts.predicate LIKE ? ESCAPE '\\'"
                " OR facts.object LIKE ? ESCAPE '\\'"
                " OR facts.tags LIKE ? ESCAPE '\\')"
                for _ in terms
            )
            like_params: List[Any] = []
            for term in terms:
                pattern = "%" + _like_escape(term) + "%"
                like_params.extend([pattern] * 4)
            ids = _fetch_fact_rows(
                conn,
                "SELECT * FROM facts WHERE " + where + " AND (" + like_where + ")"
                " ORDER BY julianday(facts.updated_at) DESC, facts.id ASC LIMIT ?",
                list(params) + like_params + [limit],
                facts,
                skipped,
            )
            if ids:
                lists["lexical"] = ids
            if not fts_ready:
                degraded = True
                reason = "fts_unavailable"
            elif ids:
                # FTS missed but the substring exists: the LIKE path answered.
                degraded = True
                reason = "fts_no_match"
            # No FTS hit and no substring anywhere is a normal empty result.

    semantic_ids = _semantic_candidates(
        conn, terms, where, params, limit, facts, skipped
    )
    if semantic_ids:
        lists["semantic"] = semantic_ids

    filtered = any(parsed["filters"].get(field) for field in ("subject", "predicate", "tag"))
    if filtered:
        ids = _fetch_fact_rows(
            conn,
            "SELECT * FROM facts WHERE " + where +
            " ORDER BY confidence DESC, julianday(updated_at) DESC, id ASC LIMIT ?",
            list(params) + [limit],
            facts,
            skipped,
        )
        if ids:
            lists["filter"] = ids

    if facts and len(facts) < SEARCH_RECENT_BACKFILL_MIN:
        # Recency only re-ranks facts another source already produced. Letting it
        # invent candidates would fill every sparse query with unrelated memory.
        known = set(facts)
        recent_ids = _fetch_fact_rows(
            conn,
            "SELECT * FROM facts WHERE " + where +
            " ORDER BY julianday(updated_at) DESC, id ASC LIMIT ?",
            list(params) + [SEARCH_RECENT_LIMIT],
            facts,
            skipped,
        )
        carried = [fact_id for fact_id in recent_ids if fact_id in known]
        if carried:
            lists["recent"] = carried

    return lists, facts, skipped, degraded, reason


# Search is a read path, so its four metric rows are buffered and written by
# ``flush_search_metrics`` on a separate connection: a read-only handle cannot
# write them at all (B1-readonly), and a commit per search is what pushed the
# shipped CLI path over the 50 ms AC at 100k facts (B2-AC).
_SEARCH_METRIC_BUFFER: Dict[str, List[Tuple[float, str, float]]] = {}
_SEARCH_METRIC_FLUSH_ROWS = 40
_SEARCH_METRIC_FLUSH_AGE = 5.0


def _search_metric_db_path(conn: sqlite3.Connection) -> Optional[str]:
    """Return the file behind ``conn``'s main database, or None when in memory."""
    try:
        rows = conn.execute("PRAGMA database_list").fetchall()
    except sqlite3.Error:
        return None
    for row in rows:
        if row[1] == "main":
            return row[2] or None
    return None


def flush_search_metrics(path: Optional[str] = None) -> int:
    """Persist buffered search metrics; returns how many rows were written.

    Deferred so that a search never commits the connection it read from. The
    write is best-effort: a read-only, locked or already-removed database drops
    the buffered rows instead of failing the search that produced them.
    """
    keys = [path] if path is not None else list(_SEARCH_METRIC_BUFFER)
    written = 0
    now = utc_now()
    for key in keys:
        pending = _SEARCH_METRIC_BUFFER.pop(key, [])
        if not pending or not os.path.exists(key):
            continue
        try:
            target = sqlite3.connect(key, timeout=5.0)
            try:
                target.executemany(
                    "INSERT OR REPLACE INTO metrics(name, value, updated_at) "
                    "VALUES(?, ?, ?)",
                    [(name, value, now) for _stamp, name, value in pending],
                )
                target.commit()
            finally:
                target.close()
        except sqlite3.Error:
            continue
        written += len(pending)
    return written


atexit.register(flush_search_metrics)


def _record_search_metrics(
    conn: sqlite3.Connection,
    started: float,
    candidates: int,
    degraded: bool,
    explain_ms: float,
    owned_transaction: bool = True,
) -> None:
    """Record search metrics without committing the caller's connection.

    When the caller already owns a transaction the rows are written into it, so
    they roll back with the caller's work instead of committing it (B1). When
    the search is standalone they are buffered and written later by
    :func:`flush_search_metrics` on a separate connection: the search itself
    takes no write lock, so a read-only handle serves the query (B1-readonly)
    and the shipped CLI path does not pay a commit per search (B2-AC). The
    write is best-effort and never fails the search.
    """
    values = {
        "memory.search_ms": round((perf_counter() - started) * 1000.0, 3),
        "memory.search_candidates": float(candidates),
        "memory.search_degraded": 1.0 if degraded else 0.0,
        "memory.search_explain_ms": round(explain_ms, 3),
    }
    if not owned_transaction:
        now = utc_now()
        try:
            conn.executemany(
                "INSERT OR REPLACE INTO metrics(name, value, updated_at) VALUES(?, ?, ?)",
                [(name, float(value), now) for name, value in values.items()],
            )
        except sqlite3.Error:
            # Best-effort, per the docstring: a read-only caller drops the rows.
            pass
        return
    path = _search_metric_db_path(conn)
    if path is None:
        # An in-memory database has no file to defer to and commits nothing.
        obs.set_metrics(conn, values)
        return
    pending = _SEARCH_METRIC_BUFFER.setdefault(path, [])
    stamp = perf_counter()
    pending.extend((stamp, name, float(value)) for name, value in values.items())
    if (
        len(pending) >= _SEARCH_METRIC_FLUSH_ROWS
        or stamp - pending[0][0] >= _SEARCH_METRIC_FLUSH_AGE
    ):
        flush_search_metrics(path)


def hybrid_search(
    conn: sqlite3.Connection,
    query: str,
    limit: int = SEARCH_LIMIT_DEFAULT,
    include_sensitive: bool = False,
    include_archived: bool = False,
    now: Optional[datetime] = None,
    subject_cap: Optional[int] = None,
    explain: bool = False,
    after: Optional[Sequence[Any]] = None,
) -> Dict[str, Any]:
    """Rank facts from lexical, structured, semantic and recency sources, and explain every row."""
    started = perf_counter()
    owned_transaction = not conn.in_transaction
    parsed = parse_search_query(query)
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    half_life = _half_life(conn, None)
    try:
        limit = max(int(limit), 0)
    except (TypeError, ValueError):
        limit = SEARCH_LIMIT_DEFAULT
    if subject_cap is None:
        subject_cap = int(
            _setting_float(
                conn,
                SEARCH_SUBJECT_CAP_SETTING,
                float(SUBJECT_CAP_DEFAULT),
                SUBJECT_CAP_BOUNDS,
            )
        )
    else:
        subject_cap = max(1, int(subject_cap))
    payload: Dict[str, Any] = {
        "format": SEARCH_FORMAT,
        "query": parsed["raw"],
        "parsed": {
            "terms": list(parsed["terms"]),
            "filters": {field: list(values) for field, values in parsed["filters"].items()},
        },
        "weights": dict(SEARCH_WEIGHTS),
        "source_weights": dict(SEARCH_SOURCE_WEIGHTS),
        "subject_cap": subject_cap,
        "degraded": False,
        "degraded_reason": None,
        "skipped_corrupt": 0,
        "results": [],
        "candidates": [],
    }
    if not parsed["terms"] and not any(parsed["filters"].values()):
        _record_search_metrics(conn, started, 0, False, 0.0, owned_transaction)
        return payload
    where, params = _search_where(include_sensitive, include_archived, parsed["filters"])
    lists, facts, skipped, degraded, reason = _gather_candidates(
        conn, parsed, where, params, SEARCH_CANDIDATE_LIMIT
    )
    payload["degraded"] = degraded
    payload["degraded_reason"] = reason
    payload["skipped_corrupt"] = len(skipped)
    candidate_ids: set = set()
    for ids in lists.values():
        candidate_ids.update(ids)
    scores = _rrf_scores(lists)
    best = max(scores.values()) if scores else 0.0
    entries: List[Dict[str, Any]] = []
    for fact_id in candidate_ids:
        fact = facts[fact_id]
        recency, age_days = _recency(fact.get("updated_at"), moment, half_life)
        access, access_age, access_boost = _access(fact, moment, half_life)
        components = {
            "rrf": _clamp01(scores.get(fact_id, 0.0) / best) if best > 0 else 0.0,
            "confidence": _clamp01(fact.get("confidence")),
            "recency": recency,
            "access": access,
            "provenance": _provenance_quality(fact),
        }
        entries.append(
            {
                "fact_id": fact_id,
                "subject": "{}:{}".format(fact.get("subject_type"), fact.get("subject_id")),
                "subject_key": fact.get("subject_id"),
                "predicate": fact.get("predicate"),
                "value": fact.get("object"),
                "sources": [
                    {"source": source, "rank": lists[source].index(fact_id) + 1}
                    for source in SEARCH_SOURCES
                    if fact_id in lists.get(source, [])
                ],
                "components": {name: round(value, 6) for name, value in components.items()},
                "details": {
                    "rrf_raw": round(scores.get(fact_id, 0.0), 6),
                    "age_days": None if age_days is None else round(age_days, 3),
                    "last_access_age_days": (
                        None if access_age is None else round(access_age, 3)
                    ),
                    "access_boost": round(access_boost, 6),
                    "created_by": fact.get("created_by"),
                    "updated_at": fact.get("updated_at"),
                },
                "score": round(
                    sum(SEARCH_WEIGHTS[name] * components[name] for name in SEARCH_WEIGHTS),
                    6,
                ),
                "confidence": float(fact.get("confidence") or 0.0),
                "updated_at": fact.get("updated_at"),
                "included": False,
                "rank": None,
                "reason": "",
            }
        )
    entries.sort(key=_candidate_sort_key)
    boundary = None
    if after is not None:
        # Resume by position, not by the stored score alone: the rrf component
        # is normalized by the best score of this candidate set, so an insert
        # between pages re-scales every score and a row already served would
        # rank after the cursor and be served twice. Finding the cursor row in
        # the new ranking and continuing strictly past it keeps the walk exact.
        for position, entry in enumerate(entries):
            if entry["fact_id"] == after[3]:
                boundary = position
                break
        after_key = (
            None
            if boundary is not None
            else _candidate_sort_key(
                {
                    "score": after[0],
                    "confidence": after[1],
                    "updated_at": after[2],
                    "fact_id": after[3],
                }
            )
        )
    else:
        after_key = None
    selected: List[Dict[str, Any]] = []
    per_subject: Dict[str, int] = {}
    seen = 0
    scanning = after_key is None and boundary is None
    for position, entry in enumerate(entries, start=1):
        used = per_subject.get(entry["subject_key"], 0)
        if used >= subject_cap:
            entry["reason"] = "diversity: subject cap reached ({} per subject)".format(
                subject_cap
            )
            continue
        if boundary is not None:
            # Everything at or above the cursor row in the current ranking was
            # already served: replay it for the per-subject cap, never emit it.
            at_or_before = position <= boundary + 1
        elif not scanning:
            at_or_before = after_key is not None and _at_or_before(entry, after_key)
        else:
            at_or_before = False
        if at_or_before:
            # Replay the previous pages so the per-subject cap is exact, then
            # start emitting strictly after the cursor's row.
            per_subject[entry["subject_key"]] = used + 1
            seen += 1
            entry["included"] = True
            entry["rank"] = seen
            entry["cursor_before"] = True
            entry["reason"] = "before cursor"
            continue
        scanning = True
        if len(selected) >= limit:
            entry["reason"] = "below cutoff: rank {} > limit {}".format(position, limit)
            continue
        per_subject[entry["subject_key"]] = used + 1
        seen += 1
        entry["included"] = True
        entry["rank"] = seen
        names = "+".join(source["source"] for source in entry["sources"]) or "none"
        entry["reason"] = "included: matched {}".format(names)
        selected.append(entry)
    payload["candidates"] = entries
    payload["results"] = [facts[entry["fact_id"]] for entry in selected]
    explain_ms = (perf_counter() - started) * 1000.0 if explain else 0.0
    _record_search_metrics(
        conn, started, len(entries), degraded, explain_ms, owned_transaction
    )
    return payload


def search_facts(
    conn: sqlite3.Connection,
    query: str,
    include_sensitive: bool = False,
    include_archived: bool = False,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Ranked search results, without the per-candidate explanation."""
    payload = hybrid_search(
        conn,
        query,
        limit=limit,
        include_sensitive=include_sensitive,
        include_archived=include_archived,
    )
    return payload["results"]


def _fts_available(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'facts_fts'"
    ).fetchone()
    return row is not None


def _fts_query(query: str) -> str:
    return '"{}"'.format(query.replace('"', '""'))


def recent_facts(
    conn: sqlite3.Connection,
    limit: int = 5,
    include_sensitive: bool = False,
    include_archived: bool = False,
) -> List[Dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT * FROM facts
        WHERE deleted_at IS NULL AND superseded_by IS NULL
          {}{}
        ORDER BY updated_at DESC LIMIT ?
        """.format(
            "" if include_sensitive else "AND sensitivity NOT IN ('secret', 'health')",
            "" if include_archived else "AND archived_at IS NULL",
        ),
        (limit,),
    ).fetchall()
    return [_row_to_fact(row, conn) for row in rows]


def touch(conn: sqlite3.Connection, fact_id: str) -> None:
    """Record access: raise the decay base, never the current decayed score."""
    fact = get_fact(conn, fact_id)
    base = min(float(fact["decay_base"]) + 0.05, MAX_SCORE)
    score = max(base * float(fact["importance"]), MIN_SCORE)
    conn.execute(
        """
        UPDATE facts SET last_accessed_at = ?, decay_base = ?, score = ?,
            last_decayed_at = ?, last_decay_factor = 1.0
        WHERE id = ?
        """,
        (utc_now(), base, round(score, 6), utc_now(), fact_id),
    )
    conn.commit()


_PATTERNS = (
    ("person", re.compile(r"(?P<name>[A-Z][A-Za-z'\-]+) is my (?P<role>[\w\-\s]+?)(?:[.,;]|$)", re.I)),
    ("preference", re.compile(r"\bI prefer (?P<pref>.+?)(?:[.;]|$)", re.I)),
    ("deadline", re.compile(r"\bdeadline(?: is)? (?P<date>\d{4}-\d{2}-\d{2})", re.I)),
    ("note", re.compile(r"\bremember(?: that)? (?P<note>.+?)(?:[.;]|$)", re.I)),
)


def extract_facts(text: str) -> List[Dict[str, Any]]:
    """Deterministic, conservative extraction used before an LLM worker exists."""
    if not text or not text.strip():
        return []
    found: Dict[tuple, Dict[str, Any]] = {}

    def add(subject_type, subject_id, predicate, value, confidence, span):
        key = (subject_type, subject_id, predicate, str(value))
        if key in found:
            return
        found[key] = {
            "subject_type": subject_type,
            "subject_id": subject_id,
            "predicate": predicate,
            "value": str(value).strip(),
            "confidence": confidence,
            "span": span,
        }

    for kind, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            if kind == "person":
                name = match.group("name").strip()
                add("person", name.lower(), "role", match.group("role").strip(), 0.7, match.group(0))
            elif kind == "preference":
                add("self", "self", "preference", match.group("pref").strip(), 0.7, match.group(0))
            elif kind == "deadline":
                add("self", "self", "deadline", match.group("date").strip(), 0.75, match.group(0))
            elif kind == "note":
                add("self", "self", "note", match.group("note").strip(), 0.55, match.group(0))
    return list(found.values())


def apply_extracted(
    conn: sqlite3.Connection,
    candidates: List[Dict[str, Any]],
    created_by: str = "extractor",
) -> List[Dict[str, Any]]:
    facts = []
    for candidate in candidates:
        facts.append(
            add_fact(
                conn,
                candidate["subject_type"],
                candidate["subject_id"],
                candidate["predicate"],
                candidate["value"],
                confidence=float(candidate.get("confidence", 0.6)),
                source="extractor",
                created_by=created_by,
                metadata={"span": candidate.get("span", "")},
            )
        )
    return facts


def import_json(
    conn: sqlite3.Connection, data: Dict[str, Any], dry_run: bool = False
) -> int:
    count = 0
    for item in data.get("facts", []):
        if item.get("deleted_at"):
            continue
        if dry_run:
            count += 1
            continue
        add_fact(
            conn,
            item["subject_type"],
            item["subject_id"],
            item["predicate"],
            item.get("object"),
            confidence=float(item.get("confidence", 0.8)),
            source="import",
            created_by=item.get("created_by", "import"),
            sensitivity=item.get("sensitivity", "normal"),
            tags=item.get("tags") or [],
            metadata=item.get("metadata") or {},
        )
        count += 1
    return count


def _history_decrypt(conn: sqlite3.Connection, fact_id: str, snapshot: Any) -> Any:
    if not isinstance(snapshot, dict):
        return snapshot
    sensitivity = snapshot.get("sensitivity") or "normal"
    if sensitivity not in sensitive_fields.SENSITIVITIES:
        return snapshot
    version = snapshot.get("_dt_enc")
    if not version:
        # Legacy plaintext sensitive snapshots fail closed; backfill/conversion is PR2.
        raise sensitive_fields.DecryptionError("cannot decrypt object for row {}".format(fact_id))
    try:
        key = sensitive_fields.keyring_for_connection(conn).cached_key(sensitivity, int(version))
        for column in ("object", "metadata"):
            raw = snapshot.get(column)
            if not isinstance(raw, str) or not raw.startswith(sensitive_fields.ENVELOPE_PREFIX):
                raise sensitive_fields.DecryptionError("cannot decrypt {} for row {}".format(column, fact_id))
            snapshot[column] = json_load(sensitive_fields.decrypt_field(
                key, raw, table="fact_history", column=column, row_id=fact_id,
                sensitivity=sensitivity, version=int(version),
            ))
        snapshot.pop("_dt_enc", None)
        return snapshot
    except sensitive_fields.DecryptionError:
        raise
    except Exception:
        raise sensitive_fields.DecryptionError("cannot decrypt object for row {}".format(fact_id)) from None


def _history_encrypt(conn: sqlite3.Connection, fact_id: str, snapshot: Any, sensitivity: Optional[str] = None) -> Any:
    if not isinstance(snapshot, dict):
        return snapshot
    sensitivity = sensitivity or snapshot.get("sensitivity") or "normal"
    if sensitivity not in sensitive_fields.SENSITIVITIES or snapshot.get("_dt_enc"):
        return snapshot
    try:
        version = sensitive_fields.keyring_for_connection(conn).ensure_key(sensitivity, commit=False)
        key = sensitive_fields.keyring_for_connection(conn).cached_key(sensitivity, version)
        result = dict(snapshot)
        result["sensitivity"] = sensitivity
        for column in ("object", "metadata"):
            value = result.get(column) if column == "object" else (result.get("metadata") or {})
            result[column] = sensitive_fields.encrypt_field(
                key, canonical(value), table="fact_history", column=column,
                row_id=fact_id, sensitivity=sensitivity, version=version,
            )
        result["_dt_enc"] = version
        return result
    except DaythreadError:
        raise
    except Exception:
        raise KeyUnavailable("sensitive key unavailable for row {}".format(fact_id)) from None


def _encrypt_history_rows(conn: sqlite3.Connection, fact_id: str, sensitivity: str) -> None:
    rows = conn.execute("SELECT rowid, before, after FROM fact_history WHERE fact_id = ?", (fact_id,)).fetchall()
    for row in rows:
        out = []
        for raw in (row["before"], row["after"]):
            snap = json_load(raw) if raw else None
            if not isinstance(snap, dict) or snap.get("_dt_enc"):
                out.append(raw)
                continue
            out.append(canonical(_history_encrypt(conn, fact_id, snap, sensitivity=sensitivity)))
        if out != [row["before"], row["after"]]:
            conn.execute("UPDATE fact_history SET before = ?, after = ? WHERE rowid = ?", (out[0], out[1], row["rowid"]))


def _append_history(
    conn: sqlite3.Connection,
    fact_id: str,
    event_id: Optional[str],
    action: str,
    before: Optional[Dict[str, Any]],
    after: Optional[Dict[str, Any]],
    recorded_at: Optional[str] = None,
) -> None:
    now = recorded_at or utc_now()
    after_sens = after.get("sensitivity") if isinstance(after, dict) else None
    before_sens = before.get("sensitivity") if isinstance(before, dict) else None
    sensitive = (after_sens if after_sens in sensitive_fields.SENSITIVITIES
                 else before_sens if before_sens in sensitive_fields.SENSITIVITIES else None)
    if sensitive:
        _encrypt_history_rows(conn, fact_id, sensitive)
        if isinstance(before, dict):
            before = _history_encrypt(conn, fact_id, before, sensitivity=sensitive)
        if isinstance(after, dict) and after_sens in sensitive_fields.SENSITIVITIES:
            after = _history_encrypt(conn, fact_id, after)
    conn.execute(
        """
        INSERT INTO fact_history(
            id, fact_id, event_id, action, before, after, ts, recorded_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            uuid4().hex,
            fact_id,
            event_id,
            action,
            canonical(before) if before is not None else None,
            canonical(after) if after is not None else None,
            now,
            now,
        ),
    )


def _event_value(value: Any, sensitivity: str) -> Any:
    """Redact the value written to new ``fact.added`` event payloads (#714).

    ``health``/``secret`` facts store the same placeholder the evidence snippet
    uses; the fact row keeps the raw object and historical events are untouched
    (parent #114 tracks the historical ledger scan/redaction follow-up).  Kept
    at the end of the module so existing baseline line numbers do not move.
    """
    if sensitivity in ("secret", "health"):
        return "[redacted: sensitivity={}]".format(sensitivity)
    return value

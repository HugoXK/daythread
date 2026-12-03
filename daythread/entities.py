"""Entity graph slice A: normalization, entity/alias persistence, resolution.

The graph starts here (#69): ``entities`` holds the canonical object,
``entity_aliases`` maps every spelling to exactly one of them, and
``entity_merges`` is reserved for the merge/split slice. Slice A deliberately
does not write ``facts.entity_id`` or change retrieval; the column exists and
stays ``NULL`` until resolution-at-write-time lands.
"""

from __future__ import annotations

import sqlite3
import unicodedata
from typing import Any, Dict, List, Optional
from uuid import uuid4

from .db import row_to_dict, utc_now

# Kept in step with ``memory.SUBJECT_TYPES`` (a test asserts the parity) without
# importing memory here: slice B imports this module from memory, and a module
# cycle would make the import order load-bearing.
ENTITY_TYPES = ("self", "person", "project", "org", "routine", "goal")

DEFAULT_ALIAS_CONFIDENCE = 0.9


def _clean_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("entity name must be a non-empty string")
    return unicodedata.normalize("NFKC", value).strip()


def normalize_alias(alias: Any) -> str:
    """Return the lookup spelling for an alias.

    NFKC folds compatibility forms (full-width letters become ASCII), runs of
    whitespace collapse, and the result is case-folded. An email-shaped alias
    keeps its ``local@domain`` split so the domain is case-folded and a trailing
    root dot is dropped; the local part is case-folded too because aliases in
    this graph are identifiers, not RFC 5321 mailboxes.
    """
    if not isinstance(alias, str) or not alias.strip():
        raise ValueError("alias must be a non-empty string")
    text = unicodedata.normalize("NFKC", alias).strip()
    text = " ".join(text.split())
    if "@" in text and not any(character.isspace() for character in text):
        local, _, domain = text.rpartition("@")
        if local and domain:
            domain = domain.casefold().rstrip(".")
            if not domain:
                raise ValueError("alias must be a non-empty string")
            return "{}@{}".format(local.casefold(), domain)
    return text.casefold()


def _validate_confidence(confidence: Any) -> float:
    if isinstance(confidence, bool):
        raise ValueError("confidence must be between 0 and 1")
    try:
        value = float(confidence)
    except (TypeError, ValueError):
        raise ValueError("confidence must be between 0 and 1")
    if not (0.0 <= value <= 1.0):
        raise ValueError("confidence must be between 0 and 1")
    return value


def get_entity(conn: sqlite3.Connection, entity_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM entities WHERE id = ?", (entity_id,)).fetchone()
    if row is None:
        raise KeyError("entity not found: {}".format(entity_id))
    return row_to_dict(row)


def create_entity(
    conn: sqlite3.Connection,
    entity_type: str,
    canonical_name: str,
    *,
    entity_id: Optional[str] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """Persist a canonical entity; aliases are added separately."""
    if entity_type not in ENTITY_TYPES:
        raise ValueError("entity_type must be one of {}".format(", ".join(ENTITY_TYPES)))
    name = _clean_name(canonical_name)
    if entity_id is None:
        entity_id = uuid4().hex
    elif not isinstance(entity_id, str) or not entity_id:
        raise ValueError("entity_id must be a non-empty string")
    now = utc_now()
    try:
        conn.execute(
            """
            INSERT INTO entities(
                id, type, canonical_name, created_at, updated_at, merged_into
            ) VALUES (?, ?, ?, ?, ?, NULL)
            """,
            (entity_id, entity_type, name, now, now),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError("entity id already exists: {}".format(entity_id)) from exc
    if commit:
        conn.commit()
    return get_entity(conn, entity_id)


def add_alias(
    conn: sqlite3.Connection,
    entity_id: str,
    alias: str,
    *,
    source: str = "user",
    confidence: float = DEFAULT_ALIAS_CONFIDENCE,
    commit: bool = True,
) -> Dict[str, Any]:
    """Bind one normalized alias to an existing entity.

    Re-adding the same alias to the same entity is idempotent and returns the
    stored row unchanged. A collision with another entity is refused: the graph
    never silently reassigns an alias that already resolves somewhere.
    """
    normalized = normalize_alias(alias)
    value = _validate_confidence(confidence)
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source must be a non-empty string")
    entity = get_entity(conn, entity_id)
    if entity["merged_into"]:
        raise ValueError(
            "entity {} is merged into {}; add the alias to the canonical entity".format(
                entity_id, entity["merged_into"]
            )
        )
    existing = conn.execute(
        "SELECT * FROM entity_aliases WHERE alias = ?", (normalized,)
    ).fetchone()
    if existing is not None:
        if existing["entity_id"] == entity_id:
            return row_to_dict(existing)
        raise ValueError(
            "alias {!r} already resolves to entity {}; refusing to reassign it to {}".format(
                normalized, existing["entity_id"], entity_id
            )
        )
    now = utc_now()
    try:
        conn.execute(
            """
            INSERT INTO entity_aliases(
                alias, entity_id, source, confidence, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (normalized, entity_id, source.strip(), value, now),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError(
            "alias {!r} collided while being added to entity {}".format(
                normalized, entity_id
            )
        ) from exc
    if commit:
        conn.commit()
    return row_to_dict(
        conn.execute(
            "SELECT * FROM entity_aliases WHERE alias = ?", (normalized,)
        ).fetchone()
    )


def resolve_alias(
    conn: sqlite3.Connection, alias: str
) -> Optional[Dict[str, Any]]:
    """Return the entity for ``alias``, or ``None`` when it is not mapped.

    A row whose entity is gone is corruption, not a miss: it raises instead of
    pretending the alias is unknown (the failure mode the card calls fail-closed).
    """
    normalized = normalize_alias(alias)
    row = conn.execute(
        """
        SELECT a.alias, a.source, a.confidence, a.created_at AS alias_created_at,
               a.entity_id AS alias_entity_id,
               e.id, e.type, e.canonical_name, e.created_at, e.updated_at,
               e.merged_into
        FROM entity_aliases AS a
        LEFT JOIN entities AS e ON e.id = a.entity_id
        WHERE a.alias = ?
        """,
        (normalized,),
    ).fetchone()
    if row is None:
        return None
    data = row_to_dict(row)
    if data["id"] is None:
        raise ValueError(
            "alias {!r} points to missing entity {!r}".format(
                normalized, data["alias_entity_id"]
            )
        )
    return data


def list_aliases(
    conn: sqlite3.Connection, entity_id: str
) -> List[Dict[str, Any]]:
    get_entity(conn, entity_id)
    rows = conn.execute(
        "SELECT * FROM entity_aliases WHERE entity_id = ? ORDER BY created_at, alias",
        (entity_id,),
    ).fetchall()
    return [row_to_dict(row) for row in rows]

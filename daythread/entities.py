"""Entity graph (#69): normalization, aliases, and resolution at write time.

``entities`` is the canonical object, ``entity_aliases`` maps spellings to it,
and ``entity_merges`` is reserved for the merge/split slice.
:func:`resolve_or_create` runs inside a fact write, so ``facts.entity_id`` is
filled as facts are created; rows written earlier keep ``NULL``.

Resolution is exact after normalization — no fuzzy match, no auto-merge. An
unknown spelling creates a new entity a human can merge later; auto-merging on
similarity would silently move one person's facts onto another's.
"""

from __future__ import annotations

import sqlite3
import unicodedata
from typing import Any, Dict, List, Optional
from uuid import uuid4

from . import syncops
from .db import row_to_dict, utc_now

# Kept in step with ``memory.SUBJECT_TYPES`` (a test asserts the parity) without
# importing memory here: slice B imports this module from memory, and a module
# cycle would make the import order load-bearing.
ENTITY_TYPES = ("self", "person", "project", "org", "routine", "goal")

DEFAULT_ALIAS_CONFIDENCE = 0.9

# Confidence stored on an alias that write-time resolution created from an
# exact normalized subject. Fuzzy or imported aliases carry their own value;
# nothing below 1.0 is ever consulted to decide identity in this slice.
WRITE_SOURCE_CONFIDENCE = 1.0

# Invisible characters that make two spellings *look* identical while hashing
# differently: ZWSP, ZWNJ, ZWJ, WORD JOINER, BOM. They carry no meaning in a
# name, so normalization deletes them instead of letting a copy-paste create a
# second entity.
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)


def _clean_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("entity name must be a non-empty string")
    name = unicodedata.normalize("NFKC", value).translate(_ZERO_WIDTH)
    name = " ".join(name.split())
    if not name:
        raise ValueError("entity name must be a non-empty string")
    return name


def normalize_alias(alias: Any) -> str:
    """Return the lookup spelling for an alias.

    NFKC folds compatibility forms (full-width letters become ASCII), invisible
    zero-width characters are deleted, runs of whitespace collapse, and the
    result is case-folded. An email-shaped alias keeps its ``local@domain``
    split so the domain is case-folded and a trailing root dot is dropped; the
    local part is case-folded too, and a ``+tag`` suffix is kept because aliases
    in this graph are identifiers (``maya+notes@`` is a different spelling that
    the resolve step will not fold onto ``maya@``).

    Confusable lookalikes (Cyrillic ``а`` for Latin ``a``) are deliberately
    **not** folded: that needs a confusables table and a wrong entry merges
    unrelated people. They stay distinct until a human merges them.
    """
    if not isinstance(alias, str) or not alias.strip():
        raise ValueError("alias must be a non-empty string")
    text = unicodedata.normalize("NFKC", alias).translate(_ZERO_WIDTH).strip()
    text = " ".join(text.split())
    if not text:
        raise ValueError("alias must be a non-empty string")
    if "@" in text and not any(character.isspace() for character in text):
        local, _, domain = text.rpartition("@")
        if local and domain:
            domain = domain.casefold().rstrip(".")
            if not domain:
                raise ValueError(
                    "alias {!r} has an empty domain once the trailing dot is removed".format(
                        alias
                    )
                )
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
                id, type, canonical_name, name_key, created_at, updated_at,
                merged_into
            ) VALUES (?, ?, ?, ?, ?, ?, NULL)
            """,
            (entity_id, entity_type, name, normalize_alias(name), now, now),
        )
    except sqlite3.IntegrityError as exc:
        raise ValueError("entity id already exists: {}".format(entity_id)) from exc
    # One durable op per mutation (#77), in the same transaction as the row.
    syncops.record_entity(conn, entity_id, "add")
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
    # An alias is entity state, so the entity row is re-logged with its alias set.
    syncops.record_entity(conn, entity_id, "update")
    if commit:
        conn.commit()
    return row_to_dict(
        conn.execute(
            "SELECT * FROM entity_aliases WHERE alias = ?", (normalized,)
        ).fetchone()
    )


MAX_MERGE_DEPTH = 32


def _canonical_id(conn: sqlite3.Connection, entity_id: str) -> str:
    """Follow ``merged_into`` from ``entity_id`` to the entity facts belong to.

    A merge keeps the old row as a redirect, so a lookup that lands on a merged
    entity must continue to its canonical target instead of returning the husk.
    A missing link or a cycle is corruption and raises: following a redirect
    must never guess.
    """
    seen: List[str] = []
    current: Optional[str] = entity_id
    while current is not None:
        if current in seen or len(seen) > MAX_MERGE_DEPTH:
            raise ValueError(
                "entity merge chain from {!r} does not terminate".format(entity_id)
            )
        seen.append(current)
        row = conn.execute(
            "SELECT merged_into FROM entities WHERE id = ?", (current,)
        ).fetchone()
        if row is None:
            raise ValueError("alias points to missing entity {!r}".format(current))
        current = row["merged_into"]
    return seen[-1]


def resolve_alias(
    conn: sqlite3.Connection, alias: str
) -> Optional[Dict[str, Any]]:
    """Return the canonical entity for ``alias``, or ``None`` when unmapped.

    A row whose entity is gone is corruption, not a miss: it raises instead of
    pretending the alias is unknown. An alias that points to a *merged* entity
    resolves to the canonical one, with ``requested_entity_id`` recording where
    the spelling actually pointed.

    The lookup is by the *normalized* spelling (``WHERE a.alias = ?``), so any
    row it returns already has that normalized form and the equality check below
    is defensive, not a detector: it cannot fire on a row this query could
    return. A stored spelling that is not its own normalized form — a writer that
    bypassed :func:`add_alias` — is invisible to lookups instead, and
    :func:`audit_aliases` (run by ``dt doctor``) is what reports those rows.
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
    # Defensive only: the row was looked up by the normalized spelling above, so
    # this cannot fire. `audit_aliases` is the detector for unnormalized rows.
    if data["alias"] != normalized:
        raise ValueError(
            "stored alias {!r} is not normalized ({!r}); write aliases through "
            "entities.add_alias".format(data["alias"], normalized)
        )
    canonical_id = _canonical_id(conn, data["id"])
    if canonical_id != data["id"]:
        canonical = get_entity(conn, canonical_id)
        data = dict(
            canonical,
            alias=data["alias"],
            source=data["source"],
            confidence=data["confidence"],
            alias_created_at=data["alias_created_at"],
            alias_entity_id=data["alias_entity_id"],
            requested_entity_id=data["id"],
        )
    return data


def resolve_or_create(
    conn: sqlite3.Connection,
    subject_type: str,
    subject_id: str,
    *,
    source: str = "write",
    confidence: float = WRITE_SOURCE_CONFIDENCE,
    commit: bool = True,
) -> Dict[str, Any]:
    """Resolve ``subject_id`` to its entity, creating one on first sight.

    Two exact lookups: the alias row, then a canonical name with the same
    ``name_key``. A hit on a merged entity follows the redirect. A miss creates
    the entity and records the spelling as its alias in the same transaction, so
    a repeat call finds it and never duplicates it.
    """
    if subject_type not in ENTITY_TYPES:
        raise ValueError("entity_type must be one of {}".format(", ".join(ENTITY_TYPES)))
    normalized = normalize_alias(subject_id)
    value = _validate_confidence(confidence)
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source must be a non-empty string")
    hit = resolve_alias(conn, normalized)
    if hit is not None and hit["type"] == subject_type:
        return dict(hit, resolved_by="alias")
    # ``entity_aliases.alias`` is global in this schema, so a spelling typed in
    # as ``self`` first keeps the alias row even when a ``person`` fact uses the
    # same spelling later (markdown imports do this). The second type is then
    # found through its own ``name_key`` instead of stealing the alias, and the
    # merge slice is where a human decides whether the two entities are one.
    row = conn.execute(
        """
        SELECT * FROM entities
        WHERE type = ? AND name_key = ? AND merged_into IS NULL
        ORDER BY created_at, id
        LIMIT 1
        """,
        (subject_type, normalized),
    ).fetchone()
    if row is not None:
        return dict(row_to_dict(row), alias=normalized, resolved_by="canonical_name")
    entity = create_entity(
        conn, subject_type, subject_id, commit=False
    )
    resolved_by = "created"
    if hit is None:
        add_alias(
            conn, entity["id"], normalized, source=source, confidence=value, commit=False
        )
    else:
        # The spelling already belongs to an entity of another type; that
        # entity keeps the alias, so this one is reachable by canonical name.
        resolved_by = "created_without_alias"
    if commit:
        conn.commit()
    return dict(
        get_entity(conn, entity["id"]),
        alias=normalized,
        resolved_by=resolved_by,
    )


def list_aliases(
    conn: sqlite3.Connection, entity_id: str
) -> List[Dict[str, Any]]:
    get_entity(conn, entity_id)
    rows = conn.execute(
        "SELECT * FROM entity_aliases WHERE entity_id = ? ORDER BY created_at, alias",
        (entity_id,),
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def audit_aliases(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Return alias rows whose stored spelling is not its normalized form.

    Those rows can only come from a writer that bypassed :func:`add_alias` (a
    hand-run SQL import, a backfill script). They are invisible to lookups,
    which would silently lose the fact that used the spelling, so ``dt doctor``
    reports them instead of letting the graph drift.
    """
    corrupt: List[Dict[str, Any]] = []
    for row in conn.execute(
        "SELECT alias, entity_id, source, confidence, created_at FROM entity_aliases"
    ).fetchall():
        data = row_to_dict(row)
        try:
            normalized = normalize_alias(data["alias"])
        except ValueError:
            normalized = None
        if normalized != data["alias"]:
            corrupt.append(data)
    return corrupt

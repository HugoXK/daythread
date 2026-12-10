"""Entity graph (#69): normalization, aliases, and resolution at write time.

``entities`` is the canonical object, ``entity_aliases`` maps spellings to it,
and :func:`merge` / :func:`split` join two entities and reverse one join, with
``entity_merge_moves`` recording what a merge touched.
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

from . import ledger, obs, syncops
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
    pretending the alias is unknown. An alias that points at a *merged* entity
    resolves to the canonical one, with ``requested_entity_id`` recording where
    the spelling actually pointed.

    The lookup compares the *normalized* spelling (``WHERE a.alias = ?`` with
    ``normalize_alias(alias)``), so a row written un-normalized directly into
    ``entity_aliases`` is invisible here: the check below cannot fire, because
    the value it compares always came back from that same equality. Such a row
    does not raise — it silently stops matching. :func:`audit_aliases` is the
    detector for them and ``dt doctor`` reports what it finds; write aliases
    through :func:`add_alias` so the question never comes up.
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


# A merge of an entity that carries either of these must be consented to: the
# facts stay facts, but joining two identities can expose one person's sensitive
# rows under the other's name in a retrieval the user did not expect.
SENSITIVE_FACT_LEVELS = ("secret", "health")

MERGE_INSTALLED = "alias_installed"
MERGE_MOVED = "alias_moved"
MERGE_FACT = "fact"
# A merge that repointed and installed nothing still writes one sentinel row,
# so a v29 merge is distinguishable from a pre-v29 merge with no log at all.
MERGE_NOOP = "noop"


def _entity_ref(
    conn: sqlite3.Connection, ref: str, *, allow_merged: bool = False
) -> Dict[str, Any]:
    """Resolve an id or a spelling to its entity row, refusing unknown input.

    ``allow_merged`` is for the merge entry point, which must see the husk
    itself: a source that is already a redirect cannot be merged again, and a
    target that is a husk is the wrong target. Everywhere else the canonical
    entity is what the caller means.
    """
    if not isinstance(ref, str) or not ref.strip():
        raise ValueError("entity must be a non-empty id or alias")
    row = conn.execute("SELECT * FROM entities WHERE id = ?", (ref,)).fetchone()
    if row is None:
        hit = resolve_alias(conn, ref)
        if hit is None:
            raise ValueError("unknown entity {!r}: no id or alias matches".format(ref))
        if not allow_merged:
            return hit
        row = conn.execute("SELECT * FROM entities WHERE id = ?", (ref,)).fetchone()
        if row is None:
            row = conn.execute(
                "SELECT e.* FROM entity_aliases AS a JOIN entities AS e ON e.id = a.entity_id "
                "WHERE a.alias = ?",
                (normalize_alias(ref),),
            ).fetchone()
        if row is None:
            raise ValueError("unknown entity {!r}: no id or alias matches".format(ref))
    data = row_to_dict(row)
    if data["merged_into"] and not allow_merged:
        return get_entity(conn, _canonical_id(conn, data["id"]))
    return data


def _source_spelling(conn: sqlite3.Connection, source: Dict[str, Any], target_id: str) -> Optional[str]:
    """The spelling a merge must install on the target, or None.

    ``create_entity`` installs no alias row, so the source's own canonical
    spelling usually has none. Without installing it, a write with the old
    spelling would find no alias, skip the merged husk in the canonical-name
    lookup and create a second entity for the same person — the merge would undo
    itself on the next write. A spelling that already belongs to the target is
    reused; one that belongs to the source is left to the alias move; one that
    belongs to a third entity is a collision, never a silent reassignment.
    """
    spelling = normalize_alias(source["canonical_name"])
    existing = conn.execute(
        "SELECT * FROM entity_aliases WHERE alias = ?", (spelling,)
    ).fetchone()
    if existing is None:
        return spelling
    if existing["entity_id"] in (target_id, source["id"]):
        return None
    raise ValueError(
        "source spelling {!r} already resolves to entity {}; refusing to reassign "
        "it to {}".format(spelling, existing["entity_id"], target_id)
    )


def merge(
    conn: sqlite3.Connection,
    from_entity: str,
    to_entity: str,
    *,
    actor: str,
    reason: str = "",
    consent: bool = False,
    dry_run: bool = False,
    commit: bool = True,
) -> Dict[str, Any]:
    """Merge ``from_entity`` into ``to_entity`` in one transaction.

    Every fact repointed, every alias moved and the spelling the merge installs
    are written to ``entity_merge_moves`` in the same transaction, so a split
    reverses rows instead of inferring them, and a failure rolls the whole merge
    back — there is no state in which the redirect exists without its log.
    """
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor must be a non-empty string")
    if commit and not dry_run and not conn.in_transaction:
        # BEGIN IMMEDIATE before the first read, including the entity refs and
        # every validation read below (#306 F1). A validation that runs before
        # the lock can be invalidated by a concurrent merge: a second
        # connection can merge the target into a third entity between the
        # cycle walk and the write, leaving the outer merge to build a chain.
        # Python's deferred BEGIN takes no write lock on a SELECT, so the lock
        # must be taken before the first read, not after it.
        conn.execute("BEGIN IMMEDIATE")
    try:
            source = _entity_ref(conn, from_entity, allow_merged=True)
            target = _entity_ref(conn, to_entity, allow_merged=True)
            if source["id"] == target["id"]:
                raise ValueError("cannot merge entity {} into itself".format(source["id"]))
            if source["merged_into"]:
                raise ValueError(
                    "entity {} is already merged into {}; split that merge first".format(
                        source["id"], source["merged_into"]
                    )
                )
            if target["merged_into"]:
                raise ValueError(
                    "cannot merge into entity {}: it is merged into {}; merge into the "
                    "canonical entity instead".format(target["id"], target["merged_into"])
                )
            canonical_target = _canonical_id(conn, target["id"])
            if canonical_target == source["id"]:
                raise ValueError(
                    "merging {} into {} would create a cycle: {} already redirects to "
                    "{}".format(source["id"], target["id"], target["id"], source["id"])
                )

            sensitive = conn.execute(
                "SELECT COUNT(*) FROM facts WHERE entity_id IN (?, ?) "
                "AND sensitivity IN ('secret', 'health')",
                (source["id"], target["id"]),
            ).fetchone()[0]
            if sensitive and not consent:
                raise ValueError(
                    "merge touches {} fact(s) with sensitivity secret/health; pass consent=True "
                    "with a reason to merge them anyway".format(sensitive)
                )
            if consent and not (isinstance(reason, str) and reason.strip()):
                raise ValueError("consent requires a non-empty reason")

            spelling = _source_spelling(conn, source, target["id"])
            fact_ids = [
                row["id"]
                for row in conn.execute("SELECT id FROM facts WHERE entity_id = ? ORDER BY id", (source["id"],))
            ]
            aliases = [
                row["alias"]
                for row in conn.execute(
                    "SELECT alias FROM entity_aliases WHERE entity_id = ? ORDER BY alias", (source["id"],)
                )
            ]

            if dry_run:
                return {
                    "dry_run": True,
                    "from_entity": source["id"],
                    "to_entity": target["id"],
                    "facts": len(fact_ids),
                    "aliases": len(aliases),
                    "alias_installed": spelling,
                }

            merge_id = uuid4().hex
            now = utc_now()
            try:
                # The merge row comes first: the move log below references it by
                # ``merge_id``, and the foreign key is enforced immediately.
                conn.execute(
                    "INSERT INTO entity_merges(id, from_entity, to_entity, merged_at, actor, reason, reversible) "
                    "VALUES (?, ?, ?, ?, ?, ?, 1)",
                    (merge_id, source["id"], target["id"], now, actor, reason.strip()),
                )
                if spelling is not None:
                    conn.execute(
                        "INSERT INTO entity_aliases(alias, entity_id, source, confidence, created_at) "
                        "VALUES (?, ?, 'merge', 1.0, ?)",
                        (spelling, target["id"], now),
                    )
                    conn.execute(
                        "INSERT INTO entity_merge_moves(merge_id, kind, row_id, from_entity, to_entity) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (merge_id, MERGE_INSTALLED, spelling, source["id"], target["id"]),
                    )
                for fact_id in fact_ids:
                    moved = conn.execute(
                        "UPDATE facts SET entity_id = ? WHERE id = ? AND entity_id = ?",
                        (target["id"], fact_id, source["id"]),
                    ).rowcount
                    if moved != 1:
                        raise RuntimeError(
                            "fact {} moved while merge {} was running; the merge was rolled back".format(
                                fact_id, merge_id
                            )
                        )
                    conn.execute(
                        "INSERT INTO entity_merge_moves(merge_id, kind, row_id, from_entity, to_entity) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (merge_id, MERGE_FACT, fact_id, source["id"], target["id"]),
                    )
                for alias in aliases:
                    moved = conn.execute(
                        "UPDATE entity_aliases SET entity_id = ? WHERE alias = ? AND entity_id = ?",
                        (target["id"], alias, source["id"]),
                    ).rowcount
                    if moved != 1:
                        raise RuntimeError(
                            "alias {!r} moved while merge {} was running; the merge was rolled back".format(
                                alias, merge_id
                            )
                        )
                    conn.execute(
                        "INSERT INTO entity_merge_moves(merge_id, kind, row_id, from_entity, to_entity) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (merge_id, MERGE_MOVED, alias, source["id"], target["id"]),
                    )
                if spelling is None and not fact_ids and not aliases:
                    # A legitimate merge that moved nothing (the target already
                    # owned the source spelling) still has to be distinguishable
                    # from a pre-v29 merge with no log, or its redirect could
                    # never be split. The sentinel is a move row, not a move.
                    conn.execute(
                        "INSERT INTO entity_merge_moves(merge_id, kind, row_id, from_entity, to_entity) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (merge_id, MERGE_NOOP, merge_id, source["id"], target["id"]),
                    )
                conn.execute(
                    "UPDATE entities SET merged_into = ?, updated_at = ? WHERE id = ?",
                    (target["id"], now, source["id"]),
                )
                conn.execute("UPDATE entities SET updated_at = ? WHERE id = ?", (now, target["id"]))
                syncops.record_entity(conn, source["id"], "update")
                syncops.record_entity(conn, target["id"], "update")
                detail = {
                    "from_entity": source["id"],
                    "to_entity": target["id"],
                    "facts": len(fact_ids),
                    "aliases": len(aliases),
                    "alias_installed": spelling,
                    "consent": bool(consent),
                    "reason": reason.strip(),
                }
                obs.audit(
                    conn, "entity.merged", actor=actor, target=source["id"], detail=detail, commit=False
                )
                ledger.append_event(
                    conn,
                    source="entity",
                    kind="entity.merged",
                    payload=dict(detail, merge_id=merge_id),
                    commit=False,
                )
            except BaseException:
                conn.rollback()
                raise
            if commit:
                conn.commit()
            return {
                "id": merge_id,
                "from_entity": source["id"],
                "to_entity": target["id"],
                "merged_at": now,
                "actor": actor,
                "reason": reason.strip(),
                "consent": bool(consent),
                "alias_installed": spelling,
                "facts_moved": sorted(fact_ids),
                "aliases_moved": sorted(aliases),
            }

    except BaseException:
        conn.rollback()
        raise

def split(
    conn: sqlite3.Connection,
    merge_id: str,
    *,
    actor: str,
    dry_run: bool = False,
    commit: bool = True,
) -> Dict[str, Any]:
    """Reverse one recorded merge, driven by its move log.

    A row that moved on since the merge, or a fact created on the target after
    it, is left where it is and reported as ``kept``: the split restores exactly
    what the merge moved and nothing else.
    """
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor must be a non-empty string")
    if commit and not dry_run and not conn.in_transaction:
        # The plan and the writes must see one state (#306): a fact moved
        # after the plan read must not be clobbered back to the source by
        # an unguarded UPDATE, and the merge row must not be read twice.
        conn.execute("BEGIN IMMEDIATE")
    try:
            row = conn.execute("SELECT * FROM entity_merges WHERE id = ?", (merge_id,)).fetchone()
            if row is None:
                raise ValueError("unknown merge {!r}".format(merge_id))
            if conn.execute(
                "SELECT 1 FROM entity_merge_splits WHERE merge_id = ?", (merge_id,)
            ).fetchone():
                raise ValueError("merge {!r} has already been split".format(merge_id))
            moves = conn.execute(
                "SELECT * FROM entity_merge_moves WHERE merge_id = ? ORDER BY kind, row_id",
                (merge_id,),
            ).fetchall()
            if not moves:
                raise ValueError(
                    "merge {!r} has no move log (it predates v29 or was written by another "
                    "build); refusing to guess what it moved".format(merge_id)
                )
            source_id, target_id = row["from_entity"], row["to_entity"]
            restored_facts: List[str] = []
            kept_facts: List[str] = []
            restored_aliases: List[str] = []
            kept_aliases: List[str] = []
            for move in moves:
                kind, row_id = move["kind"], move["row_id"]
                if kind == MERGE_FACT:
                    fact = conn.execute("SELECT entity_id FROM facts WHERE id = ?", (row_id,)).fetchone()
                    if fact is not None and fact["entity_id"] == target_id:
                        restored_facts.append(row_id)
                    else:
                        kept_facts.append(row_id)
                elif kind == MERGE_MOVED:
                    alias = conn.execute(
                        "SELECT entity_id FROM entity_aliases WHERE alias = ?", (row_id,)
                    ).fetchone()
                    if alias is not None and alias["entity_id"] == target_id:
                        restored_aliases.append(row_id)
                    else:
                        kept_aliases.append(row_id)
                elif kind == MERGE_INSTALLED:
                    alias = conn.execute(
                        "SELECT entity_id FROM entity_aliases WHERE alias = ?", (row_id,)
                    ).fetchone()
                    if alias is not None and alias["entity_id"] == target_id:
                        restored_aliases.append(row_id)
                    else:
                        kept_aliases.append(row_id)
                elif kind == MERGE_NOOP:
                    # The merge moved nothing; the sentinel marks it as v29 so
                    # the split can clear the redirect without inventing moves.
                    continue
                else:
                    kept_aliases.append(row_id)

            # A fact created on the target *after* the merge stays there, and the split
            # names it in ``kept`` so the report is exact about what it did not touch.
            # Only rows the move log never saw qualify; a logged row already landed in
            # one of the two lists above.
            # ``facts`` carries no creation timestamp, so the ``add`` row of
            # ``fact_history`` (written in the same transaction as the fact) is the
            # durable answer to "was this here when the merge ran".
            logged = {move["row_id"] for move in moves}
            for later in conn.execute(
                """
                SELECT f.id
                FROM facts AS f
                JOIN fact_history AS h ON h.fact_id = f.id AND h.action = 'add'
                WHERE f.entity_id = ? AND h.ts >= ?
                ORDER BY f.id
                """,
                (target_id, row["merged_at"]),
            ):
                if later["id"] not in logged and later["id"] not in kept_facts:
                    kept_facts.append(later["id"])

            if dry_run:
                return {
                    "dry_run": True,
                    "merge_id": merge_id,
                    "restored_facts": sorted(restored_facts),
                    "restored_aliases": sorted(restored_aliases),
                    "kept_facts": sorted(kept_facts),
                    "kept_aliases": sorted(kept_aliases),
                }

            split_at = utc_now()
            try:
                restored_fact_now = []
                for fact_id in restored_facts:
                    moved = conn.execute(
                        "UPDATE facts SET entity_id = ? WHERE id = ? AND entity_id = ?",
                        (source_id, fact_id, target_id),
                    ).rowcount
                    if moved == 1:
                        restored_fact_now.append(fact_id)
                    else:
                        # A concurrent writer moved the fact after the plan
                        # read. The split restores exactly what it can still
                        # see on the target and reports the rest kept, instead
                        # of aborting the whole undo (#306 F1).
                        kept_facts.append(fact_id)
                restored_facts = restored_fact_now

                restored_alias_now = []
                for alias in restored_aliases:
                    if any(m["kind"] == MERGE_INSTALLED and m["row_id"] == alias for m in moves):
                        moved = conn.execute(
                            "DELETE FROM entity_aliases WHERE alias = ? AND entity_id = ?",
                            (alias, target_id),
                        ).rowcount
                    else:
                        moved = conn.execute(
                            "UPDATE entity_aliases SET entity_id = ? WHERE alias = ? AND entity_id = ?",
                            (source_id, alias, target_id),
                        ).rowcount
                    if moved == 1:
                        restored_alias_now.append(alias)
                    else:
                        kept_aliases.append(alias)
                restored_aliases = restored_alias_now

                conn.execute(
                    "UPDATE entities SET merged_into = NULL, updated_at = ? WHERE id = ?",
                    (split_at, source_id),
                )
                conn.execute(
                    "UPDATE entity_merges SET reversible = 0 WHERE id = ?", (merge_id,)
                )
                conn.execute(
                    "INSERT INTO entity_merge_splits(merge_id, split_at, actor, restored_facts, "
                    "restored_aliases, kept_facts, kept_aliases) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (merge_id, split_at, actor, len(restored_facts), len(restored_aliases),
                     len(kept_facts), len(kept_aliases)),
                )
                syncops.record_entity(conn, source_id, "update")
                detail = {
                    "merge_id": merge_id,
                    "from_entity": source_id,
                    "to_entity": target_id,
                    "restored_facts": len(restored_facts),
                    "restored_aliases": len(restored_aliases),
                    "kept_facts": len(kept_facts),
                    "kept_aliases": len(kept_aliases),
                }
                obs.audit(
                    conn, "entity.split", actor=actor, target=merge_id, detail=detail, commit=False
                )
                ledger.append_event(
                    conn, source="entity", kind="entity.split", payload=detail, commit=False
                )
            except BaseException:
                conn.rollback()
                raise
            if commit:
                conn.commit()
            return {
                "merge_id": merge_id,
                "split_at": split_at,
                "actor": actor,
                "restored_facts": sorted(restored_facts),
                "restored_aliases": sorted(restored_aliases),
                "kept_facts": sorted(kept_facts),
                "kept_aliases": sorted(kept_aliases),
            }

    except BaseException:
        conn.rollback()
        raise

def history(conn: sqlite3.Connection, entity_id: str) -> List[Dict[str, Any]]:
    """Merge and split records for one entity, in order, for ``dt entity show``."""
    entity = _entity_ref(conn, entity_id)
    rows = conn.execute(
        "SELECT * FROM entity_merges WHERE from_entity = ? OR to_entity = ? "
        "ORDER BY merged_at, id",
        (entity["id"], entity["id"]),
    ).fetchall()
    out: List[Dict[str, Any]] = []
    for row in rows:
        data = row_to_dict(row)
        counts = {
            r["kind"]: r["n"]
            for r in conn.execute(
                "SELECT kind, COUNT(*) AS n FROM entity_merge_moves WHERE merge_id = ? "
                "GROUP BY kind",
                (data["id"],),
            )
        }
        split_row = conn.execute(
            "SELECT * FROM entity_merge_splits WHERE merge_id = ?", (data["id"],)
        ).fetchone()
        out.append(
            dict(
                data,
                kind="merge",
                facts_moved=counts.get(MERGE_FACT, 0),
                aliases_moved=counts.get(MERGE_MOVED, 0),
                aliases_installed=counts.get(MERGE_INSTALLED, 0),
                split=row_to_dict(split_row) if split_row is not None else None,
            )
        )
    return out

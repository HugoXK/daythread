"""DSAR-style subject export, forget, and tombstone purge."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Sequence

from . import evidence, memory, obs, syncops
from .db import canonical, json_load, utc_now
from .errors import ValidationError


def export_subject(conn: sqlite3.Connection, subject_id: str) -> Dict[str, Any]:
    if not subject_id:
        raise ValidationError("subject_id is required")
    facts = memory.list_facts(
        conn,
        subject_id=subject_id,
        include_deleted=True,
        include_superseded=True,
        include_sensitive=True,
        include_archived=True,
    )
    history: List[Dict[str, Any]] = []
    for fact in facts:
        history.extend(memory.history(conn, fact["id"]))
    payload = {
        "subject_id": subject_id,
        "exported_at": utc_now(),
        "facts": facts,
        "history": history,
    }
    obs.audit(
        conn,
        "privacy.export",
        actor="user",
        target=subject_id,
        detail={"facts": len(facts), "history": len(history)},
    )
    return payload


def forget_subject(
    conn: sqlite3.Connection,
    subject_id: str,
    hard: bool = False,
) -> Dict[str, int]:
    if not subject_id:
        raise ValidationError("subject_id is required")
    facts = memory.list_facts(
        conn,
        subject_id=subject_id,
        include_deleted=True,
        include_superseded=True,
        include_sensitive=True,
        include_archived=True,
    )
    if not facts:
        obs.audit(
            conn,
            "privacy.forget",
            actor="user",
            target=subject_id,
            detail={"facts": 0, "history": 0, "events": 0, "hard": bool(hard)},
        )
        return {"facts": 0, "history": 0, "events": 0}
    if not hard:
        count = 0
        for fact in facts:
            if not fact["deleted_at"]:
                memory.delete_fact(conn, fact["id"])
                count += 1
        obs.audit(
            conn,
            "privacy.forget",
            actor="user",
            target=subject_id,
            detail={"facts": count, "hard": False},
        )
        return {"facts": count, "history": 0, "events": 0}

    fact_ids = [fact["id"] for fact in facts]
    placeholders = ", ".join("?" for _ in fact_ids)
    # Conflict resolutions keep a content fingerprint (and possibly a merged
    # value or reason) in resolution_json.  A hard subject forget must remove
    # those rows as well, otherwise the review workflow is a DSAR loophole.
    conn.execute(
        "DELETE FROM conflict_members WHERE fact_id IN ({})".format(placeholders),
        fact_ids,
    )
    conn.execute("DELETE FROM conflict_clusters WHERE subject_id = ?", (subject_id,))
    # A recorded sync conflict carries a copy of the peer's payload: it is part
    # of the export's surface, so the erase must remove it too (same DSAR rule
    # as the cluster rows above and the sync_ops scrub below).
    conn.execute(
        "DELETE FROM sync_conflicts WHERE entity_table = 'facts' "
        "AND entity_id IN ({})".format(placeholders),
        fact_ids,
    )
    # Embeddings are part of the subject's record: each row is derived from the
    # fact text and carries the sensitivity partition, and `facts` rows are
    # soft-deleted, so no foreign key could cascade it. Drop them here or a hard
    # forget leaves the vector (and its partition) behind (#68 / R1).
    embeddings = _delete_embeddings(conn, fact_ids)
    history = conn.execute(
        "DELETE FROM fact_history WHERE fact_id IN ({})".format(placeholders),
        fact_ids,
    ).rowcount
    # The evidence graph is part of the subject's record: a hard erase that leaves
    # the snippet behind is not an erase. Evidence shared with another subject's live
    # fact is kept by purge_facts().
    evidence.purge_facts(conn, fact_ids)
    # A hard erase is also an erase of the export: the change log would
    # otherwise hand the erased values to every fresh device and to anyone who
    # can read a bundle. Tombstone first (the deletion itself must travel), then
    # scrub the payloads, which keeps the op ids and versions valid.
    for fact_id in fact_ids:
        syncops.record_tombstone(conn, "facts", fact_id)
        syncops.scrub_entity(
            conn, "facts", fact_id, erase_reason="privacy.forget"
        )
    conn.execute("DELETE FROM facts WHERE subject_id = ?", (subject_id,))
    events = _delete_events_for_subject(conn, subject_id, fact_ids)
    conn.commit()
    obs.audit(
        conn,
        "privacy.forget",
        actor="user",
        target=subject_id,
        detail={
            "facts": len(fact_ids),
            "history": history,
            "events": events,
            "embeddings": embeddings,
            "hard": True,
        },
    )
    return {"facts": len(fact_ids), "history": history, "events": events}


def purge_tombstones(conn: sqlite3.Connection, older_than_days: int = 30) -> Dict[str, int]:
    if older_than_days < 0:
        raise ValidationError("older_than_days must be >= 0")
    cutoff = (
        datetime.now(timezone.utc) - timedelta(days=int(older_than_days))
    ).replace(microsecond=0).isoformat()
    rows = conn.execute(
        "SELECT id FROM facts WHERE deleted_at IS NOT NULL AND deleted_at < ?",
        (cutoff,),
    ).fetchall()
    ids = [row["id"] for row in rows]
    # Second selection source (section 3.3): the durable erased set. The fact
    # row and its history are already gone for these entities, so the query
    # above can never reach the conflict rows a late peer write produced. Take
    # the markers whose newest conflict row is older than the cutoff; a fresher
    # collision is worth one more look before it is dropped.
    erased_rows = conn.execute(
        """
        SELECT e.entity_table AS entity_table, e.entity_id AS entity_id
        FROM sync_erased AS e
        WHERE NOT EXISTS (
            SELECT 1 FROM sync_conflicts AS c
            WHERE c.entity_table = e.entity_table
              AND c.entity_id = e.entity_id
              AND c.created_at > ?
        )
        """,
        (cutoff,),
    ).fetchall()
    erased_ids = [(row["entity_table"], row["entity_id"]) for row in erased_rows]
    if not ids and not erased_ids:
        return {"facts": 0, "history": 0, "erased": 0}
    history = 0
    embeddings = 0
    if ids:
        placeholders = ", ".join("?" for _ in ids)
        # Same rule as the hard forget above: the vector is the fact's content,
        # so the purge that removes the tombstoned fact removes its embedding.
        embeddings = _delete_embeddings(conn, ids)
        history = conn.execute(
            "DELETE FROM fact_history WHERE fact_id IN ({})".format(placeholders), ids
        ).rowcount
        evidence.purge_facts(conn, ids)
        # A purged tombstone must take its recorded conflicts with it: they hold
        # a copy of the peer's payload, which may be the value being forgotten.
        conn.execute(
            "DELETE FROM sync_conflicts WHERE entity_table = 'facts' "
            "AND entity_id IN ({})".format(placeholders),
            ids,
        )
        # The row is already tombstoned, but its earlier ops (the add that
        # carried the value) are still in the log until compaction: scrub them.
        for fact_id in ids:
            syncops.scrub_entity(
                conn, "facts", fact_id, erase_reason="privacy.purge"
            )
        conn.execute(
            "DELETE FROM facts WHERE id IN ({})".format(placeholders), ids
        )
    # Every conflict row for an erased entity goes, whatever its reason: the
    # single `reason = 'erased'` audit row is in that set, so a purged entity
    # ends at 0 conflict rows and 0 payload bytes. The marker is kept -- it is
    # not garbage, it is the only lasting record that the value must not return.
    for entity_table, entity_id in erased_ids:
        conn.execute(
            "DELETE FROM sync_conflicts WHERE entity_table = ? AND entity_id = ?",
            (entity_table, entity_id),
        )
        syncops.scrub_entity(
            conn, entity_table, entity_id, erase_reason="privacy.purge"
        )
    conn.commit()
    obs.audit(
        conn,
        "privacy.purge",
        actor="user",
        detail={
            "facts": len(ids),
            "history": history,
            "embeddings": embeddings,
            "erased": len(erased_ids),
            "older_than_days": older_than_days,
        },
    )
    return {"facts": len(ids), "history": history, "erased": len(erased_ids)}


def _delete_embeddings(conn: sqlite3.Connection, fact_ids: Sequence[str]) -> int:
    """Drop the vector rows of ``fact_ids``; 0 on a store older than v34."""
    if not fact_ids:
        return 0
    found = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fact_embeddings'"
    ).fetchone()
    if found is None:
        return 0
    placeholders = ", ".join("?" for _ in fact_ids)
    return conn.execute(
        "DELETE FROM fact_embeddings WHERE fact_id IN ({})".format(placeholders),
        list(fact_ids),
    ).rowcount


def _delete_events_for_subject(
    conn: sqlite3.Connection, subject_id: str, fact_ids: Sequence[str] = ()
) -> int:
    removed = 0
    needles = [subject_id] + [fact_id for fact_id in fact_ids if fact_id]
    for row in conn.execute("SELECT id, payload FROM events").fetchall():
        payload = json_load(row["payload"])
        serialized = canonical(payload)
        if any(needle in serialized for needle in needles):
            conn.execute("DELETE FROM events WHERE id = ?", (row["id"],))
            removed += 1
    return removed

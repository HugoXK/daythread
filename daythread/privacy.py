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
    return {
        "subject_id": subject_id,
        "exported_at": utc_now(),
        "facts": facts,
        "history": history,
    }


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
        syncops.scrub_entity(conn, "facts", fact_id)
    conn.execute("DELETE FROM facts WHERE subject_id = ?", (subject_id,))
    events = _delete_events_for_subject(conn, subject_id, fact_ids)
    conn.commit()
    obs.audit(
        conn,
        "privacy.forget",
        actor="user",
        target=subject_id,
        detail={"facts": len(fact_ids), "history": history, "events": events, "hard": True},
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
    if not ids:
        return {"facts": 0, "history": 0}
    placeholders = ", ".join("?" for _ in ids)
    history = conn.execute(
        "DELETE FROM fact_history WHERE fact_id IN ({})".format(placeholders), ids
    ).rowcount
    evidence.purge_facts(conn, ids)
    # A purged tombstone must take its recorded conflicts with it: they hold a
    # copy of the peer's payload, which may be the value being forgotten.
    conn.execute(
        "DELETE FROM sync_conflicts WHERE entity_table = 'facts' "
        "AND entity_id IN ({})".format(placeholders),
        ids,
    )
    # The row is already tombstoned, but its earlier ops (the add that carried
    # the value) are still in the log until compaction: scrub them here.
    for fact_id in ids:
        syncops.scrub_entity(conn, "facts", fact_id)
    conn.execute(
        "DELETE FROM facts WHERE id IN ({})".format(placeholders), ids
    )
    conn.commit()
    obs.audit(
        conn,
        "privacy.purge",
        actor="user",
        detail={"facts": len(ids), "history": history, "older_than_days": older_than_days},
    )
    return {"facts": len(ids), "history": history}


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

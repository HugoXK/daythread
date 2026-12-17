"""Durable entity-level change log, per-table cursors, and tombstone apply (#77).

Every mutation of a syncable table appends exactly one row to ``sync_ops`` in
the same transaction as the write, through the explicit helpers in this module.
There are no triggers: a trigger that fires on an unexpected path is invisible
until the data diverges, and this module is the one place a reviewer can check.

Versions are per table and monotonic *inside one database*: ``sync_state`` holds
the next version to hand out, so a single write moves a table from 4 to 5 and
never reuses a number. Cursors are stored per peer device, because two devices
have independent version spaces; comparing them directly is what makes delta
sync lose data.

Design record: ``docs/SYNC.md`` (contract) and the ADR-lite on issue #77.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from uuid import uuid4

from . import obs
from .db import canonical, get_setting, json_load, row_to_dict, transaction, utc_now
from .errors import (
    BackupError,
    NotFoundError,
    SyncConflictGone,
    SyncConflictLocked,
    SyncConflictStale,
    SyncConflictTombstoned,
    ValidationError,
)

# Tables whose row-level mutations travel between devices. Execution logs
# (runs, run_steps, events, audit, model_usage) and device settings stay local
# on purpose: they describe what one machine did, not shared user state.
SYNCABLE_TABLES: Tuple[str, ...] = ("entities", "facts", "tasks", "commitments", "blobs")

#: Rows that are never written to the change log, listed so the test that
#: enumerates writers can assert the split deliberately instead of by accident.
LOCAL_ONLY_TABLES: Tuple[str, ...] = (
    "audit",
    "blob_chunks",
    "events",
    # #72: candidates are local until accepted; the fact they write syncs.
    "extraction_candidates",
    "meta",
    "model_usage",
    "run_recordings",
    "run_steps",
    "runs",
    "settings",
    "sync_applied",
    "sync_conflicts",
    "sync_cursors",
    "sync_devices",
    "sync_erased",
    "sync_ops",
    "sync_reflected",
    "sync_state",
    "sync_versions",
)

OPS: Tuple[str, ...] = ("add", "update", "delete")

MAX_PAYLOAD_BYTES = 4 * 1024 * 1024


def _identity(conn: sqlite3.Connection, table: str) -> None:
    if table not in SYNCABLE_TABLES:
        raise ValueError("table is not syncable: {}".format(table))


def device_id(conn: sqlite3.Connection) -> str:
    """Return this database's device id, creating and persisting it once."""
    value = get_setting(conn, "device.id", "") or ""
    if value:
        return value
    value = uuid4().hex
    # No commit here: device_id is called inside the caller's write transaction
    # (a commit would split the op from the row it describes), so the setting
    # joins that transaction instead.
    conn.execute(
        "INSERT OR IGNORE INTO settings(key, value) VALUES ('device.id', ?)", (value,)
    )
    return value


def register_device(conn: sqlite3.Connection, device: Optional[str] = None) -> str:
    value = device or device_id(conn)
    conn.execute(
        """
        INSERT INTO sync_devices(device_id, last_seen, last_ack_version)
        VALUES (?, ?, 0)
        ON CONFLICT(device_id) DO UPDATE SET last_seen = excluded.last_seen
        """,
        (value, utc_now()),
    )
    return value


def table_version(conn: sqlite3.Connection, table: str) -> int:
    """Highest version handed out for ``table`` in this database."""
    _identity(conn, table)
    row = conn.execute(
        "SELECT last_version FROM sync_state WHERE entity_table = ?", (table,)
    ).fetchone()
    return int(row["last_version"]) if row else 0


def vector(conn: sqlite3.Connection) -> Dict[str, int]:
    rows = conn.execute(
        "SELECT entity_table, last_version FROM sync_state ORDER BY entity_table"
    ).fetchall()
    return {row["entity_table"]: int(row["last_version"]) for row in rows}


def _next_version(conn: sqlite3.Connection, table: str) -> int:
    row = conn.execute(
        """
        UPDATE sync_state SET last_version = last_version + 1
        WHERE entity_table = ?
        RETURNING last_version
        """,
        (table,),
    ).fetchone()
    if row is not None:
        return int(row["last_version"])
    conn.execute(
        "INSERT INTO sync_state(entity_table, last_version) VALUES (?, 1)", (table,)
    )
    return 1


def _set_entity_version(
    conn: sqlite3.Connection,
    table: str,
    entity_id: str,
    version: int,
    payload_hash: Optional[str] = None,
) -> None:
    """Record the version this database has reflected for one entity.

    The payload hash is what lets the applier tell "the same op again" from
    "someone else's op at the same version": both carry the same number, only
    the payload bytes separate a harmless replay from a real divergence.
    """
    conn.execute(
        """
        INSERT INTO sync_versions(entity_table, entity_id, last_version, payload_hash)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(entity_table, entity_id)
        DO UPDATE SET
            last_version = MAX(last_version, excluded.last_version),
            payload_hash = CASE
                WHEN excluded.last_version >= sync_versions.last_version
                THEN COALESCE(excluded.payload_hash, sync_versions.payload_hash)
                ELSE sync_versions.payload_hash
            END
        """,
        (table, entity_id, int(version), payload_hash),
    )
    if payload_hash is not None:
        # The latest version alone cannot tell a replay of an older op from a
        # divergent edit, and ``forget_peer`` wipes the applied ids. Keep the
        # version+hash pairs this database actually reflected: this is the
        # evidence "already reflected" is answered from after a ``pull --full``.
        conn.execute(
            """
            INSERT OR REPLACE INTO sync_reflected(
                entity_table, entity_id, version, payload_hash
            ) VALUES (?, ?, ?, ?)
            """,
            (table, entity_id, int(version), payload_hash),
        )


def reflected_version_hash(
    conn: sqlite3.Connection, table: str, entity_id: str, version: int
) -> Optional[str]:
    """Hash this database reflected for one entity at one version, if any."""
    row = conn.execute(
        "SELECT payload_hash FROM sync_reflected "
        "WHERE entity_table = ? AND entity_id = ? AND version = ?",
        (table, entity_id, int(version)),
    ).fetchone()
    return row["payload_hash"] if row is not None else None


def _was_reflected(
    conn: sqlite3.Connection,
    table: str,
    entity_id: str,
    version: int,
    payload_hash: str,
) -> bool:
    """Whether this exact version+payload was written or applied here before."""
    # No latest-pair fallback: it accepted an unreflected (version, payload)
    # pair whenever the versions matched, which is exactly what a replay of a
    # pre-erase bundle looks like after the entity was erased. A pair that was
    # never reflected here is not evidence that this database saw it, so it
    # falls through to the conflict path instead of being swallowed as stale.
    return reflected_version_hash(conn, table, entity_id, version) == payload_hash


def reflected_hash(
    conn: sqlite3.Connection, table: str, entity_id: str
) -> Optional[str]:
    """Hash of the payload this database last reflected for one entity."""
    row = conn.execute(
        "SELECT payload_hash FROM sync_versions WHERE entity_table = ? AND entity_id = ?",
        (table, entity_id),
    ).fetchone()
    return row["payload_hash"] if row is not None else None


def known_version(conn: sqlite3.Connection, table: str, entity_id: str) -> int:
    """Highest version this database has seen for one entity.

    An unresolved conflict stores a peer version this device saw but refused to
    apply. A local write must base on that version, not on the lower applied
    version, or the peer reads the write as a stale branch and records a second
    conflict instead of applying the decision.
    """
    applied = latest_version(conn, table, entity_id)
    row = conn.execute(
        "SELECT MAX(remote_version) FROM sync_conflicts "
        "WHERE entity_table = ? AND entity_id = ? AND resolved_at IS NULL",
        (table, entity_id),
    ).fetchone()
    return max(applied, int(row[0] or 0))


def latest_version(conn: sqlite3.Connection, table: str, entity_id: str) -> int:
    """Version this database knows for one entity, or 0 for an unseen row.

    Local writes and imported ops both move this number, which is what makes
    ``base_version`` meaningful across devices. ``sync_ops`` is the fallback for
    a row logged before ``sync_versions`` existed.
    """
    row = conn.execute(
        "SELECT last_version FROM sync_versions WHERE entity_table = ? AND entity_id = ?",
        (table, entity_id),
    ).fetchone()
    if row is not None:
        return int(row["last_version"])
    row = conn.execute(
        """
        SELECT version FROM sync_ops
        WHERE entity_table = ? AND entity_id = ?
        ORDER BY version DESC, rowid DESC LIMIT 1
        """,
        (table, entity_id),
    ).fetchone()
    return int(row["version"]) if row else 0


def _hash_payload(payload_json: str) -> str:
    return hashlib.sha256(payload_json.encode("utf-8")).hexdigest()


def record(
    conn: sqlite3.Connection,
    table: str,
    entity_id: str,
    op: str,
    payload: Optional[Mapping[str, Any]] = None,
    *,
    payload_json: Optional[str] = None,
    base_version: Optional[int] = None,
    device: Optional[str] = None,
    tombstone: bool = False,
) -> Dict[str, Any]:
    """Append one op inside the caller's transaction.

    ``payload_json`` is accepted for the import path, where the bytes must be
    logged exactly as received so the payload hash keeps proving what arrived.
    """
    _identity(conn, table)
    if op not in OPS:
        raise ValueError("op must be one of {}".format(", ".join(OPS)))
    if not isinstance(entity_id, str) or not entity_id:
        raise ValueError("entity_id must be a non-empty string")
    text = payload_json if payload_json is not None else canonical(dict(payload or {}))
    encoded = text.encode("utf-8")
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise ValueError("sync payload is larger than {} bytes".format(MAX_PAYLOAD_BYTES))
    if base_version is None:
        base_version = known_version(conn, table, entity_id)
    # The counter must be at least the base the op names, including a rival
    # version recorded in a conflict and never applied here; otherwise the op
    # reuses a number the peer already published.
    _bump_counter(conn, table, int(base_version))
    version = _next_version(conn, table)
    op_id = uuid4().hex
    stamp = utc_now()
    owner = device or device_id(conn)
    digest = _hash_payload(text)
    conn.execute(
        """
        INSERT INTO sync_ops(
            id, entity_table, entity_id, op, version, base_version, device_id,
            ts, payload_hash, payload_json, tombstone
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            op_id,
            table,
            entity_id,
            op,
            version,
            int(base_version),
            owner,
            stamp,
            digest,
            text,
            1 if tombstone or op == "delete" else 0,
        ),
    )
    _set_entity_version(conn, table, entity_id, version, digest)
    return {
        "id": op_id,
        "entity_table": table,
        "entity_id": entity_id,
        "op": op,
        "version": version,
        "base_version": int(base_version),
        "device_id": owner,
        "ts": stamp,
        "payload_hash": digest,
        "tombstone": bool(tombstone or op == "delete"),
    }


def _bump_counter(conn: sqlite3.Connection, table: str, version: int) -> None:
    """Keep the local version counter ahead of an imported op.

    Without this a device that imported version 2 would hand out version 2 for
    its own next write, and two different edits would share one number: the next
    incoming op's ``base_version`` could match either history and the conflict
    would be silently resolved by arrival order.
    """
    conn.execute(
        """
        INSERT INTO sync_state(entity_table, last_version) VALUES (?, ?)
        ON CONFLICT(entity_table)
        DO UPDATE SET last_version = MAX(last_version, excluded.last_version)
        """,
        (table, int(version)),
    )


def entity_payload(conn: sqlite3.Connection, entity_id: str) -> Dict[str, Any]:
    """Entity payload carries the row plus its aliases.

    ``entity_aliases`` has no id of its own, so an alias is part of the entity's
    state: shipping only the row would sync the name and silently drop the
    spellings that resolve it (#69).
    """
    row = conn.execute("SELECT * FROM entities WHERE id = ?", (entity_id,)).fetchone()
    if row is None:
        raise ValueError("entity not found: {}".format(entity_id))
    aliases = [
        row_to_dict(item)
        for item in conn.execute(
            "SELECT alias, entity_id, source, confidence, created_at "
            "FROM entity_aliases WHERE entity_id = ? ORDER BY alias",
            (entity_id,),
        )
    ]
    return {"id": entity_id, "row": row_to_dict(row), "aliases": aliases}


def record_entity(
    conn: sqlite3.Connection, entity_id: str, op: str = "update"
) -> Dict[str, Any]:
    return record(conn, "entities", entity_id, op, entity_payload(conn, entity_id))


def record_row(
    conn: sqlite3.Connection,
    table: str,
    entity_id: str,
    op: str = "update",
    *,
    base_version: Optional[int] = None,
    previous: Optional[Mapping[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Log the current stored row of ``entity_id`` as one op.

    With ``previous`` (the row as it was before the write) an update carries
    only the changed columns: a delta bundle is dominated by edit ops, and
    re-sending an unchanged 1.5 KB fact row per edit is what makes a "delta"
    as large as a full payload. The applier merges present columns only.
    """
    _identity(conn, table)
    row = conn.execute(
        "SELECT * FROM {} WHERE id = ?".format(table), (entity_id,)
    ).fetchone()
    if row is None:
        return None
    payload = row_to_dict(row)
    if previous is not None and op == "update":
        changed = {
            name: value for name, value in payload.items() if previous.get(name) != value
        }
        changed["id"] = payload["id"]
        payload = changed
    return record(
        conn,
        table,
        entity_id,
        op,
        payload,
        base_version=base_version,
    )


def record_tombstone(
    conn: sqlite3.Connection,
    table: str,
    entity_id: str,
    payload: Optional[Mapping[str, Any]] = None,
    *,
    base_version: Optional[int] = None,
) -> Dict[str, Any]:
    """Log a delete as an op with enough metadata to remove the row locally.

    A tombstone is never "the row is absent from the bundle": absence must stay
    meaningless, or a stale device resurrects deleted data by omission.
    """
    body = dict(payload or {})
    body.setdefault("id", entity_id)
    body.setdefault("deleted_at", utc_now())
    return record(
        conn,
        table,
        entity_id,
        "delete",
        body,
        base_version=base_version,
        tombstone=True,
    )


def op_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "entity_table": row["entity_table"],
        "entity_id": row["entity_id"],
        "op": row["op"],
        "version": int(row["version"]),
        "base_version": int(row["base_version"]),
        "device_id": row["device_id"],
        "ts": row["ts"],
        "payload_hash": row["payload_hash"],
        "payload_json": row["payload_json"],
        "tombstone": bool(row["tombstone"]),
    }


def ops_since(
    conn: sqlite3.Connection,
    since: Optional[Mapping[str, int]] = None,
    tables: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """Ops with ``version`` greater than the cursor for their table.

    Ordered so a bundle applies parents first (``SYNCABLE_TABLES`` order) and
    then each table in version order: facts reference entities, so an entity
    must exist before the fact that points at it.
    """
    floor_map = dict(since or {})
    selected = list(tables) if tables is not None else list(SYNCABLE_TABLES)
    result: List[Dict[str, Any]] = []
    for table in selected:
        _identity(conn, table)
        floor = int(floor_map.get(table, 0) or 0)
        rows = conn.execute(
            """
            SELECT * FROM sync_ops
            WHERE entity_table = ? AND version > ?
            ORDER BY version, rowid
            """,
            (table, floor),
        ).fetchall()
        result.extend(op_to_dict(row) for row in rows)
    return result


def cursors(conn: sqlite3.Connection, peer: str) -> Dict[str, int]:
    rows = conn.execute(
        "SELECT entity_table, last_version FROM sync_cursors WHERE peer_device = ?",
        (peer,),
    ).fetchall()
    return {row["entity_table"]: int(row["last_version"]) for row in rows}


def set_cursor(conn: sqlite3.Connection, peer: str, table: str, version: int) -> None:
    _identity(conn, table)
    conn.execute(
        """
        INSERT INTO sync_cursors(peer_device, entity_table, last_version)
        VALUES (?, ?, ?)
        ON CONFLICT(peer_device, entity_table)
        DO UPDATE SET last_version = MAX(last_version, excluded.last_version)
        """,
        (peer, table, int(version)),
    )


def clamp_cursor(conn: sqlite3.Connection, peer: str, table: str) -> None:
    conn.execute(
        "DELETE FROM sync_cursors WHERE peer_device = ? AND entity_table = ?",
        (peer, table),
    )


def forget_peer(conn: sqlite3.Connection, peer: str) -> int:
    """Drop one peer's cursors and applied ids so its bundle re-applies whole."""
    applied = conn.execute(
        "SELECT COUNT(*) FROM sync_applied WHERE device_id = ?", (peer,)
    ).fetchone()[0]
    conn.execute("DELETE FROM sync_cursors WHERE peer_device = ?", (peer,))
    conn.execute("DELETE FROM sync_applied WHERE device_id = ?", (peer,))
    return int(applied)


def reset_cursors(conn: sqlite3.Connection) -> int:
    """Forget every cursor and applied id; the next pull is a full sync."""
    applied = conn.execute("SELECT COUNT(*) FROM sync_applied").fetchone()[0]
    conn.execute("DELETE FROM sync_cursors")
    conn.execute("DELETE FROM sync_applied")
    conn.execute("DELETE FROM sync_versions")
    return int(applied)


def is_applied(conn: sqlite3.Connection, op_id: str) -> bool:
    row = conn.execute("SELECT 1 FROM sync_applied WHERE op_id = ?", (op_id,)).fetchone()
    return row is not None


def mark_applied(conn: sqlite3.Connection, op_id: str, device: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO sync_applied(op_id, device_id, applied_at) VALUES (?, ?, ?)",
        (op_id, device, utc_now()),
    )


def _columns(conn: sqlite3.Connection, table: str) -> List[str]:
    return [row["name"] for row in conn.execute("PRAGMA table_info({})".format(table))]


def _apply_row(conn: sqlite3.Connection, table: str, payload: Mapping[str, Any]) -> None:
    known = _columns(conn, table)
    alias_rows = None
    if table == "entities" and isinstance(payload.get("row"), dict):
        alias_rows = payload.get("aliases") or []
        payload = payload["row"]
    data = {name: payload[name] for name in known if name in payload}
    if "id" not in data:
        raise ValueError("payload has no id")
    exists = conn.execute(
        "SELECT 1 FROM {} WHERE id = ?".format(table), (data["id"],)
    ).fetchone()
    if exists is None:
        names = list(data)
        conn.execute(
            "INSERT INTO {}({}) VALUES ({})".format(
                table, ", ".join(names), ", ".join("?" for _ in names)
            ),
            [data[name] for name in names],
        )
    else:
        updates = [name for name in data if name != "id"]
        if updates:
            conn.execute(
                "UPDATE {} SET {} WHERE id = ?".format(
                    table, ", ".join("{} = ?".format(name) for name in updates)
                ),
                [data[name] for name in updates] + [data["id"]],
            )
    if alias_rows is not None:
        _apply_aliases(conn, str(data["id"]), alias_rows)


def _apply_aliases(
    conn: sqlite3.Connection, entity_id: str, aliases: Iterable[Mapping[str, Any]]
) -> None:
    """Replace an entity's alias set with the one carried by the op.

    Aliases are a set of spellings for one canonical entity, so the bundle's
    version is the whole truth; ``INSERT OR IGNORE`` keeps a locally-colliding
    spelling from aborting the import instead of crashing mid-way.
    """
    conn.execute("DELETE FROM entity_aliases WHERE entity_id = ?", (entity_id,))
    for alias in aliases:
        name = alias.get("alias")
        if not isinstance(name, str) or not name:
            continue
        conn.execute(
            """
            INSERT OR IGNORE INTO entity_aliases(
                alias, entity_id, source, confidence, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                name,
                entity_id,
                str(alias.get("source") or "sync"),
                float(alias.get("confidence") or 0.6),
                str(alias.get("created_at") or utc_now()),
            ),
        )


def _apply_delete(conn: sqlite3.Connection, table: str, entity_id: str) -> None:
    if table in ("facts", "blobs"):
        # Facts and blobs keep their row: a soft delete is the local tombstone,
        # and blob chunks stay until retention GC removes them (#80).
        conn.execute(
            "UPDATE {} SET deleted_at = COALESCE(deleted_at, ?), updated_at = ? WHERE id = ?".format(
                table
            ),
            (utc_now(), utc_now(), entity_id),
        )
        return
    if table == "entities":
        conn.execute("DELETE FROM entity_aliases WHERE entity_id = ?", (entity_id,))
    conn.execute("DELETE FROM {} WHERE id = ?".format(table), (entity_id,))


def _row_exists(conn: sqlite3.Connection, table: str, entity_id: str) -> bool:
    """Whether a live (not deleted) row still exists locally."""
    if table in ("facts", "blobs"):
        row = conn.execute(
            "SELECT deleted_at FROM {} WHERE id = ?".format(table), (entity_id,)
        ).fetchone()
        return row is not None and row["deleted_at"] is None
    row = conn.execute(
        "SELECT 1 FROM {} WHERE id = ?".format(table), (entity_id,)
    ).fetchone()
    return row is not None


def _row_present(conn: sqlite3.Connection, table: str, entity_id: str) -> bool:
    """Whether any row for this entity exists, deleted or not."""
    row = conn.execute(
        "SELECT 1 FROM {} WHERE id = ?".format(table), (entity_id,)
    ).fetchone()
    return row is not None


def _conflict_exists(conn: sqlite3.Connection, op_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sync_conflicts WHERE op_id = ?", (op_id,)
    ).fetchone()
    return row is not None


def _record_conflict(
    conn: sqlite3.Connection,
    op: Mapping[str, Any],
    local_version: int,
    *,
    reason: str = "rival_live",
) -> None:
    """Record a typed divergence, deduplicated by op id.

    ``reason`` is ``rival_live`` for a real collision between two live writers
    (C1: the S02 merge workflow needs the rival bytes) or ``missing_row``. The
    ``erased`` reason is written by :func:`_record_erased_skip`, which stores no
    bytes and no digest at all (C2/C3a).
    """
    if _conflict_exists(conn, str(op["id"])):
        return
    # The peer op stays out of ``sync_ops`` (this device's push log) and
    # ``sync_conflicts`` has no timestamp column, so keep just the metadata the
    # merge tie-break needs until the conflict is closed.
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (
            _MERGE_OP_META + str(op["id"]),
            canonical({
                "ts": op.get("ts"),
                "device_id": op.get("device_id"),
                "tombstone": bool(op.get("tombstone") or op.get("op") == "delete"),
                "op": op.get("op"),
            }),
        ),
    )
    payload = op.get("payload_json")
    digest = (
        None
        if payload is None
        else hashlib.sha256(str(payload).encode("utf-8")).hexdigest()
    )
    conn.execute(
        """
        INSERT INTO sync_conflicts(
            id, entity_table, entity_id, op_id, device_id, base_version,
            local_version, remote_version, payload_json, payload_hash, reason,
            created_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
        """,
        (
            uuid4().hex,
            op["entity_table"],
            op["entity_id"],
            op["id"],
            op.get("device_id") or "",
            int(op.get("base_version") or 0),
            int(local_version),
            int(op["version"]),
            payload,
            digest,
            reason,
            utc_now(),
        ),
    )


def _record_erased_skip(conn: sqlite3.Connection, op: Mapping[str, Any]) -> None:
    """Record one value-free row per erased entity; later arrivals write none.

    C2: the row is the audit that a peer write collided with an erasure, not a
    copy of the write. ``payload_json`` and every digest stay NULL (C3a: a
    sha256 over a low-entropy value is a confirmation oracle), and the row is
    created ``dismissed`` so it never enters the unresolved conflict count.
    """
    table = str(op["entity_table"])
    entity_id = str(op["entity_id"])
    existing = conn.execute(
        "SELECT 1 FROM sync_conflicts "
        "WHERE entity_table = ? AND entity_id = ? AND reason = 'erased'",
        (table, entity_id),
    ).fetchone()
    if existing is not None:
        return
    stamp = utc_now()
    conn.execute(
        """
        INSERT INTO sync_conflicts(
            id, entity_table, entity_id, op_id, device_id, base_version,
            local_version, remote_version, payload_json, payload_hash, reason,
            created_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'erased', ?, ?)
        """,
        (
            uuid4().hex,
            table,
            entity_id,
            op["id"],
            op.get("device_id") or "",
            int(op.get("base_version") or 0),
            int(latest_version(conn, table, entity_id)),
            int(op["version"]),
            stamp,
            stamp,
        ),
    )


def _validate_op(op: Any) -> Dict[str, Any]:
    if not isinstance(op, dict):
        raise BackupError("sync op is not an object")
    op_id = op.get("id")
    if not isinstance(op_id, str) or not op_id:
        raise BackupError("sync op without an id")
    table = op.get("entity_table")
    if table not in SYNCABLE_TABLES:
        raise BackupError("sync op {} names unknown table {!r}".format(op_id, table))
    if op.get("op") not in OPS:
        raise BackupError("sync op {} has unknown op {!r}".format(op_id, op.get("op")))
    entity_id = op.get("entity_id")
    if not isinstance(entity_id, str) or not entity_id:
        raise BackupError("sync op {} has no entity id".format(op_id))
    for field in ("version", "base_version"):
        value = op.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise BackupError("sync op {} has an invalid {}".format(op_id, field))
    if int(op["version"]) < 1:
        raise BackupError("sync op {} has version 0".format(op_id))
    # ``base_version`` is the version the writer saw before this write, so it is
    # strictly older than ``version``. An op that claims otherwise cannot be
    # placed in a history: the conflict test would treat it as "built on our
    # current version" and apply its bytes over ours.
    if int(op["base_version"]) >= int(op["version"]):
        raise BackupError(
            "sync op {} has base_version {} not older than version {}".format(
                op_id, int(op["base_version"]), int(op["version"])
            )
        )
    # A baseline is only ever v1/base0. An ``add`` of a row this device has
    # never seen legitimately carries base 0 at any version (the table counter
    # is shared), but an update or delete claiming base 0 at version 2 cannot
    # be placed in any history.
    if int(op["base_version"]) == 0 and int(op["version"]) > 1 and op["op"] != "add":
        raise BackupError(
            "sync op {} has base_version 0 at version {}: only a v1 baseline "
            "may have base 0".format(op_id, int(op["version"]))
        )
    text = op.get("payload_json")
    if not isinstance(text, str):
        raise BackupError("sync op {} has no payload".format(op_id))
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if digest != op.get("payload_hash"):
        raise BackupError("sync op {} is corrupt: payload hash mismatch".format(op_id))
    try:
        payload = json.loads(text)
    except ValueError:
        raise BackupError("sync op {} is corrupt: payload is not JSON".format(op_id))
    if not isinstance(payload, dict):
        raise BackupError("sync op {} is corrupt: payload is not an object".format(op_id))
    if payload.get("id") not in (None, entity_id):
        raise BackupError("sync op {} payload names another entity".format(op_id))
    return {
        "id": op_id,
        "entity_table": table,
        "entity_id": entity_id,
        "op": op["op"],
        "version": int(op["version"]),
        "base_version": int(op["base_version"]),
        "device_id": op.get("device_id") or "",
        "ts": op.get("ts"),
        "payload_json": text,
        "payload_hash": digest,
        "payload": payload,
        "tombstone": bool(op.get("tombstone")),
    }


def apply_ops(
    conn: sqlite3.Connection,
    ops: Iterable[Mapping[str, Any]],
    device: str,
    *,
    peer: Optional[str] = None,
    bundle_vector: Optional[Mapping[str, int]] = None,
) -> Dict[str, Any]:
    """Apply a bundle's ops inside the caller's transaction.

    A malformed op raises :class:`BackupError` naming the op id and the caller
    rolls the whole bundle back: a half-applied bundle with an advanced cursor
    is exactly the state that silently loses a delete. Conflicts are recorded
    and skipped (``S02`` owns the merge policy), never resolved by overwrite.
    """
    if not isinstance(device, str) or not device:
        raise BackupError("sync bundle has no device id")
    counts: Dict[str, Any] = {
        "applied": {},
        "deleted": {},
        "erased": 0,
        "skipped": 0,
        "stale": 0,
        "missing_rows": 0,
        "conflicts": 0,
        "ops": 0,
    }
    for raw in ops:
        op = _validate_op(raw)
        counts["ops"] += 1
        if op["device_id"] and op["device_id"] != device:
            raise BackupError(
                "sync op {} was signed by {} but arrives in {}.bundle".format(
                    op["id"], op["device_id"], device
                )
            )
        if is_applied(conn, op["id"]):
            counts["skipped"] += 1
            if peer:
                set_cursor(conn, peer, op["entity_table"], op["version"])
            continue
        table = op["entity_table"]
        entity_id = op["entity_id"]
        # Step 2 of the classification order (docs/SYNC-STATE-MACHINE.md 1.4):
        # the marker is consulted before every version comparison, because an
        # erased entity has no history left to compare against. Both a replay
        # of a pre-erase op and a genuinely newer rival are erased skips; a
        # marker outranks version arithmetic, and resurrection loses to the
        # tombstone that docs/SYNC.md promises.
        if is_erased(conn, table, entity_id):
            counts["erased"] += 1
            _record_erased_skip(conn, op)
            mark_applied(conn, op["id"], device)
            if peer:
                set_cursor(conn, peer, table, op["version"])
            continue
        local_version = latest_version(conn, table, entity_id)
        base = op["base_version"]
        # An op this database already reflected must never overwrite what it
        # reflected later. ``pull --full`` forgets the applied ids, so the
        # evidence is the version+hash pairs in ``sync_reflected`` (written on
        # every local write and every applied op, and not wiped by forget_peer).
        # Order matters:
        #   1. already reflected (this version, this payload) -> stale skip;
        #   2. version <= local, base 0 and version < local on a live row ->
        #      bootstrap catch-up from an upgraded peer -> stale skip;
        #   3. any other op at or below the local version -> conflict + skip:
        #      same version with different bytes (two v24 upgrades, or a real
        #      rival), and an older non-zero base this database never applied
        #      (a divergent edit on a branch we never saw). Neither may be
        #      applied, and neither may be silently dropped as stale.
        if local_version != 0 and op["version"] <= local_version:
            if _was_reflected(
                conn, table, entity_id, op["version"], op["payload_hash"]
            ):
                counts["stale"] += 1
                mark_applied(conn, op["id"], device)
                if peer:
                    set_cursor(conn, peer, table, op["version"])
                continue
            if (
                base == 0
                and op["version"] < local_version
                and _row_exists(conn, table, entity_id)
            ):
                counts["stale"] += 1
                mark_applied(conn, op["id"], device)
                if peer:
                    set_cursor(conn, peer, table, op["version"])
                continue
            _record_conflict(conn, op, local_version)
            counts["conflicts"] += 1
            mark_applied(conn, op["id"], device)
            if peer:
                set_cursor(conn, peer, table, op["version"])
            continue
        # ``base_version == 0`` means "I never had this row". A base-0 op that
        # claims a *newer* version on a row this database has live local history
        # for is the v24 upgrade bootstrap arriving one version later, not a
        # newer truth, so the local row wins.
        elif base == 0 and local_version != 0 and _row_exists(conn, table, entity_id):
            counts["stale"] += 1
            mark_applied(conn, op["id"], device)
            if peer:
                set_cursor(conn, peer, table, op["version"])
            continue
        # An update payload carries only the changed columns, so it cannot
        # recreate a row -- a hard erase (privacy, undo of a remember) or a push
        # this device never pulled leaves nothing to merge into. Inserting the
        # fragment would abort the whole bundle with a NOT NULL error and block
        # every later pull, so record the divergence and skip it.
        elif op["op"] == "update" and not _row_present(conn, table, entity_id):
            # A changed-columns payload cannot recreate a row: it only names the
            # columns that moved, so there are two different situations here.
            if local_version == 0:
                # No history at all: the add never arrived, usually because a
                # relay bundle overwrote it before this device pulled. Skipping
                # would hide the lost write, so refuse the pull and name the fix.
                counts["missing_rows"] += 1
                raise BackupError(
                    "sync op {} updates {} {} but this database has never seen it: "
                    "a push was missed. Run `dt sync push --full` on the source "
                    "device, then pull again.".format(op["id"], table, entity_id)
                )
            # History exists but the row is gone: the peer edited a row this
            # device erased. The peer never saw the tombstone, so this is a
            # divergence, not a repair: record it, keep our state, move on.
            _record_conflict(conn, op, local_version)
            counts["conflicts"] += 1
            mark_applied(conn, op["id"], device)
            if peer:
                set_cursor(conn, peer, table, op["version"])
            continue
        # A row this database has no history for is bootstrapped, not conflicted:
        # base versions are only comparable between two known histories. A base
        # of 0 still cannot recreate a row this database deleted: an upgraded
        # peer's baseline and a stale resurrect look identical, and resurrection
        # loses until a human resolves the conflict.
        resurrects = (
            base == 0
            and local_version != 0
            and op["op"] in ("add", "update")
            and not _row_exists(conn, table, entity_id)
        )
        if local_version != 0 and (base not in (0, local_version) or resurrects):
            _record_conflict(conn, op, local_version)
            counts["conflicts"] += 1
            mark_applied(conn, op["id"], device)
            if peer:
                set_cursor(conn, peer, table, op["version"])
            continue
        try:
            if op["op"] == "delete":
                _apply_delete(conn, op["entity_table"], op["entity_id"])
                bucket = counts["deleted"]
            else:
                _apply_row(conn, op["entity_table"], op["payload"])
                bucket = counts["applied"]
        except (sqlite3.Error, ValueError) as exc:
            raise BackupError(
                "sync op {} could not be applied: {}".format(op["id"], exc)
            )
        bucket[op["entity_table"]] = int(bucket.get(op["entity_table"], 0)) + 1
        _set_entity_version(
            conn,
            op["entity_table"],
            op["entity_id"],
            op["version"],
            op["payload_hash"],
        )
        _bump_counter(conn, op["entity_table"], op["version"])
        mark_applied(conn, op["id"], device)
        if peer:
            set_cursor(conn, peer, op["entity_table"], op["version"])
    if peer and bundle_vector:
        _reconcile_cursors(conn, peer, bundle_vector, counts)
    return counts


def _reconcile_cursors(
    conn: sqlite3.Connection,
    peer: str,
    bundle_vector: Mapping[str, int],
    counts: Dict[str, Any],
) -> None:
    """Detect a cursor ahead of the bundle's own vector and recover.

    A restored backup or a rolled-back relay leaves a device claiming "I have
    version 9" while the peer only has 4. Advancing past the peer would skip the
    ops between 4 and 9 forever, so the cursor is clamped back and the caller
    reports it in ``cursor_ahead``; the next pull re-reads the bundle from the
    peer's own vector instead of erroring in a loop.
    """
    ahead: Dict[str, int] = {}
    for table, version in bundle_vector.items():
        if table not in SYNCABLE_TABLES:
            continue
        current = cursors(conn, peer).get(table, 0)
        if current > int(version):
            clamp_cursor(conn, peer, table)
            ahead[table] = current
    if ahead:
        counts["cursor_ahead"] = ahead


def conflicts(
    conn: sqlite3.Connection, *, unresolved_only: bool = True
) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM sync_conflicts"
    if unresolved_only:
        # An erased row is created ``dismissed`` and is never an unresolved
        # conflict; keeping it out of this query is what makes an erased skip
        # report ``erased`` instead of inflating ``conflicts`` (C2, section 4).
        sql += " WHERE resolved_at IS NULL AND reason != 'erased'"
    sql += " ORDER BY created_at, id"
    return [row_to_dict(row) for row in conn.execute(sql)]


#: Sensitivity levels a synced row can carry, lowest first. A conflict above
#: ``normal`` is a review surface that must not render its value: the peer's
#: bytes are stored so the choice can be made, not so a list command prints them.
SENSITIVITIES: Tuple[str, ...] = ("normal", "pii", "health", "secret")

RESOLVE_MODES: Tuple[str, ...] = ("keep_local", "keep_remote", "merge")

#: Tables whose two recorded sides can be merged field by field. Blobs and
#: non-rival reasons stay out: they have no per-column row to merge.
MERGE_TABLES: Tuple[str, ...] = ("entities", "facts", "tasks", "commitments")

_MERGE_OP_META = "sync.conflict.op."

RESOLUTION_ACTION = "sync.conflict.resolved"

MAX_RESOLUTION_NOTE = 500


def _conflict(conn: sqlite3.Connection, conflict_id: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM sync_conflicts WHERE id = ?", (str(conflict_id),)
    ).fetchone()


def _conflict_payload(row: sqlite3.Row) -> Optional[Dict[str, Any]]:
    text = row["payload_json"]
    if text is None:
        return None
    try:
        value = json.loads(str(text))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def conflict_sensitivity(conn: sqlite3.Connection, row: sqlite3.Row) -> str:
    """The sensitivity to gate this conflict by.

    The live row is the authority (it is what a resolve would overwrite); a
    delta payload is a fragment and may not carry the column at all. When the
    row is gone, the recorded payload's own ``sensitivity`` is the best
    evidence left, and ``normal`` is only the default for a row that never had
    the column (entities, tasks, commitments).
    """
    table = str(row["entity_table"])
    if table in SYNCABLE_TABLES and "sensitivity" in _columns(conn, table):
        live = conn.execute(
            "SELECT sensitivity FROM {} WHERE id = ?".format(table),
            (row["entity_id"],),
        ).fetchone()
        if live is not None and live["sensitivity"] in SENSITIVITIES:
            return str(live["sensitivity"])
    payload = _conflict_payload(row) or {}
    body = payload.get("row") if isinstance(payload.get("row"), dict) else payload
    declared = (body or {}).get("sensitivity")
    return str(declared) if declared in SENSITIVITIES else "normal"


def _local_row(
    conn: sqlite3.Connection, row: sqlite3.Row
) -> Optional[Dict[str, Any]]:
    table = str(row["entity_table"])
    if table not in SYNCABLE_TABLES:
        return None
    stored = conn.execute(
        "SELECT * FROM {} WHERE id = ?".format(table), (row["entity_id"],)
    ).fetchone()
    return row_to_dict(stored) if stored is not None else None


def _resolution_record(
    conn: sqlite3.Connection, conflict_id: str
) -> Optional[Dict[str, Any]]:
    """The decision recorded for this conflict, read back from its audit row.

    Deliberately not a new column: the card keeps the record on
    ``resolved_at`` + the audit row, so the audit log stays the one place a
    reviewer verifies *who chose what*. The audit row is the source of truth;
    ``resolution`` in the view is a projection of it.
    """
    row = conn.execute(
        "SELECT detail, actor, ts FROM audit "
        "WHERE action = ? AND target = ? ORDER BY rowid DESC LIMIT 1",
        (RESOLUTION_ACTION, str(conflict_id)),
    ).fetchone()
    if row is None:
        return None
    detail = json_load(row["detail"])
    if not isinstance(detail, dict):
        detail = {}
    return {
        "mode": detail.get("mode") or "unknown",
        "by": detail.get("by") or row["actor"] or "user",
        "at": detail.get("at") or row["ts"],
        "note": detail.get("note") or "",
        "losing_payload_hash": detail.get("losing_payload_hash"),
        "fields": detail.get("fields") or {},
        "tombstone": bool(detail.get("tombstone", False)),
    }


def conflict_view(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    show_payload: bool = False,
    include_sensitive: bool = False,
) -> Dict[str, Any]:
    """One conflict as the CLI ``--json`` and the API list both render it.

    Both sides are visible so the user can choose, but only when that is safe:
    a row above ``normal`` sensitivity reports ``"locked"`` for ``local`` and
    ``remote`` until the caller passes ``include_sensitive``, and an erased row
    never renders bytes at all (the erasure is the point of that row). The
    ``payload`` key stays for the raw stored text, gated by the same rule, so
    ``--show-payload`` cannot become a way around the gate.
    """
    table = str(row["entity_table"])
    reason = row["reason"] or "rival_live"
    resolved_at = row["resolved_at"]
    resolution = _resolution_record(conn, row["id"])
    if resolution is None and resolved_at:
        # The erased row is created resolved and has no decision to record; the
        # state is real, so the view says so instead of reporting null.
        resolution = {
            "mode": "dismissed",
            "by": "system",
            "at": resolved_at,
            "note": (
                "the entity was erased before this peer write arrived"
                if reason == "erased"
                else ""
            ),
            "losing_payload_hash": None,
            "fields": {},
            "tombstone": False,
        }
    sensitivity = conflict_sensitivity(conn, row)
    view: Dict[str, Any] = {
        "id": row["id"],
        "entity_table": table,
        "entity_id": row["entity_id"],
        "op_id": row["op_id"],
        "device_id": row["device_id"],
        "base_version": int(row["base_version"]),
        "local_version": int(row["local_version"]),
        "remote_version": int(row["remote_version"]),
        "reason": reason,
        "sensitivity": sensitivity,
        "created_at": row["created_at"],
        "resolved_at": resolved_at,
        "resolution": resolution,
    }
    if reason == "erased":
        view["local"] = "withheld (entity erased)"
        view["remote"] = "withheld (entity erased)"
        view["payload"] = "withheld (entity erased)"
        return view
    if sensitivity != "normal" and not include_sensitive:
        view["local"] = "locked"
        view["remote"] = "locked"
        view["payload"] = "locked"
        return view
    view["local"] = _local_row(conn, row) or "missing"
    payload = _conflict_payload(row) or {}
    changed = payload
    if isinstance(payload.get("row"), dict):
        # An entities op carries ``{"row": {...}, "aliases": [...]}``; report the
        # row's fields as the changed fields and keep the aliases beside them.
        changed = dict(payload["row"])
        if payload.get("aliases"):
            changed["aliases"] = payload["aliases"]
    view["remote"] = {
        "device_id": row["device_id"] or "",
        "version": int(row["remote_version"]),
        "changed": changed,
    }
    if show_payload:
        view["payload"] = row["payload_json"]
    return view


def list_conflicts(
    conn: sqlite3.Connection,
    *,
    include_resolved: bool = False,
    include_sensitive: bool = False,
    show_payload: bool = False,
) -> List[Dict[str, Any]]:
    rows = conflicts(conn, unresolved_only=not include_resolved)
    return [
        conflict_view(
            conn,
            row,
            show_payload=show_payload,
            include_sensitive=include_sensitive,
        )
        for row in rows
    ]


def get_conflict(
    conn: sqlite3.Connection,
    conflict_id: str,
    *,
    include_sensitive: bool = False,
    show_payload: bool = False,
) -> Dict[str, Any]:
    row = _conflict(conn, conflict_id)
    if row is None:
        raise NotFoundError("sync conflict not found: {}".format(conflict_id))
    return conflict_view(
        conn,
        row,
        show_payload=show_payload,
        include_sensitive=include_sensitive,
    )


def _record_current(
    conn: sqlite3.Connection, table: str, entity_id: str, base_version: int
) -> Dict[str, Any]:
    """Re-record the current stored row as a new op on top of ``base_version``.

    The whole row travels, not a delta: both resolutions are "this row's value
    wins now", so the op must be able to recreate the row on a peer that never
    saw it. Entities carry their aliases with them (``entity_payload``).
    """
    if table == "entities":
        return record(
            conn,
            "entities",
            entity_id,
            "update",
            entity_payload(conn, entity_id),
            base_version=base_version,
        )
    op = record_row(conn, table, entity_id, "update", base_version=base_version)
    if op is None:
        raise SyncConflictGone(
            "sync conflict entity {} {} has no live row to record".format(
                table, entity_id
            )
        )
    return op


def _merge_meta(meta: Any, side: str) -> Tuple[datetime, str]:
    ts, dev = (meta.get("ts"), meta.get("device_id")) if isinstance(meta, Mapping) else (None, None)
    try:
        stamp = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if not isinstance(dev, str) or not dev or stamp.tzinfo is None:
            raise ValueError
    except (AttributeError, ValueError):
        raise ValidationError("merge {} op needs ISO-8601 UTC ts and device_id".format(side))
    return stamp.astimezone(timezone.utc), dev


def _merge_hash(value: Any) -> str:
    try:
        return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()
    except (TypeError, ValueError) as exc:
        raise ValidationError("merge value is not JSON-serialisable: {}".format(exc))


def _merge_tags(left: Any, right: Any) -> str:
    merged: set = set()
    for raw in (left, right):
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else None
        except ValueError:
            parsed = None
        if not isinstance(parsed, list) or any(not isinstance(x, str) for x in parsed):
            raise ValidationError("merge facts.tags must be two lists of strings")
        merged.update(parsed)
    return canonical(sorted(merged))


def _merge_row(table: str, payload: Any, side: str) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        raise ValidationError("merge {} payload is not a row".format(side))
    body: Any = payload
    if table == "entities":
        body = payload.get("row")
        if (
            set(payload) - {"id", "row", "aliases"}
            or not isinstance(body, Mapping)
            or not isinstance(payload.get("aliases"), list)
        ):
            raise ValidationError("merge {} entity payload is malformed".format(side))
        if payload.get("id") not in (None, body.get("id")):
            raise ValidationError("merge {} entity payload names two ids".format(side))
    if not isinstance(body.get("id"), str) or not body["id"]:
        raise ValidationError("merge {} payload has no row id".format(side))
    return body


def _merge_aliases(local, remote, local_key, remote_key):
    sides = {}
    for side, payload in (("local", local), ("remote", remote)):
        seen: Dict[str, Dict[str, Any]] = {}
        for item in payload.get("aliases") or []:
            name = item.get("alias") if isinstance(item, Mapping) else None
            if not isinstance(name, str) or not name or name in seen:
                raise ValidationError("merge {} alias is missing or duplicated".format(side))
            seen[name] = dict(item)
        sides[side] = seen
    left, right = sides["local"], sides["remote"]
    merged: Dict[str, Dict[str, Any]] = {}
    for name in sorted(set(left) | set(right)):
        lv, rv = left.get(name), right.get(name)
        if lv is None or rv is None or canonical(lv) == canonical(rv):
            merged[name] = rv if lv is None else lv
        elif remote_key + (_merge_hash(rv),) > local_key + (_merge_hash(lv),):
            merged[name] = rv
        else:
            merged[name] = lv
    return [merged[name] for name in sorted(merged)], canonical(left) != canonical(right)


def merge_payloads(
    table: str,
    local_payload: Any,
    local_meta: Any,
    remote_payload: Any,
    remote_meta: Any,
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """Merge the two recorded sides of one row deterministically (pure).

    Returns ``(merged_payload, fields)``; ``fields`` maps each differing
    column to ``local``, ``remote`` or ``union``. Equal columns are omitted.
    """
    if table not in MERGE_TABLES:
        raise ValidationError("merge supports only {}".format(", ".join(MERGE_TABLES)))
    local_key = _merge_meta(local_meta, "local")
    remote_key = _merge_meta(remote_meta, "remote")
    left = _merge_row(table, local_payload, "local")
    right = _merge_row(table, remote_payload, "remote")
    if left["id"] != right["id"]:
        raise ValidationError("merge sides name different rows")
    unknown = sorted(set(right) - set(left))
    if unknown:
        raise ValidationError(
            "merge remote payload names unknown column(s): {}".format(", ".join(unknown))
        )
    merged: Dict[str, Any] = {}
    fields: Dict[str, str] = {}
    for name, value in left.items():
        if name not in right or right[name] == value:
            merged[name] = value
        elif table == "facts" and name == "tags":
            merged[name], fields[name] = _merge_tags(value, right[name]), "union"
        elif remote_key + (_merge_hash(right[name]),) > local_key + (_merge_hash(value),):
            merged[name], fields[name] = right[name], "remote"
        else:
            merged[name], fields[name] = value, "local"
    if table == "entities":
        aliases, changed = _merge_aliases(local_payload, remote_payload, local_key, remote_key)
        if changed:
            fields["aliases"] = "union"
        return {
            "id": local_payload.get("id") or merged["id"],
            "row": merged,
            "aliases": aliases,
        }, fields
    return merged, fields


def _local_op_meta(conn: sqlite3.Connection, table: str, entity_id: str, version: int) -> Dict[str, Any]:
    stored = conn.execute(
        "SELECT ts, device_id FROM sync_ops WHERE entity_table = ? AND entity_id = ? "
        "AND version = ? ORDER BY rowid DESC LIMIT 1",
        (table, entity_id, int(version)),
    ).fetchone()
    if stored is None:
        raise ValidationError(
            "merge local op metadata is missing for {} {} version {}".format(
                table, entity_id, int(version)
            )
        )
    return {"ts": stored["ts"], "device_id": stored["device_id"]}


def _remote_op_meta(conn: sqlite3.Connection, row: sqlite3.Row) -> Dict[str, Any]:
    captured = conn.execute(
        "SELECT value FROM meta WHERE key = ?", (_MERGE_OP_META + str(row["op_id"]),)
    ).fetchone()
    if captured is not None:
        try:
            detail = json.loads(str(captured["value"]))
        except ValueError:
            detail = None
        if not isinstance(detail, dict):
            raise ValidationError(
                "sync conflict {} peer op metadata is unreadable".format(row["id"])
            )
        return detail
    stored = conn.execute(
        "SELECT ts, device_id, op, tombstone FROM sync_ops WHERE id = ?",
        (str(row["op_id"]),),
    ).fetchone()
    if stored is None:
        raise ValidationError("merge peer op metadata is missing for {}".format(row["op_id"]))
    return {
        "ts": stored["ts"],
        "device_id": stored["device_id"],
        "tombstone": bool(stored["tombstone"] or stored["op"] == "delete"),
        "op": stored["op"],
    }


def _prepare_merge(conn, row, table, entity_id, local_version, live_row, remote_payload):
    local_meta = _local_op_meta(conn, table, entity_id, local_version)
    remote_meta = _remote_op_meta(conn, row)
    _merge_meta(local_meta, "local")
    _merge_meta(remote_meta, "remote")
    if not live_row or remote_meta.get("tombstone") or remote_meta.get("op") == "delete":
        if live_row:
            _apply_delete(conn, table, entity_id)
        return True, {}
    if table == "entities":
        local_payload: Any = entity_payload(conn, entity_id)
    else:
        stored = conn.execute(
            "SELECT * FROM {} WHERE id = ?".format(table), (entity_id,)
        ).fetchone()
        local_payload = row_to_dict(stored) if stored is not None else None
    merged_payload, fields = merge_payloads(
        table, local_payload, local_meta, remote_payload, remote_meta
    )
    try:
        _apply_row(conn, table, merged_payload)
    except (sqlite3.Error, ValueError) as exc:
        raise ValidationError(
            "sync conflict {} merged row could not be applied: {}".format(row["id"], exc)
        )
    return False, fields


def resolve_conflict(
    conn: sqlite3.Connection,
    conflict_id: str,
    mode: str,
    *,
    expected_local_version: Optional[int],
    note: str = "",
    include_sensitive: bool = False,
    actor: str = "user",
) -> Dict[str, Any]:
    """Resolve one recorded divergence by picking a side, transactionally.

    ``keep_local`` re-records the current local row at a new version, so the
    decision propagates instead of leaving the peer on its own value. For a
    *deleted* ``facts`` row it records a delete op rather than an update, so the
    peer converges on the deletion too: an update cannot recreate a row a fresh
    peer never had, and would leave that peer with a conflict it cannot close.
    ``keep_remote`` merges the peer payload's *present* fields over the local
    row (the applier's rule, not a whole-row replacement) and records the
    result as a new local op, so both devices converge on the peer's bytes.

    Refusals are typed and write nothing: ``409 stale`` when the entity moved
    since the caller fetched it, ``409 gone`` when the row is truly absent, was
    erased or was already resolved, ``409 tombstoned`` when ``keep_remote`` is
    asked to overwrite a deleted local row, ``403 locked`` for a sensitive row
    without the explicit opt-in, and ``400 validation`` for a bad mode, version
    or note.

    The losing side stays readable: ``sync_ops`` keeps the losing value,
    ``sync_conflicts.resolved_at`` closes the row, and exactly one
    ``sync.conflict.resolved`` audit row records mode, actor, note and the
    losing payload hash.
    """
    if mode not in RESOLVE_MODES:
        raise ValidationError(
            "mode must be one of {}".format(", ".join(RESOLVE_MODES))
        )
    if (
        expected_local_version is None
        or isinstance(expected_local_version, bool)
        or not isinstance(expected_local_version, int)
        or expected_local_version < 0
    ):
        raise ValidationError(
            "expected_local_version is required and must be a non-negative integer"
        )
    text_note = str(note or "")
    if len(text_note) > MAX_RESOLUTION_NOTE:
        raise ValidationError(
            "note must be at most {} characters".format(MAX_RESOLUTION_NOTE)
        )
    with transaction(conn):
        row = _conflict(conn, conflict_id)
        if row is None:
            raise NotFoundError("sync conflict not found: {}".format(conflict_id))
        if row["reason"] == "erased" or row["resolved_at"]:
            raise SyncConflictGone(
                "sync conflict {} is gone: {}; it cannot be resolved".format(
                    conflict_id,
                    "the entity was erased"
                    if row["reason"] == "erased"
                    else "it was already resolved",
                )
            )
        sensitivity = conflict_sensitivity(conn, row)
        if sensitivity != "normal" and not include_sensitive:
            raise SyncConflictLocked(
                "sync conflict {} is locked: its payload is {} and needs the "
                "explicit include_sensitive opt-in".format(conflict_id, sensitivity)
            )
        table = str(row["entity_table"])
        entity_id = str(row["entity_id"])
        if table not in SYNCABLE_TABLES:
            raise SyncConflictGone(
                "sync conflict {} names a table that is not syncable: {}".format(
                    conflict_id, table
                )
            )
        if mode == "merge" and (
            row["reason"] != "rival_live" or table not in MERGE_TABLES
        ):
            raise ValidationError(
                "sync conflict {} cannot be merged: reason {!r} on table {!r} "
                "needs rival_live on one of {}".format(
                    conflict_id, row["reason"], table, ", ".join(MERGE_TABLES)
                )
            )
        local_version = latest_version(conn, table, entity_id)
        if int(expected_local_version) != local_version:
            raise SyncConflictStale(
                "sync conflict {} is stale: the entity is at version {}, not {}; "
                "refresh the conflict and retry".format(
                    conflict_id, local_version, int(expected_local_version)
                )
            )
        if not _row_present(conn, table, entity_id):
            raise SyncConflictGone(
                "sync conflict {} is gone: the entity {} {} has no row at all "
                "(erased or never applied)".format(conflict_id, table, entity_id)
            )
        # A soft-deleted ``facts`` row is *present* but not *live*. That is the
        # delete-vs-edit class: the delete is the local decision, so keep_local
        # may record the tombstone and close the row (the peer then converges on
        # the deletion). keep_remote would merge live bytes back into a row the
        # user deleted, so it is refused by its own code -- never ``gone``,
        # which would send the caller looking for a row that is still there.
        live_row = _row_exists(conn, table, entity_id)
        if not live_row and mode == "keep_remote":
            raise SyncConflictTombstoned(
                "sync conflict {} is refused: the local {} {} is deleted, so "
                "keep_remote would resurrect it; resolve with keep_local to "
                "record the deletion, or restore the row first".format(
                    conflict_id, table, entity_id
                )
            )
        payload = _conflict_payload(row)
        if payload is None:
            raise SyncConflictGone(
                "sync conflict {} is gone: its peer payload is unreadable".format(
                    conflict_id
                )
            )
        fields: Dict[str, str] = {}
        merge_tombstone = False
        if mode == "keep_local":
            losing_hash = row["payload_hash"]
        elif mode == "keep_remote":
            # The peer's bytes are merged in place, then logged as one local op;
            # the superseded local value is the one reflected before the merge.
            losing_hash = reflected_hash(conn, table, entity_id)
            try:
                _apply_row(conn, table, payload)
            except (sqlite3.Error, ValueError) as exc:
                raise ValidationError(
                    "sync conflict {} payload could not be applied: {}".format(
                        conflict_id, exc
                    )
                )
        else:
            losing_hash = reflected_hash(conn, table, entity_id)
            merge_tombstone, fields = _prepare_merge(
                conn, row, table, entity_id, local_version, live_row, payload
            )
        # The stale gate above compares the caller's ``expected_local_version``
        # with the applied version. The recorded op must instead base on the
        # higher version this device has *seen* for the entity, including the
        # rival row's ``remote_version``: that is the version the peer is at,
        # so a lower base makes the decision look like a stale branch there.
        base_version = known_version(conn, table, entity_id)
        if (not live_row and mode == "keep_local") or merge_tombstone:
            # The row is a tombstone locally, so the decision to propagate is
            # the deletion itself. An ``update`` op would be a row a fresh peer
            # cannot recreate: it refuses the pull ("a push was missed") or
            # records a rival_live it can never resolve, because both modes on a
            # row that was never there answer ``gone`` -- B1 again, one device
            # further out. A delete op is what the local delete sends too: a
            # peer applies a tombstone against a missing row.
            op = record_tombstone(conn, table, entity_id, base_version=base_version)
        else:
            op = _record_current(conn, table, entity_id, base_version)
        stamp = utc_now()
        closed = conn.execute(
            "UPDATE sync_conflicts SET resolved_at = ? "
            "WHERE id = ? AND resolved_at IS NULL",
            (stamp, row["id"]),
        )
        if closed.rowcount != 1:
            # A concurrent resolver closed it after our read: roll the decision
            # back instead of recording a second resolution for one row.
            raise SyncConflictGone(
                "sync conflict {} is gone: another resolver closed it".format(
                    conflict_id
                )
            )
        detail = {
            "conflict_id": row["id"],
            "entity_table": table,
            "entity_id": entity_id,
            "mode": mode,
            "at": stamp,
            "by": actor,
            "note": text_note,
            "local_version": local_version,
            "new_version": int(op["version"]),
            "losing_payload_hash": losing_hash,
        }
        if mode == "merge":
            detail["fields"] = fields
            detail["tombstone"] = bool(merge_tombstone)
        obs.audit(
            conn,
            RESOLUTION_ACTION,
            actor=actor,
            target=row["id"],
            detail=detail,
            commit=False,
        )
        # The captured peer op metadata is only needed while the row is open.
        conn.execute(
            "DELETE FROM meta WHERE key = ?",
            (_MERGE_OP_META + str(row["op_id"]),),
        )
    return get_conflict(
        conn, conflict_id, include_sensitive=include_sensitive
    )



PUSH_SLOT_KEY = "sync_push_slot"


def remember_push_slot(conn: sqlite3.Connection, slot: str) -> None:
    """Remember the relay slot this database last uploaded under.

    ``sync_devices`` also holds every peer seen during a pull, so "most
    recently seen device" is the peer, not our slot: a status read from it
    reported the peer's cursor (#277 N1). The slot used for the PUT is the only
    correct key, and a device that never pushed has no record.
    """
    conn.execute(
        """
        INSERT INTO meta(key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (PUSH_SLOT_KEY, slot),
    )


def push_slot(conn: sqlite3.Connection) -> str:
    """The relay slot this database last uploaded under, else its device id."""
    row = conn.execute(
        "SELECT value FROM meta WHERE key = ?", (PUSH_SLOT_KEY,)
    ).fetchone()
    if row is not None and row["value"]:
        return str(row["value"])
    return device_id(conn)


def status(conn: sqlite3.Connection) -> Dict[str, Any]:
    ops = {
        row["entity_table"]: int(row["n"])
        for row in conn.execute(
            "SELECT entity_table, COUNT(*) AS n FROM sync_ops GROUP BY entity_table"
        )
    }
    devices = [row_to_dict(row) for row in conn.execute(
        "SELECT device_id, last_seen, last_ack_version FROM sync_devices ORDER BY device_id"
    )]
    push_cursors = cursors(conn, push_slot(conn))
    return {
        "device_id": device_id(conn),
        "tables": {
            table: {
                "version": table_version(conn, table),
                "ops": ops.get(table, 0),
                "push_cursor": int(push_cursors.get(table, 0)),
            }
            for table in SYNCABLE_TABLES
        },
        "devices": devices,
        "applied_ops": int(
            conn.execute("SELECT COUNT(*) FROM sync_applied").fetchone()[0]
        ),
        "conflicts": len(conflicts(conn)),
        # The erased skips never reach the conflict count above; they are
        # surfaced under their own typed key instead (section 4).
        "erased": int(
            conn.execute("SELECT COUNT(*) FROM sync_erased").fetchone()[0]
        ),
    }


def is_erased(conn: sqlite3.Connection, table: str, entity_id: str) -> bool:
    """Whether this entity carries a durable erased marker (C2).

    The marker is the proof of erasure and the only lasting record that a value
    must never come back; it outlives pulls, pushes, ``pull --full``, conflict
    resolution and any later erase, and only a v1 restore clears it (section
    3.4).
    """
    row = conn.execute(
        "SELECT 1 FROM sync_erased WHERE entity_table = ? AND entity_id = ?",
        (table, entity_id),
    ).fetchone()
    return row is not None


def _mark_erased(
    conn: sqlite3.Connection,
    table: str,
    entity_id: str,
    reason: str,
    *,
    version: int,
    tombstone_hash: str,
) -> None:
    """Write the durable marker inside the caller's transaction (section 3.2).

    One writer: every erase path reaches this through :func:`scrub_entity`, so
    there is no second place that can get the bookkeeping wrong.
    """
    conn.execute(
        """
        INSERT INTO sync_erased(
            entity_table, entity_id, erased_at, erase_version, tombstone_hash, reason
        ) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(entity_table, entity_id) DO UPDATE SET
            erased_at = excluded.erased_at,
            erase_version = excluded.erase_version,
            tombstone_hash = excluded.tombstone_hash,
            reason = excluded.reason
        """,
        (table, entity_id, utc_now(), int(version), tombstone_hash, reason),
    )


def scrub_entity(
    conn: sqlite3.Connection,
    table: str,
    entity_id: str,
    *,
    erase_reason: Optional[str] = None,
) -> int:
    """Rewrite one entity's logged ops as value-free tombstones.

    A hard erase (privacy, undo of a remember) deletes the row, but the change
    log is the export this feature adds: leaving the erased value in
    ``payload_json`` hands it to every fresh device and to anyone who can read
    the bundle. Rewriting the payloads keeps the version numbers and the op ids
    (so peers that already applied them are unaffected) and keeps each op
    self-consistent by recomputing ``payload_hash`` with the new bytes.
    """
    rows = conn.execute(
        "SELECT id, MAX(version) AS version FROM sync_ops "
        "WHERE entity_table = ? AND entity_id = ?",
        (table, entity_id),
    ).fetchone()
    stamp = utc_now()
    text = canonical({"id": entity_id, "deleted_at": stamp})
    digest = _hash_payload(text)
    if erase_reason:
        # Reached from privacy.purge_tombstones for rows whose op log is
        # already empty, so the marker cannot live behind the early return
        # below: that zero-op escape is exactly the path that left late
        # arrivals unguarded.
        _mark_erased(
            conn,
            table,
            entity_id,
            erase_reason,
            version=(
                int(rows["version"])
                if rows is not None and rows["version"] is not None
                else int(latest_version(conn, table, entity_id))
            ),
            tombstone_hash=digest,
        )
    if rows is None or rows["version"] is None:
        return 0
    changed = conn.execute(
        "UPDATE sync_ops SET op = 'delete', tombstone = 1, payload_json = ?, "
        "payload_hash = ? WHERE entity_table = ? AND entity_id = ?",
        (text, digest, table, entity_id),
    ).rowcount
    # The scrubbed bytes are what this database now reflects: without moving
    # the evidence too, a replay of the rewritten bundle looks like a brand-new
    # rival at the same version and records a spurious conflict (#277 R3).
    conn.execute(
        "DELETE FROM sync_reflected WHERE entity_table = ? AND entity_id = ?",
        (table, entity_id),
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO sync_reflected(
            entity_table, entity_id, version, payload_hash
        )
        SELECT entity_table, entity_id, version, ?
        FROM sync_ops WHERE entity_table = ? AND entity_id = ?
        """,
        (digest, table, entity_id),
    )
    _set_entity_version(conn, table, entity_id, int(rows["version"]), digest)
    return int(changed)


def seed_baseline(conn: sqlite3.Connection) -> int:
    """Log every existing syncable row at version 1 during the v25 upgrade.

    Without a baseline a delta bundle from an upgraded database would contain
    nothing until the next write, so a second device would sync empty tables and
    look healthy. The seed is idempotent: it only runs when ``sync_ops`` is empty.
    """
    existing = conn.execute("SELECT COUNT(*) FROM sync_ops").fetchone()[0]
    if existing:
        return 0
    owner = device_id(conn)
    seeded = 0
    for table in SYNCABLE_TABLES:
        # A table added by a later migration does not exist yet when the v25
        # baseline seed runs; it has no rows to seed and is skipped.
        if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
        ).fetchone() is None:
            continue
        rows = conn.execute("SELECT * FROM {}".format(table)).fetchall()
        for row in rows:
            payload = (
                entity_payload(conn, row["id"])
                if table == "entities"
                else row_to_dict(row)
            )
            text = canonical(payload)
            digest = _hash_payload(text)
            conn.execute(
                """
                INSERT INTO sync_ops(
                    id, entity_table, entity_id, op, version, base_version,
                    device_id, ts, payload_hash, payload_json, tombstone
                ) VALUES (?, ?, ?, 'add', 1, 0, ?, ?, ?, ?, 0)
                """,
                (
                    uuid4().hex,
                    table,
                    payload["id"],
                    owner,
                    utc_now(),
                    digest,
                    text,
                ),
            )
            _set_entity_version(conn, table, payload["id"], 1, digest)
            seeded += 1
        if rows:
            # The counter must sit on the newest version that exists, or the
            # first local write would hand out version 1 a second time.
            conn.execute(
                "UPDATE sync_state SET last_version = MAX(last_version, 1) "
                "WHERE entity_table = ?",
                (table,),
            )
    return seeded

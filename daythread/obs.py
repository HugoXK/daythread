"""Audit log, metrics, and structured logging."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from . import ledger
from .db import canonical, get_setting, json_load, set_setting, utc_now
from .errors import LedgerCorruptError, ValidationError

SENSITIVE_KEYS = ("token", "secret", "password", "authorization", "api_key", "cookie")

AUDIT_FORMAT = "daythread.audit.v1"
AUDIT_CHECKPOINT_FORMAT = "daythread.audit.checkpoint.v1"
AUDIT_CHECKPOINT_EVERY = 256
# Legacy rows keep this marker in the table (the export schema stays exactly
# `daythread.audit.v1`, so the flag is not emitted as a row field).
LEGACY = 1
CHAIN_COLUMNS = ("seq", "prev_hash", "hash", "legacy")

# Retention floors are settings, not rows: they describe what this device
# deliberately removed after an export. The row chain starts at floor_seq + 1
# with floor_hash as its `prev_hash`; the checkpoint chain starts after the
# last checkpoint deleted with the pruned prefix.
FLOOR_SEQ = "audit.retention.floor_seq"
FLOOR_HASH = "audit.retention.floor_hash"
CHECKPOINT_FLOOR_END = "audit.retention.checkpoint_floor_end"
CHECKPOINT_FLOOR_DIGEST = "audit.retention.checkpoint_floor_digest"
EXPORTED_SEQ = "audit.retention.exported_seq"


def new_trace_id() -> str:
    return uuid4().hex


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: ("[REDACTED]" if any(marker in str(key).lower() for marker in SENSITIVE_KEYS) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _columns(conn: sqlite3.Connection, table: str) -> set:
    return {row["name"] for row in conn.execute("PRAGMA table_info({})".format(table))}


def _has_chain(conn: sqlite3.Connection) -> bool:
    try:
        columns = _columns(conn, "audit")
    except sqlite3.OperationalError:
        return False
    return all(name in columns for name in CHAIN_COLUMNS)


def _int_setting(conn: sqlite3.Connection, key: str, default: int) -> int:
    value = get_setting(conn, key)
    try:
        return int(str(value)) if value is not None else default
    except (TypeError, ValueError):
        return default


def _retention_floor(conn: sqlite3.Connection) -> Tuple[int, str, int, str]:
    """(row floor seq, row floor hash, checkpoint floor end, checkpoint digest)."""
    return (
        _int_setting(conn, FLOOR_SEQ, -1),
        get_setting(conn, FLOOR_HASH, "") or "",
        _int_setting(conn, CHECKPOINT_FLOOR_END, -1),
        get_setting(conn, CHECKPOINT_FLOOR_DIGEST, "") or "",
    )


def _detail_object(raw: Any) -> Any:
    value = json_load(raw) if isinstance(raw, str) else raw
    return {} if value is None else value


def audit_body(
    seq: int,
    ts: str,
    actor: str,
    action: str,
    target: Optional[str],
    detail: Any,
    trace_id: Optional[str],
    prev_hash: str,
) -> Dict[str, Any]:
    """Canonical hashed body of one audit row.

    ``detail`` is redacted here, before hashing: a secret written into a detail
    object contributes ``[REDACTED]`` to the chain, never its value.
    """
    return {
        "seq": int(seq),
        "ts": ts,
        "actor": actor,
        "action": action,
        "target": target,
        "detail": redact(detail),
        "trace_id": trace_id,
        "prev_hash": prev_hash,
    }


def row_hash(row: Dict[str, Any]) -> str:
    """Recompute the chain hash of a stored row (redacting its detail again)."""
    body = audit_body(
        int(row["seq"]),
        str(row["ts"]),
        str(row["actor"]),
        str(row["action"]),
        row.get("target"),
        _detail_object(row.get("detail")),
        row.get("trace_id"),
        str(row["prev_hash"] or ""),
    )
    return _sha256(canonical(body))


def _last_link(conn: sqlite3.Connection) -> Tuple[int, str]:
    row = conn.execute(
        "SELECT seq, hash FROM audit WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        # A fully pruned prefix leaves no row to link from. The floor is the
        # retained proof of where that prefix ended, so the next append must
        # continue from it instead of silently restarting at seq 0.
        floor_seq, floor_hash, _, _ = _retention_floor(conn)
        return floor_seq, floor_hash
    return int(row["seq"]), str(row["hash"] or "")


def audit(
    conn: sqlite3.Connection,
    action: str,
    actor: str = "user",
    target: Optional[str] = None,
    detail: Optional[Dict[str, Any]] = None,
    trace_id: Optional[str] = None,
    commit: bool = True,
    ts: Optional[str] = None,
) -> str:
    """Append one audit row and extend the hash chain.

    ``commit=False`` keeps the insert inside the caller's transaction (the
    migration runner writes its own ``schema.migrate`` row that way).  ``ts``
    pins the row's second; only callers that dedupe inside one second use it
    (#407).  A database
    whose audit table predates v20 falls back to an unchained insert so the old
    schema keeps working.
    """
    audit_id = uuid4().hex
    if ts is None:
        ts = utc_now()
    redacted = redact(detail or {})
    if not _has_chain(conn):
        conn.execute(
            "INSERT INTO audit(id, ts, actor, action, target, detail, trace_id) VALUES(?, ?, ?, ?, ?, ?, ?)",
            (audit_id, ts, actor, action, target, canonical(redacted), trace_id),
        )
        if commit:
            conn.commit()
        return audit_id
    attempts = 3 if commit else 1
    for attempt in range(attempts):
        seq, prev_hash = _last_link(conn)
        seq += 1
        body = audit_body(seq, ts, actor, action, target, redacted, trace_id, prev_hash)
        row_hash_value = _sha256(canonical(body))
        try:
            conn.execute(
                """
                INSERT INTO audit(
                    id, ts, actor, action, target, detail, trace_id,
                    seq, prev_hash, hash, legacy
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    audit_id,
                    ts,
                    actor,
                    action,
                    target,
                    canonical(redacted),
                    trace_id,
                    seq,
                    prev_hash,
                    row_hash_value,
                ),
            )
            if commit:
                conn.commit()
            break
        except sqlite3.IntegrityError:
            if not commit or attempt + 1 >= attempts:
                raise
            # A failed statement leaves the transaction usable; the next pass
            # reads the winner's seq and retries without discarding caller work.
    if commit:
        try:
            checkpoint_audit(conn, final=False)
        except (sqlite3.Error, ledger.LedgerProofError):
            # A checkpoint problem must never lose the audit row that was just
            # written; the next append retries the window.
            get_logger(__name__).warning("audit checkpoint failed; window stays open")
        # The commit is the durable record. The sink hook only queues work for
        # its opt-in background thread; it never opens a socket here, so a slow
        # SIEM cannot add latency to the caller.
        from . import audit_sink

        audit_sink.notify(conn)
    return audit_id


def _audit_filters(
    since: Optional[str] = None,
    until: Optional[str] = None,
    actor: Optional[str] = None,
    action: Optional[str] = None,
) -> Tuple[str, List[Any]]:
    """Build the WHERE clause shared by listing and export.

    ``audit.ts`` holds one instant in two spellings: ``db.utc_now`` writes
    ``+00:00`` and the migration runner writes ``Z`` (legacy rows keep whatever
    they were written with).  Comparing the column as TEXT against a bound in
    the other spelling silently drops matching rows, so both sides go through
    SQLite's date parser instead: it accepts either suffix, folds explicit
    offsets to UTC, and keeps the comparison exact to the instant.  A bound that
    cannot be parsed yields NULL from ``julianday`` and matches nothing rather
    than being compared as a string.
    """
    clauses: List[str] = []
    values: List[Any] = []
    if since:
        clauses.append("julianday(ts) >= julianday(?)")
        values.append(since)
    if until:
        clauses.append("julianday(ts) <= julianday(?)")
        values.append(until)
    if actor:
        clauses.append("actor = ?")
        values.append(actor)
    if action:
        clauses.append("action = ?")
        values.append(action)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return where, values


def audit_history(
    conn: sqlite3.Connection,
    limit: int = 50,
    *,
    since: Optional[str] = None,
    until: Optional[str] = None,
    actor: Optional[str] = None,
    action: Optional[str] = None,
) -> list:
    where, values = _audit_filters(
        since=since, until=until, actor=actor, action=action
    )
    rows = conn.execute(
        "SELECT * FROM audit{} ORDER BY ts DESC, rowid DESC LIMIT ?".format(where),
        values + [limit],
    ).fetchall()
    return [dict(row) for row in rows]


def _audit_rows(
    conn: sqlite3.Connection,
    since: Optional[str] = None,
    until: Optional[str] = None,
    actor: Optional[str] = None,
    action: Optional[str] = None,
) -> List[Dict[str, Any]]:
    where, values = _audit_filters(
        since=since, until=until, actor=actor, action=action
    )
    rows = conn.execute(
        "SELECT rowid AS _rowid, * FROM audit{} ORDER BY rowid ASC".format(where),
        values,
    ).fetchall()
    return [dict(row) for row in rows]


def verify_audit(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Recompute the audit chain and stop at the first bad row.

    Read-only: a mismatch is reported, never repaired.  Checkpoints are checked
    afterwards (their roots and the ``prev_checkpoint_hash`` link), because a
    chain pass alone does not prove the periodic Merkle roots still match.
    """
    started = time.perf_counter()
    result: Dict[str, Any] = {
        "ok": False,
        "format": AUDIT_FORMAT,
        "rows": 0,
        "first_bad": None,
        "checkpoints": 0,
        "checkpoint_errors": [],
    }
    if not _has_chain(conn):
        result["first_bad"] = {
            "seq": None,
            "kind": "schema",
            "message": "audit table has no chain columns; run `dt migrate`",
        }
        result["verify_ms"] = int((time.perf_counter() - started) * 1000)
        return result
    floor_seq, floor_hash, checkpoint_floor_end, checkpoint_floor_digest = (
        _retention_floor(conn)
    )
    result["floor_seq"] = floor_seq
    rows = conn.execute(
        "SELECT rowid AS _rowid, * FROM audit ORDER BY rowid ASC"
    ).fetchall()
    result["rows"] = len(rows)
    prev = floor_hash
    first_bad: Optional[Dict[str, Any]] = None
    for index, raw in enumerate(rows):
        row = dict(raw)
        expected_seq = floor_seq + 1 + index
        if row["seq"] is None or row["hash"] is None or row["prev_hash"] is None:
            first_bad = {
                "seq": expected_seq,
                "rowid": int(row["_rowid"]),
                "id": row["id"],
                "kind": "missing_chain_fields",
                "message": "row has no seq/prev_hash/hash; the chain does not cover it",
            }
            break
        seq = int(row["seq"])
        if seq != expected_seq:
            first_bad = {
                "seq": seq,
                "rowid": int(row["_rowid"]),
                "id": row["id"],
                "kind": "seq",
                "expected": expected_seq,
                "actual": seq,
                "message": "audit seq is not contiguous",
            }
            break
        if row["prev_hash"] != prev:
            first_bad = {
                "seq": seq,
                "rowid": int(row["_rowid"]),
                "id": row["id"],
                "kind": "prev_hash",
                "expected": prev,
                "actual": row["prev_hash"],
                "message": "prev_hash does not link to the previous row",
            }
            break
        recomputed = row_hash(row)
        if recomputed != row["hash"]:
            first_bad = {
                "seq": seq,
                "rowid": int(row["_rowid"]),
                "id": row["id"],
                "kind": "hash",
                "expected": recomputed,
                "actual": row["hash"],
                "message": "row body no longer matches its stored hash",
            }
            break
        prev = str(row["hash"])
    result["first_bad"] = first_bad
    checkpoints = list_checkpoints(conn)
    result["checkpoints"] = len(checkpoints)
    checkpoint_errors: List[Dict[str, Any]] = []
    previous_digest = checkpoint_floor_digest
    # A pruned prefix may end inside an unchained window before the first
    # checkpoint was ever written; in that case the first checkpoint starts at
    # the row floor, not at the (still -1) checkpoint floor.
    previous_end = max(checkpoint_floor_end, floor_seq)
    for checkpoint in checkpoints:
        error = None
        if int(checkpoint["start_seq"]) != previous_end + 1:
            error = {
                "id": checkpoint["id"],
                "kind": "window",
                "message": "checkpoint window is not contiguous",
            }
        elif checkpoint["prev_checkpoint_hash"] != previous_digest:
            error = {
                "id": checkpoint["id"],
                "kind": "prev_checkpoint_hash",
                "expected": previous_digest,
                "actual": checkpoint["prev_checkpoint_hash"],
                "message": "checkpoint does not link to the previous checkpoint",
            }
        else:
            window = conn.execute(
                "SELECT * FROM audit WHERE seq BETWEEN ? AND ? ORDER BY seq ASC",
                (int(checkpoint["start_seq"]), int(checkpoint["end_seq"])),
            ).fetchall()
            hashes = [str(row["hash"] or "") for row in window]
            if len(hashes) != int(checkpoint["end_seq"]) - int(checkpoint["start_seq"]) + 1:
                error = {
                    "id": checkpoint["id"],
                    "kind": "window_rows",
                    "message": "checkpoint window has missing audit rows",
                }
            elif any(not value for value in hashes):
                error = {
                    "id": checkpoint["id"],
                    "kind": "window_rows",
                    "message": "checkpoint window contains an unchained audit row",
                }
            elif ledger.merkle_root(hashes) != checkpoint["root_hash"]:
                error = {
                    "id": checkpoint["id"],
                    "kind": "root",
                    "message": "checkpoint root does not match its audit rows",
                }
            else:
                signature = checkpoint.get("signature") or ""
                resolved = ledger.resolve_ledger_key()
                if signature and resolved and not ledger.verify_checkpoint_signature(
                    audit_checkpoint_digest(checkpoint), signature, resolved
                ):
                    error = {
                        "id": checkpoint["id"],
                        "kind": "signature",
                        "message": "checkpoint signature is invalid",
                    }
        if error is not None:
            checkpoint_errors.append(error)
            break
        previous_digest = audit_checkpoint_digest(checkpoint)
        previous_end = int(checkpoint["end_seq"])
    result["checkpoint_errors"] = checkpoint_errors
    result["ok"] = first_bad is None and not checkpoint_errors
    result["verify_ms"] = int((time.perf_counter() - started) * 1000)
    return result


def _checkpoint_body(
    start_seq: int, end_seq: int, root_hash: str, prev_checkpoint_hash: str
) -> Dict[str, Any]:
    return {
        "format": AUDIT_CHECKPOINT_FORMAT,
        "start_seq": int(start_seq),
        "end_seq": int(end_seq),
        "root_hash": root_hash,
        "prev_checkpoint_hash": prev_checkpoint_hash,
    }


def audit_checkpoint_digest(checkpoint: Dict[str, Any]) -> str:
    return _sha256(
        canonical(
            _checkpoint_body(
                checkpoint["start_seq"],
                checkpoint["end_seq"],
                checkpoint["root_hash"],
                checkpoint["prev_checkpoint_hash"],
            )
        )
    )


def _has_checkpoint_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_checkpoints'"
    ).fetchone()
    return row is not None


def list_checkpoints(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    if not _has_checkpoint_table(conn):
        return []
    rows = conn.execute(
        "SELECT * FROM audit_checkpoints ORDER BY end_seq ASC"
    ).fetchall()
    return [dict(row) for row in rows]


def create_checkpoint(
    conn: sqlite3.Connection,
    start_seq: int,
    end_seq: int,
    key: Optional[str] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """Close a Merkle checkpoint over a contiguous audit window.

    Reuses the ``#261`` primitives: the leaf is the row's chain hash and the
    root is :func:`ledger.merkle_root`; odd nodes are promoted, not duplicated.
    """
    if not _has_checkpoint_table(conn):
        raise ledger.LedgerProofError(
            "this database has no audit_checkpoints table (migration v20 has not run)"
        )
    start_seq = int(start_seq)
    end_seq = int(end_seq)
    if end_seq < start_seq:
        raise ledger.LedgerProofError(
            "audit checkpoint window {}-{} is empty".format(start_seq, end_seq)
        )
    rows = conn.execute(
        "SELECT * FROM audit WHERE seq BETWEEN ? AND ? ORDER BY seq ASC",
        (start_seq, end_seq),
    ).fetchall()
    if [int(row["seq"]) for row in rows] != list(range(start_seq, end_seq + 1)):
        raise ledger.LedgerProofError(
            "audit checkpoint window {}-{} is not a contiguous seq range".format(
                start_seq, end_seq
            )
        )
    leaves = [str(row["hash"] or "") for row in rows]
    if any(not value for value in leaves):
        raise ledger.LedgerProofError(
            "audit checkpoint window {}-{} contains an unchained row".format(
                start_seq, end_seq
            )
        )
    existing = list_checkpoints(conn)
    if existing:
        previous_end = int(existing[-1]["end_seq"])
        if start_seq != previous_end + 1:
            raise ledger.LedgerProofError(
                "audit checkpoint must continue at seq {}, got {}".format(
                    previous_end + 1, start_seq
                )
            )
        previous_digest = audit_checkpoint_digest(existing[-1])
    else:
        floor_seq, _, checkpoint_floor_end, checkpoint_floor_digest = (
            _retention_floor(conn)
        )
        expected_start = max(floor_seq, checkpoint_floor_end) + 1
        if start_seq != expected_start:
            raise ledger.LedgerProofError(
                "first audit checkpoint must start at seq {}, got {}".format(
                    expected_start, start_seq
                )
            )
        previous_digest = checkpoint_floor_digest
    root_hash = ledger.merkle_root(leaves)
    digest = _sha256(
        canonical(_checkpoint_body(start_seq, end_seq, root_hash, previous_digest))
    )
    resolved = ledger.resolve_ledger_key(key)
    signature = ledger.sign_checkpoint(digest, resolved) if resolved else ""
    checkpoint = {
        "id": uuid4().hex,
        "start_seq": start_seq,
        "end_seq": end_seq,
        "root_hash": root_hash,
        "prev_checkpoint_hash": previous_digest,
        "signature": signature,
        "created_at": utc_now(),
    }
    conn.execute(
        """
        INSERT INTO audit_checkpoints(
            id, start_seq, end_seq, root_hash,
            prev_checkpoint_hash, signature, created_at
        ) VALUES(?, ?, ?, ?, ?, ?, ?)
        """,
        (
            checkpoint["id"],
            start_seq,
            end_seq,
            root_hash,
            previous_digest,
            signature,
            checkpoint["created_at"],
        ),
    )
    if commit:
        conn.commit()
    return checkpoint


def checkpoint_audit(
    conn: sqlite3.Connection,
    every: int = AUDIT_CHECKPOINT_EVERY,
    key: Optional[str] = None,
    final: bool = False,
    commit: bool = True,
) -> List[Dict[str, Any]]:
    """Checkpoint the audit rows not yet covered, one window per ``every`` rows."""
    if not _has_checkpoint_table(conn):
        return []
    if int(every) < 1:
        raise ledger.LedgerProofError("audit checkpoint interval must be >= 1")
    every = int(every)
    last = conn.execute("SELECT MAX(seq) AS seq FROM audit").fetchone()
    if last is None or last["seq"] is None:
        return []
    existing = list_checkpoints(conn)
    floor_seq, _, checkpoint_floor_end, _ = _retention_floor(conn)
    covered = (
        int(existing[-1]["end_seq"])
        if existing
        else max(floor_seq, checkpoint_floor_end)
    )
    highest = int(last["seq"])
    created: List[Dict[str, Any]] = []
    start = covered + 1
    while start <= highest:
        end = min(start + every - 1, highest)
        if end - start + 1 < every and not final:
            break
        created.append(
            create_checkpoint(conn, start, end, key=key, commit=commit)
        )
        start = end + 1
    return created


def backfill_audit_chain(conn: sqlite3.Connection) -> int:
    """Hash existing audit rows in ``rowid`` order; every backfilled row is legacy."""
    rows = conn.execute("SELECT rowid AS _rowid, * FROM audit ORDER BY rowid ASC").fetchall()
    prev = ""
    for seq, raw in enumerate(rows):
        row = dict(raw)
        body = audit_body(
            seq,
            str(row["ts"]),
            str(row["actor"]),
            str(row["action"]),
            row.get("target"),
            _detail_object(row.get("detail")),
            row.get("trace_id"),
            prev,
        )
        value = _sha256(canonical(body))
        conn.execute(
            "UPDATE audit SET seq = ?, prev_hash = ?, hash = ?, legacy = ? WHERE rowid = ?",
            (seq, prev, value, LEGACY, int(row["_rowid"])),
        )
        prev = value
    return len(rows)


def export_audit(
    conn: sqlite3.Connection,
    out: Optional[str] = None,
    *,
    since: Optional[str] = None,
    until: Optional[str] = None,
    actor: Optional[str] = None,
    action: Optional[str] = None,
) -> Dict[str, Any]:
    """Write ``daythread.audit.v1`` JSONL: a header line then one row per line.

    The chain is verified before anything is written, so a tampered database
    cannot be exported as if it were intact.  A file is written to
    ``<out>.partial`` and renamed only after a successful fsync, so an
    interrupted export is marked and never mistaken for a complete one.
    """
    verdict = verify_audit(conn)
    if not verdict["ok"]:
        first = verdict["first_bad"] or (
            verdict["checkpoint_errors"][0] if verdict["checkpoint_errors"] else {}
        )
        raise LedgerCorruptError(
            "refusing to export a broken audit chain at seq {}: {}".format(
                first.get("seq"), first.get("message", "verification failed")
            )
        )
    rows = _audit_rows(conn, since=since, until=until, actor=actor, action=action)
    header = {"format": AUDIT_FORMAT, "exported_at": utc_now()}
    lines = [canonical(header)]
    for row in rows:
        exported = {
            "seq": int(row["seq"]),
            "ts": row["ts"],
            "actor": row["actor"],
            "action": row["action"],
            "target": row["target"],
            "detail": redact(_detail_object(row.get("detail"))),
            "trace_id": row["trace_id"],
            "prev_hash": row["prev_hash"],
            "hash": row["hash"],
        }
        lines.append(canonical(exported))
    payload = "\n".join(lines) + "\n"
    digest = _sha256(payload)
    path: Optional[Path] = None
    if out:
        path = Path(out).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_name(path.name + ".partial")
        try:
            with open(partial, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(partial, 0o600)
            os.replace(partial, path)
        except BaseException:
            # Leave the `.partial` file in place: it is visibly incomplete and a
            # later export overwrites it.
            raise
    # Only a full export advances the retention watermark. A filtered export is
    # useful evidence, but it does not prove the rows it skipped were preserved
    # anywhere, so those rows must stay local.
    if not any((since, until, actor, action)):
        exported_seq = max((int(row["seq"]) for row in rows), default=-1)
        if exported_seq > _int_setting(conn, EXPORTED_SEQ, -1):
            set_setting(conn, EXPORTED_SEQ, str(exported_seq))
    set_metric(conn, "audit.export_rows", float(len(rows)))
    audit(
        conn,
        "audit.exported",
        actor="user",
        target=str(path) if path is not None else None,
        detail={
            "format": AUDIT_FORMAT,
            "rows": len(rows),
            "sha256": digest,
            "path": str(path) if path is not None else "stdout",
        },
    )
    return {
        "format": AUDIT_FORMAT,
        "rows": len(rows),
        "sha256": digest,
        "path": str(path) if path is not None else None,
        "text": payload,
    }


def prune_audit(
    conn: sqlite3.Connection, older_than_days: int = 90
) -> Dict[str, int]:
    """Prune only the exported, contiguous prefix that starts at the floor.

    Nothing above ``exported_seq`` is removed, the newest checkpoint window is
    kept as a local anchor, and only a contiguous run is deleted. The last
    removed row's seq/hash become the new floor, so appends and verification
    continue from it.
    """
    if not _has_chain(conn):
        return {}
    if int(older_than_days) < 0:
        raise ValidationError("older_than_days must be >= 0")
    exported = _int_setting(conn, EXPORTED_SEQ, -1)
    floor_seq, floor_hash, _, _ = _retention_floor(conn)
    if exported <= floor_seq:
        return {}
    last = conn.execute("SELECT MAX(seq) AS seq FROM audit").fetchone()
    highest = int(last["seq"]) if last is not None and last["seq"] is not None else -1
    checkpoints = list_checkpoints(conn)
    anchor_start = int(checkpoints[-1]["start_seq"]) if checkpoints else highest + 1
    upper = min(exported, anchor_start - 1)
    if (get_setting(conn, "audit.sink.enabled", "0") or "").strip().lower() in (
        "1", "true", "yes", "on"
    ):
        # An enabled sink owns every row above its cursor; retention must not
        # turn a failing sink into silent loss.
        cursor = conn.execute(
            "SELECT value FROM metrics WHERE name = 'audit.sink.last_seq'"
        ).fetchone()
        upper = min(upper, int(cursor["value"]) if cursor else -1)
    if upper <= floor_seq:
        return {}
    cutoff = (
        datetime.now(timezone.utc) - timedelta(days=int(older_than_days))
    ).replace(microsecond=0).isoformat()
    candidates = conn.execute(
        """SELECT seq, hash, (julianday(ts) < julianday(?)) AS old
             FROM audit WHERE seq > ? AND seq <= ? ORDER BY seq ASC""",
        (cutoff, floor_seq, upper),
    )
    new_floor, new_hash, removed_rows = floor_seq, floor_hash, 0
    for row in candidates:
        # A NULL (unparseable) timestamp stops the prefix instead of skipping
        # the row and leaving a hole.
        if not int(row["old"] or 0) or int(row["seq"]) != new_floor + 1:
            break
        new_floor, new_hash = int(row["seq"]), str(row["hash"] or "")
        removed_rows += 1
    if removed_rows == 0:
        return {}
    deleted = [c for c in checkpoints if int(c["end_seq"]) <= new_floor]
    try:
        conn.execute(
            "DELETE FROM audit WHERE seq > ? AND seq <= ?", (floor_seq, new_floor)
        )
        removed_checkpoints = conn.execute(
            "DELETE FROM audit_checkpoints WHERE end_seq <= ?", (new_floor,)
        ).rowcount
        # Deletes and floors share the transaction committed by `audit()`;
        # a crash between them would otherwise leave an unexplained seq gap.
        floors = [(FLOOR_SEQ, str(new_floor)), (FLOOR_HASH, new_hash)]
        if deleted:
            floors += [
                (CHECKPOINT_FLOOR_END, str(new_floor)),
                (CHECKPOINT_FLOOR_DIGEST, audit_checkpoint_digest(deleted[-1])),
            ]
        conn.executemany(
            "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)", floors
        )
        audit(
            conn, "audit.retention.pruned", actor="user",
            detail={
                "rows": removed_rows,
                "checkpoints": int(removed_checkpoints),
                "older_than_days": int(older_than_days),
                "floor_seq": new_floor,
            },
        )
    except BaseException:
        conn.rollback()
        raise
    return {"audit": removed_rows, "audit_checkpoints": int(removed_checkpoints)}


def verify_and_record(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Run :func:`verify_audit` and record the outcome in metrics and the log."""
    result = verify_audit(conn)
    set_metric(conn, "audit.verify_ms", float(result["verify_ms"]))
    set_metric(conn, "audit.rows", float(result["rows"]))
    if result["ok"]:
        audit(
            conn,
            "audit.verified",
            actor="user",
            detail={
                "rows": result["rows"],
                "checkpoints": result["checkpoints"],
                "verify_ms": result["verify_ms"],
            },
        )
    return result


def incr(conn: sqlite3.Connection, name: str, value: float = 1.0) -> float:
    row = conn.execute("SELECT value FROM metrics WHERE name = ?", (name,)).fetchone()
    new_value = (row["value"] if row else 0.0) + float(value)
    conn.execute(
        "INSERT OR REPLACE INTO metrics(name, value, updated_at) VALUES(?, ?, ?)",
        (name, new_value, utc_now()),
    )
    conn.commit()
    return new_value


def set_metric(conn: sqlite3.Connection, name: str, value: float) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO metrics(name, value, updated_at) VALUES(?, ?, ?)",
        (name, float(value), utc_now()),
    )
    conn.commit()


def set_metrics(conn: sqlite3.Connection, values: Dict[str, float]) -> None:
    """Write several metrics in one transaction; a search must not pay per metric."""
    if not values:
        return
    now = utc_now()
    conn.executemany(
        "INSERT OR REPLACE INTO metrics(name, value, updated_at) VALUES(?, ?, ?)",
        [(name, float(value), now) for name, value in values.items()],
    )
    conn.commit()


def snapshot(conn: sqlite3.Connection) -> Dict[str, float]:
    return {
        row["name"]: float(row["value"])
        for row in conn.execute("SELECT name, value FROM metrics ORDER BY name")
    }


_configured = False


def configure_logging(level: Optional[str] = None) -> None:
    global _configured
    if _configured:
        return
    level_name = (level or os.environ.get("DAYTHREAD_LOG_LEVEL", "WARNING")).upper()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    root = logging.getLogger("daythread")
    root.handlers = [handler]
    root.setLevel(getattr(logging, level_name, logging.WARNING))
    root.propagate = False
    _configured = True


def get_logger(name: str = "daythread") -> logging.Logger:
    configure_logging()
    return logging.getLogger(name)


def log_event(logger: logging.Logger, level: str, event: str, **fields: Any) -> None:
    payload = {"event": event}
    payload.update(redact(fields))
    getattr(logger, level.lower(), logger.info)(json.dumps(payload, ensure_ascii=False))

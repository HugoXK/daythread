"""Versioned, checksummed local backup and restore."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from uuid import uuid4

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None

from . import crypto, migrations, obs
from .db import canonical, row_to_dict, utc_now
from .errors import BackupError

FORMAT = "daythread.backup.v1"
ENC_FORMAT = "daythread.backup.enc.v1"
INCREMENTAL_FORMAT = "daythread.backup.inc.v1"
CHUNK_FORMAT = "daythread.backup.chunked.v1"
CHUNK_ROWS = 200
MAX_CHAIN_DEPTH = 64
TABLES = (
    # Parent rows first: restore inserts in this order, so ``facts.entity_id``
    # and the alias/merge foreign keys resolve (#69 slice B).
    "entities",
    "entity_merges",
    # The merge move log and the split record are provenance: a restore that
    # dropped them would keep the redirect but lose the only exact reversal
    # (#306). They sit directly after their parent so the restore order keeps
    # every payload self-consistent.
    "entity_merge_moves",
    "entity_merge_splits",
    "entity_aliases",
    "facts",
    "fact_history",
    "tasks",
    "calendar_events",
    "messages",
    "candidates",
    "signals",
    "connectors",
    "connector_items",
    "connector_state",
    "skills",
    "settings",
    "mcp_servers",
    "events",
    "runs",
    "run_steps",
    # The approval record is the diff a run's decision was bound to; a restore
    # that dropped it would leave the run approved with no evidence (#354).
    "approvals",
    # Replay evidence belongs to the device that wrote it, but a backup is the
    # same device's restore point: leaving it out would make every restored run
    # report ``missing_recording`` (#247 review).
    "run_recordings",
    "briefings",
    "notifications",
    "scheduler_runs",
    "audit",
    "model_usage",
    "idempotency",
    "webhook_events",
    "webhook_subscriptions",
)
SENSITIVE_SETTING_MARKERS = ("token", "secret", "password", "api_key", "cookie", "otel.headers")

# Typed reasons a restore records for a row it did not write (#289). A row is
# never dropped from a payload without one of these: "the row is already here"
# and "the incoming tombstone is not newer" are decisions, and the caller can
# see them instead of inferring them from a lower count.
SKIP_EXISTS = "exists"
SKIP_STALE = "stale"
SKIP_NOT_NEWER = "not-newer"
SKIP_MALFORMED = "malformed"


def new_report() -> Dict[str, Any]:
    """The restore report a caller may pass to ``restore_payload``.

    ``deleted`` counts the tombstones this restore applied per table, ``skipped``
    names every row it did not write together with the typed reason. The counts
    return value stays what it always was (rows written per table), so no caller
    has to change.
    """
    return {"deleted": {}, "skipped": []}


def build_payload(conn: sqlite3.Connection) -> Dict[str, Any]:
    tables: Dict[str, List[Dict[str, Any]]] = {}
    for table in TABLES:
        rows = [row_to_dict(row) for row in conn.execute("SELECT * FROM {}".format(table))]
        if table == "connectors":
            for row in rows:
                row["token_ref"] = None
        if table == "settings":
            rows = [row for row in rows if not _sensitive(row["key"])]
        if table == "mcp_servers":
            for row in rows:
                row["env"] = _redact_env(row.get("env", "{}"))
        tables[table] = rows
    return {
        "format": FORMAT,
        "schema_version": migrations.current_version(conn),
        "created_at": utc_now(),
        "tables": tables,
        "counts": {name: len(rows) for name, rows in tables.items()},
    }


def create_backup(
    conn: sqlite3.Connection,
    home: Path,
    out_dir: Optional[Path] = None,
    passphrase: Optional[str] = None,
) -> Path:
    directory = Path(out_dir) if out_dir else Path(home) / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    data = build_payload(conn)
    if passphrase:
        envelope = crypto.encrypt(passphrase, canonical(data).encode("utf-8"))
        bundle = {
            "format": ENC_FORMAT,
            "created_at": utc_now(),
            **envelope,
        }
    else:
        checksum = _checksum(data)
        bundle = {"format": FORMAT, "checksum": checksum, "data": data}
        if crypto.HAVE_CRYPTO:
            bundle["signature_alg"] = "hmac-sha256"
            bundle["signature"] = _signature(data, home, conn)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = directory / "daythread-{}.json".format(stamp)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True))
    obs.audit(conn, "backup.created", actor="user", target=str(path), detail=data["counts"])
    return path


def _chunk_path(home: Path, hash_value: str) -> Path:
    return Path(home) / "backups" / "chunks" / hash_value[:2] / hash_value


@contextlib.contextmanager
def _chunk_lock(home: Path) -> Iterator[None]:
    """Serialize chunk writers and pruners for one home.

    A backup reuses a chunk file whenever the file exists; a concurrent prune
    only looks at its DB references. Without a shared lock the writer can reuse
    a chunk the prune is about to unlink and leave its new run unrestorable.
    ``flock`` is released by the kernel if a process dies, so a crash cannot
    wedge later backups.
    """
    directory = Path(home) / "locks"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "backup-chunks.lock"
    handle = open(path, "a+")
    try:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


def _is_hash(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _unlink_quietly(path: Any) -> None:
    try:
        Path(path).unlink()
    except OSError:
        pass


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".chunk-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(temporary, path)
    except BaseException:
        _unlink_quietly(temporary)
        raise


def _write_manifest(directory: Path, manifest: Dict[str, Any]) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    payload = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True)
    attempt = 1
    while True:
        suffix = "" if attempt == 1 else "-{}".format(attempt)
        candidate = directory / "daythread-{}-chunked{}.json".format(stamp, suffix)
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            attempt += 1
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
    except BaseException:
        _unlink_quietly(candidate)
        raise
    return candidate


def _commit_chunked_run(
    conn: sqlite3.Connection, manifest: Dict[str, Any], path: Path, data: Dict[str, Any]
) -> None:
    previous = conn.isolation_level
    conn.isolation_level = None
    begun = False
    try:
        conn.execute("BEGIN")
        begun = True
        chunks = manifest["chunks"]
        conn.execute(
            "INSERT INTO backup_runs(id, created_at, schema_version, payload_sha256, "
            "payload_bytes, chunk_count, chunk_bytes, manifest_path, status) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'complete')",
            (
                manifest["run_id"], manifest["created_at"], manifest["schema_version"],
                manifest["payload_checksum"], len(canonical(data).encode("utf-8")),
                len(chunks), sum(chunk["size"] for chunk in chunks),
                str(Path(path).resolve()),
            ),
        )
        conn.executemany(
            "INSERT INTO backup_chunks(run_id, idx, hash, size) VALUES(?, ?, ?, ?)",
            [(manifest["run_id"], c["idx"], c["hash"], c["size"]) for c in chunks],
        )
        obs.audit(
            conn, "backup.created", actor="user", target=str(path),
            detail={"kind": "chunked", "run_id": manifest["run_id"],
                    "chunk_count": len(chunks), "counts": manifest["counts"]},
            commit=False,
        )
        conn.execute("COMMIT")
    except BaseException:
        if begun and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.isolation_level = previous


def create_chunked_backup(
    conn: sqlite3.Connection, home: Path, out_dir: Optional[Path] = None
) -> Dict[str, Any]:
    """Write content-addressed payload chunks and one chunked manifest."""
    home = Path(home)
    directory = Path(out_dir) if out_dir else home / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    with _chunk_lock(home):
        data = build_payload(conn)
        written: List[Path] = []
        manifest_path: Optional[Path] = None
        chunks: List[Dict[str, Any]] = []
        chunks_written = chunks_reused = 0
        try:
            for table in TABLES:
                rows = data["tables"][table]
                for start in range(0, len(rows), CHUNK_ROWS):
                    slice_rows = rows[start:start + CHUNK_ROWS]
                    raw = canonical(slice_rows).encode("utf-8")
                    digest = sha256(raw).hexdigest()
                    path = _chunk_path(home, digest)
                    if path.exists():
                        try:
                            existing = path.read_bytes()
                        except OSError:
                            existing = b""
                        if len(existing) != len(raw) or sha256(existing).hexdigest() != digest:
                            raise BackupError("corrupt backup chunk: {}".format(digest))
                        chunks_reused += 1
                    else:
                        _atomic_write(path, raw)
                        written.append(path)
                        chunks_written += 1
                    chunks.append({"idx": len(chunks), "table": table, "row_count": len(slice_rows),
                                   "hash": digest, "size": len(raw)})
            manifest: Dict[str, Any] = {
                "format": CHUNK_FORMAT, "run_id": uuid4().hex,
                "created_at": data["created_at"], "schema_version": data["schema_version"],
                "payload_format": FORMAT, "payload_checksum": _checksum(data),
                "counts": data["counts"], "chunks": chunks,
            }
            if crypto.HAVE_CRYPTO:
                signature = _signature(manifest, home, conn)
                manifest["signature_alg"] = "hmac-sha256"
                manifest["signature"] = signature
            manifest_path = _write_manifest(directory, manifest)
            _commit_chunked_run(conn, manifest, manifest_path, data)
            return {"path": manifest_path, "run_id": manifest["run_id"],
                    "chunk_count": len(chunks), "chunks_written": chunks_written,
                    "chunks_reused": chunks_reused, "counts": data["counts"]}
        except BaseException:
            if manifest_path is not None:
                _unlink_quietly(manifest_path)
            for path in written:
                _unlink_quietly(path)
            raise


def create_incremental_backup(
    conn: sqlite3.Connection,
    home: Path,
    parent: Optional[Path] = None,
    *,
    out_dir: Optional[Path] = None,
    passphrase: Optional[str] = None,
) -> Dict[str, Any]:
    """Write an incremental child of ``parent``, or a full backup as fallback."""
    current = build_payload(conn)
    if parent is None or not Path(parent).exists():
        warning = None
        if parent is not None:
            warning = "parent backup not found: {}; wrote a full backup".format(parent)
        path = create_backup(conn, home, out_dir=out_dir, passphrase=passphrase)
        return {"path": path, "kind": "full", "parent": None, "warning": warning,
                "changes": {"added": 0, "changed": 0, "removed": 0}, "counts": current["counts"]}
    parent_path = Path(parent)
    directory = Path(out_dir) if out_dir else parent_path.parent
    if directory.resolve() != parent_path.parent.resolve():
        raise BackupError("parent backup must be in the same directory as the incremental backup")
    parent_data = load_backup(parent_path, home=home, verify_signature=True, passphrase=passphrase, conn=conn)
    current_version = migrations.current_version(conn)
    if parent_data.get("schema_version") != current_version:
        raise BackupError("backup schema version mismatch: parent v{}, current v{}".format(parent_data.get("schema_version"), current_version))
    # ``parent.checksum`` binds the immediate parent's own stored payload,
    # even when that parent is itself an incremental chain head.
    raw_parent = _load_raw(parent_path, home=home, verify_signature=False, passphrase=passphrase, conn=conn)
    primary_key: Dict[str, List[str]] = {}
    added: Dict[str, List[Dict[str, Any]]] = {}
    changed: Dict[str, List[Dict[str, Any]]] = {}
    removed: Dict[str, List[Dict[str, Any]]] = {}
    parent_tables = parent_data.get("tables", {})
    for table in TABLES:
        _, keys = _table_shape(conn, table)
        if not keys:
            raise BackupError("table {} has no primary key".format(table))
        primary_key[table] = keys
        parent_rows = parent_tables.get(table, []) if isinstance(parent_tables, dict) else []
        if not isinstance(parent_rows, list):
            raise _chain_error(table)
        rows_by_key = {}
        for row in parent_rows:
            if not isinstance(row, dict) or any(column not in row for column in keys):
                raise _chain_error(table)
            rows_by_key[tuple(row[column] for column in keys)] = row
        added_rows: List[Dict[str, Any]] = []
        changed_rows: List[Dict[str, Any]] = []
        seen = set()
        for row in current["tables"].get(table, []):
            key = tuple(row[column] for column in keys)
            seen.add(key)
            if key not in rows_by_key:
                added_rows.append(row)
            elif canonical(row) != canonical(rows_by_key[key]):
                changed_rows.append(row)
        added[table] = added_rows
        changed[table] = changed_rows
        removed[table] = [{column: row[column] for column in keys}
                          for key, row in rows_by_key.items() if key not in seen]
    change_counts = {"added": sum(map(len, added.values())), "changed": sum(map(len, changed.values())),
                     "removed": sum(map(len, removed.values()))}
    payload = {"format": INCREMENTAL_FORMAT, "kind": "incremental", "schema_version": current_version,
               "created_at": utc_now(), "primary_key": primary_key,
               "parent": {"file": parent_path.name, "checksum": _checksum(raw_parent),
                          "created_at": raw_parent.get("created_at")},
               "changes": {"added": added, "changed": changed, "removed": removed},
               "counts": current["counts"], "change_counts": change_counts}
    if passphrase:
        bundle = {"format": ENC_FORMAT, "created_at": utc_now(), **crypto.encrypt(passphrase, canonical(payload).encode("utf-8"))}
    else:
        bundle = {"format": FORMAT, "checksum": _checksum(payload), "data": payload}
        if crypto.HAVE_CRYPTO:
            bundle["signature_alg"] = "hmac-sha256"
            bundle["signature"] = _signature(payload, home, conn)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    attempt = 1
    while True:
        suffix = "" if attempt == 1 else "-{}".format(attempt)
        candidate = directory / "daythread-{}-inc{}.json".format(stamp, suffix)
        if candidate == parent_path or candidate.exists():
            attempt += 1
            continue
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            attempt += 1
            continue
        break
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True))
    obs.audit(conn, "backup.created", actor="user", target=str(candidate),
              detail={"kind": "incremental", "parent": parent_path.name,
                      "counts": payload["counts"], "changes": change_counts})
    return {"path": candidate, "kind": "incremental", "parent": parent_path.name,
            "warning": None, "changes": change_counts, "counts": payload["counts"]}


def _chain_error(table: str) -> BackupError:
    return BackupError("incremental chain is inconsistent: {}".format(table))


def _load_raw(
    path: Path,
    home: Optional[Path] = None,
    verify_signature: bool = True,
    passphrase: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
    parent: bool = False,
) -> Dict[str, Any]:
    """Read and verify one bundle, without resolving an incremental chain."""
    path = Path(path)
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError("cannot read backup: {}".format(exc))
    if bundle.get("format") == CHUNK_FORMAT:
        return _load_chunked(
            bundle, home=home, verify_signature=verify_signature, conn=conn
        )
    if bundle.get("format") == ENC_FORMAT:
        if not passphrase:
            raise BackupError("encrypted backup requires a passphrase")
        plaintext = crypto.decrypt(passphrase, bundle)
        try:
            data = json.loads(plaintext.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise BackupError("encrypted backup payload is invalid")
    elif bundle.get("format") != FORMAT:
        raise BackupError("unsupported backup format")
    else:
        data = bundle.get("data")
    if not isinstance(data, dict) or data.get("format") not in (FORMAT, INCREMENTAL_FORMAT):
        raise BackupError("invalid parent backup format" if parent else "invalid backup payload")
    if bundle.get("format") == FORMAT and bundle.get("checksum") != _checksum(data):
        raise BackupError("backup checksum mismatch")
    signature = bundle.get("signature")
    if signature and verify_signature:
        if not crypto.HAVE_CRYPTO:
            raise BackupError("backup is signed but cryptography is not installed")
        if home is None:
            raise BackupError("backup is signed; provide the daythread home to verify")
        if not hmac.compare_digest(signature, _signature(data, Path(home), conn)):
            raise BackupError("backup signature mismatch")
    if int(data.get("schema_version", 0)) > migrations.LATEST_VERSION:
        raise BackupError("backup was created by a newer schema")
    return data


def load_backup(
    path: Path,
    home: Optional[Path] = None,
    verify_signature: bool = True,
    passphrase: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    path = Path(path)
    data = _load_raw(path, home=home, verify_signature=verify_signature, passphrase=passphrase, conn=conn)
    if data.get("format") == FORMAT:
        return data
    return _resolve_chain(path, data, home=home, verify_signature=verify_signature, passphrase=passphrase, conn=conn)


def _invalid_manifest(reason: str) -> BackupError:
    return BackupError("invalid chunked backup manifest: {}".format(reason))


def _validate_chunked_manifest(manifest: Dict[str, Any]) -> None:
    def fail(reason: str) -> None:
        raise _invalid_manifest(reason)

    if not isinstance(manifest.get("run_id"), str) or not manifest["run_id"]:
        fail("run_id")
    if not isinstance(manifest.get("created_at"), str) or not manifest["created_at"]:
        fail("created_at")
    version = manifest.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 0:
        fail("schema_version")
    if manifest.get("payload_format") != FORMAT:
        fail("payload_format")
    if not isinstance(manifest.get("payload_checksum"), str):
        fail("payload_checksum")
    counts = manifest.get("counts")
    if not isinstance(counts, dict) or set(counts) != set(TABLES):
        fail("counts")
    for table in TABLES:
        value = counts[table]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            fail("counts")
    if "signature" in manifest and not isinstance(manifest["signature"], str):
        fail("signature")
    chunks = manifest.get("chunks")
    if not isinstance(chunks, list):
        fail("chunks")
    index = {name: position for position, name in enumerate(TABLES)}
    totals = {table: 0 for table in TABLES}
    last_table, table_rows = -1, []
    for position, entry in enumerate(chunks):
        if not isinstance(entry, dict):
            fail("chunk {}".format(position))
        idx = entry.get("idx")
        if isinstance(idx, bool) or not isinstance(idx, int) or idx != position:
            fail("bad idx")
        table = entry.get("table")
        if not isinstance(table, str) or table not in index:
            fail("unknown table")
        if index[table] < last_table:
            fail("table order")
        if "hash" not in entry:
            fail("missing hash")
        if not _is_hash(entry["hash"]):
            fail("non-hex hash")
        row_count = entry.get("row_count")
        if isinstance(row_count, bool) or not isinstance(row_count, int) or not 0 < row_count <= CHUNK_ROWS:
            fail("row_count")
        size = entry.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            fail("size")
        if index[table] > last_table:
            last_table, table_rows = index[table], []
        elif table_rows and table_rows[-1] != CHUNK_ROWS:
            fail("non-contiguous rows")
        table_rows.append(row_count)
        totals[table] += row_count
    for table in TABLES:
        if totals[table] != counts[table]:
            fail("row_count does not match counts for {}".format(table))


def _load_chunked(
    manifest: Dict[str, Any],
    *,
    home: Optional[Path],
    verify_signature: bool,
    conn: Optional[sqlite3.Connection],
) -> Dict[str, Any]:
    if home is None:
        raise BackupError("chunked backup requires the daythread home")
    _validate_chunked_manifest(manifest)
    signature = manifest.get("signature")
    if signature and verify_signature:
        if not crypto.HAVE_CRYPTO:
            raise BackupError("backup is signed but cryptography is not installed")
        body = {key: value for key, value in manifest.items()
                if key not in ("signature_alg", "signature")}
        if not hmac.compare_digest(signature, _signature(body, Path(home), conn)):
            raise BackupError("backup signature mismatch")
    if "signature_alg" in manifest and manifest["signature_alg"] != "hmac-sha256":
        raise _invalid_manifest("signature_alg")
    if manifest["schema_version"] > migrations.LATEST_VERSION:
        raise BackupError("backup was created by a newer schema")
    tables: Dict[str, List[Dict[str, Any]]] = {table: [] for table in TABLES}
    for entry in manifest["chunks"]:
        hash_value = entry["hash"]
        path = Path(home) / "backups" / "chunks" / hash_value[:2] / hash_value
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            raise BackupError("missing backup chunk: {}".format(hash_value))
        except OSError as exc:
            raise BackupError("cannot read backup chunk: {}: {}".format(hash_value, exc))
        if len(raw) != entry["size"] or sha256(raw).hexdigest() != hash_value:
            raise BackupError("corrupt backup chunk: {}".format(hash_value))
        try:
            rows = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BackupError("corrupt backup chunk: {}".format(hash_value))
        if (not isinstance(rows, list) or len(rows) != entry["row_count"]
                or any(not isinstance(row, dict) for row in rows)):
            raise BackupError("corrupt backup chunk: {}".format(hash_value))
        tables[entry["table"]].extend(rows)
    counts = manifest["counts"]
    for table in TABLES:
        if len(tables[table]) != counts[table]:
            raise _invalid_manifest("row_count does not match counts for {}".format(table))
    payload = {"format": FORMAT, "schema_version": manifest["schema_version"],
               "created_at": manifest["created_at"], "tables": tables, "counts": counts}
    if _checksum(payload) != manifest["payload_checksum"]:
        raise BackupError("backup checksum mismatch")
    return payload


def _resolve_chain(
    path: Path,
    data: Dict[str, Any],
    *,
    home: Optional[Path],
    verify_signature: bool,
    passphrase: Optional[str],
    conn: Optional[sqlite3.Connection],
) -> Dict[str, Any]:
    current_path, current = Path(path), data
    links: List[Dict[str, Any]] = []
    depth = 1
    while True:
        parent = current.get("parent")
        name = parent.get("file") if isinstance(parent, dict) else None
        if not _plain_basename(name):
            raise BackupError("invalid parent reference: {}".format(name))
        depth += 1
        if depth > MAX_CHAIN_DEPTH:
            raise BackupError("backup chain is too deep")
        parent_path = current_path.parent / name
        if not parent_path.is_file():
            raise BackupError("missing parent backup: {}".format(name))
        raw_parent = _load_raw(parent_path, home=home, verify_signature=verify_signature,
                               passphrase=passphrase, conn=conn, parent=True)
        if _checksum(raw_parent) != parent.get("checksum"):
            raise BackupError("parent backup checksum mismatch")
        if raw_parent.get("schema_version") != current.get("schema_version"):
            raise BackupError("parent backup schema version mismatch")
        links.append(current)
        if raw_parent.get("format") == FORMAT:
            base = raw_parent
            break
        current_path, current = parent_path, raw_parent
    tables = _merge_chain(base, links)
    return {"format": FORMAT, "schema_version": data.get("schema_version"),
            "created_at": data.get("created_at"), "tables": tables,
            "counts": {table: len(tables[table]) for table in TABLES}}


def _plain_basename(name: Any) -> bool:
    return (
        isinstance(name, str) and bool(name) and name not in (".", "..")
        and "/" not in name and "\\" not in name and Path(name).name == name
    )


def _pk_key(row: Dict[str, Any], keys: List[str], table: str) -> tuple:
    try:
        key = tuple(row[column] for column in keys)
        hash(key)
    except (KeyError, TypeError) as exc:
        raise _chain_error(table) from exc
    return key


def _merge_chain(base: Dict[str, Any], links: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    base_tables = base.get("tables")
    if not isinstance(base_tables, dict):
        raise _chain_error("tables")
    merged: Dict[str, List[Dict[str, Any]]] = {}
    for table in TABLES:
        keys: Optional[List[str]] = None
        for link in links:
            primary = link.get("primary_key")
            columns = primary.get(table) if isinstance(primary, dict) else None
            if (not isinstance(columns, list) or not columns
                    or not all(isinstance(column, str) and column for column in columns)
                    or (keys is not None and columns != keys)):
                raise _chain_error(table)
            keys = columns
        assert keys is not None
        rows = base_tables.get(table, [])
        if not isinstance(rows, list):
            raise _chain_error(table)
        keyed: Dict[tuple, Dict[str, Any]] = {}
        for row in rows:
            if not isinstance(row, dict) or any(column not in row for column in keys):
                raise _chain_error(table)
            keyed[_pk_key(row, keys, table)] = dict(row)
        for link in reversed(links):
            changes = link.get("changes")
            if not isinstance(changes, dict):
                raise _chain_error(table)
            for change in ("removed", "changed", "added"):
                section = changes.get(change)
                entries = section.get(table) if isinstance(section, dict) else None
                if not isinstance(entries, list):
                    raise _chain_error(table)
                for entry in entries:
                    if not isinstance(entry, dict) or any(column not in entry for column in keys):
                        raise _chain_error(table)
                    key = _pk_key(entry, keys, table)
                    if change == "removed" and key in keyed:
                        del keyed[key]
                    elif change == "changed" and key in keyed:
                        keyed[key] = dict(entry)
                    elif change == "added" and key not in keyed:
                        keyed[key] = dict(entry)
                    else:
                        raise _chain_error(table)
        merged[table] = list(keyed.values())
    return merged


def restore_backup(
    conn: sqlite3.Connection,
    path: Path,
    replace: bool = False,
    home: Optional[Path] = None,
    verify_signature: bool = True,
    passphrase: Optional[str] = None,
    report: Optional[Dict[str, Any]] = None,
) -> Dict[str, int]:
    return restore_payload(
        conn,
        load_backup(
            path,
            home=home,
            verify_signature=verify_signature,
            passphrase=passphrase,
            conn=conn,
        ),
        replace=replace,
        report=report,
    )


def restore_payload(
    conn: sqlite3.Connection,
    data: Dict[str, Any],
    replace: bool = False,
    report: Optional[Dict[str, Any]] = None,
) -> Dict[str, int]:
    if data.get("format") != FORMAT:
        raise BackupError("invalid backup payload")
    if int(data.get("schema_version", 0)) > migrations.LATEST_VERSION:
        raise BackupError("backup was created by a newer schema")
    tables = data.get("tables", {})
    if report is None:
        report = new_report()
    else:
        report.setdefault("deleted", {})
        report.setdefault("skipped", [])
    counts: Dict[str, int] = {}
    # A payload is one consistent state, and ``entities.merged_into`` points at
    # another row of the same payload: a merged pair whose source row comes
    # first would trip the immediate check. The whole restore runs in one
    # explicit transaction with the checks deferred to its COMMIT, so every
    # constraint is still enforced while the write order stops mattering (v29
    # merge log, #306). The deferral needs an open transaction to attach to --
    # Python's legacy autocommit would commit (and drop it) on the first PRAGMA
    # the row writers run -- hence the explicit BEGIN, the same shape
    # ``migrations.migrate`` uses for its DDL.
    foreign_keys = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
    previous_isolation = conn.isolation_level
    conn.isolation_level = None
    try:
        conn.execute("BEGIN")
        if foreign_keys:
            conn.execute("PRAGMA defer_foreign_keys = ON")
        statement = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
        for table in TABLES:
            rows = tables.get(table, [])
            if not isinstance(rows, list):
                raise BackupError("table {} is malformed".format(table))
            if table == "settings":
                rows = [row for row in rows if not _sensitive(str(row.get("key", "")))]
            if table == "mcp_servers":
                rows = [_restore_env(row) for row in rows]
            if table == "facts" and not replace:
                # The facts table is the one place where "already here" is not the
                # whole answer: a payload may carry a tombstone (``deleted_at``) for
                # a row this database still holds live, and a delete must not lose
                # to an older row (#289).
                counts[table] = _restore_facts(conn, rows, report)
            else:
                counts[table] = _insert_rows(conn, table, rows, statement, report)
        # A payload at or below the current schema may predate a column the live
        # table now has: ``_insert_rows`` keeps only the columns the payload carries
        # and a data migration will not re-run on a database that is already past
        # it, so ``entities.name_key`` (v24) would stay NULL after restoring a
        # pre-v24 payload and the write-time resolver could never match those rows.
        # The backfill keys any ``entities`` row that is still NULL -- the rows this
        # restore wrote and any an earlier restore left behind -- so it is idempotent.
        _backfill_entity_name_keys(conn)
        conn.execute("COMMIT")
    except BaseException:
        conn.rollback()
        raise
    finally:
        # A malformed row must not leave the connection in autocommit with a
        # transaction still open (#306 review).
        conn.isolation_level = previous_isolation
    obs.audit(conn, "backup.restored", actor="user", target=data.get("created_at"), detail=counts)
    return counts


def verify_backup(
    path: Path,
    home: Optional[Path] = None,
    passphrase: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    data = load_backup(path, home=home, passphrase=passphrase, conn=conn)
    return {
        "format": data["format"],
        "schema_version": data["schema_version"],
        "created_at": data["created_at"],
        "counts": data.get("counts", {}),
        "encrypted": passphrase is not None,
    }


def drill_backup(
    path: Path,
    home: Optional[Path] = None,
    passphrase: Optional[str] = None,
    verify_signature: bool = True,
    now: Optional[datetime] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Dict[str, Any]:
    """Restore a backup into an isolated temporary home and verify it (#115).

    The live home and database are never written: ``home`` is only used for the
    existing signature check. Any failure closes the temporary connection and
    removes the temporary directory before it is raised.
    """
    started = time.monotonic()
    path = Path(path)
    data = load_backup(
        path, home=home, passphrase=passphrase, verify_signature=verify_signature, conn=conn
    )
    try:
        created_at = _utc_timestamp(data.get("created_at"))
    except ValueError as exc:
        raise BackupError("drill failed: malformed created_at: {}".format(exc))
    if now is None:
        current = datetime.now(timezone.utc)
    else:
        current = now
        if current.tzinfo is None or current.utcoffset() != timedelta(0):
            raise BackupError("drill failed: now must be timezone-aware UTC")
    counts = data.get("counts")
    if not isinstance(counts, dict):
        raise BackupError("drill failed: payload counts are missing")
    expected: Dict[str, int] = {}
    for table in TABLES:
        value = counts.get(table, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise BackupError("drill failed: malformed count for table {}".format(table))
        expected[table] = value
    workspace = Path(tempfile.mkdtemp(prefix="daythread-drill-"))
    conn = None
    try:
        try:
            from .db import connect, init_db

            conn = connect(workspace / "daythread.db")
            init_db(conn)
            # ``replace=True`` so rows the fresh init_db seeded (the device id
            # setting and the migration audit trail) are overwritten instead of
            # silently ignored: the drill must prove every payload row lands.
            restored = restore_payload(conn, data, replace=True)
            integrity = [
                row[0] for row in conn.execute("PRAGMA integrity_check").fetchall()
            ]
            if integrity != ["ok"]:
                raise BackupError(
                    "drill failed: integrity check: {}".format(
                        "; ".join(str(item) for item in integrity)
                    )
                )
            violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                tables = sorted({str(row[0]) for row in violations})
                raise BackupError(
                    "drill failed: foreign_key_check: {} violation(s) in {}".format(
                        len(violations), ", ".join(tables)
                    )
                )
            smoke: Dict[str, int] = {}
            for table in ("facts", "tasks"):
                smoke[table] = conn.execute(
                    "SELECT COUNT(*) FROM {}".format(table)
                ).fetchone()[0]
        except BackupError as exc:
            if str(exc).startswith("drill failed: "):
                raise
            raise BackupError("drill failed: restore: {}".format(exc)) from exc
        except (sqlite3.Error, ValueError, TypeError, KeyError) as exc:
            raise BackupError("drill failed: restore: {}".format(exc)) from exc
        for table in TABLES:
            got = restored.get(table, 0)
            if got != expected[table]:
                raise BackupError(
                    "drill failed: count mismatch for table {}: restored {}, expected {}".format(
                        table, got, expected[table]
                    )
                )
            if table in smoke and smoke[table] != expected[table]:
                raise BackupError(
                    "drill failed: smoke query {}: found {}, expected {}".format(
                        table, smoke[table], expected[table]
                    )
                )
        rpo = max(0.0, (current - created_at).total_seconds())
        return {
            "ok": True,
            "path": str(path),
            "created_at": data.get("created_at"),
            "schema_version": data.get("schema_version"),
            "tables": {table: restored.get(table, 0) for table in TABLES},
            "facts": smoke["facts"],
            "integrity": "ok",
            "foreign_key_violations": 0,
            "rpo_seconds": round(rpo, 3),
            "rto_seconds": round(time.monotonic() - started, 3),
        }
    finally:
        if conn is not None:
            conn.close()
        shutil.rmtree(workspace, ignore_errors=True)


def _table_shape(conn: sqlite3.Connection, table: str) -> tuple:
    """The columns a payload row may carry and the primary-key columns in order."""
    info = list(conn.execute("PRAGMA table_info({})".format(table)))
    available = {row["name"] for row in info}
    primary = [
        row["name"] for row in sorted(info, key=lambda row: row["pk"]) if row["pk"]
    ]
    return available, primary


def _utc_timestamp(value: Any) -> datetime:
    """Parse an ordering timestamp, accepting only an aware UTC ISO-8601 value.

    ``utc_now()`` writes ``datetime.now(timezone.utc).replace(microsecond=0).isoformat()``,
    so a canonical value is aware and ends ``+00:00``. A v1 payload is untrusted
    input: anything that does not parse back to an aware UTC datetime is refused
    here, because an unvalidated string orders by its first character -- ``zzz``
    sorts after every canonical stamp and ``!`` before every one, so either
    direction can make a bogus tombstone win or lose by accident.
    """
    if not isinstance(value, str):
        raise ValueError("timestamp is not a string")
    if value.endswith("Z"):
        # ``datetime.fromisoformat`` only learned ``Z`` in 3.11; normalise it so
        # the 3.9-3.12 matrix parses the same shapes.
        value = value[:-1] + "+00:00"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("timestamp is not timezone-aware UTC")
    return parsed


def _skip(
    report: Dict[str, Any],
    table: str,
    row: Dict[str, Any],
    primary: List[str],
    reason: str,
) -> None:
    """Name a row the restore did not write, and say why, in typed form."""
    entry: Dict[str, Any] = {"table": table, "reason": reason}
    if len(primary) == 1:
        entry["id"] = row.get(primary[0])
    else:
        entry["key"] = [row.get(column) for column in primary]
    report["skipped"].append(entry)


def _insert_rows(
    conn: sqlite3.Connection,
    table: str,
    rows: List[Dict[str, Any]],
    statement: str,
    report: Optional[Dict[str, Any]] = None,
) -> int:
    if not rows:
        return 0
    available, primary = _table_shape(conn, table)
    inserted = 0
    for row in rows:
        if not isinstance(row, dict):
            raise BackupError("row in {} is not an object".format(table))
        columns = [column for column in row if column in available]
        if not columns:
            continue
        placeholders = ", ".join("?" for _ in columns)
        sql = "{} INTO {} ({}) VALUES ({})".format(
            statement,
            table,
            ", ".join(columns),
            placeholders,
        )
        cursor = conn.execute(sql, [row[column] for column in columns])
        if cursor.rowcount:
            inserted += 1
        elif report is not None and primary:
            # ``INSERT OR IGNORE`` dropped the row: a row with this key is here.
            _skip(report, table, row, primary, SKIP_EXISTS)
    return inserted


def _update_row(
    conn: sqlite3.Connection,
    table: str,
    row: Dict[str, Any],
    available: Any,
) -> None:
    columns = [column for column in row if column in available and column != "id"]
    if not columns:
        return
    conn.execute(
        "UPDATE {} SET {} WHERE id = ?".format(
            table, ", ".join("{} = ?".format(column) for column in columns)
        ),
        [row[column] for column in columns] + [row["id"]],
    )


def _restore_facts(
    conn: sqlite3.Connection,
    rows: List[Dict[str, Any]],
    report: Dict[str, Any],
) -> int:
    """Apply facts rows, letting a strictly newer tombstone delete a live row.

    ``updated_at`` is the only ordering this path has (``db.SCHEMA`` carries no
    version column and the bundle format has none). The payload is untrusted
    input, so both timestamps are parsed with ``_utc_timestamp`` before they are
    compared; a value that is not aware UTC ISO-8601 is refused, not ordered by
    its string form. The rules, in the order they are tried:

    * an incoming live row goes through ``INSERT OR IGNORE`` as before (the
      general live-row policy is out of this card's scope);
    * an incoming tombstone whose ``updated_at`` or ``deleted_at`` does not
      parse as an aware UTC timestamp is refused with ``malformed`` before any
      write, so a corrupt bundle cannot delete or corrupt a live row;
    * an incoming tombstone for a row this database does not hold is inserted,
      so a fresh home keeps the delete (the control in #289);
    * a tombstone strictly newer than the live row is applied over the live row
      and counted as a written row plus one ``deleted`` entry;
    * an identical tombstone is already the state the payload asks for, so it is
      a no-op -- not a skip, not a second delete, so re-importing a bundle is
      idempotent;
    * anything else (older, or an equal timestamp over a live row) is refused
      with a typed reason: ``stale`` or ``not-newer``; a target row whose own
      ``updated_at`` does not parse is refused as ``malformed`` rather than
      compared as a string.

    The v1 payload carries no evidence rows (``evidence`` and ``fact_evidence``
    are not in ``TABLES``), so a tombstone's snippet redaction is already local
    to the source and there is no target snippet for this path to blank.
    """
    available, primary = _table_shape(conn, "facts")
    written = 0
    for row in rows:
        if not isinstance(row, dict):
            raise BackupError("row in facts is not an object")
        if row.get("deleted_at") is None:
            written += _insert_rows(conn, "facts", [row], "INSERT OR IGNORE", report)
            continue
        try:
            incoming = _utc_timestamp(row.get("updated_at"))
            _utc_timestamp(row.get("deleted_at"))
        except ValueError:
            # Validate the tombstone before the row lookup: an unparseable stamp
            # must not be written even into a fresh home, and it decides whether
            # a live row may be destroyed.
            _skip(report, "facts", row, primary, SKIP_MALFORMED)
            continue
        existing = conn.execute(
            "SELECT updated_at, deleted_at FROM facts WHERE id = ?", (row.get("id"),)
        ).fetchone()
        if existing is None:
            written += _insert_rows(conn, "facts", [row], "INSERT OR IGNORE", report)
            continue
        try:
            current = _utc_timestamp(existing["updated_at"])
        except ValueError:
            _skip(report, "facts", row, primary, SKIP_MALFORMED)
            continue
        if incoming > current:
            _update_row(conn, "facts", row, available)
            written += 1
            report["deleted"]["facts"] = report["deleted"].get("facts", 0) + 1
        elif incoming == current and existing["deleted_at"] is not None:
            continue
        elif incoming == current:
            _skip(report, "facts", row, primary, SKIP_NOT_NEWER)
        else:
            _skip(report, "facts", row, primary, SKIP_STALE)
    return written


def _backfill_entity_name_keys(conn: sqlite3.Connection) -> None:
    """Give restored ``entities`` rows the normalized key v24 introduced.

    The key is computed the way the migration computes it (``normalize_alias`` on
    the canonical name, with the same fallback for a name made only of invisible
    characters), so a restored pre-v24 payload resolves exactly like an upgraded
    database. Rows that already carry a key are left alone: a writer that set one
    knows better than this backfill does.
    """
    from . import entities

    columns = {row["name"] for row in conn.execute("PRAGMA table_info(entities)")}
    if "name_key" not in columns:
        return
    rows = conn.execute(
        "SELECT id, canonical_name FROM entities WHERE name_key IS NULL"
    ).fetchall()
    for row in rows:
        try:
            key = entities.normalize_alias(row["canonical_name"])
        except ValueError:
            key = str(row["canonical_name"]).casefold()
        conn.execute("UPDATE entities SET name_key = ? WHERE id = ?", (key, row["id"]))


def verify_backup_chunks(conn: sqlite3.Connection, home: Path) -> Dict[str, Any]:
    """Read-only check of every chunk referenced by a complete backup run."""
    chunks_root = Path(home) / "backups" / "chunks"
    runs = conn.execute("SELECT COUNT(*) FROM backup_runs WHERE status = 'complete'").fetchone()[0]
    rows = conn.execute(
        "SELECT bc.hash, bc.size, bc.run_id FROM backup_chunks bc "
        "JOIN backup_runs br ON br.id = bc.run_id WHERE br.status = 'complete'"
    ).fetchall()
    grouped: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        grouped.setdefault(row["hash"], {"size": row["size"], "runs": set()})["runs"].add(row["run_id"])
    missing: List[Dict[str, Any]] = []
    corrupt: List[Dict[str, Any]] = []
    for hash_value in sorted(grouped):
        group = grouped[hash_value]
        run_ids = sorted(group["runs"])
        path = chunks_root / hash_value[:2] / hash_value
        if not path.exists():
            missing.append({"hash": hash_value, "size": group["size"], "runs": run_ids})
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            corrupt.append({"hash": hash_value, "expected_size": group["size"],
                            "actual_size": None, "runs": run_ids})
            continue
        if len(raw) != group["size"] or sha256(raw).hexdigest() != hash_value:
            corrupt.append({"hash": hash_value, "expected_size": group["size"],
                            "actual_size": len(raw), "runs": run_ids})
    return {"ok": not missing and not corrupt, "runs": runs, "checked": len(grouped),
            "missing": missing, "corrupt": corrupt}


def prune_backup_runs(
    conn: sqlite3.Connection, home: Path, keep: int = 1
) -> Dict[str, Any]:
    """Prune older complete runs and unlink only chunks no run references."""
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 0:
        raise BackupError("keep must be a non-negative integer")
    home = Path(home)
    with _chunk_lock(home):
        complete = conn.execute(
            "SELECT id, manifest_path FROM backup_runs WHERE status = 'complete' "
            "ORDER BY created_at DESC, id DESC"
        ).fetchall()
        kept_rows, doomed_rows = complete[:keep], complete[keep:]
        if not doomed_rows:
            return {"runs_pruned": [], "runs_kept": [], "chunks_removed": [], "chunks_kept": [],
                    "bytes_freed": 0, "manifests_removed": [], "errors": []}
        doomed_ids = sorted(row["id"] for row in doomed_rows)
        kept_ids = sorted(row["id"] for row in kept_rows)
        released: Dict[str, int] = {}
        manifests = sorted(row["manifest_path"] for row in doomed_rows)
        pruned_at = utc_now()
        previous = conn.isolation_level
        conn.isolation_level = None
        begun = False
        try:
            conn.execute("BEGIN")
            begun = True
            for row in doomed_rows:
                memberships = conn.execute(
                    "SELECT hash, size FROM backup_chunks WHERE run_id = ?", (row["id"],)
                ).fetchall()
                for chunk in memberships:
                    released[chunk["hash"]] = chunk["size"]
                conn.execute("DELETE FROM backup_chunks WHERE run_id = ?", (row["id"],))
                conn.execute(
                    "UPDATE backup_runs SET status = 'pruned', pruned_at = ? WHERE id = ?",
                    (pruned_at, row["id"]),
                )
                obs.audit(conn, "backup.pruned", actor="user", target=row["id"],
                          detail={"chunks_released": len(memberships)}, commit=False)
            conn.execute("COMMIT")
        except BaseException:
            if begun and conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.isolation_level = previous
        remaining = {row["hash"] for row in conn.execute("SELECT DISTINCT hash FROM backup_chunks")}
        errors: List[str] = []
        chunks_removed: List[str] = []
        chunks_kept: List[str] = []
        bytes_freed = 0
        for hash_value in sorted(released):
            if hash_value in remaining:
                chunks_kept.append(hash_value)
                continue
            path = home / "backups" / "chunks" / hash_value[:2] / hash_value
            try:
                path.unlink()
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(str(exc))
                continue
            chunks_removed.append(hash_value)
            bytes_freed += released[hash_value]
            try:
                path.parent.rmdir()
            except OSError:
                pass
        manifests_removed: List[str] = []
        for raw_path in manifests:
            try:
                Path(raw_path).unlink()
            except FileNotFoundError:
                continue
            except OSError as exc:
                errors.append(str(exc))
                continue
            manifests_removed.append(raw_path)
        return {"runs_pruned": doomed_ids, "runs_kept": kept_ids,
                "chunks_removed": chunks_removed, "chunks_kept": chunks_kept,
                "bytes_freed": bytes_freed, "manifests_removed": manifests_removed, "errors": errors}


def _checksum(data: Dict[str, Any]) -> str:
    return sha256(canonical(data).encode("utf-8")).hexdigest()


def _signature(
    data: Dict[str, Any], home: Path, conn: Optional[sqlite3.Connection] = None
) -> str:
    key = crypto.load_or_create_master_key(Path(home), conn)
    return hmac.new(
        key, canonical(data).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _sensitive(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in SENSITIVE_SETTING_MARKERS)


def _redact_env(raw: str) -> str:
    try:
        env = json.loads(raw)
    except (TypeError, ValueError):
        return "{}"
    redacted = {}
    for key, value in env.items():
        if isinstance(value, str) and (
            value.startswith("env:") or value.startswith("secret:")
        ):
            redacted[key] = value
        else:
            redacted[key] = "[REDACTED]"
    return canonical(redacted)


def _restore_env(row: Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    try:
        env = json.loads(item.get("env", "{}"))
    except (TypeError, ValueError):
        env = {}
    item["env"] = canonical(
        {key: value for key, value in env.items() if value != "[REDACTED]"}
    )
    return item

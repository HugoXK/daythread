"""Encrypted, chunked, resumable blob sync for attachments (#80, S04).

The local store keeps ciphertext chunks under ``home/blobs/chunks/<sha256>``.
A blob is content addressed by ``HMAC(master_key, plaintext)`` so two devices
sharing the sync key derive the same id without revealing anything to the
relay. Each chunk is encrypted with AES-256-GCM under a per-blob key derived
from the master key and the blob id; the chunk hash is the sha256 of the
*ciphertext*, so the relay never sees plaintext, plaintext hashes, or a file
name. The manifest (path, size, chunk hashes) is stored locally and travels as
a ``blobs`` sync op inside the passphrase-encrypted delta bundle.

Failure handling is explicit: a chunk hash mismatch discards the bytes and
refetches; a full local store raises :class:`BlobStoreFull` before the manifest
row is written; a full relay raises a typed provider error; a same-path
different-content add keeps both blobs and records a ``sync_conflicts`` row.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import sqlite3
import urllib.error
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional
from urllib.parse import quote, urlsplit
from uuid import uuid4

from . import controls, crypto, net, obs, relay, syncops
from .db import canonical, utc_now
from .errors import (
    BlobIntegrityError,
    BlobStoreFull,
    DaythreadError,
    NotFoundError,
    ProviderError,
    ValidationError,
)

FORMAT = "daythread.blob.v1"
DEFAULT_CHUNK_SIZE = 1024 * 1024
MIN_CHUNK_SIZE = 1024
MAX_CHUNK_SIZE = 8 * 1024 * 1024
MAX_MANIFEST_CHUNKS = 4096
MAX_PATH_LENGTH = 1024
MAX_FETCH_ATTEMPTS = 3


def normalize_path(value: Any) -> str:
    """Normalize a blob path and reject absolute paths and traversal."""
    if not isinstance(value, str) or not value:
        raise ValidationError("blob path is required")
    if len(value) > MAX_PATH_LENGTH:
        raise ValidationError("blob path is too long")
    if "\x00" in value or "\\" in value or any(ord(ch) < 32 for ch in value):
        raise ValidationError("blob path contains control characters")
    if value.startswith("/") or (len(value) > 1 and value[1] == ":"):
        raise ValidationError("blob path must be relative: {!r}".format(value))
    parts = [part for part in value.split("/") if part not in ("", ".")]
    if not parts:
        raise ValidationError("blob path is required")
    if any(part == ".." for part in parts):
        raise ValidationError("blob path traversal rejected: {!r}".format(value))
    return "/".join(parts)


def validate_chunk_size(chunk_size: Any) -> int:
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int):
        raise ValidationError("chunk_size must be an integer")
    if chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise ValidationError(
            "chunk_size must be between {} and {} bytes".format(
                MIN_CHUNK_SIZE, MAX_CHUNK_SIZE
            )
        )
    return chunk_size


def validate_manifest(manifest: Any) -> Dict[str, Any]:
    """Validate a manifest shape and its entry-count cap."""
    if not isinstance(manifest, dict):
        raise ValidationError("blob manifest must be an object")
    if manifest.get("format") != FORMAT:
        raise ValidationError("unsupported blob manifest format")
    chunks = manifest.get("chunks")
    if not isinstance(chunks, list):
        raise ValidationError("blob manifest has no chunk list")
    if len(chunks) > MAX_MANIFEST_CHUNKS:
        raise ValidationError(
            "blob manifest has more than {} entries".format(MAX_MANIFEST_CHUNKS)
        )
    size = manifest.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValidationError("blob manifest has an invalid size")
    normalize_path(manifest.get("path"))
    blob_id = manifest.get("blob_id")
    if not isinstance(blob_id, str) or not blob_id:
        raise ValidationError("blob manifest has no blob id")
    seen = set()
    for entry in chunks:
        if not isinstance(entry, dict):
            raise ValidationError("blob manifest chunk is not an object")
        idx = entry.get("idx")
        if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0:
            raise ValidationError("blob manifest chunk has an invalid index")
        if idx in seen:
            raise ValidationError("blob manifest has a duplicate chunk index")
        seen.add(idx)
        digest = entry.get("hash")
        if not isinstance(digest, str) or not _is_hash(digest):
            raise ValidationError("blob manifest chunk has an invalid hash")
        chunk_len = entry.get("size")
        if isinstance(chunk_len, bool) or not isinstance(chunk_len, int) or chunk_len < 1:
            raise ValidationError("blob manifest chunk has an invalid size")
    return manifest


def _is_hash(value: str) -> bool:
    return len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def _chunk_path(home: Path, digest: str) -> Path:
    return Path(home) / "blobs" / "chunks" / digest


def _blob_id(master_key: bytes, data: bytes, chunk_size: int) -> str:
    # chunk_size is part of the id so the same plaintext chunked two ways
    # cannot derive the same per-blob key/nonce for different chunk boundaries
    # (which would reuse an AES-GCM nonce under one key).
    label = (
        b"daythread.blob.id.v1:"
        + str(int(chunk_size)).encode("ascii")
        + b":"
        + data
    )
    return hmac.new(master_key, label, hashlib.sha256).hexdigest()


def _blob_key(master_key: bytes, blob_id: str) -> bytes:
    return hmac.new(
        master_key,
        b"daythread.blob.key.v1:" + blob_id.encode("ascii"),
        hashlib.sha256,
    ).digest()


def _chunk_nonce(master_key: bytes, blob_id: str, idx: int) -> bytes:
    # Deterministic per (blob, chunk): the key is unique to the blob, so a nonce
    # never repeats under one key, and identical files yield identical chunk
    # hashes across devices (dedupe) without a plaintext hash at the relay.
    label = "daythread.blob.nonce.v1:{}:{}".format(blob_id, idx).encode("ascii")
    return hmac.new(master_key, label, hashlib.sha256).digest()[:12]


def _aad(blob_id: str, idx: int) -> bytes:
    return "daythread.blob.v1:{}:{}".format(blob_id, idx).encode("ascii")


def _encrypt_chunk(master_key: bytes, blob_id: str, idx: int, plaintext: bytes) -> bytes:
    key = _blob_key(master_key, blob_id)
    nonce = _chunk_nonce(master_key, blob_id, idx)
    sealed = crypto.AESGCM(key).encrypt(nonce, plaintext, _aad(blob_id, idx))
    return nonce + sealed


def _decrypt_chunk(master_key: bytes, blob_id: str, idx: int, ciphertext: bytes) -> bytes:
    if len(ciphertext) < 12 + 16:
        raise BlobIntegrityError("blob chunk {} is truncated".format(idx))
    nonce = ciphertext[:12]
    sealed = ciphertext[12:]
    key = _blob_key(master_key, blob_id)
    try:
        return crypto.AESGCM(key).decrypt(nonce, sealed, _aad(blob_id, idx))
    except Exception:  # noqa: BLE001 - AEAD failure is an integrity failure
        raise BlobIntegrityError("blob chunk {} failed authentication".format(idx))


def _atomic_write(path: Path, data: bytes, what: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-" + uuid4().hex)
    try:
        tmp.write_bytes(data)
        tmp.replace(path)
    except OSError as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise BlobStoreFull(
                "{}: local blob store is full ({}); free disk space and retry".format(
                    what, exc.strerror or "no space left"
                )
            )
        raise


def _write_chunk(home: Path, digest: str, data: bytes) -> bool:
    path = _chunk_path(home, digest)
    if path.exists():
        try:
            if path.stat().st_size == len(data):
                return False
        except OSError:
            pass
    _atomic_write(path, data, "chunk {}".format(digest[:12]))
    return True


def _manifest_rows(conn: sqlite3.Connection, blob_id: Optional[str] = None) -> List[sqlite3.Row]:
    sql = "SELECT * FROM blobs WHERE deleted_at IS NULL"
    params: Iterable[Any] = ()
    if blob_id is not None:
        sql += " AND id = ?"
        params = (blob_id,)
    return conn.execute(sql + " ORDER BY created_at, id", params).fetchall()


def _load_manifest(row: sqlite3.Row) -> Dict[str, Any]:
    try:
        manifest = json.loads(row["manifest_json"])
    except (TypeError, ValueError) as exc:
        raise BlobIntegrityError("blob manifest is not valid JSON: {}".format(exc))
    validate_manifest(manifest)
    if manifest["blob_id"] != row["id"]:
        raise BlobIntegrityError("blob manifest names another blob id")
    return manifest


def _sync_chunk_rows(conn: sqlite3.Connection, blob_id: str, manifest: Mapping[str, Any]) -> None:
    for entry in manifest["chunks"]:
        conn.execute(
            """
            INSERT OR IGNORE INTO blob_chunks(blob_id, idx, hash, size, uploaded_at)
            VALUES (?, ?, ?, ?, NULL)
            """,
            (blob_id, int(entry["idx"]), str(entry["hash"]), int(entry["size"])),
        )


def _record_path_conflict(
    conn: sqlite3.Connection,
    *,
    path: str,
    kept_blob_id: str,
    new_blob_id: str,
) -> None:
    payload = canonical(
        {"path": path, "kept_blob_id": kept_blob_id, "new_blob_id": new_blob_id}
    )
    conn.execute(
        """
        INSERT INTO sync_conflicts(
            id, entity_table, entity_id, op_id, device_id, base_version,
            local_version, remote_version, payload_json, payload_hash, reason,
            created_at, resolved_at
        ) VALUES (?, 'blobs', ?, ?, ?, 0, ?, ?, ?, ?, 'path_conflict', ?, NULL)
        """,
        (
            uuid4().hex,
            new_blob_id,
            uuid4().hex,
            syncops.device_id(conn),
            syncops.latest_version(conn, "blobs", kept_blob_id),
            syncops.latest_version(conn, "blobs", new_blob_id),
            payload,
            hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            utc_now(),
        ),
    )
    obs.incr(conn, "blobs.conflicts", 1)


def add_bytes(
    conn: sqlite3.Connection,
    home: Path,
    path: str,
    data: bytes,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, Any]:
    """Chunk, encrypt, and store ``data`` under the normalized relative ``path``."""
    crypto.ensure_crypto()
    home = Path(home)
    normalized = normalize_path(path)
    size = validate_chunk_size(chunk_size)
    if not isinstance(data, (bytes, bytearray)):
        raise ValidationError("blob content must be bytes")
    payload = bytes(data)
    if len(payload) > MAX_MANIFEST_CHUNKS * MAX_CHUNK_SIZE:
        raise ValidationError("blob is larger than the manifest entry cap allows")
    master_key = crypto.load_master_key_material(home, conn)
    blob_id = _blob_id(master_key, payload, size)
    existing = conn.execute("SELECT * FROM blobs WHERE id = ?", (blob_id,)).fetchone()
    if existing is not None and existing["deleted_at"] is None:
        manifest = _load_manifest(existing)
        _sync_chunk_rows(conn, blob_id, manifest)
        conn.commit()
        return manifest
    if not payload and size:
        pieces: List[bytes] = []
    else:
        pieces = [
            payload[offset : offset + size]
            for offset in range(0, len(payload), size)
        ] or [b""]
    if len(pieces) > MAX_MANIFEST_CHUNKS:
        raise ValidationError(
            "blob needs more than {} chunks; raise chunk_size".format(
                MAX_MANIFEST_CHUNKS
            )
        )
    entries: List[Dict[str, Any]] = []
    for idx, piece in enumerate(pieces):
        ciphertext = _encrypt_chunk(master_key, blob_id, idx, piece)
        digest = hashlib.sha256(ciphertext).hexdigest()
        _write_chunk(home, digest, ciphertext)
        entries.append(
            {"idx": idx, "hash": digest, "size": len(ciphertext), "plaintext_size": len(piece)}
        )
    manifest = {
        "format": FORMAT,
        "blob_id": blob_id,
        "path": normalized,
        "size": len(payload),
        "chunk_size": size,
        "chunks": entries,
    }
    validate_manifest(manifest)
    manifest_json = canonical(manifest)
    now = utc_now()
    other = conn.execute(
        "SELECT id FROM blobs WHERE path = ? AND deleted_at IS NULL AND id != ? "
        "ORDER BY created_at, id LIMIT 1",
        (normalized, blob_id),
    ).fetchone()
    with conn:
        if existing is not None:
            conn.execute(
                """
                UPDATE blobs SET path = ?, size = ?, chunk_size = ?,
                    manifest_json = ?, updated_at = ?, deleted_at = NULL
                WHERE id = ?
                """,
                (normalized, len(payload), size, manifest_json, now, blob_id),
            )
        else:
            conn.execute(
                """
                INSERT INTO blobs(
                    id, path, size, chunk_size, manifest_json,
                    created_at, updated_at, deleted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (blob_id, normalized, len(payload), size, manifest_json, now, now),
            )
        conn.execute("DELETE FROM blob_chunks WHERE blob_id = ?", (blob_id,))
        _sync_chunk_rows(conn, blob_id, manifest)
        if other is not None and other["id"] != blob_id:
            _record_path_conflict(
                conn,
                path=normalized,
                kept_blob_id=str(other["id"]),
                new_blob_id=blob_id,
            )
        syncops.record_row(conn, "blobs", blob_id, "add")
    obs.incr(conn, "blobs.bytes", len(payload))
    obs.incr(conn, "blobs.chunks", len(entries))
    return manifest


def add_file(
    conn: sqlite3.Connection,
    home: Path,
    path: str,
    source: Path,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, Any]:
    try:
        data = Path(source).read_bytes()
    except OSError as exc:
        raise ValidationError("cannot read blob source: {}".format(exc))
    return add_bytes(conn, home, path, data, chunk_size=chunk_size)


def restore(
    conn: sqlite3.Connection,
    home: Path,
    blob_id: str,
    *,
    target: Optional[str] = None,
    root: Optional[Path] = None,
) -> Path:
    """Decrypt a blob and write it under the local blob store.

    The destination is always inside ``root`` (default ``home/blobs/files``);
    ``target`` is normalized and traversal is rejected. If a different file is
    already there, both are kept: the new bytes land beside it with a
    ``.conflict-<blob prefix>`` suffix rather than overwriting.
    """
    crypto.ensure_crypto()
    home = Path(home)
    row = conn.execute(
        "SELECT * FROM blobs WHERE id = ? AND deleted_at IS NULL", (blob_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("blob not found: {}".format(blob_id))
    manifest = _load_manifest(row)
    relative = normalize_path(target if target is not None else manifest["path"])
    base = Path(root) if root is not None else home / "blobs" / "files"
    base.mkdir(parents=True, exist_ok=True)
    base_resolved = base.resolve()
    dest = base / relative
    if not dest.resolve().is_relative_to(base_resolved):
        raise ValidationError("blob restore path escapes the blob root")
    master_key = crypto.load_master_key_material(home, conn)
    plaintext = _decrypt_manifest(conn, home, manifest, master_key)
    if not hmac.compare_digest(
        _blob_id(master_key, plaintext, int(manifest["chunk_size"])),
        manifest["blob_id"],
    ):
        raise BlobIntegrityError("restored blob content does not match its blob id")
    if dest.exists():
        try:
            same = dest.read_bytes() == plaintext
        except OSError:
            same = False
        if not same:
            dest = dest.with_name(
                "{}.conflict-{}".format(dest.name, manifest["blob_id"][:8])
            )
    _atomic_write(dest, plaintext, "blob {}".format(manifest["blob_id"][:12]))
    return dest


def _decrypt_manifest(
    conn: sqlite3.Connection,
    home: Path,
    manifest: Mapping[str, Any],
    master_key: bytes,
) -> bytes:
    blob_id = str(manifest["blob_id"])
    parts: List[bytes] = []
    for entry in manifest["chunks"]:
        digest = str(entry["hash"])
        path = _chunk_path(home, digest)
        try:
            ciphertext = path.read_bytes()
        except OSError:
            raise BlobIntegrityError(
                "blob chunk {} is missing from the local store; pull the blob first".format(
                    entry["idx"]
                )
            )
        if len(ciphertext) != int(entry["size"]) or hashlib.sha256(
            ciphertext
        ).hexdigest() != digest:
            raise BlobIntegrityError(
                "blob chunk {} in the local store failed its hash check".format(
                    entry["idx"]
                )
            )
        parts.append(
            _decrypt_chunk(master_key, blob_id, int(entry["idx"]), ciphertext)
        )
    plaintext = b"".join(parts)
    if len(plaintext) != int(manifest["size"]):
        raise BlobIntegrityError("blob size does not match its manifest")
    return plaintext


def delete(conn: sqlite3.Connection, home: Path, blob_id: str) -> Dict[str, Any]:
    """Soft-delete a blob (tombstone), leaving chunks for retention GC."""
    row = conn.execute(
        "SELECT * FROM blobs WHERE id = ? AND deleted_at IS NULL", (blob_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("blob not found: {}".format(blob_id))
    now = utc_now()
    with conn:
        conn.execute(
            "UPDATE blobs SET deleted_at = ?, updated_at = ? WHERE id = ?",
            (now, now, blob_id),
        )
        syncops.record_tombstone(conn, "blobs", blob_id)
    obs.audit(
        conn,
        "blob.deleted",
        actor="user",
        target=blob_id,
        detail={"bytes": int(row["size"])},
    )
    return {"blob_id": blob_id, "deleted_at": now}


def gc(
    conn: sqlite3.Connection,
    home: Path,
    *,
    retention_days: int = 30,
    now: Optional[str] = None,
) -> Dict[str, int]:
    """Drop tombstones past retention and unreferenced local chunks."""
    if retention_days < 0:
        raise ValidationError("retention_days must be non-negative")
    current = now or utc_now()
    cutoff = (
        datetime.fromisoformat(current.replace("Z", "+00:00"))
        - timedelta(days=retention_days)
    ).isoformat()
    home = Path(home)
    expired = conn.execute(
        "SELECT id, deleted_at FROM blobs WHERE deleted_at IS NOT NULL AND deleted_at <= ?",
        (cutoff,),
    ).fetchall()
    deleted_ids = [str(row["id"]) for row in expired]
    with conn:
        for blob_id in deleted_ids:
            conn.execute("DELETE FROM blob_chunks WHERE blob_id = ?", (blob_id,))
            conn.execute("DELETE FROM blobs WHERE id = ?", (blob_id,))
    referenced = {
        str(row["hash"])
        for row in conn.execute("SELECT DISTINCT hash FROM blob_chunks")
    }
    chunks_dir = home / "blobs" / "chunks"
    removed_chunks = 0
    removed_bytes = 0
    if chunks_dir.is_dir():
        for path in chunks_dir.iterdir():
            if not path.is_file() or path.name in referenced:
                continue
            try:
                size = path.stat().st_size
                path.unlink()
            except OSError:
                continue
            removed_chunks += 1
            removed_bytes += int(size)
    if deleted_ids:
        obs.incr(conn, "blobs.gc", len(deleted_ids))
        for blob_id in deleted_ids:
            obs.audit(
                conn,
                "blob.deleted",
                actor="user",
                target=blob_id,
                detail={"reason": "gc", "retention_days": retention_days},
            )
    return {
        "blobs_deleted": len(deleted_ids),
        "chunks_deleted": removed_chunks,
        "bytes_freed": removed_bytes,
    }


def status(conn: sqlite3.Connection, home: Optional[Path] = None) -> Dict[str, Any]:
    rows = _manifest_rows(conn)
    chunks = 0
    uploaded = 0
    local_present = 0
    total_bytes = 0
    for row in rows:
        manifest = _load_manifest(row)
        _sync_chunk_rows(conn, row["id"], manifest)
        total_bytes += int(row["size"])
        for entry in manifest["chunks"]:
            chunks += 1
            if home is not None and _chunk_path(Path(home), str(entry["hash"])).is_file():
                local_present += 1
    uploaded = int(
        conn.execute(
            "SELECT COUNT(*) FROM blob_chunks WHERE uploaded_at IS NOT NULL"
        ).fetchone()[0]
    )
    tombstones = int(
        conn.execute(
            "SELECT COUNT(*) FROM blobs WHERE deleted_at IS NOT NULL"
        ).fetchone()[0]
    )
    conflicts = int(
        conn.execute(
            "SELECT COUNT(*) FROM sync_conflicts "
            "WHERE entity_table = 'blobs' AND reason = 'path_conflict' "
            "AND resolved_at IS NULL"
        ).fetchone()[0]
    )
    return {
        "blobs": len(rows),
        "bytes": total_bytes,
        "chunks": chunks,
        "local_chunks": local_present,
        "uploaded_chunks": uploaded,
        "tombstones": tombstones,
        "conflicts": conflicts,
    }


def _chunk_request(
    method: str,
    url: str,
    token: str,
    body: Optional[bytes] = None,
    *,
    allow_missing: bool = False,
    headers: Optional[Dict[str, str]] = None,
) -> Any:
    if not token:
        raise ValidationError("relay token is required")
    request_headers = {
        "Authorization": "Bearer {}".format(token),
        "Accept": "application/json",
        **(headers or {}),
    }
    if body is not None:
        request_headers["Content-Type"] = "application/octet-stream"
    request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
    try:
        response = net.fetch(request, timeout=30)
        raw = response.read() if hasattr(response, "read") else response
        if body is None and method == "GET" and isinstance(raw, (bytes, bytearray)):
            return bytes(raw)
        if isinstance(raw, (bytes, bytearray)):
            try:
                return json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return bytes(raw)
        return raw
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        if allow_missing and exc.code == 404:
            return None
        if exc.code == 507 or (exc.code == 429 and "budget_exceeded" in detail):
            raise ProviderError("relay blob quota exceeded: {}".format(detail))
        if exc.code in (401, 403):
            raise ProviderError("relay refused blob access ({}): {}".format(exc.code, detail))
        raise ProviderError("relay HTTP {}: {}".format(exc.code, detail))
    except DaythreadError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise DaythreadError("relay request failed: {}".format(exc))


def _chunk_url(relay_url: str, digest: str) -> str:
    return "{}/v1/blobs/chunks/{}".format(
        relay_url.rstrip("/"), quote(digest, safe="")
    )


def _relay_has_chunk(relay_url: str, digest: str, token: str) -> bool:
    api = _chunk_request("HEAD", _chunk_url(relay_url, digest), token, allow_missing=True)
    # HEAD has no body; the relay answers 200 or 404 (None when allow_missing).
    if api is None:
        return False
    return True


def push(
    conn: sqlite3.Connection,
    home: Path,
    relay_url: str,
    relay_token: str,
    *,
    blob_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Upload missing ciphertext chunks; chunks already on the relay are kept.

    Progress is committed per chunk, so an interrupted push resumes from the
    manifest without re-uploading a chunk the relay already has. ``uploaded_at``
    records relay presence: chunks uploaded by this device or found already
    present are marked and not sent again.
    """
    controls.refuse_if_safe_mode(conn, "sync push")
    controls.refuse_if_frozen(conn, "sync", "sync push")
    home = Path(home)
    rows = _manifest_rows(conn, blob_id)
    if blob_id is not None and not rows:
        raise NotFoundError("blob not found: {}".format(blob_id))
    # Chunk PUTs carry a signed request (#81); the identity is checked even
    # when every chunk is already on the relay so a device without a key gets
    # a clear refusal before any network call.
    from . import identity

    signer, seed = identity.local_signing_key(conn, home)
    uploaded = 0
    skipped = 0
    total_bytes = 0
    details: List[Dict[str, Any]] = []
    for row in rows:
        manifest = _load_manifest(row)
        _sync_chunk_rows(conn, row["id"], manifest)
        conn.commit()
        uploaded_here = 0
        skipped_here = 0
        for entry in manifest["chunks"]:
            digest = str(entry["hash"])
            idx = int(entry["idx"])
            mark = conn.execute(
                "SELECT uploaded_at FROM blob_chunks WHERE blob_id = ? AND idx = ?",
                (row["id"], idx),
            ).fetchone()
            if mark is not None and mark["uploaded_at"] is not None:
                skipped += 1
                skipped_here += 1
                continue
            chunk_file = _chunk_path(home, digest)
            try:
                ciphertext = chunk_file.read_bytes()
            except OSError:
                raise BlobIntegrityError(
                    "blob chunk {} is missing from the local store; pull the blob first".format(
                        digest[:12]
                    )
                )
            if hashlib.sha256(ciphertext).hexdigest() != digest:
                raise BlobIntegrityError(
                    "local blob chunk {} failed its hash check".format(digest[:12])
                )
            with net.bind(conn):
                already = _relay_has_chunk(relay_url, digest, relay_token)
            if already:
                conn.execute(
                    "UPDATE blob_chunks SET uploaded_at = ? WHERE blob_id = ? AND idx = ?",
                    (utc_now(), row["id"], idx),
                )
                conn.commit()
                obs.incr(conn, "blobs.upload_retries", 1)
                skipped += 1
                skipped_here += 1
                continue
            chunk_url = _chunk_url(relay_url, digest)
            signed = relay.sign_relay_request(
                seed, signer, "PUT", urlsplit(chunk_url).path, ciphertext
            )
            with net.bind(conn):
                _chunk_request(
                    "PUT",
                    chunk_url,
                    relay_token,
                    ciphertext,
                    headers=signed,
                )
            conn.execute(
                "UPDATE blob_chunks SET uploaded_at = ? WHERE blob_id = ? AND idx = ?",
                (utc_now(), row["id"], idx),
            )
            conn.commit()
            uploaded += 1
            uploaded_here += 1
            total_bytes += len(ciphertext)
            obs.incr(conn, "blobs.bytes", len(ciphertext))
        details.append(
            {
                "blob_id": row["id"],
                "chunks": len(manifest["chunks"]),
                "uploaded": uploaded_here,
                "skipped": skipped_here,
                "bytes": int(row["size"]),
            }
        )
        obs.audit(
            conn,
            "blob.pushed",
            actor="user",
            target=row["id"],
            detail={
                "chunks": len(manifest["chunks"]),
                "uploaded": uploaded_here,
                "skipped": skipped_here,
                "bytes": int(row["size"]),
            },
        )
    return {
        "blobs": details,
        "uploaded": uploaded,
        "skipped": skipped,
        "bytes": total_bytes,
    }


def _fetch_chunk(relay_url: str, digest: str, token: str) -> Optional[bytes]:
    return _chunk_request(
        "GET", _chunk_url(relay_url, digest), token, allow_missing=True
    )


def pull(
    conn: sqlite3.Connection,
    home: Path,
    relay_url: str,
    relay_token: str,
    *,
    blob_id: Optional[str] = None,
    fetcher: Optional[Callable[[str], Optional[bytes]]] = None,
) -> Dict[str, Any]:
    """Fetch missing chunks for local manifests, verifying ciphertext hashes.

    A mismatching chunk is discarded (never written) and refetched up to
    :data:`MAX_FETCH_ATTEMPTS`; a chunk still mismatching then raises
    :class:`BlobIntegrityError` without touching the manifest. ``fetcher`` is a
    test seam; the default fetches from the relay's chunk endpoint.
    """
    controls.refuse_if_safe_mode(conn, "sync pull")
    controls.refuse_if_frozen(conn, "sync", "sync pull")
    home = Path(home)
    rows = _manifest_rows(conn, blob_id)
    if blob_id is not None and not rows:
        raise NotFoundError("blob not found: {}".format(blob_id))
    fetched = 0
    skipped = 0
    refetched = 0
    total_bytes = 0
    details: List[Dict[str, Any]] = []
    for row in rows:
        manifest = _load_manifest(row)
        _sync_chunk_rows(conn, row["id"], manifest)
        conn.commit()
        fetched_here = 0
        skipped_here = 0
        for entry in manifest["chunks"]:
            digest = str(entry["hash"])
            idx = int(entry["idx"])
            chunk_file = _chunk_path(home, digest)
            present = False
            if chunk_file.is_file():
                try:
                    local = chunk_file.read_bytes()
                    present = (
                        len(local) == int(entry["size"])
                        and hashlib.sha256(local).hexdigest() == digest
                    )
                except OSError:
                    present = False
            if present:
                # Local presence says nothing about relay presence: do not
                # set uploaded_at here, or push() would skip an upload the
                # relay never received.
                skipped += 1
                skipped_here += 1
                continue
            last_error = ""
            accepted: Optional[bytes] = None
            for attempt in range(MAX_FETCH_ATTEMPTS):
                try:
                    with net.bind(conn):
                        data = (
                            fetcher(digest)
                            if fetcher is not None
                            else _fetch_chunk(relay_url, digest, relay_token)
                        )
                except ProviderError:
                    raise
                if data is None:
                    last_error = "chunk {} is not on the relay".format(digest[:12])
                    break
                if len(data) != int(entry["size"]) or hashlib.sha256(data).hexdigest() != digest:
                    last_error = "chunk {} failed its ciphertext hash check".format(
                        digest[:12]
                    )
                    obs.incr(conn, "blobs.upload_retries", 1)
                    if attempt + 1 < MAX_FETCH_ATTEMPTS:
                        refetched += 1
                    continue
                accepted = data
                break
            if accepted is None:
                raise BlobIntegrityError(
                    "blob chunk {} could not be fetched intact: {}".format(
                        digest[:12], last_error or "hash mismatch"
                    )
                )
            _write_chunk(home, digest, accepted)
            if fetcher is None:
                # A successful relay GET confirms the chunk is on the relay.
                conn.execute(
                    "UPDATE blob_chunks SET uploaded_at = COALESCE(uploaded_at, ?) "
                    "WHERE blob_id = ? AND idx = ?",
                    (utc_now(), row["id"], idx),
                )
                conn.commit()
            fetched += 1
            fetched_here += 1
            total_bytes += len(accepted)
        details.append(
            {
                "blob_id": row["id"],
                "chunks": len(manifest["chunks"]),
                "fetched": fetched_here,
                "skipped": skipped_here,
                "bytes": int(row["size"]),
            }
        )
        obs.audit(
            conn,
            "blob.pulled",
            actor="user",
            target=row["id"],
            detail={
                "chunks": len(manifest["chunks"]),
                "fetched": fetched_here,
                "skipped": skipped_here,
                "bytes": int(row["size"]),
            },
        )
    return {
        "blobs": details,
        "fetched": fetched,
        "skipped": skipped,
        "refetched": refetched,
        "bytes": total_bytes,
    }

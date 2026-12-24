"""Passphrase-encrypted sync bundles, file export, and relay transport."""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote, urlsplit

from . import backup, controls, crypto, events, migrations, net, obs, otel, relay, syncops
from .db import canonical, utc_now
from .errors import BackupError, DaythreadError, ProviderError

FORMAT = "daythread.sync.v1"
FORMAT_V2 = "daythread.sync.v2"
DELTA_FORMAT = "daythread.sync.v2.delta"


def build_bundle(conn, passphrase: str) -> Dict[str, Any]:
    if not passphrase:
        raise ValueError("passphrase is required")
    payload = backup.build_payload(conn)
    envelope = crypto.encrypt(passphrase, canonical(payload).encode("utf-8"))
    return {
        "format": FORMAT,
        "kdf": "scrypt",
        "cipher": "aes-256-gcm",
        "created_at": utc_now(),
        "schema_version": payload["schema_version"],
        **envelope,
    }


def decrypt_bundle(bundle: Dict[str, Any], passphrase: str) -> Dict[str, Any]:
    if not passphrase:
        raise ValueError("passphrase is required")
    if bundle.get("format") != FORMAT:
        raise BackupError("unsupported sync format")
    plaintext = crypto.decrypt(passphrase, bundle)
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BackupError("sync payload is not valid JSON")
    if not isinstance(payload, dict) or payload.get("format") != backup.FORMAT:
        raise BackupError("invalid sync payload")
    if int(payload.get("schema_version", 0)) > migrations.LATEST_VERSION:
        raise BackupError("sync bundle was created by a newer schema")
    return payload


def build_delta_bundle(
    conn,
    passphrase: str,
    since: Optional[Dict[str, int]] = None,
    full: bool = False,
    want_advance: bool = False,
) -> Any:
    """Build a ``daythread.sync.v2`` bundle of ops after ``since``.

    ``since`` maps a syncable table to the version the peer already has. With
    ``since=None`` the push cursor of this device is used: what was already
    uploaded to the relay is not uploaded again, so the bundle is the delta,
    not a full copy of the database. ``full=True`` sends every op from version
    zero (the bootstrap case and the recovery path after a restore).

    ``want_advance=True`` returns the bundle together with the per-table cursor
    to advance to after the relay accepts it: the highest version actually in
    the bundle. That is exact rather than approximate - a write that lands while
    the request is in flight keeps a version above the returned cursor and is
    sent by the next push instead of being skipped.
    """
    if not passphrase:
        raise ValueError("passphrase is required")
    owner = syncops.device_id(conn)
    cursor = {} if full else dict(since if since is not None else syncops.cursors(conn, owner))
    ops = syncops.ops_since(conn, cursor)
    vector = syncops.vector(conn)
    counts: Dict[str, int] = {}
    for op in ops:
        table = str(op["entity_table"])
        counts[table] = counts.get(table, 0) + 1
    payload = {
        "format": DELTA_FORMAT,
        "device_id": owner,
        "schema_version": migrations.current_version(conn),
        "created_at": utc_now(),
        "since": cursor,
        "vector": vector,
        "ops": ops,
        "counts": counts,
    }
    plaintext = canonical(payload).encode("utf-8")
    envelope = crypto.encrypt(passphrase, plaintext)
    # The header carries only what verification and the audit line need. The
    # per-table counts and the vector stay inside the ciphertext: the relay sees
    # a blob and a size, not which tables this device edited or how much of each.
    bundle = {
        "format": FORMAT_V2,
        "kdf": "scrypt",
        "cipher": "aes-256-gcm",
        "created_at": payload["created_at"],
        "device_id": owner,
        "checksum": hashlib.sha256(plaintext).hexdigest(),
        "op_count": len(ops),
        **envelope,
    }
    if not want_advance:
        return bundle
    advance: Dict[str, int] = {}
    for op in ops:
        table = str(op["entity_table"])
        advance[table] = max(advance.get(table, 0), int(op["version"]))
    return bundle, advance


def decrypt_delta_bundle(bundle: Dict[str, Any], passphrase: str) -> Dict[str, Any]:
    """Decrypt and verify a v2 bundle without touching the database.

    Three independent checks: the AEAD tag (ciphertext not altered), the
    plaintext checksum (the header the relay can see matches what we encrypted),
    and the device binding (a bundle cannot claim another device's id, #77 D5).
    """
    if not passphrase:
        raise ValueError("passphrase is required")
    if bundle.get("format") != FORMAT_V2:
        raise BackupError("unsupported sync format")
    plaintext = crypto.decrypt(passphrase, bundle)
    stored = str(bundle.get("checksum") or "")
    if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), stored):
        raise BackupError("sync bundle checksum mismatch")
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BackupError("sync payload is not valid JSON")
    if not isinstance(payload, dict) or payload.get("format") != DELTA_FORMAT:
        raise BackupError("invalid sync payload")
    if payload.get("device_id") != bundle.get("device_id"):
        raise BackupError("sync bundle claims another device id")
    if int(payload.get("schema_version", 0)) > migrations.LATEST_VERSION:
        raise BackupError("sync bundle was created by a newer schema")
    if not isinstance(payload.get("ops"), list):
        raise BackupError("sync bundle has no op list")
    payload["vector"] = payload.get("vector") or {}
    return payload


def apply_delta(
    conn, bundle: Dict[str, Any], passphrase: str
) -> Dict[str, Any]:
    """Apply a v2 bundle in one transaction.

    Everything or nothing: if any op is malformed the transaction rolls back,
    so a cursor can never advance past an op that was skipped. Conflicts are
    recorded for S02 and counted, never resolved by overwriting local data.
    """
    payload = decrypt_delta_bundle(bundle, passphrase)
    peer = str(payload["device_id"])
    try:
        with conn:
            counts = syncops.apply_ops(
                conn,
                payload["ops"],
                peer,
                peer=peer,
                bundle_vector=payload.get("vector") or {},
            )
            syncops.register_device(conn, peer)
    except BackupError:
        raise
    obs.incr(conn, "sync.ops", counts["ops"])
    obs.incr(conn, "sync.pulled", counts["ops"])
    if counts["conflicts"]:
        obs.incr(conn, "sync.conflicts", counts["conflicts"])
    obs.audit(
        conn,
        "sync.pulled",
        actor="user",
        target=peer,
        detail={
            "ops": counts["ops"],
            "conflicts": counts["conflicts"],
            "skipped": counts["skipped"],
        },
    )
    result = {
        "format": FORMAT_V2,
        "device_id": peer,
        "ops": counts["ops"],
        "applied": counts["applied"],
        "deleted": counts["deleted"],
        "skipped": counts["skipped"],
        "stale": counts.get("stale", 0),
        "missing_rows": counts.get("missing_rows", 0),
        "conflicts": counts["conflicts"],
        "erased": counts.get("erased", 0),
    }
    # Keep the v1 shape callers already read ({"facts": n, ...}) next to the
    # delta counters, so a pull's human output stays comparable across formats.
    for table in ("entities", "facts", "tasks", "commitments"):
        result[table] = int(counts["applied"].get(table, 0))
    if counts.get("cursor_ahead"):
        result["cursor_ahead"] = counts["cursor_ahead"]
    return result


def export_sync(
    conn,
    home: Path,
    passphrase: str,
    out_dir: Optional[Path] = None,
) -> Path:
    bundle = build_bundle(conn, passphrase)
    directory = Path(out_dir) if out_dir else Path(home) / "sync"
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = directory / "daythread-sync-{}.json".format(stamp)
    path.write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    obs.audit(conn, "sync.exported", actor="user", target=str(path))
    return path


def decrypt_sync(path: Path, passphrase: str) -> Dict[str, Any]:
    path = Path(path)
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError("cannot read sync bundle: {}".format(exc))
    return decrypt_bundle(bundle, passphrase)


def verify_sync(path: Path, passphrase: str) -> Dict[str, Any]:
    payload = decrypt_sync(path, passphrase)
    return {
        "format": payload["format"],
        "schema_version": payload["schema_version"],
        "created_at": payload["created_at"],
        "counts": payload.get("counts", {}),
    }


def import_bundle(
    conn,
    bundle: Dict[str, Any],
    passphrase: str,
    replace: bool = False,
    report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Import either a v1 full payload or a v2 delta bundle.

    v1 keeps working unchanged (#77 D8); a v1 import replaces table contents, so
    every cursor is cleared afterwards: a cursor that outlives the rows it
    counted would skip ops forever. ``report`` receives the restore's typed
    account of the rows this import did not write (#289).
    """
    if isinstance(bundle, dict) and bundle.get("format") == FORMAT_V2:
        return apply_delta(conn, bundle, passphrase)
    payload = decrypt_bundle(bundle, passphrase)
    restored = backup.new_report() if report is None else report
    counts = backup.restore_payload(conn, payload, replace=replace, report=restored)
    forgotten = syncops.reset_cursors(conn)
    # A restore is the one sanctioned resurrection (section 3.4): the table
    # contents it writes replace the ones the reflected pairs and the erased
    # markers described. Keeping them would make the restored value look stale
    # on the first pull, and a stale marker would skip every op for that entity
    # forever. Both deletes belong in this same transaction as the restore.
    reflected_forgotten = conn.execute("DELETE FROM sync_reflected").rowcount
    erased_forgotten = conn.execute("DELETE FROM sync_erased").rowcount
    conn.commit()
    obs.audit(
        conn,
        "sync.imported",
        actor="user",
        detail={
            "format": FORMAT,
            "applied_ops_forgotten": forgotten,
            "reflected_forgotten": reflected_forgotten,
            "erased_forgotten": erased_forgotten,
            # The typed reasons travel with the import: an audit reader can tell a
            # stale tombstone from a row that was already here. The list is capped
            # so a full re-import of a large home cannot grow one audit row without
            # bound; ``skipped_total`` keeps the count honest.
            "restore": {
                "deleted": restored.get("deleted", {}),
                "skipped_total": len(restored.get("skipped", [])),
                "skipped": restored.get("skipped", [])[:50],
            },
            **counts,
        },
    )
    return counts


def import_sync(
    conn,
    path: Path,
    passphrase: str,
    replace: bool = False,
    report: Optional[Dict[str, Any]] = None,
) -> Dict[str, int]:
    path = Path(path)
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError("cannot read sync bundle: {}".format(exc))
    return import_bundle(conn, bundle, passphrase, replace=replace, report=report)


def device_id(conn) -> str:
    """This database's device id; the change log issues it once (#77)."""
    return syncops.device_id(conn)


def push(
    conn,
    home: Path,
    passphrase: str,
    relay_url: str,
    relay_token: str,
    remote_device: Optional[str] = None,
    if_match: Optional[str] = None,
    on_conflict: str = "fail",
    since: Any = "auto",
    full: bool = False,
) -> Dict[str, Any]:
    with otel.family_span(conn, "sync.push", {"sync.direction": "push"}):
        return _push(
            conn,
            home,
            passphrase,
            relay_url,
            relay_token,
            remote_device=remote_device,
            if_match=if_match,
            on_conflict=on_conflict,
            since=since,
            full=full,
        )


def _push(
    conn,
    home: Path,
    passphrase: str,
    relay_url: str,
    relay_token: str,
    remote_device: Optional[str] = None,
    if_match: Optional[str] = None,
    on_conflict: str = "fail",
    since: Any = "auto",
    full: bool = False,
) -> Dict[str, Any]:
    """Upload this device's bundle, delta by default.

    ``since="auto"`` uses the push cursor (what this device already uploaded);
    a dict sends exactly the ops after that vector; ``full=True`` uploads the v1
    full payload. The cursor only advances after the relay accepted the bundle,
    so an interrupted push re-sends the same ops instead of losing them.
    """
    controls.refuse_if_safe_mode(conn, "sync push")
    controls.refuse_if_frozen(conn, "sync", "sync push")
    if on_conflict not in ("fail", "pull"):
        raise ValueError("on_conflict must be fail or pull")
    if since not in ("auto", None) and not isinstance(since, dict):
        raise ValueError("since must be 'auto' or a version vector")
    target = remote_device or device_id(conn)

    def build() -> Tuple[Dict[str, Any], Dict[str, int]]:
        if full:
            return build_bundle(conn, passphrase), {}
        # The cursor belongs to the bundle slot that is being written
        # (``target``), not the database's internal device id: a push under a
        # relay device name must resume from what that name already uploaded.
        cursor = syncops.cursors(conn, target) if since in ("auto", None) else since
        return build_delta_bundle(
            conn, passphrase, since=cursor, want_advance=True
        )

    bundle, advance = build()
    url = "{}/v1/bundles/{}".format(relay_url.rstrip("/"), quote(target, safe=""))
    path = urlsplit(url).path

    def put(bundle: Dict[str, Any], if_match: Optional[str] = None) -> Any:
        raw = json.dumps(bundle, ensure_ascii=False).encode("utf-8")
        headers: Dict[str, str] = {}
        if not full:
            # v2 bundles are signed (#81): the relay verifies the Ed25519
            # signature over method, path, device, nonce and body hash before
            # accepting the write. Legacy v1 full bundles stay unsigned.
            signer, seed = _signing_key(conn, home)
            headers.update(
                relay.sign_relay_request(seed, signer, "PUT", path, raw)
            )
        if if_match:
            headers["If-Match"] = if_match
        with net.bind(conn):
            return _relay_request(
                "PUT", url, relay_token, body=raw, headers=headers or None
            )

    try:
        result = put(bundle, if_match)
    except ProviderError as exc:
        if on_conflict != "pull" or "409" not in str(exc):
            raise
        pull(
            conn,
            home,
            passphrase,
            relay_url,
            relay_token,
            remote_device=target,
            replace=False,
        )
        bundle, advance = build()
        result = put(bundle)
    if not full:
        for table, version in advance.items():
            syncops.set_cursor(conn, target, table, int(version))
        syncops.register_device(conn, target)
    # The status command must read the cursor of the slot this PUT wrote, not
    # whichever peer was seen last; ``audit`` commits the shared meta row.
    syncops.remember_push_slot(conn, target)
    if not full:
        conn.commit()
    obs.audit(
        conn,
        "sync.pushed",
        actor="user",
        target=target,
        detail={
            "format": bundle.get("format"),
            "ops": bundle.get("op_count", 0),
            "full": full,
        },
    )
    events.emit_safely(
        conn,
        "sync",
        {
            "direction": "push",
            "device": target,
            "ops": int(bundle.get("op_count", 0) or 0),
        },
    )
    return result


def pull(
    conn,
    home: Path,
    passphrase: str,
    relay_url: str,
    relay_token: str,
    remote_device: Optional[str] = None,
    replace: bool = False,
    full: bool = False,
) -> Dict[str, Any]:
    with otel.family_span(conn, "sync.pull", {"sync.direction": "pull"}):
        return _pull(
            conn,
            home,
            passphrase,
            relay_url,
            relay_token,
            remote_device=remote_device,
            replace=replace,
            full=full,
        )


def _pull(
    conn,
    home: Path,
    passphrase: str,
    relay_url: str,
    relay_token: str,
    remote_device: Optional[str] = None,
    replace: bool = False,
    full: bool = False,
) -> Dict[str, Any]:
    """Download this device's bundle and apply it.

    ``full=True`` forgets this peer's cursors and applied-op ids first, so the
    bundle is re-applied from the top; the relay still serves one bundle per
    device, so recovery cannot invent ops the peer never uploaded.
    """
    controls.refuse_if_safe_mode(conn, "sync pull")
    controls.refuse_if_frozen(conn, "sync", "sync pull")
    target = remote_device or device_id(conn)
    with net.bind(conn):
        bundle = _relay_request(
            "GET",
            "{}/v1/bundles/{}".format(relay_url.rstrip("/"), quote(target, safe="")),
            relay_token,
        )
    if full:
        # Cursors and applied ids are keyed by the peer's *device id*, not by the
        # relay slot name: forgetting the slot would leave the real cursors in
        # place and the re-apply would skip every op as already seen.
        peer = str(bundle.get("device_id") or target)
        syncops.forget_peer(conn, peer)
        conn.commit()
    counts = import_bundle(conn, bundle, passphrase, replace=replace)
    # Acknowledging lets the relay GC keep the snapshot this device actually
    # applied. Best effort: a failed ack never fails a successful pull.
    _ack_bundle(conn, relay_url, relay_token, target, bundle)
    obs.audit(
        conn,
        "sync.pulled",
        actor="user",
        target=target,
        detail={"full": full, "ops": counts.get("ops", 0)},
    )
    events.emit_safely(
        conn,
        "sync",
        {
            "direction": "pull",
            "device": target,
            "ops": int(counts.get("ops", 0) or 0),
        },
    )
    return counts


def list_remote(relay_url: str, relay_token: str, conn=None) -> Any:
    request = (
        "GET",
        "{}/v1/bundles".format(relay_url.rstrip("/")),
        relay_token,
    )
    if conn is not None:
        with net.bind(conn):
            return _relay_request(*request)
    return _relay_request(*request)


def _signing_key(conn, home: Path) -> Tuple[str, bytes]:
    """Return the local identity seed used to sign relay writes (#81)."""
    from . import identity

    signer, seed = identity.local_signing_key(conn, home)
    return signer, seed


def _ack_bundle(
    conn,
    relay_url: str,
    relay_token: str,
    target: str,
    bundle: Dict[str, Any],
) -> None:
    """Best-effort POST ack for the bundle just pulled.

    The relay stores the acknowledged snapshot under ``acked/`` and GC keeps
    it. The digest binds the ack to the exact bytes that were pulled: if a
    newer bundle landed in between, the relay answers 409 and we leave the
    ack to a later pull instead of claiming we applied bytes we never saw.
    """
    canonical_bytes = json.dumps(
        bundle, ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    url = "{}/v1/bundles/{}/ack".format(
        relay_url.rstrip("/"), quote(target, safe="")
    )
    try:
        with net.bind(conn):
            _relay_request("POST", url, relay_token, payload={"sha256": digest})
    except Exception:  # noqa: BLE001 - ack is advisory, never fails the pull
        return


def _relay_request(
    method: str,
    url: str,
    token: str,
    payload: Optional[Dict[str, Any]] = None,
    opener=None,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
) -> Any:
    if not token:
        raise ValueError("relay token is required")
    headers = {
        "Authorization": "Bearer {}".format(token),
        "Accept": "application/json",
        **(headers or {}),
    }
    data = body
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        if opener is not None:
            raw = opener(request)
        else:
            raw = net.fetch(request, timeout=30)
        if hasattr(raw, "read"):
            raw = raw.read()
        return json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise ProviderError("relay HTTP {}: {}".format(exc.code, detail))
    except Exception as exc:  # noqa: BLE001
        raise DaythreadError("relay request failed: {}".format(exc))

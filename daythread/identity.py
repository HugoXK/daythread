"""Device identity: the key material and the trust store (#320).

A device is a row in ``devices`` plus a private seed in the encrypted vault
(``device:<device_id>:private``).  The row keeps only the public half and a
16-hex-character SHA-256 fingerprint of it, so a database copy without
``master.key`` names the device without being able to act as it.

Slice B adds the pairing ceremony: two homes exchange a self-signed request
and a signed approval token, with both sides carrying only a hash of the
printed code.  Signed bundles, revocation propagation and rotation are still
slice C; ``revoked`` is a local record the signing slice will read.  This
module never rotates an existing identity: a second init returns the first row
unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from . import crypto, obs, sync
from .crypto import SecretVault
from .db import row_to_dict, utc_now
from .errors import ValidationError, error_for_code

PENDING = "pending"
TRUSTED = "trusted"
REVOKED = "revoked"
STATUSES = (PENDING, TRUSTED, REVOKED)

PLATFORMS = ("linux", "darwin", "windows", "unknown")
KEY_STORAGES = ("vault", "keychain", "fallback")
NAME_MAX = 64
SEED_BYTES = 32
PUBLIC_KEY_BYTES = 32
KEY_VERSION = 1
DEFAULT_KEY_STORAGE = "vault"

#: Pairing codes are short-lived and never persisted in plaintext (#79).  The
#: default is five minutes; tests patch this constant for expiry fixtures.
PAIRING_TTL_SECONDS = 300
PAIRING_REQUEST_PREFIX = "dtpair-request-v1"
PAIRING_TOKEN_PREFIX = "dtpair-token-v1"
PAIRING_NONCE_BYTES = 32
PAIRING_CODE_MAX = 4096

#: The one shape every read returns, in the order the JSON contracts document.
FIELDS = (
    "device_id",
    "name",
    "platform",
    "status",
    "key_version",
    "key_storage",
    "fingerprint",
    "paired_at",
    "last_seen",
    "revoked_at",
)

_PLATFORM_BY_SYSPLATFORM = {"linux": "linux", "darwin": "darwin", "win32": "windows"}


def platform_name() -> str:
    """Map ``sys.platform`` onto the closed set the row accepts.

    Done once, here: nothing else in the tree decides a stored platform value.
    """
    return _PLATFORM_BY_SYSPLATFORM.get(sys.platform, "unknown")


def secret_name(device_id: str) -> str:
    """The vault entry that holds one device's private seed."""
    return "device:{}:private".format(device_id)


def fingerprint(public_key: bytes) -> str:
    """16 hex characters, a name for the key rather than a secret."""
    return hashlib.sha256(public_key).hexdigest()[:16]


def describe(row: sqlite3.Row) -> Dict[str, Any]:
    record = row_to_dict(row)
    return {
        "device_id": record["device_id"],
        "name": record["name"],
        "platform": record["platform"],
        "status": record["status"],
        "key_version": int(record["key_version"]),
        "key_storage": record["key_storage"],
        "public_key": record["public_key"],
        "fingerprint": record["fingerprint"],
        "paired_at": record.get("paired_at"),
        "last_seen": record.get("last_seen"),
        "revoked_at": record.get("revoked_at"),
    }


def _clean_name(name: Any) -> str:
    if not isinstance(name, str):
        raise ValidationError("device name must be a string")
    value = name.strip()
    if not value:
        raise ValidationError("device name is required (1-{} characters)".format(NAME_MAX))
    if not value.isprintable():
        raise ValidationError(
            "device name must be printable characters; control characters are refused"
        )
    if len(value) > NAME_MAX:
        raise ValidationError(
            "device name is at most {} characters, got {}".format(NAME_MAX, len(value))
        )
    return value


def _clean_platform(platform: Optional[str]) -> str:
    if platform is None:
        return platform_name()
    if platform not in PLATFORMS:
        raise ValidationError(
            "unknown platform {!r}; use one of {}".format(platform, ", ".join(PLATFORMS))
        )
    return platform


def _row(conn: sqlite3.Connection, device_id: str) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (device_id,)
    ).fetchone()
    if row is None:
        raise error_for_code(
            "not_found", "device {} does not exist".format(device_id)
        )
    return row


def _decode_public_key(row: sqlite3.Row) -> bytes:
    """Refuse a row whose public key is corrupt; never regenerate it."""
    device_id = row["device_id"]
    try:
        raw = base64.b64decode(str(row["public_key"]).encode("ascii"), validate=True)
    except Exception:  # noqa: BLE001 - any decode failure is the same refusal
        raise ValidationError(
            "device {} has a public key that is not valid base64; "
            "run `dt device forget {}` and create the identity again".format(
                device_id, device_id
            )
        )
    if len(raw) != PUBLIC_KEY_BYTES:
        raise ValidationError(
            "device {} has a {} byte public key; an Ed25519 public key is {} "
            "bytes; run `dt device forget {}` and create the identity again".format(
                device_id, len(raw), PUBLIC_KEY_BYTES, device_id
            )
        )
    return raw


def _has_secret(conn: sqlite3.Connection, device_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM secrets WHERE name = ?", (secret_name(device_id),)
    ).fetchone()
    return row is not None


def _require_secret(conn: sqlite3.Connection, device_id: str) -> None:
    """Refuse a row whose private seed is no longer in the vault.

    Both readers of the row use this, so the crash window between ``forget``'s
    two deletes is reported the same way by ``dt device show`` and by a second
    ``dt device init``.
    """
    if not _has_secret(conn, device_id):
        raise ValidationError(
            "device {} has no private key in the vault; run "
            "`dt device forget {}` and create the identity again".format(
                device_id, device_id
            )
        )


def _audit(conn: sqlite3.Connection, action: str, row: sqlite3.Row, actor: str) -> None:
    # The detail is limited to what a later verifier needs to name the device;
    # the seed and the public key stay out of the audit chain.
    obs.audit(
        conn,
        action,
        actor=str(actor),
        target=str(row["device_id"]),
        detail={
            "device_id": row["device_id"],
            "fingerprint": row["fingerprint"],
            "key_version": int(row["key_version"]),
        },
        commit=False,
    )


def create_device(
    conn: sqlite3.Connection,
    home: Any,
    *,
    name: str,
    platform: Optional[str] = None,
    device_id: Optional[str] = None,
    seed: Optional[bytes] = None,
    actor: str = "user",
) -> Dict[str, Any]:
    """Write one device row and its vault secret.

    ``seed`` is for a caller that already holds the raw private seed (a test,
    or a later import); the default generates one.  Duplicates are refused
    before the vault is touched, and a failure after the vault write deletes
    that entry again, so a refused write leaves no orphan secret.
    """
    clean_name = _clean_name(name)
    chosen_platform = _clean_platform(platform)
    crypto.ensure_crypto()
    target = str(device_id or sync.device_id(conn))
    if seed is None:
        seed_bytes, public_key = crypto.generate_ed25519_keypair()
    else:
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != SEED_BYTES:
            raise ValidationError(
                "an Ed25519 seed is exactly {} bytes".format(SEED_BYTES)
            )
        seed_bytes = bytes(seed)
        public_key = crypto.public_key_from_seed(seed_bytes)
    encoded_public_key = base64.b64encode(public_key).decode("ascii")

    if conn.execute(
        "SELECT 1 FROM devices WHERE device_id = ?", (target,)
    ).fetchone():
        raise ValidationError(
            "device {} already exists; an identity is never rotated by init".format(target)
        )
    clash = conn.execute(
        "SELECT device_id FROM devices WHERE public_key = ?", (encoded_public_key,)
    ).fetchone()
    if clash is not None:
        raise ValidationError(
            "a device with this public key already exists ({})".format(clash["device_id"])
        )

    vault = SecretVault(conn, home)
    vault.set(secret_name(target), base64.b64encode(seed_bytes).decode("ascii"))
    now = utc_now()
    try:
        conn.execute(
            """
            INSERT INTO devices(
                device_id, name, platform, public_key, fingerprint, status,
                key_version, key_storage, paired_at, last_seen, revoked_at, created_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?)
            """,
            (
                target,
                clean_name,
                chosen_platform,
                encoded_public_key,
                fingerprint(public_key),
                PENDING,
                KEY_VERSION,
                DEFAULT_KEY_STORAGE,
                now,
            ),
        )
        row = _row(conn, target)
        _audit(conn, "device.identity_created", row, actor)
        conn.commit()
    except Exception:
        # ``SecretVault.set`` commits its own transaction, so the failed INSERT
        # cannot take the seed back with it.  Delete the entry we just wrote so
        # no orphan secret outlives a refused create; if the cleanup itself
        # fails, the original error is still the one worth raising.
        conn.rollback()
        try:
            vault.delete(secret_name(target))
        except Exception:
            pass
        raise
    return describe(row)


def init_identity(
    conn: sqlite3.Connection,
    home: Any,
    *,
    name: str,
    platform: Optional[str] = None,
    actor: str = "user",
) -> Dict[str, Any]:
    """Create this database's identity once; a second call is a no-op."""
    # Fail closed before anything is written, including the settings row and
    # master.key: an install without the crypto extra leaves no identity.
    crypto.ensure_crypto()
    device_id = sync.device_id(conn)
    row = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (device_id,)
    ).fetchone()
    if row is not None:
        # A row survives a crashed ``forget``; report it the same way
        # ``get_device`` does instead of calling the half-deleted identity
        # healthy.  ``forget`` is the repair, so init never regenerates.
        _require_secret(conn, device_id)
        return describe(row)
    return create_device(
        conn, home, name=name, platform=platform, device_id=device_id, actor=actor
    )


def local_signing_key(
    conn: sqlite3.Connection, home: Any
) -> Tuple[str, bytes]:
    """This device's id and private seed for signing relay writes (#81).

    A pending identity may sign so a new device can upload before its first
    pairing write is approved; a revoked identity may not.  The seed is read
    through :func:`_local_seed`, so a missing or misbound vault entry fails
    closed instead of signing with the wrong key.
    """
    device_id = sync.device_id(conn)
    row = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (device_id,)
    ).fetchone()
    if row is None:
        raise ValidationError(
            "no device identity; run `dt device init --name <name>` before "
            "signing relay writes"
        )
    if row["status"] == REVOKED:
        raise ValidationError(
            "device {} is revoked; relay writes cannot be signed with it".format(
                device_id
            )
        )
    return device_id, _local_seed(conn, home, row)


def list_devices(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    return [
        describe(row)
        for row in conn.execute("SELECT * FROM devices ORDER BY device_id")
    ]


def get_device(conn: sqlite3.Connection, device_id: str) -> Dict[str, Any]:
    """One device, refusing a row whose key material is unusable.

    A surviving row without its vault entry (a failed ``forget``) is refused by
    name and never silently regenerated; ``forget`` is the repair.
    """
    row = _row(conn, device_id)
    _decode_public_key(row)
    _require_secret(conn, device_id)
    return describe(row)


def trust_device(
    conn: sqlite3.Connection, device_id: str, *, actor: str = "user"
) -> Dict[str, Any]:
    row = _row(conn, device_id)
    if row["status"] != PENDING:
        raise ValidationError(
            "device {} is {}; only a pending device can be trusted".format(
                device_id, row["status"]
            )
        )
    now = utc_now()
    cursor = conn.execute(
        "UPDATE devices SET status = ?, paired_at = ? "
        "WHERE device_id = ? AND status = ?",
        (TRUSTED, now, device_id, PENDING),
    )
    if cursor.rowcount != 1:
        conn.rollback()
        raise ValidationError(
            "device {} changed while it was being trusted; re-read it".format(device_id)
        )
    row = _row(conn, device_id)
    _audit(conn, "device.trusted", row, actor)
    conn.commit()
    return describe(row)


def revoke_device(
    conn: sqlite3.Connection, device_id: str, *, actor: str = "user"
) -> Dict[str, Any]:
    row = _row(conn, device_id)
    if row["status"] != TRUSTED:
        raise ValidationError(
            "device {} is {}; only a trusted device can be revoked".format(
                device_id, row["status"]
            )
        )
    now = utc_now()
    cursor = conn.execute(
        "UPDATE devices SET status = ?, revoked_at = ? "
        "WHERE device_id = ? AND status = ?",
        (REVOKED, now, device_id, TRUSTED),
    )
    if cursor.rowcount != 1:
        conn.rollback()
        raise ValidationError(
            "device {} changed while it was being revoked; re-read it".format(device_id)
        )
    row = _row(conn, device_id)
    _audit(conn, "device.revoked", row, actor)
    conn.commit()
    return describe(row)


def forget_device(
    conn: sqlite3.Connection, home: Any, device_id: str, *, actor: str = "user"
) -> Dict[str, Any]:
    """Destroy the vault entry first, then the row.

    The order is the contract: if the vault delete fails, the row and the audit
    chain are untouched and the caller sees the crypto error.  The seed is
    unrecoverable afterwards; there is no export or reprint in this slice.
    """
    row = _row(conn, device_id)
    snapshot = describe(row)
    SecretVault(conn, home).delete(secret_name(device_id))
    conn.execute("DELETE FROM devices WHERE device_id = ?", (device_id,))
    _audit(conn, "device.forgotten", row, actor)
    conn.commit()
    return snapshot


# -- pairing ceremony (#79 slice B) -------------------------------------


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _unb64url(value: str) -> bytes:
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if not isinstance(value, str) or not value or any(ch not in allowed for ch in value):
        raise ValidationError("pairing string is malformed")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _canonical(payload: Dict[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _signed_bytes(prefix: str, payload: Dict[str, Any]) -> bytes:
    # The prefix is covered so a request can never be replayed as a token.
    return prefix.encode("ascii") + b"\n" + _canonical(payload)


def _sign_blob(prefix: str, payload: Dict[str, Any], seed: bytes) -> str:
    signature = crypto.sign(seed, _signed_bytes(prefix, payload))
    return "{}.{}.{}".format(
        prefix, _b64url(_canonical(payload)), _b64url(signature)
    )


def _parse_signed_blob(value: str, prefix: str) -> tuple:
    if not isinstance(value, str) or len(value) > PAIRING_CODE_MAX:
        raise ValidationError("pairing string is malformed")
    parts = value.split(".")
    if len(parts) != 3 or parts[0] != prefix:
        raise ValidationError("pairing string is not a {} value".format(prefix))
    try:
        payload = json.loads(_unb64url(parts[1]).decode("utf-8"))
        signature = _unb64url(parts[2])
    except ValidationError:
        raise
    except Exception:  # noqa: BLE001 - every decode failure is malformed input
        raise ValidationError("pairing string is malformed")
    if not isinstance(payload, dict) or len(signature) != 64:
        raise ValidationError("pairing string is malformed")
    return payload, signature


def _is_hex(value: Any, length: int) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _clean_pairing_id(value: Any) -> str:
    if not isinstance(value, str):
        raise ValidationError("pairing device id must be a string")
    if not value or len(value) > 128 or not value.isprintable() or any(
        ch.isspace() for ch in value
    ):
        raise ValidationError("pairing device id is invalid")
    return value


def _decode_pairing_public_key(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValidationError("pairing public key must be base64 text")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception:  # noqa: BLE001 - decode failure is the same refusal
        raise ValidationError("pairing public key is not valid base64")
    if len(raw) != PUBLIC_KEY_BYTES:
        raise ValidationError("pairing public key is not a 32 byte Ed25519 key")
    return raw


def _pairing_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str):
        raise ValidationError("{} must be an ISO timestamp".format(label))
    try:
        # Python 3.9's fromisoformat does not accept the trailing ``Z``.
        moment = datetime.fromisoformat(value.replace("Z", "+00:00") if value.endswith("Z") else value)
    except ValueError:
        raise ValidationError("{} is not an ISO timestamp".format(label))
    if moment.tzinfo is None:
        raise ValidationError("{} must include a timezone".format(label))
    return moment.astimezone(timezone.utc)


def _pairing_expiry(now: Optional[str] = None, ttl_seconds: Optional[int] = None) -> str:
    base = _pairing_time(now or utc_now(), "current time")
    ttl = PAIRING_TTL_SECONDS if ttl_seconds is None else int(ttl_seconds)
    return (base + timedelta(seconds=ttl)).replace(microsecond=0).isoformat()


def _pairing_expired(expires_at: str) -> bool:
    return _pairing_time(utc_now(), "current time") >= _pairing_time(
        expires_at, "pairing expiry"
    )


def _refuse(conn: sqlite3.Connection, target: str, reason: str, actor: str) -> None:
    obs.audit(
        conn,
        "device.pairing_refused",
        actor=str(actor),
        target=str(target),
        detail={"reason": reason},
        commit=True,
    )


def _local_seed(conn: sqlite3.Connection, home: Any, row: sqlite3.Row) -> bytes:
    """Read this row's seed and prove it is the row's key (Security 7646605131).

    Pairing is a trust write, so it may not accept a vault entry that merely
    exists: the seed must derive to the public key in the row. Missing,
    unreadable and misbound seeds all refuse before any trust row is written.
    """
    device_id = row["device_id"]
    _require_secret(conn, device_id)
    try:
        encoded = SecretVault(conn, home).get(secret_name(device_id))
        seed = base64.b64decode(encoded.encode("ascii"), validate=True)
    except Exception:  # noqa: BLE001 - unreadable is the same fail-closed refusal
        raise ValidationError(
            "device {} private key in the vault is unreadable; "
            "run `dt device forget {}` and create the identity again".format(
                device_id, device_id
            )
        )
    if len(seed) != SEED_BYTES:
        raise ValidationError(
            "device {} private key is not a {} byte Ed25519 seed; "
            "run `dt device forget {}` and create the identity again".format(
                device_id, SEED_BYTES, device_id
            )
        )
    expected = _decode_public_key(row)
    if not hmac.compare_digest(crypto.public_key_from_seed(seed), expected):
        raise ValidationError(
            "device {} private key does not match the public key in its row; "
            "run `dt device forget {}` and create the identity again".format(
                device_id, device_id
            )
        )
    return seed


def _read_party(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "device_id",
        "name",
        "platform",
        "public_key",
    }:
        raise ValidationError("pairing device record is malformed")
    public = _decode_pairing_public_key(value["public_key"])
    return {
        "device_id": _clean_pairing_id(value["device_id"]),
        "name": _clean_name(value["name"]),
        "platform": _clean_platform(value["platform"]),
        "public_key": base64.b64encode(public).decode("ascii"),
        "public_key_bytes": public,
    }


def _read_request(payload: Dict[str, Any]) -> Dict[str, Any]:
    expected = {
        "v",
        "nonce",
        "device_id",
        "name",
        "platform",
        "public_key",
        "expires_at",
    }
    if set(payload) != expected or payload.get("v") != 1:
        raise ValidationError("pairing request is malformed")
    if not _is_hex(payload.get("nonce"), PAIRING_NONCE_BYTES * 2):
        raise ValidationError("pairing request nonce is invalid")
    expires_at = payload["expires_at"]
    _pairing_time(expires_at, "pairing expiry")
    public = _decode_pairing_public_key(payload["public_key"])
    return {
        "v": 1,
        "nonce": payload["nonce"],
        "device_id": _clean_pairing_id(payload["device_id"]),
        "name": _clean_name(payload["name"]),
        "platform": _clean_platform(payload["platform"]),
        "public_key": base64.b64encode(public).decode("ascii"),
        "public_key_bytes": public,
        "expires_at": expires_at,
    }


def _read_token(payload: Dict[str, Any], signature: bytes) -> Dict[str, Any]:
    expected = {"v", "nonce", "code_hash", "expires_at", "new_device", "approver"}
    if set(payload) != expected or payload.get("v") != 1:
        raise ValidationError("pairing token is malformed")
    if not _is_hex(payload.get("nonce"), PAIRING_NONCE_BYTES * 2):
        raise ValidationError("pairing token nonce is invalid")
    if not _is_hex(payload.get("code_hash"), 64):
        raise ValidationError("pairing token code hash is invalid")
    expires_at = payload["expires_at"]
    _pairing_time(expires_at, "pairing expiry")
    new_device = _read_party(payload["new_device"])
    approver = _read_party(payload["approver"])
    if not crypto.verify(
        approver["public_key_bytes"],
        _signed_bytes(PAIRING_TOKEN_PREFIX, payload),
        signature,
    ):
        raise ValidationError("pairing token signature is invalid")
    return {
        "v": 1,
        "nonce": payload["nonce"],
        "code_hash": payload["code_hash"],
        "expires_at": expires_at,
        "new_device": new_device,
        "approver": approver,
    }


def request_pairing(
    conn: sqlite3.Connection,
    home: Any,
    *,
    ttl_seconds: Optional[int] = None,
    actor: str = "user",
) -> Dict[str, Any]:
    """Create a self-signed request and persist only its code hash.

    The printed code carries the nonce, the new device's public half and its
    expiry, signed by the new device's seed. The transaction writes one
    ``device_pairings`` row; a refused request writes nothing.
    """
    crypto.ensure_crypto()
    device_id = sync.device_id(conn)
    row = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (device_id,)
    ).fetchone()
    if row is None:
        raise ValidationError(
            "this home has no device identity; run `dt device init` first"
        )
    if row["status"] != PENDING:
        raise ValidationError(
            "device {} is {}; only a pending device can request pairing".format(
                device_id, row["status"]
            )
        )
    seed = _local_seed(conn, home, row)
    public = _decode_public_key(row)
    nonce = crypto.random_bytes(PAIRING_NONCE_BYTES).hex()
    expires_at = _pairing_expiry(ttl_seconds=ttl_seconds)
    payload = {
        "v": 1,
        "nonce": nonce,
        "device_id": device_id,
        "name": row["name"],
        "platform": row["platform"],
        "public_key": base64.b64encode(public).decode("ascii"),
        "expires_at": expires_at,
    }
    code = _sign_blob(PAIRING_REQUEST_PREFIX, payload, seed)
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    try:
        conn.execute(
            """
            INSERT INTO device_pairings(
                id, code_hash, initiator_key, expires_at, status, created_at
            ) VALUES(?, ?, ?, ?, 'pending', ?)
            """,
            (
                nonce,
                code_hash,
                payload["public_key"],
                expires_at,
                utc_now(),
            ),
        )
        _audit(conn, "device.pairing_requested", row, actor)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {
        "code": code,
        "expires_at": expires_at,
        "request_id": nonce,
        "device_id": device_id,
    }


def _write_pairing_trust(
    conn: sqlite3.Connection,
    *,
    request: Dict[str, Any],
    nonce: str,
    code_hash: str,
    created_at: str,
) -> None:
    """Write the new device and the approved request in one transaction.

    Tests patch this function to inject a crash after the request has been
    read and before any trust is written; the caller rolls back and audits the
    refusal. Nothing here commits.
    """
    existing = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (request["device_id"],)
    ).fetchone()
    by_key = conn.execute(
        "SELECT * FROM devices WHERE public_key = ?", (request["public_key"],)
    ).fetchone()
    if by_key is not None and (
        existing is None or by_key["device_id"] != request["device_id"]
    ):
        raise ValidationError("a device with this public key already exists")
    now = utc_now()
    if existing is not None:
        if existing["status"] != PENDING:
            raise ValidationError(
                "device {} is {}; only a pending device can be paired".format(
                    request["device_id"], existing["status"]
                )
            )
        cursor = conn.execute(
            """
            UPDATE devices
               SET name = ?, platform = ?, public_key = ?, fingerprint = ?,
                   status = ?, paired_at = ?, revoked_at = NULL
             WHERE device_id = ? AND status = ?
            """,
            (
                request["name"],
                request["platform"],
                request["public_key"],
                fingerprint(request["public_key_bytes"]),
                TRUSTED,
                now,
                request["device_id"],
                PENDING,
            ),
        )
        if cursor.rowcount != 1:
            raise ValidationError(
                "device {} changed while it was being paired; re-read it".format(
                    request["device_id"]
                )
            )
    else:
        conn.execute(
            """
            INSERT INTO devices(
                device_id, name, platform, public_key, fingerprint, status,
                key_version, key_storage, paired_at, last_seen, revoked_at,
                created_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
            """,
            (
                request["device_id"],
                request["name"],
                request["platform"],
                request["public_key"],
                fingerprint(request["public_key_bytes"]),
                TRUSTED,
                KEY_VERSION,
                DEFAULT_KEY_STORAGE,
                now,
                created_at,
            ),
        )
    conn.execute(
        """
        INSERT INTO device_pairings(
            id, code_hash, initiator_key, expires_at, status, created_at
        ) VALUES(?, ?, ?, ?, 'approved', ?)
        """,
        (
            nonce,
            code_hash,
            request["public_key"],
            request["expires_at"],
            created_at,
        ),
    )


def approve_pairing(
    conn: sqlite3.Connection,
    home: Any,
    code: str,
    *,
    actor: str = "user",
) -> Dict[str, Any]:
    """Trust the request's new device and return a signed token for it."""
    crypto.ensure_crypto()
    local_id = sync.device_id(conn)

    def fail(reason: str, message: Optional[str] = None) -> None:
        _refuse(conn, local_id, reason, actor)
        raise ValidationError(message or reason)

    try:
        payload, signature = _parse_signed_blob(code, PAIRING_REQUEST_PREFIX)
        request = _read_request(payload)
    except ValidationError as exc:
        fail("pairing code is malformed", str(exc))
    if not crypto.verify(
        request["public_key_bytes"],
        _signed_bytes(PAIRING_REQUEST_PREFIX, payload),
        signature,
    ):
        fail("request signature is invalid", "pairing code signature is invalid")
    if _pairing_expired(request["expires_at"]):
        fail("code is expired", "pairing code has expired")
    owner = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (local_id,)
    ).fetchone()
    if owner is None:
        fail("this home has no device identity", "this home has no device identity")
    if owner["status"] != TRUSTED:
        fail(
            "approver is {}".format(owner["status"]),
            "device {} is {}; only a trusted device can approve a pairing".format(
                local_id, owner["status"]
            ),
        )
    try:
        seed = _local_seed(conn, home, owner)
    except ValidationError as exc:
        fail("approver seed is missing or misbound", str(exc))
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    existing = conn.execute(
        "SELECT * FROM device_pairings WHERE id = ?", (request["nonce"],)
    ).fetchone()
    if existing is not None:
        if not hmac.compare_digest(existing["code_hash"], code_hash):
            fail(
                "code is unknown or was already used",
                "pairing code is unknown or was already used",
            )
        fail("code is already used", "pairing code has already been used")
    by_id = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (request["device_id"],)
    ).fetchone()
    by_key = conn.execute(
        "SELECT * FROM devices WHERE public_key = ?", (request["public_key"],)
    ).fetchone()
    if by_id is not None:
        if by_key is not None and by_key["device_id"] != by_id["device_id"]:
            fail(
                "request names a device id with another device's public key",
                "the new device id does not match the registered public key",
            )
        if by_id["public_key"] != request["public_key"]:
            fail(
                "request names a device id with a different public key",
                "the new device id is already bound to a different public key",
            )
        if by_id["status"] == REVOKED:
            fail("new device is revoked", "the new device is revoked")
        if by_id["status"] == TRUSTED:
            fail("new device is already trusted", "the new device is already trusted")
    if by_key is not None and (by_id is None or by_key["device_id"] != by_id["device_id"]):
        fail(
            "new device public key is already registered",
            "the new device public key is already registered to another device",
        )
    approver = {
        "device_id": owner["device_id"],
        "name": owner["name"],
        "platform": owner["platform"],
        "public_key": base64.b64encode(_decode_public_key(owner)).decode("ascii"),
    }
    new_device = {
        "device_id": request["device_id"],
        "name": request["name"],
        "platform": request["platform"],
        "public_key": request["public_key"],
    }
    token_payload = {
        "v": 1,
        "nonce": request["nonce"],
        "code_hash": code_hash,
        "expires_at": request["expires_at"],
        "new_device": new_device,
        "approver": approver,
    }
    token = _sign_blob(PAIRING_TOKEN_PREFIX, token_payload, seed)
    created_at = utc_now()
    try:
        _write_pairing_trust(
            conn,
            request=request,
            nonce=request["nonce"],
            code_hash=code_hash,
            created_at=created_at,
        )
        row = _row(conn, request["device_id"])
        _audit(conn, "device.pairing_approved", row, actor)
        conn.commit()
    except Exception:
        conn.rollback()
        _refuse(conn, local_id, "trust write failed", actor)
        raise
    return {
        "token": token,
        "device": describe(row),
        "expires_at": request["expires_at"],
        "request_id": request["nonce"],
    }


def _write_accept_pairing(
    conn: sqlite3.Connection,
    *,
    token: Dict[str, Any],
    local_id: str,
    created_at: str,
) -> None:
    approver = token["approver"]
    now = utc_now()
    existing = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (approver["device_id"],)
    ).fetchone()
    by_key = conn.execute(
        "SELECT * FROM devices WHERE public_key = ?", (approver["public_key"],)
    ).fetchone()
    if by_key is not None and (
        existing is None or by_key["device_id"] != approver["device_id"]
    ):
        raise ValidationError("a device with this public key already exists")
    if existing is None:
        conn.execute(
            """
            INSERT INTO devices(
                device_id, name, platform, public_key, fingerprint, status,
                key_version, key_storage, paired_at, last_seen, revoked_at,
                created_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
            """,
            (
                approver["device_id"],
                approver["name"],
                approver["platform"],
                approver["public_key"],
                fingerprint(approver["public_key_bytes"]),
                TRUSTED,
                KEY_VERSION,
                DEFAULT_KEY_STORAGE,
                now,
                created_at,
            ),
        )
    else:
        if existing["status"] == REVOKED:
            raise ValidationError(
                "device {} is revoked; a revoked approver cannot be trusted".format(
                    approver["device_id"]
                )
            )
        cursor = conn.execute(
            """
            UPDATE devices
               SET name = ?, platform = ?, public_key = ?, fingerprint = ?,
                   status = ?, paired_at = ?
             WHERE device_id = ?
            """,
            (
                approver["name"],
                approver["platform"],
                approver["public_key"],
                fingerprint(approver["public_key_bytes"]),
                TRUSTED,
                now,
                approver["device_id"],
            ),
        )
        if cursor.rowcount != 1:
            raise ValidationError(
                "device {} changed while it was being paired; re-read it".format(
                    approver["device_id"]
                )
            )
    cursor = conn.execute(
        "UPDATE device_pairings SET status = 'accepted' WHERE id = ? AND status = 'pending'",
        (token["nonce"],),
    )
    if cursor.rowcount != 1:
        raise ValidationError("pairing request changed while it was being accepted")
    cursor = conn.execute(
        "UPDATE devices SET status = ?, paired_at = ? WHERE device_id = ? AND status != ?",
        (TRUSTED, now, local_id, REVOKED),
    )
    if cursor.rowcount != 1:
        raise ValidationError("local device changed while it was being paired")


def accept_pairing(
    conn: sqlite3.Connection,
    home: Any,
    token: str,
    *,
    actor: str = "user",
) -> Dict[str, Any]:
    """Accept the approver's signed token on the new device."""
    crypto.ensure_crypto()
    local_id = sync.device_id(conn)

    def fail(reason: str, message: Optional[str] = None) -> None:
        _refuse(conn, local_id, reason, actor)
        raise ValidationError(message or reason)

    try:
        payload, signature = _parse_signed_blob(token, PAIRING_TOKEN_PREFIX)
        parsed = _read_token(payload, signature)
    except ValidationError as exc:
        fail("pairing token is malformed", str(exc))
    local_row = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (local_id,)
    ).fetchone()
    if local_row is None:
        fail("this home has no device identity", "this home has no device identity")
    if local_row["status"] == REVOKED:
        fail("this device is revoked", "device {} is revoked".format(local_id))
    if local_row["status"] not in (PENDING, TRUSTED):
        fail(
            "this device is {}".format(local_row["status"]),
            "device {} is {}".format(local_id, local_row["status"]),
        )
    if parsed["new_device"]["device_id"] != local_id:
        fail("token is for another device", "this pairing token is for another device")
    try:
        expected_public = base64.b64encode(_decode_public_key(local_row)).decode(
            "ascii"
        )
    except ValidationError as exc:
        fail("this device has an unusable public key", str(exc))
    if parsed["new_device"]["public_key"] != expected_public:
        fail(
            "token names a different public key",
            "this pairing token names a different public key",
        )
    if parsed["new_device"]["name"] != local_row["name"] or parsed["new_device"][
        "platform"
    ] != local_row["platform"]:
        fail(
            "token does not match this device",
            "this pairing token does not match this device",
        )
    try:
        _local_seed(conn, home, local_row)
    except ValidationError as exc:
        fail("local seed is missing or misbound", str(exc))
    pair = conn.execute(
        "SELECT * FROM device_pairings WHERE id = ?", (parsed["nonce"],)
    ).fetchone()
    if pair is None:
        fail("pairing request is unknown", "this home has no pairing request for that token")
    if pair["status"] != "pending":
        fail("code is already used", "pairing code has already been used")
    if pair["expires_at"] != parsed["expires_at"]:
        fail("token expiry does not match request", "this pairing token is not for this request")
    if not hmac.compare_digest(pair["code_hash"], parsed["code_hash"]):
        fail("token is not for this request", "this pairing token is not for this request")
    if pair["initiator_key"] != parsed["new_device"]["public_key"]:
        fail("token key does not match request", "this pairing token is not for this request")
    if _pairing_expired(parsed["expires_at"]):
        fail("code is expired", "pairing code has expired")
    approver = parsed["approver"]
    if approver["device_id"] == local_id:
        fail("token names this device as approver", "a device cannot approve itself")
    by_id = conn.execute(
        "SELECT * FROM devices WHERE device_id = ?", (approver["device_id"],)
    ).fetchone()
    by_key = conn.execute(
        "SELECT * FROM devices WHERE public_key = ?", (approver["public_key"],)
    ).fetchone()
    if by_id is not None:
        if by_key is not None and by_key["device_id"] != by_id["device_id"]:
            fail(
                "approver id is bound to another public key",
                "the approver id is already bound to a different public key",
            )
        if by_id["public_key"] != approver["public_key"]:
            fail(
                "approver id is bound to another public key",
                "the approver id is already bound to a different public key",
            )
        if by_id["status"] == REVOKED:
            fail("approver is revoked", "the approver is revoked")
    if by_key is not None and (by_id is None or by_key["device_id"] != by_id["device_id"]):
        fail(
            "approver public key is already registered",
            "the approver public key is already registered to another device",
        )
    created_at = utc_now()
    try:
        _write_accept_pairing(
            conn, token=parsed, local_id=local_id, created_at=created_at
        )
        approver_row = _row(conn, approver["device_id"])
        local_row = _row(conn, local_id)
        _audit(conn, "device.pairing_accepted", approver_row, actor)
        conn.commit()
    except Exception:
        conn.rollback()
        _refuse(conn, local_id, "trust write failed", actor)
        raise
    return {
        "status": "trusted",
        "device": describe(approver_row),
        "local_device": describe(local_row),
        "request_id": parsed["nonce"],
    }

"""Device identity: the key material and the trust store (#320).

A device is a row in ``devices`` plus a private seed in the encrypted vault
(``device:<device_id>:private``).  The row keeps only the public half and a
16-hex-character SHA-256 fingerprint of it, so a database copy without
``master.key`` names the device without being able to act as it.

This slice enforces nothing: it does not sign bundles, propagate revocation or
pair devices.  ``revoked`` is a record the signing slice will read, not a live
block, and the docs say so.  ``create_device`` and ``init_identity`` never
rotate an existing identity: a second init returns the first row unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import sqlite3
import sys
from typing import Any, Dict, List, Optional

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

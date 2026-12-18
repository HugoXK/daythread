"""Per-sensitivity key partition, versioned key ring, and unlock TTL (#75).

Slice 1 provides the cryptographic key material lifecycle only: it derives
distinct AES-256 keys for the ``health`` and ``secret`` partitions from the
home master key with HKDF-SHA256, wraps each derived key under the master key
with AES-GCM (AAD binds sensitivity and version), keeps retired versions for
rollback, and tracks in-memory unlocks with a monotonic TTL.  No fact row is
encrypted yet; that lands in the next slice.
"""

from __future__ import annotations

import atexit
import base64
import hmac
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import obs
from .crypto import CryptoUnavailable, ensure_crypto, load_or_create_master_key
from .db import utc_now
from .errors import DaythreadError, ValidationError

try:  # optional dependency: pip install daythread[crypto]
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    _HAVE_CRYPTO = True
except Exception:  # noqa: BLE001 - keep the stdlib-only baseline importable
    hashes = None
    AESGCM = None
    HKDF = None
    _HAVE_CRYPTO = False

SENSITIVITIES = ("health", "secret")
DEFAULT_TTL_SECONDS = 15 * 60
KEY_LENGTH = 32
_HKDF_SALT = b"daythread.sensitivity.v1"


def _require_crypto() -> None:
    ensure_crypto()
    if not _HAVE_CRYPTO:
        raise CryptoUnavailable(
            "sensitive partitions require the optional dependency: pip install 'daythread[crypto]'"
        )


def _check_sensitivity(sensitivity: str) -> str:
    if sensitivity not in SENSITIVITIES:
        raise ValidationError(
            "unknown sensitivity partition {!r}; expected one of {}".format(
                sensitivity, ", ".join(SENSITIVITIES)
            )
        )
    return sensitivity


def _check_version(version: int) -> int:
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValidationError("key version must be a positive integer")
    return version


def _aad(sensitivity: str, version: int) -> bytes:
    return "daythread.sensitive:{}:v{}".format(sensitivity, version).encode("utf-8")


def derive_sensitivity_key(master_key: bytes, sensitivity: str, version: int) -> bytes:
    """Derive a 32-byte partition key from ``master_key`` with HKDF-SHA256."""
    _require_crypto()
    _check_sensitivity(sensitivity)
    _check_version(version)
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) != KEY_LENGTH:
        raise ValidationError("master key must be {} bytes".format(KEY_LENGTH))
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=_HKDF_SALT,
        info=_aad(sensitivity, version),
    )
    return hkdf.derive(bytes(master_key))


def _wrap_key(master_key: bytes, key: bytes, sensitivity: str, version: int) -> str:
    nonce = os.urandom(12)
    ciphertext = AESGCM(master_key).encrypt(nonce, key, _aad(sensitivity, version))
    return "{}:{}".format(
        base64.urlsafe_b64encode(nonce).decode("ascii"),
        base64.urlsafe_b64encode(ciphertext).decode("ascii"),
    )


def _unwrap_key(master_key: bytes, wrapped: str, sensitivity: str, version: int) -> bytes:
    try:
        nonce_b64, ct_b64 = wrapped.split(":", 1)
        nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
        ciphertext = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
        return AESGCM(master_key).decrypt(nonce, ciphertext, _aad(sensitivity, version))
    except Exception:  # noqa: BLE001 - authentication or format failure
        raise DaythreadError(
            "wrapped sensitive key failed integrity check for {} v{}".format(
                sensitivity, version
            )
        )


class SensitiveKeyRing:
    """Versioned per-sensitivity key ring stored in ``sensitive_keys``."""

    def __init__(self, conn: sqlite3.Connection, home: Path) -> None:
        self.conn = conn
        self.home = Path(home)
        self._master = load_or_create_master_key(self.home, self.conn)

    def active_version(self, sensitivity: str) -> Optional[int]:
        _check_sensitivity(sensitivity)
        row = self.conn.execute(
            "SELECT version FROM sensitive_keys WHERE sensitivity = ? AND retired_at IS NULL "
            "ORDER BY version DESC LIMIT 1",
            (sensitivity,),
        ).fetchone()
        return int(row["version"]) if row is not None else None

    def _create_version(self, sensitivity: str, version: int) -> int:
        key = derive_sensitivity_key(self._master, sensitivity, version)
        wrapped = _wrap_key(self._master, key, sensitivity, version)
        try:
            self.conn.execute(
                "INSERT INTO sensitive_keys(sensitivity, version, wrapped_key, created_at, retired_at) "
                "VALUES(?, ?, ?, ?, NULL)",
                (sensitivity, version, wrapped, utc_now()),
            )
            self.conn.commit()
        except sqlite3.IntegrityError:
            self.conn.rollback()
            if self.conn.execute(
                "SELECT 1 FROM sensitive_keys WHERE sensitivity = ? AND version = ?",
                (sensitivity, version),
            ).fetchone() is None:
                raise
        return version

    def ensure_key(self, sensitivity: str) -> int:
        _check_sensitivity(sensitivity)
        current = self.active_version(sensitivity)
        if current is not None:
            return current
        return self._create_version(sensitivity, 1)

    def rotate(self, sensitivity: str) -> int:
        _check_sensitivity(sensitivity)
        current = self.active_version(sensitivity)
        if current is None:
            return self._create_version(sensitivity, 1)
        new_version = current + 1
        key = derive_sensitivity_key(self._master, sensitivity, new_version)
        wrapped = _wrap_key(self._master, key, sensitivity, new_version)
        now = utc_now()
        self.conn.execute(
            "UPDATE sensitive_keys SET retired_at = ? "
            "WHERE sensitivity = ? AND retired_at IS NULL",
            (now, sensitivity),
        )
        self.conn.execute(
            "INSERT INTO sensitive_keys(sensitivity, version, wrapped_key, created_at, retired_at) "
            "VALUES(?, ?, ?, ?, NULL)",
            (sensitivity, new_version, wrapped, now),
        )
        self.conn.commit()
        obs.audit(
            self.conn,
            "memory.rotated",
            target=sensitivity,
            detail={
                "sensitivity": sensitivity,
                "from_version": current,
                "to_version": new_version,
            },
        )
        return new_version

    def key(self, sensitivity: str, version: Optional[int] = None) -> bytes:
        _check_sensitivity(sensitivity)
        if version is None:
            version = self.ensure_key(sensitivity)
        else:
            _check_version(version)
        row = self.conn.execute(
            "SELECT wrapped_key FROM sensitive_keys WHERE sensitivity = ? AND version = ?",
            (sensitivity, version),
        ).fetchone()
        if row is None:
            raise KeyError(
                "sensitive key not found: {} v{}".format(sensitivity, version)
            )
        key = _unwrap_key(self._master, row["wrapped_key"], sensitivity, version)
        expected = derive_sensitivity_key(self._master, sensitivity, version)
        if not hmac.compare_digest(key, expected):
            raise DaythreadError(
                "wrapped sensitive key does not match derived key for {} v{}".format(
                    sensitivity, version
                )
            )
        return key

    def versions(self, sensitivity: str) -> List[Dict[str, Any]]:
        _check_sensitivity(sensitivity)
        rows = self.conn.execute(
            "SELECT version, created_at, retired_at FROM sensitive_keys "
            "WHERE sensitivity = ? ORDER BY version",
            (sensitivity,),
        ).fetchall()
        return [
            {
                "version": int(row["version"]),
                "created_at": row["created_at"],
                "retired_at": row["retired_at"],
                "active": row["retired_at"] is None,
            }
            for row in rows
        ]


class UnlockRegistry:
    """Process-local unlock state with a monotonic TTL and zeroization.

    Keys live only in a mutable ``bytearray`` and are zeroed on explicit lock,
    TTL expiry, or process exit.  Audit rows never contain key material.
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        home: Path,
        clock: Optional[Callable[[], float]] = None,
        ring: Optional[SensitiveKeyRing] = None,
    ) -> None:
        self.conn = conn
        self.home = Path(home)
        self._clock = clock or time.monotonic
        self._ring = ring or SensitiveKeyRing(conn, home)
        self._sessions: Dict[str, Dict[str, Any]] = {}
        atexit.register(self.zeroize_on_exit)

    @staticmethod
    def _zeroize(buffer: bytearray) -> None:
        for index in range(len(buffer)):
            buffer[index] = 0

    def _record_unlock_event(
        self,
        action: str,
        sensitivity: str,
        version: Optional[int],
        ttl_seconds: Optional[int],
        detail: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO sensitive_unlocks(id, ts, action, sensitivity, version, ttl_seconds, detail) "
            "VALUES(?, ?, ?, ?, ?, ?, ?)",
            (
                uuid.uuid4().hex,
                utc_now(),
                action,
                sensitivity,
                version,
                ttl_seconds,
                json.dumps(detail or {}, sort_keys=True),
            ),
        )
        self.conn.commit()

    def _refresh_metric(self) -> None:
        locked = sum(1 for item in SENSITIVITIES if item not in self._sessions)
        obs.set_metric(self.conn, "memory.sensitive_locked", float(locked))

    def _purge_expired(self) -> None:
        now = self._clock()
        expired = [
            sensitivity
            for sensitivity, session in self._sessions.items()
            if now >= session["deadline"]
        ]
        for sensitivity in expired:
            session = self._sessions.pop(sensitivity)
            self._zeroize(session["key"])
            self._record_unlock_event(
                "expired",
                sensitivity,
                session["version"],
                session["ttl_seconds"],
                {"reason": "ttl_expired"},
            )
            obs.audit(
                self.conn,
                "memory.locked",
                target=sensitivity,
                detail={
                    "sensitivity": sensitivity,
                    "version": session["version"],
                    "reason": "ttl_expired",
                },
            )
        if expired:
            self._refresh_metric()

    def unlock(self, sensitivity: str, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> Dict[str, Any]:
        _check_sensitivity(sensitivity)
        if (
            not isinstance(ttl_seconds, int)
            or isinstance(ttl_seconds, bool)
            or ttl_seconds <= 0
        ):
            raise ValidationError("unlock TTL must be a positive whole number of seconds")
        self._purge_expired()
        version = self._ring.ensure_key(sensitivity)
        key = self._ring.key(sensitivity, version)
        previous = self._sessions.pop(sensitivity, None)
        if previous is not None:
            self._zeroize(previous["key"])
        self._sessions[sensitivity] = {
            "key": bytearray(key),
            "version": version,
            "deadline": self._clock() + ttl_seconds,
            "ttl_seconds": ttl_seconds,
        }
        self._record_unlock_event(
            "unlocked",
            sensitivity,
            version,
            ttl_seconds,
            {"reason": "explicit"},
        )
        obs.audit(
            self.conn,
            "memory.unlocked",
            target=sensitivity,
            detail={
                "sensitivity": sensitivity,
                "version": version,
                "ttl_seconds": ttl_seconds,
            },
        )
        obs.incr(self.conn, "memory.unlock_events", 1.0)
        self._refresh_metric()
        return {
            "sensitivity": sensitivity,
            "version": version,
            "expires_in": ttl_seconds,
        }

    def is_unlocked(self, sensitivity: str) -> bool:
        _check_sensitivity(sensitivity)
        self._purge_expired()
        return sensitivity in self._sessions

    def key(self, sensitivity: str) -> Optional[bytes]:
        _check_sensitivity(sensitivity)
        self._purge_expired()
        session = self._sessions.get(sensitivity)
        if session is None:
            return None
        return bytes(session["key"])

    def lock(self, sensitivity: Optional[str] = None) -> List[str]:
        if sensitivity is not None:
            _check_sensitivity(sensitivity)
        self._purge_expired()
        if sensitivity is None:
            targets = sorted(self._sessions)
        else:
            targets = [sensitivity] if sensitivity in self._sessions else []
        for item in targets:
            session = self._sessions.pop(item)
            self._zeroize(session["key"])
            self._record_unlock_event(
                "locked",
                item,
                session["version"],
                session["ttl_seconds"],
                {"reason": "explicit"},
            )
            obs.audit(
                self.conn,
                "memory.locked",
                target=item,
                detail={
                    "sensitivity": item,
                    "version": session["version"],
                    "reason": "explicit",
                },
            )
        if targets:
            self._refresh_metric()
        return targets

    def status(self) -> List[Dict[str, Any]]:
        self._purge_expired()
        now = self._clock()
        return [
            {
                "sensitivity": sensitivity,
                "version": session["version"],
                "ttl_seconds": session["ttl_seconds"],
                "expires_in": max(0, int(session["deadline"] - now)),
            }
            for sensitivity, session in sorted(self._sessions.items())
        ]

    def zeroize_on_exit(self) -> None:
        """Drop and zero every key without touching the database (atexit-safe)."""
        for session in self._sessions.values():
            self._zeroize(session["key"])
        self._sessions.clear()

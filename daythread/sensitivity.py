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
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import keychain, obs
from .crypto import (
    CryptoUnavailable,
    ensure_crypto,
    key_storage_policy,
    load_master_key_material,
    load_or_create_master_key,
)
from .db import utc_now
from .errors import DaythreadError, KeyUnavailable, ValidationError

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
ENVELOPE_PREFIX = "dt.enc.v1:"
_CIPHER_CACHE: Dict[bytes, Any] = {}


class DecryptionError(KeyUnavailable):
    """A sensitive field could not be decrypted; the value is never returned."""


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


def _field_aad(table: str, column: str, row_id: str, sensitivity: str, version: int) -> bytes:
    return b"daythread.enc.v1|" + table.encode("utf-8") + b"|" + column.encode("utf-8") + b"|" + row_id.encode("utf-8") + b"|" + sensitivity.encode("utf-8") + b"|v" + str(version).encode("ascii")


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), altchars=b"-_", validate=True)


def _cipher(key: bytes) -> Any:
    cipher = _CIPHER_CACHE.get(key)
    if cipher is None:
        if len(_CIPHER_CACHE) >= 64:
            _CIPHER_CACHE.clear()
        cipher = AESGCM(key)
        _CIPHER_CACHE[key] = cipher
    return cipher


def encrypt_field(key: bytes, plaintext: str, *, table: str, column: str, row_id: str, sensitivity: str, version: int) -> str:
    """Encrypt one field with AES-256-GCM; AAD binds the field identity."""
    _require_crypto()
    _check_sensitivity(sensitivity)
    _check_version(version)
    nonce = os.urandom(12)
    ciphertext = _cipher(key).encrypt(
        nonce,
        str(plaintext).encode("utf-8"),
        _field_aad(table, column, row_id, sensitivity, version),
    )
    return "{}{}:{}:{}".format(
        ENVELOPE_PREFIX, version, _b64(nonce), _b64(ciphertext)
    )


def decrypt_field(key: bytes, value: Any, *, table: str, column: str, row_id: str, sensitivity: str, version: Optional[int] = None) -> str:
    """Decrypt one field envelope; failures name only the row and column."""
    _require_crypto()
    try:
        if not isinstance(value, str) or not value.isascii():
            raise ValueError("not an envelope string")
        parts = value.split(":")
        if len(parts) != 4 or parts[0] != "dt.enc.v1":
            raise ValueError("bad envelope prefix")
        text_version = parts[1]
        if not text_version.isdigit() or text_version.startswith("0"):
            raise ValueError("bad envelope version")
        env_version = int(text_version)
        if str(env_version) != text_version:
            raise ValueError("bad envelope version")
        if version is not None and env_version != version:
            raise ValueError("version mismatch")
        nonce = _unb64(parts[2])
        ciphertext = _unb64(parts[3])
        if len(nonce) != 12 or len(ciphertext) < 16:
            raise ValueError("bad envelope lengths")
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LENGTH:
            raise ValueError("bad key")
        return _cipher(bytes(key)).decrypt(
            nonce,
            ciphertext,
            _field_aad(table, column, row_id, sensitivity, env_version),
        ).decode("utf-8")
    except DecryptionError:
        raise
    except Exception:  # noqa: BLE001 - never expose ciphertext or crypto internals
        raise DecryptionError(
            "cannot decrypt {} for row {}".format(column, row_id)
        ) from None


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
        raise KeyUnavailable(
            "wrapped sensitive key failed integrity check for {} v{}".format(
                sensitivity, version
            )
        )


class SensitiveKeyRing:
    """Versioned per-sensitivity key ring stored in ``sensitive_keys``."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        home: Path,
        master: Optional[bytes] = None,
    ) -> None:
        self.conn = conn
        self.home = Path(home)
        self._master = (
            master
            if master is not None
            else load_or_create_master_key(self.home, self.conn)
        )
        self._fast_keys: Dict[Tuple[str, int], bytes] = {}
        self._active_versions: Dict[str, int] = {}

    def active_version(self, sensitivity: str) -> Optional[int]:
        _check_sensitivity(sensitivity)
        row = self.conn.execute(
            "SELECT version FROM sensitive_keys WHERE sensitivity = ? AND retired_at IS NULL "
            "ORDER BY version DESC LIMIT 1",
            (sensitivity,),
        ).fetchone()
        return int(row["version"]) if row is not None else None

    def _create_version(self, sensitivity: str, version: int, commit: bool = True) -> int:
        key = derive_sensitivity_key(self._master, sensitivity, version)
        wrapped = _wrap_key(self._master, key, sensitivity, version)
        try:
            self.conn.execute(
                "INSERT INTO sensitive_keys(sensitivity, version, wrapped_key, created_at, retired_at) "
                "VALUES(?, ?, ?, ?, NULL)",
                (sensitivity, version, wrapped, utc_now()),
            )
            if commit:
                self.conn.commit()
        except sqlite3.IntegrityError:
            if commit:
                self.conn.rollback()
            else:
                raise
            if self.conn.execute(
                "SELECT 1 FROM sensitive_keys WHERE sensitivity = ? AND version = ?",
                (sensitivity, version),
            ).fetchone() is None:
                raise
        return version

    def ensure_key(self, sensitivity: str, commit: bool = True) -> int:
        _check_sensitivity(sensitivity)
        current = self._active_versions.get(sensitivity)
        if current is None:
            current = self.active_version(sensitivity)
            if current is None:
                current = self._create_version(sensitivity, 1, commit=commit)
            self._active_versions[sensitivity] = current
        return current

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
        self._fast_keys.clear()
        self._active_versions[sensitivity] = new_version
        _KEYRING_CACHE.clear()
        _CONN_RING_FAST.clear()
        return new_version

    def cached_key(self, sensitivity: str, version: Optional[int] = None) -> bytes:
        """Return a field key, validating the wrapped row once per ring instance."""
        if version is None:
            version = self.ensure_key(sensitivity)
        slot = (sensitivity, version)
        key = self._fast_keys.get(slot)
        if key is None:
            key = self.key(sensitivity, version)
            self._fast_keys[slot] = key
        return key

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


_EPHEMERAL_MASTER_KEYS: Dict[int, bytes] = {}
_KEYRING_CACHE: Dict[Tuple[Any, ...], Tuple[sqlite3.Connection, SensitiveKeyRing]] = {}
_CONN_RING_FAST: Dict[int, Tuple[sqlite3.Connection, str, Optional[Tuple[Any, ...]], SensitiveKeyRing, int, float]] = {}
_HOME_CACHE: Dict[int, Tuple[sqlite3.Connection, Optional[Path], str]] = {}


def _connection_home(conn: sqlite3.Connection) -> Tuple[Optional[Path], str]:
    cached = _HOME_CACHE.get(id(conn))
    if cached is not None and cached[0] is conn:
        return cached[1], cached[2]
    home: Optional[Path] = None
    for row in conn.execute("PRAGMA database_list").fetchall():
        if row[1] == "main" and row[2]:
            home = Path(row[2]).parent
            break
    master_path = str(home / "master.key") if home is not None else ""
    if len(_HOME_CACHE) >= 128:
        _HOME_CACHE.clear()
    _HOME_CACHE[id(conn)] = (conn, home, master_path)
    return home, master_path


def _resolve_master_key(
    conn: sqlite3.Connection,
    home: Path,
    master_path: str,
    policy: str,
    signature: Optional[Tuple[Any, ...]],
) -> bytes:
    """Resolve the root key; never create a fresh key when encrypted rows exist."""
    backend = None
    if policy != "fallback":
        candidate = keychain.default_backend(home)
        if candidate is not None and candidate.available():
            backend = candidate
    existing = conn.execute(
        "SELECT 1 FROM sensitive_keys LIMIT 1"
    ).fetchone() is not None
    if policy == "fallback":
        if signature is None and existing:
            raise KeyUnavailable("sensitive root key unavailable")
        return load_master_key_material(home, conn)
    if backend is None:
        if policy == "keychain":
            raise KeyUnavailable(
                "root key storage is keychain-only and the keychain mechanism is unavailable"
            )
        if signature is None:
            if existing:
                raise KeyUnavailable("sensitive root key unavailable")
            return load_master_key_material(home, conn)
        try:
            with open(master_path, "rb") as handle:
                return handle.read()
        except OSError:
            raise KeyUnavailable("sensitive root key unavailable") from None
    if policy == "auto" and signature is None and existing:
        entry = backend.get()
        if entry is None:
            raise KeyUnavailable("sensitive root key unavailable")
        return entry
    return load_master_key_material(home, conn)


def keyring_for_connection(conn: sqlite3.Connection) -> SensitiveKeyRing:
    """Build (or reuse) the key ring for ``conn``'s home; in-memory DBs get a process key."""
    _require_crypto()
    fast = _CONN_RING_FAST.get(id(conn))
    if fast is not None and fast[0] is conn and conn.total_changes == fast[4] and time.monotonic() - fast[5] < 1.0:
        try:
            st = os.stat(fast[1])
            fast_sig: Optional[Tuple[Any, ...]] = (fast[1], st.st_mtime_ns, st.st_ino, st.st_size)
        except OSError:
            fast_sig = None
        if fast_sig == fast[2]:
            return fast[3]
    home, master_path = _connection_home(conn)
    if home is None:
        cache_key: Tuple[Any, ...] = (id(conn), None)
        cached = _KEYRING_CACHE.get(cache_key)
        if cached is not None and cached[0] is conn:
            return cached[1]
        key = _EPHEMERAL_MASTER_KEYS.setdefault(id(conn), os.urandom(KEY_LENGTH))
        ring = SensitiveKeyRing(conn, Path("."), master=key)
    else:
        policy = key_storage_policy(conn)
        try:
            stat = os.stat(master_path)
            signature: Optional[Tuple[Any, ...]] = (
                master_path, stat.st_mtime_ns, stat.st_ino, stat.st_size
            )
        except OSError:
            signature = None
        cache_key = (id(conn), str(home), policy, signature)
        cached = _KEYRING_CACHE.get(cache_key)
        if cached is not None and cached[0] is conn:
            return cached[1]
        key = _resolve_master_key(conn, home, master_path, policy, signature)
        if len(key) != KEY_LENGTH:
            raise KeyUnavailable("sensitive root key unavailable")
        ring = SensitiveKeyRing(conn, home, master=key)
        try:
            stat = os.stat(master_path)
            signature = (master_path, stat.st_mtime_ns, stat.st_ino, stat.st_size)
            cache_key = (id(conn), str(home), policy, signature)
        except OSError:
            pass
    if len(_KEYRING_CACHE) >= 128:
        _KEYRING_CACHE.clear()
    _KEYRING_CACHE[cache_key] = (conn, ring)
    if home is not None:
        if len(_CONN_RING_FAST) >= 128:
            _CONN_RING_FAST.clear()
        _CONN_RING_FAST[id(conn)] = (conn, master_path, signature, ring, conn.total_changes, time.monotonic())
    return ring

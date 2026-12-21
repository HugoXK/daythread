"""Optional AES-GCM encryption and an encrypted local secret vault."""

from __future__ import annotations

import base64
import hmac
import os
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import keychain, obs
from .db import get_setting, utc_now
from .errors import (
    DaythreadError,
    KeychainError,
    KeyUnavailable,
    RootKeyMismatch,
    ValidationError,
)

try:  # optional dependency: pip install daythread[crypto]
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    HAVE_CRYPTO = True
except Exception:  # noqa: BLE001 - keep the stdlib-only baseline importable
    InvalidSignature = None
    Ed25519PrivateKey = None
    Ed25519PublicKey = None
    AESGCM = None
    Scrypt = None
    Encoding = None
    NoEncryption = None
    PrivateFormat = None
    PublicFormat = None
    HAVE_CRYPTO = False

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LENGTH = 32


class CryptoUnavailable(DaythreadError):
    code = "crypto_unavailable"
    status = 501


def ensure_crypto() -> None:
    if not HAVE_CRYPTO:
        raise CryptoUnavailable(
            "encryption requires the optional dependency: pip install 'daythread[crypto]'"
        )


def generate_ed25519_keypair() -> Tuple[bytes, bytes]:
    """A raw Ed25519 keypair: ``(32-byte seed, 32-byte public key)``.

    Raw bytes only, through ``cryptography``: no hand-rolled curve arithmetic
    and no fallback key type when the extra is missing (#320).  The seed is the
    private value; the caller stores it in the encrypted vault and nowhere else.
    """
    ensure_crypto()
    private = Ed25519PrivateKey.generate()
    seed = private.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    public = private.public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw
    )
    return seed, public


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive the raw 32-byte public key of a raw Ed25519 seed."""
    ensure_crypto()
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise DaythreadError("an Ed25519 seed is exactly 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(bytes(seed)).public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw
    )


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with a raw 32-byte Ed25519 seed.

    Pairing uses this for the new device's self-signed request and for the
    approving device's token.  The seed is read from the vault by the caller
    and is never returned or logged here.
    """
    ensure_crypto()
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise DaythreadError("an Ed25519 seed is exactly 32 bytes")
    if not isinstance(message, (bytes, bytearray)):
        raise DaythreadError("a signed message must be bytes")
    return Ed25519PrivateKey.from_private_bytes(bytes(seed)).sign(bytes(message))


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature, refusing malformed input as ``False``.

    A bad key, message or signature is a failed check, not a crash: callers
    turn it into a typed pairing refusal before writing trust.  ``crypto``
    availability is still fail-closed and raises ``crypto_unavailable``.
    """
    ensure_crypto()
    if not all(isinstance(value, (bytes, bytearray)) for value in (public_key, message, signature)):
        return False
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(
            bytes(signature), bytes(message)
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def sign_ed25519(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with a raw 32-byte Ed25519 seed (#84).

    Raises ``ValidationError`` for a wrong-length seed or non-bytes message and
    ``crypto_unavailable`` when the optional ``crypto`` extra is absent.
    """
    ensure_crypto()
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValidationError("an Ed25519 seed is exactly 32 bytes")
    if not isinstance(message, (bytes, bytearray)):
        raise ValidationError("a signed message must be bytes")
    return Ed25519PrivateKey.from_private_bytes(bytes(seed)).sign(bytes(message))


def verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature; malformed input is a ``ValidationError``.

    A syntactically valid signature that does not match returns ``False``; a
    wrong-length key or signature, or a non-bytes message, is refused as
    ``ValidationError``. The optional ``crypto`` extra is fail-closed.
    """
    ensure_crypto()
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise ValidationError("an Ed25519 public key is exactly 32 bytes")
    if not isinstance(message, (bytes, bytearray)):
        raise ValidationError("a verified message must be bytes")
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        raise ValidationError("an Ed25519 signature is exactly 64 bytes")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes(public_key))
    except ValueError:
        raise ValidationError("malformed Ed25519 public key") from None
    try:
        key.verify(bytes(signature), bytes(message))
    except InvalidSignature:
        return False
    return True


def random_bytes(length: int) -> bytes:
    return os.urandom(length)


def derive_key(passphrase: str, salt: bytes) -> bytes:
    ensure_crypto()
    return Scrypt(salt=salt, length=KEY_LENGTH, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(
        passphrase.encode("utf-8")
    )


def encrypt(passphrase: str, plaintext: bytes) -> Dict[str, str]:
    ensure_crypto()
    salt = random_bytes(16)
    nonce = random_bytes(12)
    key = derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return {
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }


def decrypt(passphrase: str, envelope: Dict[str, str]) -> bytes:
    ensure_crypto()
    try:
        salt = _unb64(envelope["salt"])
        nonce = _unb64(envelope["nonce"])
        ciphertext = _unb64(envelope["ciphertext"])
    except (KeyError, ValueError) as exc:
        raise DaythreadError("invalid encrypted envelope: {}".format(exc))
    key = derive_key(passphrase, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception:  # noqa: BLE001 - authentication failure
        raise DaythreadError("decryption failed (wrong passphrase or corrupted data)")


def encrypt_with_key(key: bytes, plaintext: bytes) -> Dict[str, str]:
    ensure_crypto()
    nonce = random_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return {"nonce": _b64(nonce), "ciphertext": _b64(ciphertext)}


def decrypt_with_key(key: bytes, nonce: str, ciphertext: str) -> bytes:
    ensure_crypto()
    try:
        return AESGCM(key).decrypt(_unb64(nonce), _unb64(ciphertext), None)
    except Exception:  # noqa: BLE001
        raise DaythreadError("decryption failed (wrong key or corrupted data)")


KEY_STORAGE_SETTING = "key.storage"
KEY_STORAGE_VALUES = ("auto", "keychain", "fallback")


def key_storage_policy(conn: Optional[sqlite3.Connection]) -> str:
    """Return the allowlisted ``key.storage`` policy (``auto`` when no db)."""
    if conn is None:
        return "auto"
    value = get_setting(conn, KEY_STORAGE_SETTING, "auto") or "auto"
    if value not in KEY_STORAGE_VALUES:
        raise ValidationError(
            "invalid key.storage {!r}; expected auto, keychain or fallback".format(value)
        )
    return value


def _read_master_file(home: Path) -> Optional[bytes]:
    path = Path(home) / "master.key"
    if not path.exists():
        return None
    key = path.read_bytes()
    if len(key) != KEY_LENGTH:
        raise DaythreadError("master.key must be {} bytes".format(KEY_LENGTH))
    return key


def _create_master_file(home: Path, key: bytes) -> bytes:
    path = Path(home) / "master.key"
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        existing = _read_master_file(home)
        if existing is None:
            raise
        return existing
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
    return key


def _set_keychain_metric(conn: Optional[sqlite3.Connection], available: bool) -> None:
    if conn is not None:
        obs.set_metric(conn, "keys.keychain_status", 1.0 if available else 0.0)


def _record_fallback(
    conn: Optional[sqlite3.Connection], mechanism: str, reason: str
) -> None:
    if conn is None:
        return
    obs.audit(
        conn,
        "keys.fallback_used",
        target="root_key",
        detail={"mechanism": mechanism, "reason": reason},
    )
    obs.incr(conn, "keys.fallback_used", 1.0)


def load_master_key_material(
    home: Path, conn: Optional[sqlite3.Connection] = None
) -> bytes:
    """Resolve or create the home's 32-byte root key under ``key.storage``.

    ``auto`` prefers a keychain entry, then an existing ``master.key``, then
    creates in the keychain when the mechanism is available and only then falls
    back to a 0600 file with explicit audit and metrics.  ``keychain`` never
    creates the file but reads an existing one for the conflict check;
    ``fallback`` never touches the keychain.
    """
    home = Path(home)
    policy = key_storage_policy(conn)
    if policy == "fallback":
        file_key = _read_master_file(home)
        if file_key is not None:
            return file_key
        return _create_master_file(home, random_bytes(KEY_LENGTH))
    backend = keychain.default_backend(home)
    available = bool(backend is not None and backend.available())
    _set_keychain_metric(conn, available)
    if policy == "keychain":
        if not available:
            raise KeyUnavailable(
                "root key storage is keychain-only and the keychain mechanism is unavailable"
            )
        entry = backend.get()
        if entry is None:
            raise KeyUnavailable(
                "root key storage is keychain-only and no keychain entry exists for this home"
            )
        file_key = _read_master_file(home)
        if file_key is not None and not hmac.compare_digest(file_key, entry):
            raise RootKeyMismatch("root key mismatch between the OS keychain and master.key")
        return entry
    if available:
        entry = backend.get()
        if entry is not None:
            file_key = _read_master_file(home)
            if file_key is not None and not hmac.compare_digest(file_key, entry):
                raise RootKeyMismatch(
                    "root key mismatch between the OS keychain and master.key"
                )
            return entry
        file_key = _read_master_file(home)
        if file_key is not None:
            _record_fallback(conn, backend.mechanism, "file_present_without_keychain_entry")
            return file_key
        key = random_bytes(KEY_LENGTH)
        backend.set(key)
        readback = backend.get()
        if readback is None or not hmac.compare_digest(readback, key):
            try:
                backend.delete()
            except Exception:  # noqa: BLE001 - best-effort rollback of a fresh entry
                pass
            raise KeychainError(
                "{} readback failed while creating the root key".format(backend.mechanism)
            )
        return key
    file_key = _read_master_file(home)
    if file_key is not None:
        _record_fallback(conn, "none", "keychain_unavailable")
        return file_key
    key = _create_master_file(home, random_bytes(KEY_LENGTH))
    _record_fallback(conn, "none", "keychain_unavailable")
    return key


def read_master_key_material(home: Path) -> Optional[bytes]:
    """Read an existing root key read-only; a keychain/file conflict is refused."""
    home = Path(home)
    backend = keychain.default_backend(home)
    entry = None
    if backend is not None and backend.available():
        entry = backend.get()
    file_key = _read_master_file(home)
    if entry is not None and file_key is not None and not hmac.compare_digest(entry, file_key):
        raise RootKeyMismatch("root key mismatch between the OS keychain and master.key")
    return entry if entry is not None else file_key


def load_or_create_master_key(
    home: Path, conn: Optional[sqlite3.Connection] = None
) -> bytes:
    ensure_crypto()
    return load_master_key_material(home, conn)


def inspect_root_key(home: Path) -> Dict[str, object]:
    """Read-only root-key storage status; never creates or writes key material."""
    home = Path(home)
    backend = keychain.default_backend(home)
    available = bool(backend is not None and backend.available())
    entry = backend.get() if available else None
    file_key = _read_master_file(home)
    if entry is not None and file_key is not None and not hmac.compare_digest(entry, file_key):
        storage, mechanism = "conflict", backend.mechanism
    elif entry is not None:
        storage, mechanism = "keychain", backend.mechanism
    elif file_key is not None:
        storage, mechanism = "fallback", "file"
    else:
        storage, mechanism = "missing", "none"
    return {
        "storage": storage,
        "mechanism": mechanism,
        "home_key_id": keychain.home_key_id(home),
        "fallback_file_present": (home / "master.key").exists(),
    }


def switch_root_key_storage(
    home: Path,
    to: str,
    conn: Optional[sqlite3.Connection] = None,
    remove_source: bool = False,
) -> Dict[str, object]:
    """Move the existing root key to ``keychain`` or ``fallback`` with readback."""
    home = Path(home)
    if to not in ("keychain", "fallback"):
        raise ValidationError("keys storage target must be keychain or fallback")
    backend = keychain.default_backend(home)
    available = bool(backend is not None and backend.available())
    entry = backend.get() if available else None
    file_key = _read_master_file(home)
    if entry is not None and file_key is not None and not hmac.compare_digest(entry, file_key):
        raise RootKeyMismatch("root key mismatch between the OS keychain and master.key")
    key = entry if entry is not None else file_key
    if key is None:
        raise ValidationError("no root key exists for this home; nothing to store")
    if entry is not None and file_key is not None:
        source = "keychain+fallback"
    elif entry is not None:
        source = "keychain"
    else:
        source = "fallback"
    if to == "keychain":
        if not available:
            raise KeyUnavailable(
                "root key storage target keychain is unavailable on this platform"
            )
        if entry is None:
            backend.set(key)
        readback = backend.get()
        if readback is None or not hmac.compare_digest(readback, key):
            if entry is None:
                try:
                    backend.delete()
                except Exception:  # noqa: BLE001 - best-effort rollback of a fresh entry
                    pass
            raise KeychainError(
                "{} readback failed; storage unchanged".format(backend.mechanism)
            )
        if remove_source and file_key is not None:
            (home / "master.key").unlink()
        mechanism = backend.mechanism
    else:
        created = file_key is None
        if created:
            _create_master_file(home, key)
        readback = _read_master_file(home)
        if readback is None or not hmac.compare_digest(readback, key):
            if created:
                try:
                    (home / "master.key").unlink()
                except OSError:
                    pass
            raise KeychainError("master.key readback failed; storage unchanged")
        if remove_source and entry is not None:
            backend.delete()
        mechanism = "file"
    if conn is not None:
        obs.audit(
            conn,
            "keys.storage_changed",
            target="root_key",
            detail={"from": source, "to": to, "mechanism": mechanism},
        )
    return {
        "from": source,
        "to": to,
        "mechanism": mechanism,
        "verified": True,
        "remove_source": bool(remove_source),
    }


class SecretVault:
    def __init__(self, conn: sqlite3.Connection, home: Path) -> None:
        self.conn = conn
        self.home = Path(home)
        self.key = load_or_create_master_key(self.home, self.conn)

    def set(self, name: str, value: str) -> None:
        if not name:
            raise ValueError("secret name is required")
        envelope = encrypt_with_key(self.key, value.encode("utf-8"))
        now = utc_now()
        self.conn.execute(
            """
            INSERT OR REPLACE INTO secrets(name, nonce, ciphertext, created_at, updated_at)
            VALUES(?, ?, ?, COALESCE((SELECT created_at FROM secrets WHERE name = ?), ?), ?)
            """,
            (name, envelope["nonce"], envelope["ciphertext"], name, now, now),
        )
        self.conn.commit()

    def get(self, name: str) -> str:
        row = self.conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise KeyError("secret not found: {}".format(name))
        return decrypt_with_key(self.key, row["nonce"], row["ciphertext"]).decode("utf-8")

    def names(self) -> List[str]:
        return [row["name"] for row in self.conn.execute("SELECT name FROM secrets ORDER BY name")]

    def delete(self, name: str) -> None:
        self.conn.execute("DELETE FROM secrets WHERE name = ?", (name,))
        self.conn.commit()

    def resolve(self, reference: str) -> Optional[str]:
        if not reference.startswith("secret:"):
            return None
        return self.get(reference[len("secret:"):])


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"))

"""Optional AES-GCM encryption and an encrypted local secret vault."""

from __future__ import annotations

import base64
import os
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .db import utc_now
from .errors import DaythreadError, ValidationError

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


def load_master_key_material(home: Path) -> bytes:
    """Read or create the home's 32-byte master key without needing AES-GCM.

    The key file is plain random bytes, so cursor signing (#106) can use the
    same rotation surface as the receipt MAC on a dependency-free install.
    Creation is ``O_EXCL`` at mode 0600; a race is resolved by reading the
    winner's key instead of overwriting it.
    """
    path = Path(home) / "master.key"
    if path.exists():
        key = path.read_bytes()
        if len(key) != KEY_LENGTH:
            raise DaythreadError("master.key must be {} bytes".format(KEY_LENGTH))
        return key
    key = random_bytes(KEY_LENGTH)
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return load_master_key_material(home)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
    return key


def load_or_create_master_key(home: Path) -> bytes:
    ensure_crypto()
    return load_master_key_material(home)


class SecretVault:
    def __init__(self, conn: sqlite3.Connection, home: Path) -> None:
        self.conn = conn
        self.home = Path(home)
        self.key = load_or_create_master_key(self.home)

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

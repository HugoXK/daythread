"""Connector bundle signing, verification and the local publisher trust registry (#84).

Slice 1 only: Ed25519 signing/verification of a connector bundle (a directory
holding ``connector.json`` plus optional adapter files), the local publisher
trust store (migration v51), and the ``dt connector sign|verify|inspect|trust``
surface. Nothing here installs, imports or executes a bundle, and nothing here
opens a socket.

The signed payload is canonical text::

    manifest <connector_schema.digest(manifest)>
    <sha256 hex>  <relative POSIX path>

The manifest contributes its canonical digest (so key order and whitespace do
not change the signature); the per-file lines cover every other regular file
sorted by POSIX relative path. ``connector.json`` and the signature file itself
(``connector.sig`` by default, or the ``--sig`` target when it is inside the
bundle) are not hashed as files. Symlinks, non-regular files, unreadable
directories, control characters in relative paths and unsafe paths are refused
with ``ValidationError``; every file is opened with ``O_NOFOLLOW`` and checked
through ``fstat`` so a checked entry is the entry that is hashed.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from . import connector_schema, crypto, obs
from .db import utc_now
from .errors import (
    InvalidSignature,
    NotFoundError,
    PolicyDeniedError,
    ValidationError,
)

SIGNATURE_FORMAT = "daythread.connector.signature.v1"
SIGNATURE_FILE = "connector.sig"
MANIFEST_FILE = "connector.json"
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_SEED_BYTES = 4096
MAX_REASON_CHARS = 200
MAX_NAME_CHARS = 80
TRUST_STATES = ("pending", "trusted", "revoked")

AUDIT_PUBLISHER_TRUSTED = "connector.publisher_trusted"
AUDIT_UNSIGNED_ALLOWED = "connector.unsigned_allowed"
AUDIT_PUBLISHER_REVOKED = "connector.publisher_revoked"

_HEX = re.compile(r"^[0-9a-f]+$")


#: A bundle signature that is missing, malformed or does not verify. It maps
#: to the existing catalogued ``invalid_signature`` code (exit 5) while staying
#: a ``ValidationError`` for the command boundary. One shared exception class
#: per code is enforced by tests/test_error_contract.py (#84).
InvalidBundleSignature = InvalidSignature


def fingerprint(public_key: bytes) -> str:
    """Lowercase hex sha256 of a raw 32-byte Ed25519 public key."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise ValidationError("an Ed25519 public key is exactly 32 bytes")
    return hashlib.sha256(bytes(public_key)).hexdigest()


def parse_public_key_hex(text: str) -> bytes:
    """Decode a 32-byte public key given as 64 hex characters."""
    if not isinstance(text, str):
        raise ValidationError("a public key must be hex text (64 characters)")
    raw = text.strip()
    if len(raw) != 64 or any(char not in "0123456789abcdefABCDEF" for char in raw):
        raise ValidationError(
            "a public key must be exactly 64 hex characters (32 bytes), never a prefix"
        )
    return bytes.fromhex(raw)


def _parse_fingerprint_hex(text: str) -> str:
    if not isinstance(text, str):
        raise ValidationError("a publisher fingerprint must be 64 lowercase hex characters")
    raw = text.strip().lower()
    if len(raw) != 64 or any(char not in "0123456789abcdef" for char in raw):
        raise ValidationError("a publisher fingerprint must be 64 lowercase hex characters")
    return raw


def load_seed_file(path: Path) -> bytes:
    """Read a 32-byte Ed25519 seed from a hex file that is no wider than 0600."""
    target = Path(path).expanduser()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError:
        raise NotFoundError("seed file not found: {}".format(target)) from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValidationError("refusing a symlink as a seed file: {}".format(target)) from None
        raise ValidationError(
            "seed file cannot be opened: {} ({})".format(target, exc.strerror or exc)
        ) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("seed file is not a regular file: {}".format(target))
        mode = stat.S_IMODE(info.st_mode)
        if mode & ~0o600:
            raise PolicyDeniedError(
                "seed file {} has mode {:04o}; it must not be wider than 0600".format(target, mode)
            )
        if info.st_size > MAX_SEED_BYTES:
            raise ValidationError("seed file is larger than {} bytes".format(MAX_SEED_BYTES))
        try:
            handle = os.fdopen(fd, "rb")
        except OSError as exc:
            raise ValidationError(
                "seed file cannot be read: {} ({})".format(target, exc.strerror or exc)
            ) from None
        fd = -1
        try:
            with handle:
                data = handle.read(MAX_SEED_BYTES + 1)
        except OSError as exc:
            raise ValidationError(
                "seed file cannot be read: {} ({})".format(target, exc.strerror or exc)
            ) from None
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_SEED_BYTES:
        raise ValidationError("seed file is larger than {} bytes".format(MAX_SEED_BYTES))
    try:
        raw = data.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValidationError("seed file must contain ASCII hex text") from None
    if len(raw) != 64 or any(char not in "0123456789abcdefABCDEF" for char in raw):
        raise ValidationError(
            "seed file must contain exactly 64 hex characters (a 32-byte Ed25519 seed)"
        )
    return bytes.fromhex(raw)


def _inside_relative(bundle: Path, path: Optional[Path]) -> Optional[str]:
    if path is None:
        return None
    bundle_abs = Path(os.path.abspath(str(bundle)))
    path_abs = Path(os.path.abspath(str(Path(path).expanduser())))
    try:
        rel = path_abs.relative_to(bundle_abs)
    except ValueError:
        return None
    return rel.as_posix()


def _has_control_char(text: str) -> bool:
    return any(ord(char) < 0x20 or ord(char) == 0x7F for char in text)


def _collect_files(bundle: Path, sig_rel: Optional[str]) -> List[Tuple[str, Path, os.stat_result]]:
    files: List[Tuple[str, Path, os.stat_result]] = []

    def on_walk_error(exc: OSError) -> None:
        target = getattr(exc, "filename", None) or str(bundle)
        raise ValidationError(
            "connector bundle directory cannot be read: {} ({})".format(
                target, exc.strerror or exc
            )
        )

    for root, dirs, names in os.walk(
        str(bundle), topdown=True, onerror=on_walk_error, followlinks=False
    ):
        root_path = Path(root)
        for dirname in list(dirs):
            candidate = root_path / dirname
            if candidate.is_symlink():
                raise ValidationError(
                    "refusing a symlink in connector bundle: {}".format(candidate)
                )
        for name in sorted(names):
            candidate = root_path / name
            rel = candidate.relative_to(bundle).as_posix()
            if _has_control_char(rel):
                raise ValidationError(
                    "refusing a control character in connector bundle path: {!r}".format(rel)
                )
            parts = PurePosixPath(rel).parts
            if os.path.isabs(rel) or ".." in parts:
                raise ValidationError(
                    "refusing an unsafe path in connector bundle: {}".format(rel)
                )
            try:
                info = os.lstat(str(candidate))
            except OSError as exc:
                raise ValidationError(
                    "connector bundle entry cannot be inspected: {} ({})".format(
                        rel, exc.strerror or exc
                    )
                ) from None
            if stat.S_ISLNK(info.st_mode):
                raise ValidationError(
                    "refusing a symlink in connector bundle: {}".format(candidate)
                )
            if not stat.S_ISREG(info.st_mode):
                raise ValidationError(
                    "refusing a non-regular file in connector bundle: {}".format(candidate)
                )
            if rel == MANIFEST_FILE:
                continue
            if rel == SIGNATURE_FILE or (sig_rel is not None and rel == sig_rel):
                continue
            files.append((rel, candidate, info))
    files.sort(key=lambda item: item[0])
    return files


def _hash_file(
    path: Path, display: str, expected: Optional[os.stat_result] = None
) -> Tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValidationError(
                "refusing a symlink in connector bundle: {}".format(path)
            ) from None
        raise ValidationError(
            "connector bundle file cannot be opened: {} ({})".format(
                display, exc.strerror or exc
            )
        ) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError(
                "refusing a non-regular file in connector bundle: {}".format(path)
            )
        if expected is not None and (info.st_dev, info.st_ino) != (
            expected.st_dev,
            expected.st_ino,
        ):
            raise ValidationError(
                "connector bundle entry changed while it was opened: {}".format(display)
            )
        try:
            handle = os.fdopen(fd, "rb")
        except OSError as exc:
            raise ValidationError(
                "connector bundle file cannot be read: {} ({})".format(
                    display, exc.strerror or exc
                )
            ) from None
        fd = -1
        try:
            with handle:
                for block in iter(lambda: handle.read(65536), b""):
                    digest.update(block)
                    size += len(block)
        except OSError as exc:
            raise ValidationError(
                "connector bundle file cannot be read: {} ({})".format(
                    display, exc.strerror or exc
                )
            ) from None
    finally:
        if fd >= 0:
            os.close(fd)
    return digest.hexdigest(), size


def bundle_payload(
    bundle_dir: Path, sig_path: Optional[Path] = None
) -> Dict[str, Any]:
    """Load and validate a bundle; return its canonical payload and parts."""
    bundle = Path(bundle_dir).expanduser()
    try:
        info = os.lstat(str(bundle))
    except FileNotFoundError:
        raise NotFoundError("connector bundle not found: {}".format(bundle)) from None
    except OSError as exc:
        raise ValidationError(
            "connector bundle cannot be inspected: {} ({})".format(
                bundle, exc.strerror or exc
            )
        ) from None
    if stat.S_ISLNK(info.st_mode):
        raise ValidationError("refusing a symlink as a connector bundle: {}".format(bundle))
    if not stat.S_ISDIR(info.st_mode):
        raise ValidationError("connector bundle is not a directory: {}".format(bundle))

    manifest, manifest_digest = connector_schema.load_manifest(bundle / MANIFEST_FILE)

    effective_sig = Path(sig_path).expanduser() if sig_path is not None else bundle / SIGNATURE_FILE
    sig_rel = _inside_relative(bundle, effective_sig)
    if sig_rel is not None:
        if _has_control_char(sig_rel):
            raise ValidationError(
                "refusing a control character in signature path: {!r}".format(sig_rel)
            )
        parts = PurePosixPath(sig_rel).parts
        if os.path.isabs(sig_rel) or ".." in parts:
            raise ValidationError("refusing an unsafe signature path: {}".format(sig_path))

    files = _collect_files(bundle, sig_rel)
    file_lines: List[str] = []
    entries: List[Dict[str, Any]] = []
    for rel, path, info in files:
        file_hash, size = _hash_file(path, rel, info)
        file_lines.append("{}  {}\n".format(file_hash, rel))
        entries.append({"path": rel, "sha256": file_hash, "size": size})

    adapter_block = "".join(file_lines)
    payload = ("manifest {}\n".format(manifest_digest) + adapter_block).encode("utf-8")
    adapter_hash = hashlib.sha256(adapter_block.encode("utf-8")).hexdigest()
    return {
        "bundle": bundle,
        "manifest": manifest,
        "manifest_hash": manifest_digest,
        "adapter_hash": adapter_hash,
        "files": entries,
        "payload": payload,
        "signature_path": effective_sig,
        "signature_rel": sig_rel,
    }


def _write_atomic(path: Path, text: str) -> None:
    parent = path.parent
    if not parent.is_dir():
        raise ValidationError("signature output directory does not exist: {}".format(parent))
    tmp_name = None
    try:
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(parent), prefix=".connector-sig-", delete=False
        )
        tmp_name = handle.name
        with handle:
            handle.write(text)
        os.replace(tmp_name, str(path))
        tmp_name = None
    except OSError as exc:
        raise ValidationError(
            "signature file cannot be written: {} ({})".format(path, exc.strerror or exc)
        ) from None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def sign_bundle(bundle_dir: Path, key_path: Path, out_path: Optional[Path] = None) -> Dict[str, Any]:
    """Sign one bundle's canonical payload with a raw Ed25519 seed file."""
    bundle = Path(bundle_dir).expanduser()
    seed = load_seed_file(Path(key_path))
    out = (
        Path(out_path).expanduser()
        if out_path is not None
        else bundle / SIGNATURE_FILE
    )
    if os.path.abspath(str(out)) == os.path.abspath(str(bundle / MANIFEST_FILE)):
        raise ValidationError(
            "signature output cannot overwrite the manifest {}".format(MANIFEST_FILE)
        )
    if os.path.abspath(str(out)) == os.path.abspath(str(Path(key_path).expanduser())):
        raise ValidationError("signature output cannot overwrite the seed file")
    info = bundle_payload(bundle, sig_path=out)
    public_key = crypto.public_key_from_seed(seed)
    signature = crypto.sign_ed25519(seed, info["payload"])
    document = {
        "format": SIGNATURE_FORMAT,
        "publisher": fingerprint(public_key),
        "public_key": public_key.hex(),
        "signature": signature.hex(),
    }
    _write_atomic(out, json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return {
        "ok": True,
        "bundle": str(bundle),
        "signature": str(out),
        "publisher": document["publisher"],
        "connector_id": info["manifest"]["id"],
        "version": info["manifest"]["version"],
        "manifest_hash": info["manifest_hash"],
        "adapter_hash": info["adapter_hash"],
    }


def read_signature(path: Path) -> Optional[Dict[str, Any]]:
    """Read one signature artifact; ``None`` when the file does not exist."""
    target = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValidationError(
                "refusing a symlink as a signature file: {}".format(target)
            ) from None
        raise ValidationError(
            "signature file cannot be opened: {} ({})".format(
                target, exc.strerror or exc
            )
        ) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("signature file is not a regular file: {}".format(target))
        if info.st_size > MAX_SIGNATURE_BYTES:
            raise InvalidBundleSignature(
                "signature file is larger than {} bytes".format(MAX_SIGNATURE_BYTES)
            )
        try:
            handle = os.fdopen(fd, "rb")
        except OSError:
            raise InvalidBundleSignature("signature file is unreadable or not UTF-8") from None
        fd = -1
        try:
            with handle:
                data = handle.read(MAX_SIGNATURE_BYTES + 1)
        except OSError:
            raise InvalidBundleSignature("signature file is unreadable or not UTF-8") from None
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_SIGNATURE_BYTES:
        raise InvalidBundleSignature(
            "signature file is larger than {} bytes".format(MAX_SIGNATURE_BYTES)
        )
    try:
        raw = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidBundleSignature("signature file is unreadable or not UTF-8") from None
    try:
        document = json.loads(raw)
    except ValueError:
        raise InvalidBundleSignature("signature file is not a JSON document") from None
    required = {"format", "publisher", "public_key", "signature"}
    if not isinstance(document, dict) or set(document) != required:
        raise InvalidBundleSignature(
            "signature file must be an object with exactly {}".format(
                ", ".join(sorted(required))
            )
        )
    if document["format"] != SIGNATURE_FORMAT:
        raise InvalidBundleSignature(
            "unsupported signature format: {!r}".format(document["format"])
        )
    public_hex = document["public_key"]
    signature_hex = document["signature"]
    publisher = document["publisher"]
    if (
        not isinstance(public_hex, str)
        or len(public_hex) != 64
        or not _HEX.match(public_hex)
    ):
        raise InvalidBundleSignature(
            "invalid signature file: public_key must be 64 lowercase hex characters"
        )
    if (
        not isinstance(signature_hex, str)
        or len(signature_hex) != 128
        or not _HEX.match(signature_hex)
    ):
        raise InvalidBundleSignature(
            "invalid signature file: signature must be 128 lowercase hex characters"
        )
    if (
        not isinstance(publisher, str)
        or len(publisher) != 64
        or not _HEX.match(publisher)
    ):
        raise InvalidBundleSignature(
            "invalid signature file: publisher must be 64 lowercase hex characters"
        )
    public_key = bytes.fromhex(public_hex)
    if fingerprint(public_key) != publisher:
        raise InvalidBundleSignature(
            "signature publisher fingerprint does not match its public key"
        )
    return {
        "publisher": publisher,
        "public_key": public_key,
        "signature": bytes.fromhex(signature_hex),
    }


def _publisher_row(conn: Any, pub_fingerprint: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT fingerprint, name, trust, first_seen, revoked_at "
        "FROM connector_publishers WHERE fingerprint = ?",
        (pub_fingerprint,),
    ).fetchone()
    if row is None:
        return None
    return {key: row[key] for key in ("fingerprint", "name", "trust", "first_seen", "revoked_at")}


def _record_signature(
    conn: Any,
    manifest: Dict[str, Any],
    manifest_hash: str,
    adapter_hash: str,
    parsed: Dict[str, Any],
) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO connector_signatures("
        "connector_id, version, manifest_hash, adapter_hash, signature, publisher, created_at"
        ") VALUES(?, ?, ?, ?, ?, ?, ?)",
        (
            manifest["id"],
            manifest["version"],
            manifest_hash,
            adapter_hash,
            parsed["signature"].hex(),
            parsed["publisher"],
            utc_now(),
        ),
    )


def add_publisher(conn: Any, name: str, key_hex: str, actor: str = "user") -> Dict[str, Any]:
    """Add (or re-affirm) a trusted publisher; revoked fingerprints stay revoked."""
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("publisher name is required")
    clean_name = name.strip()
    if len(clean_name) > MAX_NAME_CHARS:
        raise ValidationError(
            "publisher name must be at most {} characters (got {})".format(
                MAX_NAME_CHARS, len(clean_name)
            )
        )
    public_key = parse_public_key_hex(key_hex)
    pub_fingerprint = fingerprint(public_key)
    row = _publisher_row(conn, pub_fingerprint)
    if row is not None and row["trust"] == "revoked":
        raise PolicyDeniedError(
            "publisher {} is revoked; trust add cannot resurrect a revoked fingerprint".format(
                pub_fingerprint
            )
        )
    if row is None:
        conn.execute(
            "INSERT INTO connector_publishers(fingerprint, name, trust, first_seen, revoked_at) "
            "VALUES(?, ?, 'trusted', ?, NULL)",
            (pub_fingerprint, clean_name, utc_now()),
        )
    else:
        conn.execute(
            "UPDATE connector_publishers SET name = ?, trust = 'trusted' WHERE fingerprint = ?",
            (clean_name, pub_fingerprint),
        )
    obs.audit(
        conn,
        AUDIT_PUBLISHER_TRUSTED,
        actor=actor,
        target=pub_fingerprint,
        detail={"name": clean_name, "trust": "trusted"},
    )
    updated = _publisher_row(conn, pub_fingerprint)
    assert updated is not None
    return updated


def list_publishers(conn: Any) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT fingerprint, name, trust, first_seen, revoked_at "
        "FROM connector_publishers ORDER BY fingerprint"
    ).fetchall()
    return [
        {key: row[key] for key in ("fingerprint", "name", "trust", "first_seen", "revoked_at")}
        for row in rows
    ]


def revoke_publisher(conn: Any, fingerprint_hex: str, actor: str = "user") -> Dict[str, Any]:
    """One-way revocation: ``revoked_at`` is set once and never cleared."""
    pub_fingerprint = _parse_fingerprint_hex(fingerprint_hex)
    row = _publisher_row(conn, pub_fingerprint)
    if row is None:
        raise NotFoundError("unknown publisher fingerprint: {}".format(pub_fingerprint))
    if row["trust"] != "revoked":
        conn.execute(
            "UPDATE connector_publishers SET trust = 'revoked', revoked_at = ? "
            "WHERE fingerprint = ?",
            (utc_now(), pub_fingerprint),
        )
        obs.audit(
            conn,
            AUDIT_PUBLISHER_REVOKED,
            actor=actor,
            target=pub_fingerprint,
            detail={"name": row["name"]},
        )
    updated = _publisher_row(conn, pub_fingerprint)
    assert updated is not None
    return updated


def _promote_pending(conn: Any, row: Dict[str, Any], actor: str) -> Dict[str, Any]:
    conn.execute(
        "UPDATE connector_publishers SET trust = 'trusted' WHERE fingerprint = ?",
        (row["fingerprint"],),
    )
    obs.audit(
        conn,
        AUDIT_PUBLISHER_TRUSTED,
        actor=actor,
        target=row["fingerprint"],
        detail={"name": row["name"], "trust": "trusted", "via": "trust_on_first_use"},
        commit=False,
    )
    updated = _publisher_row(conn, row["fingerprint"])
    assert updated is not None
    return updated


def _tofu_first_use(conn: Any, pub_fingerprint: str, actor: str) -> Dict[str, Any]:
    conn.execute(
        "INSERT OR IGNORE INTO connector_publishers(fingerprint, name, trust, first_seen, revoked_at) "
        "VALUES(?, ?, 'pending', ?, NULL)",
        (pub_fingerprint, pub_fingerprint, utc_now()),
    )
    row = _publisher_row(conn, pub_fingerprint)
    assert row is not None
    if row["trust"] == "revoked":
        raise PolicyDeniedError(
            "publisher {} is revoked; trust-on-first-use cannot override a revocation".format(
                pub_fingerprint
            )
        )
    if row["trust"] == "trusted":
        return row
    if row["trust"] != "pending":
        raise PolicyDeniedError(
            "publisher {} has unknown trust state {!r}; fail closed".format(
                pub_fingerprint, row["trust"]
            )
        )
    return _promote_pending(conn, row, actor)


def verify_bundle(
    conn: Any,
    bundle_dir: Path,
    sig_path: Optional[Path] = None,
    *,
    trust_on_first_use: bool = False,
    allow_unsigned: bool = False,
    reason: Optional[str] = None,
    actor: str = "user",
) -> Dict[str, Any]:
    """Run the fail-closed verify gate for one bundle."""
    reason_text: Optional[str] = None
    if allow_unsigned:
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError(
                "--allow-unsigned requires a non-empty --reason (at most {} characters)".format(
                    MAX_REASON_CHARS
                )
            )
        reason_text = reason.strip()
        if len(reason_text) > MAX_REASON_CHARS:
            raise ValidationError(
                "--allow-unsigned --reason must be at most {} characters (got {})".format(
                    MAX_REASON_CHARS, len(reason_text)
                )
            )

    info = bundle_payload(Path(bundle_dir), sig_path=sig_path)
    manifest = info["manifest"]
    parsed = read_signature(info["signature_path"])

    base = {
        "ok": True,
        "bundle": str(info["bundle"]),
        "connector_id": manifest["id"],
        "name": manifest.get("name", ""),
        "version": manifest["version"],
        "manifest_hash": info["manifest_hash"],
        "adapter_hash": info["adapter_hash"],
    }

    if parsed is None:
        if not allow_unsigned:
            raise InvalidBundleSignature(
                "bundle {} is unsigned; provide a signature file or pass "
                "--allow-unsigned --reason <text>".format(info["bundle"])
            )
        obs.audit(
            conn,
            AUDIT_UNSIGNED_ALLOWED,
            actor=actor,
            target=manifest["id"],
            detail={
                "version": manifest["version"],
                "manifest_hash": info["manifest_hash"],
                "adapter_hash": info["adapter_hash"],
                "reason": reason_text,
            },
        )
        return dict(
            base,
            status="allowed_unsigned",
            publisher=None,
            reason=reason_text,
        )

    pub_fingerprint = parsed["publisher"]
    valid = False
    try:
        valid = crypto.verify_ed25519(
            parsed["public_key"], info["payload"], parsed["signature"]
        )
    except crypto.CryptoUnavailable:
        raise
    except ValidationError as exc:
        raise InvalidBundleSignature("invalid signature: {}".format(exc)) from None
    if not valid:
        raise InvalidBundleSignature(
            "signature does not verify against the bundle payload"
        )

    row = _publisher_row(conn, pub_fingerprint)
    if row is not None and row["trust"] == "revoked":
        raise PolicyDeniedError(
            "publisher {} ({}) is revoked; bundle refused".format(row["name"], pub_fingerprint)
        )
    status = "verified"
    if row is None:
        if not trust_on_first_use:
            raise PolicyDeniedError(
                "unknown publisher {}; add it with `dt connector trust add <name> --key <hex>` "
                "or pass --trust-on-first-use".format(pub_fingerprint)
            )
        row = _tofu_first_use(conn, pub_fingerprint, actor)
        status = "trust_on_first_use"
    elif row["trust"] == "trusted":
        status = "verified"
    elif row["trust"] == "pending":
        if not trust_on_first_use:
            raise PolicyDeniedError(
                "publisher {} is pending, not trusted; run `dt connector trust add <name> --key <hex>` "
                "or pass --trust-on-first-use".format(pub_fingerprint)
            )
        row = _promote_pending(conn, row, actor)
        status = "trust_on_first_use"
    else:
        raise PolicyDeniedError(
            "publisher {} has unknown trust state {!r}; fail closed".format(
                pub_fingerprint, row["trust"]
            )
        )

    _record_signature(
        conn, manifest, info["manifest_hash"], info["adapter_hash"], parsed
    )
    conn.commit()
    return dict(
        base,
        status=status,
        publisher={
            "fingerprint": row["fingerprint"],
            "name": row["name"],
            "trust": row["trust"],
        },
    )


def inspect_bundle(
    conn: Any, bundle_dir: Path, sig_path: Optional[Path] = None
) -> Dict[str, Any]:
    """Report a bundle's manifest, declared risks/data classes and signature state."""
    info = bundle_payload(Path(bundle_dir), sig_path=sig_path)
    manifest = info["manifest"]
    actions = [
        {"name": action["name"], "risk": action["risk"]}
        for action in manifest.get("actions", [])
    ]
    risk_classes = sorted({action["risk"] for action in actions})
    data_classes = (
        [manifest["data_classification"]]
        if manifest.get("data_classification")
        else []
    )

    signature: Dict[str, Any]
    parsed: Optional[Dict[str, Any]] = None
    failure: Optional[str] = None
    try:
        parsed = read_signature(info["signature_path"])
    except crypto.CryptoUnavailable:
        raise
    except InvalidBundleSignature as exc:
        failure = str(exc)
        parsed = None
    if failure is not None:
        signature = {"state": "invalid", "publisher": None, "reason": failure}
    elif parsed is None:
        signature = {"state": "unsigned", "publisher": None}
    else:
        pub_fingerprint = parsed["publisher"]
        row = _publisher_row(conn, pub_fingerprint)
        publisher = {
            "fingerprint": pub_fingerprint,
            "name": row["name"] if row is not None else None,
            "trust": row["trust"] if row is not None else "unknown",
        }
        valid = False
        invalid_reason: Optional[str] = None
        try:
            valid = crypto.verify_ed25519(
                parsed["public_key"], info["payload"], parsed["signature"]
            )
        except crypto.CryptoUnavailable:
            raise
        except ValidationError as exc:
            invalid_reason = str(exc)
        if valid:
            signature = {"state": "valid", "publisher": publisher}
        else:
            signature = {
                "state": "invalid",
                "publisher": publisher,
                "reason": invalid_reason or "signature does not verify against the bundle payload",
            }

    return {
        "ok": True,
        "bundle": str(info["bundle"]),
        "manifest": {
            "id": manifest["id"],
            "name": manifest.get("name", ""),
            "version": manifest["version"],
            "digest": info["manifest_hash"],
            "scopes": list(manifest.get("scopes", [])),
            "actions": actions,
            "risk_classes": risk_classes,
            "data_classes": data_classes,
        },
        "manifest_hash": info["manifest_hash"],
        "adapter_hash": info["adapter_hash"],
        "signature": signature,
    }

"""Optional whole-database SQLCipher encryption: detection, check and fail-closed open."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import crypto, obs
from .db import DatabaseEncryptionError, _connect_plain
from .errors import DaythreadError, ValidationError

SETTING = "db.encryption"
MODES = ("plaintext", "sqlcipher")
PLAINTEXT_HEADER = b"SQLite format 3\x00"
SIDECAR_SUFFIX = ".encryption"


def validate_mode(value: str) -> str:
    if value not in MODES:
        raise ValidationError("invalid db.encryption {!r}; expected plaintext or sqlcipher".format(value))
    return value


def pragma_key(key: bytes) -> str:
    """The raw-key PRAGMA applied before any other statement on a keyed open."""
    return 'PRAGMA key = "x\'{}\'"'.format(key.hex())


class _Driver:
    def __init__(self, name: str, cipher_version: str, connect_fn: Any) -> None:
        self.name = name
        self.cipher_version = cipher_version
        self._connect_fn = connect_fn
        self.last_pragma: Optional[str] = None

    def connect(self, path: Path, timeout: float = 5.0) -> sqlite3.Connection:
        conn = self._connect_fn(str(path), timeout=timeout)
        conn.row_factory = sqlite3.Row
        return conn

    def apply_key(self, conn: sqlite3.Connection, key: bytes) -> None:
        self.last_pragma = pragma_key(key)
        conn.execute(self.last_pragma)


def default_driver() -> Optional[_Driver]:
    """Detect SQLCipher: stdlib sqlite3 first, then pinned pysqlcipher3."""
    for name in ("sqlite3", "pysqlcipher3"):
        try:
            if name == "sqlite3":
                module = sqlite3
            else:
                from pysqlcipher3 import dbapi2 as module
            conn = module.connect(":memory:")
            try:
                row = conn.execute("PRAGMA cipher_version").fetchone()
            finally:
                conn.close()
            version = row[0] if row is not None and row[0] else None
        except Exception:  # noqa: BLE001 - absent pragma or extra means absent
            continue
        if version:
            return _Driver(name, str(version), module.connect)
    return None


def sidecar_path(db_path: Path) -> Path:
    return Path(str(db_path) + SIDECAR_SUFFIX)


def _read_sidecar(db_path: Path) -> Optional[str]:
    path = sidecar_path(db_path)
    if not path.exists():
        return None
    try:
        return validate_mode(path.read_text(encoding="utf-8").strip())
    except OSError as exc:
        raise DatabaseEncryptionError("cannot read encryption setting {}: {}".format(path, exc))


def _write_text_atomic(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_config(db_path: Path, mode: str) -> None:
    """Persist the bootstrap encryption setting beside the database."""
    value = validate_mode(mode)
    _write_text_atomic(sidecar_path(Path(db_path)), value + "\n")


def _settings_mode(conn: sqlite3.Connection) -> Optional[str]:
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (SETTING,)).fetchone()
    except sqlite3.Error:
        return None
    if row is None:
        return None
    return validate_mode(row[0])


def _probe_plaintext(path: Path) -> Tuple[bool, Optional[str]]:
    """Probe the file through SQLite's own VFS, never a raw open of the DB.

    Opening the database file directly in Python would close an unrelated file
    descriptor to the same inode and, under POSIX record locking, drop the
    locks held by live SQLite connections in this process.  SQLite's read-only
    opener keeps WAL coordination intact (it may create/refresh `-shm`); a keyed
    open may recover a pending `-wal` into the DB (standard SQLite WAL behaviour).
    """
    if not path.exists() or path.stat().st_size == 0:
        return True, None
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        if not Path(str(path) + "-wal").exists():
            uri += "&immutable=1"
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
            return True, _settings_mode(conn)
        finally:
            conn.close()
    except ValidationError:
        raise
    except (sqlite3.Error, OSError):
        return False, None


def _root_key(home: Path) -> bytes:
    try:
        key = crypto.read_master_key_material(home)
    except (DaythreadError, OSError):
        raise DatabaseEncryptionError("home root key is unavailable; unlock the keychain or restore master.key") from None
    if key is None:
        raise DatabaseEncryptionError("no home root key exists for {}; cannot open a SQLCipher database".format(home))
    return key


def _keyed_connect(
    driver: _Driver,
    path: Path,
    key: bytes,
    timeout: float = 5.0,
    wal: bool = False,
) -> sqlite3.Connection:
    try:
        conn = driver.connect(path, timeout)
    except Exception as exc:  # noqa: BLE001 - driver/open failure
        raise DatabaseEncryptionError("cannot open encrypted database {} (wrong key, wrong driver, or corrupt file)".format(path)) from exc
    try:
        driver.apply_key(conn, key)
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        conn.execute("PRAGMA busy_timeout = 5000")
        if wal:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
    except Exception as exc:  # noqa: BLE001 - key/driver verification failure
        try:
            conn.close()
        except Exception:
            pass
        raise DatabaseEncryptionError("cannot open encrypted database {} (wrong key, wrong driver, or corrupt file)".format(path)) from exc
    return conn


def _emit_checked(
    conn: sqlite3.Connection, actual: str, configured: str, driver: Optional[_Driver]
) -> None:
    try:
        has_audit = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit'"
        ).fetchone()
        if has_audit is None:
            return
        obs.audit(conn, "db.encryption_checked", target="database", detail={
            "actual": actual,
            "configured": configured,
            "driver": driver.name if driver is not None else "absent",
        })
        obs.set_metrics(conn, {
            "db.encryption_state": 1.0 if actual == "sqlcipher" else 0.0,
            "db.cipher_available": 1.0 if driver is not None else 0.0,
        })
    except sqlite3.Error:
        pass


def open_database(
    db_path: Path,
    home: Path,
    timeout: float = 5.0,
    driver: Optional[_Driver] = None,
) -> sqlite3.Connection:
    path = Path(db_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DatabaseEncryptionError("cannot open {}: {}".format(path, exc)) from exc
    sidecar = _read_sidecar(path)
    if sidecar != "sqlcipher":
        try:
            conn = _connect_plain(path, timeout)
        except sqlite3.DatabaseError as exc:
            if "file is not a database" not in str(exc).lower():
                raise
            if sidecar == "plaintext":
                raise DatabaseEncryptionError("db.encryption is plaintext but {} is encrypted; refusing to open".format(path)) from None
            return _open_encrypted(path, home, timeout, driver)
        try:
            row_mode = _settings_mode(conn)
            if sidecar is not None and row_mode is not None and sidecar != row_mode:
                raise DatabaseEncryptionError("db.encryption sidecar and settings disagree for {}; refusing to open".format(path))
            configured = sidecar if sidecar is not None else (row_mode or "plaintext")
            if configured == "sqlcipher":
                raise DatabaseEncryptionError("db.encryption is sqlcipher but {} is plaintext; refusing to open".format(path))
            if sidecar is not None or row_mode is not None:
                drv = driver if driver is not None else default_driver()
                _emit_checked(conn, "plaintext", "plaintext", drv)
        except Exception:
            conn.close()
            raise
        return conn
    return _open_encrypted(path, home, timeout, driver)


def _open_encrypted(
    path: Path,
    home: Path,
    timeout: float,
    driver: Optional[_Driver],
) -> sqlite3.Connection:
    drv = driver or default_driver()
    if drv is None:
        raise DatabaseEncryptionError("SQLCipher driver is unavailable; install daythread[sqlcipher] or use a SQLCipher-enabled sqlite3")
    key = _root_key(home)
    conn = _keyed_connect(drv, path, key, timeout, wal=True)
    try:
        row_mode = _settings_mode(conn)
    except Exception:
        conn.close()
        raise
    sidecar = _read_sidecar(path)
    if sidecar is not None and row_mode is not None and sidecar != row_mode:
        conn.close()
        raise DatabaseEncryptionError("db.encryption sidecar and settings disagree for {}; refusing to open".format(path))
    configured = sidecar if sidecar is not None else (row_mode or "plaintext")
    if configured != "sqlcipher":
        conn.close()
        raise DatabaseEncryptionError("db.encryption is plaintext but {} is encrypted; refusing to open".format(path))
    _emit_checked(conn, "sqlcipher", "sqlcipher", drv)
    return conn


def check(
    db_path: Path, home: Path, driver: Optional[_Driver] = None
) -> Dict[str, Any]:
    """Read-only inspection of driver, configured mode and actual database state."""
    path = Path(db_path)
    drv = driver or default_driver()
    sidecar = _read_sidecar(path)
    row_mode: Optional[str] = None
    plaintext, row_mode = _probe_plaintext(path)
    actual = "plaintext" if plaintext else "unknown"
    if not plaintext and drv is not None:
        key: Optional[bytes]
        try:
            key = crypto.read_master_key_material(home)
        except (DaythreadError, OSError):
            key = None
        if key is not None:
            conn = None
            try:
                conn = _keyed_connect(drv, path, key, 5.0, wal=False)
                actual = "sqlcipher"
                row_mode = _settings_mode(conn)
            except DatabaseEncryptionError:
                actual = "unknown"
            except ValidationError:
                raise
            except DaythreadError:
                actual = "unknown"
            finally:
                if conn is not None:
                    conn.close()
    configured = sidecar if sidecar is not None else (row_mode or "plaintext")
    consistent = sidecar is None or row_mode is None or sidecar == row_mode
    ok = (actual == configured and actual in MODES and consistent
          and (configured != "sqlcipher" or drv is not None))
    return {
        "driver": drv.name if drv is not None else "absent",
        "cipher_version": drv.cipher_version if drv is not None else None,
        "configured": configured,
        "database": actual,
        "ok": bool(ok),
    }


"""Optional whole-database SQLCipher encryption: detection, check, open and conversion."""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import stat
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import crypto, obs
from .db import DatabaseEncryptionError, _connect_plain
from .errors import DaythreadError, ValidationError

SETTING = "db.encryption"
MODES = ("plaintext", "sqlcipher")
PLAINTEXT_HEADER = b"SQLite format 3\x00"
SIDECAR_SUFFIX = ".encryption"
WARNING = (
    "keep the verified backup and the home root key; losing both makes a "
    "SQLCipher database unrecoverable"
)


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


def _create_private_backup(path: Path) -> Tuple[int, int]:
    """Create an exclusive, non-symlink backup file at mode 0600."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError:
        raise ValidationError("backup path already exists: {}".format(path)) from None
    except OSError as exc:
        raise ValidationError("backup path must be a new private file: {} ({})".format(path, exc)) from None
    try:
        os.fchmod(fd, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValidationError("backup path must be a private 0600 regular file: {}".format(path))
    except Exception:
        os.close(fd)
        path.unlink(missing_ok=True)
        raise
    return fd, info.st_ino


def _verify_private_backup(path: Path, inode: int) -> None:
    """Refuse a backup swapped for a symlink, replaced inode or wider mode."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise DatabaseEncryptionError("backup file disappeared during conversion: {}".format(path)) from exc
    if not stat.S_ISREG(info.st_mode):
        raise ValidationError("backup path must be a regular file: {}".format(path))
    if info.st_ino != inode:
        raise ValidationError("backup path changed during conversion: {}".format(path))
    if stat.S_IMODE(info.st_mode) != 0o600 or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValidationError("backup file must be mode 0600: {}".format(path))


def _backup_plain_database(source: sqlite3.Connection, backup_path: Path) -> None:
    """Write a private exclusive plaintext backup and clean it up on failure."""
    fd, inode = _create_private_backup(backup_path)
    os.close(fd)
    try:
        _verify_private_backup(backup_path, inode)
        dst = sqlite3.connect(str(backup_path))
        try:
            source.backup(dst)
        finally:
            dst.close()
        _verify_private_backup(backup_path, inode)
    except Exception:
        backup_path.unlink(missing_ok=True)
        raise


def _backup_encrypted_file(path: Path, backup_path: Path) -> None:
    """Copy the encrypted database to a private exclusive backup atomically."""
    src_fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    dst_fd = -1
    created = False
    try:
        try:
            dst_fd, inode = _create_private_backup(backup_path)
            created = True
            with os.fdopen(src_fd, "rb") as src:
                src_fd = -1
                with os.fdopen(dst_fd, "wb") as dst:
                    dst_fd = -1
                    shutil.copyfileobj(src, dst)
                    dst.flush()
                    os.fsync(dst.fileno())
        finally:
            for leftover in (src_fd, dst_fd):
                if leftover >= 0:
                    os.close(leftover)
        _verify_private_backup(backup_path, inode)
    except Exception:
        if created:
            backup_path.unlink(missing_ok=True)
        raise


def _header_state(path: Path) -> str:
    if not path.exists() or path.stat().st_size == 0:
        return "plaintext"
    try:
        with path.open("rb") as handle:
            header = handle.read(16)
    except OSError:
        # Let the plaintext opener map a directory or permission failure to the
        # established DaythreadError with its sqlite3 cause.
        return "plaintext"
    return "plaintext" if header == PLAINTEXT_HEADER else "encrypted"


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


def _schema_tables(conn: sqlite3.Connection) -> Tuple[List[Tuple[str, str]], set, set]:
    rows = [
        (row[0], row[1] or "")
        for row in conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    ]
    virtual = {name for name, sql in rows if sql.upper().startswith("CREATE VIRTUAL TABLE")}
    shadows = {
        name for name, _ in rows if any(name.startswith(v + "_") for v in virtual)
    }
    return rows, virtual, shadows


def _data_tables(conn: sqlite3.Connection) -> List[str]:
    rows, virtual, shadows = _schema_tables(conn)
    return [name for name, _ in rows if name not in virtual and name not in shadows]


def _counts(conn: sqlite3.Connection) -> Dict[str, int]:
    return {
        name: int(conn.execute('SELECT count(*) FROM "{}"'.format(name)).fetchone()[0])
        for name in _data_tables(conn)
    }


def _user_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


_FTS5_CONTENT = re.compile(r"\bcontent\s*=\s*(['\"])([^'\"]+)\1", re.IGNORECASE)


def _fts5_external_content(sql: str) -> bool:
    """Only external-content FTS5 tables can be rebuilt without shadow tables."""
    return "USING FTS5" in sql.upper() and _FTS5_CONTENT.search(sql) is not None


def _copy_database(source: sqlite3.Connection, target: sqlite3.Connection) -> None:
    rows, virtual, shadows = _schema_tables(source)
    data = [name for name, _ in rows if name not in virtual and name not in shadows]
    for name, sql in rows:
        if name in virtual or name in shadows:
            continue
        target.execute(sql)
    for name in data:
        cols = [row[1] for row in source.execute('PRAGMA table_info("{}")'.format(name))]
        if not cols:
            continue
        qcols = ",".join('"{}"'.format(col) for col in cols)
        marks = ",".join("?" for _ in cols)
        data_rows = source.execute('SELECT {} FROM "{}"'.format(qcols, name)).fetchall()
        if data_rows:
            target.executemany(
                'INSERT INTO "{}"({}) VALUES({})'.format(name, qcols, marks),
                [tuple(row) for row in data_rows],
            )
    for name in sorted(virtual):
        ddl = next(sql for n, sql in rows if n == name)
        if not _fts5_external_content(ddl):
            raise DatabaseEncryptionError(
                "cannot convert database with unsupported virtual table {}; only external-content FTS5 tables can be rebuilt".format(name)
            )
        target.execute(ddl)
    for row in source.execute(
        "SELECT sql FROM sqlite_master WHERE type IN ('index', 'trigger', 'view') "
        "AND sql IS NOT NULL ORDER BY type DESC"
    ):
        target.execute(row[0])
    for name, sql in rows:
        if name in virtual and _fts5_external_content(sql):
            target.execute('INSERT INTO "{}"("{}") VALUES(\'rebuild\')'.format(name, name))
    target.execute("PRAGMA user_version = {}".format(_user_version(source)))


def _open_new_plain(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _checkpoint_row(conn: sqlite3.Connection) -> Any:
    row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    conn.commit()
    return row


def _validate_checkpoint(row: Any, path: Path) -> None:
    if row is None:
        raise DatabaseEncryptionError("WAL checkpoint returned no result for {}".format(path))
    busy, log_pages, done = int(row[0]), int(row[1]), int(row[2])
    if busy != 0 or (log_pages >= 0 and done != log_pages):
        raise DatabaseEncryptionError(
            "WAL checkpoint is busy or incomplete for {}; close other connections and retry".format(path)
        )


def _checkpoint_plain(path: Path) -> None:
    conn = sqlite3.connect(str(path), timeout=5.0)
    try:
        row = _checkpoint_row(conn)
    finally:
        conn.close()
    _validate_checkpoint(row, path)
    _remove_wal_checked(path)


def _checkpoint_encrypted(path: Path, drv: _Driver, key: bytes) -> None:
    conn = _keyed_connect(drv, path, key, 5.0, wal=False)
    try:
        row = _checkpoint_row(conn)
    finally:
        conn.close()
    _validate_checkpoint(row, path)
    _remove_wal_checked(path)


def _remove_wal_checked(path: Path) -> None:
    try:
        _remove_wal(path)
    except DatabaseEncryptionError:
        raise
    except OSError as exc:
        raise DatabaseEncryptionError("cannot clean up database WAL for {}: {}".format(path, exc)) from None


def _remove_wal(path: Path) -> None:
    for suffix in ("-wal", "-shm"):
        target = Path(str(path) + suffix)
        try:
            info = os.lstat(target)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise DatabaseEncryptionError("cannot inspect database side file {}: {}".format(target, exc)) from None
        if suffix == "-wal":
            if stat.S_ISLNK(info.st_mode):
                raise DatabaseEncryptionError("refusing to remove symlinked WAL for {}".format(path))
            if info.st_size > 0:
                raise DatabaseEncryptionError("refusing to remove a non-empty WAL for {}".format(path))
        try:
            target.unlink()
        except FileNotFoundError:
            pass


def _verify_file(
    path: Path,
    expected_counts: Dict[str, int],
    expected_version: int,
    drv: Optional[_Driver],
    key: Optional[bytes],
) -> None:
    if drv is not None and key is not None and _header_state(path) != "plaintext":
        conn = _keyed_connect(drv, path, key, 5.0, wal=False)
    else:
        try:
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        except sqlite3.Error as exc:
            raise DatabaseEncryptionError(
                "converted database verification failed; original database left unchanged"
            ) from exc
        conn.row_factory = sqlite3.Row
    try:
        if _user_version(conn) != expected_version or _counts(conn) != expected_counts:
            raise DatabaseEncryptionError(
                "converted database verification failed; original database left unchanged"
            )
    finally:
        conn.close()


def _emit_change(
    conn: sqlite3.Connection,
    from_mode: str,
    to_mode: str,
    backup_path: Optional[Path],
    counts: Dict[str, int],
    drv: _Driver,
) -> None:
    obs.audit(
        conn,
        "db.encryption_checked",
        target="database",
        detail={
            "actual": to_mode,
            "configured": to_mode,
            "driver": drv.name if drv is not None else "absent",
        },
    )
    obs.audit(
        conn,
        "db.encryption_changed",
        target="database",
        detail={
            "from": from_mode,
            "to": to_mode,
            "backup": str(backup_path) if backup_path is not None else None,
            "row_counts": counts,
        },
    )
    obs.set_metrics(
        conn,
        {
            "db.encryption_state": 1.0 if to_mode == "sqlcipher" else 0.0,
            "db.cipher_available": 1.0 if drv is not None else 0.0,
        },
    )


def _open_existing_target(
    target_path: Path, to_mode: str, drv: _Driver, key: bytes
) -> sqlite3.Connection:
    if to_mode == "sqlcipher":
        return _keyed_connect(drv, target_path, key, 5.0, wal=False)
    conn = sqlite3.connect(str(target_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _build_target(
    source: sqlite3.Connection,
    db_path: Path,
    from_mode: str,
    to_mode: str,
    backup_path: Optional[Path],
    drv: _Driver,
    key: bytes,
) -> Tuple[Path, Dict[str, int]]:
    counts = _counts(source)
    version = _user_version(source)
    fd, name = tempfile.mkstemp(
        prefix=db_path.name + ".", suffix=".new", dir=str(db_path.parent)
    )
    os.close(fd)
    target_path = Path(name)
    target: Optional[sqlite3.Connection] = None
    try:
        if to_mode == "sqlcipher":
            target = _keyed_connect(drv, target_path, key, 5.0, wal=False)
        else:
            target = _open_new_plain(target_path)
        _copy_database(source, target)
        target.commit()
        target.close()
        target = None
        _verify_file(target_path, counts, version, drv, key if to_mode == "sqlcipher" else None)
        target = _open_existing_target(target_path, to_mode, drv, key)
        try:
            target.execute(
                "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
                (SETTING, to_mode),
            )
        except sqlite3.Error:
            raise DatabaseEncryptionError(
                "database is missing the settings table; cannot record db.encryption"
            ) from None
        _emit_change(target, from_mode, to_mode, backup_path, counts, drv)
        target.commit()
        target.close()
        target = None
        return target_path, counts
    except Exception:
        if target is not None:
            try:
                target.close()
            except Exception:
                pass
        target_path.unlink(missing_ok=True)
        raise

def _replace_database(db_path: Path, target_path: Path, mode: str) -> None:
    sidecar = sidecar_path(db_path)
    old_sidecar = sidecar.read_text(encoding="utf-8") if sidecar.exists() else None
    sidecar_written = False
    try:
        # Remove an empty WAL before touching the sidecar so a cleanup failure
        # leaves both the original database and its setting untouched.
        _remove_wal(db_path)
        _write_text_atomic(sidecar, mode + "\n")
        sidecar_written = True
        os.replace(target_path, db_path)
    except Exception as exc:
        if sidecar_written:
            try:
                if old_sidecar is None:
                    sidecar.unlink(missing_ok=True)
                else:
                    _write_text_atomic(sidecar, old_sidecar)
            except OSError:
                pass
        target_path.unlink(missing_ok=True)
        if isinstance(exc, (DatabaseEncryptionError, ValidationError)):
            raise
        raise DatabaseEncryptionError(
            "could not replace database with converted copy: {}".format(exc)
        ) from None


def convert(
    db_path: Path,
    home: Path,
    to: str,
    backup: Optional[str] = None,
    driver: Optional[_Driver] = None,
) -> Dict[str, Any]:
    """Convert the whole database between plaintext and SQLCipher explicitly."""
    to_mode = validate_mode(to)
    path = Path(db_path)
    if not path.exists() or path.stat().st_size == 0:
        raise DatabaseEncryptionError(
            "database {} does not exist; nothing to convert".format(path)
        )
    backup_path = (
        Path(os.path.abspath(os.path.expanduser(backup))) if backup else None
    )
    if backup_path is not None:
        db_path_abs = Path(os.path.abspath(str(path)))
        sidecar_abs = Path(os.path.abspath(str(sidecar_path(path))))
        if backup_path in (db_path_abs, sidecar_abs):
            raise ValidationError("--backup must name a different file than the database")
        try:
            os.lstat(backup_path)
        except FileNotFoundError:
            pass
        else:
            raise ValidationError("backup path already exists: {}".format(backup_path))
    drv = driver or default_driver()
    state = _header_state(path)
    from_mode = "plaintext" if state == "plaintext" else "sqlcipher"
    if from_mode == to_mode:
        raise ValidationError("database is already {}".format(to_mode))
    if drv is None:
        raise DatabaseEncryptionError(
            "SQLCipher driver is unavailable; install daythread[sqlcipher] or use a "
            "SQLCipher-enabled sqlite3"
        )
    if to_mode == "sqlcipher" and backup_path is None:
        raise ValidationError("--backup PATH is required to convert to sqlcipher")
    key = _root_key(home) if from_mode == "sqlcipher" or to_mode == "sqlcipher" else None
    assert key is not None
    if from_mode == "plaintext":
        source = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        source.row_factory = sqlite3.Row
    else:
        source = _keyed_connect(drv, path, key, 5.0, wal=False)
    target_path: Optional[Path] = None
    created_backup: Optional[Path] = None
    try:
        target_path, counts = _build_target(source, path, from_mode, to_mode, backup_path, drv, key)
        if to_mode == "sqlcipher":
            assert backup_path is not None
            version = _user_version(source)
            _backup_plain_database(source, backup_path)
            created_backup = backup_path
            _verify_file(backup_path, counts, version, None, None)
            source.close()
            source = None
            _checkpoint_plain(path)
        else:
            version = _user_version(source)
            source.close()
            source = None
            _checkpoint_encrypted(path, drv, key)
            if backup_path is not None:
                _backup_encrypted_file(path, backup_path)
                created_backup = backup_path
                _verify_file(backup_path, counts, version, drv, key)
        _replace_database(path, target_path, to_mode)
        target_path = None
    except Exception:
        if source is not None:
            try:
                source.close()
            except Exception:
                pass
        if target_path is not None:
            target_path.unlink(missing_ok=True)
        if created_backup is not None:
            created_backup.unlink(missing_ok=True)
        raise
    return {
        "from": from_mode,
        "to": to_mode,
        "backup": str(backup_path) if backup_path is not None else None,
        "row_counts": counts,
        "warning": WARNING,
    }

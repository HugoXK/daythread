"""Forward-only, checksummed schema migrations.

The registry in this module is the only supported way to change the SQLite
schema. Each entry runs inside its own ``BEGIN IMMEDIATE`` transaction, records
a checksum of its own source in ``schema_migrations``, and mirrors the version
into ``meta.schema_version`` for backups, sync, and older readers.

Policy: never edit, reorder, or reformat an already released migration. The
stored checksum is compared on every startup; a mismatch means this database
was migrated by different code, so the process fails closed instead of running
against a half-known schema. Add a new migration instead.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import sqlite3
import textwrap
import time
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from uuid import uuid4

from .errors import MigrationDriftError, MigrationError

SCHEMA_MIGRATIONS = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    checksum   TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    legacy     INTEGER NOT NULL DEFAULT 0
)
"""


def current_version(conn: sqlite3.Connection) -> int:
    exists = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='meta'"
    ).fetchone()
    if exists is None:
        return 0
    row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    if row is None:
        return 0
    try:
        return int(row["value"])
    except (TypeError, ValueError):
        return 0


def split_statements(script: str) -> List[str]:
    """Split a SQL script without breaking ``CREATE TRIGGER ... BEGIN ... END``.

    ``Connection.executescript`` commits any open transaction first, so it
    cannot be used inside the atomic migration transaction. ``executescript``
    also cannot be replaced by ``str.split(';')`` because trigger bodies contain
    semicolons. ``sqlite3.complete_statement`` is the supported heuristic.
    """
    statements: List[str] = []
    buffer = ""
    for line in script.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            if statement:
                statements.append(statement)
            buffer = ""
    tail = buffer.strip()
    if tail:
        statements.append(tail)
    return statements


def _exec_script(conn: sqlite3.Connection, script: str) -> None:
    for statement in split_statements(script):
        conn.execute(statement)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _canonical_source(function: Callable[[sqlite3.Connection], None]) -> str:
    source = textwrap.dedent(inspect.getsource(function))
    lines = [line.rstrip() for line in source.strip().splitlines()]
    return "\n".join(lines)


def _canonical_text(text: str) -> str:
    lines = [line.rstrip() for line in textwrap.dedent(text).strip().splitlines()]
    return "\n".join(lines)


def _payload_for(migration: "Migration") -> str:
    source = _canonical_source(migration.apply)
    if migration.version == 1:
        # v1 executes ``db.SCHEMA`` verbatim. Hash the SQL text it applies, not
        # just the five-line shim that imports it: otherwise editing db.SCHEMA
        # (the largest migration, and the one every release touches) would be
        # invisible to the drift guard this module exists to provide.
        from .db import SCHEMA

        source = "{}\n-- applies db.SCHEMA --\n{}".format(
            source, _canonical_text(SCHEMA)
        )
    return "{}\n{}\n{}".format(migration.version, migration.name, source)


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]
    destructive: bool = False
    # ``ddl`` runs inside one ``BEGIN IMMEDIATE`` like every released entry.
    # ``backfill`` is data-only and commits in resumable units via
    # ``backfill()``; it must not change the schema (#119).
    kind: str = "ddl"

    @property
    def checksum(self) -> str:
        return _checksum_for(self)


_CHECKSUM_CACHE: Dict[Tuple[int, str, int], str] = {}


def _checksum_for(migration: Migration) -> str:
    key = (migration.version, migration.name, id(migration.apply))
    # v1's payload reads db.SCHEMA at call time, so it is deliberately uncached:
    # a cached value would hide exactly the edit this checksum must detect.
    if migration.version != 1:
        cached = _CHECKSUM_CACHE.get(key)
        if cached is not None:
            return cached
    checksum = hashlib.sha256(_payload_for(migration).encode("utf-8")).hexdigest()
    if migration.version != 1:
        _CHECKSUM_CACHE[key] = checksum
    return checksum


@dataclass(frozen=True)
class ApplyResult:
    """What one ``apply()`` call actually did to the database.

    ``applied`` holds only versions this process wrote; a concurrent migrator
    that lost the race reports an empty tuple instead of claiming the plan.
    """

    version: int
    applied: Tuple[int, ...] = ()


@dataclass(frozen=True)
class MigrationPlan:
    current: int
    target: int
    pending: Tuple[Migration, ...] = ()
    drift: Tuple[Dict[str, Any], ...] = ()
    applied: Tuple[Dict[str, Any], ...] = ()
    needs_bootstrap: bool = False

    @property
    def ok(self) -> bool:
        return not self.drift

    def to_dict(self) -> Dict[str, Any]:
        return {
            "current": self.current,
            "target": self.target,
            "pending": [
                {
                    "version": item.version,
                    "name": item.name,
                    "destructive": item.destructive,
                    "kind": item.kind,
                }
                for item in self.pending
            ],
            "applied": list(self.applied),
            "drift": list(self.drift),
            "needs_bootstrap": self.needs_bootstrap,
        }


def registry() -> Tuple[Migration, ...]:
    return MIGRATIONS


def _registry(migrations: Optional[Iterable[Migration]]) -> Tuple[Migration, ...]:
    items = tuple(MIGRATIONS if migrations is None else migrations)
    versions = [item.version for item in items]
    if versions != sorted(versions) or len(set(versions)) != len(versions):
        raise MigrationError("migration registry must be ordered with unique versions")
    if not items or items[0].version != 1:
        raise MigrationError("migration registry must start at version 1")
    for item in items:
        if item.kind not in ("ddl", "backfill"):
            raise MigrationError(
                "migration v{} has unknown kind {!r} (expected ddl or backfill)".format(
                    item.version, item.kind
                )
            )
        if item.kind == "backfill" and item.destructive:
            raise MigrationError(
                "migration v{} is a backfill and cannot be destructive; a "
                "backfill changes rows, not the schema".format(item.version)
            )
    return items


def _begin_immediate(conn: sqlite3.Connection) -> None:
    """Take the write lock, mapping a lost race to ``MigrationError``.

    ``busy_timeout`` waits out a short overlap with another migrator; when it
    expires, this process has lost to a longer-lived writer.  Translate that
    ``sqlite3.OperationalError`` here so it cannot reach the terminal as a
    traceback through ``cli.main`` (#205).
    """
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as exc:
        raise MigrationError(
            "cannot start migration: {} (the database is locked by another "
            "process; retry when it exits)".format(exc)
        ) from exc


def _ensure_registry_table(conn: sqlite3.Connection) -> None:
    try:
        conn.execute(SCHEMA_MIGRATIONS)
        conn.commit()
    except sqlite3.OperationalError as exc:
        raise MigrationError(
            "cannot prepare the migration registry: {} (the database is "
            "locked by another process; retry when it exits)".format(exc)
        ) from exc


SCHEMA_BACKFILLS = """
CREATE TABLE IF NOT EXISTS migration_backfills (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    position   INTEGER NOT NULL,
    total      INTEGER NOT NULL,
    updated_at TEXT NOT NULL
)
"""


def _ensure_backfill_table(conn: sqlite3.Connection) -> None:
    try:
        conn.execute(SCHEMA_BACKFILLS)
        conn.commit()
    except sqlite3.OperationalError as exc:
        raise MigrationError(
            "cannot prepare the backfill progress table: {} (the database is "
            "locked by another process; retry when it exits)".format(exc)
        ) from exc


def _write_backfill_marker(
    conn: sqlite3.Connection, version: int, name: str, position: int, total: int
) -> None:
    conn.execute(
        "INSERT INTO migration_backfills"
        "(version, name, position, total, updated_at) "
        "VALUES(?,?,?,?,?) "
        "ON CONFLICT(version) DO UPDATE SET "
        "name = excluded.name, position = excluded.position, "
        "total = excluded.total, updated_at = excluded.updated_at",
        (version, name, position, total, _utc_now()),
    )


def backfill(
    conn: sqlite3.Connection,
    version: int,
    name: str,
    total: int,
    unit: Callable[[int], None],
) -> None:
    """Run a data backfill as ``total`` resumable units (#119).

    Each unit and its progress marker commit in the *same* ``BEGIN IMMEDIATE``
    transaction, so a crash mid-unit rolls the unit and the marker back
    together.  On restart the next ``dt db migrate`` reads the marker and
    starts at the first unit that never committed.  A unit is therefore free
    to be non-atomic on its own; it only has to be deterministic for a given
    index, so replaying an interrupted index is safe.

    A backfill migration must not change the schema: DDL stays in a ``ddl``
    migration where the engine can keep it atomic.  A failure names the
    version, the migration name and the marker it stopped at, and raises
    before the registry row is written, so the database keeps its previous
    version.
    """
    if total < 0:
        raise MigrationError(
            "backfill v{} ({}) has a negative unit count {}".format(
                version, name, total
            )
        )
    _ensure_backfill_table(conn)
    row = conn.execute(
        "SELECT position, total FROM migration_backfills WHERE version = ?",
        (version,),
    ).fetchone()
    if row is not None and int(row["total"]) != int(total):
        raise MigrationError(
            "backfill v{} ({}) recorded {} units but the migration now asks "
            "for {}; add a new migration instead of changing a backfill's "
            "unit count".format(version, name, int(row["total"]), total)
        )
    position = int(row["position"]) if row is not None else 0
    if position > total:
        raise MigrationError(
            "backfill v{} ({}) recorded marker {} past its {} units; the "
            "progress table is inconsistent".format(version, name, position, total)
        )
    if total == 0:
        # Nothing to do, but record completion so the engine can tell a
        # deliberate empty backfill from a migration that never called us.
        _begin_immediate(conn)
        try:
            _write_backfill_marker(conn, version, name, 0, 0)
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        return
    for index in range(position, total):
        _begin_immediate(conn)
        try:
            # Re-read the marker under the write lock.  The ``position`` above
            # was read without one, so a second migrator may have committed
            # units in the gap; running them again would duplicate their data
            # writes and the ``ON CONFLICT DO UPDATE`` marker would not notice
            # (#524 review finding 4).
            if _backfill_recorded(conn, version):
                # A peer finished the whole backfill while this connection
                # waited: completion writes the registry row and deletes the
                # marker in one transaction, so a missing marker alone would
                # read as "not started" and replay every unit.
                conn.execute("ROLLBACK")
                return
            row = conn.execute(
                "SELECT position FROM migration_backfills WHERE version = ?",
                (version,),
            ).fetchone()
            if row is not None and int(row["position"]) > index:
                conn.execute("ROLLBACK")
                continue
            unit(index)
            _write_backfill_marker(conn, version, name, index + 1, total)
            conn.execute("COMMIT")
        except Exception as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise MigrationError(
                "backfill v{} ({}) failed at marker {} of {}: {}".format(
                    version, name, index, total, exc
                )
            ) from exc
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def _backfill_recorded(conn: sqlite3.Connection, version: int) -> bool:
    """Whether ``version`` is already recorded, i.e. a peer finished it."""
    return (
        conn.execute(
            "SELECT 1 FROM schema_migrations WHERE version = ?", (version,)
        ).fetchone()
        is not None
    )


def _assert_backfill_complete(
    conn: sqlite3.Connection, migration: Migration
) -> None:
    """Refuse to record a backfill migration whose marker never reached total."""
    row = conn.execute(
        "SELECT position, total FROM migration_backfills WHERE version = ?",
        (migration.version,),
    ).fetchone()
    if row is None or int(row["position"]) < int(row["total"]):
        seen = "no marker" if row is None else "marker {}".format(int(row["position"]))
        raise MigrationError(
            "backfill v{} ({}) did not record completion ({}); the migration "
            "must call backfill(conn, {}, ...) with its own version".format(
                migration.version, migration.name, seen, migration.version
            )
        )


def _finish_backfill(conn: sqlite3.Connection, migration: Migration) -> None:
    conn.execute(
        "DELETE FROM migration_backfills WHERE version = ?", (migration.version,)
    )


def interrupted_backfills(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """The marker rows of backfills that did not reach their final unit."""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'migration_backfills'"
    ).fetchone()
    if exists is None:
        return []
    rows = conn.execute(
        "SELECT version, name, position, total, updated_at "
        "FROM migration_backfills ORDER BY version"
    ).fetchall()
    return [
        {
            "version": int(row["version"]),
            "name": str(row["name"]),
            "position": int(row["position"]),
            "total": int(row["total"]),
            "updated_at": str(row["updated_at"]),
        }
        for row in rows
        if int(row["position"]) < int(row["total"])
    ]


def _read_applied(conn: sqlite3.Connection) -> Tuple[Dict[str, Any], ...]:
    try:
        rows = conn.execute(
            "SELECT version, name, checksum, applied_at, duration_ms, legacy "
            "FROM schema_migrations ORDER BY version"
        ).fetchall()
    except sqlite3.OperationalError:
        return ()
    return tuple(
        {
            "version": int(row["version"]),
            "name": row["name"],
            "checksum": row["checksum"],
            "applied_at": row["applied_at"],
            "duration_ms": int(row["duration_ms"]),
            "legacy": bool(row["legacy"]),
        }
        for row in rows
    )


def _drift(
    current: int,
    applied: Sequence[Dict[str, Any]],
    migrations: Sequence[Migration],
) -> Tuple[Dict[str, Any], ...]:
    by_version = {item.version: item for item in migrations}
    latest = max(item.version for item in migrations)
    if current > latest:
        return (
            {
                "kind": "newer_database",
                "version": current,
                "message": (
                    "database schema v{} is newer than this build (v{}); "
                    "upgrade Daythread instead of migrating down".format(current, latest)
                ),
            },
        )
    if not applied:
        return ()
    problems: List[Dict[str, Any]] = []
    seen = {int(row["version"]) for row in applied}
    for version in range(1, current + 1):
        if version not in seen:
            problems.append(
                {
                    "kind": "missing_registry_row",
                    "version": version,
                    "message": "schema_migrations has no row for applied version {}".format(version),
                }
            )
    for row in applied:
        version = int(row["version"])
        migration = by_version.get(version)
        if migration is None:
            problems.append(
                {
                    "kind": "unknown_version",
                    "version": version,
                    "message": "schema version {} is not in this build".format(version),
                }
            )
            continue
        if row["checksum"] != migration.checksum:
            problems.append(
                {
                    "kind": "checksum",
                    "version": version,
                    "name": migration.name,
                    "expected": migration.checksum,
                    "actual": row["checksum"],
                    "message": (
                        "migration v{} ({}) changed after it was applied; "
                        "restore the pre-migration snapshot or re-baseline with "
                        "`dt db migrate --accept-drift` after review".format(
                            version, migration.name
                        )
                    ),
                }
            )
    max_applied = max(int(row["version"]) for row in applied)
    if max_applied != current:
        problems.append(
            {
                "kind": "version_mismatch",
                "version": current,
                "message": (
                    "meta.schema_version is v{} but schema_migrations ends at v{}".format(
                        current, max_applied
                    )
                ),
            }
        )
    return tuple(problems)


def plan(
    conn: sqlite3.Connection,
    target: Optional[int] = None,
    *,
    migrations: Optional[Iterable[Migration]] = None,
) -> MigrationPlan:
    entries = _registry(migrations)
    latest = max(item.version for item in entries)
    current = current_version(conn)
    applied = _read_applied(conn)
    drift = _drift(current, applied, entries)
    if target is not None:
        if target < current:
            raise MigrationError(
                "migrations are forward-only: database is v{}, refusing target v{}".format(
                    current, target
                )
            )
        if target > latest:
            raise MigrationError(
                "target v{} is newer than this build (v{})".format(target, latest)
            )
    destination = latest if target is None else target
    pending = tuple(item for item in entries if current < item.version <= destination)
    return MigrationPlan(
        current=current,
        target=destination,
        pending=pending,
        drift=drift,
        applied=applied,
        needs_bootstrap=not applied and current > 0,
    )


def _insert_registry_row(
    conn: sqlite3.Connection,
    migration: Migration,
    duration_ms: int,
    *,
    legacy: bool = False,
) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO schema_migrations"
        "(version, name, checksum, applied_at, duration_ms, legacy) "
        "VALUES(?,?,?,?,?,?)",
        (
            migration.version,
            migration.name,
            migration.checksum,
            _utc_now(),
            duration_ms,
            1 if legacy else 0,
        ),
    )


def _bootstrap_registry(
    conn: sqlite3.Connection, current: int, entries: Sequence[Migration]
) -> None:
    """Record checksums for a database migrated before this registry existed."""
    by_version = {item.version: item for item in entries}
    missing = [version for version in range(1, current + 1) if version not in by_version]
    if missing:
        raise MigrationDriftError(
            "database is at v{} but this build has no migration for {}".format(
                current, ", ".join("v{}".format(item) for item in missing)
            )
        )
    _ensure_registry_table(conn)
    _begin_immediate(conn)
    try:
        for version in range(1, current + 1):
            _insert_registry_row(conn, by_version[version], 0, legacy=True)
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    _audit(conn, "schema.bootstrap", {"version": current})


def _audit(conn: sqlite3.Connection, action: str, detail: Dict[str, Any]) -> None:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit'"
    ).fetchone()
    if exists is None:
        return
    # ``snapshot`` can be a Path; normalize before the chain hashes the body.
    safe_detail = json.loads(json.dumps(detail, sort_keys=True, default=str))
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit)")}
    if {"seq", "prev_hash", "hash", "legacy"} <= columns:
        # Inside the migration transaction: append without committing, so the
        # audit row and the schema change that produced it land together.
        from . import obs

        obs.audit(
            conn,
            action,
            actor="migration",
            detail=safe_detail,
            commit=False,
        )
        return
    conn.execute(
        "INSERT INTO audit(id, ts, actor, action, target, detail, trace_id) "
        "VALUES(?,?,?,?,?,?,?)",
        (
            uuid4().hex,
            _utc_now(),
            "migration",
            action,
            None,
            json.dumps(safe_detail, sort_keys=True, default=str),
            None,
        ),
    )


def _snapshot(
    conn: sqlite3.Connection, plan_: MigrationPlan, snapshot_dir: Optional[Path]
) -> Optional[str]:
    row = conn.execute("PRAGMA database_list").fetchone()
    db_path = Path(row[2]) if row is not None and row[2] else None
    if snapshot_dir is not None:
        base = Path(snapshot_dir)
    elif db_path is not None and str(db_path) not in ("", ":memory:"):
        base = db_path.parent / "backups"
    else:
        return None
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path, fd = _create_snapshot_file(
        base
        / "pre-migrate-v{}-to-v{}-{}-{}.db".format(
            plan_.current, plan_.target, stamp, os.getpid()
        )
    )
    try:
        # sqlite3.connect resolves the name again, and so does every call below
        # it. The descriptor from the exclusive create is still open, so the
        # path can be proven to name the file that was created before the copy
        # writes a single byte through it.
        try:
            _assert_snapshot_inode(fd, path)
        except OSError as exc:
            # Nothing has been copied yet: the only file here is the empty one
            # created a moment ago. Drop it, or a failed migration leaves a
            # 0-byte file in snaps/ that reads as a backup.
            _discard_owned_snapshot(fd, path)
            raise MigrationError(
                "could not inspect the pre-migration snapshot at {}: {}".format(
                    path, exc
                )
            ) from exc
        try:
            destination = sqlite3.connect(str(path))
        except sqlite3.Error as exc:
            _discard_snapshot(path)
            raise MigrationError(
                "could not open the pre-migration snapshot {} for writing: {}".format(
                    path, exc
                )
            ) from exc
        try:
            # The name was resolved once more by sqlite3 above; check it again
            # now that the destination exists and before the copy writes.
            _assert_snapshot_inode(fd, path)
        except OSError as exc:
            # Same wrap as the pre-connect check: the name could not be read,
            # so the snapshot is not written and the empty file is not kept.
            # The destination opened a moment ago is closed here because this
            # path is the only one that never reaches the copy.
            destination.close()
            _discard_owned_snapshot(fd, path)
            raise MigrationError(
                "could not inspect the pre-migration snapshot at {}: {}".format(
                    path, exc
                )
            ) from exc
        except MigrationError:
            # The name is no longer ours, so the foreign file is not ours to
            # remove: close the handle and leave it exactly as it is.
            destination.close()
            raise
        try:
            conn.backup(destination)
        except BaseException:
            destination.close()
            # The copy is the longest window here, so the name may have been
            # swapped since the last check. Only the name that still holds the
            # descriptor of the create is removed; a foreign file is left.
            _discard_owned_snapshot(fd, path)
            raise
        destination.close()
    finally:
        os.close(fd)
    try:
        os.chmod(str(path), 0o600)
    except OSError as exc:  # pragma: no cover - exercised by the N2 test
        warnings.warn(
            "could not restrict snapshot permissions to 0600 ({}): {}".format(path, exc),
            RuntimeWarning,
            stacklevel=2,
        )
    # Re-check after the copy: a mode relaxed between creation and backup, or
    # inherited through some path this function did not foresee, would leave the
    # whole user database readable. The copy is worthless if it is not private,
    # so drop it rather than hand back a world-readable snapshot.
    try:
        mode = os.stat(str(path)).st_mode & 0o777
    except OSError as exc:  # pragma: no cover - the file was created just above
        raise MigrationError(
            "pre-migration snapshot {} disappeared after the copy: {}".format(path, exc)
        ) from exc
    if mode & 0o077:
        _discard_snapshot(path)
        raise MigrationError(
            "removed pre-migration snapshot {}: mode {:04o} is not private".format(
                path, mode
            )
        )
    return str(path)


_MAX_SNAPSHOT_ATTEMPTS = 16


def _create_snapshot_file(path: Path) -> Tuple[Path, int]:
    """Create the snapshot file 0600 and never adopt a path that already exists.

    The name is predictable, so a stale or planted file (or a symlink) can sit
    at it. ``O_EXCL`` refuses to reuse it and ``O_NOFOLLOW`` refuses to write
    through a link; a regular file is treated as a stale snapshot and the next
    free ``-N`` suffix is used, while a symlink is refused outright because
    nothing legitimate places one here.

    The descriptor is returned still open: the caller compares its inode with
    the name before writing anything, which is what makes the window between
    this create and the copy provable rather than luck. The caller must close
    it.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for attempt in range(_MAX_SNAPSHOT_ATTEMPTS):
        candidate = path
        if attempt:
            candidate = path.with_name(
                "{}-{}{}".format(path.stem, attempt, path.suffix)
            )
        try:
            fd = os.open(str(candidate), flags, 0o600)
        except FileExistsError as exc:
            if os.path.islink(str(candidate)):
                raise MigrationError(
                    "refusing to write the pre-migration snapshot through the "
                    "symlink at {}: a backup must be a fresh private file".format(
                        candidate
                    )
                ) from exc
            continue
        except OSError as exc:
            raise MigrationError(
                "could not create the pre-migration snapshot at {}: {}".format(
                    candidate, exc
                )
            ) from exc
        return candidate, fd
    raise MigrationError(
        "could not create the pre-migration snapshot at {}: {} names already "
        "exist".format(path, _MAX_SNAPSHOT_ATTEMPTS)
    )


def _assert_snapshot_inode(fd: int, path: Path) -> None:
    """Prove ``path`` still names the inode held open on ``fd``.

    The exclusive create fixes the name for one instant only. ``sqlite3.connect``
    and the calls after it resolve the name again, so a writer with access to the
    backups directory could swap the name in between and have the copy written
    into a file that is not ours. Keeping the descriptor open and comparing its
    inode with the name closes that window by construction.

    On a mismatch nothing is written and the foreign file is left alone: it is
    not ours to remove.
    """
    opened = os.fstat(fd)
    current = os.lstat(str(path))
    if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
        raise MigrationError(
            "refusing to copy into the pre-migration snapshot at {}: the name no "
            "longer refers to the file that was created".format(path)
        )


def _discard_snapshot(path: Path) -> None:
    try:
        os.unlink(str(path))
    except OSError:
        pass


def _discard_owned_snapshot(fd: int, path: Path) -> None:
    """Unlink ``path`` only while it still names the inode held on ``fd``.

    ``_discard_snapshot`` removes whatever the name happens to point at, which
    is right only when the name is known to be ours. The name is resolved again
    after the exclusive create -- by ``sqlite3.connect``, by the copy, and by
    anything else running with access to the backups directory -- so the
    identity is proved once more here, immediately before the unlink, and a
    name that cannot be shown to belong to ``fd`` is left alone.

    ``lstat`` is the probe everywhere else in this module: a symlink planted at
    the name cannot be the regular file the create made. If the name cannot be
    read that way, ``stat`` without following links answers the same question;
    when both fail there is no name of ours left to remove.
    """
    try:
        opened = os.fstat(fd)
    except OSError:
        return
    for probe in (os.lstat, lambda item: os.stat(item, follow_symlinks=False)):
        try:
            current = probe(str(path))
        except OSError:
            continue
        if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
            _discard_snapshot(path)
        return


def schema_tables() -> List[str]:
    """The table names ``db.SCHEMA`` creates, in script order.

    ``db.SCHEMA`` is migration v1's payload (#206), so this is the set a
    database migrated by this build is expected to contain. Ask SQLite instead
    of parsing the script: running it into an in-memory database and reading
    ``sqlite_master`` is the set by construction, so comment placement,
    quoting, and schema-qualified names cannot change the answer.
    """
    from .db import SCHEMA

    conn = sqlite3.connect(":memory:")
    try:
        _exec_script(conn, SCHEMA)
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY rowid"
        ).fetchall()
        return [str(row[0]) for row in rows]
    finally:
        conn.close()


def missing_schema_tables(conn: sqlite3.Connection) -> List[str]:
    """Tables ``db.SCHEMA`` declares that this database does not have."""
    present = {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    return [name for name in schema_tables() if name not in present]


def _refuse_unrepaired_v1_drift(
    conn: sqlite3.Connection, drift: Sequence[Dict[str, Any]]
) -> None:
    """#206: accepting v1 drift must not clear a structural gap silently.

    v1's checksum covers ``db.SCHEMA``, and ``--accept-drift`` only re-stamps
    the stored checksum; no migration replays v1. If a table SCHEMA declares is
    absent, re-stamping leaves a database that verifies clean while lacking
    part of its base schema, so refuse and name the gap instead.
    """
    if not any(
        item.get("kind") == "checksum" and item.get("version") == 1 for item in drift
    ):
        return
    missing = missing_schema_tables(conn)
    if not missing:
        return
    raise MigrationDriftError(
        "refusing to accept drift: migration v1's payload is db.SCHEMA, but this "
        "database is missing table{} {}; re-baselining would clear the alarm "
        "without creating them. Restore the pre-migration snapshot or rebuild "
        "the database (for example with `dt init`)".format(
            "" if len(missing) == 1 else "s", ", ".join(missing)
        )
    )


def _rebaseline(conn: sqlite3.Connection, applied: Sequence[Dict[str, Any]], entries: Sequence[Migration]) -> None:
    by_version = {item.version: item for item in entries}
    replaced: List[int] = []
    for row in applied:
        migration = by_version.get(int(row["version"]))
        if migration is None or row["checksum"] == migration.checksum:
            continue
        conn.execute(
            "UPDATE schema_migrations SET checksum = ?, legacy = 1 WHERE version = ?",
            (migration.checksum, migration.version),
        )
        replaced.append(migration.version)
    conn.commit()
    if replaced:
        _audit(conn, "schema.drift_accepted", {"versions": replaced})
        conn.commit()


def apply(
    conn: sqlite3.Connection,
    plan_: MigrationPlan,
    *,
    accept_drift: bool = False,
    snapshot: Optional[bool] = None,
    snapshot_dir: Optional[Path] = None,
    bounded: bool = False,
) -> int:
    entries = registry()
    if plan_.drift:
        structural = [item for item in plan_.drift if item["kind"] != "checksum"]
        if structural or not accept_drift:
            raise MigrationDriftError(
                "refusing to migrate: {}".format(
                    "; ".join(str(item["message"]) for item in plan_.drift)
                )
            )
        _refuse_unrepaired_v1_drift(conn, plan_.drift)
        _ensure_registry_table(conn)
        _rebaseline(conn, plan_.applied, entries)
    if plan_.needs_bootstrap:
        _bootstrap_registry(conn, plan_.current, entries)
        plan_ = plan(conn, plan_.target, migrations=entries)
        if plan_.drift and not accept_drift:
            raise MigrationDriftError(
                "refusing to migrate: {}".format(
                    "; ".join(str(item["message"]) for item in plan_.drift)
                )
            )
    if not plan_.pending:
        return ApplyResult(current_version(conn))
    want_snapshot = snapshot
    if want_snapshot is None:
        want_snapshot = plan_.current > 0 and any(
            item.destructive for item in plan_.pending
        )
    # #119: a bounded target can stop at a non-head version, and the current
    # batch may hold no destructive migration, so the engine would take no
    # snapshot. That is exactly the shape that strands a database with no way
    # back, so refuse before a single byte is written unless the operator
    # accepted the risk with `--no-snapshot` or the batch already takes one.
    if bounded and plan_.current > 0 and not want_snapshot and snapshot is not False:
        raise MigrationError(
            "refusing bounded target v{}: this batch takes no pre-migration "
            "snapshot and a partial database would have no way back; take a "
            "backup first, or re-run with --no-snapshot to accept the risk".format(
                plan_.target
            )
        )
    _ensure_registry_table(conn)
    snapshot_path = _snapshot(conn, plan_, snapshot_dir) if want_snapshot else None
    foreign_keys = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
    previous_isolation = conn.isolation_level
    conn.isolation_level = None
    try:
        if foreign_keys:
            conn.execute("PRAGMA foreign_keys = OFF")
        written: List[int] = []
        for migration in plan_.pending:
            if migration.kind == "backfill":
                _begin_immediate(conn)
                try:
                    already = conn.execute(
                        "SELECT 1 FROM schema_migrations WHERE version = ?",
                        (migration.version,),
                    ).fetchone()
                except BaseException:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
                conn.execute("COMMIT")
                if already is not None:
                    continue
                started = time.perf_counter()
                migration.apply(conn)
                duration_ms = int((time.perf_counter() - started) * 1000)
                _begin_immediate(conn)
                try:
                    if _backfill_recorded(conn, migration.version):
                        # A peer recorded this backfill while this process was
                        # inside it; its registry row is the completion, and
                        # writing a second one would collide on the primary key.
                        conn.execute("ROLLBACK")
                        continue
                    _assert_backfill_complete(conn, migration)
                    _insert_registry_row(conn, migration, duration_ms)
                    conn.execute(
                        "INSERT OR REPLACE INTO meta(key, value) "
                        "VALUES('schema_version', ?)",
                        (str(migration.version),),
                    )
                    _finish_backfill(conn, migration)
                    _audit(
                        conn,
                        "schema.migrate",
                        {
                            "version": migration.version,
                            "name": migration.name,
                            "duration_ms": duration_ms,
                            "snapshot": snapshot_path,
                            "kind": migration.kind,
                        },
                    )
                    written.append(migration.version)
                    conn.execute("COMMIT")
                except BaseException:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
                continue
            _begin_immediate(conn)
            try:
                already = conn.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = ?",
                    (migration.version,),
                ).fetchone()
                if already is not None:
                    conn.execute("COMMIT")
                    continue
                started = time.perf_counter()
                migration.apply(conn)
                duration_ms = int((time.perf_counter() - started) * 1000)
                _insert_registry_row(conn, migration, duration_ms)
                conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)",
                    (str(migration.version),),
                )
                _audit(
                    conn,
                    "schema.migrate",
                    {
                        "version": migration.version,
                        "name": migration.name,
                        "duration_ms": duration_ms,
                        "snapshot": snapshot_path,
                    },
                )
                written.append(migration.version)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise MigrationError(
                "integrity check failed after migration: {}".format(integrity)
            )
    finally:
        if foreign_keys:
            conn.execute("PRAGMA foreign_keys = ON")
        conn.isolation_level = previous_isolation
    return ApplyResult(current_version(conn), tuple(written))


def migrate(
    conn: sqlite3.Connection,
    target: Optional[int] = None,
    *,
    migrations: Optional[Iterable[Migration]] = None,
    accept_drift: bool = False,
    snapshot: Optional[bool] = None,
    snapshot_dir: Optional[Path] = None,
) -> int:
    plan_ = plan(conn, target, migrations=migrations)
    return apply(
        conn,
        plan_,
        accept_drift=accept_drift,
        snapshot=snapshot,
        snapshot_dir=snapshot_dir,
    ).version


def status(
    conn: sqlite3.Connection, *, migrations: Optional[Iterable[Migration]] = None
) -> Dict[str, Any]:
    entries = _registry(migrations)
    plan_ = plan(conn, migrations=entries)
    latest = max(item.version for item in entries)
    return {
        "current": plan_.current,
        "latest": latest,
        "applied": list(plan_.applied),
        "pending": list(plan_.to_dict()["pending"]),
        "drift": list(plan_.drift),
        "needs_bootstrap": plan_.needs_bootstrap,
        "interrupted": interrupted_backfills(conn),
    }



def _columns(conn: sqlite3.Connection, table: str) -> set:
    rows = conn.execute("PRAGMA table_info({})".format(table)).fetchall()
    return {row["name"] for row in rows}


def _add_column(conn: sqlite3.Connection, table: str, name: str, ddl: str) -> None:
    if name not in _columns(conn, table):
        conn.execute("ALTER TABLE {} ADD COLUMN {} {}".format(table, name, ddl))


def _migrate_v2(conn: sqlite3.Connection) -> None:
    _add_column(conn, "facts", "sensitivity", "TEXT NOT NULL DEFAULT 'normal'")
    _add_column(conn, "facts", "tags", "TEXT NOT NULL DEFAULT '[]'")
    _add_column(conn, "facts", "metadata", "TEXT NOT NULL DEFAULT '{}'")
    _add_column(conn, "facts", "score", "REAL NOT NULL DEFAULT 1.0")
    _add_column(conn, "facts", "last_accessed_at", "TEXT")
    _add_column(conn, "facts", "supersedes", "TEXT")

    _add_column(conn, "runs", "plan", "TEXT")
    _add_column(conn, "runs", "budget", "TEXT NOT NULL DEFAULT '{}'")
    _add_column(conn, "runs", "checkpoint", "TEXT NOT NULL DEFAULT '{}'")
    _add_column(conn, "runs", "trace_id", "TEXT")
    _add_column(conn, "runs", "idempotency_key", "TEXT")
    _add_column(conn, "runs", "error", "TEXT")
    _add_column(conn, "runs", "parent_run", "TEXT")

    _add_column(conn, "run_steps", "step_key", "TEXT")
    _add_column(conn, "run_steps", "depends_on", "TEXT NOT NULL DEFAULT '[]'")
    _add_column(conn, "run_steps", "attempt", "INTEGER NOT NULL DEFAULT 1")
    _add_column(conn, "run_steps", "status", "TEXT NOT NULL DEFAULT 'ok'")

    _add_column(conn, "calendar_events", "external_id", "TEXT")
    _add_column(conn, "calendar_events", "connector", "TEXT")
    _add_column(conn, "tasks", "external_id", "TEXT")
    _add_column(conn, "tasks", "connector", "TEXT")

    _exec_script(conn,
        """
        CREATE TABLE IF NOT EXISTS fact_history (
            id       TEXT PRIMARY KEY,
            fact_id  TEXT NOT NULL,
            event_id TEXT,
            action   TEXT NOT NULL,
            before   TEXT,
            after    TEXT,
            ts       TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_fact_history_fact
            ON fact_history(fact_id, ts);

        CREATE TABLE IF NOT EXISTS signals (
            id         TEXT PRIMARY KEY,
            source     TEXT NOT NULL,
            kind       TEXT NOT NULL,
            payload    TEXT NOT NULL,
            ts         TEXT NOT NULL,
            taint      TEXT NOT NULL DEFAULT 'trusted',
            dedupe_key TEXT,
            processed  INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_signals_dedupe
            ON signals(dedupe_key, ts);

        CREATE TABLE IF NOT EXISTS candidates (
            id            TEXT PRIMARY KEY,
            signal_id     TEXT,
            kind          TEXT NOT NULL,
            title         TEXT NOT NULL,
            body          TEXT,
            score         REAL NOT NULL,
            urgency       REAL NOT NULL,
            actionability REAL NOT NULL,
            novelty       REAL NOT NULL,
            status        TEXT NOT NULL DEFAULT 'new',
            created_at    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_candidates_status
            ON candidates(status, score);

        CREATE TABLE IF NOT EXISTS briefings (
            id           TEXT PRIMARY KEY,
            kind         TEXT NOT NULL,
            date         TEXT NOT NULL,
            payload      TEXT NOT NULL,
            delivered_at TEXT,
            created_at   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS feedback (
            id     TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            action TEXT NOT NULL,
            ts     TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS budgets (
            date     TEXT PRIMARY KEY,
            sent     INTEGER NOT NULL DEFAULT 0,
            max_sent INTEGER NOT NULL DEFAULT 3
        );

        CREATE TABLE IF NOT EXISTS connectors (
            id           TEXT PRIMARY KEY,
            version      TEXT NOT NULL,
            status       TEXT NOT NULL,
            scopes       TEXT NOT NULL DEFAULT '[]',
            connected_at TEXT,
            last_sync    TEXT,
            token_ref    TEXT,
            error        TEXT
        );

        CREATE TABLE IF NOT EXISTS connector_items (
            id          TEXT PRIMARY KEY,
            connector   TEXT NOT NULL,
            kind        TEXT NOT NULL,
            external_id TEXT NOT NULL,
            payload     TEXT NOT NULL,
            ts          TEXT NOT NULL,
            UNIQUE(connector, kind, external_id)
        );

        CREATE TABLE IF NOT EXISTS messages (
            id          TEXT PRIMARY KEY,
            external_id TEXT,
            thread_id   TEXT,
            sender      TEXT,
            subject     TEXT,
            snippet     TEXT,
            body        TEXT,
            ts          TEXT,
            taint       TEXT NOT NULL DEFAULT 'untrusted'
        );

        CREATE TABLE IF NOT EXISTS skills (
            id           TEXT PRIMARY KEY,
            version      TEXT NOT NULL,
            manifest     TEXT NOT NULL,
            installed_at TEXT NOT NULL,
            enabled      INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS audit (
            id       TEXT PRIMARY KEY,
            ts       TEXT NOT NULL,
            actor    TEXT NOT NULL,
            action   TEXT NOT NULL,
            target   TEXT,
            detail   TEXT,
            trace_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);

        CREATE TABLE IF NOT EXISTS metrics (
            name       TEXT PRIMARY KEY,
            value      REAL NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS idempotency (
            key      TEXT PRIMARY KEY,
            run_id   TEXT NOT NULL,
            step_key TEXT NOT NULL,
            status   TEXT NOT NULL,
            result   TEXT,
            ts       TEXT NOT NULL
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_runs_idempotency
            ON runs(idempotency_key)
            WHERE idempotency_key IS NOT NULL;
        """
    )


def _migrate_v3(conn: sqlite3.Connection) -> None:
    _exec_script(conn,
        """
        CREATE TABLE IF NOT EXISTS model_usage (
            id                TEXT PRIMARY KEY,
            ts                TEXT NOT NULL,
            provider          TEXT NOT NULL,
            model             TEXT NOT NULL,
            task              TEXT NOT NULL,
            prompt_tokens     INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0,
            latency_ms        REAL NOT NULL DEFAULT 0,
            ok                INTEGER NOT NULL DEFAULT 1,
            cached            INTEGER NOT NULL DEFAULT 0,
            error             TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_model_usage_ts ON model_usage(ts);

        CREATE TABLE IF NOT EXISTS model_cache (
            key        TEXT PRIMARY KEY,
            provider   TEXT NOT NULL,
            model      TEXT NOT NULL,
            response   TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS mcp_servers (
            id         TEXT PRIMARY KEY,
            command    TEXT NOT NULL,
            args       TEXT NOT NULL DEFAULT '[]',
            env        TEXT NOT NULL DEFAULT '{}',
            status     TEXT NOT NULL DEFAULT 'configured',
            created_at TEXT NOT NULL,
            last_error TEXT
        );

        CREATE TABLE IF NOT EXISTS notifications (
            id           TEXT PRIMARY KEY,
            ts           TEXT NOT NULL,
            kind         TEXT NOT NULL,
            title        TEXT NOT NULL,
            body         TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'queued',
            delivered_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_notifications_status ON notifications(status, ts);

        CREATE TABLE IF NOT EXISTS scheduler_runs (
            id            TEXT PRIMARY KEY,
            job           TEXT NOT NULL,
            scheduled_for TEXT NOT NULL,
            started_at    TEXT NOT NULL,
            finished_at   TEXT,
            status        TEXT NOT NULL,
            detail        TEXT NOT NULL DEFAULT '{}',
            UNIQUE(job, scheduled_for)
        );

        CREATE INDEX IF NOT EXISTS idx_facts_active
            ON facts(deleted_at, superseded_by, updated_at);
        CREATE INDEX IF NOT EXISTS idx_runs_state
            ON runs(state, created_at);
        CREATE INDEX IF NOT EXISTS idx_messages_ts ON messages(ts);
        CREATE INDEX IF NOT EXISTS idx_candidates_score
            ON candidates(status, score);
        CREATE INDEX IF NOT EXISTS idx_signals_processed
            ON signals(processed, ts);
        """
    )


def _migrate_v4(conn: sqlite3.Connection) -> None:
    _exec_script(conn,
        """
        CREATE TABLE IF NOT EXISTS secrets (
            name       TEXT PRIMARY KEY,
            nonce      TEXT NOT NULL,
            ciphertext TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
    )
    conn.execute("SAVEPOINT facts_fts_v4")
    try:
        _exec_script(conn,
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
                subject_id, predicate, object, tags,
                content='facts', content_rowid='rowid'
            );
            CREATE TRIGGER IF NOT EXISTS facts_ai AFTER INSERT ON facts BEGIN
                INSERT INTO facts_fts(rowid, subject_id, predicate, object, tags)
                VALUES (new.rowid, new.subject_id, new.predicate, new.object, new.tags);
            END;
            CREATE TRIGGER IF NOT EXISTS facts_ad AFTER DELETE ON facts BEGIN
                INSERT INTO facts_fts(facts_fts, rowid, subject_id, predicate, object, tags)
                VALUES ('delete', old.rowid, old.subject_id, old.predicate, old.object, old.tags);
            END;
            CREATE TRIGGER IF NOT EXISTS facts_au AFTER UPDATE ON facts BEGIN
                INSERT INTO facts_fts(facts_fts, rowid, subject_id, predicate, object, tags)
                VALUES ('delete', old.rowid, old.subject_id, old.predicate, old.object, old.tags);
                INSERT INTO facts_fts(rowid, subject_id, predicate, object, tags)
                VALUES (new.rowid, new.subject_id, new.predicate, new.object, new.tags);
            END;
            INSERT INTO facts_fts(facts_fts) VALUES('rebuild');
            """
        )
    except sqlite3.OperationalError:
        conn.execute("ROLLBACK TO facts_fts_v4")
    finally:
        conn.execute("RELEASE facts_fts_v4")


def _migrate_v5(conn: sqlite3.Connection) -> None:
    _add_column(conn, "runs", "lease_owner", "TEXT")
    _add_column(conn, "runs", "lease_until", "TEXT")
    _exec_script(conn,
        """
        CREATE TABLE IF NOT EXISTS api_rate (
            key          TEXT NOT NULL,
            window_start INTEGER NOT NULL,
            count        INTEGER NOT NULL,
            PRIMARY KEY (key, window_start)
        );
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
        CREATE INDEX IF NOT EXISTS idx_run_steps_created ON run_steps(created_at);
        CREATE INDEX IF NOT EXISTS idx_runs_updated ON runs(updated_at);
        CREATE INDEX IF NOT EXISTS idx_connector_items_ts ON connector_items(ts);
        DELETE FROM model_cache;
        """
    )


def _migrate_v6(conn: sqlite3.Connection) -> None:
    _exec_script(conn,
        """
        CREATE TABLE IF NOT EXISTS webhook_events (
            id         TEXT PRIMARY KEY,
            source     TEXT NOT NULL,
            dedupe_key TEXT,
            payload    TEXT NOT NULL,
            ts         TEXT NOT NULL,
            status     TEXT NOT NULL DEFAULT 'accepted'
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_webhook_dedupe
            ON webhook_events(source, dedupe_key)
            WHERE dedupe_key IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_webhook_ts ON webhook_events(ts);
        """
    )


def _migrate_v7(conn: sqlite3.Connection) -> None:
    _exec_script(conn,
        """
        CREATE TABLE IF NOT EXISTS connector_state (
            connector  TEXT NOT NULL,
            key        TEXT NOT NULL,
            value      TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (connector, key)
        );
        """
    )


def _migrate_v8(conn: sqlite3.Connection) -> None:
    _add_column(conn, "runs", "taint", "TEXT NOT NULL DEFAULT 'trusted'")


def _migrate_v9(conn: sqlite3.Connection) -> None:
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS webhook_subscriptions (
            id           TEXT PRIMARY KEY,
            source       TEXT NOT NULL UNIQUE,
            provider     TEXT NOT NULL DEFAULT 'generic',
            events       TEXT NOT NULL DEFAULT '[]',
            status       TEXT NOT NULL DEFAULT 'active',
            expires_at   TEXT,
            last_used_at TEXT,
            created_at   TEXT NOT NULL,
            updated_at   TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_webhook_subscriptions_status
            ON webhook_subscriptions(status, source);
        """,
    )


def _migrate_v10(conn: sqlite3.Connection) -> None:
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS circuit_breakers (
            key           TEXT PRIMARY KEY,
            state         TEXT NOT NULL DEFAULT 'closed'
                          CHECK (state IN ('closed', 'open', 'half_open')),
            failures      INTEGER NOT NULL DEFAULT 0,
            opened_at     TEXT,
            next_probe_at TEXT,
            updated_at    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_circuit_breakers_state
            ON circuit_breakers(state);
        """,
    )


def _migrate_v11(conn: sqlite3.Connection) -> None:
    # v10 shipped (#62, 4f9dbb9c) before the probe lease existed, and its
    # source is hashed in schema_migrations.  The lease columns therefore get
    # their own version: editing v10 in place would leave every database that
    # already applied it without the columns.
    _add_column(conn, "circuit_breakers", "probe_deadline", "TEXT")
    _add_column(conn, "circuit_breakers", "probe_owner", "TEXT")


def _migrate_v12(conn: sqlite3.Connection) -> None:
    # Fencing tokens and recovery bookkeeping for the run lease (#63).  The
    # columns are additive with defaults, so every existing row keeps working
    # and a second apply is a no-op.  The index serves both the expiry sweep
    # and `dt runs --stale`.
    _add_column(conn, "runs", "fencing_token", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "runs", "recovered", "INTEGER NOT NULL DEFAULT 0")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_runs_state_lease ON runs(state, lease_until)"
    )


def _migrate_v13(conn: sqlite3.Connection) -> None:
    # #101/#102/#103: composed briefs, transparency reports, commitments.
    # The unique keys are the idempotency boundary: one brief per kind and
    # local date, one report per ISO week and timezone.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS briefs (
            id              TEXT PRIMARY KEY,
            kind            TEXT NOT NULL CHECK (kind IN ('morning', 'evening')),
            local_date      TEXT NOT NULL,
            generated_at    TEXT NOT NULL,
            model           TEXT,
            context_hash    TEXT NOT NULL,
            sections_json   TEXT NOT NULL,
            citations_json  TEXT NOT NULL,
            framing         TEXT,
            status          TEXT NOT NULL DEFAULT 'generated',
            degraded        INTEGER NOT NULL DEFAULT 0,
            fallback_reason TEXT,
            delivered_at    TEXT,
            notification_id TEXT,
            length          TEXT NOT NULL DEFAULT 'standard',
            UNIQUE(kind, local_date)
        );
        CREATE INDEX IF NOT EXISTS idx_briefs_date
            ON briefs(local_date, kind);

        CREATE TABLE IF NOT EXISTS proactivity_reports (
            id               TEXT PRIMARY KEY,
            week_start       TEXT NOT NULL,
            week_end         TEXT NOT NULL,
            timezone         TEXT NOT NULL,
            generated_at     TEXT NOT NULL,
            counts_json      TEXT NOT NULL,
            checksum         TEXT NOT NULL,
            status           TEXT NOT NULL DEFAULT 'generated',
            incomplete       INTEGER NOT NULL DEFAULT 0,
            incomplete_reason TEXT,
            delivered_at     TEXT,
            notification_id  TEXT,
            UNIQUE(week_start, timezone)
        );

        CREATE TABLE IF NOT EXISTS commitments (
            id                    TEXT PRIMARY KEY,
            description           TEXT NOT NULL,
            counterparty          TEXT,
            direction             TEXT NOT NULL DEFAULT 'outbound',
            due_at                TEXT,
            due_raw               TEXT,
            status                TEXT NOT NULL DEFAULT 'proposed'
                                  CHECK (status IN (
                                      'proposed', 'active', 'snoozed', 'done',
                                      'dropped', 'needs_review'
                                  )),
            needs_clarification   INTEGER NOT NULL DEFAULT 0,
            sensitivity           TEXT NOT NULL DEFAULT 'normal',
            source                TEXT NOT NULL DEFAULT 'user',
            fact_id               TEXT,
            run_id                TEXT,
            reminder_policy       TEXT NOT NULL
                                  DEFAULT '{"on_due": true, "followup_days": [1]}',
            completed_evidence_id TEXT,
            completed_source      TEXT,
            review_reason         TEXT,
            created_at            TEXT NOT NULL,
            updated_at            TEXT NOT NULL,
            confirmed_at          TEXT,
            completed_at          TEXT,
            snoozed_until         TEXT
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_commitments_dedupe
            ON commitments(
                description, COALESCE(counterparty, ''), COALESCE(due_at, '')
            );
        CREATE INDEX IF NOT EXISTS idx_commitments_due
            ON commitments(status, due_at);
        """,
    )


# The registry is append-only. Never edit, reorder, or reformat a released
# entry: its source is hashed and stored in schema_migrations on first apply.


def _migrate_v14(conn: sqlite3.Connection) -> None:
    # Budgets and the cost ledger (#61). ``runs.budget_state`` is the resume-safe
    # per-dimension high-water mark; the ledger is append-only so a daily
    # aggregate is always exactly the sum of its rows.
    _add_column(conn, "runs", "budget_state", "TEXT NOT NULL DEFAULT '{}'")
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS cost_rates (
            provider      TEXT NOT NULL,
            model         TEXT NOT NULL,
            input_per_1k  REAL NOT NULL DEFAULT 0,
            output_per_1k REAL NOT NULL DEFAULT 0,
            updated_at    TEXT NOT NULL,
            PRIMARY KEY (provider, model)
        );
        CREATE TABLE IF NOT EXISTS cost_ledger (
            id         TEXT PRIMARY KEY,
            run_id     TEXT,
            step_id    TEXT,
            dimension  TEXT NOT NULL
                       CHECK (dimension IN ('tokens', 'cost_usd', 'tool_calls',
                                            'egress_bytes', 'steps', 'seconds')),
            amount     REAL NOT NULL CHECK (amount >= 0),
            unit       TEXT NOT NULL,
            provider   TEXT,
            model      TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cost_ledger_run
            ON cost_ledger(run_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_cost_ledger_day
            ON cost_ledger(created_at, dimension);
        """,
    )
    now = datetime.now(timezone.utc).isoformat()
    seed = (
        ("local.echo", "echo-1", 0.0, 0.0),
        ("openai.compatible", "gpt-4o-mini", 0.00015, 0.0006),
        ("openai.compatible", "gpt-4o", 0.0025, 0.01),
    )
    for provider, model, input_per_1k, output_per_1k in seed:
        conn.execute(
            "INSERT OR IGNORE INTO cost_rates"
            "(provider, model, input_per_1k, output_per_1k, updated_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (provider, model, input_per_1k, output_per_1k, now),
        )


def _migrate_v15(conn: sqlite3.Connection) -> None:
    # Standing consent (#52). Rows are retained after revocation and expiry so
    # the audit trail can explain why a later proposal was not pre-approved.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS consents (
            id             TEXT PRIMARY KEY,
            principal      TEXT NOT NULL,
            device_id      TEXT,
            connector      TEXT NOT NULL,
            action         TEXT NOT NULL,
            resource       TEXT NOT NULL,
            scopes         TEXT NOT NULL DEFAULT '[]',
            note           TEXT,
            policy_version INTEGER NOT NULL DEFAULT 1,
            granted_at     TEXT NOT NULL,
            expires_at     TEXT,
            revoked_at     TEXT,
            revoked_by     TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_consents_lookup
            ON consents(connector, action, revoked_at);
        CREATE INDEX IF NOT EXISTS idx_consents_expiry
            ON consents(expires_at);
        """,
    )


def _migrate_v16(conn: sqlite3.Connection) -> None:
    # Memory lifecycle (#74). ``decay_base`` is the un-decayed base score: each
    # decay run recomputes ``base * factor * importance`` from it instead of
    # compounding the stored score, so a replayed run is idempotent and a fact
    # whose clock is unreadable keeps its last good score.
    _add_column(conn, "facts", "pinned", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "facts", "importance", "REAL NOT NULL DEFAULT 0.5")
    _add_column(conn, "facts", "archived_at", "TEXT")
    _add_column(conn, "facts", "decay_exempt", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "facts", "last_decayed_at", "TEXT")
    _add_column(conn, "facts", "last_decay_factor", "REAL")
    _add_column(conn, "facts", "decay_base", "REAL NOT NULL DEFAULT 1.0")
    # SQLite materializes an added NOT NULL DEFAULT column lazily; rows that
    # predate the ALTER still read as NULL to integrity_check, which fails the
    # migration on any non-empty database.  Rewriting the defaults fixes that.
    conn.execute(
        """
        UPDATE facts SET
            pinned = COALESCE(pinned, 0),
            importance = COALESCE(importance, 0.5),
            decay_exempt = COALESCE(decay_exempt, 0),
            decay_base = COALESCE(decay_base, 1.0)
        """
    )
    _exec_script(
        conn,
        """
        CREATE INDEX IF NOT EXISTS idx_facts_archive
            ON facts(archived_at, score);
        """,
    )


def _migrate_v17(conn: sqlite3.Connection) -> None:
    # Import audit (#76). Counts only: note content never lands in this table.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS import_runs (
            id          TEXT PRIMARY KEY,
            format      TEXT NOT NULL,
            root        TEXT NOT NULL,
            counts_json TEXT NOT NULL DEFAULT '{}',
            created_at  TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_import_runs_created
            ON import_runs(created_at);
        """,
    )


def _migrate_v18(conn: sqlite3.Connection) -> None:
    # Conflict clusters and durable resolutions (#73). Members are recorded when
    # a resolution is written; an open cluster is derived from active facts so a
    # new variant appears without a write.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS conflict_clusters (
            id              TEXT PRIMARY KEY,
            subject_type    TEXT NOT NULL,
            subject_id      TEXT NOT NULL,
            predicate       TEXT NOT NULL,
            status          TEXT NOT NULL DEFAULT 'open'
                            CHECK (status IN ('open', 'resolved', 'stale')),
            created_at      TEXT NOT NULL,
            resolved_at     TEXT,
            resolution_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS conflict_members (
            cluster_id TEXT NOT NULL,
            fact_id    TEXT NOT NULL,
            PRIMARY KEY (cluster_id, fact_id)
        );
        CREATE INDEX IF NOT EXISTS idx_conflict_clusters_status
            ON conflict_clusters(status, created_at);
        CREATE INDEX IF NOT EXISTS idx_conflict_clusters_key
            ON conflict_clusters(subject_type, subject_id, predicate);
        """,
    )


def _migrate_v19(conn: sqlite3.Connection) -> None:
    # Merkle checkpoints over the run ledger (#55). A checkpoint commits to a
    # contiguous seq window of one run; the linear chain stays authoritative,
    # so this table only stores roots and the linking digest.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS ledger_checkpoints (
            id                   TEXT PRIMARY KEY,
            run_id               TEXT NOT NULL,
            start_seq            INTEGER NOT NULL,
            end_seq              INTEGER NOT NULL,
            root_hash            TEXT NOT NULL,
            prev_checkpoint_hash TEXT NOT NULL DEFAULT '',
            signature            TEXT NOT NULL DEFAULT '',
            created_at           TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ledger_checkpoints_run
            ON ledger_checkpoints(run_id, end_seq);
        """,
    )


def _migrate_v20(conn: sqlite3.Connection) -> None:
    # Persisted policy documents (#50 slice c). ``policy_rules`` is keyed by
    # ``(version, id)`` rather than ``id`` alone: the same rule id is expected to
    # survive several versions, and a rollback must be able to keep both. The
    # document bytes live in ``policy_versions`` so a rollback restores what was
    # activated instead of re-parsing today's text.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS policy_versions (
            version       INTEGER PRIMARY KEY,
            document_json TEXT NOT NULL,
            digest        TEXT NOT NULL,
            created_at    TEXT NOT NULL,
            created_by    TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS policy_rules (
            id         TEXT NOT NULL,
            version    INTEGER NOT NULL,
            priority   INTEGER NOT NULL DEFAULT 0,
            enabled    INTEGER NOT NULL DEFAULT 1,
            match_json TEXT NOT NULL DEFAULT '{}',
            decision   TEXT NOT NULL,
            reason     TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (version, id)
        );
        CREATE INDEX IF NOT EXISTS idx_policy_rules_version
            ON policy_rules(version, enabled, priority);
        """,
    )


def _migrate_v21(conn: sqlite3.Connection) -> None:
    # Tamper-evident audit chain and Merkle checkpoints (#57). Existing rows are
    # hashed in rowid order and marked legacy=1, so the chain starts at the
    # migration point instead of pretending those rows were written by this code.
    _add_column(conn, "audit", "seq", "INTEGER")
    _add_column(conn, "audit", "prev_hash", "TEXT")
    _add_column(conn, "audit", "hash", "TEXT")
    _add_column(conn, "audit", "legacy", "INTEGER NOT NULL DEFAULT 0")
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS audit_checkpoints (
            id                   TEXT PRIMARY KEY,
            start_seq            INTEGER NOT NULL,
            end_seq              INTEGER NOT NULL,
            root_hash            TEXT NOT NULL,
            prev_checkpoint_hash TEXT NOT NULL DEFAULT '',
            signature            TEXT NOT NULL DEFAULT '',
            created_at           TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_checkpoints_end
            ON audit_checkpoints(end_seq);
        """,
    )
    from . import obs

    obs.backfill_audit_chain(conn)
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_seq ON audit(seq)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit(action, ts)"
    )
    # A checkpoint over everything that exists today gives retention a floor and
    # makes the pre-v20 rows provable from the migration point onward.
    obs.checkpoint_audit(conn, final=True, commit=False)


def _migrate_v22(conn: sqlite3.Connection) -> None:
    # Evidence graph and citations (#71). ``evidence`` holds one row per source
    # (ledger event, document, URL, import, synthetic); ``fact_evidence`` is the
    # many-to-many link; ``facts.primary_evidence_id`` is what a list view shows
    # without a join. Existing facts are backfilled from the event ids already in
    # ``facts.provenance``, so gaining a table never loses provenance, and a fact
    # whose event is gone gets a synthetic row instead of a made-up snippet.
    _add_column(conn, "facts", "primary_evidence_id", "TEXT")
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS evidence (
            id           TEXT PRIMARY KEY,
            source       TEXT NOT NULL,
            kind         TEXT NOT NULL,
            snippet      TEXT NOT NULL DEFAULT '',
            url          TEXT,
            content_hash TEXT NOT NULL,
            ts           TEXT NOT NULL,
            taint        TEXT NOT NULL DEFAULT 'trusted',
            metadata     TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_content_hash
            ON evidence(content_hash);
        CREATE TABLE IF NOT EXISTS fact_evidence (
            fact_id     TEXT NOT NULL,
            evidence_id TEXT NOT NULL,
            relation    TEXT NOT NULL DEFAULT 'asserted',
            weight      REAL NOT NULL DEFAULT 1.0,
            created_at  TEXT NOT NULL,
            PRIMARY KEY (fact_id, evidence_id, relation)
        );
        CREATE INDEX IF NOT EXISTS idx_fact_evidence_fact
            ON fact_evidence(fact_id);
        CREATE INDEX IF NOT EXISTS idx_fact_evidence_evidence
            ON fact_evidence(evidence_id);
        """,
    )
    from . import evidence

    evidence.backfill(conn)


def _migrate_v23(conn: sqlite3.Connection) -> None:
    # Entity graph slice A (#69). ``entities``/``entity_aliases`` are the
    # canonical object and its lookup spellings; ``entity_merges`` is the audit
    # row the merge/split slice fills in. ``facts.entity_id`` stays NULL for
    # existing rows: the lazy backfill belongs to the resolution-at-write slice,
    # and ``subject_id`` remains readable for compatibility.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS entities (
            id             TEXT PRIMARY KEY,
            type           TEXT NOT NULL,
            canonical_name TEXT NOT NULL,
            created_at     TEXT NOT NULL,
            updated_at     TEXT NOT NULL,
            merged_into    TEXT REFERENCES entities(id)
        );
        CREATE INDEX IF NOT EXISTS idx_entities_type
            ON entities(type);
        CREATE INDEX IF NOT EXISTS idx_entities_merged_into
            ON entities(merged_into);
        CREATE TABLE IF NOT EXISTS entity_aliases (
            alias      TEXT PRIMARY KEY,
            entity_id  TEXT NOT NULL REFERENCES entities(id),
            source     TEXT NOT NULL,
            confidence REAL NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_entity_aliases_entity
            ON entity_aliases(entity_id);
        CREATE TABLE IF NOT EXISTS entity_merges (
            id          TEXT PRIMARY KEY,
            from_entity TEXT NOT NULL REFERENCES entities(id),
            to_entity   TEXT NOT NULL REFERENCES entities(id),
            merged_at   TEXT NOT NULL,
            actor       TEXT NOT NULL,
            reason      TEXT NOT NULL DEFAULT '',
            reversible  INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_entity_merges_from
            ON entity_merges(from_entity);
        CREATE INDEX IF NOT EXISTS idx_entity_merges_to
            ON entity_merges(to_entity);
        """,
    )
    _add_column(conn, "facts", "entity_id", "TEXT REFERENCES entities(id)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_facts_entity ON facts(entity_id)"
    )


def _migrate_v24(conn: sqlite3.Connection) -> None:
    # Entity graph slice B (#69): resolution at write time matches a subject on
    # an alias row or on a canonical name, so the canonical spelling needs a
    # normalized lookup key. ``name_key`` is that key (NFKC, zero-width deleted,
    # whitespace collapsed, case-folded) and is filled here for the entities
    # slice A created through create_entity. It is indexed, not unique: two
    # entities sharing a key is a decision for the merge slice, not a reason to
    # refuse an upgrade.
    from . import entities

    _add_column(conn, "entities", "name_key", "TEXT")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_entities_name_key ON entities(type, name_key)"
    )
    rows = conn.execute(
        "SELECT id, canonical_name FROM entities WHERE name_key IS NULL"
    ).fetchall()
    for row in rows:
        try:
            key = entities.normalize_alias(row["canonical_name"])
        except ValueError:
            # A name made only of invisible characters has no lookup key; keep
            # the row readable and let the merge slice decide what it becomes.
            key = row["canonical_name"].casefold()
        conn.execute("UPDATE entities SET name_key = ? WHERE id = ?", (key, row["id"]))


def _migrate_v25(conn: sqlite3.Connection) -> None:
    # Entity-level delta sync (#77): a durable op log, per-table version
    # counters, per-peer cursors, and conflict records. Existing rows are
    # seeded at version 1 so a delta bundle from an upgraded database starts
    # from the real contents instead of empty tables. Execution logs (runs,
    # events, audit) stay device-local; see daythread/syncops.py.
    from . import syncops

    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS sync_ops (
            id           TEXT PRIMARY KEY,
            entity_table TEXT NOT NULL,
            entity_id    TEXT NOT NULL,
            op           TEXT NOT NULL,
            version      INTEGER NOT NULL,
            base_version INTEGER NOT NULL DEFAULT 0,
            device_id    TEXT NOT NULL,
            ts           TEXT NOT NULL,
            payload_hash TEXT NOT NULL,
            payload_json TEXT,
            tombstone    INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_sync_ops_table_version
            ON sync_ops(entity_table, version);
        CREATE INDEX IF NOT EXISTS idx_sync_ops_device_version
            ON sync_ops(device_id, version);
        CREATE TABLE IF NOT EXISTS sync_state (
            entity_table TEXT PRIMARY KEY,
            last_version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sync_devices (
            device_id        TEXT PRIMARY KEY,
            last_seen        TEXT,
            last_ack_version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sync_cursors (
            peer_device  TEXT NOT NULL,
            entity_table TEXT NOT NULL,
            last_version INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (peer_device, entity_table)
        );
        CREATE TABLE IF NOT EXISTS sync_versions (
            entity_table TEXT NOT NULL,
            entity_id    TEXT NOT NULL,
            last_version INTEGER NOT NULL DEFAULT 0,
            payload_hash TEXT,
            PRIMARY KEY (entity_table, entity_id)
        );
        CREATE TABLE IF NOT EXISTS sync_applied (
            op_id      TEXT PRIMARY KEY,
            device_id  TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sync_reflected (
            entity_table TEXT NOT NULL,
            entity_id    TEXT NOT NULL,
            version      INTEGER NOT NULL,
            payload_hash TEXT NOT NULL,
            PRIMARY KEY (entity_table, entity_id, version)
        );
        CREATE TABLE IF NOT EXISTS sync_erased (
            entity_table   TEXT NOT NULL,
            entity_id      TEXT NOT NULL,
            erased_at      TEXT NOT NULL,
            erase_version  INTEGER NOT NULL,
            tombstone_hash TEXT NOT NULL,
            reason         TEXT NOT NULL,
            PRIMARY KEY (entity_table, entity_id)
        );
        CREATE TABLE IF NOT EXISTS sync_conflicts (
            id             TEXT PRIMARY KEY,
            entity_table   TEXT NOT NULL,
            entity_id      TEXT NOT NULL,
            op_id          TEXT NOT NULL,
            device_id      TEXT NOT NULL DEFAULT '',
            base_version   INTEGER NOT NULL DEFAULT 0,
            local_version  INTEGER NOT NULL DEFAULT 0,
            remote_version INTEGER NOT NULL DEFAULT 0,
            payload_json   TEXT,
            payload_hash   TEXT,
            reason         TEXT NOT NULL DEFAULT 'rival_live',
            created_at     TEXT NOT NULL,
            resolved_at    TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_sync_conflicts_entity
            ON sync_conflicts(entity_table, entity_id);
        """,
    )
    # Version 1 is reserved for the seeded baseline, so the first write after
    # the upgrade is version 2: a version number is never handed out twice.
    for table in syncops.SYNCABLE_TABLES:
        conn.execute(
            "INSERT OR IGNORE INTO sync_state(entity_table, last_version) VALUES (?, 0)",
            (table,),
        )
    syncops.seed_baseline(conn)


def _migrate_v26(conn: sqlite3.Connection) -> None:
    # Measured vs estimated ledger rows (#279). ``estimated`` is 1 when the
    # amount came from the worst-case table instead of a measurement; the
    # default keeps every pre-existing row classified as measured, which is
    # what it was before the egress channel existed.
    _add_column(conn, "cost_ledger", "estimated", "INTEGER NOT NULL DEFAULT 0")


def _migrate_v27(conn: sqlite3.Connection) -> None:
    # Which sources a run could not inject, for replay detection (#284).
    # NULL means the run predates the column: "marker absent", not "replayable".
    _add_column(conn, "runs", "not_replayable", "TEXT")


def _migrate_v28(conn: sqlite3.Connection) -> None:
    # Redacted external adapter responses for replay (#247). One row per
    # (run, step, adapter); a retry of the same request upserts, so a recording
    # is evidence of what the adapters returned, not of how often they ran.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS run_recordings (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id        TEXT NOT NULL,
            step_id       TEXT NOT NULL,
            adapter       TEXT NOT NULL,
            request_hash  TEXT NOT NULL,
            response_json TEXT NOT NULL,
            created_at    TEXT NOT NULL,
            UNIQUE(run_id, step_id, adapter)
        );
        CREATE INDEX IF NOT EXISTS idx_run_recordings_run
            ON run_recordings(run_id, step_id);
        """,
    )


def _migrate_v29(conn: sqlite3.Connection) -> None:
    # Entity merge/split slice C (#69, #306). ``entity_merges`` records the pair
    # and the actor; these two tables record what the merge actually moved, so a
    # split reverses rows instead of inferring them. Without the move log an
    # alias the target already owned is indistinguishable from one the merge
    # brought over, and a split could only guess. ``entity_merge_splits`` is also
    # the double-split guard: its primary key makes a second split of one merge
    # impossible.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS entity_merge_moves (
            merge_id    TEXT NOT NULL REFERENCES entity_merges(id),
            kind        TEXT NOT NULL,
            row_id      TEXT NOT NULL,
            from_entity TEXT NOT NULL,
            to_entity   TEXT NOT NULL,
            PRIMARY KEY (merge_id, kind, row_id)
        );
        CREATE INDEX IF NOT EXISTS idx_entity_merge_moves_merge
            ON entity_merge_moves(merge_id);
        CREATE TABLE IF NOT EXISTS entity_merge_splits (
            merge_id         TEXT PRIMARY KEY REFERENCES entity_merges(id),
            split_at         TEXT NOT NULL,
            actor            TEXT NOT NULL,
            restored_facts   INTEGER NOT NULL,
            restored_aliases INTEGER NOT NULL,
            kept_facts       INTEGER NOT NULL,
            kept_aliases     INTEGER NOT NULL
        );
        """,
    )


def _migrate_v30(conn: sqlite3.Connection) -> None:
    # Approval records bound to the diff the approver was shown (#354).
    # ``legacy`` marks a row reconstructed from a pre-v30 ``approval`` ledger
    # step; the ledger is evidence, so it is never rewritten by this migration.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS approvals (
            id            TEXT PRIMARY KEY,
            run_id        TEXT NOT NULL,
            step_id       TEXT,
            action        TEXT NOT NULL,
            resource      TEXT NOT NULL DEFAULT '',
            diff_json     TEXT NOT NULL,
            diff_hash     TEXT NOT NULL,
            risk          TEXT NOT NULL,
            taint         TEXT NOT NULL,
            scope         TEXT,
            status        TEXT NOT NULL,
            expires_at    TEXT,
            decided_at    TEXT,
            approver      TEXT,
            receipt_json  TEXT,
            legacy        INTEGER NOT NULL DEFAULT 0,
            created_at    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_approvals_run_status
            ON approvals(run_id, status);
        CREATE INDEX IF NOT EXISTS idx_approvals_status_expires
            ON approvals(status, expires_at);
        """,
    )
    rows = conn.execute(
        "SELECT id, run_id, payload, created_at FROM run_steps"
        " WHERE kind = 'approval' ORDER BY seq ASC"
    ).fetchall()
    for row in rows:
        run = conn.execute(
            "SELECT plan, tool, risk, taint FROM runs WHERE id = ?",
            (row["run_id"],),
        ).fetchone()
        if run is None:
            continue
        try:
            payload = json.loads(row["payload"] or "{}")
        except (TypeError, ValueError):
            payload = {}
        approver = payload.get("approver") if isinstance(payload, dict) else None
        plan_text = run["plan"] or "{}"
        conn.execute(
            """
            INSERT OR IGNORE INTO approvals(
                id, run_id, step_id, action, resource, diff_json, diff_hash,
                risk, taint, scope, status, expires_at, decided_at, approver,
                receipt_json, legacy, created_at
            ) VALUES (?, ?, NULL, ?, '', ?, ?, ?, ?, NULL, 'approved', NULL, ?, ?, NULL, 1, ?)
            """,
            (
                "legacy-{}".format(row["id"]),
                row["run_id"],
                run["tool"] or "",
                plan_text,
                hashlib.sha256(plan_text.encode("utf-8")).hexdigest(),
                run["risk"] or "read",
                run["taint"] or "trusted",
                row["created_at"],
                approver,
                row["created_at"],
            ),
        )

def _migrate_v31(conn: sqlite3.Connection) -> None:
    # Operational controls (#121 G03): the kill switch and feature flags are
    # durable state read by the runtime gate, so they need tables rather than
    # ad-hoc settings rows. ``freezes`` keeps cleared rows (``cleared_at``) so
    # the record of who froze what, and when, survives the unfreeze.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS flags (
            name       TEXT PRIMARY KEY,
            enabled    INTEGER NOT NULL DEFAULT 0,
            scope      TEXT,
            updated_at TEXT NOT NULL,
            updated_by TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS freezes (
            id         TEXT PRIMARY KEY,
            scope      TEXT NOT NULL,
            reason     TEXT NOT NULL,
            created_at TEXT NOT NULL,
            cleared_at TEXT,
            cleared_by TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_freezes_active
            ON freezes(scope, cleared_at);
        """,
    )


def _migrate_v32(conn: sqlite3.Connection) -> None:
    # Saga compensation (#59).  The ledger stays the source of truth for what
    # was compensated; ``compensations`` is the index a resume reads so it does
    # not scan the whole chain, and ``runs.on_failure``/``runs.irreversible``
    # make the failure policy an inspected property of the run.
    _add_column(conn, "runs", "on_failure", "TEXT")
    _add_column(conn, "runs", "irreversible", "INTEGER NOT NULL DEFAULT 0")
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS compensations (
            id          TEXT PRIMARY KEY,
            run_id      TEXT NOT NULL,
            step_id     TEXT NOT NULL,
            status      TEXT NOT NULL,
            recipe_hash TEXT NOT NULL,
            result      TEXT,
            created_at  TEXT NOT NULL,
            updated_at  TEXT NOT NULL,
            UNIQUE(run_id, step_id)
        );
        CREATE INDEX IF NOT EXISTS idx_compensations_run
            ON compensations(run_id, status);
        """,
    )
    # Backfill: a run that already recorded an irreversible step can never be
    # compensated, so its policy becomes the stop it would have been proposed
    # with.  The ledger is read, not rewritten.
    rows = conn.execute("SELECT id FROM runs WHERE on_failure IS NULL").fetchall()
    for row in rows:
        steps = conn.execute(
            "SELECT payload FROM run_steps WHERE run_id = ?"
            " AND kind IN ('executed', 'step.succeeded')",
            (row["id"],),
        ).fetchall()
        irreversible = False
        for step in steps:
            try:
                payload = json.loads(step["payload"])
            except (TypeError, ValueError):
                continue
            if isinstance(payload, dict) and payload.get("irreversible"):
                irreversible = True
                break
        if irreversible:
            conn.execute(
                "UPDATE runs SET irreversible = 1, on_failure = 'stop', updated_at = ?"
                " WHERE id = ? AND on_failure IS NULL",
                (_utc_now(), row["id"]),
            )


def _migrate_v33(conn: sqlite3.Connection) -> None:
    # Per-entity taint (#355): the run-level flag cannot say that the webhook
    # payload a step reads is untrusted. ``taint_sources`` is the evidence join
    # every step consults; the backfill marks external rows untrusted and never
    # upgrades a row that already says so.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS taint_sources (
            entity_type     TEXT NOT NULL,
            entity_id       TEXT NOT NULL,
            source_event_id TEXT,
            taint           TEXT NOT NULL,
            created_at      TEXT NOT NULL,
            PRIMARY KEY (entity_type, entity_id)
        );
        CREATE INDEX IF NOT EXISTS idx_taint_sources_taint
            ON taint_sources(taint);
        """,
    )

    def _table_exists(name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        ).fetchone()
        return row is not None

    if _table_exists("messages"):
        # A message row carries its own taint; trusted stays trusted, anything
        # unrecognised is external and untrusted.
        _exec_script(
            conn,
            """
            INSERT OR IGNORE INTO taint_sources(entity_type, entity_id, source_event_id, taint, created_at)
            SELECT 'message', id, NULL,
                   CASE WHEN taint = 'trusted' THEN 'trusted' ELSE 'untrusted' END,
                   COALESCE(ts, '')
            FROM messages;
            """,
        )
    for table, entity_type in (("webhook_events", "webhook"), ("connector_items", "connector_item")):
        if not _table_exists(table):
            continue
        _exec_script(
            conn,
            """
            INSERT OR IGNORE INTO taint_sources(entity_type, entity_id, source_event_id, taint, created_at)
            SELECT '{entity_type}', id, NULL, 'untrusted', COALESCE(ts, '')
            FROM {table};
            """.format(entity_type=entity_type, table=table),
        )



def _migrate_v34(conn: sqlite3.Connection) -> None:
    # Local semantic index (#68 V1).  The table is the index: one row per
    # (fact, model), holding the float32 blob and the content-addressed key that
    # decides whether a reindex has any work to do.  ``sensitivity`` is stored on
    # the row because the cache key is partitioned by it; a vector embedded for
    # ``normal`` text must never be reused for ``secret`` text.
    #
    # No backfill and no foreign key: an explicit reindex (V2) fills this table,
    # so a migration on a large database stays O(1) and an interrupted upgrade
    # has nothing to resume.  `facts` rows are soft-deleted, so ON DELETE CASCADE
    # could not fire anyway; erasure deletes these rows explicitly
    # (privacy.forget_subject / privacy.purge_tombstones).
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS fact_embeddings (
            fact_id      TEXT NOT NULL,
            model        TEXT NOT NULL,
            dim          INTEGER NOT NULL,
            vector       BLOB NOT NULL,
            content_hash TEXT NOT NULL,
            sensitivity  TEXT NOT NULL DEFAULT 'normal',
            updated_at   TEXT NOT NULL,
            PRIMARY KEY(fact_id, model)
        );
        CREATE INDEX IF NOT EXISTS idx_fact_embeddings_hash
            ON fact_embeddings(content_hash);
        CREATE TABLE IF NOT EXISTS embedding_meta (
            model      TEXT PRIMARY KEY,
            dim        INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            source     TEXT NOT NULL
        );
        """,
    )


def _migrate_v35(conn: sqlite3.Connection) -> None:
    # Webhook v2 (#90): a redacted dead-letter queue plus the renewal state
    # that makes an expiring subscription visible without changing the
    # delivery contract.  The queue stores no plaintext body: a redacted copy
    # is for diagnostics only, while the digests and verification metadata let
    # an operator re-supply the original bytes for a verified replay.  Existing
    # rows default to manual renewal.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS webhook_dlq (
            id                  TEXT PRIMARY KEY,
            source              TEXT NOT NULL,
            provider            TEXT NOT NULL DEFAULT 'generic',
            event_id            TEXT,
            reason              TEXT NOT NULL,
            payload_hash        TEXT NOT NULL,
            payload_json        TEXT NOT NULL,
            signature_hash      TEXT,
            signature_verified  INTEGER NOT NULL DEFAULT 0,
            verify_timestamp    TEXT,
            verify_nonce        TEXT,
            attempts            INTEGER NOT NULL DEFAULT 0,
            status              TEXT NOT NULL DEFAULT 'failed',
            created_at          TEXT NOT NULL,
            last_attempt_at     TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_webhook_dlq_status
            ON webhook_dlq(status, created_at);
        CREATE INDEX IF NOT EXISTS idx_webhook_dlq_source
            ON webhook_dlq(source, created_at);
        """,
    )
    _add_column(
        conn, "webhook_subscriptions", "renew_mode", "TEXT NOT NULL DEFAULT 'manual'"
    )
    _add_column(conn, "webhook_subscriptions", "last_renew_at", "TEXT")
    _add_column(conn, "webhook_subscriptions", "renew_error", "TEXT")


def _migrate_v36(conn: sqlite3.Connection) -> None:
    # #407 finding 1: rejected credentials are counted per second, separately
    # from the deduped ``ops.auth_failed`` audit row.  The audit chain stays one
    # row per (surface, second) while this table holds the attempt total, so a
    # credential burst in one second reaches the auto-freeze threshold.  Old
    # buckets are pruned by the recorder to the active window.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS control_counters (
            name   TEXT NOT NULL,
            bucket TEXT NOT NULL,
            value  INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(name, bucket)
        );
        CREATE INDEX IF NOT EXISTS idx_control_counters_bucket
            ON control_counters(name, bucket);
        """,
    )


def _migrate_v37(conn: sqlite3.Connection) -> None:
    # #88: per-connector, per-action rate governance.  ``connector_limits`` is
    # the effective quota (seeded from a manifest, changeable only by an
    # operator) and ``connector_usage`` the counters, keyed by a clock-derived
    # window string: ``m:<UTC minute>`` for the per-minute bucket, ``d:<UTC
    # day>`` for the daily budget and ``a:<window>:<reason>:<action>`` for the
    # one-audit-row-per-window denial marker.  No backfill: an empty table means
    # "no quota consumed", which is the truth on upgrade; the first governed
    # call seeds the row.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS connector_limits (
            connector   TEXT NOT NULL,
            action      TEXT NOT NULL,
            rpm         INTEGER NOT NULL,
            daily       INTEGER NOT NULL,
            burst       INTEGER NOT NULL,
            retry_after TEXT NOT NULL DEFAULT '',
            updated_at  TEXT NOT NULL,
            PRIMARY KEY (connector, action)
        );
        CREATE TABLE IF NOT EXISTS connector_usage (
            connector    TEXT NOT NULL,
            action       TEXT NOT NULL,
            window_start TEXT NOT NULL,
            count        INTEGER NOT NULL,
            PRIMARY KEY (connector, action, window_start)
        );
        CREATE INDEX IF NOT EXISTS idx_connector_usage_window
            ON connector_usage(window_start);
        """,
    )


def _migrate_v38(conn: sqlite3.Connection) -> None:
    # #359: a decision now has a scope (once/session/standing) and a deadline.
    # ``scope`` existed since v30 but was never written; ``session_id`` binds a
    # session-scoped decision to the session that presented it, and
    # ``consumed_at`` records the one completion a ``once`` approval authorises.
    # Rows written before this migration keep NULL scope (read as ``once``) and
    # NULL deadline (never expires), so an old pending decision is not silently
    # invalidated by the upgrade.
    _add_column(conn, "approvals", "session_id", "TEXT")
    _add_column(conn, "approvals", "consumed_at", "TEXT")
    _add_column(conn, "approvals", "note", "TEXT")


def _migrate_v39(conn: sqlite3.Connection) -> None:
    # #104: durable retry state. ``attempts``/``last_error`` drive dead-letter
    # across restarts; ``ack_at`` is when the OS adapter accepted the delivery.
    # Existing rows keep their status and start at zero attempts.
    _add_column(conn, "notifications", "attempts", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "notifications", "last_error", "TEXT")
    _add_column(conn, "notifications", "ack_at", "TEXT")
    _add_column(conn, "notifications", "claimed_at", "TEXT")
    conn.execute("UPDATE notifications SET attempts = COALESCE(attempts, 0)")
    _exec_script(
        conn,
        """
        CREATE INDEX IF NOT EXISTS idx_notifications_retry
            ON notifications(status, ts);
        """,
    )


def _migrate_v40(conn: sqlite3.Connection) -> None:
    # #95: the response cache is partitioned by sensitivity.  The partition is
    # hashed into the cache key, so a row written before this version carries a
    # key this code can never produce for the same prompt: those rows are
    # unreachable, not ``normal`` rows.  Nothing serves them; they sit until
    # ``expires_at`` passes and maintenance prunes them, and the
    # ``NOT NULL DEFAULT 'normal'`` column grants no read on its own.
    _add_column(
        conn, "model_cache", "sensitivity", "TEXT NOT NULL DEFAULT 'normal'"
    )
    _exec_script(
        conn,
        """
        CREATE INDEX IF NOT EXISTS idx_model_cache_partition
            ON model_cache(sensitivity, expires_at);
        """,
    )


def _migrate_v41(conn: sqlite3.Connection) -> None:
    # #105: the API event stream needs ids a reconnect can replay from, so the
    # log is persisted rather than kept in memory.  The payload is JSON text of
    # ids and scalars only (``daythread/events.py`` enforces that); retention is
    # a bounded row count and window, trimmed by the writer.  No existing table
    # changes, and no row is backfilled: the stream starts at the next event.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS event_log (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            type         TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at   TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_event_log_created
            ON event_log(created_at);
        """,
    )

def _migrate_v42(conn: sqlite3.Connection) -> None:
    # #435: rotation needs the last version handed out and when it was
    # refreshed. Existing connectors start at version 1 and a missing token
    # field reads as the stored version, so no vault entry is rewritten.
    _add_column(conn, "connectors", "token_version", "INTEGER NOT NULL DEFAULT 1")
    _add_column(conn, "connectors", "last_refresh_at", "TEXT")


def _migrate_v43(conn: sqlite3.Connection) -> None:
    # #60: a run that waits must survive a restart, so the timer state lives on
    # the run row (``wake_at`` is UTC, ``waiting_on`` is JSON text that names the
    # step and, for a human task, its id).  ``human_tasks`` keeps the question,
    # the response schema and the answer; the answer is untrusted input until it
    # validates, so it is stored as JSON text and only its hash reaches the
    # ledger.  No row is backfilled: nothing was waiting before this build.
    _add_column(conn, "runs", "wake_at", "TEXT")
    _add_column(conn, "runs", "waiting_on", "TEXT")
    _add_column(conn, "runs", "wait_reason", "TEXT")
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS human_tasks (
            id            TEXT PRIMARY KEY,
            run_id        TEXT NOT NULL,
            step_id       TEXT NOT NULL,
            prompt        TEXT NOT NULL,
            schema_json   TEXT NOT NULL DEFAULT '{}',
            assignee      TEXT NOT NULL DEFAULT 'user',
            status        TEXT NOT NULL,
            response_json TEXT,
            expires_at    TEXT,
            created_at    TEXT NOT NULL,
            decided_at    TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_human_tasks_status_expires
            ON human_tasks(status, expires_at);
        CREATE INDEX IF NOT EXISTS idx_human_tasks_run
            ON human_tasks(run_id);
        -- No extra (state, wake_at) index here on purpose: the v12
        -- idx_runs_state_lease(state, lease_until) prefix already serves the
        -- waiting-run scans, and a second state-first index makes SQLite pick
        -- it for runtime.stale_runs' `state='running' ... ORDER BY updated_at`
        -- plan, which tests/test_lease_fencing.py pins to the lease index.
        -- Waiting runs are a small set by design (one row per suspended run);
        -- measured at 1k rows: due scan 0.8ms, list 5ms without the index.
        """,
    )


def _migrate_v44(conn: sqlite3.Connection) -> None:
    # #320: device identity starts with the key material and the trust store.
    # The private seed lives only in the encrypted vault, so the row keeps the
    # public key and a 16-hex-character fingerprint of it; ``status`` records
    # trust and ``key_version`` leaves room for rotation, but nothing verifies
    # a signature yet.  No row is backfilled: no device existed before this
    # build, and a missing row is the honest "no identity" state.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS devices (
            device_id   TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            platform    TEXT NOT NULL
                        CHECK (platform IN ('linux', 'darwin', 'windows', 'unknown')),
            public_key  TEXT NOT NULL UNIQUE,
            fingerprint TEXT NOT NULL,
            status      TEXT NOT NULL
                        CHECK (status IN ('pending', 'trusted', 'revoked')),
            key_version INTEGER NOT NULL DEFAULT 1,
            key_storage TEXT NOT NULL
                        CHECK (key_storage IN ('vault', 'keychain', 'fallback')),
            paired_at   TEXT,
            last_seen   TEXT,
            revoked_at  TEXT,
            created_at  TEXT NOT NULL
        );
        """,
    )


def _migrate_v45(conn: sqlite3.Connection) -> None:
    # #72: the review queue for extracted fact candidates.  A row starts
    # ``pending``; accepting it writes the fact and the evidence link, so this
    # table is the durable record of proposals that have not become facts yet.
    # ``fact_id`` is filled on accept only and ``evidence_span`` holds the
    # resolved ``{start, end, quote}`` span.  No row is backfilled: no candidate
    # existed before this build.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS extraction_candidates (
            id              TEXT PRIMARY KEY,
            source_event_id TEXT,
            payload_json    TEXT NOT NULL,
            status          TEXT NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'accepted', 'rejected')),
            confidence      REAL NOT NULL,
            evidence_span   TEXT NOT NULL,
            model           TEXT,
            created_at      TEXT NOT NULL,
            reviewed_at     TEXT,
            reviewed_by     TEXT,
            fact_id         TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_extraction_candidates_status
            ON extraction_candidates(status, created_at);
        """,
    )


def _migrate_v46(conn: sqlite3.Connection) -> None:
    # #79 slice B: one row per pairing request/token exchange.  ``id`` is the
    # 32-byte nonce, ``initiator_key`` is the new device's public key, and
    # ``code_hash`` is SHA-256 of the printed request code.  The code itself
    # is never stored.  Status moves pending -> approved on the approver and
    # pending -> accepted on the new device; a failed or interrupted run
    # rolls back before changing this row.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS device_pairings (
            id            TEXT PRIMARY KEY,
            code_hash     TEXT NOT NULL UNIQUE,
            initiator_key TEXT NOT NULL,
            expires_at    TEXT NOT NULL,
            status        TEXT NOT NULL
                          CHECK (status IN ('pending', 'approved', 'accepted')),
            created_at    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_device_pairings_status_expires
            ON device_pairings(status, expires_at);
        """,
    )


def _migrate_v47(conn: sqlite3.Connection) -> None:
    # #94 slice 1: the guardrail findings store.  Rows hold one redacted,
    # bounded snippet and never a raw matched value; one audit row per finding
    # is written in the same transaction.  No row is backfilled: no guardrail
    # finding existed before this build.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS guardrail_findings (
            id               TEXT PRIMARY KEY,
            run_id           TEXT,
            stage            TEXT NOT NULL,
            kind             TEXT NOT NULL,
            severity         TEXT NOT NULL,
            action           TEXT NOT NULL,
            redacted_snippet TEXT NOT NULL,
            created_at       TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_guardrail_findings_created
            ON guardrail_findings(created_at);
        CREATE INDEX IF NOT EXISTS idx_guardrail_findings_kind_severity
            ON guardrail_findings(kind, severity);
        """,
    )


def _migrate_v48(conn: sqlite3.Connection) -> None:
    # #70: bitemporal memory. ``facts.recorded_at`` is when Daythread learned
    # the fact; existing rows are backfilled from ``updated_at``. History rows
    # carry the instant they were recorded, backfilled from their original ts.
    # ``valid_from``/``valid_to`` keep their existing valid-time semantics.
    _add_column(conn, "facts", "recorded_at", "TEXT")
    _add_column(conn, "fact_history", "recorded_at", "TEXT")
    conn.execute(
        "UPDATE facts SET recorded_at = updated_at WHERE recorded_at IS NULL OR recorded_at = ''"
    )
    conn.execute(
        "UPDATE fact_history SET recorded_at = ts WHERE recorded_at IS NULL OR recorded_at = ''"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_facts_valid_time "
        "ON facts(subject_type, subject_id, predicate, valid_from, valid_to)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_facts_recorded_at ON facts(recorded_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_fact_history_recorded_at "
        "ON fact_history(recorded_at)"
    )


def _migrate_v49(conn: sqlite3.Connection) -> None:
    # #80 (S04): encrypted, chunked blob sync. ``blobs`` rows carry the local
    # metadata and manifest (synced as a manifest op); ``blob_chunks`` tracks
    # which ciphertext chunks a device has uploaded/pulled. No row is
    # backfilled: attachments were not synced before this build.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS blobs (
            id            TEXT PRIMARY KEY,
            path          TEXT NOT NULL,
            size          INTEGER NOT NULL,
            chunk_size    INTEGER NOT NULL,
            manifest_json TEXT NOT NULL,
            created_at    TEXT NOT NULL,
            updated_at    TEXT NOT NULL,
            deleted_at    TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_blobs_path ON blobs(path);
        CREATE INDEX IF NOT EXISTS idx_blobs_deleted_at ON blobs(deleted_at);
        CREATE TABLE IF NOT EXISTS blob_chunks (
            blob_id     TEXT NOT NULL,
            idx         INTEGER NOT NULL,
            hash        TEXT NOT NULL,
            size        INTEGER NOT NULL,
            uploaded_at TEXT,
            PRIMARY KEY (blob_id, idx)
        );
        CREATE INDEX IF NOT EXISTS idx_blob_chunks_hash ON blob_chunks(hash);
        """,
    )
    conn.execute(
        "INSERT OR IGNORE INTO sync_state(entity_table, last_version) VALUES ('blobs', 0)"
    )


def _migrate_v50(conn: sqlite3.Connection) -> None:
    # #75 slice 1: per-sensitivity key ring and unlock audit.  ``wrapped_key``
    # is AES-GCM key material wrapped under the home master key (never
    # plaintext); ``sensitive_unlocks`` has no key material.  ``facts.enc_version``
    # defaults to 0 (plaintext) for existing rows: the migration marks the
    # pre-encryption state and does not rewrite or encrypt any row.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS sensitive_keys (
            sensitivity TEXT NOT NULL
                        CHECK (sensitivity IN ('health', 'secret')),
            version     INTEGER NOT NULL CHECK (version >= 1),
            wrapped_key TEXT NOT NULL,
            created_at  TEXT NOT NULL,
            retired_at  TEXT,
            PRIMARY KEY (sensitivity, version)
        );
        CREATE TABLE IF NOT EXISTS sensitive_unlocks (
            id          TEXT PRIMARY KEY,
            ts          TEXT NOT NULL,
            action      TEXT NOT NULL
                        CHECK (action IN ('unlocked', 'locked', 'expired')),
            sensitivity TEXT NOT NULL
                        CHECK (sensitivity IN ('health', 'secret')),
            version     INTEGER,
            ttl_seconds INTEGER,
            detail      TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_sensitive_unlocks_ts
            ON sensitive_unlocks(ts);
        """,
    )
    _add_column(conn, "facts", "enc_version", "INTEGER NOT NULL DEFAULT 0")


def _migrate_v51(conn: sqlite3.Connection) -> None:
    # #84 slice 1: local connector publisher trust registry and accepted
    # signature records.  ``connector_publishers`` has no key material (only
    # the sha256 fingerprint); ``connector_signatures`` is a local record of
    # verified bundle signatures.  No row is backfilled: no bundle could be
    # signed or verified before this build.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS connector_publishers (
            fingerprint TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            trust       TEXT NOT NULL CHECK(trust IN ('pending', 'trusted', 'revoked')),
            first_seen  TEXT NOT NULL,
            revoked_at  TEXT
        );
        CREATE TABLE IF NOT EXISTS connector_signatures (
            connector_id  TEXT,
            version       TEXT,
            manifest_hash TEXT,
            adapter_hash  TEXT,
            signature     TEXT,
            publisher     TEXT,
            created_at    TEXT,
            PRIMARY KEY(connector_id, version, manifest_hash, publisher)
        );
        """,
    )


def _migrate_v52(conn: sqlite3.Connection) -> None:
    # #85 slice 1: durable MCP server pins and tool schema history.  The
    # mcp_servers columns are additive and nullable so rows registered before
    # this build remain unpinned (refused until an operator pins them); no row
    # is backfilled and no history row is created.
    _add_column(conn, "mcp_servers", "version", "TEXT")
    _add_column(conn, "mcp_servers", "binary_hash", "TEXT")
    _add_column(conn, "mcp_servers", "schema_hash", "TEXT")
    _add_column(conn, "mcp_servers", "allowed_tools_json", "TEXT")
    _add_column(conn, "mcp_servers", "limits_json", "TEXT")
    _add_column(conn, "mcp_servers", "pinned_at", "TEXT")
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS mcp_schema_history (
            id          TEXT PRIMARY KEY,
            server_id   TEXT NOT NULL,
            schema_hash TEXT NOT NULL,
            diff_json   TEXT NOT NULL,
            approved    INTEGER NOT NULL DEFAULT 0,
            created_at  TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_mcp_schema_history_server
            ON mcp_schema_history(server_id, created_at);
        """,
    )


def _migrate_v53(conn: sqlite3.Connection) -> None:
    # #86 slice 1: bounded MCP client sessions.  Additive table only; no
    # existing row is changed and no prompt/result text is stored here.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS mcp_sessions (
            id            TEXT PRIMARY KEY,
            server_id     TEXT NOT NULL,
            request_id    TEXT,
            state         TEXT NOT NULL,
            progress_json TEXT,
            started_at    TEXT NOT NULL,
            closed_at     TEXT,
            error         TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_mcp_sessions_server_state
            ON mcp_sessions(server_id, state);
        """,
    )


def _migrate_v54(conn: sqlite3.Connection) -> None:
    # #99 slice 1: structured signal envelope and queue states.
    _add_column(conn, "signals", "subject", "TEXT")
    _add_column(conn, "signals", "object", "TEXT")
    _add_column(conn, "signals", "urgency", "REAL")
    _add_column(conn, "signals", "links_json", "TEXT")
    _add_column(conn, "signals", "status", "TEXT NOT NULL DEFAULT 'pending'")
    _add_column(conn, "signals", "error", "TEXT")
    _add_column(conn, "signals", "attempts", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "signals", "claimed_at", "TEXT")
    conn.execute(
        "UPDATE signals SET status = CASE WHEN processed = 1 THEN 'processed' ELSE 'pending' END"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_signals_status_ts ON signals(status, ts)"
    )
    _add_column(conn, "candidates", "taint", "TEXT")


def _migrate_v55(conn: sqlite3.Connection) -> None:
    # #98 slice 1: persisted contextual-bandit state.  Arm and weight rows
    # carry no candidate content; feedback gains nullable arm/reward columns.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS proactivity_arms (
            arm_id     TEXT PRIMARY KEY,
            kind       TEXT NOT NULL,
            bucket     TEXT NOT NULL,
            channel    TEXT NOT NULL,
            alpha      REAL NOT NULL,
            beta       REAL NOT NULL,
            mean       REAL,
            variance   REAL,
            pulls      INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            UNIQUE(kind, bucket, channel)
        );
        CREATE TABLE IF NOT EXISTS proactivity_weights (
            version      INTEGER PRIMARY KEY,
            weights_json TEXT NOT NULL,
            created_at   TEXT NOT NULL,
            active       INTEGER NOT NULL DEFAULT 0
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_proactivity_weights_active
            ON proactivity_weights(active) WHERE active = 1;
        INSERT OR IGNORE INTO proactivity_weights(version, weights_json, created_at, active)
        VALUES(1, '{"actionability":0.2,"novelty":0.15,"relevance":0.35,"urgency":0.3}',
               strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'), 1);
        CREATE TABLE IF NOT EXISTS proactivity_decisions (
            candidate_id       TEXT PRIMARY KEY,
            arm_id             TEXT,
            kind               TEXT NOT NULL,
            bucket             TEXT NOT NULL,
            channel            TEXT NOT NULL,
            weights_version    INTEGER NOT NULL,
            contributions_json TEXT NOT NULL,
            prior_mean         REAL,
            sampled_value      REAL,
            formula            TEXT NOT NULL,
            fallback_reason    TEXT,
            reset_reason       TEXT,
            created_at         TEXT NOT NULL
        );
        """,
    )
    _add_column(conn, "feedback", "arm_id", "TEXT")
    _add_column(conn, "feedback", "reward", "REAL")


def _migrate_v56(conn: sqlite3.Connection) -> None:
    # #629: per-channel interrupt budgets.  Rebuild budgets with a
    # (date, channel) key; legacy rows become the desktop counter.
    conn.execute(
        """
        CREATE TABLE budgets_v56 (
            date     TEXT NOT NULL,
            channel  TEXT NOT NULL DEFAULT 'desktop',
            sent     INTEGER NOT NULL DEFAULT 0,
            max_sent INTEGER NOT NULL DEFAULT 3,
            PRIMARY KEY (date, channel)
        )
        """
    )
    conn.execute(
        "INSERT INTO budgets_v56(date, channel, sent, max_sent) "
        "SELECT date, 'desktop', sent, max_sent FROM budgets"
    )
    conn.execute("DROP TABLE budgets")
    conn.execute("ALTER TABLE budgets_v56 RENAME TO budgets")


def _migrate_v57(conn: sqlite3.Connection) -> None:
    # #630: local-time quiet windows and travel periods stored with UTC
    # instants; additive only, so a revert needs a restored copy.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS quiet_windows (
            id        TEXT PRIMARY KEY,
            start_utc TEXT NOT NULL,
            end_utc   TEXT NOT NULL,
            timezone  TEXT NOT NULL,
            reason    TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS travel_periods (
            id         TEXT PRIMARY KEY,
            start_date TEXT NOT NULL,
            end_date   TEXT NOT NULL,
            timezone   TEXT NOT NULL
        )
        """
    )


def _migrate_v58(conn: sqlite3.Connection) -> None:
    # #631: per-UTC-day emergency urgency lane interrupt counter.  Additive
    # only, so a revert needs a restored copy.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS emergency_interrupts (
            date TEXT PRIMARY KEY,
            sent INTEGER NOT NULL DEFAULT 0
        )
        """
    )


def _migrate_v59(conn: sqlite3.Connection) -> None:
    # #653: the capabilities a local runtime reports for one model.  The
    # store is a cache of the last probe, never a substitute for warming the
    # model; the gateway refuses a prompt it cannot satisfy.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS model_capabilities (
            model      TEXT PRIMARY KEY,
            caps_json  TEXT NOT NULL,
            checked_at TEXT NOT NULL
        )
        """
    )


def _migrate_v60(conn: sqlite3.Connection) -> None:
    # #680: backend-reported sandbox denials.  Additive table only; an older
    # binary cannot read it, so a revert needs a restored copy.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS sandbox_violations (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id     TEXT NOT NULL,
            step_id    TEXT NOT NULL,
            kind       TEXT NOT NULL,
            detail     TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sandbox_violations_run_step
            ON sandbox_violations(run_id, step_id);
        """,
    )


def _migrate_v61(conn: sqlite3.Connection) -> None:
    # #663: persisted context manifests (#93-B).  Additive table only; an older
    # binary cannot read it, so a revert needs a restored copy.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS context_manifests (
            id            TEXT PRIMARY KEY,
            run_id        TEXT,
            model         TEXT NOT NULL,
            token_budget  INTEGER NOT NULL,
            sections_json TEXT NOT NULL,
            dropped_json  TEXT NOT NULL,
            context_hash  TEXT NOT NULL,
            created_at    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_context_manifests_hash
            ON context_manifests(context_hash);
        """,
    )


def _migrate_v62(conn: sqlite3.Connection) -> None:
    # #661: model tool-call routing records (#92-B).  Additive table only; an
    # older binary cannot read it, so a revert needs a restored copy.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS model_tool_calls (
            id         TEXT PRIMARY KEY,
            run_id     TEXT,
            model      TEXT NOT NULL,
            tool       TEXT NOT NULL,
            args_hash  TEXT NOT NULL,
            status     TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_model_tool_calls_run
            ON model_tool_calls(run_id);
        """,
    )


def _migrate_v63(conn: sqlite3.Connection) -> None:
    # #767: content-addressed backup chunk store (#115 S3), additive tables only.
    _exec_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS backup_runs (
            id TEXT PRIMARY KEY, created_at TEXT NOT NULL, schema_version INTEGER NOT NULL,
            payload_sha256 TEXT NOT NULL, payload_bytes INTEGER NOT NULL,
            chunk_count INTEGER NOT NULL, chunk_bytes INTEGER NOT NULL,
            manifest_path TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'complete' CHECK (status IN ('complete', 'pruned')),
            pruned_at TEXT
        );
        CREATE TABLE IF NOT EXISTS backup_chunks (
            run_id TEXT NOT NULL REFERENCES backup_runs(id), idx INTEGER NOT NULL,
            hash TEXT NOT NULL, size INTEGER NOT NULL, PRIMARY KEY (run_id, idx)
        );
        CREATE INDEX IF NOT EXISTS idx_backup_chunks_hash ON backup_chunks(hash);
        """,
    )


def _migrate_v1(conn: sqlite3.Connection) -> None:
    # Local import: db imports this module lazily inside init_db().
    from .db import SCHEMA

    _exec_script(conn, SCHEMA)


# The registry is append-only. Never edit, reorder, or reformat a released
# entry: its source is hashed and stored in schema_migrations on first apply.
MIGRATIONS: Tuple[Migration, ...] = (
    Migration(1, "base schema", _migrate_v1),
    Migration(2, "fact/run columns and core tables", _migrate_v2),
    Migration(3, "model, MCP, notification, and scheduler tables", _migrate_v3),
    Migration(4, "secrets and FTS5 index", _migrate_v4),
    Migration(5, "rate limits, indexes, and cache purge", _migrate_v5, destructive=True),
    Migration(6, "webhook events", _migrate_v6),
    Migration(7, "connector state", _migrate_v7),
    Migration(8, "run taint", _migrate_v8),
    Migration(9, "webhook subscriptions", _migrate_v9),
    Migration(10, "circuit breaker state", _migrate_v10),
    Migration(11, "circuit breaker probe lease", _migrate_v11),
    Migration(12, "run lease fencing and recovery", _migrate_v12),
    Migration(13, "briefs, proactivity reports, commitments", _migrate_v13),
    Migration(14, "budget state, rate card, and cost ledger", _migrate_v14),
    Migration(15, "standing consent", _migrate_v15),
    Migration(16, "memory lifecycle columns", _migrate_v16),
    Migration(17, "markdown import runs", _migrate_v17),
    Migration(18, "conflict clusters and resolutions", _migrate_v18),
    Migration(19, "ledger merkle checkpoints", _migrate_v19),
    Migration(20, "policy rules and versions", _migrate_v20),
    Migration(21, "audit hash chain and checkpoints", _migrate_v21),
    Migration(22, "fact evidence graph and citations", _migrate_v22),
    Migration(23, "entity graph and alias resolution", _migrate_v23),
    Migration(24, "entity canonical name key for write-time resolution", _migrate_v24),
    Migration(25, "entity delta sync op log, cursors, and conflicts", _migrate_v25),
    Migration(26, "measured vs estimated cost ledger rows", _migrate_v26),
    Migration(27, "not_replayable marker on runs", _migrate_v27),
    Migration(28, "redacted replay recordings", _migrate_v28),
    Migration(29, "entity merge move log and split records", _migrate_v29),
    Migration(30, "approval records with diff binding", _migrate_v30),
    Migration(31, "feature flags and the kill switch", _migrate_v31),
    # v32 adds columns and a table, but the schema-version bump makes the store
    # unreadable to a v31 binary (MigrationDriftError), so reverting the code is
    # only safe on a restored copy: destructive marks it for a pre-migration
    # snapshot (#380).
    Migration(
        32,
        "saga compensation state and index",
        _migrate_v32,
        destructive=True,
    ),
    Migration(33, "per-entity taint sources", _migrate_v33),
    # v34 creates two tables and backfills nothing, but the schema-version bump
    # makes the store unreadable to a v33 binary (MigrationDriftError), so a
    # revert is only safe on a restored copy (#68).
    Migration(
        34,
        "local embedding store and model registry",
        _migrate_v34,
        destructive=True,
    ),
    Migration(35, "webhook dead-letter queue and renewal state", _migrate_v35),
    Migration(36, "per-second control counters", _migrate_v36),
    # v37 creates two tables and backfills nothing, but the schema-version bump
    # makes the store unreadable to a v36 binary (MigrationDriftError), so a
    # revert is only safe on a restored copy (#88).
    Migration(
        37,
        "connector quotas and usage windows",
        _migrate_v37,
        destructive=True,
    ),
    # v38 adds three nullable columns to ``approvals`` and backfills nothing.
    # The schema-version bump still makes the store unreadable to a v37 binary
    # (MigrationDriftError), so a revert is only safe on a restored copy.
    Migration(
        38,
        "approval scope, session binding, and consumption",
        _migrate_v38,
        destructive=True,
    ),
    # v39 adds columns, but the version bump still blocks a v38 binary (#104).
    # It takes 39 because v38 is the approval scope/session migration (#359).
    Migration(39, "notification delivery attempts and ack", _migrate_v39, destructive=True),
    # v40 adds a column, but the version bump still blocks a v39 binary.  A
    # revert is only safe on a restored copy (#95).
    Migration(
        40,
        "model cache sensitivity partition",
        _migrate_v40,
        destructive=True,
    ),
    # v41 adds a table, but the version bump still blocks a v40 binary.  A
    # revert is only safe on a restored copy (#105).
    Migration(
        41,
        "local event log for the API event stream",
        _migrate_v41,
        destructive=True,
    ),
    # v42 adds two columns to ``connectors`` and backfills nothing (#435).  The
    # version bump still makes the store unreadable to a v41 binary, so a
    # revert is only safe on a restored copy.
    Migration(
        42,
        "OAuth token version and last refresh",
        _migrate_v42,
        destructive=True,
    ),
    # v43 adds columns and one table, but the version bump still blocks a v42
    # binary.  A revert is only safe on a restored copy (#60).  It is 43 rather
    # than 42 because #435 landed the OAuth columns at 42 first; the engine only
    # applies versions above ``user_version``, so a shared number would silently
    # skip one of the two migrations on any store that took the other.
    Migration(
        43,
        "durable waits and human tasks",
        _migrate_v43,
        destructive=True,
    ),
    # v44 adds one table and backfills nothing, but the version bump still
    # blocks a v43 binary, so a revert is only safe on a restored copy (#320).
    Migration(
        44,
        "device identity key material and trust store",
        _migrate_v44,
        destructive=True,
    ),
    # v45 adds the extraction review queue and backfills nothing, but the
    # version bump still blocks a v44 binary, so a revert is only safe on a
    # restored copy (#72).
    Migration(
        45,
        "extracted fact candidate review queue",
        _migrate_v45,
        destructive=True,
    ),
    # v46 adds the pairing table and backfills nothing; the version bump
    # still blocks a v45 binary, so a revert is only safe on a restored copy.
    Migration(
        46,
        "device pairing requests and trust exchange",
        _migrate_v46,
        destructive=True,
    ),
    # v47 adds one table and backfills nothing, but the version bump still
    # blocks a v46 binary, so a revert is only safe on a restored copy (#94).
    Migration(
        47,
        "guardrail findings store",
        _migrate_v47,
        destructive=True,
    ),
    # v48 adds bitemporal columns and indexes and backfills recorded_at; the
    # version bump still blocks a v47 binary, so a revert needs a restored copy.
    Migration(
        48,
        "bitemporal fact valid and recorded time",
        _migrate_v48,
        destructive=True,
    ),
    # v49 adds the blob and blob_chunks tables; a v48 binary does not know
    # them, so a revert needs a restored copy.
    Migration(
        49,
        "encrypted chunked blob sync",
        _migrate_v49,
        destructive=True,
    ),
    # v50 adds the sensitivity key ring and unlock audit tables and the
    # facts.enc_version marker (default 0, no row rewritten).  The version bump
    # still blocks a v49 binary, so a revert needs a restored copy (#75).
    Migration(
        50,
        "sensitivity key ring, unlock audit, and fact enc_version",
        _migrate_v50,
        destructive=True,
    ),
    # v51 adds the local connector publisher trust registry and accepted
    # signature records; a v50 binary does not know those tables, so a revert
    # needs a restored copy (#84).
    Migration(
        51,
        "connector publisher trust registry and bundle signatures",
        _migrate_v51,
        destructive=True,
    ),
    # v52 adds MCP server pin columns and the schema history table; a v51
    # binary does not know the history table, so a revert needs a restored
    # copy (#85).
    Migration(
        52,
        "MCP server pins and tool schema history",
        _migrate_v52,
        destructive=True,
    ),
    # v53 adds the MCP client session table; a v52 binary does not know it, so
    # a revert needs a restored copy (#86).
    Migration(
        53,
        "MCP client sessions",
        _migrate_v53,
        destructive=True,
    ),
    # v54: signal pipeline envelope/status/DLQ columns and candidate taint
    # (#99).  Additive columns and an index; existing rows are backfilled from
    # processed so old readers keep working.  A revert needs a restored copy.
    Migration(
        54,
        "signal pipeline envelope, status, DLQ and candidate taint",
        _migrate_v54,
        destructive=True,
    ),
    # v55: proactivity contextual-bandit arms, weight versions, decision
    # records and nullable feedback arm/reward columns (#98).  Additive only;
    # a revert needs a restored copy.
    Migration(
        55,
        "proactivity bandit arms, weights, decisions and feedback columns",
        _migrate_v55,
        destructive=True,
    ),
    # v56: per-channel interrupt budgets (#629).  Rebuilds budgets with a
    # (date, channel) primary key and preserves legacy rows as desktop.
    Migration(
        56,
        "per-channel interrupt budgets",
        _migrate_v56,
        destructive=True,
    ),
    # v57: local-time quiet windows and travel periods (#630).  Additive only;
    # a revert needs a restored copy.
    Migration(
        57,
        "quiet windows and travel periods",
        _migrate_v57,
        destructive=True,
    ),
    # v58: per-UTC-day emergency urgency lane interrupt counter (#631).
    # Additive only; a revert needs a restored copy.
    Migration(
        58,
        "emergency urgency lane interrupt counter",
        _migrate_v58,
        destructive=True,
    ),
    # v59: per-model local runtime capabilities (#653).  Additive table; an
    # older binary cannot read it, so a revert needs a restored copy.
    Migration(
        59,
        "model capabilities",
        _migrate_v59,
        destructive=True,
    ),
    # v60: sandbox backend denials (#680).  Additive table; an older binary
    # cannot read it, so a revert needs a restored copy.
    Migration(
        60,
        "sandbox violations",
        _migrate_v60,
        destructive=True,
    ),
    # v61: persisted context manifests (#663, #93-B).  Additive table; an older
    # binary cannot read it, so a revert needs a restored copy.
    Migration(
        61,
        "context manifests",
        _migrate_v61,
        destructive=True,
    ),
    # v62: model tool-call records and run index (#661, #92-B).  Additive table;
    # an older binary cannot read it, so a revert needs a restored copy.
    Migration(
        62,
        "model tool calls",
        _migrate_v62,
        destructive=True,
    ),
    # v63: backup chunk store (#767, #115 S3).  Additive tables; an older binary
    # cannot read them, so a revert needs a restored copy.
    Migration(63, "backup chunk store", _migrate_v63, destructive=True),
)

LATEST_VERSION = MIGRATIONS[-1].version
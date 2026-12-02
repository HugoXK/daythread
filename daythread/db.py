"""SQLite schema, migrations, and connection helpers."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

from .errors import DaythreadError

SCHEMA_VERSION = "2"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id         TEXT PRIMARY KEY,
    ts         TEXT NOT NULL,
    source     TEXT NOT NULL,
    type       TEXT NOT NULL,
    payload    TEXT NOT NULL,
    taint      TEXT NOT NULL DEFAULT 'trusted',
    prev_hash  TEXT NOT NULL DEFAULT '',
    hash       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS facts (
    id            TEXT PRIMARY KEY,
    subject_type  TEXT NOT NULL,
    subject_id    TEXT NOT NULL,
    predicate     TEXT NOT NULL,
    object        TEXT NOT NULL,
    confidence    REAL NOT NULL,
    provenance    TEXT NOT NULL,
    valid_from    TEXT,
    valid_to      TEXT,
    superseded_by TEXT,
    created_by    TEXT NOT NULL,
    deleted_at    TEXT,
    updated_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_facts_subject
    ON facts(subject_type, subject_id, predicate);

CREATE TABLE IF NOT EXISTS tasks (
    id         TEXT PRIMARY KEY,
    title      TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'open',
    due        TEXT,
    source_run TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS calendar_events (
    id         TEXT PRIMARY KEY,
    title      TEXT NOT NULL,
    start      TEXT NOT NULL,
    end        TEXT,
    source_run TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id         TEXT PRIMARY KEY,
    intent     TEXT NOT NULL,
    tool       TEXT NOT NULL,
    args       TEXT NOT NULL,
    state      TEXT NOT NULL,
    risk       TEXT NOT NULL,
    decision   TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run_steps (
    id         TEXT PRIMARY KEY,
    run_id     TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    payload    TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(id)
);

CREATE INDEX IF NOT EXISTS idx_run_steps_run ON run_steps(run_id, seq);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

# Ledger v2 checkpoints (#55).  This is deliberately separate from ``SCHEMA``:
# SCHEMA is migration v1's hashed payload, so appending to it would make every
# existing database report v1 drift before v19 ever runs.  ``init_db`` applies
# this DDL after SCHEMA, and migration v19 applies the same DDL to databases
# that predate the feature.
LEDGER_CHECKPOINTS_SCHEMA = """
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

CREATE INDEX IF NOT EXISTS idx_ledger_checkpoints_run_end
    ON ledger_checkpoints(run_id, end_seq);
"""


def utc_now() -> str:
    """Return a second-resolution UTC timestamp."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def canonical(obj: Any) -> str:
    """Deterministic JSON encoding used for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


CONNECT_ATTEMPTS = 3

# SQLite's wording when another connection holds the lock.  Anything else (the
# path is a directory, the parent is read-only) will not fix itself on a retry,
# so it fails at once instead of spending the caller's whole budget.
_TRANSIENT_OPEN_FAILURES = (
    "database is locked",
    "database schema is locked",
    "database table is locked",
    "database is busy",
)


def _is_transient_open_failure(exc: sqlite3.OperationalError) -> bool:
    message = str(exc).lower()
    return any(fragment in message for fragment in _TRANSIENT_OPEN_FAILURES)


def connect(db_path: Path, timeout: float = 5.0) -> sqlite3.Connection:
    """Open the database, retrying the WAL switch a bounded number of times.

    The first open of a file that is not yet in WAL mode takes the write lock
    for the journal-mode switch, so a concurrent writer can lose the race
    before ``busy_timeout`` is ever consulted.  A retry with the same total
    budget as before covers that narrow window.  A non-transient failure (the
    path is a directory, its parent is not writable) is not retried, because
    waiting cannot fix it.  Either way the caller sees a
    :class:`DaythreadError`, never a bare ``sqlite3.OperationalError``.
    """
    path = Path(db_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DaythreadError(
            "cannot open {}: {} (create the parent directory and make it "
            "writable)".format(path, exc)
        ) from exc
    attempt_timeout = timeout / CONNECT_ATTEMPTS
    last_error: Optional[sqlite3.OperationalError] = None
    for _ in range(CONNECT_ATTEMPTS):
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(str(path), timeout=attempt_timeout)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA busy_timeout = 5000")
        except sqlite3.OperationalError as exc:
            if conn is not None:
                conn.close()
            last_error = exc
            if not _is_transient_open_failure(exc):
                raise DaythreadError(
                    "cannot open {}: {} (fix the path and its permissions; "
                    "retrying cannot help)".format(path, exc)
                ) from exc
            continue
        return conn
    raise DaythreadError(
        "cannot open {}: {} (the database is locked by another process; "
        "retry when it exits)".format(path, last_error)
    ) from last_error


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    # Forward schema additions that must not alter v1's checksum.  Migration
    # v19 repeats this DDL for databases whose schema_version is already 18.
    conn.executescript(LEDGER_CHECKPOINTS_SCHEMA)
    row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('schema_version', '1')"
        )
        conn.commit()
    from .migrations import migrate

    migrate(conn)


def is_initialized(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='meta'"
    ).fetchone()
    return row is not None


def get_meta(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", (key, value)
    )
    conn.commit()


def get_setting(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)", (key, value)
    )
    conn.commit()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {key: row[key] for key in row.keys()}


def json_load(value: str) -> Any:
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value

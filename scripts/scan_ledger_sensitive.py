#!/usr/bin/env python3
"""Read-only scan for historical plaintext sensitive fact.added events.

Opens the database read-only (mode=ro / keyed SQLCipher) so no audit row or
metric is written; --home PATH [--json]; exit 0 clean, 1 findings, 2 error.
"""

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import sqlcipher  # noqa: E402
from daythread.db import DatabaseEncryptionError  # noqa: E402
from daythread.ledger import scan_sensitive_events  # noqa: E402


def _readonly_uri(path: Path) -> str:
    return path.resolve().as_uri() + "?mode=ro" + ("" if Path(str(path) + "-wal").exists() else "&immutable=1")


def _open_plaintext(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(_readonly_uri(path), uri=True)
    try:
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return conn
    except Exception:
        conn.close()
        raise


def _open_encrypted(path: Path, home: Path) -> sqlite3.Connection:
    driver = sqlcipher.default_driver()
    if driver is None:
        raise DatabaseEncryptionError("SQLCipher driver is unavailable")
    try:
        fn = getattr(driver, "_connect_fn", None)
        conn = fn(_readonly_uri(path), uri=True) if fn else driver.connect(path)
        driver.apply_key(conn, sqlcipher._root_key(home))
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except Exception as exc:
        raise DatabaseEncryptionError("cannot open encrypted database {} read-only".format(path)) from exc
    return conn


def _check_configured(conn: sqlite3.Connection, path: Path, sidecar: Optional[str], actual: str) -> None:
    row_mode = sqlcipher._settings_mode(conn)
    if sidecar is not None and row_mode is not None and sidecar != row_mode:
        raise DatabaseEncryptionError("db.encryption sidecar and settings disagree for {}".format(path))
    configured = sidecar if sidecar is not None else (row_mode or "plaintext")
    if configured != actual:
        raise DatabaseEncryptionError("db.encryption is {} but {} is {}; refusing to open".format(configured, path, actual))


def _open_readonly(path: Path, home: Path) -> sqlite3.Connection:
    sidecar = sqlcipher._read_sidecar(path)
    encrypted = sidecar == "sqlcipher"
    if encrypted:
        conn = _open_encrypted(path, home)
    else:
        try:
            conn = _open_plaintext(path)
        except sqlite3.DatabaseError as exc:
            if "file is not a database" not in str(exc).lower():
                raise
            if sidecar == "plaintext":
                raise DatabaseEncryptionError("db.encryption is plaintext but {} is encrypted; refusing to open".format(path)) from None
            encrypted = True
            conn = _open_encrypted(path, home)
    try:
        _check_configured(conn, path, sidecar, "sqlcipher" if encrypted else "plaintext")
        return conn
    except Exception:
        conn.close()
        raise


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only sensitive fact.added scan.")
    parser.add_argument("--home", default=os.environ.get("DAYTHREAD_HOME", str(Path.home() / ".daythread")),
                        help="data directory (default: $DAYTHREAD_HOME or ~/.daythread)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    args = parser.parse_args(argv)
    home = Path(args.home).expanduser()
    db_path = home / "daythread.db"
    if not home.is_dir() or not db_path.is_file():
        print("error: no Daythread home at {} (expected {})".format(home, db_path), file=sys.stderr)
        return 2
    try:
        conn = _open_readonly(db_path, home)
        try:
            result = scan_sensitive_events(conn)
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 - any open/scan failure is exit 2
        print("error: cannot scan {}: {}".format(db_path, exc), file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(
            "sensitive scan: scanned_events={scanned_events} fact_added_events={fact_added_events} "
            "sensitive_events={sensitive_events} redacted_events={redacted_events} "
            "plaintext_events={plaintext_events} malformed_events={malformed_events} "
            "clean={clean}".format(**result)
        )
        for item in result["findings"]:
            print("finding: event_id={event_id} ts={ts} sensitivity={sensitivity}".format(**item))
        for item in result["malformed_ids"]:
            print("malformed: event_id={event_id} ts={ts}".format(**item))
    return 0 if result["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())

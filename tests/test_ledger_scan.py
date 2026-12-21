import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import sqlcipher
from daythread.db import canonical, connect, init_db
from daythread.ledger import SENSITIVE_SCAN_FORMAT, append_event, scan_sensitive_events
from scripts import scan_ledger_sensitive as scan_script
from tests.test_sqlcipher import MAGIC, FakeDriver

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "scan_ledger_sensitive.py"
RAW = "sk-test-raw-123456"


def _run_script(home, *extra):
    return subprocess.run([sys.executable, str(SCRIPT), "--home", str(home), *extra],
                          capture_output=True, text=True, cwd=str(ROOT), timeout=60)


def _snapshot(conn):
    return [tuple(r) for r in conn.execute(
        "SELECT id, ts, source, type, payload, taint, prev_hash, hash FROM events ORDER BY rowid")]


def _chain_ok(conn):
    prev = ""
    for row in conn.execute("SELECT ts, source, type, payload, taint, prev_hash, hash FROM events ORDER BY rowid"):
        body = {"ts": row["ts"], "source": row["source"], "type": row["type"],
                "payload": json.loads(row["payload"]), "taint": row["taint"], "prev_hash": row["prev_hash"]}
        if row["prev_hash"] != prev or hashlib.sha256(canonical(body).encode("utf-8")).hexdigest() != row["hash"]:
            return False
        prev = row["hash"]
    return True


def _counts(conn):
    try:
        return (conn.execute("SELECT count(*) FROM audit").fetchone()[0],
                conn.execute("SELECT count(*) FROM metrics").fetchone()[0])
    finally:
        conn.close()


class LedgerSensitiveScanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.conn = connect(self.home / "daythread.db")
        self.addCleanup(lambda: self.conn is not None and self.conn.close())
        init_db(self.conn)

    def _append_fact(self, sensitivity, value, predicate="token"):
        payload = {"subject_type": "person", "subject_id": "me", "predicate": predicate, "sensitivity": sensitivity}
        if value is not None:
            payload["value"] = value
        return append_event(self.conn, "test", "fact.added", payload)

    def test_raw_sensitive_fact_added_flagged_by_id_not_value(self):
        event = self._append_fact("health", RAW)
        result = scan_sensitive_events(self.conn)
        self.assertEqual(result["format"], SENSITIVE_SCAN_FORMAT)
        self.assertEqual(result["plaintext_events"], 1)
        self.assertFalse(result["clean"])
        self.assertEqual(result["findings"], [{"event_id": event["id"], "ts": event["ts"], "sensitivity": "health"}])
        text = json.dumps(result)
        self.assertNotIn(RAW, text)
        self.assertFalse("subject_type" in text or "predicate" in text)

    def test_redacted_sensitive_event_is_clean(self):
        health = self._append_fact("health", "[redacted: sensitivity=health]")
        secret = self._append_fact("secret", "[redacted: sensitivity=secret]")
        self._append_fact("normal", RAW)
        self._append_fact("pii", "person@example.test")
        result = scan_sensitive_events(self.conn)
        self.assertEqual((result["sensitive_events"], result["redacted_events"], result["plaintext_events"]), (2, 2, 0))
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["clean"])
        text = json.dumps(result)
        self.assertFalse(RAW in text or health["id"] in text or secret["id"] in text)

    def test_missing_or_wrong_placeholder_is_plaintext(self):
        missing = self._append_fact("secret", None)
        wrong = self._append_fact("health", "[redacted: sensitivity=secret]")
        result = scan_sensitive_events(self.conn)
        self.assertEqual((result["sensitive_events"], result["plaintext_events"], result["redacted_events"]), (2, 2, 0))
        self.assertEqual([f["event_id"] for f in result["findings"]], [missing["id"], wrong["id"]])
        self.assertFalse(result["clean"])

    def test_normal_and_pii_values_are_not_flagged(self):
        self._append_fact("normal", RAW)
        self._append_fact("pii", "person@example.test")
        self._append_fact("other", RAW)
        self._append_fact(None, RAW)
        append_event(self.conn, "test", "note.added", {"sensitivity": "health", "value": RAW})
        result = scan_sensitive_events(self.conn)
        self.assertEqual((result["scanned_events"], result["fact_added_events"], result["sensitive_events"]), (5, 4, 0))
        self.assertEqual(result["plaintext_events"], 0)
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["clean"])
        self.assertNotIn(RAW, json.dumps(result))

    def _insert_malformed(self, row_id, payload):
        self.conn.execute(
            "INSERT INTO events(id, ts, source, type, payload, taint, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (row_id, "2026-12-19T00:00:00Z", "test", "fact.added", payload, "trusted", "", "0" * 64),
        )
        self.conn.commit()

    def test_malformed_payload_is_reported_without_echoing_contents(self):
        self._insert_malformed("malformed-1", "not-json " + RAW)
        self._insert_malformed("malformed-2", '["' + RAW + '"]')
        result = scan_sensitive_events(self.conn)
        self.assertEqual(result["malformed_events"], 2)
        self.assertEqual(result["plaintext_events"], 0)
        for item in result["malformed_ids"]:
            self.assertEqual(set(item), {"event_id", "ts"})
            self.assertEqual(item["ts"], "2026-12-19T00:00:00Z")
        self.assertFalse(result["clean"])
        text = json.dumps(result)
        self.assertFalse(RAW in text or "not-json" in text)

    def test_scan_is_read_only_and_preserves_events_and_chain(self):
        self._append_fact("health", RAW)
        self._append_fact("health", "[redacted: sensitivity=health]")
        self._append_fact("secret", RAW)
        self._append_fact("normal", RAW)
        append_event(self.conn, "test", "note.added", {"value": RAW})
        before = _snapshot(self.conn)
        changes = self.conn.total_changes
        result = scan_sensitive_events(self.conn)
        self.assertEqual(result["plaintext_events"], 2)
        self.assertEqual(_snapshot(self.conn), before)
        self.assertEqual(self.conn.total_changes, changes)
        self.assertTrue(_chain_ok(self.conn))

    def test_script_contract_json_and_exit_codes(self):
        event = self._append_fact("health", RAW)
        before = _snapshot(self.conn)
        raw = _run_script(self.home, "--json")
        self.assertEqual(raw.returncode, 1, raw.stderr)
        parsed = json.loads(raw.stdout)
        self.assertEqual(parsed["format"], SENSITIVE_SCAN_FORMAT)
        self.assertEqual(parsed["plaintext_events"], 1)
        self.assertFalse(parsed["clean"])
        self.assertEqual(parsed["findings"][0]["event_id"], event["id"])
        self.assertNotIn(RAW, raw.stdout + raw.stderr)
        self.assertEqual(_snapshot(self.conn), before)

        human = _run_script(self.home)
        self.assertEqual(human.returncode, 1, human.stderr)
        self.assertTrue("plaintext_events=1" in human.stdout and event["id"] in human.stdout)
        self.assertNotIn(RAW, human.stdout + human.stderr)

        clean_home = self.home / "clean"
        clean_home.mkdir()
        clean_conn = connect(clean_home / "daythread.db")
        try:
            init_db(clean_conn)
            append_event(clean_conn, "test", "fact.added",
                         {"sensitivity": "secret", "value": "[redacted: sensitivity=secret]"})
        finally:
            clean_conn.close()
        clean = _run_script(clean_home, "--json")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertTrue(json.loads(clean.stdout)["clean"])

        self.assertEqual(_run_script(self.home / "missing-home", "--json").returncode, 2)
        empty_home = self.home / "empty-home"
        empty_home.mkdir()
        self.assertEqual(_run_script(empty_home, "--json").returncode, 2)
        self.assertFalse((empty_home / "daythread.db").exists())

    def test_script_writes_nothing_with_encryption_config(self):
        self._append_fact("health", RAW)
        db_path = self.home / "daythread.db"
        self.conn.close()
        self.conn = None
        sqlcipher.write_config(db_path, "plaintext")
        before_bytes = db_path.read_bytes()
        before = _counts(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True))
        for extra in (("--json",), ()):
            run = _run_script(self.home, *extra)
            self.assertEqual(run.returncode, 1, run.stderr)
            self.assertNotIn(RAW, run.stdout + run.stderr)
            self.assertEqual(db_path.read_bytes(), before_bytes)
            self.assertEqual(_counts(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)), before)

        key = bytes(range(32))
        (self.home / "master.key").write_bytes(key)
        os.chmod(self.home / "master.key", 0o600)
        sqlcipher.write_config(db_path, "sqlcipher")
        db_path.write_bytes(MAGIC + db_path.read_bytes())
        before_bytes = db_path.read_bytes()
        before = _counts(FakeDriver(key).connect(str(db_path)))
        for extra in (("--json",), ()):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch("daythread.keychain.default_backend", return_value=None), \
                    mock.patch("daythread.sqlcipher.default_driver", return_value=FakeDriver(key)), \
                    redirect_stdout(out), redirect_stderr(err):
                code = scan_script.main(["--home", str(self.home), *extra])
            self.assertEqual(code, 1, err.getvalue())
            self.assertNotIn(RAW, out.getvalue() + err.getvalue())
            self.assertEqual(db_path.read_bytes(), before_bytes)
            self.assertEqual(_counts(FakeDriver(key).connect(str(db_path))), before)


if __name__ == "__main__":
    unittest.main()

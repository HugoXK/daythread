"""Optional whole-database SQLCipher encryption (#636): detection, check, fail-closed open."""

import base64
import io
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import cli, obs, sqlcipher
from daythread.db import DatabaseEncryptionError, connect, init_db
from daythread.errors import ValidationError

MAGIC = b"FAKECIPHER000000"


class _FakeConn:
    """A sqlite3 connection backed by MAGIC+plaintext; closing persists it."""

    def __init__(self, path):
        self._path = Path(path)
        raw = self._path.read_bytes() if self._path.exists() else b""
        if raw[:16] == MAGIC:
            body = raw[16:]
        elif raw and raw[:16] != b"":
            raise sqlite3.DatabaseError("file is not a database")
        else:
            body = b""
        fd, name = tempfile.mkstemp(suffix=".body")
        os.close(fd)
        self._tmp = Path(name)
        if body:
            self._tmp.write_bytes(body)
        else:
            self._tmp.unlink()
        self._conn = sqlite3.connect(str(self._tmp))
        self._conn.row_factory = sqlite3.Row

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def close(self):
        try:
            self._conn.commit()
        except sqlite3.Error:
            pass
        self._conn.close()
        data = self._tmp.read_bytes() if self._tmp.exists() else b""
        self._path.write_bytes(MAGIC + data)
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(str(self._tmp) + suffix).unlink()
            except OSError:
                pass


class FakeDriver:
    name = "pysqlcipher3"
    cipher_version = "4.6.1-fake"

    def __init__(self, key):
        self.key = key
        self.last_pragma = None

    def connect(self, path, timeout=5.0):
        return _FakeConn(path)

    def apply_key(self, conn, key):
        self.last_pragma = sqlcipher.pragma_key(key)
        if key != self.key:
            raise sqlite3.DatabaseError("file is not a database")


class SqlCipherTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name)
        self.key = bytes(range(32))
        key_path = self.home / "master.key"
        key_path.write_bytes(self.key)
        os.chmod(key_path, 0o600)
        patcher = mock.patch("daythread.keychain.default_backend", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.db = self.home / "daythread.db"
        conn = connect(self.db, home=self.home)
        init_db(conn)
        conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object, "
            "confidence, provenance, created_by, updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
            ("f1", "person", "p", "likes alpha", '{"x": 1}', 0.5, "user", "user", "2026-01-01"),
        )
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?)", ("sample.setting", "plain")
        )
        conn.commit()
        conn.close()
        self.driver = FakeDriver(self.key)

    def _make_encrypted(self):
        """Turn the plaintext fixture into a fake-encrypted DB + sidecar."""
        conn = sqlite3.connect(str(self.db))
        try:
            conn.execute(
                "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
                (sqlcipher.SETTING, "sqlcipher"),
            )
            conn.commit()
        finally:
            conn.close()
        self.db.write_bytes(MAGIC + self.db.read_bytes())
        sqlcipher.write_config(self.db, "sqlcipher")

    def _cli(self, argv, driver):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("daythread.sqlcipher.default_driver", return_value=driver):
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(["--home", str(self.home), *argv])
        return code, out.getvalue(), err.getvalue()

    def _snapshot(self):
        return {
            p.name: p.read_bytes() for p in self.home.iterdir() if p.is_file()
        }

    def _fact_count(self, path):
        conn = sqlite3.connect(str(path))
        try:
            return conn.execute("SELECT count(*) FROM facts").fetchone()[0]
        finally:
            conn.close()

    def _match_count(self, conn):
        return conn.execute(
            "SELECT count(*) FROM facts_fts WHERE facts_fts MATCH 'alpha'"
        ).fetchone()[0]

    def _plain_match_count(self, path):
        conn = sqlite3.connect(str(path))
        try:
            return self._match_count(conn)
        finally:
            conn.close()

    def _convert(self, backup=None, to="sqlcipher", driver=None):
        return sqlcipher.convert(
            self.db,
            self.home,
            to,
            str(backup) if backup is not None else None,
            driver=self.driver if driver is None else driver,
        )

    def test_check_reports_plaintext_without_driver(self):
        before = self._snapshot()
        code, out, err = self._cli(["db", "encrypt", "--check", "--json"], None)
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(
            set(payload),
            {"driver", "cipher_version", "configured", "database", "ok"},
        )
        self.assertEqual(payload["driver"], "absent")
        self.assertIsNone(payload["cipher_version"])
        self.assertEqual(payload["configured"], "plaintext")
        self.assertEqual(payload["database"], "plaintext")
        self.assertTrue(payload["ok"])
        after = self._snapshot()
        self.assertEqual(before, after)

    def test_check_reports_sqlcipher_with_fake_driver(self):
        self._make_encrypted()
        before = self._snapshot()
        code, out, err = self._cli(["db", "encrypt", "--check", "--json"], self.driver)
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["driver"], "pysqlcipher3")
        self.assertEqual(payload["cipher_version"], "4.6.1-fake")
        self.assertEqual(payload["configured"], "sqlcipher")
        self.assertEqual(payload["database"], "sqlcipher")
        self.assertTrue(payload["ok"])
        after = self._snapshot()
        self.assertEqual(before, after)

    def test_check_exit_nonzero_on_mismatch_or_missing_driver(self):
        code, out, err = self._cli(["config", "set", "db.encryption", "bogus"], self.driver)
        self.assertEqual(code, 2)
        self.assertIn("invalid db.encryption", err)
        with self.assertRaises(ValidationError):
            sqlcipher.validate_mode("bogus")
        self.assertFalse(sqlcipher.sidecar_path(self.db).exists())
        code, out, err = self._cli(["config", "set", "db.encryption", "sqlcipher"], None)
        self.assertEqual(code, 0, err)
        self.assertEqual(sqlcipher.sidecar_path(self.db).read_text().strip(), "sqlcipher")
        code, out, err = self._cli(["db", "encrypt", "--check", "--json"], None)
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["configured"], "sqlcipher")
        self.assertEqual(payload["database"], "plaintext")
        self.assertFalse(payload["ok"])
        self._make_encrypted()
        code, out, err = self._cli(["db", "encrypt", "--check", "--json"], None)
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["driver"], "absent")
        self.assertEqual(payload["database"], "unknown")
        self.assertFalse(payload["ok"])
        sqlcipher.write_config(self.db, "plaintext")
        code, out, err = self._cli(["db", "encrypt", "--check", "--json"], self.driver)
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["configured"], "plaintext")
        self.assertEqual(payload["database"], "sqlcipher")
        self.assertFalse(payload["ok"])
        code, out, err = self._cli(["db", "encrypt"], None)
        self.assertEqual(code, 2)
        self.assertIn("--check", err)

    def test_sqlcipher_mode_without_driver_fails_closed(self):
        sqlcipher.write_config(self.db, "sqlcipher")
        original = self.db.read_bytes()
        with mock.patch("daythread.sqlcipher.default_driver", return_value=None):
            with self.assertRaises(DatabaseEncryptionError):
                connect(self.db, home=self.home)
        self.assertEqual(self.db.read_bytes(), original)
        sqlcipher.sidecar_path(self.db).unlink()
        conn = sqlite3.connect(str(self.db))
        try:
            conn.execute(
                "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
                (sqlcipher.SETTING, "sqlcipher"),
            )
            conn.commit()
        finally:
            conn.close()
        original = self.db.read_bytes()
        with mock.patch("daythread.sqlcipher.default_driver", return_value=None):
            with self.assertRaises(DatabaseEncryptionError):
                connect(self.db, home=self.home)
        self.assertEqual(self.db.read_bytes(), original)
        sqlcipher.write_config(self.db, "plaintext")
        with self.assertRaises(DatabaseEncryptionError):
            connect(self.db, home=self.home)
        self.assertEqual(self.db.read_bytes(), original)
        sqlcipher.sidecar_path(self.db).unlink()
        self._make_encrypted()
        raw = self.db.read_bytes()
        with mock.patch("daythread.sqlcipher.default_driver", return_value=None):
            with self.assertRaises(DatabaseEncryptionError):
                connect(self.db, home=self.home)
        self.assertEqual(self.db.read_bytes(), raw)
        self.assertNotEqual(raw[:16], sqlcipher.PLAINTEXT_HEADER)
        (self.home / "master.key").unlink()
        with self.assertRaises(DatabaseEncryptionError):
            connect(self.db, home=self.home)

    def test_sqlcipher_open_applies_raw_key_and_reads(self):
        self._make_encrypted()
        conn = sqlcipher.open_database(self.db, self.home, driver=self.driver)
        self.assertEqual(self.driver.last_pragma, sqlcipher.pragma_key(self.key))
        try:
            row = conn.execute("SELECT object FROM facts WHERE id = 'f1'").fetchone()
            self.assertEqual(row[0], '{"x": 1}')
            self.assertEqual(conn.execute("SELECT count(*) FROM facts").fetchone()[0], 1)
            actions = {
                r[0] for r in conn.execute("SELECT action FROM audit").fetchall()
            }
            self.assertIn("db.encryption_checked", actions)
            detail = json.loads(
                conn.execute(
                    "SELECT detail FROM audit WHERE action = 'db.encryption_checked'"
                ).fetchone()[0]
            )
            self.assertEqual(detail["actual"], "sqlcipher")
            self.assertEqual(detail["configured"], "sqlcipher")
            self.assertEqual(detail["driver"], "pysqlcipher3")
            metrics = obs.snapshot(conn)
            self.assertEqual(metrics["db.encryption_state"], 1.0)
            self.assertEqual(metrics["db.cipher_available"], 1.0)
        finally:
            conn.close()
        bad = FakeDriver(bytes([7]) * 32)
        with self.assertRaises(DatabaseEncryptionError) as raised:
            sqlcipher.open_database(self.db, self.home, driver=bad)
        self.assertEqual(bad.last_pragma, sqlcipher.pragma_key(self.key))
        self.assertNotIn(self.key.hex(), str(raised.exception))
        sqlcipher.write_config(self.db, "plaintext")
        with self.assertRaises(DatabaseEncryptionError):
            sqlcipher.open_database(self.db, self.home, driver=self.driver)
        sqlcipher.write_config(self.db, "sqlcipher")
        conn = sqlcipher.open_database(self.db, self.home, driver=self.driver)
        try:
            conn.execute(
                "UPDATE settings SET value = 'plaintext' WHERE key = ?",
                (sqlcipher.SETTING,),
            )
            conn.commit()
        finally:
            conn.close()
        with self.assertRaises(DatabaseEncryptionError):
            sqlcipher.open_database(self.db, self.home, driver=self.driver)

    def test_configured_plaintext_open_emits_checked_and_metrics(self):
        code, out, err = self._cli(
            ["config", "set", "db.encryption", "plaintext"], self.driver
        )
        self.assertEqual(code, 0, err)
        conn = sqlcipher.open_database(self.db, self.home, driver=self.driver)
        try:
            actions = {r[0] for r in conn.execute("SELECT action FROM audit").fetchall()}
            self.assertIn("db.encryption_checked", actions)
            row = conn.execute(
                "SELECT detail FROM audit WHERE action = 'db.encryption_checked'"
            ).fetchone()
            self.assertEqual(json.loads(row[0])["configured"], "plaintext")
            metrics = obs.snapshot(conn)
            self.assertEqual(metrics["db.encryption_state"], 0.0)
            self.assertEqual(metrics["db.cipher_available"], 1.0)
        finally:
            conn.close()

    def test_convert_to_sqlcipher_requires_backup_and_preserves_rows(self):
        with self.assertRaises(ValidationError):
            sqlcipher.convert(self.db, self.home, "sqlcipher", driver=self.driver)
        existing = self.home / "exists.db"
        existing.write_text("keep")
        with self.assertRaises(ValidationError):
            self._convert(existing)
        self.assertEqual(existing.read_text(), "keep")
        self.assertEqual(self._plain_match_count(self.db), 1)
        backup = self.home / "verified.db"
        report = self._convert(backup)
        self.assertEqual(report["from"], "plaintext")
        self.assertEqual(report["to"], "sqlcipher")
        self.assertEqual(report["backup"], str(backup.resolve()))
        self.assertEqual(report["row_counts"]["facts"], 1)
        self.assertTrue(backup.exists())
        self.assertEqual(self._fact_count(backup), 1)
        self.assertEqual(self._plain_match_count(backup), 1)
        self.assertEqual(sqlcipher.sidecar_path(self.db).read_text().strip(), "sqlcipher")
        self.assertNotEqual(self.db.read_bytes()[:16], sqlcipher.PLAINTEXT_HEADER)
        conn = sqlcipher.open_database(self.db, self.home, driver=self.driver)
        try:
            self.assertEqual(conn.execute("SELECT object FROM facts").fetchone()[0], '{"x": 1}')
            self.assertEqual(self._match_count(conn), 1)
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM settings WHERE key = 'sample.setting'"
                ).fetchone()[0],
                "plain",
            )
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM settings WHERE key = 'db.encryption'"
                ).fetchone()[0],
                "sqlcipher",
            )
        finally:
            conn.close()

    def test_convert_failure_leaves_original_and_setting(self):
        original = self.db.read_bytes()
        backup = self.home / "failed-backup.db"
        with mock.patch(
            "daythread.sqlcipher._checkpoint_plain",
            side_effect=DatabaseEncryptionError("checkpoint failed"),
        ):
            with self.assertRaises(DatabaseEncryptionError):
                self._convert(backup)
        self.assertEqual(self.db.read_bytes(), original)
        self.assertFalse(sqlcipher.sidecar_path(self.db).exists())
        self.assertFalse(backup.exists())
        conn = sqlite3.connect(str(self.db))
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = 'db.encryption'"
            ).fetchone()
            self.assertIsNone(row)
            self.assertEqual(conn.execute("SELECT count(*) FROM facts").fetchone()[0], 1)
        finally:
            conn.close()

    def test_convert_back_to_plaintext_roundtrip_with_backup(self):
        first = self.home / "plain-backup.db"
        self._convert(first)
        encrypted = sqlcipher.open_database(self.db, self.home, driver=self.driver)
        try:
            self.assertEqual(self._match_count(encrypted), 1)
        finally:
            encrypted.close()
        second = self.home / "enc-backup.db"
        report = self._convert(second, to="plaintext")
        self.assertEqual(report["from"], "sqlcipher")
        self.assertEqual(report["to"], "plaintext")
        self.assertEqual(self._fact_count(self.db), 1)
        self.assertEqual(self.db.read_bytes()[:16], sqlcipher.PLAINTEXT_HEADER)
        self.assertEqual(sqlcipher.sidecar_path(self.db).read_text().strip(), "plaintext")
        conn = sqlite3.connect(str(self.db))
        try:
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM settings WHERE key = 'db.encryption'"
                ).fetchone()[0],
                "plaintext",
            )
            self.assertEqual(self._match_count(conn), 1)
        finally:
            conn.close()
        self.assertTrue(second.exists())
        self.assertNotEqual(second.read_bytes()[:16], sqlcipher.PLAINTEXT_HEADER)
        restored = sqlcipher.open_database(second, self.home, driver=self.driver)
        try:
            self.assertEqual(restored.execute("SELECT count(*) FROM facts").fetchone()[0], 1)
            self.assertEqual(self._match_count(restored), 1)
        finally:
            restored.close()

    def test_convert_backups_are_private_exclusive_and_partial_cleanup(self):
        self.addCleanup(os.umask, os.umask(0o022))
        link = self.home / "symlink.db"
        link.symlink_to(self.home / "symlink-target.db")
        with self.assertRaises(ValidationError):
            self._convert(link)
        self.assertFalse((self.home / "symlink-target.db").exists())
        plain_partial = self.home / "plain-partial.db"
        with mock.patch("daythread.sqlcipher._verify_private_backup", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self._convert(plain_partial)
        self.assertFalse(plain_partial.exists())
        backup = self.home / "private.db"
        self._convert(backup)
        self.assertEqual(stat.S_IMODE(os.lstat(backup).st_mode), 0o600)
        existing = self.home / "exists-rev.db"
        existing.write_text("keep")
        with self.assertRaises(ValidationError):
            self._convert(existing, to="plaintext")
        self.assertEqual(existing.read_text(), "keep")
        rev_link = self.home / "rev-link.db"
        rev_link.symlink_to(self.home / "rev-target.db")
        with self.assertRaises(ValidationError):
            self._convert(rev_link, to="plaintext")
        self.assertFalse((self.home / "rev-target.db").exists())
        partial = self.home / "partial.db"
        with mock.patch("daythread.sqlcipher._verify_private_backup", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self._convert(partial, to="plaintext")
        self.assertFalse(partial.exists())
        second = self.home / "reverse.db"
        self._convert(second, to="plaintext")
        self.assertEqual(stat.S_IMODE(os.lstat(second).st_mode), 0o600)
        # A path created after the precheck must survive the refused backup.
        raced = self.home / "raced.db"
        raced.write_text("keep")
        with self.assertRaises(ValidationError):
            sqlcipher._backup_encrypted_file(self.db, raced)
        self.assertEqual(raced.read_text(), "keep")

    def test_wal_refusals(self):
        wal = Path(str(self.db) + "-wal")
        wal.write_bytes(b"frames")
        with self.assertRaises(DatabaseEncryptionError):
            sqlcipher._remove_wal(self.db)
        self.assertTrue(wal.exists())
        wal.unlink()
        original = self.db.read_bytes()
        with mock.patch("daythread.sqlcipher._checkpoint_row", return_value=(1, 4, 0)):
            with self.assertRaises(DatabaseEncryptionError):
                self._convert(self.home / "failed.db")
        self.assertEqual(self.db.read_bytes(), original)
        self.assertFalse(sqlcipher.sidecar_path(self.db).exists())
        self.assertFalse((self.home / "failed.db").exists())

    def test_finalize_failures_keep_sidecar_and_database(self):
        self._convert(self.home / "first.db")
        db_before = self.db.read_bytes()
        with mock.patch("daythread.sqlcipher._remove_wal", side_effect=OSError("denied")):
            with self.assertRaises(DatabaseEncryptionError):
                self._convert(self.home / "second.db", to="plaintext")
        self.assertEqual(self.db.read_bytes(), db_before)
        self.assertEqual(sqlcipher.sidecar_path(self.db).read_text().strip(), "sqlcipher")
        self.assertFalse((self.home / "second.db").exists())
        real_replace = os.replace

        def fail_db(src, dst, *args, **kwargs):
            if os.path.abspath(str(dst)) == os.path.abspath(str(self.db)):
                raise OSError("replace failed")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch("daythread.sqlcipher.os.replace", side_effect=fail_db):
            with self.assertRaises(DatabaseEncryptionError):
                self._convert(self.home / "third.db", to="plaintext")
        self.assertEqual(self.db.read_bytes(), db_before)
        self.assertEqual(sqlcipher.sidecar_path(self.db).read_text().strip(), "sqlcipher")
        self.assertFalse((self.home / "third.db").exists())
        self.assertEqual(list(self.home.glob("*.new")), [])

    def test_key_not_in_output_audit_or_errors(self):
        self._make_encrypted()
        code, checked, check_err = self._cli(
            ["db", "encrypt", "--check", "--json"], self.driver
        )
        self.assertEqual(code, 0, check_err)
        code, text, text_err = self._cli(["db", "encrypt", "--check"], self.driver)
        self.assertEqual(code, 0, text_err)
        bad = FakeDriver(bytes([9]) * 32)
        with self.assertRaises(DatabaseEncryptionError) as raised:
            sqlcipher.open_database(self.db, self.home, driver=bad)
        hex_key = self.key.hex()
        b64_key = base64.b64encode(self.key).decode("ascii")
        for output in (checked, check_err, text, text_err, str(raised.exception)):
            self.assertNotIn(hex_key, output)
            self.assertNotIn(b64_key, output)
        conn = sqlcipher.open_database(self.db, self.home, driver=self.driver)
        try:
            rows = conn.execute("SELECT action, detail FROM audit").fetchall()
            actions = {row[0] for row in rows}
            self.assertIn("db.encryption_checked", actions)
            blob = "\n".join(str(row[1]) for row in rows)
            self.assertNotIn(hex_key, blob)
            self.assertNotIn(b64_key, blob)
            settings_blob = "\n".join(
                "{}={}".format(row[0], row[1])
                for row in conn.execute("SELECT key, value FROM settings")
            )
            self.assertNotIn(hex_key, settings_blob)
            self.assertNotIn(b64_key, settings_blob)
            metrics = obs.snapshot(conn)
            self.assertEqual(metrics["db.encryption_state"], 1.0)
            self.assertEqual(metrics["db.cipher_available"], 1.0)
            for value in metrics.values():
                self.assertNotIn(hex_key, str(value))
        finally:
            conn.close()
        backup = self.home / "convert-backup.db"
        code, converted, convert_err = self._cli(
            ["db", "encrypt", "--to", "plaintext", "--backup", str(backup), "--json"],
            self.driver,
        )
        self.assertEqual(code, 0, convert_err)
        self.assertNotIn(hex_key, converted)
        self.assertNotIn(b64_key, converted)
        self.assertNotIn(hex_key, convert_err)
        self.assertNotIn(b64_key, convert_err)
        plain = sqlite3.connect(str(self.db))
        try:
            rows = plain.execute("SELECT action, detail FROM audit").fetchall()
            actions = {row[0] for row in rows}
            self.assertIn("db.encryption_changed", actions)
            blob = "\n".join(str(row[1]) for row in rows)
            self.assertNotIn(hex_key, blob)
            self.assertNotIn(b64_key, blob)
        finally:
            plain.close()

    def test_real_driver_detection_when_available(self):
        drv = sqlcipher.default_driver()
        if drv is None:
            self.skipTest("SQLCipher driver unavailable (PRAGMA cipher_version is empty)")
        self.assertIn(drv.name, ("sqlite3", "pysqlcipher3"))
        self.assertTrue(drv.cipher_version)

    def test_real_driver_conversion_when_available(self):
        drv = sqlcipher.default_driver()
        if drv is None:
            self.skipTest("SQLCipher driver unavailable (PRAGMA cipher_version is empty)")
        backup = self.home / "real-backup.db"
        report = self._convert(backup, driver=drv)
        self.assertEqual(report["to"], "sqlcipher")
        conn = sqlcipher.open_database(self.db, self.home, driver=drv)
        try:
            self.assertEqual(conn.execute("SELECT count(*) FROM facts").fetchone()[0], 1)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()

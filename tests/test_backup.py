import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest import mock

from daythread import backup, connectors, crypto, entities, mcp, memory, migrations, policy, skills
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.errors import BackupError, DaythreadError


class BackupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _seed(self):
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, created_at, updated_at) VALUES('t1', 'Ship it', 'open', '2026-01-01', '2026-01-01')"
        )
        self.conn.commit()
        connectors.connect(self.conn, "mock.gmail", token_ref="secret-ref")
        skills.install(
            self.conn,
            {
                "id": "local.note",
                "version": "0.1.0",
                "steps": [{"id": "s1", "tool": "note.write", "args": {"path": "x.md", "content": "x"}}],
            },
        )
        policy.set_policy(self.conn, "external", "deny")
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")
        from daythread import runtime

        runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "A"},
            intent="backup run",
        )

    def test_create_verify_and_restore(self):
        self._seed()
        path = backup.create_backup(self.conn, self.home)
        self.assertTrue(path.exists())
        info = backup.verify_backup(path, home=self.home)
        self.assertEqual(info["counts"]["facts"], 1)

        new_home = Path(self.tmp.name) / "restored"
        new_conn = connect(new_home / "db.sqlite")
        init_db(new_conn)
        counts = backup.restore_backup(new_conn, path, home=self.home)
        self.assertEqual(counts["facts"], 1)
        self.assertEqual(len(memory.list_facts(new_conn)), 1)
        self.assertEqual(new_conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
        self.assertEqual(skills.get_skill(new_conn, "local.note")["id"], "local.note")
        self.assertEqual(policy.decide(new_conn, "external"), "deny")
        self.assertEqual(new_conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 1)
        self.assertGreater(
            new_conn.execute("SELECT COUNT(*) FROM run_steps").fetchone()[0], 0
        )
        new_conn.close()

    def test_restoring_a_pre_v24_payload_backfills_the_entity_lookup_key(self):
        # ``restore_payload`` accepts any payload at or below the current schema
        # and keeps only the columns the live table has, so a v23-era payload
        # arrives without ``entities.name_key``. v24 already applied (a data
        # migration only runs while the schema is below it), so nothing fills
        # the key in: the write-time resolver compares NULL, which never
        # matches, and the next write creates a second entity for one person.
        payload = {
            "format": backup.FORMAT,
            "schema_version": 23,
            "created_at": "2026-01-01T00:00:00+00:00",
            "tables": {
                "entities": [
                    {
                        "id": "e1",
                        "type": "person",
                        "canonical_name": "Maya Chen",
                        "created_at": "2026-01-01T00:00:00+00:00",
                        "updated_at": "2026-01-01T00:00:00+00:00",
                    }
                ]
            },
            "counts": {"entities": 1},
        }
        counts = backup.restore_payload(self.conn, payload)
        self.assertEqual(counts["entities"], 1)
        self.assertEqual(
            self.conn.execute("SELECT name_key FROM entities WHERE id='e1'").fetchone()[0],
            "maya chen",
        )
        resolved = entities.resolve_or_create(self.conn, "person", "MAYA CHEN")
        self.assertEqual(resolved["resolved_by"], "canonical_name")
        self.assertEqual(resolved["id"], "e1")
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0], 1
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_backup_covers_webhook_and_connector_state(self):
        from daythread import webhook

        webhook.create_subscription(
            self.conn, self.home, "ci", provider="microsoft", expires_at="2099-01-01T00:00:00+00:00"
        )
        webhook.ingest(self.conn, "ci", {"id": "evt-1"}, dedupe_key="evt-1")
        connectors.connect(self.conn, "mock.gcal", token_ref="secret-ref")
        connectors.sync(self.conn, "mock.gcal", now=None, home=self.home)
        connectors.save_state(self.conn, "mock.gcal", {"sync_token": "tok-9"})

        path = backup.create_backup(self.conn, self.home)
        new_home = Path(self.tmp.name) / "restored2"
        new_conn = connect(new_home / "db.sqlite")
        init_db(new_conn)
        counts = backup.restore_backup(new_conn, path, home=self.home)
        self.assertEqual(counts["webhook_subscriptions"], 1)
        self.assertEqual(counts["webhook_events"], 1)
        self.assertEqual(counts["connector_state"], 1)
        self.assertEqual(counts["connector_items"], 2)

        restored = webhook.get_subscription(new_conn, "ci")
        self.assertEqual(restored["provider"], "microsoft")
        self.assertEqual(restored["status"], "active")
        self.assertNotIn("secret", restored)
        with self.assertRaises(KeyError):
            webhook.get_secret(new_conn, new_home, "ci")
        state = connectors.get_state(new_conn, "mock.gcal")
        self.assertEqual(state.get("sync_token"), "tok-9")
        new_conn.close()

    def test_tamper_is_rejected(self):
        self._seed()
        path = backup.create_backup(self.conn, self.home)
        bundle = json.loads(path.read_text(encoding="utf-8"))
        bundle["data"]["counts"]["facts"] = 999
        path.write_text(json.dumps(bundle), encoding="utf-8")
        with self.assertRaises(BackupError):
            backup.load_backup(path, home=self.home)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_encrypted_backup_roundtrip(self):
        self._seed()
        path = backup.create_backup(self.conn, self.home, passphrase="backup-pass")
        encoded = path.read_text(encoding="utf-8")
        self.assertNotIn("co-founder", encoded)
        info = backup.verify_backup(path, passphrase="backup-pass")
        self.assertTrue(info["encrypted"])
        with self.assertRaises(Exception):
            backup.verify_backup(path)
        with self.assertRaises(Exception):
            backup.verify_backup(path, passphrase="wrong")

        new_home = Path(self.tmp.name) / "enc-restored"
        new_conn = connect(new_home / "db.sqlite")
        init_db(new_conn)
        try:
            counts = backup.restore_backup(
                new_conn, path, passphrase="backup-pass"
            )
            self.assertEqual(counts["facts"], 1)
        finally:
            new_conn.close()

    def test_secrets_are_redacted(self):
        self._seed()
        mcp.add_server(self.conn, "echo", "python3", ["server.py"], {"TOKEN": "literal"})
        path = backup.create_backup(self.conn, self.home)
        bundle = json.loads(path.read_text(encoding="utf-8"))
        connector = bundle["data"]["tables"]["connectors"][0]
        self.assertIsNone(connector["token_ref"])
        setting_keys = {row["key"] for row in bundle["data"]["tables"]["settings"]}
        self.assertNotIn("model.api_key_ref", setting_keys)
        server = bundle["data"]["tables"]["mcp_servers"][0]
        self.assertIn("[REDACTED]", server["env"])


class RestoreTombstoneTest(unittest.TestCase):
    """#289: a v1 payload's tombstone must win over a live row at the target.

    The restore path is the file export/import arm (``sync.import_bundle`` sends a
    v1 payload straight to ``backup.restore_payload``), and its ``INSERT OR IGNORE``
    dropped an incoming tombstone whenever the row already existed -- silently, with
    the fact left live at the target and the report saying ``0``.
    """

    LIVE = "2026-12-05T00:00:00+00:00"
    LATER = "2026-12-05T01:00:00+00:00"
    EARLIER = "2026-12-04T23:00:00+00:00"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.source = connect(Path(self.tmp.name) / "source.sqlite")
        init_db(self.source)
        self.target = connect(Path(self.tmp.name) / "target.sqlite")
        init_db(self.target)

    def tearDown(self):
        self.source.close()
        self.target.close()
        self.tmp.cleanup()

    def _fact(self, updated_at=LIVE, deleted_at=None, object_="co-founder"):
        self.source.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object,"
            " confidence, provenance, created_by, deleted_at, updated_at)"
            " VALUES('f1', 'person', 'maya', 'role', ?, 0.9, '{}', 'user', ?, ?)",
            (object_, deleted_at, updated_at),
        )
        self.source.commit()

    def _payload(self):
        return backup.build_payload(self.source)

    def _target_row(self):
        return self.target.execute(
            "SELECT object, deleted_at, updated_at FROM facts WHERE id='f1'"
        ).fetchone()

    def _copy_live_row_to_target(self):
        self._fact(self.LIVE)
        backup.restore_payload(self.target, self._payload())

    def test_a_newer_tombstone_deletes_the_live_row(self):
        self._copy_live_row_to_target()
        self.assertIsNone(memory.get_fact(self.target, "f1")["deleted_at"])

        self.source.execute(
            "UPDATE facts SET deleted_at=?, updated_at=? WHERE id='f1'", (self.LATER, self.LATER)
        )
        self.source.commit()
        report = {}
        counts = backup.restore_payload(self.target, self._payload(), report=report)

        deleted = memory.get_fact(self.target, "f1")["deleted_at"]
        self.assertEqual(deleted, self.LATER, "the newer tombstone must be applied")
        self.assertNotIn("f1", [fact["id"] for fact in memory.list_facts(self.target)])
        self.assertEqual(counts["facts"], 1, "the applied delete is a row the restore wrote")
        self.assertEqual(report["deleted"]["facts"], 1)
        self.assertEqual(
            [entry for entry in report["skipped"] if entry["table"] == "facts"], []
        )

    def test_importing_the_same_tombstone_twice_is_idempotent(self):
        self._copy_live_row_to_target()
        self.source.execute(
            "UPDATE facts SET deleted_at=?, updated_at=? WHERE id='f1'", (self.LATER, self.LATER)
        )
        self.source.commit()
        payload = self._payload()
        backup.restore_payload(self.target, payload, report={})

        report = {}
        counts = backup.restore_payload(self.target, payload, report=report)

        self.assertEqual(memory.get_fact(self.target, "f1")["deleted_at"], self.LATER)
        self.assertEqual(report["deleted"].get("facts", 0), 0, "no second delete")
        self.assertEqual(counts["facts"], 0, "an identical tombstone writes nothing")
        self.assertEqual(
            [entry for entry in report["skipped"] if entry["table"] == "facts"], [],
            "an already-applied tombstone is not a skip or a conflict",
        )

    def test_an_older_tombstone_leaves_a_newer_live_row_alone(self):
        self._fact(self.LATER)
        backup.restore_payload(self.target, self._payload())
        self.source.execute(
            "UPDATE facts SET deleted_at=?, updated_at=? WHERE id='f1'",
            (self.EARLIER, self.EARLIER),
        )
        self.source.commit()

        report = {}
        counts = backup.restore_payload(self.target, self._payload(), report=report)

        row = self._target_row()
        self.assertEqual(row["object"], "co-founder")
        self.assertIsNone(row["deleted_at"], "a stale tombstone must not delete a newer row")
        self.assertEqual(row["updated_at"], self.LATER)
        self.assertEqual(counts["facts"], 0)
        self.assertEqual(
            [
                (entry["table"], entry["id"], entry["reason"])
                for entry in report["skipped"]
                if entry["table"] == "facts"
            ],
            [("facts", "f1", "stale")],
            "exactly one typed reason, naming the row and why it was refused",
        )

    def test_a_tombstone_that_is_not_newer_than_a_live_row_is_reported(self):
        self._fact(self.LATER)
        backup.restore_payload(self.target, self._payload())
        self.source.execute(
            "UPDATE facts SET deleted_at=?, updated_at=? WHERE id='f1'", (self.LATER, self.LATER)
        )
        self.source.commit()

        report = {}
        backup.restore_payload(self.target, self._payload(), report=report)

        self.assertIsNone(self._target_row()["deleted_at"])
        self.assertEqual(
            [
                (entry["table"], entry["id"], entry["reason"])
                for entry in report["skipped"]
                if entry["table"] == "facts"
            ],
            [("facts", "f1", "not-newer")],
            "an equal timestamp is not newer, and the refusal is typed",
        )

    def test_every_row_the_restore_does_not_apply_carries_a_reason(self):
        self._fact(self.LIVE)
        backup.restore_payload(self.target, self._payload())

        report = {}
        backup.restore_payload(self.target, self._payload(), report=report)

        self.assertEqual(
            [
                (entry["table"], entry["id"], entry["reason"])
                for entry in report["skipped"]
                if entry["table"] == "facts"
            ],
            [("facts", "f1", "exists")],
            "an existing live row is skipped with a reason instead of silently",
        )

    def test_a_malformed_tombstone_cannot_delete_a_live_row(self):
        self._copy_live_row_to_target()
        self.source.execute(
            "UPDATE facts SET deleted_at=?, updated_at=? WHERE id='f1'", ("zzz", "zzz")
        )
        self.source.commit()

        report = {}
        counts = backup.restore_payload(self.target, self._payload(), report=report)

        row = self._target_row()
        self.assertEqual(row["updated_at"], self.LIVE, "the live row is untouched")
        self.assertIsNone(row["deleted_at"], "a malformed timestamp must not delete")
        self.assertEqual(
            report["deleted"], {}, "a malformed tombstone is not an applied delete"
        )
        self.assertEqual(counts["facts"], 0)
        self.assertEqual(
            [
                (entry["table"], entry["id"], entry["reason"])
                for entry in report["skipped"]
                if entry["table"] == "facts"
            ],
            [("facts", "f1", "malformed")],
            "the refusal is typed, not a silent drop",
        )

    def test_a_malformed_target_timestamp_cannot_be_ordered_as_a_string(self):
        self._copy_live_row_to_target()
        # A hand-edited or older-writer row: ``!`` sorts before every ISO stamp,
        # so a string compare would let this older tombstone delete it.
        self.target.execute("UPDATE facts SET updated_at='!' WHERE id='f1'")
        self.target.commit()
        self.source.execute(
            "UPDATE facts SET deleted_at=?, updated_at=? WHERE id='f1'",
            (self.EARLIER, self.EARLIER),
        )
        self.source.commit()

        report = {}
        counts = backup.restore_payload(self.target, self._payload(), report=report)

        row = self._target_row()
        self.assertEqual(row["updated_at"], "!", "the target row is left as it was")
        self.assertIsNone(row["deleted_at"])
        self.assertEqual(report["deleted"], {})
        self.assertEqual(counts["facts"], 0)
        self.assertEqual(
            [
                (entry["table"], entry["id"], entry["reason"])
                for entry in report["skipped"]
                if entry["table"] == "facts"
            ],
            [("facts", "f1", "malformed")],
        )

    def test_a_tombstone_with_a_malformed_deleted_at_is_refused(self):
        self._copy_live_row_to_target()
        self.source.execute(
            "UPDATE facts SET deleted_at=?, updated_at=? WHERE id='f1'",
            ("zzz", self.LATER),
        )
        self.source.commit()

        report = {}
        counts = backup.restore_payload(self.target, self._payload(), report=report)

        row = self._target_row()
        self.assertEqual(row["updated_at"], self.LIVE)
        self.assertIsNone(row["deleted_at"], "a malformed delete stamp must not be written")
        self.assertEqual(report["deleted"], {})
        self.assertEqual(counts["facts"], 0)
        self.assertEqual(
            [
                (entry["table"], entry["id"], entry["reason"])
                for entry in report["skipped"]
                if entry["table"] == "facts"
            ],
            [("facts", "f1", "malformed")],
        )


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class DrillTest(unittest.TestCase):
    """#115: the verified restore drill restores into an isolated temp home."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, created_at, updated_at) VALUES('t1', 'Ship it', 'open', '2026-01-01', '2026-01-01')"
        )
        self.conn.commit()
        self.path = backup.create_backup(self.conn, self.home)
        self.data = backup.load_backup(self.path, home=self.home)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _rewrite(self, name, mutate):
        bundle = json.loads(self.path.read_text(encoding="utf-8"))
        mutate(bundle["data"])
        bundle["checksum"] = backup._checksum(bundle["data"])
        target = self.root / name
        target.write_text(json.dumps(bundle), encoding="utf-8")
        return target

    def test_drill_reports_integrity_and_rpo_rto(self):
        created = backup._utc_timestamp(self.data["created_at"])
        report = backup.drill_backup(
            self.path, home=self.home, now=created + timedelta(seconds=12.5)
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["path"], str(self.path))
        self.assertEqual(report["created_at"], self.data["created_at"])
        self.assertEqual(report["schema_version"], migrations.LATEST_VERSION)
        self.assertEqual(report["integrity"], "ok")
        self.assertEqual(report["foreign_key_violations"], 0)
        self.assertEqual(report["facts"], 1)
        self.assertEqual(set(report["tables"]), set(backup.TABLES))
        self.assertEqual(report["tables"]["facts"], 1)
        self.assertEqual(report["tables"]["tasks"], 1)
        self.assertAlmostEqual(report["rpo_seconds"], 12.5, places=3)
        self.assertGreaterEqual(report["rto_seconds"], 0.0)

    def test_drill_does_not_touch_live_database_and_cleans_temp(self):
        controlled = self.root / "tmp"
        controlled.mkdir()
        memory.add_fact(self.conn, "person", "maya", "role", "added-after-backup")
        before = [tuple(row) for row in self.conn.execute("SELECT id, object FROM facts ORDER BY id")]
        with mock.patch.object(tempfile, "tempdir", str(controlled)):
            report = backup.drill_backup(self.path, home=self.home)
        self.assertTrue(report["ok"])
        self.assertEqual(report["facts"], 1, "drill reads the backup, not the live DB")
        after = [tuple(row) for row in self.conn.execute("SELECT id, object FROM facts ORDER BY id")]
        self.assertEqual(after, before)
        self.assertEqual(len(memory.list_facts(self.conn)), 2)
        self.assertEqual(list(controlled.glob("daythread-drill-*")), [])

    def test_drill_rejects_tampered_checksum(self):
        bundle = json.loads(self.path.read_text(encoding="utf-8"))
        bundle["data"]["counts"]["facts"] = 999
        tampered = self.root / "tampered-checksum.json"
        tampered.write_text(json.dumps(bundle), encoding="utf-8")
        with self.assertRaisesRegex(BackupError, "backup checksum mismatch"):
            backup.drill_backup(tampered, home=self.home)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_drill_rejects_tampered_signature_and_wrong_home(self):
        bundle = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertIn("signature", bundle)
        bundle["signature"] = "0" * len(bundle["signature"])
        tampered = self.root / "tampered-signature.json"
        tampered.write_text(json.dumps(bundle), encoding="utf-8")
        with self.assertRaisesRegex(BackupError, "backup signature mismatch"):
            backup.drill_backup(tampered, home=self.home)

        other_home = self.root / "other-home"
        other_home.mkdir()
        crypto.load_or_create_master_key(other_home)
        with self.assertRaisesRegex(BackupError, "backup signature mismatch"):
            backup.drill_backup(self.path, home=other_home)
        report = backup.drill_backup(self.path, home=other_home, verify_signature=False)
        self.assertTrue(report["ok"])

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_drill_encrypted_backup(self):
        enc = backup.create_backup(
            self.conn, self.home, out_dir=self.root / "enc", passphrase="drill-pass"
        )
        with self.assertRaisesRegex(BackupError, "encrypted backup requires a passphrase"):
            backup.drill_backup(enc, home=self.home)
        with self.assertRaises(DaythreadError):
            backup.drill_backup(enc, home=self.home, passphrase="wrong")
        report = backup.drill_backup(enc, home=self.home, passphrase="drill-pass")
        self.assertTrue(report["ok"])
        self.assertEqual(report["facts"], 1)

    def test_drill_failure_is_isolated(self):
        controlled = self.root / "tmp"
        controlled.mkdir()
        before = [tuple(row) for row in self.conn.execute("SELECT id, object FROM facts ORDER BY id")]
        bad_table = self._rewrite(
            "malformed.json", lambda data: data["tables"].__setitem__("tasks", "not-a-list")
        )
        bad_count = self._rewrite(
            "count-mismatch.json", lambda data: data["counts"].__setitem__("facts", 99)
        )
        with mock.patch.object(tempfile, "tempdir", str(controlled)):
            with self.assertRaisesRegex(
                BackupError, "drill failed: restore: table tasks is malformed"
            ):
                backup.drill_backup(bad_table, home=self.home, verify_signature=False)
            with self.assertRaisesRegex(
                BackupError, "drill failed: count mismatch for table facts"
            ):
                backup.drill_backup(bad_count, home=self.home, verify_signature=False)
        after = [tuple(row) for row in self.conn.execute("SELECT id, object FROM facts ORDER BY id")]
        self.assertEqual(after, before)
        self.assertEqual(list(controlled.glob("daythread-drill-*")), [])

    def test_drill_cli_contract(self):
        code, out, err = run_cli(
            ["--json", "--home", str(self.home), "restore", str(self.path), "--drill"]
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["integrity"], "ok")
        self.assertEqual(report["foreign_key_violations"], 0)
        self.assertEqual(report["schema_version"], migrations.LATEST_VERSION)
        self.assertEqual(report["facts"], 1)
        self.assertGreaterEqual(report["rpo_seconds"], 0.0)
        self.assertGreaterEqual(report["rto_seconds"], 0.0)
        self.assertEqual(set(report["tables"]), set(backup.TABLES))

        code, out, err = run_cli(
            ["--home", str(self.home), "restore", str(self.path), "--drill"]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(out.startswith("drill OK: created "), out)

        bundle = json.loads(self.path.read_text(encoding="utf-8"))
        bundle["data"]["counts"]["facts"] = 999
        bad_checksum = self.root / "cli-checksum.json"
        bad_checksum.write_text(json.dumps(bundle), encoding="utf-8")
        code, out, err = run_cli(
            ["--home", str(self.home), "restore", str(bad_checksum), "--drill"]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("backup checksum mismatch", err)
        self.assertNotIn("Traceback", err)

        code, out, err = run_cli(
            ["--home", str(self.home), "restore", str(self.path), "--drill", "--replace"]
        )
        self.assertEqual(code, 2)
        self.assertIn("--replace cannot be combined with --drill", err)

        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                main(
                    [
                        "--home",
                        str(self.home),
                        "restore",
                        str(self.path),
                        "--drill",
                        "--verify",
                    ]
                )
        self.assertEqual(raised.exception.code, 2)

        fresh_home = self.root / "fresh-home"
        code, out, err = run_cli(
            ["--home", str(fresh_home), "restore", str(self.path), "--drill", "--trust"]
        )
        self.assertEqual(code, 0, err)
        self.assertFalse(fresh_home.exists(), "a drill never creates the live home")


if __name__ == "__main__":
    unittest.main()

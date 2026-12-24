import hashlib
import io
import json
import tempfile
import threading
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

class IncrementalChainTest(unittest.TestCase):
    """#747: incremental backup chain, parent manifests and full-chain restore."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.execute("INSERT INTO tasks(id, title, status, created_at, updated_at) VALUES('t1', 'Ship it', 'open', '2026-01-01', '2026-01-01')")
        self.conn.execute("INSERT INTO tasks(id, title, status, created_at, updated_at) VALUES('t_del', 'Remove me', 'open', '2026-01-01', '2026-01-01')")
        self.conn.commit()
        connectors.connect(self.conn, "mock.gmail", token_ref="secret-ref")
        mcp.add_server(self.conn, "echo", "python3", ["server.py"], {"TOKEN": "literal"})
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")
        self.conn.commit()
        self.full = backup.create_backup(self.conn, self.home)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _pair(self, name):
        directory = self.root / name
        directory.mkdir()
        full = backup.create_backup(self.conn, self.home, out_dir=directory)
        inc = backup.create_incremental_backup(self.conn, self.home, parent=full)["path"]
        return full, inc

    def _rewrite(self, path, mutate):
        bundle = json.loads(path.read_text(encoding="utf-8"))
        mutate(bundle["data"])
        bundle.pop("signature", None)
        bundle.pop("signature_alg", None)
        bundle["checksum"] = backup._checksum(bundle["data"])
        path.write_text(json.dumps(bundle), encoding="utf-8")

    def _error(self, path):
        with self.assertRaises(BackupError) as raised:
            backup.load_backup(path, home=self.home)
        return str(raised.exception)

    def test_incremental_records_diff_and_audits(self):
        parent_bundle = json.loads(self.full.read_text(encoding="utf-8"))
        memory.add_fact(self.conn, "person", "maya", "city", "Lisbon")
        self.conn.execute("UPDATE tasks SET title = 'Ship it v2' WHERE id = 't1'")
        self.conn.execute("INSERT INTO tasks(id, title, status, created_at, updated_at) VALUES('t2', 'New', 'open', '2026-01-01', '2026-01-01')")
        self.conn.execute("DELETE FROM tasks WHERE id = 't_del'")
        set_setting(self.conn, "model.egress", "local_only")
        self.conn.execute("INSERT INTO messages(id, external_id, sender, subject, snippet, body, ts, taint) VALUES('m1', 'ext-1', 'maya', 'hi', 'hi', 'body', '2026-01-01T00:00:00+00:00', 'untrusted')")
        self.conn.commit()
        current = backup.build_payload(self.conn)["tables"]
        audit_added = len({r["id"] for r in current["audit"]} - {r["id"] for r in parent_bundle["data"]["tables"]["audit"]})
        expected = {
            "added": {"audit": audit_added, "events": 1, "fact_history": 1, "facts": 1, "messages": 1, "settings": 1, "tasks": 1},
            "changed": {"tasks": 1}, "removed": {"tasks": 1},
        }
        zeros = {table: 0 for table in backup.TABLES}
        expected = {kind: {**zeros, **part} for kind, part in expected.items()}
        counts = {kind: sum(part.values()) for kind, part in expected.items()}
        result = backup.create_incremental_backup(self.conn, self.home, parent=self.full)
        self.assertEqual((result["kind"], result["parent"], result["warning"]), ("incremental", self.full.name, None))
        self.assertEqual(result["changes"], counts)
        path = result["path"]
        self.assertRegex(path.name, r"^daythread-.+-inc\.json$")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        bundle = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(bundle["format"], backup.FORMAT)
        payload = bundle["data"]
        self.assertEqual(set(payload), {"format", "kind", "schema_version", "created_at", "parent", "primary_key", "changes", "counts", "change_counts"})
        self.assertEqual((payload["format"], payload["kind"]), ("daythread.backup.inc.v1", "incremental"))
        parent_payload = parent_bundle["data"]
        self.assertEqual(payload["parent"], {"file": self.full.name, "checksum": backup._checksum(parent_payload), "created_at": parent_payload["created_at"]})
        self.assertEqual(payload["primary_key"], {table: backup._table_shape(self.conn, table)[1] for table in backup.TABLES})
        self.assertEqual(payload["change_counts"], counts)
        self.assertEqual(payload["change_counts"], {kind: sum(len(rows) for rows in payload["changes"][kind].values()) for kind in counts})
        for kind in ("added", "changed", "removed"):
            self.assertEqual({table: len(rows) for table, rows in payload["changes"][kind].items()}, expected[kind])
        self.assertEqual([row["id"] for row in payload["changes"]["removed"]["tasks"]], ["t_del"])
        self.assertEqual(payload["changes"]["changed"]["tasks"][0]["title"], "Ship it v2")
        self.assertEqual(json.loads(payload["changes"]["added"]["facts"][0]["object"]), "Lisbon")
        self.assertEqual(result["counts"], payload["counts"])
        detail = json.loads(self.conn.execute("SELECT detail FROM audit WHERE action = 'backup.created' ORDER BY rowid DESC LIMIT 1").fetchone()["detail"])
        self.assertEqual(detail, {"kind": "incremental", "parent": self.full.name, "counts": payload["counts"], "changes": counts})

    def test_chain_head_restores_verifies_and_drills(self):
        memory.add_fact(self.conn, "person", "maya", "city", "Lisbon")
        self.conn.execute("UPDATE tasks SET title = 'inc1' WHERE id = 't1'")
        self.conn.commit()
        inc1 = backup.create_incremental_backup(self.conn, self.home, parent=self.full)
        memory.add_fact(self.conn, "person", "maya", "role2", "founder")
        self.conn.execute("UPDATE tasks SET title = 'inc2' WHERE id = 't1'")
        set_setting(self.conn, "model.egress", "local_only")
        self.conn.commit()
        inc2 = backup.create_incremental_backup(self.conn, self.home, parent=inc1["path"])
        self.assertEqual(json.loads(inc2["path"].read_text(encoding="utf-8"))["data"]["parent"]["file"], inc1["path"].name)
        head = backup.build_payload(self.conn)["tables"]
        new_conn = connect(self.root / "restored" / "daythread.db")
        init_db(new_conn)
        new_conn.execute("DELETE FROM settings")
        new_conn.commit()
        try:
            counts = backup.restore_backup(new_conn, inc2["path"], home=self.home)
            restored = backup.build_payload(new_conn)["tables"]
            self.assertEqual([counts[t] for t in ("facts", "tasks", "settings")], [len(head[t]) for t in ("facts", "tasks", "settings")])
            self.assertEqual([restored[t] for t in ("facts", "tasks", "settings")], [head[t] for t in ("facts", "tasks", "settings")])
        finally:
            new_conn.close()
        info = backup.verify_backup(inc2["path"], home=self.home)
        self.assertEqual([info["counts"][t] for t in ("facts", "tasks", "settings")], [len(head[t]) for t in ("facts", "tasks", "settings")])
        self.assertEqual(backup.load_backup(inc2["path"], home=self.home)["format"], backup.FORMAT)
        report = backup.drill_backup(inc2["path"], home=self.home)
        self.assertTrue(report["ok"])
        self.assertEqual(report["facts"], len(head["facts"]))

    def test_chain_rejects_missing_and_mismatched_parents(self):
        full, inc = self._pair("missing")
        full.unlink()
        self.assertEqual(self._error(inc), "missing parent backup: {}".format(full.name))
        full, inc = self._pair("replaced")
        other = backup.create_backup(self.conn, self.home, out_dir=self.root / "other-valid")
        full.write_text(other.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertEqual(self._error(inc), "parent backup checksum mismatch")
        full, inc = self._pair("badref")
        self._rewrite(inc, lambda data: data["parent"].__setitem__("file", "../x.json"))
        self.assertEqual(self._error(inc), "invalid parent reference: ../x.json")
        full, inc = self._pair("badformat")
        self._rewrite(full, lambda data: data.__setitem__("format", "daythread.backup.other"))
        self.assertEqual(self._error(inc), "invalid parent backup format")
        full, inc = self._pair("badschema")
        self._rewrite(full, lambda data: data.__setitem__("schema_version", migrations.LATEST_VERSION - 1))
        parent_data = json.loads(full.read_text(encoding="utf-8"))["data"]
        self._rewrite(inc, lambda data: data["parent"].__setitem__("checksum", backup._checksum(parent_data)))
        self.assertEqual(self._error(inc), "parent backup schema version mismatch")
        full, inc = self._pair("deep")
        with mock.patch.object(backup, "MAX_CHAIN_DEPTH", 1):
            self.assertEqual(self._error(inc), "backup chain is too deep")
        full, inc = self._pair("childsum")
        bundle = json.loads(inc.read_text(encoding="utf-8"))
        bundle["checksum"] = "0" * 64
        inc.write_text(json.dumps(bundle), encoding="utf-8")
        self.assertEqual(self._error(inc), "backup checksum mismatch")
        if crypto.HAVE_CRYPTO:
            full, inc = self._pair("parent-sig")
            bundle = json.loads(full.read_text(encoding="utf-8"))
            bundle["signature"] = "0" * len(bundle["signature"])
            full.write_text(json.dumps(bundle), encoding="utf-8")
            self.assertEqual(self._error(inc), "backup signature mismatch")

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_encrypted_incremental_chain_roundtrip(self):
        memory.add_fact(self.conn, "person", "maya", "secret", "SECRET_INCREMENTAL_9f3a")
        self.conn.commit()
        directory = self.root / "enc"
        full = backup.create_backup(self.conn, self.home, out_dir=directory, passphrase="chain-pass")
        self.conn.execute("UPDATE tasks SET title = 'secret-title' WHERE id = 't1'")
        self.conn.commit()
        inc = backup.create_incremental_backup(self.conn, self.home, parent=full, passphrase="chain-pass")["path"]
        for path in (full, inc):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("SECRET_INCREMENTAL_9f3a", text)
            self.assertNotIn("co-founder", text)
        with self.assertRaisesRegex(BackupError, "encrypted backup requires a passphrase"):
            backup.load_backup(inc, home=self.home)
        new_conn = connect(self.root / "enc-restored" / "daythread.db")
        init_db(new_conn)
        try:
            counts = backup.restore_backup(new_conn, inc, home=self.home, passphrase="chain-pass")
            self.assertEqual(counts["facts"], self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0])
            values = [json.loads(row[0]) for row in new_conn.execute("SELECT object FROM facts")]
            self.assertIn("SECRET_INCREMENTAL_9f3a", values)
        finally:
            new_conn.close()

    def test_missing_parent_falls_back_to_full_with_warning(self):
        missing = self.home / "backups" / "absent.json"
        before = self.conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'backup.created'").fetchone()[0]
        fallback = backup.create_incremental_backup(self.conn, self.home, parent=missing, out_dir=self.root / "fallback")
        self.assertEqual((fallback["kind"], fallback["parent"]), ("full", None))
        self.assertEqual(fallback["changes"], {"added": 0, "changed": 0, "removed": 0})
        self.assertIn("parent backup not found: {}".format(missing), fallback["warning"])
        self.assertIn("wrote a full backup", fallback["warning"])
        self.assertTrue(fallback["path"].exists())
        self.assertEqual(backup.load_backup(fallback["path"], home=self.home)["format"], backup.FORMAT)
        self.assertIn("facts", backup.verify_backup(fallback["path"], home=self.home)["counts"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'backup.created'").fetchone()[0], before + 1)
        result = backup.create_incremental_backup(self.conn, self.home, parent=None, out_dir=self.root / "none")
        self.assertEqual((result["kind"], result["parent"], result["warning"]), ("full", None, None))
        self.assertEqual(result["changes"], {"added": 0, "changed": 0, "removed": 0})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'backup.created'").fetchone()[0], before + 2)
        bad_dir = self.root / "bad-parent"
        bad_dir.mkdir()
        bad = bad_dir / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(BackupError):
            backup.create_incremental_backup(self.conn, self.home, parent=bad)
        self.assertEqual(list(bad_dir.glob("daythread-*")), [])

    def test_schema_and_directory_rules(self):
        directory = self.root / "schema"
        parent = backup.create_backup(self.conn, self.home, out_dir=directory)
        bundle = json.loads(parent.read_text(encoding="utf-8"))
        bundle["data"]["schema_version"] = migrations.LATEST_VERSION - 1
        bundle.pop("signature", None)
        bundle.pop("signature_alg", None)
        bundle["checksum"] = backup._checksum(bundle["data"])
        old_parent = directory / "old-parent.json"
        old_parent.write_text(json.dumps(bundle), encoding="utf-8")
        self.assertEqual(backup.load_backup(old_parent, home=self.home)["schema_version"], migrations.LATEST_VERSION - 1)
        with self.assertRaisesRegex(BackupError, "backup schema version mismatch: parent v{}, current v{}".format(migrations.LATEST_VERSION - 1, migrations.LATEST_VERSION)):
            backup.create_incremental_backup(self.conn, self.home, parent=old_parent)
        self.assertEqual(list(directory.glob("*-inc.json")), [])
        other = self.root / "other-dir"
        other.mkdir()
        with self.assertRaises(BackupError) as raised:
            backup.create_incremental_backup(self.conn, self.home, parent=parent, out_dir=other)
        self.assertEqual(str(raised.exception), "parent backup must be in the same directory as the incremental backup")
        self.assertEqual(list(other.glob("*-inc*.json")), [])
        fixed = mock.MagicMock()
        fixed.now.return_value.strftime.return_value = "20260101T000000Z"
        with mock.patch.object(backup, "datetime", fixed):
            first = backup.create_incremental_backup(self.conn, self.home, parent=parent)
            first_bytes = first["path"].read_bytes()
            second = backup.create_incremental_backup(self.conn, self.home, parent=parent)
        self.assertEqual(first["path"].name, "daythread-20260101T000000Z-inc.json")
        self.assertEqual(second["path"].name, "daythread-20260101T000000Z-inc-2.json")
        self.assertNotEqual(first["path"], parent)
        self.assertNotEqual(second["path"], parent)
        self.assertEqual(first["path"].read_bytes(), first_bytes)
        self.assertTrue(parent.exists())


class ChunkedBackupTest(unittest.TestCase):
    """#767: content-addressed backup chunks, manifests and ref-count prune."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.executemany(
            "INSERT INTO tasks(id, title, status, created_at, updated_at) "
            "VALUES(?, ?, 'open', '2026-01-01', '2026-01-01')",
            [("t{:03d}".format(i), "Task {}".format(i)) for i in range(450)],
        )
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _chunk_file(self, hash_value):
        return self.home / "backups" / "chunks" / hash_value[:2] / hash_value

    def _manifest(self, result_or_path, name="manifest.json"):
        if isinstance(result_or_path, dict) and "path" in result_or_path:
            return json.loads(result_or_path["path"].read_text(encoding="utf-8"))
        path = self.root / name
        path.write_text(json.dumps(result_or_path, ensure_ascii=False), encoding="utf-8")
        return path

    def _add_task_and_fact(self):
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, created_at, updated_at) "
            "VALUES('t450', 'Task 450', 'open', '2026-01-01', '2026-01-01')"
        )
        memory.add_fact(self.conn, "person", "maya", "city", "Lisbon")
        self.conn.commit()

    def _count(self, sql, params=()):
        return self.conn.execute(sql, params).fetchone()[0]

    def test_chunked_roundtrip_dedupes_and_audits(self):
        payload = backup.build_payload(self.conn)
        result = backup.create_chunked_backup(self.conn, self.home)
        manifest = self._manifest(result)
        path = result["path"]
        self.assertEqual(set(result), {"path", "run_id", "chunk_count", "chunks_written", "chunks_reused", "counts"})
        keys = {"format", "run_id", "created_at", "schema_version", "payload_format",
                "payload_checksum", "counts", "chunks"}
        if crypto.HAVE_CRYPTO:
            keys |= {"signature_alg", "signature"}
        self.assertEqual(set(manifest), keys)
        self.assertEqual(manifest["format"], backup.CHUNK_FORMAT)
        self.assertEqual(manifest["payload_format"], backup.FORMAT)
        self.assertEqual(manifest["schema_version"], migrations.LATEST_VERSION)
        self.assertEqual(
            (result["run_id"], result["chunk_count"], result["chunks_written"], result["chunks_reused"], result["counts"]),
            (manifest["run_id"], len(manifest["chunks"]), len(manifest["chunks"]), 0, payload["counts"]),
        )
        self.assertEqual((path.stat().st_mode & 0o777, path.parent), (0o600, self.home / "backups"))
        expected = []
        for table in backup.TABLES:
            rows = payload["tables"][table]
            for start in range(0, len(rows), backup.CHUNK_ROWS):
                chunk_rows = rows[start:start + backup.CHUNK_ROWS]
                raw = backup.canonical(chunk_rows).encode("utf-8")
                expected.append((table, len(chunk_rows), hashlib.sha256(raw).hexdigest(), len(raw)))
        self.assertEqual([c["idx"] for c in manifest["chunks"]], list(range(len(expected))))
        self.assertEqual([(c["table"], c["row_count"], c["hash"], c["size"]) for c in manifest["chunks"]], expected)
        self.assertEqual([c["row_count"] for c in manifest["chunks"] if c["table"] == "tasks"], [200, 200, 50])
        for chunk in manifest["chunks"]:
            chunk_file = self._chunk_file(chunk["hash"])
            self.assertEqual((chunk_file.is_file(), chunk_file.stat().st_mode & 0o777), (True, 0o600))
        original = dict(payload, created_at=manifest["created_at"])
        self.assertEqual(manifest["payload_checksum"], backup._checksum(original))
        run = self.conn.execute("SELECT * FROM backup_runs WHERE id = ?", (manifest["run_id"],)).fetchone()
        self.assertEqual(
            (run["status"], run["pruned_at"], run["created_at"], run["schema_version"], run["payload_sha256"],
             run["payload_bytes"], run["chunk_count"], run["chunk_bytes"], run["manifest_path"]),
            ("complete", None, manifest["created_at"], manifest["schema_version"], manifest["payload_checksum"],
             len(backup.canonical(original).encode("utf-8")), len(manifest["chunks"]),
             sum(c["size"] for c in manifest["chunks"]), str(path.resolve())),
        )
        rows = self.conn.execute("SELECT idx, hash, size FROM backup_chunks WHERE run_id = ? ORDER BY idx",
                                 (manifest["run_id"],)).fetchall()
        self.assertEqual([tuple(row) for row in rows], [(c["idx"], c["hash"], c["size"]) for c in manifest["chunks"]])
        detail = json.loads(self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'backup.created' ORDER BY rowid DESC LIMIT 1").fetchone()["detail"])
        self.assertEqual(detail, {"kind": "chunked", "run_id": manifest["run_id"],
                                  "chunk_count": len(manifest["chunks"]), "counts": manifest["counts"]})
        before = {c["hash"] for c in manifest["chunks"]}
        self._add_task_and_fact()
        second = backup.create_chunked_backup(self.conn, self.home)
        manifest2 = self._manifest(second)
        after = {c["hash"] for c in manifest2["chunks"]}
        first_two = [c["hash"] for c in manifest["chunks"] if c["table"] == "tasks"][:2]
        self.assertTrue(set(first_two) <= after)
        self.assertGreaterEqual(second["chunks_reused"], 4)
        self.assertEqual(second["chunk_count"], len(manifest2["chunks"]))
        self.assertEqual(second["chunks_written"] + second["chunks_reused"], second["chunk_count"])
        self.assertEqual((second["chunks_written"], second["chunks_reused"]),
                         (len(after - before), len(after & before)))
        self.assertNotEqual(second["run_id"], manifest["run_id"])

    def test_chunked_manifest_restores_verifies_drills_and_cli(self):
        self._add_task_and_fact()
        set_setting(self.conn, "model.egress", "local_only")
        expected = backup.build_payload(self.conn)
        result = backup.create_chunked_backup(self.conn, self.home)
        path = result["path"]
        manifest = self._manifest(result)
        loaded = backup.load_backup(path, home=self.home)
        self.assertEqual((loaded["format"], loaded["schema_version"], loaded["created_at"], loaded["tables"], loaded["counts"]),
                         (backup.FORMAT, migrations.LATEST_VERSION, manifest["created_at"], expected["tables"], expected["counts"]))
        info = backup.verify_backup(path, home=self.home)
        self.assertEqual((set(info), info["format"], info["counts"], info["encrypted"]),
                         ({"format", "schema_version", "created_at", "counts", "encrypted"}, backup.FORMAT, expected["counts"], False))
        fresh = connect(self.root / "fresh" / "daythread.db")
        init_db(fresh)
        try:
            counts = backup.restore_backup(fresh, path, home=self.home)
            self.assertEqual((counts["tasks"], counts["facts"]), (451, 2))
            self.assertEqual(
                (fresh.execute("SELECT COUNT(*) FROM tasks").fetchone()[0],
                 fresh.execute("SELECT COUNT(*) FROM facts").fetchone()[0],
                 fresh.execute("SELECT value FROM settings WHERE key = 'model.egress'").fetchone()[0]),
                (451, 2, "local_only"),
            )
            self.assertIsNone(fresh.execute("SELECT value FROM settings WHERE key = 'model.api_key_ref'").fetchone())
        finally:
            fresh.close()
        report = backup.drill_backup(path, home=self.home)
        self.assertEqual((report["ok"], report["facts"]), (True, 2))
        code, out, err = run_cli(["--json", "--home", str(self.home), "restore", str(path), "--verify"])
        self.assertEqual((code, json.loads(out)["counts"]), (0, expected["counts"]), err)
        code, out, err = run_cli(["--json", "--home", str(self.home), "restore", str(path), "--drill"])
        report = json.loads(out)
        self.assertEqual((code, report["ok"], report["facts"]), (0, True, 2), err)
        code, out, err = run_cli(["--home", str(self.home), "restore", str(path), "--verify"])
        self.assertEqual(code, 0, err)
        self.assertTrue(out.startswith("backup OK:"), out)
        with self.assertRaisesRegex(BackupError, "chunked backup requires the daythread home"):
            backup.load_backup(path)

    def test_corrupt_and_missing_chunks_fail_closed_and_are_identified(self):
        result = backup.create_chunked_backup(self.conn, self.home)
        path, run_id = result["path"], result["run_id"]
        manifest = self._manifest(result)
        hashes = sorted({c["hash"] for c in manifest["chunks"]})
        audit_before = self._count("SELECT COUNT(*) FROM audit")
        healthy = {"ok": True, "runs": 1, "checked": len(hashes), "missing": [], "corrupt": []}
        self.assertEqual(backup.verify_backup_chunks(self.conn, self.home), healthy)
        self.assertEqual(self._count("SELECT COUNT(*) FROM audit"), audit_before)
        first, second = manifest["chunks"][-1], manifest["chunks"][0]
        first_bytes = self._chunk_file(first["hash"]).read_bytes()
        corrupted = bytearray(first_bytes)
        corrupted[len(corrupted) // 2] ^= 0xFF
        self._chunk_file(first["hash"]).write_bytes(bytes(corrupted))
        for call in (lambda: backup.load_backup(path, home=self.home),
                     lambda: backup.drill_backup(path, home=self.home)):
            with self.assertRaises(BackupError) as raised:
                call()
            self.assertIn("corrupt backup chunk: {}".format(first["hash"]), str(raised.exception))
        fresh = connect(self.root / "fresh-corrupt" / "daythread.db")
        init_db(fresh)
        try:
            with self.assertRaises(BackupError):
                backup.restore_backup(fresh, path, home=self.home)
            self.assertEqual((fresh.execute("SELECT COUNT(*) FROM tasks").fetchone()[0],
                              fresh.execute("SELECT COUNT(*) FROM facts").fetchone()[0]), (0, 0))
        finally:
            fresh.close()
        corrupt = backup.verify_backup_chunks(self.conn, self.home)
        self.assertEqual((corrupt["ok"], corrupt["missing"], corrupt["corrupt"]),
                         (False, [], [{"hash": first["hash"], "expected_size": first["size"],
                                       "actual_size": len(corrupted), "runs": [run_id]}]))
        self._chunk_file(first["hash"]).write_bytes(first_bytes)
        second_bytes = self._chunk_file(second["hash"]).read_bytes()
        self._chunk_file(second["hash"]).unlink()
        with self.assertRaisesRegex(BackupError, "missing backup chunk: {}".format(second["hash"])):
            backup.load_backup(path, home=self.home)
        missing = backup.verify_backup_chunks(self.conn, self.home)
        self.assertEqual((missing["ok"], missing["corrupt"], missing["missing"]),
                         (False, [], [{"hash": second["hash"], "size": second["size"], "runs": [run_id]}]))
        self._chunk_file(second["hash"]).write_bytes(second_bytes)
        self.assertEqual(backup.verify_backup_chunks(self.conn, self.home), healthy)

    def test_manifest_tampering_and_schema_refusal(self):
        result = backup.create_chunked_backup(self.conn, self.home)
        path = result["path"]
        signed = self._manifest(result)
        unsigned = json.loads(json.dumps(signed))
        for key in ("signature", "signature_alg"):
            unsigned.pop(key, None)
        tampered = dict(unsigned, payload_checksum="0" * 64)
        with self.assertRaisesRegex(BackupError, "backup checksum mismatch"):
            backup.load_backup(self._manifest(tampered, "bad-checksum.json"), home=self.home, verify_signature=False)
        cases = (
            ("missing-hash", lambda m: m["chunks"][0].pop("hash")),
            ("bad-idx", lambda m: m["chunks"][-1].__setitem__("idx", 99)),
            ("unknown-table", lambda m: m["chunks"][0].__setitem__("table", "not_a_table")),
            ("row-count", lambda m: m["chunks"][0].__setitem__("row_count", m["chunks"][0]["row_count"] + 1)),
        )
        for name, mutate in cases:
            manifest = json.loads(json.dumps(unsigned))
            mutate(manifest)
            with self.assertRaisesRegex(BackupError, "invalid chunked backup manifest"):
                backup.load_backup(self._manifest(manifest, "{}.json".format(name)),
                                   home=self.home)
        malformed_signed = json.loads(json.dumps(signed))
        malformed_signed["chunks"][0].pop("hash")
        with self.assertRaisesRegex(BackupError, "invalid chunked backup manifest"):
            backup.load_backup(self._manifest(malformed_signed, "signed-malformed.json"), home=self.home)
        loaded = backup.load_backup(path, home=self.home)
        newer = json.loads(json.dumps(unsigned))
        newer["schema_version"] = migrations.LATEST_VERSION + 1
        newer["payload_checksum"] = backup._checksum(
            {"format": backup.FORMAT, "schema_version": newer["schema_version"],
             "created_at": newer["created_at"], "tables": loaded["tables"],
             "counts": loaded["counts"]}
        )
        with self.assertRaisesRegex(BackupError, "backup was created by a newer schema"):
            backup.load_backup(self._manifest(newer, "newer.json"), home=self.home)
        if crypto.HAVE_CRYPTO:
            signed["created_at"] = "2026-01-01T00:00:00+00:00"
            changed = self._manifest(signed, "bad-signed.json")
            with self.assertRaisesRegex(BackupError, "backup signature mismatch"):
                backup.load_backup(changed, home=self.home)
            with self.assertRaisesRegex(BackupError, "backup checksum mismatch"):
                backup.load_backup(changed, home=self.home, verify_signature=False)
        unknown = json.loads(json.dumps(unsigned))
        unknown["format"] = "daythread.backup.unknown"
        with self.assertRaisesRegex(BackupError, "unsupported backup format"):
            backup.load_backup(self._manifest(unknown, "unknown.json"), home=self.home)

    def test_prune_keeps_shared_chunks_by_refcount(self):
        with mock.patch.object(backup, "utc_now", return_value="2026-01-01T00:00:00+00:00"):
            first = backup.create_chunked_backup(self.conn, self.home)
        self._add_task_and_fact()
        with mock.patch.object(backup, "utc_now", return_value="2026-01-01T00:00:01+00:00"):
            second = backup.create_chunked_backup(self.conn, self.home)
        first_path, first_id = first["path"], first["run_id"]
        second_path, second_id = second["path"], second["run_id"]
        manifest1, manifest2 = self._manifest(first), self._manifest(second)
        sizes1 = {c["hash"]: c["size"] for c in manifest1["chunks"]}
        sizes2 = {c["hash"]: c["size"] for c in manifest2["chunks"]}
        only_first, shared = set(sizes1) - set(sizes2), set(sizes1) & set(sizes2)
        self.assertTrue(only_first and shared)
        empty = {"runs_pruned": [], "runs_kept": [], "chunks_removed": [], "chunks_kept": [],
                 "bytes_freed": 0, "manifests_removed": [], "errors": []}
        self.assertEqual(backup.prune_backup_runs(self.conn, self.home, keep=1), {
            "runs_pruned": [first_id], "runs_kept": [second_id],
            "chunks_removed": sorted(only_first), "chunks_kept": sorted(shared),
            "bytes_freed": sum(sizes1[h] for h in only_first),
            "manifests_removed": [str(first_path.resolve())], "errors": [],
        })
        self.assertEqual((first_path.exists(), second_path.exists()), (False, True))
        for hash_value in only_first:
            self.assertFalse(self._chunk_file(hash_value).exists())
        for hash_value in shared:
            self.assertTrue(self._chunk_file(hash_value).is_file())
        row = self.conn.execute("SELECT status, pruned_at FROM backup_runs WHERE id = ?", (first_id,)).fetchone()
        self.assertEqual(row["status"], "pruned")
        backup._utc_timestamp(row["pruned_at"])
        self.assertEqual((self._count("SELECT COUNT(*) FROM backup_chunks WHERE run_id = ?", (first_id,)),
                          self._count("SELECT COUNT(*) FROM audit WHERE action = 'backup.pruned'")), (0, 1))
        detail = json.loads(self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'backup.pruned' AND target = ?", (first_id,)).fetchone()["detail"])
        self.assertEqual(detail, {"chunks_released": len(manifest1["chunks"])})
        verify = backup.verify_backup_chunks(self.conn, self.home)
        self.assertEqual((verify["ok"], verify["runs"], verify["checked"]), (True, 1, len(set(sizes2))))
        self.assertEqual(backup.load_backup(second_path, home=self.home)["format"], backup.FORMAT)
        fresh = connect(self.root / "fresh-after-prune" / "daythread.db")
        init_db(fresh)
        try:
            self.assertEqual(backup.restore_backup(fresh, second_path, home=self.home)["tasks"], 451)
        finally:
            fresh.close()
        self.assertTrue(backup.drill_backup(second_path, home=self.home)["ok"])
        audit_before = self._count("SELECT COUNT(*) FROM audit")
        self.assertEqual(backup.prune_backup_runs(self.conn, self.home, keep=1), empty)
        self.assertEqual(self._count("SELECT COUNT(*) FROM audit"), audit_before)
        for bad in (-1, True):
            with self.assertRaisesRegex(BackupError, "keep must be a non-negative integer"):
                backup.prune_backup_runs(self.conn, self.home, keep=bad)
        self.assertTrue(second_path.exists())
        final = backup.prune_backup_runs(self.conn, self.home, keep=0)
        self.assertEqual(final, {
            "runs_pruned": [second_id], "runs_kept": [],
            "chunks_removed": sorted(set(sizes2)), "chunks_kept": [],
            "bytes_freed": sum(sizes2.values()),
            "manifests_removed": [str(second_path.resolve())], "errors": [],
        })
        self.assertFalse(second_path.exists())
        for hash_value in sizes2:
            self.assertFalse(self._chunk_file(hash_value).exists())
        self.assertEqual(self._count("SELECT COUNT(*) FROM backup_chunks"), 0)
        rows = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'backup.pruned' AND target = ?", (second_id,)).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0]["detail"]), {"chunks_released": len(manifest2["chunks"])})
        self.assertEqual(backup.verify_backup_chunks(self.conn, self.home),
                         {"ok": True, "runs": 0, "checked": 0, "missing": [], "corrupt": []})

    def test_prune_skips_missing_chunks_without_counting_them(self):
        first = backup.create_chunked_backup(self.conn, self.home)
        self._add_task_and_fact()
        second = backup.create_chunked_backup(self.conn, self.home)
        self.conn.execute("UPDATE backup_runs SET created_at=CASE id WHEN ? THEN '2020-01-01' ELSE '2020-01-02' END", (first["run_id"],))
        self.conn.commit()
        m1, m2 = self._manifest(first), self._manifest(second)
        sizes = {c["hash"]: c["size"] for c in m1["chunks"]}
        only_first = set(sizes) - {c["hash"] for c in m2["chunks"]}
        missing = sorted(only_first)[0]
        backup._chunk_path(self.home, missing).unlink()
        result = backup.prune_backup_runs(self.conn, self.home, keep=1)
        self.assertEqual(result["runs_pruned"], [first["run_id"]])
        self.assertNotIn(missing, result["chunks_removed"])
        self.assertEqual(set(result["chunks_removed"]), only_first - {missing})
        self.assertEqual(result["bytes_freed"], sum(sizes[h] for h in only_first - {missing}))
        self.assertEqual(result["errors"], [])

    def test_prune_and_concurrent_backup_do_not_race_on_chunks(self):
        backup.create_chunked_backup(self.conn, self.home)
        self._add_task_and_fact()
        backup.create_chunked_backup(self.conn, self.home)
        chunk_root = (self.home / "backups" / "chunks").resolve()
        paused, resume = threading.Event(), threading.Event()
        original_unlink = Path.unlink

        def slow_unlink(path, *args, **kwargs):
            target = Path(path)
            if (threading.current_thread().name == "prune-race"
                    and str(target.resolve()).startswith(str(chunk_root))
                    and not paused.is_set()):
                paused.set()
                resume.wait(10)
            return original_unlink(path, *args, **kwargs)

        created = {}
        creator_done = threading.Event()

        def create_in_thread():
            conn = connect(self.home / "daythread.db")
            try:
                created["value"] = backup.create_chunked_backup(conn, self.home)
            finally:
                conn.close()
            creator_done.set()

        pruned = {}

        def prune_in_thread():
            conn = connect(self.home / "daythread.db")
            try:
                pruned["value"] = backup.prune_backup_runs(conn, self.home, keep=0)
            finally:
                conn.close()

        pruner = threading.Thread(target=prune_in_thread, name="prune-race")
        creator = threading.Thread(target=create_in_thread, name="create-race")
        with mock.patch.object(Path, "unlink", slow_unlink):
            pruner.start()
            try:
                self.assertTrue(paused.wait(10), "prune did not reach the chunk unlink")
                creator.start()
                creator_done.wait(2)
            finally:
                resume.set()
                pruner.join(10)
                creator.join(10)
        self.assertFalse(pruner.is_alive())
        self.assertFalse(creator.is_alive())
        self.assertIn("value", pruned)
        self.assertIn("value", created)
        verify = backup.verify_backup_chunks(self.conn, self.home)
        self.assertEqual((verify["ok"], verify["runs"], verify["missing"], verify["corrupt"]),
                         (True, 1, [], []))
        loaded = backup.load_backup(created["value"]["path"], home=self.home)
        self.assertEqual(loaded["format"], backup.FORMAT)

    def test_migration_v63_adds_backup_tables_not_in_tables(self):
        self.assertEqual(migrations.LATEST_VERSION, 63)
        self.assertEqual(migrations.current_version(self.conn), 63)
        self.assertEqual({row["name"] for row in self.conn.execute("PRAGMA table_info(backup_runs)")},
                         {"id", "created_at", "schema_version", "payload_sha256", "payload_bytes",
                          "chunk_count", "chunk_bytes", "manifest_path", "status", "pruned_at"})
        self.assertEqual({row["name"] for row in self.conn.execute("PRAGMA table_info(backup_chunks)")},
                         {"run_id", "idx", "hash", "size"})
        self.assertEqual([(row["table"], row["from"], row["to"])
                          for row in self.conn.execute("PRAGMA foreign_key_list(backup_chunks)")],
                         [("backup_runs", "run_id", "id")])
        indexes = {row["name"] for row in self.conn.execute("PRAGMA index_list(backup_chunks)")}
        self.assertIn("idx_backup_chunks_hash", indexes)
        self.assertNotIn("backup_runs", backup.TABLES)
        self.assertNotIn("backup_chunks", backup.TABLES)
        entry = [m for m in migrations.MIGRATIONS if m.version == 63]
        self.assertEqual(len(entry), 1)
        self.assertEqual((entry[0].name, entry[0].destructive, entry[0].kind),
                         ("backup chunk store", True, "ddl"))
        full = backup.create_backup(self.conn, self.home)
        fresh = connect(self.root / "fresh-full" / "daythread.db")
        init_db(fresh)
        try:
            counts = backup.restore_backup(fresh, full, home=self.home)
            self.assertEqual(counts["tasks"], 450)
        finally:
            fresh.close()


if __name__ == "__main__":
    unittest.main()

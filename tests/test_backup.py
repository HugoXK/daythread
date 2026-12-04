import json
import tempfile
import unittest
from pathlib import Path

from daythread import backup, connectors, crypto, mcp, memory, policy, skills
from daythread.db import connect, init_db, set_setting
from daythread.errors import BackupError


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


if __name__ == "__main__":
    unittest.main()

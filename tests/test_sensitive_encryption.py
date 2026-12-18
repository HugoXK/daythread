import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import crypto, export, memory, sensitivity
from daythread.db import connect, init_db


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class SensitiveEncryptionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def add_secret(self, value="secret-marker", **kwargs):
        kwargs.setdefault("metadata", {"note": "meta-marker"})
        return memory.add_fact(
            self.conn, "self", "self", "token", value, sensitivity="secret", **kwargs
        )

    def raw(self, fact_id):
        return self.conn.execute(
            "SELECT object, metadata, enc_version FROM facts WHERE id = ?", (fact_id,)
        ).fetchone()


    def test_sensitive_fact_written_encrypted_and_reads_decrypt(self):
        normal = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        fact = self.add_secret("secret-value-marker")
        row = self.raw(fact["id"])
        self.assertTrue(row["object"].startswith("dt.enc.v1:"))
        self.assertTrue(row["metadata"].startswith("dt.enc.v1:"))
        self.assertNotIn("secret-value-marker", row["object"])
        self.assertNotIn("meta-marker", row["metadata"])
        self.assertEqual(row["enc_version"], 1)
        plain = self.raw(normal["id"])
        self.assertNotIn("dt.enc.v1:", plain["object"])
        self.assertEqual(plain["enc_version"], 0)
        self.assertEqual(
            memory.get_fact(self.conn, fact["id"])["object"], "secret-value-marker"
        )
        listed = memory.list_facts(self.conn, include_sensitive=True)
        note = [item["metadata"]["note"] for item in listed if item["id"] == fact["id"]]
        self.assertEqual(note, ["meta-marker"])
        full = export.export_json(self.conn, include_sensitive=True)
        self.assertIn("secret-value-marker", json.dumps(full))
        self.assertNotIn("secret-value-marker", json.dumps(export.export_json(self.conn)))


    def _history_blob(self, fact_id):
        rows = self.conn.execute(
            "SELECT before, after FROM fact_history WHERE fact_id = ? ORDER BY rowid", (fact_id,)
        ).fetchall()
        return " ".join((row["before"] or "") + (row["after"] or "") for row in rows)


    def test_history_and_recorded_as_of_are_encrypted_and_decrypt(self):
        fact = self.add_secret("history-secret")
        memory.edit_fact(self.conn, fact["id"], value="history-updated")
        blob = self._history_blob(fact["id"])
        self.assertIn("dt.enc.v1:", blob)
        for forbidden in ("history-secret", "history-updated", "meta-marker"):
            self.assertNotIn(forbidden, blob)
        entries = memory.history(self.conn, fact["id"])
        self.assertEqual(entries[0]["after"]["object"], "history-secret")
        self.assertEqual(entries[1]["before"]["object"], "history-secret")
        self.assertEqual(entries[1]["after"]["object"], "history-updated")
        self.assertEqual(entries[1]["after"]["metadata"]["note"], "meta-marker")
        later = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
        rows = memory.as_of(self.conn, later, "recorded", include_sensitive=True)
        self.assertEqual([row["object"] for row in rows], ["history-updated"])


    def test_history_upgrade_encrypts_prior_snapshots(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "upgrade-marker")
        memory.edit_fact(self.conn, fact["id"], sensitivity="secret")
        self.assertNotIn("upgrade-marker", self._history_blob(fact["id"]))
        entries = memory.history(self.conn, fact["id"])
        self.assertEqual(entries[0]["after"]["object"], "upgrade-marker")
        self.assertEqual(entries[0]["after"]["sensitivity"], "secret")


    def test_history_fails_closed_without_key_and_hides_sensitive(self):
        fact = self.add_secret("history-no-key")
        memory.edit_fact(self.conn, fact["id"], value="history-no-key-2")
        row = self.conn.execute(
            "SELECT id FROM fact_history WHERE fact_id = ? AND action = 'update'", (fact["id"],)
        ).fetchone()
        self.conn.execute("UPDATE fact_history SET after = ? WHERE id = ?",
            (json.dumps({"sensitivity": "secret", "object": "legacy-marker", "metadata": {}}), row["id"]))
        self.conn.commit()
        with self.assertRaises(sensitivity.DecryptionError):
            memory.history(self.conn, fact["id"])
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        with tempfile.TemporaryDirectory() as tmp:
            other_home = Path(tmp)
            shutil.copyfile(self.home / "daythread.db", other_home / "daythread.db")
            other = connect(other_home / "daythread.db")
            with self.assertRaises(sensitivity.DecryptionError):
                memory.history(other, fact["id"])
            later = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
            self.assertEqual(memory.as_of(other, later, "recorded"), [])
            with self.assertRaises(sensitivity.DecryptionError):
                memory.as_of(other, later, "recorded", include_sensitive=True)
            other.close()

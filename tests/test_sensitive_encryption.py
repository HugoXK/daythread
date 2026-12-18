import json
import tempfile
import unittest
from pathlib import Path

from daythread import crypto, export, memory, sensitivity
from daythread.crypto import CryptoUnavailable
from daythread.db import connect, init_db
from daythread.errors import KeyUnavailable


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

    def test_envelope_aad_rejects_swapped_ciphertext(self):
        first = self.add_secret("first-secret")
        second = self.add_secret("second-secret")
        first_row, second_row = self.raw(first["id"]), self.raw(second["id"])
        for column, value, row_id in (
            ("object", second_row["object"], first["id"]),
            ("metadata", second_row["metadata"], first["id"]),
            ("metadata", first_row["object"], first["id"]),
        ):
            original = self.raw(row_id)[column]
            self.conn.execute(
                "UPDATE facts SET {} = ? WHERE id = ?".format(column), (value, row_id)
            )
            self.conn.commit()
            with self.assertRaises(sensitivity.DecryptionError) as caught:
                memory.get_fact(self.conn, row_id)
            message = str(caught.exception)
            self.assertIsInstance(caught.exception, KeyUnavailable)
            self.assertIn(row_id, message)
            self.assertIn(column, message)
            for secret in ("first-secret", "second-secret", "dt.enc.v1:"):
                self.assertNotIn(secret, message)
            self.conn.execute(
                "UPDATE facts SET {} = ? WHERE id = ?".format(column), (original, row_id)
            )
            self.conn.commit()
        key = sensitivity.SensitiveKeyRing(self.conn, self.home).cached_key("secret", 1)
        with self.assertRaises(sensitivity.DecryptionError):
            sensitivity.decrypt_field(
                key, first_row["object"], table="facts", column="object",
                row_id=first["id"], sensitivity="secret", version=2,
            )

    def test_hidden_reads_never_reveal_ciphertext(self):
        fact = self.add_secret("hidden-marker")
        raw = self.raw(fact["id"])
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(memory.search_facts(self.conn, "hidden-marker"), [])
        self.assertNotIn(raw["object"], json.dumps(memory.list_facts(self.conn)))
        self.assertNotIn(raw["object"], json.dumps(memory.search_facts(self.conn, "self")))
        shown = memory.list_facts(self.conn, include_sensitive=True)
        self.assertIn("hidden-marker", json.dumps(shown))

    def test_decrypt_failure_is_typed_not_plaintext(self):
        fact = self.add_secret("failure-marker")
        row = self.raw(fact["id"])
        bad_envelopes = (
            (row["object"][:-2] + ("AA" if not row["object"].endswith("AA") else "BB"), 1),
            (row["object"], 9),
            ("dt.enc.v1:1:bad:bad", 1),
        )
        for object_text, version in bad_envelopes:
            self.conn.execute(
                "UPDATE facts SET object = ?, enc_version = ? WHERE id = ?",
                (object_text, version, fact["id"]),
            )
            self.conn.commit()
            with self.assertRaises(sensitivity.DecryptionError) as caught:
                memory.get_fact(self.conn, fact["id"])
            message = str(caught.exception)
            self.assertIn(fact["id"], message)
            self.assertIn("object", message)
            for forbidden in ("failure-marker", "dt.enc.v1:"):
                self.assertNotIn(forbidden, message)

    def test_missing_crypto_or_key_fails_closed_on_sensitive_write(self):
        before_events = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        original = sensitivity._HAVE_CRYPTO
        try:
            sensitivity._HAVE_CRYPTO = False
            with self.assertRaises(CryptoUnavailable):
                self.add_secret("no-crypto-marker")
        finally:
            sensitivity._HAVE_CRYPTO = original
        counts = [self.conn.execute("SELECT COUNT(*) FROM " + t).fetchone()[0]
                  for t in ("facts", "events")]
        self.assertEqual(counts, [0, before_events])
        fact = self.add_secret("existing-marker")
        row = self.raw(fact["id"])
        wrapped = self.conn.execute(
            "SELECT wrapped_key FROM sensitive_keys WHERE sensitivity = 'secret' AND version = 1"
        ).fetchone()[0]
        tampered = wrapped[:-2] + ("AA" if not wrapped.endswith("AA") else "BB")
        self.conn.execute(
            "UPDATE sensitive_keys SET wrapped_key = ? WHERE sensitivity = 'secret' AND version = 1",
            (tampered,),
        )
        self.conn.commit()
        other = connect(self.home / "daythread.db")
        with self.assertRaises(KeyUnavailable):
            memory.edit_fact(other, fact["id"], value="no-write-marker")
        other.close()
        self.assertEqual(self.raw(fact["id"])["object"], row["object"])
        (self.home / "master.key").unlink()
        with self.assertRaises(KeyUnavailable) as caught:
            memory.add_fact(
                self.conn, "self", "self", "diagnosis", "new-marker", sensitivity="health"
            )
        self.assertEqual(caught.exception.code, "key_unavailable")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 1)
        stored = self.conn.execute(
            "SELECT COUNT(*) FROM facts WHERE object LIKE '%new-marker%'"
        ).fetchone()[0]
        self.assertEqual(stored, 0)
        memory.add_fact(self.conn, "person", "maya", "role", "plain-still-works")

    def test_update_reencrypts_and_downgrade_clears(self):
        normal = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        upgraded = memory.edit_fact(self.conn, normal["id"], sensitivity="secret")
        self.assertEqual(upgraded["object"], "co-founder")
        self.assertEqual(self.raw(normal["id"])["enc_version"], 1)
        self.assertTrue(self.raw(normal["id"])["object"].startswith("dt.enc.v1:1:"))
        fact = self.add_secret("old-marker")
        old_row = self.raw(fact["id"])
        updated = memory.edit_fact(self.conn, fact["id"], value="new-marker")
        new_row = self.raw(fact["id"])
        self.assertEqual(updated["object"], "new-marker")
        self.assertNotEqual(old_row["object"], new_row["object"])
        self.assertEqual(
            sensitivity.SensitiveKeyRing(self.conn, self.home).rotate("secret"), 2
        )
        rotated = memory.edit_fact(self.conn, fact["id"], confidence=0.9)
        row_v2 = self.raw(fact["id"])
        self.assertEqual(rotated["object"], "new-marker")
        self.assertEqual(row_v2["enc_version"], 2)
        self.assertTrue(row_v2["object"].startswith("dt.enc.v1:2:"))
        downgraded = memory.edit_fact(self.conn, fact["id"], sensitivity="normal")
        self.assertEqual(downgraded["object"], "new-marker")
        plain = self.raw(fact["id"])
        self.assertEqual(plain["enc_version"], 0)
        self.assertEqual(plain["object"], '"new-marker"')
        self.assertNotIn("dt.enc.v1:", plain["object"] + plain["metadata"])
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], "new-marker")


if __name__ == "__main__":
    unittest.main()

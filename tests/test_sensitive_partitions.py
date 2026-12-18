"""#75 slice 1: per-sensitivity key ring, unlock TTL, and v50 migration."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import crypto, migrations, sensitivity
from daythread.cli import main
from daythread.db import connect, init_db
from daythread.errors import DaythreadError, ValidationError


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class SensitiveKeyRingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_derive_separates_classes_and_versions(self):
        master = crypto.load_or_create_master_key(self.home)
        health_v1 = sensitivity.derive_sensitivity_key(master, "health", 1)
        secret_v1 = sensitivity.derive_sensitivity_key(master, "secret", 1)
        health_v2 = sensitivity.derive_sensitivity_key(master, "health", 2)
        self.assertEqual(len(health_v1), 32)
        self.assertEqual(health_v1, sensitivity.derive_sensitivity_key(master, "health", 1))
        self.assertNotEqual(health_v1, secret_v1)
        self.assertNotEqual(health_v1, health_v2)
        self.assertNotEqual(health_v1, master)

    def test_derive_rejects_unknown_class_and_bad_version(self):
        master = crypto.load_or_create_master_key(self.home)
        with self.assertRaises(ValidationError):
            sensitivity.derive_sensitivity_key(master, "normal", 1)
        with self.assertRaises(ValidationError):
            sensitivity.derive_sensitivity_key(master, "health", 0)
        with self.assertRaises(ValidationError):
            sensitivity.derive_sensitivity_key(b"short", "health", 1)

    def test_keyring_wraps_and_matches_derived_key(self):
        ring = sensitivity.SensitiveKeyRing(self.conn, self.home)
        version = ring.ensure_key("health")
        self.assertEqual(version, 1)
        self.assertEqual(ring.ensure_key("health"), 1)
        key = ring.key("health")
        master = crypto.load_or_create_master_key(self.home)
        self.assertEqual(key, sensitivity.derive_sensitivity_key(master, "health", 1))
        self.assertNotEqual(key, ring.key("secret"))
        row = self.conn.execute(
            "SELECT wrapped_key FROM sensitive_keys WHERE sensitivity = 'health' AND version = 1"
        ).fetchone()
        self.assertNotIn(key.hex(), row["wrapped_key"])
        self.assertNotIn(key.decode("latin-1"), row["wrapped_key"])

    def test_tampered_or_swapped_wrapped_key_fails_closed(self):
        ring = sensitivity.SensitiveKeyRing(self.conn, self.home)
        ring.ensure_key("health")
        ring.ensure_key("secret")
        secret_row = self.conn.execute(
            "SELECT wrapped_key FROM sensitive_keys WHERE sensitivity = 'secret' AND version = 1"
        ).fetchone()
        self.conn.execute(
            "UPDATE sensitive_keys SET wrapped_key = ? WHERE sensitivity = 'health' AND version = 1",
            (secret_row["wrapped_key"],),
        )
        self.conn.commit()
        with self.assertRaises(DaythreadError):
            ring.key("health")
        row = self.conn.execute(
            "SELECT wrapped_key FROM sensitive_keys WHERE sensitivity = 'health' AND version = 1"
        ).fetchone()
        tampered = row["wrapped_key"][:-2] + ("AA" if not row["wrapped_key"].endswith("AA") else "BB")
        self.conn.execute(
            "UPDATE sensitive_keys SET wrapped_key = ? WHERE sensitivity = 'health' AND version = 1",
            (tampered,),
        )
        self.conn.commit()
        with self.assertRaises(DaythreadError):
            ring.key("health")

    def test_rotation_creates_new_version_and_keeps_old(self):
        ring = sensitivity.SensitiveKeyRing(self.conn, self.home)
        old = ring.key("health")
        new_version = ring.rotate("health")
        self.assertEqual(new_version, 2)
        self.assertEqual(ring.active_version("health"), 2)
        self.assertNotEqual(ring.key("health"), old)
        self.assertEqual(ring.key("health", version=1), old)
        rows = {row["version"]: row for row in self.conn.execute(
            "SELECT version, retired_at FROM sensitive_keys WHERE sensitivity = 'health'"
        )}
        self.assertIsNotNone(rows[1]["retired_at"])
        self.assertIsNone(rows[2]["retired_at"])
        audit = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'memory.rotated'"
        ).fetchone()
        self.assertIsNotNone(audit)
        self.assertNotIn(old.hex(), audit["detail"])
        self.assertNotIn(ring.key("health").hex(), audit["detail"])

    def test_rotate_unknown_class_rejected(self):
        ring = sensitivity.SensitiveKeyRing(self.conn, self.home)
        with self.assertRaises(ValidationError):
            ring.rotate("pii")

    def test_missing_version_raises(self):
        ring = sensitivity.SensitiveKeyRing(self.conn, self.home)
        ring.ensure_key("health")
        with self.assertRaises(KeyError):
            ring.key("health", version=9)

    def test_unlock_ttl_expiry_zeroizes_and_audits(self):
        clock = FakeClock()
        registry = sensitivity.UnlockRegistry(self.conn, self.home, clock=clock)
        info = registry.unlock("health", 60)
        self.assertEqual(info["sensitivity"], "health")
        self.assertEqual(info["version"], 1)
        self.assertEqual(info["expires_in"], 60)
        self.assertTrue(registry.is_unlocked("health"))
        self.assertFalse(registry.is_unlocked("secret"))
        key = registry.key("health")
        buf = registry._sessions["health"]["key"]
        self.assertEqual(len(key), 32)
        self.assertNotIn(key.hex(), json.dumps(registry.status()))
        clock.advance(59)
        self.assertTrue(registry.is_unlocked("health"))
        clock.advance(1)
        self.assertFalse(registry.is_unlocked("health"))
        self.assertIsNone(registry.key("health"))
        self.assertEqual(bytes(buf), b"\x00" * 32)
        actions = [row["action"] for row in self.conn.execute(
            "SELECT action FROM sensitive_unlocks ORDER BY rowid"
        )]
        self.assertEqual(actions, ["unlocked", "expired"])
        audit_actions = [row["action"] for row in self.conn.execute(
            "SELECT action FROM audit WHERE action LIKE 'memory.%' ORDER BY seq"
        )]
        self.assertIn("memory.unlocked", audit_actions)
        self.assertIn("memory.locked", audit_actions)
        metrics = {
            row["name"]: row["value"]
            for row in self.conn.execute("SELECT name, value FROM metrics")
        }
        self.assertGreaterEqual(metrics.get("memory.unlock_events", 0), 1.0)
        self.assertIn("memory.sensitive_locked", metrics)
        # The lock event carries no key material.
        for row in self.conn.execute("SELECT detail FROM sensitive_unlocks"):
            self.assertNotIn(key.hex(), row["detail"])

    def test_explicit_lock_zeroizes_and_audits(self):
        registry = sensitivity.UnlockRegistry(self.conn, self.home, clock=FakeClock())
        registry.unlock("secret", 30)
        registry.unlock("health", 30)
        locked = registry.lock("secret")
        self.assertEqual(locked, ["secret"])
        self.assertFalse(registry.is_unlocked("secret"))
        self.assertTrue(registry.is_unlocked("health"))
        self.assertNotIn("secret", registry._sessions)
        self.assertEqual(bytes(registry._sessions["health"]["key"]) != b"\x00" * 32, True)
        self.assertEqual(registry.lock(), ["health"])
        row = self.conn.execute(
            "SELECT action, sensitivity FROM sensitive_unlocks WHERE action = 'locked' ORDER BY rowid"
        ).fetchone()
        self.assertEqual(row["sensitivity"], "secret")
        audit = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'memory.locked' AND detail LIKE '%secret%'"
        ).fetchone()
        self.assertIsNotNone(audit)

    def test_invalid_ttl_and_class_rejected(self):
        registry = sensitivity.UnlockRegistry(self.conn, self.home, clock=FakeClock())
        for bad in (0, -5, "15m", True):
            with self.assertRaises(ValidationError):
                registry.unlock("health", bad)
        with self.assertRaises(ValidationError):
            registry.unlock("normal", 60)
        self.assertEqual(registry.status(), [])

    def test_process_exit_zeroizes_without_db_writes(self):
        registry = sensitivity.UnlockRegistry(self.conn, self.home, clock=FakeClock())
        registry.unlock("health", 60)
        self.conn.close()
        registry.zeroize_on_exit()
        self.assertFalse(registry.is_unlocked("health"))
        self.assertEqual(registry._sessions, {})
        self.conn = connect(self.home / "db.sqlite")
        self.assertEqual(registry.status(), [])

    def test_crypto_requires_keyring_row_not_plaintext_key(self):
        registry = sensitivity.UnlockRegistry(self.conn, self.home, clock=FakeClock())
        registry.unlock("health", 60)
        key = registry.key("health")
        dump = "\n".join(self.conn.iterdump())
        self.assertNotIn(key.hex(), dump)
        self.assertNotIn(key.decode("latin-1"), dump)


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class SensitivityMigrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_v50_tables_and_default_enc_version(self):
        conn = connect(self.home / "v48.sqlite")
        v48 = tuple(item for item in migrations.MIGRATIONS if item.version <= 48)
        migrations.migrate(conn, 48, migrations=v48)
        conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object, confidence,"
            " provenance, created_by, updated_at, sensitivity, tags, metadata)"
            " VALUES('f1', 'person', 'maya', 'lab', 'plain-secret-value', 1.0, 'test', 'test',"
            " '2026-12-16T00:00:00Z', 'health', '[]', '{}')"
        )
        conn.commit()
        self.assertEqual(migrations.migrate(conn, migrations.LATEST_VERSION), 57)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(facts)")}
        self.assertIn("enc_version", columns)
        row = conn.execute("SELECT object, enc_version FROM facts WHERE id = 'f1'").fetchone()
        self.assertEqual(row["object"], "plain-secret-value")
        self.assertEqual(row["enc_version"], 0)
        tables = {r["name"] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )}
        self.assertIn("sensitive_keys", tables)
        self.assertIn("sensitive_unlocks", tables)
        # Re-applying leaves the explicit plaintext row and version untouched.
        self.assertEqual(migrations.migrate(conn), 57)
        row = conn.execute("SELECT object, enc_version FROM facts WHERE id = 'f1'").fetchone()
        self.assertEqual(row["object"], "plain-secret-value")
        self.assertEqual(row["enc_version"], 0)
        conn.close()

    def test_v50_rejects_unknown_sensitivity_in_db(self):
        conn = connect(self.home / "db.sqlite")
        init_db(conn)
        with self.assertRaises(Exception):
            conn.execute(
                "INSERT INTO sensitive_keys(sensitivity, version, wrapped_key, created_at)"
                " VALUES('normal', 1, 'x', '2026-12-16T00:00:00Z')"
            )
        conn.close()


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class SensitivityCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--home", str(self.home), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_key_status_and_rotate(self):
        code, out, err = self.cli("memory", "key", "rotate", "--sensitivity", "health")
        self.assertEqual(code, 0, err)
        self.assertIn("v1", out)
        self.assertNotIn("wrapped", out.lower())
        code, out, err = self.cli("--json", "memory", "key", "status")
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["sensitivities"]["health"]["active_version"], 1)
        self.assertNotIn("wrapped_key", out)
        self.assertNotIn("key", payload["sensitivities"]["health"]["versions"][0])
        code, out, err = self.cli("memory", "key", "rotate", "--sensitivity", "health")
        self.assertEqual(code, 0, err)
        self.assertIn("v2", out)
        code, out, err = self.cli("--json", "memory", "key", "status")
        payload = json.loads(out)
        self.assertEqual(payload["sensitivities"]["health"]["active_version"], 2)
        self.assertEqual(len(payload["sensitivities"]["health"]["versions"]), 2)

    def test_key_rotate_rejects_unknown_class(self):
        code, out, err = self.cli("memory", "key", "rotate", "--sensitivity", "normal")
        self.assertEqual(code, 2)
        self.assertIn("normal", err)

    def test_key_status_empty(self):
        code, out, err = self.cli("--json", "memory", "key", "status")
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["sensitivities"], {})


if __name__ == "__main__":
    unittest.main()

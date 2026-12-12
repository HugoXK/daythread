"""Device identity: key material and the trust store (#320).

The private seed is the one sensitive value this slice creates: these tests
assert it never leaves the encrypted vault for the database file, stdout,
stderr or the audit detail.  Red before the slice: there is no
``daythread.identity``, no ``crypto.generate_ed25519_keypair`` and no
``devices`` table on a v43 store.
"""

import base64
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import crypto, db, identity, migrations, sync
from daythread.cli import main
from daythread.crypto import SecretVault
from daythread.errors import DaythreadError

DEVICE_FIELDS = {
    "device_id",
    "name",
    "platform",
    "status",
    "key_version",
    "key_storage",
    "fingerprint",
    "paired_at",
    "last_seen",
    "revoked_at",
}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class MigrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = db.connect(self.home / "daythread.db")
        db.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_v44_adds_the_devices_table_and_a_second_migrate_is_a_no_op(self):
        versions = [item.version for item in migrations.MIGRATIONS]
        self.assertIn(44, versions)
        self.assertEqual(migrations.current_version(self.conn), migrations.LATEST_VERSION)
        columns = {
            row[1] for row in self.conn.execute("PRAGMA table_info(devices)")
        }
        self.assertEqual(
            columns,
            {
                "device_id",
                "name",
                "platform",
                "public_key",
                "fingerprint",
                "status",
                "key_version",
                "key_storage",
                "paired_at",
                "last_seen",
                "revoked_at",
                "created_at",
            },
        )
        before = self.conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        after = self.conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]
        self.assertEqual(before, after)


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class IdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = db.connect(self.home / "daythread.db")
        db.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def _count(self, sql, params=()):
        return self.conn.execute(sql, params).fetchone()[0]

    def _audits(self, action):
        return [
            json.loads(row[0])
            for row in self.conn.execute(
                "SELECT detail FROM audit WHERE action = ? ORDER BY seq", (action,)
            )
        ]

    def _secret_name(self, device_id):
        return "device:{}:private".format(device_id)

    def _seed(self, device_id):
        return base64.b64decode(SecretVault(self.conn, self.home).get(self._secret_name(device_id)))

    def _row(self, device_id):
        return self.conn.execute(
            "SELECT * FROM devices WHERE device_id = ?", (device_id,)
        ).fetchone()

    # -- key material ----------------------------------------------------
    def test_generate_ed25519_keypair_is_raw_32_byte_material(self):
        seed, public_key = crypto.generate_ed25519_keypair()
        self.assertIsInstance(seed, bytes)
        self.assertIsInstance(public_key, bytes)
        self.assertEqual(len(seed), 32)
        self.assertEqual(len(public_key), 32)
        self.assertEqual(crypto.public_key_from_seed(seed), public_key)

    def test_init_creates_pending_row_and_vault_secret(self):
        device = identity.init_identity(
            self.conn, self.home, name="laptop", platform="linux"
        )
        self.assertEqual(device["device_id"], sync.device_id(self.conn))
        row = self._row(device["device_id"])
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["key_version"], 1)
        self.assertEqual(row["key_storage"], "vault")
        self.assertEqual(row["platform"], "linux")
        self.assertIsNone(row["paired_at"])
        self.assertIsNone(row["revoked_at"])
        public_key = base64.b64decode(row["public_key"])
        self.assertEqual(len(public_key), 32)
        self.assertEqual(
            row["fingerprint"], hashlib.sha256(public_key).hexdigest()[:16]
        )
        self.assertEqual(len(row["fingerprint"]), 16)
        seed = self._seed(device["device_id"])
        self.assertEqual(len(seed), 32)
        self.assertEqual(crypto.public_key_from_seed(seed), public_key)
        # The seed is nowhere in the row itself.
        self.assertNotIn(base64.b64encode(seed).decode("ascii"), dict(row).values())
        audits = self._audits("device.identity_created")
        self.assertEqual(len(audits), 1)
        self.assertEqual(
            audits[0],
            {
                "device_id": device["device_id"],
                "fingerprint": row["fingerprint"],
                "key_version": 1,
            },
        )

    def test_init_is_idempotent_and_does_not_rotate(self):
        first = identity.init_identity(self.conn, self.home, name="laptop")
        row = self._row(first["device_id"])
        seed = self._seed(first["device_id"])

        second = identity.init_identity(
            self.conn, self.home, name="a-different-name", platform="windows"
        )

        self.assertEqual(second["device_id"], first["device_id"])
        self.assertEqual(second["name"], "laptop")
        self.assertEqual(second["fingerprint"], first["fingerprint"])
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 1)
        self.assertEqual(self._row(first["device_id"])["public_key"], row["public_key"])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM secrets WHERE name = ?",
                (self._secret_name(first["device_id"]),),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(self._seed(first["device_id"]), seed)
        self.assertEqual(len(self._audits("device.identity_created")), 1)

    def test_missing_crypto_extra_fails_closed_without_side_effects(self):
        with mock.patch.object(crypto, "HAVE_CRYPTO", False):
            with self.assertRaises(crypto.CryptoUnavailable) as caught:
                identity.init_identity(self.conn, self.home, name="laptop")
            code, _, err = run_cli(
                ["--home", str(self.home), "device", "init", "--name", "laptop"]
            )
        self.assertEqual(caught.exception.code, "crypto_unavailable")
        self.assertIn("daythread[crypto]", str(caught.exception))
        self.assertEqual(code, 2)
        self.assertIn("crypto_unavailable", err)
        self.assertIn("daythread[crypto]", err)
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 0)
        self.assertEqual(self._count("SELECT COUNT(*) FROM secrets"), 0)
        self.assertFalse((self.home / "master.key").exists())

    def test_private_key_never_in_db_stdout_or_audit(self):
        code, out, err = run_cli(
            ["--home", str(self.home), "device", "init", "--name", "laptop"]
        )
        self.assertEqual(code, 0, err)
        device_id = self.conn.execute("SELECT device_id FROM devices").fetchone()[0]
        seed = self._seed(device_id)
        encoded = base64.b64encode(seed).decode("ascii")

        for argv in (
            ["--home", str(self.home), "device", "list"],
            ["--home", str(self.home), "device", "list", "--json"],
            ["--home", str(self.home), "device", "show", device_id],
            ["--home", str(self.home), "device", "show", device_id, "--json"],
        ):
            code, printed, problems = run_cli(argv)
            self.assertEqual(code, 0, problems)
            self.assertNotIn(encoded, printed + problems)
            self.assertNotIn(repr(seed), printed + problems)

        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.conn.commit()
        on_disk = b"".join(
            path.read_bytes() for path in self.home.iterdir() if path.is_file()
        )
        self.assertNotIn(seed, on_disk)
        self.assertNotIn(encoded.encode("ascii"), on_disk)
        details = "".join(
            row[0] or "" for row in self.conn.execute("SELECT detail FROM audit")
        )
        self.assertNotIn(encoded, details)

    # -- trust transitions ----------------------------------------------
    def test_transitions_only_pending_to_trusted_and_trusted_to_revoked(self):
        device = identity.init_identity(self.conn, self.home, name="laptop")
        trusted = identity.trust_device(self.conn, device["device_id"])
        self.assertEqual(trusted["status"], "trusted")
        self.assertIsNotNone(trusted["paired_at"])
        before = dict(self._row(device["device_id"]))
        with self.assertRaises(DaythreadError):
            identity.trust_device(self.conn, device["device_id"])
        self.assertEqual(dict(self._row(device["device_id"])), before)

        revoked = identity.revoke_device(self.conn, device["device_id"])
        self.assertEqual(revoked["status"], "revoked")
        self.assertIsNotNone(revoked["revoked_at"])
        before = dict(self._row(device["device_id"]))
        with self.assertRaises(DaythreadError):
            identity.trust_device(self.conn, device["device_id"])
        with self.assertRaises(DaythreadError):
            identity.revoke_device(self.conn, device["device_id"])
        self.assertEqual(dict(self._row(device["device_id"])), before)

        with self.assertRaises(DaythreadError):
            identity.trust_device(self.conn, "no-such-device")
        with self.assertRaises(DaythreadError):
            identity.revoke_device(self.conn, "no-such-device")
        with self.assertRaises(DaythreadError):
            identity.forget_device(self.conn, self.home, "no-such-device")
        self.assertEqual(len(self._audits("device.trusted")), 1)
        self.assertEqual(len(self._audits("device.revoked")), 1)
        self.assertEqual(self._audits("device.forgotten"), [])

    def test_name_platform_and_duplicate_validation(self):
        for bad_name in ("", "x" * 65, "line\nbreak", "nul\x00byte", "  laptop  "):
            if bad_name == "  laptop  ":
                # Surrounding whitespace is trimmed, never stored verbatim.
                device = identity.create_device(
                    self.conn, self.home, name=bad_name, device_id="trimmed"
                )
                self.assertEqual(device["name"], "laptop")
                continue
            with self.assertRaises(DaythreadError):
                identity.create_device(self.conn, self.home, name=bad_name)
        with self.assertRaises(DaythreadError):
            identity.create_device(
                self.conn, self.home, name="ok", platform="solaris"
            )
        first = identity.create_device(self.conn, self.home, name="laptop")
        with self.assertRaises(DaythreadError):
            identity.create_device(
                self.conn, self.home, name="clone", device_id=first["device_id"]
            )
        seed = self._seed(first["device_id"])
        with self.assertRaises(DaythreadError):
            identity.create_device(
                self.conn, self.home, name="clone", device_id="other", seed=seed
            )
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 2)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM secrets WHERE name LIKE 'device:%'"
            ).fetchone()[0],
            2,
        )

    # -- teardown --------------------------------------------------------
    def test_forget_removes_vault_entry_then_row(self):
        device = identity.init_identity(self.conn, self.home, name="laptop")
        identity.forget_device(self.conn, self.home, device["device_id"])
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 0)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM secrets WHERE name = ?",
                (self._secret_name(device["device_id"]),),
            ).fetchone()[0],
            0,
        )
        with self.assertRaises(KeyError):
            SecretVault(self.conn, self.home).get(self._secret_name(device["device_id"]))
        self.assertEqual(len(self._audits("device.forgotten")), 1)
        with self.assertRaises(DaythreadError):
            identity.get_device(self.conn, device["device_id"])

    def test_forget_vault_failure_leaves_row_and_no_audit(self):
        device = identity.init_identity(self.conn, self.home, name="laptop")
        before = dict(self._row(device["device_id"]))
        with mock.patch.object(
            SecretVault, "delete", side_effect=crypto.CryptoUnavailable("vault is locked")
        ):
            with self.assertRaises(crypto.CryptoUnavailable):
                identity.forget_device(self.conn, self.home, device["device_id"])
        self.assertEqual(dict(self._row(device["device_id"])), before)
        self.assertEqual(self._audits("device.forgotten"), [])
        self.assertIsNotNone(self._seed(device["device_id"]))

    def test_a_row_without_its_vault_secret_is_refused_and_never_regenerated(self):
        device = identity.init_identity(self.conn, self.home, name="laptop")
        public_key = self._row(device["device_id"])["public_key"]
        SecretVault(self.conn, self.home).delete(self._secret_name(device["device_id"]))
        with self.assertRaises(DaythreadError) as caught:
            identity.get_device(self.conn, device["device_id"])
        self.assertIn(device["device_id"], str(caught.exception))
        self.assertEqual(self._row(device["device_id"])["public_key"], public_key)
        code, _, err = run_cli(
            ["--home", str(self.home), "device", "show", device["device_id"]]
        )
        self.assertEqual(code, 2)
        self.assertIn(device["device_id"], err)
        # `forget` is the only repair, and it audits once.
        identity.forget_device(self.conn, self.home, device["device_id"])
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 0)
        self.assertEqual(len(self._audits("device.forgotten")), 1)

    def test_a_row_without_its_vault_secret_is_refused_by_init_too(self):
        device = identity.init_identity(self.conn, self.home, name="laptop")
        public_key = self._row(device["device_id"])["public_key"]
        SecretVault(self.conn, self.home).delete(self._secret_name(device["device_id"]))
        with self.assertRaises(DaythreadError) as caught:
            identity.init_identity(self.conn, self.home, name="laptop")
        self.assertIn(device["device_id"], str(caught.exception))
        self.assertIn("forget", str(caught.exception))
        # The refusal is a read: the row is byte-identical and no second row
        # or audit entry was written.
        self.assertEqual(self._row(device["device_id"])["public_key"], public_key)
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 1)
        self.assertEqual(len(self._audits("device.identity_created")), 1)
        code, _, err = run_cli(
            ["--home", str(self.home), "device", "init", "--name", "laptop"]
        )
        self.assertEqual(code, 2)
        self.assertIn(device["device_id"], err)
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 1)
        # `forget` is still the repair for the row init just refused.
        identity.forget_device(self.conn, self.home, device["device_id"])
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 0)

    def test_a_failed_row_insert_leaves_no_orphan_secret(self):
        self.conn.execute(
            "CREATE TRIGGER refuse_device_row BEFORE INSERT ON devices "
            "BEGIN SELECT RAISE(ABORT, 'boom'); END"
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            identity.create_device(
                self.conn, self.home, name="laptop", device_id="dev-orphan"
            )
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 0)
        self.assertEqual(
            self._count(
                "SELECT COUNT(*) FROM secrets WHERE name = ?",
                (self._secret_name("dev-orphan"),),
            ),
            0,
        )
        # The compensating delete is what makes that true; the create still
        # fails loudly rather than returning a half-written device.
        self.assertEqual(self._audits("device.identity_created"), [])

    def test_a_corrupt_public_key_is_refused_not_regenerated(self):
        device = identity.init_identity(self.conn, self.home, name="laptop")
        self.conn.execute(
            "UPDATE devices SET public_key = ? WHERE device_id = ?",
            ("not-base64", device["device_id"]),
        )
        self.conn.commit()
        with self.assertRaises(DaythreadError) as caught:
            identity.get_device(self.conn, device["device_id"])
        self.assertIn(device["device_id"], str(caught.exception))
        self.assertEqual(self._row(device["device_id"])["public_key"], "not-base64")

    # -- CLI and the regression this card must not cause -----------------
    def test_cli_device_commands_json_and_exit_codes(self):
        code, out, err = run_cli(
            ["--home", str(self.home), "device", "init", "--name", "laptop"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("pending", out)
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 1)
        device_id = self.conn.execute("SELECT device_id FROM devices").fetchone()[0]

        code, out, err = run_cli(["--home", str(self.home), "device", "list", "--json"])
        self.assertEqual(code, 0, err)
        listed = json.loads(out)
        self.assertIsInstance(listed, list)
        self.assertEqual(len(listed), 1)
        self.assertEqual(set(listed[0]), DEVICE_FIELDS)
        self.assertEqual(
            listed, sorted(listed, key=lambda item: item["device_id"])
        )
        code, again, _ = run_cli(["--home", str(self.home), "device", "list", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(out, again)

        code, out, err = run_cli(
            ["--home", str(self.home), "device", "show", device_id, "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["device_id"], device_id)

        code, out, err = run_cli(["--home", str(self.home), "device", "trust", device_id])
        self.assertEqual(code, 0, err)
        self.assertIn("trusted", out)
        code, out, err = run_cli(["--home", str(self.home), "device", "revoke", device_id])
        self.assertEqual(code, 0, err)
        self.assertIn("revoked", out)
        code, _, err = run_cli(["--home", str(self.home), "device", "forget", device_id])
        self.assertEqual(code, 0, err)
        self.assertEqual(self._count("SELECT COUNT(*) FROM devices"), 0)

        code, _, err = run_cli(
            ["--home", str(self.home), "device", "show", device_id]
        )
        self.assertEqual(code, 3)
        self.assertIn(device_id, err)
        self.assertNotIn("Traceback", err)
        code, _, err = run_cli(
            ["--home", str(self.home), "device", "show", "unknown-device"]
        )
        self.assertEqual(code, 3)
        self.assertIn("unknown-device", err)

    def test_sync_devices_listing_is_unchanged(self):
        identity.init_identity(self.conn, self.home, name="laptop")
        remote = [{"device": "peer", "ts": "2026-12-10T00:00:00Z"}]
        with mock.patch.object(sync, "list_remote", return_value=remote) as listed:
            code, out, err = run_cli(
                [
                    "--home", str(self.home),
                    "sync", "devices", "--relay", "https://relay.test",
                    "--token", "test-token",
                ]
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(listed.call_count, 1)
        self.assertIn("peer", out)
        self.assertEqual(json.loads(out), remote)


if __name__ == "__main__":
    unittest.main()

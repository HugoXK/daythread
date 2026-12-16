"""Device identity, the trust store, and pairing (#320, #79 slice B).

The private seed is the one sensitive value these slices create: these tests
assert it never leaves the encrypted vault for the database file, stdout,
stderr or the audit detail.  Pairing adds the self-signed request code, the
approving token, and v46's ``device_pairings`` rows that store only the code
hash.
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


def pickle_urlsafe_decode(value):
    """Decode a test token payload without importing the production helper."""
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

DEVICE_FIELDS = {
    "device_id",
    "name",
    "platform",
    "status",
    "key_version",
    "key_storage",
    "public_key",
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

    def test_v44_and_v46_add_the_identity_and_pairing_tables(self):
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
        pairing_columns = {
            row[1] for row in self.conn.execute("PRAGMA table_info(device_pairings)")
        }
        self.assertEqual(
            pairing_columns,
            {
                "id",
                "code_hash",
                "initiator_key",
                "expires_at",
                "status",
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


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class PairingTest(unittest.TestCase):
    """The pairing ceremony: two local homes, copied code and token (#79)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.a_home = self.root / "approver"
        self.b_home = self.root / "new"
        self.a_home.mkdir()
        self.b_home.mkdir()
        self.a = self._init(self.a_home, "approver", "linux")
        self.b = self._init(self.b_home, "new", "darwin")

    def tearDown(self):
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def _init(self, home, name, platform):
        code, out, err = run_cli(
            ["--json", "--home", str(home), "device", "init", "--name", name,
             "--platform", platform]
        )
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def _trust(self, home, device_id):
        code, out, err = run_cli(
            ["--home", str(home), "device", "trust", device_id]
        )
        self.assertEqual(code, 0, err)

    def _request(self, home):
        code, out, err = run_cli(
            ["--home", str(home), "device", "pair", "request", "--json"]
        )
        return code, out, err

    def _approve(self, home, code_value):
        code, out, err = run_cli(
            ["--home", str(home), "device", "pair", "approve", code_value, "--json"]
        )
        return code, out, err

    def _accept(self, home, token):
        code, out, err = run_cli(
            ["--home", str(home), "device", "pair", "accept", token, "--json"]
        )
        return code, out, err

    def _list(self, home):
        code, out, err = run_cli(
            ["--home", str(home), "device", "list", "--json"]
        )
        self.assertEqual(code, 0, err)
        return {row["device_id"]: row for row in json.loads(out)}

    def _conn(self, home):
        return db.connect(home / "daythread.db")

    def _set_seed(self, home, device_id):
        conn = self._conn(home)
        try:
            seed, _public = crypto.generate_ed25519_keypair()
            SecretVault(conn, home).set(
                identity.secret_name(device_id), base64.b64encode(seed).decode("ascii")
            )
        finally:
            conn.close()

    def _delete_seed(self, home, device_id):
        conn = self._conn(home)
        try:
            SecretVault(conn, home).delete(identity.secret_name(device_id))
        finally:
            conn.close()

    def _request_code(self, home):
        code, out, err = self._request(home)
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertIn("code", payload)
        self.assertIn("expires_at", payload)
        return payload

    def _approve_token(self, home, code_value):
        code, out, err = self._approve(home, code_value)
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertIn("token", payload)
        return payload

    def _insert_revoked_row(self, home, source_home, device_id):
        source = self._conn(source_home)
        target = self._conn(home)
        try:
            row = source.execute(
                "SELECT * FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
            target.execute(
                """
                INSERT INTO devices(
                    device_id, name, platform, public_key, fingerprint, status,
                    key_version, key_storage, paired_at, last_seen, revoked_at,
                    created_at
                ) VALUES(?, ?, ?, ?, ?, 'revoked', ?, ?, NULL, NULL, ?, ?)
                """,
                (
                    row["device_id"], row["name"], row["platform"],
                    row["public_key"], row["fingerprint"], row["key_version"],
                    row["key_storage"], db.utc_now(), row["created_at"],
                ),
            )
            target.commit()
        finally:
            source.close()
            target.close()

    def _audit_details(self, home, action):
        conn = self._conn(home)
        try:
            return [
                json.loads(row[0])
                for row in conn.execute(
                    "SELECT detail FROM audit WHERE action = ? ORDER BY seq", (action,)
                )
            ]
        finally:
            conn.close()

    def _pairings(self, home):
        conn = self._conn(home)
        try:
            return [
                dict(row) for row in conn.execute(
                    "SELECT id, code_hash, initiator_key, expires_at, status, created_at "
                    "FROM device_pairings ORDER BY id"
                )
            ]
        finally:
            conn.close()

    def _rewrite_token(self, token, mutate):
        prefix, payload_b64, signature_b64 = token.split(".")
        raw = pickle_urlsafe_decode(payload_b64)
        payload = json.loads(raw)
        mutate(payload)
        return "{}.{}.{}".format(
            prefix,
            base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode()).decode().rstrip("="),
            signature_b64,
        )

    # -- AC1 -------------------------------------------------------------
    def test_pairing_end_to_end_trusts_both_sides(self):
        self._trust(self.a_home, self.a["device_id"])
        request = self._request_code(self.b_home)
        approved = self._approve_token(self.a_home, request["code"])
        self.assertTrue(approved["token"].startswith("dtpair-token-v1."))
        code, out, err = self._accept(self.b_home, approved["token"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "trusted")

        a_rows = self._list(self.a_home)
        b_rows = self._list(self.b_home)
        self.assertEqual(a_rows[self.b["device_id"]]["status"], "trusted")
        self.assertEqual(
            a_rows[self.b["device_id"]]["fingerprint"], self.b["fingerprint"]
        )
        self.assertEqual(b_rows[self.a["device_id"]]["status"], "trusted")
        self.assertEqual(
            b_rows[self.a["device_id"]]["fingerprint"], self.a["fingerprint"]
        )
        self.assertEqual(b_rows[self.b["device_id"]]["status"], "trusted")

    def test_accept_rejects_a_corrupt_signature_or_swapped_key(self):
        self._trust(self.a_home, self.a["device_id"])
        request = self._request_code(self.b_home)
        token = self._approve_token(self.a_home, request["code"])["token"]

        corrupt = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
        code, _out, _err = self._accept(self.b_home, corrupt)
        self.assertNotEqual(code, 0)
        self.assertNotIn(self.a["device_id"], self._list(self.b_home))

        _seed, other_public = crypto.generate_ed25519_keypair()
        swapped = self._rewrite_token(
            token,
            lambda payload: payload["new_device"].__setitem__(
                "public_key", base64.b64encode(other_public).decode("ascii")
            ),
        )
        code, _out, _err = self._accept(self.b_home, swapped)
        self.assertNotEqual(code, 0)
        self.assertNotIn(self.a["device_id"], self._list(self.b_home))

        code, _out, err = self._accept(self.b_home, token)
        self.assertEqual(code, 0, err)

    # -- AC2 -------------------------------------------------------------
    def test_code_is_hashed_single_use_and_expired(self):
        self._trust(self.a_home, self.a["device_id"])
        request = self._request_code(self.b_home)
        rows = self._pairings(self.b_home)
        self.assertEqual(len(rows), 1)
        self.assertNotIn(request["code"], json.dumps(rows))
        self.assertEqual(
            rows[0]["code_hash"], hashlib.sha256(request["code"].encode()).hexdigest()
        )
        self._approve_token(self.a_home, request["code"])

        before = self._list(self.a_home)
        code, _out, err = self._approve(self.a_home, request["code"])
        self.assertNotEqual(code, 0)
        self.assertIn("already been used", err)
        self.assertEqual(self._list(self.a_home), before)
        self.assertNotIn(request["code"], json.dumps(self._pairings(self.a_home)))

        with mock.patch.object(identity, "PAIRING_TTL_SECONDS", -1):
            expired = self._request_code(self.b_home)
        before_expired = self._list(self.a_home)
        code, _out, err = self._approve(self.a_home, expired["code"])
        self.assertNotEqual(code, 0)
        self.assertIn("expired", err)
        self.assertEqual(self._list(self.a_home), before_expired)

    # -- AC3 -------------------------------------------------------------
    def test_only_a_trusted_approver_and_no_revoked_new_device(self):
        request = self._request_code(self.b_home)
        code, _out, err = self._approve(self.a_home, request["code"])
        self.assertNotEqual(code, 0)
        self.assertIn("pending", err)
        self.assertNotIn(self.b["device_id"], self._list(self.a_home))

        self._trust(self.a_home, self.a["device_id"])
        code, _out, _err = run_cli(
            ["--home", str(self.a_home), "device", "revoke", self.a["device_id"]]
        )
        self.assertEqual(code, 0)
        code, _out, err = self._approve(self.a_home, request["code"])
        self.assertNotEqual(code, 0)
        self.assertIn("revoked", err)
        self.assertNotIn(self.b["device_id"], self._list(self.a_home))

        a2_home = self.root / "approver2"
        a2_home.mkdir()
        a2 = self._init(a2_home, "approver2", "linux")
        self._trust(a2_home, a2["device_id"])
        self._insert_revoked_row(a2_home, self.b_home, self.b["device_id"])
        code, _out, err = self._approve(a2_home, request["code"])
        self.assertNotEqual(code, 0)
        self.assertIn("revoked", err)
        self.assertEqual(
            self._list(a2_home)[self.b["device_id"]]["status"], "revoked"
        )

    def test_a_code_for_an_already_trusted_new_device_is_refused(self):
        self._trust(self.a_home, self.a["device_id"])
        first = self._request_code(self.b_home)
        second = self._request_code(self.b_home)
        approved = self._approve_token(self.a_home, first["code"])
        code, _out, err = self._accept(self.b_home, approved["token"])
        self.assertEqual(code, 0, err)
        before = self._list(self.a_home)

        code, _out, err = self._approve(self.a_home, second["code"])
        self.assertNotEqual(code, 0)
        self.assertIn("already trusted", err)
        self.assertEqual(self._list(self.a_home), before)
        self.assertEqual(
            [row["id"] for row in self._pairings(self.a_home)],
            [first["request_id"]],
        )

    # -- AC4 -------------------------------------------------------------
    def test_interrupted_approve_leaves_no_partial_trust_and_retry_works(self):
        self._trust(self.a_home, self.a["device_id"])
        request = self._request_code(self.b_home)
        with mock.patch.object(
            identity, "_write_pairing_trust", side_effect=RuntimeError("injected crash")
        ):
            code, _out, _err = self._approve(self.a_home, request["code"])
        self.assertNotEqual(code, 0)
        self.assertNotIn(self.b["device_id"], self._list(self.a_home))
        self.assertEqual(self._pairings(self.a_home), [])

        retry = self._request_code(self.b_home)
        approved = self._approve_token(self.a_home, retry["code"])
        code, _out, err = self._accept(self.b_home, approved["token"])
        self.assertEqual(code, 0, err)
        self.assertEqual(
            self._list(self.a_home)[self.b["device_id"]]["status"], "trusted"
        )

    def test_missing_or_misbound_seed_refuses_without_writing_trust(self):
        self._trust(self.a_home, self.a["device_id"])
        request = self._request_code(self.b_home)
        self._delete_seed(self.a_home, self.a["device_id"])
        code, _out, err = self._approve(self.a_home, request["code"])
        self.assertNotEqual(code, 0)
        self.assertNotIn(self.b["device_id"], self._list(self.a_home))

        self._set_seed(self.a_home, self.a["device_id"])
        code, _out, err = self._approve(self.a_home, request["code"])
        self.assertNotEqual(code, 0)
        self.assertIn("does not match", err)
        self.assertNotIn(self.b["device_id"], self._list(self.a_home))

        # A fresh pair, then misbind the new device's seed before accept.
        a2_home = self.root / "approver2"
        b2_home = self.root / "new2"
        a2_home.mkdir()
        b2_home.mkdir()
        a2 = self._init(a2_home, "approver2", "linux")
        b2 = self._init(b2_home, "new2", "linux")
        self._trust(a2_home, a2["device_id"])
        request2 = self._request_code(b2_home)
        token = self._approve_token(a2_home, request2["code"])["token"]
        self._set_seed(b2_home, b2["device_id"])
        code, _out, err = self._accept(b2_home, token)
        self.assertNotEqual(code, 0)
        self.assertIn("does not match", err)
        self.assertNotIn(a2["device_id"], self._list(b2_home))

    # -- AC5 -------------------------------------------------------------
    def test_audit_exists_and_no_secret_is_leaked(self):
        self._trust(self.a_home, self.a["device_id"])
        code, request_out, request_err = self._request(self.b_home)
        self.assertEqual(code, 0, request_err)
        request = json.loads(request_out)
        code, approve_out, approve_err = self._approve(
            self.a_home, request["code"]
        )
        self.assertEqual(code, 0, approve_err)
        approved = json.loads(approve_out)
        code, accept_out, accept_err = self._accept(
            self.b_home, approved["token"]
        )
        self.assertEqual(code, 0, accept_err)

        approved_rows = self._audit_details(self.a_home, "device.pairing_approved")
        self.assertTrue(approved_rows)
        audit_text = json.dumps(approved_rows)
        self.assertNotIn(request["code"], audit_text)

        # The seed is in the vault, not any devices, pairings or audit row,
        # and no pairing command prints it.
        outputs = "".join((request_out, request_err, approve_out, approve_err,
                           accept_out, accept_err))
        for home, device in ((self.a_home, self.a), (self.b_home, self.b)):
            conn = self._conn(home)
            try:
                seed = base64.b64decode(
                    SecretVault(conn, home).get(
                        identity.secret_name(device["device_id"])
                    )
                )
                dump = json.dumps(
                    {
                        table: [dict(row) for row in conn.execute(
                            "SELECT * FROM {} ORDER BY 1".format(table)
                        )]
                        for table in ("devices", "device_pairings", "audit")
                    },
                    default=str,
                )
            finally:
                conn.close()
            for form in (
                base64.b64encode(seed).decode("ascii"),
                seed.hex(),
            ):
                self.assertNotIn(form, dump)
                self.assertNotIn(form, outputs)

        c_home = self.root / "new3"
        c_home.mkdir()
        c = self._init(c_home, "new3", "linux")
        pending_request = self._request_code(c_home)
        # A refusal is audited on the approving device with its reason.
        self._insert_revoked_row(self.a_home, c_home, c["device_id"])
        code, _out, _err = self._approve(self.a_home, pending_request["code"])
        self.assertNotEqual(code, 0)
        refused = self._audit_details(self.a_home, "device.pairing_refused")
        self.assertTrue(refused)
        self.assertEqual(refused[-1]["reason"], "new device is revoked")
        self.assertNotIn(pending_request["code"], json.dumps(refused))

    # -- helpers / crypto -------------------------------------------------
    def test_crypto_sign_and_verify_helpers(self):
        seed, public = crypto.generate_ed25519_keypair()
        message = b"pairing-bound-message"
        signature = crypto.sign(seed, message)
        self.assertEqual(len(signature), 64)
        self.assertTrue(crypto.verify(public, message, signature))
        self.assertFalse(crypto.verify(public, message + b"!", signature))
        other_seed, other_public = crypto.generate_ed25519_keypair()
        self.assertFalse(crypto.verify(other_public, message, signature))
        self.assertFalse(crypto.verify(other_public, message, b"short"))

    def test_pairing_fails_closed_when_crypto_is_unavailable(self):
        with mock.patch.object(crypto, "HAVE_CRYPTO", False):
            code, _out, err = self._request(self.b_home)
        self.assertNotEqual(code, 0)
        self.assertIn("crypto_unavailable", err)
        self.assertIn("daythread[crypto]", err)
        self.assertEqual(self._pairings(self.b_home), [])




if __name__ == "__main__":
    unittest.main()

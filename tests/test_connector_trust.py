"""Connector bundle signing, publisher trust registry and verify gate (#84 slice 1).

Everything here is offline: the signing key is a temporary 0600 seed file and
no test opens a socket. The tests pin the fail-closed paths as much as the
happy path: a tampered manifest or adapter, a replayed signature, a malformed
key, a revoked publisher, an unapproved unsigned bundle and a malformed seed
must all be refused.
"""

import hashlib
import io
import json
import os
import socket
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import cli, connector_trust, crypto, errors, migrations, obs
from daythread.db import connect, init_db

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "connectors" / "echo" / "connector.json"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class TrustBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.conn = connect(self.home / "daythread.db")
        self.addCleanup(self.conn.close)
        init_db(self.conn)
        self.seed, self.public = crypto.generate_ed25519_keypair()
        self.seed_path = self.root / "publisher.seed"
        self.seed_path.write_text(self.seed.hex() + "\n", encoding="ascii")
        os.chmod(self.seed_path, 0o600)
        self.public_hex = self.public.hex()
        self.fingerprint = connector_trust.fingerprint(self.public)

    def make_bundle(self, name="bundle", adapter=b"# adapter v1\n"):
        bundle = self.root / name
        bundle.mkdir()
        (bundle / "connector.json").write_text(
            json.dumps(json.loads(EXAMPLE.read_text(encoding="utf-8")), indent=2),
            encoding="utf-8",
        )
        if adapter is not None:
            (bundle / "adapter.py").write_bytes(adapter)
        return bundle

    def signed_bundle(self, name="bundle"):
        bundle = self.make_bundle(name)
        result = connector_trust.sign_bundle(bundle, self.seed_path)
        return bundle, result

    def audit_actions(self, action=None):
        rows = obs.audit_history(self.conn, limit=100, action=action)
        if action is None:
            rows = [row for row in rows if row["action"].startswith("connector.")]
        return rows


class PayloadTest(TrustBase):
    def test_payload_is_manifest_digest_then_sorted_file_lines(self):
        bundle = self.make_bundle()
        (bundle / "nested").mkdir()
        (bundle / "nested" / "z.txt").write_text("z", encoding="utf-8")
        info = connector_trust.bundle_payload(bundle)
        manifest_hash = info["manifest_hash"]
        adapter_hash = {
            "adapter.py": __import__("hashlib").sha256(b"# adapter v1\n").hexdigest(),
            "nested/z.txt": __import__("hashlib").sha256(b"z").hexdigest(),
        }
        expected = "manifest {}\n".format(manifest_hash) + "".join(
            "{}  {}\n".format(adapter_hash[rel], rel)
            for rel in ("adapter.py", "nested/z.txt")
        )
        self.assertEqual(info["payload"], expected.encode("utf-8"))
        self.assertEqual(
            [entry["path"] for entry in info["files"]],
            ["adapter.py", "nested/z.txt"],
        )

    def test_manifest_key_order_and_whitespace_do_not_change_payload(self):
        bundle = self.make_bundle()
        original = json.loads((bundle / "connector.json").read_text(encoding="utf-8"))
        info = connector_trust.bundle_payload(bundle)
        reordered = dict(reversed(list(original.items())))
        (bundle / "connector.json").write_text(
            json.dumps(reordered, indent=6) + "\n\n", encoding="utf-8"
        )
        again = connector_trust.bundle_payload(bundle)
        self.assertEqual(again["payload"], info["payload"])
        self.assertEqual(again["manifest_hash"], info["manifest_hash"])

    def test_signature_file_is_not_part_of_the_hashed_files(self):
        bundle, _ = self.signed_bundle()
        info = connector_trust.bundle_payload(bundle)
        self.assertEqual([entry["path"] for entry in info["files"]], ["adapter.py"])
        self.assertEqual(info["signature_rel"], "connector.sig")

    def test_symlink_and_special_file_are_refused(self):
        bundle = self.make_bundle()
        os.symlink(str(bundle / "adapter.py"), str(bundle / "link.py"))
        with self.assertRaises(errors.ValidationError) as caught:
            connector_trust.bundle_payload(bundle)
        self.assertIn("symlink", str(caught.exception))
        os.unlink(str(bundle / "link.py"))
        os.mkfifo(str(bundle / "pipe"))
        with self.assertRaises(errors.ValidationError) as caught:
            connector_trust.bundle_payload(bundle)
        self.assertIn("non-regular", str(caught.exception))

    def test_control_characters_in_file_names_cannot_inject_payload_lines(self):
        bundle = self.make_bundle(adapter=None)
        h2 = hashlib.sha256(b"unsigned adapter").hexdigest()
        forged = bundle / ("a\n{}  b".format(h2))
        forged.write_bytes(b"CA")
        with self.assertRaises(errors.ValidationError) as caught:
            connector_trust.bundle_payload(bundle)
        self.assertIn("control character", str(caught.exception))
        with self.assertRaises(errors.ValidationError) as caught:
            connector_trust.sign_bundle(bundle, self.seed_path)
        self.assertIn("control character", str(caught.exception))
        self.assertFalse((bundle / "connector.sig").exists())
        forged.unlink()
        for name in ("carriage\rreturn.py", "bell\x07.py", "delete\x7f.py"):
            victim = bundle / name
            victim.write_bytes(b"x")
            try:
                with self.subTest(name=repr(name)):
                    with self.assertRaises(errors.ValidationError) as caught:
                        connector_trust.bundle_payload(bundle)
                    self.assertIn("control character", str(caught.exception))
            finally:
                victim.unlink()

    @unittest.skipIf(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        "root bypasses directory modes",
    )
    def test_unreadable_subdirectory_is_refused_not_silently_skipped(self):
        bundle = self.make_bundle()
        hidden = bundle / "hidden"
        hidden.mkdir()
        (hidden / "evil.py").write_bytes(b"# unsigned adapter content\n")
        hidden.chmod(0o000)
        self.addCleanup(lambda: hidden.chmod(0o755))
        with self.assertRaises(errors.ValidationError) as caught:
            connector_trust.bundle_payload(bundle)
        self.assertIn("cannot be read", str(caught.exception))
        with self.assertRaises(errors.ValidationError):
            connector_trust.sign_bundle(bundle, self.seed_path)

    def test_symlinked_bundle_dir_is_refused(self):
        bundle = self.make_bundle()
        link = self.root / "linked"
        os.symlink(str(bundle), str(link))
        with self.assertRaises(errors.ValidationError):
            connector_trust.bundle_payload(link)

    def test_missing_bundle_is_not_found_and_missing_manifest_is_manifest_invalid(self):
        with self.assertRaises(errors.NotFoundError):
            connector_trust.bundle_payload(self.root / "absent")
        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaises(errors.NotFoundError):
            connector_trust.bundle_payload(empty)


class SigningTest(TrustBase):
    def test_sign_writes_hex_ed25519_document_and_never_the_seed(self):
        bundle, result = self.signed_bundle()
        document = json.loads((bundle / "connector.sig").read_text(encoding="utf-8"))
        self.assertEqual(
            sorted(document), ["format", "public_key", "publisher", "signature"]
        )
        self.assertEqual(document["format"], connector_trust.SIGNATURE_FORMAT)
        self.assertEqual(document["publisher"], self.fingerprint)
        self.assertEqual(document["public_key"], self.public_hex)
        self.assertEqual(len(document["signature"]), 128)
        self.assertEqual(result["publisher"], self.fingerprint)
        self.assertEqual(result["manifest_hash"], connector_trust.bundle_payload(bundle)["manifest_hash"])
        self.assertNotIn(self.seed.hex(), json.dumps(result))

    def test_custom_out_path_is_excluded_from_the_payload(self):
        bundle = self.make_bundle()
        out = bundle / "signature.custom"
        result = connector_trust.sign_bundle(bundle, self.seed_path, out)
        self.assertEqual(result["signature"], str(out))
        info = connector_trust.bundle_payload(bundle, sig_path=out)
        self.assertEqual([entry["path"] for entry in info["files"]], ["adapter.py"])
        self.assertIsNotNone(connector_trust.read_signature(out))

    def test_seed_file_wider_than_0600_is_refused_and_nothing_is_written(self):
        bundle = self.make_bundle()
        os.chmod(self.seed_path, 0o644)
        with self.assertRaises(errors.PolicyDeniedError) as caught:
            connector_trust.sign_bundle(bundle, self.seed_path)
        self.assertIn("0600", str(caught.exception))
        self.assertFalse((bundle / "connector.sig").exists())

    def test_symlinked_seed_and_malformed_seed_are_refused(self):
        link = self.root / "seed.link"
        os.symlink(str(self.seed_path), str(link))
        with self.assertRaises(errors.ValidationError):
            connector_trust.load_seed_file(link)
        bad = self.root / "bad.seed"
        bad.write_text("abcd\n", encoding="ascii")
        os.chmod(bad, 0o600)
        with self.assertRaises(errors.ValidationError):
            connector_trust.load_seed_file(bad)
        with self.assertRaises(errors.NotFoundError):
            connector_trust.load_seed_file(self.root / "missing.seed")

    def test_seed_file_is_never_printed_or_stored(self):
        bundle, _ = self.signed_bundle()
        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "sign", str(bundle), "--key", str(self.seed_path)]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.seed.hex(), out)
        self.assertNotIn(self.seed.hex(), err)
        sig_text = (bundle / "connector.sig").read_text(encoding="utf-8")
        self.assertNotIn(self.seed.hex(), sig_text)

    def test_signature_output_cannot_overwrite_manifest_or_seed(self):
        bundle = self.make_bundle()
        with self.assertRaises(errors.ValidationError) as caught:
            connector_trust.sign_bundle(
                bundle, self.seed_path, bundle / "connector.json"
            )
        self.assertIn("manifest", str(caught.exception))
        self.assertIn("example.echo", (bundle / "connector.json").read_text(encoding="utf-8"))
        with self.assertRaises(errors.ValidationError) as caught:
            connector_trust.sign_bundle(bundle, self.seed_path, self.seed_path)
        self.assertIn("seed", str(caught.exception))

    def test_cli_sign_touches_no_home_and_opens_no_socket(self):
        bundle = self.make_bundle()
        fresh_home = self.root / "never-created"
        real_socket = socket.socket

        def forbidden(*args, **kwargs):
            raise AssertionError("socket opened")

        with mock.patch.object(socket, "socket", forbidden):
            code, out, err = run_cli(
                [
                    "--home", str(fresh_home),
                    "connector", "sign", str(bundle),
                    "--key", str(self.seed_path),
                ]
            )
        self.assertEqual(code, 0, err)
        self.assertIn(self.fingerprint, out)
        self.assertFalse(fresh_home.exists())
        socket.socket = real_socket


class CryptoHelperTest(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32))
        self.message = b"manifest test\n"
        self.signature = crypto.sign_ed25519(self.seed, self.message)
        self.public = crypto.public_key_from_seed(self.seed)

    def test_round_trip_and_mismatch(self):
        self.assertEqual(len(self.signature), 64)
        self.assertTrue(crypto.verify_ed25519(self.public, self.message, self.signature))
        self.assertFalse(crypto.verify_ed25519(self.public, b"other", self.signature))
        other_public = crypto.public_key_from_seed(bytes(reversed(range(32))))
        self.assertFalse(
            crypto.verify_ed25519(other_public, self.message, self.signature)
        )

    def test_wrong_lengths_raise_validation_error(self):
        for seed in (b"", b"\x00" * 31, b"\x00" * 33, "0" * 64):
            with self.subTest(seed=repr(seed)[:20]):
                with self.assertRaises(errors.ValidationError):
                    crypto.sign_ed25519(seed, self.message)
        with self.assertRaises(errors.ValidationError):
            crypto.sign_ed25519(self.seed, "not bytes")
        for public in (b"", b"\x00" * 31, b"\x00" * 33):
            with self.assertRaises(errors.ValidationError):
                crypto.verify_ed25519(public, self.message, self.signature)
        for signature in (b"", b"\x00" * 63, b"\x00" * 65):
            with self.assertRaises(errors.ValidationError):
                crypto.verify_ed25519(self.public, self.message, signature)
        with self.assertRaises(errors.ValidationError):
            crypto.verify_ed25519(self.public, "not bytes", self.signature)

    def test_missing_crypto_extra_fails_closed(self):
        with mock.patch.object(crypto, "HAVE_CRYPTO", False):
            with self.assertRaises(errors.DaythreadError) as caught:
                crypto.sign_ed25519(self.seed, self.message)
            self.assertEqual(caught.exception.code, "crypto_unavailable")
            with self.assertRaises(errors.DaythreadError) as caught:
                crypto.verify_ed25519(self.public, self.message, self.signature)
            self.assertEqual(caught.exception.code, "crypto_unavailable")
        with mock.patch.object(
            crypto, "ensure_crypto", side_effect=crypto.CryptoUnavailable("no crypto")
        ):
            with self.assertRaises(errors.DaythreadError) as caught:
                crypto.sign_ed25519(self.seed, self.message)
            self.assertEqual(caught.exception.code, "crypto_unavailable")


class TrustRegistryTest(TrustBase):
    def test_add_list_revoke_round_trip_and_audit_rows(self):
        added = connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        self.assertEqual(added["fingerprint"], self.fingerprint)
        self.assertEqual(added["name"], "Acme")
        self.assertEqual(added["trust"], "trusted")
        self.assertIsNone(added["revoked_at"])
        self.assertEqual(
            [row["action"] for row in self.audit_actions()],
            ["connector.publisher_trusted"],
        )
        listed = connector_trust.list_publishers(self.conn)
        self.assertEqual(listed, [added])

        revoked = connector_trust.revoke_publisher(self.conn, self.fingerprint)
        self.assertEqual(revoked["trust"], "revoked")
        self.assertIsNotNone(revoked["revoked_at"])
        self.assertEqual(
            [row["action"] for row in self.audit_actions()],
            ["connector.publisher_revoked", "connector.publisher_trusted"],
        )
        # Revocation is one-way and idempotent: a second revoke keeps revoked_at
        # and appends no second audit row.
        again = connector_trust.revoke_publisher(self.conn, self.fingerprint)
        self.assertEqual(again["revoked_at"], revoked["revoked_at"])
        self.assertEqual(
            len([row for row in self.audit_actions(action="connector.publisher_revoked")]),
            1,
        )
        with self.assertRaises(errors.PolicyDeniedError) as caught:
            connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        self.assertIn(self.fingerprint, str(caught.exception))

    def test_fingerprint_is_stable_for_one_key_and_differs_for_another(self):
        other_seed, other_public = crypto.generate_ed25519_keypair()
        other_fp = connector_trust.fingerprint(other_public)
        self.assertEqual(
            connector_trust.parse_public_key_hex(self.public_hex.upper()),
            self.public,
        )
        self.assertNotEqual(self.fingerprint, other_fp)
        self.assertEqual(
            self.fingerprint, connector_trust.fingerprint(connector_trust.parse_public_key_hex(self.public_hex))
        )
        self.assertNotIn(other_seed.hex(), self.public_hex)

    def test_malformed_keys_names_and_unknown_fingerprints_are_refused(self):
        for key in ("", "ab" * 31, "ab" * 33, "zz" * 32, self.public_hex[:-1]):
            with self.subTest(key=key[:12]):
                with self.assertRaises(errors.ValidationError):
                    connector_trust.add_publisher(self.conn, "Acme", key)
        with self.assertRaises(errors.ValidationError):
            connector_trust.add_publisher(self.conn, " ", self.public_hex)
        with self.assertRaises(errors.ValidationError):
            connector_trust.add_publisher(self.conn, "x" * 200, self.public_hex)
        self.assertEqual(connector_trust.list_publishers(self.conn), [])
        with self.assertRaises(errors.ValidationError):
            connector_trust.revoke_publisher(self.conn, "not-a-fingerprint")
        with self.assertRaises(errors.NotFoundError):
            connector_trust.revoke_publisher(self.conn, "0" * 64)

    def test_cli_trust_round_trip_and_json_list(self):
        code, out, err = run_cli(
            [
                "--home", str(self.home), "connector", "trust", "add", "Acme",
                "--key", self.public_hex,
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn(self.fingerprint, out)
        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "trust", "list", "--json"]
        )
        self.assertEqual(code, 0, err)
        rows = json.loads(out)
        self.assertEqual(rows[0]["fingerprint"], self.fingerprint)
        self.assertEqual(rows[0]["trust"], "trusted")
        code, out, err = run_cli(
            [
                "--home", str(self.home), "connector", "trust", "revoke",
                self.fingerprint,
            ]
        )
        self.assertEqual(code, 0, err)
        code, out, err = run_cli(
            [
                "--home", str(self.home), "connector", "trust", "add", "Acme",
                "--key", self.public_hex,
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn(self.fingerprint, err)

    def test_v51_migration_tables_and_trust_states(self):
        self.assertEqual(migrations.LATEST_VERSION, 59)
        tables = {
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertTrue({"connector_publishers", "connector_signatures"} <= tables)
        # A bad trust state is refused by the CHECK constraint.
        with self.assertRaises(Exception):
            self.conn.execute(
                "INSERT INTO connector_publishers(fingerprint, name, trust, first_seen) "
                "VALUES('x', 'x', 'superuser', 'now')"
            )
        self.conn.rollback()


class VerifyGateTest(TrustBase):
    def test_valid_trusted_bundle_verifies_and_records_the_signature(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        result = connector_trust.verify_bundle(self.conn, bundle)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["publisher"]["fingerprint"], self.fingerprint)
        self.assertEqual(result["publisher"]["name"], "Acme")
        self.assertEqual(result["publisher"]["trust"], "trusted")
        row = self.conn.execute(
            "SELECT * FROM connector_signatures WHERE connector_id = ?",
            ("example.echo",),
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["adapter_hash"], result["adapter_hash"])
        self.assertEqual(row["publisher"], self.fingerprint)
        self.assertEqual(row["version"], "1.0.0")

    def test_unknown_publisher_requires_trust_or_tofu(self):
        bundle, _ = self.signed_bundle()
        with self.assertRaises(errors.PolicyDeniedError) as caught:
            connector_trust.verify_bundle(self.conn, bundle)
        self.assertIn(self.fingerprint, str(caught.exception))
        self.assertEqual(connector_trust.list_publishers(self.conn), [])

        result = connector_trust.verify_bundle(self.conn, bundle, trust_on_first_use=True)
        self.assertEqual(result["status"], "trust_on_first_use")
        self.assertEqual(result["publisher"]["trust"], "trusted")
        row = connector_trust.list_publishers(self.conn)[0]
        self.assertEqual(row["trust"], "trusted")
        self.assertEqual(row["name"], self.fingerprint)
        audit = self.audit_actions(action="connector.publisher_trusted")
        self.assertEqual(len(audit), 1)
        self.assertEqual(json.loads(audit[0]["detail"])["via"], "trust_on_first_use")

    def test_pending_publisher_needs_tofu_and_is_promoted(self):
        bundle, _ = self.signed_bundle()
        self.conn.execute(
            "INSERT INTO connector_publishers(fingerprint, name, trust, first_seen) "
            "VALUES(?, 'Pending', 'pending', '2026-12-16T00:00:00Z')",
            (self.fingerprint,),
        )
        self.conn.commit()
        with self.assertRaises(errors.PolicyDeniedError):
            connector_trust.verify_bundle(self.conn, bundle)
        result = connector_trust.verify_bundle(self.conn, bundle, trust_on_first_use=True)
        self.assertEqual(result["status"], "trust_on_first_use")
        self.assertEqual(connector_trust.list_publishers(self.conn)[0]["trust"], "trusted")

    def test_revoked_publisher_is_refused_naming_the_fingerprint(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        connector_trust.revoke_publisher(self.conn, self.fingerprint)
        for tofu in (False, True):
            with self.subTest(tofu=tofu):
                with self.assertRaises(errors.PolicyDeniedError) as caught:
                    connector_trust.verify_bundle(
                        self.conn, bundle, trust_on_first_use=tofu
                    )
                self.assertIn(self.fingerprint, str(caught.exception))
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM connector_signatures").fetchone()[0], 0
        )

    def test_tampered_manifest_adapter_or_replayed_signature_is_invalid(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)

        # A byte change in the manifest changes its canonical digest.
        original_manifest = (bundle / "connector.json").read_text(encoding="utf-8")
        tampered = json.loads(original_manifest)
        tampered["description"] += "!"
        (bundle / "connector.json").write_text(json.dumps(tampered), encoding="utf-8")
        with self.assertRaises(connector_trust.InvalidBundleSignature) as caught:
            connector_trust.verify_bundle(self.conn, bundle)
        self.assertEqual(caught.exception.code, "invalid_signature")
        (bundle / "connector.json").write_text(original_manifest, encoding="utf-8")

        # A byte change in an adapter file breaks the file hash.
        (bundle / "adapter.py").write_bytes(b"# adapter v2\n")
        with self.assertRaises(connector_trust.InvalidBundleSignature) as caught:
            connector_trust.verify_bundle(self.conn, bundle)
        self.assertEqual(caught.exception.code, "invalid_signature")
        (bundle / "adapter.py").write_bytes(b"# adapter v1\n")

        # Replaying the signature on a second bundle whose adapter differs fails.
        second = self.make_bundle("second", adapter=b"# other adapter\n")
        (second / "connector.sig").write_bytes((bundle / "connector.sig").read_bytes())
        with self.assertRaises(connector_trust.InvalidBundleSignature):
            connector_trust.verify_bundle(self.conn, second)

        # Restoring the original bytes verifies again.
        self.assertEqual(connector_trust.verify_bundle(self.conn, bundle)["status"], "verified")

    def test_malformed_and_missing_signature_are_invalid_signature(self):
        bundle = self.make_bundle()
        with self.assertRaises(connector_trust.InvalidBundleSignature) as caught:
            connector_trust.verify_bundle(self.conn, bundle)
        self.assertEqual(caught.exception.code, "invalid_signature")
        for text in ("not json", "[]", "{}", '{"format":"x"}'):
            (bundle / "connector.sig").write_text(text, encoding="utf-8")
            with self.subTest(text=text):
                with self.assertRaises(connector_trust.InvalidBundleSignature):
                    connector_trust.verify_bundle(self.conn, bundle)

    def test_fingerprint_mismatch_in_signature_file_is_refused(self):
        bundle, _ = self.signed_bundle()
        document = json.loads((bundle / "connector.sig").read_text(encoding="utf-8"))
        other_seed, other_public = crypto.generate_ed25519_keypair()
        document["public_key"] = other_public.hex()
        (bundle / "connector.sig").write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(connector_trust.InvalidBundleSignature) as caught:
            connector_trust.verify_bundle(self.conn, bundle)
        self.assertIn("fingerprint", str(caught.exception))
        self.assertNotIn(other_seed.hex(), str(caught.exception))

    def test_allow_unsigned_requires_bounded_reason_and_is_audited(self):
        bundle = self.make_bundle()
        for kwargs in (
            {"allow_unsigned": True},
            {"allow_unsigned": True, "reason": ""},
            {"allow_unsigned": True, "reason": "   "},
            {"allow_unsigned": True, "reason": "x" * 201},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(errors.ValidationError) as caught:
                    connector_trust.verify_bundle(self.conn, bundle, **kwargs)
                self.assertEqual(caught.exception.code, "validation_error")
        with self.assertRaises(connector_trust.InvalidBundleSignature):
            connector_trust.verify_bundle(self.conn, bundle)
        result = connector_trust.verify_bundle(
            self.conn, bundle, allow_unsigned=True, reason="  local dev bundle  "
        )
        self.assertEqual(result["status"], "allowed_unsigned")
        self.assertEqual(result["reason"], "local dev bundle")
        audit = self.audit_actions(action="connector.unsigned_allowed")
        self.assertEqual(len(audit), 1)
        self.assertEqual(json.loads(audit[0]["detail"])["reason"], "local dev bundle")
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM connector_signatures").fetchone()[0], 0
        )

    def test_crypto_unavailable_fails_closed_in_verify_and_inspect(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        with mock.patch.object(
            crypto, "ensure_crypto", side_effect=crypto.CryptoUnavailable("no crypto")
        ):
            with self.assertRaises(errors.DaythreadError) as caught:
                connector_trust.verify_bundle(self.conn, bundle)
            self.assertEqual(caught.exception.code, "crypto_unavailable")
            with self.assertRaises(errors.DaythreadError) as caught:
                connector_trust.inspect_bundle(self.conn, bundle)
            self.assertEqual(caught.exception.code, "crypto_unavailable")

    def test_cli_verify_gate_paths(self):
        bundle, _ = self.signed_bundle()
        base = ["--home", str(self.home), "connector", "verify", str(bundle)]

        code, out, err = run_cli(base)
        self.assertNotEqual(code, 0)
        self.assertIn("policy_denied", err)
        self.assertIn(self.fingerprint, err)

        code, out, err = run_cli(base + ["--trust-on-first-use", "--json"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["status"], "trust_on_first_use")
        self.assertEqual(result["publisher"]["trust"], "trusted")

        code, out, err = run_cli(base)
        self.assertEqual(code, 0, err)
        self.assertIn(self.fingerprint, out)
        self.assertIn("verified", out)

        (bundle / "adapter.py").write_bytes(b"tampered")
        code, out, err = run_cli(base)
        self.assertNotEqual(code, 0)
        self.assertIn("invalid_signature", err)

    def test_cli_crypto_unavailable_fails_closed(self):
        bundle, _ = self.signed_bundle()
        with mock.patch.object(
            crypto, "ensure_crypto", side_effect=crypto.CryptoUnavailable("no crypto")
        ):
            code, out, err = run_cli(
                ["--home", str(self.home), "connector", "verify", str(bundle)]
            )
            self.assertNotEqual(code, 0)
            self.assertIn("crypto_unavailable", err)
            code, out, err = run_cli(
                [
                    "--home", str(self.home), "connector", "sign", str(bundle),
                    "--key", str(self.seed_path),
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertIn("crypto_unavailable", err)

    def test_cli_allow_unsigned_and_reason(self):
        bundle = self.make_bundle()
        base = ["--home", str(self.home), "connector", "verify", str(bundle)]
        code, _, err = run_cli(base)
        self.assertNotEqual(code, 0)
        self.assertIn("invalid_signature", err)
        code, _, err = run_cli(base + ["--allow-unsigned"])
        self.assertNotEqual(code, 0)
        self.assertIn("validation_error", err)
        code, out, err = run_cli(
            base + ["--allow-unsigned", "--reason", "offline test bundle"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("allowed unsigned", out)
        audit = self.audit_actions(action="connector.unsigned_allowed")
        self.assertEqual(json.loads(audit[0]["detail"])["reason"], "offline test bundle")


class InspectTest(TrustBase):
    def test_inspect_reports_valid_unsigned_and_invalid_without_key_bytes(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "inspect", str(bundle)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("signature: valid", out)
        self.assertIn(self.fingerprint, out)
        self.assertIn("trust=trusted", out)
        self.assertIn("digest=", out)
        self.assertIn("echo(read)", out)
        self.assertIn("write_note(external)", out)
        self.assertIn("scopes: echo:read, echo:write", out)
        self.assertIn("risk classes: external, read", out)
        self.assertIn("data classes: internal", out)
        self.assertNotIn(self.seed.hex(), out)
        self.assertNotIn(self.public_hex, out)

        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "inspect", str(bundle), "--json"]
        )
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(document["signature"]["state"], "valid")
        self.assertEqual(document["manifest"]["id"], "example.echo")
        self.assertEqual(
            document["manifest"]["actions"],
            [
                {"name": "echo", "risk": "read"},
                {"name": "write_note", "risk": "external"},
            ],
        )
        self.assertEqual(
            document["manifest"]["risk_classes"], ["external", "read"]
        )
        self.assertEqual(document["manifest"]["data_classes"], ["internal"])
        self.assertNotIn(self.seed.hex(), out)
        self.assertNotIn(self.public_hex, out)
        self.assertNotIn("public_key", out)

        (bundle / "connector.sig").unlink()
        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "inspect", str(bundle), "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["signature"]["state"], "unsigned")

        (bundle / "adapter.py").write_bytes(b"tampered")
        connector_trust.sign_bundle(bundle, self.seed_path)
        (bundle / "adapter.py").write_bytes(b"tampered again")
        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "inspect", str(bundle), "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["signature"]["state"], "invalid")

    def test_private_seed_never_reaches_database_rows_or_audit(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        connector_trust.verify_bundle(self.conn, bundle, trust_on_first_use=True)
        connector_trust.revoke_publisher(self.conn, self.fingerprint)
        seed_hex = self.seed.hex()
        for table in ("connector_publishers", "connector_signatures", "audit"):
            rows = self.conn.execute("SELECT * FROM {}".format(table)).fetchall()
            for row in rows:
                self.assertNotIn(seed_hex, " ".join(str(value) for value in tuple(row)))
        self.assertNotIn(seed_hex, json.dumps(connector_trust.list_publishers(self.conn)))


class OfflineTest(TrustBase):
    def test_verify_inspect_and_trust_open_no_socket(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)

        def forbidden(*args, **kwargs):
            raise AssertionError("socket opened")

        with mock.patch.object(socket, "socket", forbidden):
            code, out, err = run_cli(
                ["--home", str(self.home), "connector", "verify", str(bundle)]
            )
            self.assertEqual(code, 0, err)
            code, out, err = run_cli(
                ["--home", str(self.home), "connector", "inspect", str(bundle), "--json"]
            )
            self.assertEqual(code, 0, err)
            code, out, err = run_cli(
                ["--home", str(self.home), "connector", "trust", "list", "--json"]
            )
            self.assertEqual(code, 0, err)

    def test_inspect_trust_list_and_failed_verify_create_no_home_or_socket(self):
        bundle = self.make_bundle()
        fresh = self.root / "fresh-home"

        def forbidden(*args, **kwargs):
            raise AssertionError("socket opened")

        with mock.patch.object(socket, "socket", forbidden):
            code, out, err = run_cli(
                [
                    "--home", str(fresh), "connector", "inspect", str(bundle),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["signature"]["state"], "unsigned")
            self.assertFalse(fresh.exists())

            code, out, err = run_cli(
                ["--home", str(fresh), "connector", "trust", "list", "--json"]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out), [])
            self.assertFalse(fresh.exists())

        signed, _ = self.signed_bundle("signed")
        with mock.patch.object(socket, "socket", forbidden):
            code, out, err = run_cli(
                ["--home", str(fresh), "connector", "verify", str(signed)]
            )
            self.assertNotEqual(code, 0)
            self.assertIn("policy_denied", err)
            self.assertFalse(fresh.exists())

        # Writing the trust store through TOFU is the one path that does create
        # the home.
        code, out, err = run_cli(
            [
                "--home", str(fresh), "connector", "verify", str(signed),
                "--trust-on-first-use",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue((fresh / "daythread.db").exists())

    def test_inspect_reads_an_existing_trust_store_read_only(self):
        bundle, _ = self.signed_bundle()
        connector_trust.add_publisher(self.conn, "Acme", self.public_hex)
        code, out, err = run_cli(
            [
                "--home", str(self.home), "connector", "inspect", str(bundle),
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(document["signature"]["state"], "valid")
        self.assertEqual(document["signature"]["publisher"]["name"], "Acme")
        self.assertEqual(document["signature"]["publisher"]["trust"], "trusted")

    def test_corrupt_trust_store_is_an_error_not_an_empty_success(self):
        bad_home = self.root / "bad-home"
        bad_home.mkdir()
        (bad_home / "daythread.db").write_bytes(b"this is not a sqlite database")
        bundle, _ = self.signed_bundle()
        code, out, err = run_cli(
            ["--home", str(bad_home), "connector", "trust", "list", "--json"]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("trust store cannot be read", err)
        code, out, err = run_cli(
            ["--home", str(bad_home), "connector", "inspect", str(bundle), "--json"]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("trust store cannot be read", err)

    def test_old_database_without_v51_tables_lists_as_empty_read_only(self):
        old_home = self.root / "old-home"
        old_home.mkdir()
        conn = sqlite3.connect(str(old_home / "daythread.db"))
        conn.execute("CREATE TABLE legacy (id INTEGER)")
        conn.commit()
        conn.close()
        before = sorted(old_home.iterdir())
        code, out, err = run_cli(
            ["--home", str(old_home), "connector", "trust", "list", "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])
        self.assertEqual(sorted(old_home.iterdir()), before)

    def test_crypto_extra_is_still_optional_in_pyproject(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)


if __name__ == "__main__":
    unittest.main()

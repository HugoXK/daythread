import hashlib
import io
import json
import os
import socket
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import cli as cli_module
from daythread import (
    compliance,
    connectors,
    crypto,
    maintenance,
    mcp,
    memory,
    migrations,
    obs,
    privacy,
    taint,
    webhook,
)
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import NotFoundError, PolicyDeniedError, ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_module.main(argv)
    return code, out.getvalue(), err.getvalue()


class ComplianceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_evidence(self):
        data = compliance.evidence(self.conn, self.home)
        self.assertEqual(data["latest_schema"], data["schema_version"])
        self.assertTrue(data["controls"])
        self.assertTrue(data["gaps"])
        self.assertNotIn("model.api_key_ref", data["settings"])

    def test_soc2_readiness_mapping(self):
        data = compliance.evidence(self.conn, self.home)
        mapping = data["soc2"]
        control_ids = {control["id"] for control in data["controls"]}
        self.assertEqual({entry["control"] for entry in mapping}, control_ids)
        for entry in mapping:
            self.assertTrue(entry["criteria"])
            self.assertTrue(entry["note"])
            for criterion in entry["criteria"]:
                self.assertRegex(criterion, r"^(CC|A|P)\d\.\d$")
        criteria = {
            criterion for entry in mapping for criterion in entry["criteria"]
        }
        self.assertIn("CC6.1", criteria)
        self.assertIn("CC7.2", criteria)

    def test_write_evidence(self):
        path = compliance.write_evidence(
            self.conn, self.home, self.home / "evidence.json"
        )
        self.assertTrue(path.exists())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_inventory_covers_every_live_table_and_column(self):
        data = compliance.inventory(self.conn)
        self.assertEqual(data["schema_version"], migrations.current_version(self.conn))
        got = [(entry["table"], entry["column"]) for entry in data["columns"]]
        self.assertEqual(got, sorted(got))
        self.assertEqual(len(got), len(set(got)))
        tables = self.conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        virtual = {
            row["name"]
            for row in tables
            if (row["sql"] or "").lstrip().upper().startswith("CREATE VIRTUAL TABLE")
        }
        expected = set()
        for row in tables:
            name = row["name"]
            if name.startswith("sqlite_"):
                continue
            if name in virtual or any(name.startswith(v + "_") for v in virtual):
                continue
            columns = self.conn.execute(
                'PRAGMA table_info("{}")'.format(name.replace('"', '""'))
            ).fetchall()
            for column in columns:
                expected.add((name, column["name"]))
        self.assertEqual(set(got), expected)
        for entry in data["columns"]:
            self.assertEqual(
                set(entry),
                {
                    "table",
                    "column",
                    "purpose",
                    "classification",
                    "retention",
                    "encrypted",
                    "sync_included",
                },
            )
            self.assertIn(
                entry["classification"], compliance.INVENTORY_CLASSIFICATIONS
            )
            self.assertTrue(entry["purpose"])
            self.assertTrue(entry["retention"])
            self.assertIsInstance(entry["encrypted"], bool)
            self.assertIsInstance(entry["sync_included"], bool)

    def test_inventory_classifies_quiet_windows_and_travel_periods(self):
        data = compliance.inventory(self.conn)
        by_table = {}
        for entry in data["columns"]:
            by_table.setdefault(entry["table"], {})[entry["column"]] = entry
        self.assertEqual(
            set(by_table["quiet_windows"]),
            {"id", "start_utc", "end_utc", "timezone", "reason"},
        )
        self.assertEqual(
            set(by_table["travel_periods"]),
            {"id", "start_date", "end_date", "timezone"},
        )
        for table in ("quiet_windows", "travel_periods"):
            for entry in by_table[table].values():
                self.assertIn(
                    entry["classification"], compliance.INVENTORY_CLASSIFICATIONS
                )
                self.assertTrue(entry["purpose"])
                self.assertTrue(entry["retention"])
                self.assertFalse(entry["encrypted"])
                self.assertFalse(entry["sync_included"])

    def test_inventory_excludes_only_documented_tables(self):
        tables = {
            entry["table"]
            for entry in compliance.inventory(self.conn)["columns"]
        }
        self.assertFalse(any(table.startswith("sqlite_") for table in tables))
        self.assertNotIn("facts_fts", tables)
        self.assertFalse(any(table.startswith("facts_fts_") for table in tables))
        self.assertIn("facts", tables)
        self.assertIn("secrets", tables)
        self.assertIn("meta", tables)
        shadows = [
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name LIKE 'facts_fts_%'"
            ).fetchall()
        ]
        self.assertTrue(shadows)
        self.assertTrue(all(name not in tables for name in shadows))

    def test_unclassified_column_fails_with_named_error_and_no_file(self):
        self.conn.execute("ALTER TABLE facts ADD COLUMN unclassified_probe TEXT")
        self.conn.commit()
        with self.assertRaises(compliance.UnclassifiedSchemaError) as caught:
            compliance.inventory(self.conn)
        self.assertIn(
            "unclassified column: facts.unclassified_probe", str(caught.exception)
        )
        out = self.home / "compliance-inventory.json"
        existing = self.home / "existing-inventory.json"
        existing.write_text("keep", encoding="utf-8")
        code, _, err = run_cli(["--home", str(self.home), "compliance", "inventory"])
        self.assertNotEqual(code, 0)
        self.assertIn("unclassified column: facts.unclassified_probe", err)
        self.assertFalse(out.exists())
        code, _, err = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "inventory",
                "--out",
                str(existing),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
        other = connect(self.home / "other.db")
        try:
            init_db(other)
            other.execute("CREATE TABLE unclassified_probe_table (id TEXT)")
            other.commit()
            with self.assertRaises(compliance.UnclassifiedSchemaError) as caught:
                compliance.inventory(other)
            self.assertIn(
                "unclassified table: unclassified_probe_table",
                str(caught.exception),
            )
        finally:
            other.close()

    def test_inventory_contains_no_row_values(self):
        canary = "CANARY-7f3a9b1c-do-not-leak"
        self.conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object, "
            "confidence, provenance, created_by, updated_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "f-canary",
                "person",
                "maya",
                canary,
                canary,
                0.9,
                "test",
                "test",
                "2026-01-01T00:00:00Z",
            ),
        )
        self.conn.execute(
            "INSERT INTO secrets(name, nonce, ciphertext, created_at, updated_at) "
            "VALUES(?, ?, ?, ?, ?)",
            (
                "api",
                "nonce-" + canary,
                "cipher-" + canary,
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
            ),
        )
        self.conn.commit()
        rendered = json.dumps(compliance.inventory(self.conn), sort_keys=True)
        self.assertNotIn(canary, rendered)
        self.assertNotIn("SHOULD_NOT_APPEAR", rendered)
        out = self.home / "inventory.json"
        code, _, err = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "inventory",
                "--out",
                str(out),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(canary, out.read_text(encoding="utf-8"))

    def test_cli_inventory_writes_file_0600(self):
        out = self.home / "custom" / "inventory.json"
        code, stdout, stderr = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "inventory",
                "--out",
                str(out),
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("compliance inventory written to {}".format(out), stdout)
        self.assertTrue(out.exists())
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        payload = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(set(payload), {"generated_at", "schema_version", "columns"})
        default = self.home / "compliance-inventory.json"
        code, stdout, stderr = run_cli(
            ["--home", str(self.home), "compliance", "inventory"]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("compliance inventory written to {}".format(default), stdout)
        self.assertEqual(default.stat().st_mode & 0o777, 0o600)
        evidence_out = self.home / "evidence.json"
        code, stdout, stderr = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "evidence",
                "--out",
                str(evidence_out),
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("compliance evidence written to {}".format(evidence_out), stdout)
        evidence = json.loads(evidence_out.read_text(encoding="utf-8"))
        self.assertIn("controls", evidence)
        self.assertIn("soc2", evidence)


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")
        self.seed, self.public = crypto.generate_ed25519_keypair()
        self.seed_hex = self.seed.hex()
        self.public_hex = self.public.hex()
        self.seed_path = self.home / "signing.seed"
        self.seed_path.write_text(self.seed_hex, encoding="utf-8")
        os.chmod(self.seed_path, 0o600)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _build(self, name):
        out = self.home / name
        return out, compliance.build_bundle(
            self.conn, self.home, out, self.seed_path
        )

    def _assert_verify_error(self, out, message, public_hex=None):
        if public_hex is None:
            public_hex = self.public_hex
        with self.assertRaises(ValidationError) as caught:
            compliance.verify_bundle(out, public_hex)
        self.assertEqual(str(caught.exception), message)

    def test_bundle_build_and_verify_roundtrip(self):
        out = self.home / "bundle"
        result = compliance.build_bundle(self.conn, self.home, out, self.seed_path)
        self.assertEqual(
            set(result),
            {"ok", "bundle", "manifest_sha256", "signature", "files"},
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["bundle"], str(out))
        self.assertEqual(result["signature"], str(out / "manifest.sig"))
        self.assertEqual(
            sorted(p.name for p in out.iterdir()),
            ["evidence.json", "manifest.json", "manifest.sig"],
        )
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
        for name in ("evidence.json", "manifest.json", "manifest.sig"):
            self.assertEqual(stat.S_IMODE((out / name).stat().st_mode), 0o600)
        evidence_bytes = (out / "evidence.json").read_bytes()
        manifest_bytes = (out / "manifest.json").read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        self.assertEqual(
            set(manifest), {"format", "generated_at", "files", "signature_alg"}
        )
        self.assertEqual(manifest["format"], compliance.BUNDLE_FORMAT)
        self.assertEqual(manifest["signature_alg"], "ed25519")
        self.assertEqual(
            manifest["files"],
            [
                {
                    "path": "evidence.json",
                    "size": len(evidence_bytes),
                    "sha256": hashlib.sha256(evidence_bytes).hexdigest(),
                }
            ],
        )
        self.assertEqual(
            result["manifest_sha256"], hashlib.sha256(manifest_bytes).hexdigest()
        )
        self.assertEqual(result["files"], manifest["files"])
        verified = compliance.verify_bundle(out, self.public_hex)
        self.assertEqual(
            set(verified),
            {"ok", "bundle", "manifest_sha256", "format", "generated_at", "files"},
        )
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["bundle"], str(out))
        self.assertEqual(verified["manifest_sha256"], result["manifest_sha256"])
        self.assertEqual(verified["format"], compliance.BUNDLE_FORMAT)
        self.assertEqual(verified["generated_at"], manifest["generated_at"])
        self.assertEqual(verified["files"], manifest["files"])
        evidence_doc = json.loads(evidence_bytes.decode("utf-8"))
        self.assertIsInstance(evidence_doc, dict)
        for key in ("controls", "soc2", "gaps"):
            self.assertIn(key, evidence_doc)
        self.assertNotIn("SHOULD_NOT_APPEAR", evidence_bytes.decode("utf-8"))

    def test_bundle_contains_no_key_material(self):
        out, _ = self._build("bundle_no_keys")
        for name in ("evidence.json", "manifest.json", "manifest.sig"):
            raw = (out / name).read_bytes()
            self.assertNotIn(self.seed, raw)
            self.assertNotIn(self.seed_hex.encode("ascii"), raw)
            self.assertNotIn(self.public_hex.encode("ascii"), raw)
            self.assertNotIn(b"PRIVATE KEY", raw)
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        for forbidden in ("key", "seed", "public_key", "key_path"):
            self.assertNotIn(forbidden, manifest)
        self.assertNotIn(
            out.resolve(), self.seed_path.resolve().parents
        )
        self.assertNotEqual(self.seed_path.resolve(), out.resolve())

    def test_tampered_evidence_one_byte_fails_with_named_reason(self):
        out, _ = self._build("bundle_tamper_evidence")
        original = (out / "evidence.json").read_bytes()
        message = "bundle file digest mismatch: evidence.json"
        (out / "evidence.json").write_bytes(original + b"x")
        self._assert_verify_error(out, message)
        (out / "evidence.json").write_bytes(original)
        self.assertTrue(compliance.verify_bundle(out, self.public_hex)["ok"])
        same_size_invalid = b"{" + b" " * (len(original) - 1)
        self.assertEqual(len(same_size_invalid), len(original))
        (out / "evidence.json").write_bytes(same_size_invalid)
        self._assert_verify_error(out, message)

    def test_tampered_manifest_and_signature_fail(self):
        out, _ = self._build("bundle_tamper_manifest")
        manifest_path = out / "manifest.json"
        sig_path = out / "manifest.sig"
        original_manifest = manifest_path.read_bytes()
        original_sig = sig_path.read_bytes()
        manifest = json.loads(original_manifest.decode("utf-8"))
        changed = dict(manifest)
        changed["generated_at"] = manifest["generated_at"] + "-changed"
        manifest_path.write_bytes(
            json.dumps(
                changed, ensure_ascii=False, indent=2, sort_keys=True
            ).encode("utf-8")
        )
        self._assert_verify_error(out, "bundle signature mismatch")
        manifest_path.write_bytes(b"not-json")
        self._assert_verify_error(out, "bundle manifest is malformed")
        manifest_path.write_bytes(original_manifest)
        sig_path.write_bytes(b"0" * 10)
        self._assert_verify_error(out, "bundle signature malformed")
        sig_path.write_bytes(b"z" * 128)
        self._assert_verify_error(out, "bundle signature malformed")
        sig_path.unlink()
        self._assert_verify_error(out, "bundle signature missing")
        sig_path.write_bytes(original_sig)
        self.assertTrue(compliance.verify_bundle(out, self.public_hex)["ok"])

        bad_empty = dict(manifest)
        bad_empty["files"] = []
        bad_path = json.loads(json.dumps(manifest))
        bad_path["files"][0]["path"] = "other.json"
        bad_sha = json.loads(json.dumps(manifest))
        bad_sha["files"][0]["sha256"] = manifest["files"][0]["sha256"][:-1]
        bad_format = json.loads(json.dumps(manifest))
        bad_format["format"] = "other"
        for doc, message in (
            (bad_empty, "bundle manifest file list mismatch"),
            (bad_path, "bundle manifest file list mismatch"),
            (bad_sha, "bundle manifest file list mismatch"),
            (bad_format, "bundle manifest is malformed"),
        ):
            raw = json.dumps(
                doc, ensure_ascii=False, indent=2, sort_keys=True
            ).encode("utf-8")
            manifest_path.write_bytes(raw)
            sig_path.write_bytes(
                crypto.sign_ed25519(self.seed, raw).hex().encode("ascii")
            )
            self._assert_verify_error(out, message)

    def test_wrong_public_key_fails(self):
        out, _ = self._build("bundle_wrong_key")
        _, other_public = crypto.generate_ed25519_keypair()
        self._assert_verify_error(
            out, "bundle signature mismatch", other_public.hex()
        )
        bad_upper = "A" + self.public_hex[1:]
        for bad in (
            self.public_hex[:-1],
            bad_upper,
            self.public_hex[:-1] + "g",
            "not-hex",
        ):
            self._assert_verify_error(
                out, "public key must be 64 lowercase hex characters", bad
            )
        self.assertTrue(compliance.verify_bundle(out, self.public_hex)["ok"])

    def test_missing_extra_and_nonregular_entries_refused(self):
        out, _ = self._build("layout_missing_evidence")
        (out / "evidence.json").unlink()
        self._assert_verify_error(out, "bundle file missing: evidence.json")
        out, _ = self._build("layout_missing_manifest")
        (out / "manifest.json").unlink()
        self._assert_verify_error(out, "bundle manifest missing or unreadable")
        for index, extra in enumerate(("notes.txt", ".extra")):
            out, _ = self._build("layout_extra_{}".format(index))
            (out / extra).write_text("x", encoding="utf-8")
            self._assert_verify_error(
                out, "unexpected file in bundle: {}".format(extra)
            )
        target = self.home / "outside.txt"
        target.write_text("outside", encoding="utf-8")
        for entry in ("evidence.json", "manifest.json", "manifest.sig"):
            for kind in ("symlink", "dir"):
                out, _ = self._build(
                    "layout_nonregular_{}_{}".format(kind, entry.replace(".", "_"))
                )
                path = out / entry
                path.unlink()
                if kind == "symlink":
                    os.symlink(str(target), str(path))
                else:
                    path.mkdir()
                self._assert_verify_error(
                    out,
                    "bundle file is not a regular file: {}".format(entry),
                )
        missing = self.home / "no-such-bundle"
        self._assert_verify_error(
            missing, "bundle directory is not a directory: {}".format(missing)
        )
        plain = self.home / "plain.txt"
        plain.write_text("not a directory", encoding="utf-8")
        self._assert_verify_error(
            plain, "bundle directory is not a directory: {}".format(plain)
        )

    def test_key_inside_bundle_and_nonempty_outdir_refused(self):
        out = self.home / "bundle_with_key"
        with self.assertRaises(ValidationError) as caught:
            compliance.build_bundle(
                self.conn, self.home, out, out / "signing.seed"
            )
        self.assertEqual(
            str(caught.exception), "signing key must be outside the bundle"
        )
        self.assertFalse(out.exists())
        out_existing = self.home / "existing_with_key"
        out_existing.mkdir()
        key_in_existing = out_existing / "signing.seed"
        key_in_existing.write_text(self.seed_hex, encoding="utf-8")
        os.chmod(key_in_existing, 0o600)
        with self.assertRaises(ValidationError) as caught:
            compliance.build_bundle(
                self.conn, self.home, out_existing, key_in_existing
            )
        self.assertEqual(
            str(caught.exception), "signing key must be outside the bundle"
        )
        self.assertEqual(
            sorted(p.name for p in out_existing.iterdir()), ["signing.seed"]
        )
        for index, (name, data) in enumerate(
            (("keep.txt", b"keep"), (".hidden", b"hidden"))
        ):
            out = self.home / "nonempty_{}".format(index)
            out.mkdir()
            (out / name).write_bytes(data)
            with self.assertRaises(ValidationError) as caught:
                compliance.build_bundle(self.conn, self.home, out, self.seed_path)
            self.assertEqual(
                str(caught.exception),
                "bundle directory must not already exist or must be empty: {}".format(
                    out
                ),
            )
            self.assertEqual((out / name).read_bytes(), data)
            self.assertEqual(sorted(p.name for p in out.iterdir()), [name])
        out_file = self.home / "regular-out"
        out_file.write_bytes(b"keep-me")
        with self.assertRaises(ValidationError) as caught:
            compliance.build_bundle(
                self.conn, self.home, out_file, self.seed_path
            )
        self.assertEqual(
            str(caught.exception),
            "bundle directory must not already exist or must be empty: {}".format(
                out_file
            ),
        )
        self.assertEqual(out_file.read_bytes(), b"keep-me")
        out_empty = self.home / "empty-out"
        out_empty.mkdir()
        result = compliance.build_bundle(
            self.conn, self.home, out_empty, self.seed_path
        )
        self.assertTrue(result["ok"])
        self.assertEqual(
            sorted(p.name for p in out_empty.iterdir()),
            ["evidence.json", "manifest.json", "manifest.sig"],
        )
        wide = self.home / "wide.seed"
        wide.write_text(self.seed_hex, encoding="utf-8")
        os.chmod(wide, 0o644)
        out_wide = self.home / "bundle_wide"
        with self.assertRaises(PolicyDeniedError) as caught:
            compliance.build_bundle(self.conn, self.home, out_wide, wide)
        self.assertIn("0600", str(caught.exception))
        self.assertFalse(out_wide.exists())
        link = self.home / "link.seed"
        os.symlink(str(self.seed_path), str(link))
        out_link = self.home / "bundle_link"
        with self.assertRaises(ValidationError) as caught:
            compliance.build_bundle(self.conn, self.home, out_link, link)
        self.assertIn("symlink", str(caught.exception).lower())
        self.assertFalse(out_link.exists())
        out_missing = self.home / "bundle_missing_seed"
        with self.assertRaises(NotFoundError):
            compliance.build_bundle(
                self.conn, self.home, out_missing, self.home / "absent.seed"
            )
        self.assertFalse(out_missing.exists())

    def test_crypto_unavailable_refuses_build_and_verify(self):
        out, _ = self._build("bundle_crypto")
        with mock.patch.object(crypto, "HAVE_CRYPTO", False):
            unbuilt = self.home / "bundle_crypto_unbuilt"
            with self.assertRaises(crypto.CryptoUnavailable) as caught:
                compliance.build_bundle(
                    self.conn, self.home, unbuilt, self.seed_path
                )
            self.assertEqual(caught.exception.code, "crypto_unavailable")
            self.assertFalse(unbuilt.exists())
            with self.assertRaises(crypto.CryptoUnavailable) as caught:
                compliance.verify_bundle(out, self.public_hex)
            self.assertEqual(caught.exception.code, "crypto_unavailable")
        rebuilt = self.home / "bundle_crypto_rebuilt"
        self.assertTrue(
            compliance.build_bundle(
                self.conn, self.home, rebuilt, self.seed_path
            )["ok"]
        )
        self.assertTrue(compliance.verify_bundle(out, self.public_hex)["ok"])

    def test_cli_bundle_and_verify_contract(self):
        out = self.home / "cli-bundle"
        code, stdout, stderr = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "bundle",
                "--out",
                str(out),
                "--key",
                str(self.seed_path),
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            stdout.strip(), "compliance bundle written to {}".format(out)
        )
        for name in ("evidence.json", "manifest.json", "manifest.sig"):
            self.assertTrue((out / name).is_file())
        evidence_sha = hashlib.sha256(
            (out / "evidence.json").read_bytes()
        ).hexdigest()
        fresh = self.home / "fresh-nonexistent-home"
        code, stdout, stderr = run_cli(
            [
                "--home",
                str(fresh),
                "compliance",
                "verify",
                str(out),
                "--public-key",
                self.public_hex,
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            stdout.strip(),
            "bundle verified: {} (evidence.json sha256 {})".format(
                out, evidence_sha
            ),
        )
        self.assertFalse(fresh.exists())
        code, stdout, stderr = run_cli(
            [
                "--home",
                str(self.home),
                "--json",
                "compliance",
                "verify",
                str(out),
                "--public-key",
                self.public_hex,
            ]
        )
        self.assertEqual(code, 0, stderr)
        payload = json.loads(stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(
            payload["manifest_sha256"],
            hashlib.sha256((out / "manifest.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(payload["files"][0]["sha256"], evidence_sha)
        with mock.patch.object(
            socket, "socket", side_effect=AssertionError("socket opened")
        ):
            code, stdout, stderr = run_cli(
                [
                    "--home",
                    str(fresh),
                    "compliance",
                    "verify",
                    str(out),
                    "--public-key",
                    self.public_hex,
                ]
            )
        self.assertEqual(code, 0, stderr)
        self.assertIn("bundle verified:", stdout)
        _, other_public = crypto.generate_ed25519_keypair()
        code, _, stderr = run_cli(
            [
                "--home",
                str(fresh),
                "compliance",
                "verify",
                str(out),
                "--public-key",
                other_public.hex(),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("error: bundle signature mismatch", stderr)
        (out / "evidence.json").write_bytes(
            (out / "evidence.json").read_bytes() + b"x"
        )
        code, _, stderr = run_cli(
            [
                "--home",
                str(fresh),
                "compliance",
                "verify",
                str(out),
                "--public-key",
                self.public_hex,
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("error: bundle file digest mismatch: evidence.json", stderr)
        self.assertFalse(fresh.exists())
        docs = Path(__file__).resolve().parents[1] / "docs" / "COMPLIANCE.md"
        self.assertIn(
            "### Signed evidence bundle", docs.read_text(encoding="utf-8")
        )


if __name__ == "__main__":
    unittest.main()


class DpiaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _seed_egress(self):
        memory.add_fact(self.conn, "person", "maya", "role", "founder")
        connectors.connect(self.conn, "mock.gmail", token_ref="secret-ref")
        subscription = webhook.create_subscription(
            self.conn, self.home, "ci", provider="microsoft"
        )
        mcp.add_server(
            self.conn,
            "echo",
            "python3",
            ["server.py"],
            {"TOKEN": "literal"},
            probe_version=False,
        )
        set_setting(self.conn, "model.egress", "local_only")
        return subscription

    def test_dpia_draft_gathers_inventory_taint_egress_and_mitigations(self):
        subscription = self._seed_egress()
        taint.record(self.conn, "webhook", "evt1", "untrusted", source_event_id="e1")
        self.conn.commit()
        doc = compliance.dpia(self.conn)
        self.assertEqual(
            set(doc),
            {
                "format",
                "generated_at",
                "schema_version",
                "data_categories",
                "taint_sources",
                "egress_points",
                "mitigations",
                "review",
            },
        )
        self.assertEqual(doc["format"], "daythread.compliance.dpia.v1")
        self.assertEqual(doc["schema_version"], migrations.current_version(self.conn))
        self.assertTrue(doc["generated_at"])
        inventory = compliance.inventory(self.conn)
        expected_categories = []
        for classification in compliance.INVENTORY_CLASSIFICATIONS:
            columns = sorted(
                "{}.{}".format(entry["table"], entry["column"])
                for entry in inventory["columns"]
                if entry["classification"] == classification
            )
            expected_categories.append(
                {"classification": classification, "columns": columns}
            )
        self.assertEqual(doc["data_categories"], expected_categories)
        for entry in doc["data_categories"]:
            self.assertEqual(set(entry), {"classification", "columns"})
        self.assertEqual(
            doc["taint_sources"],
            {
                "known_types": [
                    "connector_item",
                    "connector_result",
                    "mcp_result",
                    "message",
                    "model_output",
                    "webhook",
                ],
                "observed": [
                    {"entity_type": "webhook", "taint": "untrusted", "count": 1}
                ],
            },
        )
        egress = doc["egress_points"]
        self.assertEqual(
            set(egress), {"settings", "connectors", "webhooks", "mcp_servers"}
        )
        self.assertEqual(egress["settings"], {"model.egress": "local_only"})
        self.assertEqual(
            egress["connectors"], [{"id": "mock.gmail", "status": "connected"}]
        )
        self.assertEqual(
            egress["webhooks"],
            [
                {
                    "id": subscription["id"],
                    "source": "ci",
                    "provider": "microsoft",
                    "status": "active",
                }
            ],
        )
        self.assertEqual(
            egress["mcp_servers"], [{"id": "echo", "status": "configured"}]
        )
        for entry in egress["mcp_servers"]:
            self.assertEqual(set(entry), {"id", "status"})
        self.assertEqual(doc["mitigations"], compliance._controls())
        self.assertEqual(
            [entry["id"] for entry in doc["mitigations"]],
            [control["id"] for control in compliance._controls()],
        )
        self.assertEqual(
            doc["review"], {"status": "draft", "reviewer": None, "reviewed_at": None}
        )

    def test_dpia_contains_no_row_values_or_secret_settings(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "secret", "SECRET_FACT_VALUE_9f3a"
        )
        mcp.add_server(
            self.conn,
            "echo",
            "python3",
            ["SECRET_ARG_4c2a"],
            {"TOKEN": "SECRET_TOKEN_7b1c"},
            probe_version=False,
        )
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")
        set_setting(self.conn, "otel.token", "SECRET_OTEL_TOKEN_2d8e")
        taint.record(
            self.conn,
            "webhook",
            "SECRET_ENTITY_5e3d",
            "untrusted",
            source_event_id="SECRET_EVENT_6f4e",
        )
        self.conn.commit()
        doc = compliance.dpia(self.conn)
        rendered = json.dumps(doc, ensure_ascii=False)
        for needle in (
            "SECRET_FACT_VALUE_9f3a",
            "SHOULD_NOT_APPEAR",
            "SECRET_TOKEN_7b1c",
            "SECRET_OTEL_TOKEN_2d8e",
            "SECRET_ARG_4c2a",
            "SECRET_ENTITY_5e3d",
            "SECRET_EVENT_6f4e",
            fact["id"],
        ):
            self.assertNotIn(needle, rendered)
        self.assertNotIn("model.api_key_ref", rendered)
        self.assertNotIn("otel.token", rendered)
        for entry in doc["egress_points"]["mcp_servers"]:
            self.assertEqual(set(entry), {"id", "status"})
        self.assertEqual(
            doc["taint_sources"]["observed"],
            [{"entity_type": "webhook", "taint": "untrusted", "count": 1}],
        )

    def test_dpia_approval_requires_nonempty_reviewer(self):
        for kwargs in (
            {"approve": True},
            {"approve": True, "reviewer": ""},
            {"approve": True, "reviewer": "   "},
            {"approve": True, "reviewer": True},
        ):
            with self.assertRaises(ValidationError) as caught:
                compliance.dpia(self.conn, **kwargs)
            self.assertEqual(
                str(caught.exception),
                "approved DPIA requires a non-empty reviewer",
            )
        approved = compliance.dpia(
            self.conn, approve=True, reviewer="Maya (founder)"
        )
        review = approved["review"]
        self.assertEqual(review["status"], "approved")
        self.assertEqual(review["reviewer"], "Maya (founder)")
        self.assertTrue(review["reviewed_at"])
        self.assertTrue(
            review["reviewed_at"].endswith("Z")
            or review["reviewed_at"].endswith("+00:00")
        )
        self.assertTrue(approved["generated_at"])
        trimmed = compliance.dpia(
            self.conn, approve=True, reviewer="  Maya (founder)  "
        )
        self.assertEqual(trimmed["review"]["reviewer"], "Maya (founder)")

    def test_dpia_reviewer_requires_approve(self):
        for reviewer in ("Maya", ""):
            with self.assertRaises(ValidationError) as caught:
                compliance.dpia(self.conn, reviewer=reviewer)
            self.assertEqual(
                str(caught.exception), "DPIA reviewer requires approve=True"
            )
        draft = compliance.dpia(self.conn, approve=False)
        self.assertEqual(
            draft["review"], {"status": "draft", "reviewer": None, "reviewed_at": None}
        )
        out = self.home / "dpia.json"
        with self.assertRaises(ValidationError):
            compliance.write_dpia(self.conn, out, reviewer="Maya")
        self.assertFalse(out.exists())

    def test_write_dpia_mode_refusal_and_approval(self):
        out = self.home / "nested" / "dpia.json"
        returned = compliance.write_dpia(self.conn, out)
        self.assertEqual(returned, Path(out))
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        draft = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(
            set(draft),
            {
                "format",
                "generated_at",
                "schema_version",
                "data_categories",
                "taint_sources",
                "egress_points",
                "mitigations",
                "review",
            },
        )
        self.assertEqual(draft["format"], "daythread.compliance.dpia.v1")
        self.assertEqual(
            draft["review"],
            {"status": "draft", "reviewer": None, "reviewed_at": None},
        )
        fresh = compliance.dpia(self.conn)
        self.assertEqual(draft["data_categories"], fresh["data_categories"])
        self.assertEqual(draft["egress_points"], fresh["egress_points"])
        before = out.read_bytes()
        with self.assertRaises(ValidationError) as caught:
            compliance.write_dpia(self.conn, out, approve=True)
        self.assertEqual(
            str(caught.exception), "approved DPIA requires a non-empty reviewer"
        )
        self.assertEqual(out.read_bytes(), before)
        missing = self.home / "missing.json"
        with self.assertRaises(ValidationError):
            compliance.write_dpia(self.conn, missing, approve=True, reviewer="   ")
        self.assertFalse(missing.exists())
        approved_out = self.home / "approved.json"
        returned = compliance.write_dpia(
            self.conn, approved_out, approve=True, reviewer="Maya (founder)"
        )
        self.assertEqual(returned, Path(approved_out))
        self.assertEqual(approved_out.stat().st_mode & 0o777, 0o600)
        approved = json.loads(approved_out.read_text(encoding="utf-8"))
        self.assertEqual(approved["review"]["status"], "approved")
        self.assertEqual(approved["review"]["reviewer"], "Maya (founder)")
        self.assertTrue(approved["review"]["reviewed_at"])

    def test_dpia_fails_closed_on_unclassified_schema(self):
        self.conn.execute("ALTER TABLE facts ADD COLUMN unclassified_probe TEXT")
        self.conn.commit()
        with self.assertRaises(compliance.UnclassifiedSchemaError) as caught:
            compliance.dpia(self.conn)
        self.assertIn(
            "unclassified column: facts.unclassified_probe", str(caught.exception)
        )
        out = self.home / "dpia.json"
        with self.assertRaises(compliance.UnclassifiedSchemaError):
            compliance.write_dpia(self.conn, out)
        self.assertFalse(out.exists())
        existing = self.home / "existing-dpia.json"
        existing.write_text("keep", encoding="utf-8")
        with self.assertRaises(compliance.UnclassifiedSchemaError):
            compliance.write_dpia(self.conn, existing)
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")


class DsarTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _audit_count(self):
        return self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    def _dsar(self, **overrides):
        kwargs = dict(
            subject_id="maya",
            kind="export",
            requested_at="2026-01-01T00:00:00+00:00",
            sla_days=30,
            now=datetime(2026, 1, 10, 0, 0, 0, tzinfo=timezone.utc),
        )
        kwargs.update(overrides)
        return compliance.dsar(self.conn, **kwargs)

    def test_pending_within_sla_then_overdue_after_due(self):
        before = self._audit_count()
        report = self._dsar(now=datetime(2026, 1, 31, 0, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(
            set(report),
            {"format", "generated_at", "subject_id", "kind", "requested_at",
             "sla_days", "due_at", "completed", "completed_at",
             "completion_audit_id", "status", "overdue", "overdue_seconds",
             "elapsed_seconds"},
        )
        self.assertEqual(report["format"], "daythread.compliance.dsar.v1")
        self.assertEqual(report["generated_at"], "2026-01-31T00:00:00+00:00")
        self.assertEqual(
            (report["subject_id"], report["kind"], report["requested_at"], report["due_at"]),
            ("maya", "export", "2026-01-01T00:00:00+00:00", "2026-01-31T00:00:00+00:00"),
        )
        self.assertFalse(report["completed"])
        self.assertIsNone(report["completed_at"])
        self.assertIsNone(report["completion_audit_id"])
        self.assertEqual((report["status"], report["overdue"]), ("pending", False))
        self.assertEqual((report["overdue_seconds"], report["elapsed_seconds"]), (0, 2592000))
        overdue = self._dsar(now=datetime(2026, 2, 1, 0, 0, 0, tzinfo=timezone.utc))
        self.assertTrue(overdue["overdue"])
        self.assertEqual((overdue["overdue_seconds"], overdue["elapsed_seconds"]), (86400, 2678400))
        week = self._dsar(sla_days=7, now=datetime(2026, 1, 31, 0, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(week["due_at"], "2026-01-08T00:00:00+00:00")
        self.assertEqual(self._audit_count(), before)

    def test_completion_from_privacy_export_and_forget_audit(self):
        now = datetime(2026, 1, 10, 0, 0, 0, tzinfo=timezone.utc)
        pinned = "2026-01-10T00:00:00+00:00"
        with mock.patch("daythread.obs.utc_now", return_value=pinned):
            privacy.forget_subject(self.conn, "maya")
        forget_rows = self.conn.execute(
            "SELECT id, detail FROM audit WHERE action = 'privacy.forget'"
        ).fetchall()
        self.assertEqual(len(forget_rows), 1)
        self.assertNotIn("secret", forget_rows[0]["detail"])
        report = self._dsar(kind="delete", now=now)
        self.assertTrue(report["completed"])
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["completed_at"], pinned)
        self.assertEqual(report["completion_audit_id"], forget_rows[0]["id"])
        self.assertFalse(report["overdue"])
        self.assertEqual(report["overdue_seconds"], 0)
        with mock.patch("daythread.obs.utc_now", return_value=pinned):
            privacy.export_subject(self.conn, "maya")
        export_rows = self.conn.execute(
            "SELECT id, detail FROM audit WHERE action = 'privacy.export'"
        ).fetchall()
        self.assertEqual(len(export_rows), 1)
        self.assertNotIn("secret", export_rows[0]["detail"])
        report = self._dsar(now=now)
        self.assertTrue(report["completed"])
        self.assertEqual(report["completed_at"], pinned)
        self.assertEqual(report["completion_audit_id"], export_rows[0]["id"])

    def test_completion_window_and_target_filter(self):
        t = "2026-01-05T00:00:00+00:00"
        detail = {"facts": 1, "history": 0}
        first = obs.audit(self.conn, "privacy.export", target="maya", detail=detail, ts=t)
        second = obs.audit(self.conn, "privacy.export", target="maya", detail=detail, ts=t)
        later = obs.audit(self.conn, "privacy.export", target="maya", detail=detail,
                          ts="2026-01-07T00:00:00+00:00")
        now = datetime(2026, 1, 10, 0, 0, 0, tzinfo=timezone.utc)
        self.assertFalse(self._dsar(kind="delete", now=now)["completed"])
        self.assertFalse(self._dsar(subject_id="hugo", now=now)["completed"])
        self.assertFalse(self._dsar(requested_at="2026-01-08T00:00:00+00:00", now=now)["completed"])
        self.assertFalse(self._dsar(now=datetime(2026, 1, 4, 0, 0, 0, tzinfo=timezone.utc))["completed"])
        report = self._dsar(now=now)
        self.assertTrue(report["completed"])
        self.assertEqual(report["completed_at"], t)
        self.assertEqual(report["completion_audit_id"], first)
        self.assertNotEqual(report["completion_audit_id"], second)
        self.assertNotEqual(report["completion_audit_id"], later)

    def test_late_completion_is_overdue_with_seconds(self):
        audit_id = obs.audit(
            self.conn, "privacy.export", target="maya",
            detail={"facts": 1, "history": 0}, ts="2026-02-02T00:00:00+00:00",
        )
        report = self._dsar(now=datetime(2026, 2, 3, 0, 0, 0, tzinfo=timezone.utc))
        self.assertTrue(report["completed"])
        self.assertEqual(report["completed_at"], "2026-02-02T00:00:00+00:00")
        self.assertEqual(report["completion_audit_id"], audit_id)
        self.assertTrue(report["overdue"])
        self.assertEqual((report["overdue_seconds"], report["elapsed_seconds"]), (172800, 2764800))

    def test_dsar_rejects_invalid_inputs(self):
        req = "requested_at must be an ISO-8601 timestamp with a timezone"
        sla = "sla_days must be an integer between 1 and 365"
        before = self._audit_count()
        cases = [
            ({"subject_id": ""}, "subject_id is required"),
            ({"subject_id": "   "}, "subject_id is required"),
            ({"subject_id": None}, "subject_id is required"),
            ({"kind": "erase"}, "kind must be export or delete"),
            ({"requested_at": "2026-01-01"}, req),
            ({"requested_at": "2026-01-01T00:00:00"}, req),
            ({"requested_at": "not-a-time"}, req),
            ({"now": datetime(2026, 1, 10, 0, 0, 0)}, "now must be an aware datetime"),
            ({"now": "2026-01-10T00:00:00+00:00"}, "now must be an aware datetime"),
            ({"requested_at": "2026-01-11T00:00:00+00:00"}, "requested_at must not be in the future"),
            ({"sla_days": 0}, sla),
            ({"sla_days": 366}, sla),
            ({"sla_days": True}, sla),
            ({"sla_days": "30"}, sla),
            ({"sla_days": 1.5}, sla),
        ]
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValidationError) as caught:
                    self._dsar(**overrides)
                self.assertEqual(str(caught.exception), message)
        self.assertEqual(self._audit_count(), before)

    def test_dsar_report_contains_no_fact_content(self):
        fact = memory.add_fact(self.conn, "person", "maya", "note", "SECRET_FACT_VALUE_9f3a")
        memory.edit_fact(self.conn, fact["id"], value="SECRET_HISTORY_7b1c")
        before_audit = self._audit_count()
        before_facts = self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
        for kind in ("export", "delete"):
            report = self._dsar(kind=kind)
            rendered = json.dumps(report, sort_keys=True)
            self.assertNotIn("SECRET_FACT_VALUE_9f3a", rendered)
            self.assertNotIn("SECRET_HISTORY_7b1c", rendered)
            self.assertNotIn(fact["id"], rendered)
            self.assertNotIn("exported_at", rendered)
            self.assertNotIn("facts", report)
            self.assertNotIn("history", report)
        self.assertEqual(self._audit_count(), before_audit)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], before_facts
        )

    def test_cli_dsar_json_human_and_exit_codes(self):
        home = str(self.home)
        old_request = "2026-01-01T00:00:00+00:00"
        base = ["--home", home, "compliance", "dsar", "--subject", "maya",
                "--kind", "export", "--requested-at", old_request]
        code, stdout, stderr = run_cli(base + ["--sla-days", "30"])
        self.assertEqual(code, 1, stderr)
        for expected in ("dsar export maya:", "status=pending", "overdue=true",
                         "due_at=2026-01-31T00:00:00+00:00", "completed_at=-"):
            self.assertIn(expected, stdout)
        fresh = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
        fresh_args = base[:base.index(old_request)] + [fresh.isoformat()]
        code, stdout, stderr = run_cli(fresh_args)
        self.assertEqual(code, 0, stderr)
        self.assertIn("overdue=false", stdout)
        self.assertIn("status=pending", stdout)
        code, stdout, stderr = run_cli(base[:2] + ["--json"] + base[2:] + ["--sla-days", "30"])
        self.assertEqual(code, 1, stderr)
        payload = json.loads(stdout)
        self.assertEqual(payload["format"], compliance.DSAR_FORMAT)
        self.assertEqual(payload["status"], "pending")
        self.assertTrue(payload["overdue"])
        self.assertEqual(payload["due_at"], "2026-01-31T00:00:00+00:00")
        erase_args = list(base)
        erase_args[erase_args.index("export")] = "erase"
        with self.assertRaises(SystemExit) as caught:
            run_cli(erase_args)
        self.assertEqual(caught.exception.code, 2)
        bad_args = base[:base.index(old_request)] + ["2026-01-01"]
        code, _, stderr = run_cli(bad_args)
        self.assertNotEqual(code, 0)
        self.assertIn("requested_at must be an ISO-8601 timestamp with a timezone", stderr)
        out = self.home / "inventory.json"
        code, stdout, stderr = run_cli(
            ["--home", home, "compliance", "inventory", "--out", str(out)]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("compliance inventory written to {}".format(out), stdout)
        inventory = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(set(inventory), {"generated_at", "schema_version", "columns"})
        docs = (Path(__file__).resolve().parent.parent / "docs" / "COMPLIANCE.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("### DSAR SLA report", docs)


class RetentionProofTest(unittest.TestCase):
    NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)
    OLD = "2000-01-01T00:00:00+00:00"
    RECENT = "2026-12-01T00:00:00+00:00"
    KEYS = {
        "format", "generated_at", "older_than_days", "keep_recent_runs",
        "removed", "removed_total", "audit_id", "digest",
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _seed(self):
        runs, steps = [], []
        for index in range(11):
            ts = "2000-01-01T00:00:{:02d}+00:00".format(index)
            runs.append(("run-{:02d}".format(index), "x", "note.write", "{}",
                         "completed", "write", "allow", ts, ts))
            steps.append(("step-{:02d}".format(index), "run-{:02d}".format(index),
                          0, "executed", "{}", "", "h", ts))
        self.conn.executemany(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
            "created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?)", runs,
        )
        self.conn.executemany(
            "INSERT INTO run_steps(id, run_id, seq, kind, payload, prev_hash, "
            "hash, created_at) VALUES(?,?,?,?,?,?,?,?)", steps,
        )
        self.conn.executemany(
            "INSERT INTO events(id, ts, source, type, payload, hash) "
            "VALUES(?,?,?,?,?,?)",
            [("evt-old", self.OLD, "x", "y", "{}", "h"),
             ("evt-new", self.RECENT, "x", "y", "{}", "h")],
        )
        self.conn.executemany(
            "INSERT INTO messages(id, external_id, sender, subject, snippet, "
            "body, ts) VALUES(?,?,?,?,?,?,?)",
            [("msg-old", "e", "a", "s", "sn", "b", self.OLD),
             ("msg-new", "e2", "a", "s", "sn", "b", self.RECENT)],
        )
        self.conn.commit()

    def _run(self):
        return compliance.run_retention(
            self.conn, self.home, older_than_days=30,
            keep_recent_runs=10, now=self.NOW,
        )

    def _path(self):
        return self.home / compliance.RETENTION_PROOF_FILE

    def _write(self, path, data):
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def _digest(self, proof):
        payload = {key: value for key, value in proof.items() if key != "digest"}
        return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()

    def _err(self, path):
        with self.assertRaises(ValidationError) as caught:
            compliance.verify_retention_proof(self.conn, path)
        return str(caught.exception)

    def _cli(self, *argv):
        return run_cli(["--home", str(self.home)] + list(argv))

    def _clone_removed(self):
        clone = connect(self.home / "clone.sqlite")
        try:
            self.conn.backup(clone)
            raw = maintenance.prune(
                clone, older_than_days=30, keep_recent_runs=10, now=self.NOW
            )
            return {
                table: int(count)
                for table, count in sorted(raw.items()) if int(count) > 0
            }
        finally:
            clone.close()

    def test_retention_prunes_and_writes_proof_0600(self):
        self._seed()
        expected = self._clone_removed()
        before = self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        proof = self._run()
        path = self._path()
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), proof)
        self.assertEqual(set(proof), self.KEYS)
        self.assertEqual(proof["format"], compliance.RETAIN_FORMAT)
        self.assertEqual(proof["removed"], expected)
        self.assertEqual(proof["removed"]["runs"], 1)
        self.assertEqual(proof["removed"]["run_steps"], 1)
        self.assertEqual(proof["removed_total"], sum(proof["removed"].values()))
        self.assertEqual(proof["digest"], self._digest(proof))
        row = self.conn.execute(
            "SELECT action, detail FROM audit WHERE id = ?", (proof["audit_id"],)
        ).fetchone()
        self.assertEqual(row["action"], "compliance.retention")
        self.assertEqual(
            json.loads(row["detail"]),
            {"older_than_days": 30, "keep_recent_runs": 10,
             "removed": proof["removed"], "removed_total": proof["removed_total"]},
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0], before + 1
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM events WHERE id='evt-new'").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM messages WHERE id='msg-new'").fetchone()[0], 1
        )
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_verify_reads_proof_and_leaves_store_unchanged(self):
        self._seed()
        proof = self._run()
        path = self._path()
        before_bytes = path.read_bytes()
        before_audit = [
            tuple(row) for row in self.conn.execute("SELECT id, hash FROM audit ORDER BY rowid")
        ]
        before_events = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        expected = {
            "ok": True, "format": compliance.RETAIN_FORMAT,
            "removed_total": proof["removed_total"], "audit_id": proof["audit_id"],
            "older_than_days": 30, "keep_recent_runs": 10,
        }
        self.assertEqual(compliance.verify_retention_proof(self.conn, path), expected)
        self.assertEqual(compliance.verify_retention_proof(self.conn, path), expected)
        self.assertEqual(path.read_bytes(), before_bytes)
        self.assertEqual(
            [tuple(row) for row in self.conn.execute("SELECT id, hash FROM audit ORDER BY rowid")],
            before_audit,
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], before_events
        )
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_tampered_proof_digest_fails(self):
        self._seed()
        self._run()
        path = self._path()
        original = path.read_bytes()
        data = json.loads(original)
        data["removed_total"] += 1
        self._write(path, data)
        self.assertEqual(self._err(path), "retention proof digest mismatch")
        path.write_bytes(original[:-8])
        self.assertEqual(self._err(path), "retention proof is malformed")
        path.write_bytes(original)
        data = json.loads(original)
        data["format"] = "daythread.compliance.retention.other"
        self._write(path, data)
        self.assertEqual(self._err(path), "retention proof format mismatch")
        path.write_bytes(original)
        path.unlink()
        self.assertTrue(self._err(path).startswith("retention proof cannot be read"))

    def test_missing_or_tampered_audit_record_fails(self):
        self._seed()
        proof = self._run()
        path = self._path()
        row = self.conn.execute(
            "SELECT action, detail FROM audit WHERE id = ?", (proof["audit_id"],)
        ).fetchone()
        changed = json.loads(row["detail"])
        changed["removed_total"] += 1
        self.conn.execute(
            "UPDATE audit SET detail = ? WHERE id = ?",
            (json.dumps(changed), proof["audit_id"]),
        )
        self.conn.commit()
        self.assertEqual(self._err(path), "retention proof audit record mismatch")
        self.conn.execute(
            "UPDATE audit SET detail = ?, action = 'other.action' WHERE id = ?",
            (row["detail"], proof["audit_id"]),
        )
        self.conn.commit()
        self.assertEqual(self._err(path), "retention proof audit record mismatch")
        self.conn.execute(
            "UPDATE audit SET action = ? WHERE id = ?", (row["action"], proof["audit_id"])
        )
        self.conn.commit()
        self.conn.execute("DELETE FROM audit WHERE id = ?", (proof["audit_id"],))
        self.conn.commit()
        self.assertEqual(self._err(path), "retention proof audit record missing")

    def test_tampered_audit_chain_fails(self):
        self._seed()
        self._run()
        path = self._path()
        row = self.conn.execute(
            "SELECT rowid, hash FROM audit ORDER BY rowid LIMIT 1"
        ).fetchone()
        self.conn.execute(
            "UPDATE audit SET hash = 'tampered' WHERE rowid = ?", (row["rowid"],)
        )
        self.conn.commit()
        self.assertTrue(self._err(path).startswith("retention proof audit chain invalid"))
        self.assertFalse(obs.verify_audit(self.conn)["ok"])
        self.conn.execute(
            "UPDATE audit SET hash = ? WHERE rowid = ?", (row["hash"], row["rowid"])
        )
        self.conn.commit()
        self.assertTrue(compliance.verify_retention_proof(self.conn, path)["ok"])
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_recomputed_digest_with_wrong_counts_fails_audit_mismatch(self):
        self._seed()
        self._run()
        path = self._path()
        changed = json.loads(path.read_text(encoding="utf-8"))
        table = sorted(changed["removed"])[0]
        changed["removed"][table] += 1
        changed["removed_total"] = sum(changed["removed"].values())
        changed["digest"] = self._digest(changed)
        self._write(path, changed)
        self.assertEqual(self._err(path), "retention proof audit record mismatch")

    def test_cli_retention_run_and_verify_contract(self):
        self._seed()
        code, out, err = self._cli(
            "compliance", "retention", "--older-than", "30", "--keep-runs", "10"
        )
        self.assertEqual(code, 0, err)
        path = self._path()
        proof = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            out,
            "retention proof written to {} (removed {} rows, audit {})\n".format(
                path, proof["removed_total"], proof["audit_id"]
            ),
        )
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        before_bytes = path.read_bytes()
        before_audit = [
            tuple(row) for row in self.conn.execute("SELECT id, hash FROM audit ORDER BY rowid")
        ]
        before_events = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        self.conn.commit()
        code, out, err = self._cli(
            "--json", "compliance", "retention", "--verify", str(path)
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(set(result), {
            "ok", "format", "removed_total", "audit_id", "older_than_days",
            "keep_recent_runs",
        })
        self.assertEqual(
            (result["ok"], result["removed_total"], result["audit_id"], result["format"]),
            (True, proof["removed_total"], proof["audit_id"], compliance.RETAIN_FORMAT),
        )
        self.assertEqual(path.read_bytes(), before_bytes)
        self.assertEqual(
            [tuple(row) for row in self.conn.execute("SELECT id, hash FROM audit ORDER BY rowid")],
            before_audit,
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], before_events
        )
        code, out, err = self._cli(
            "compliance", "retention", "--verify", str(path)
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(
            out,
            "retention proof OK: removed {} rows, audit {}\n".format(
                proof["removed_total"], proof["audit_id"]
            ),
        )
        tampered = json.loads(before_bytes)
        tampered["removed_total"] += 1
        self._write(path, tampered)
        code, out, err = self._cli(
            "compliance", "retention", "--verify", str(path)
        )
        self.assertNotEqual(code, 0)
        self.assertIn("error: retention proof digest mismatch", err)
        path.write_bytes(before_bytes)
        other = self.home / "other-proof.json"
        code, out, err = self._cli(
            "compliance", "retention", "--verify", str(path), "--out", str(other)
        )
        self.assertNotEqual(code, 0)
        self.assertIn("error: --verify cannot be combined with prune options", err)
        self.assertFalse(other.exists())
        self.assertEqual(path.read_bytes(), before_bytes)
        path.unlink()
        self.conn.commit()
        custom = self.home / "custom-proof.json"
        code, out, err = self._cli(
            "compliance", "retention", "--older-than", "30", "--keep-runs", "10",
            "--out", str(custom),
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(custom.exists())
        self.assertEqual(custom.stat().st_mode & 0o777, 0o600)
        self.assertFalse(path.exists())

    def test_invalid_prune_arguments_refused(self):
        self._seed()
        path = self._path()
        before_audit = self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        cases = (
            ({"older_than_days": -1}, "older_than_days must be a non-negative integer"),
            ({"older_than_days": True}, "older_than_days must be a non-negative integer"),
            ({"keep_recent_runs": -1}, "keep_recent_runs must be a non-negative integer"),
            ({"keep_recent_runs": True}, "keep_recent_runs must be a non-negative integer"),
            ({"keep_recent_runs": "10"}, "keep_recent_runs must be a non-negative integer"),
        )
        for kwargs, message in cases:
            with self.assertRaises(ValidationError) as caught:
                compliance.run_retention(
                    self.conn, self.home,
                    older_than_days=kwargs.get("older_than_days", 30),
                    keep_recent_runs=kwargs.get("keep_recent_runs", 10),
                    now=self.NOW,
                )
            self.assertEqual(str(caught.exception), message)
            self.assertFalse(path.exists())
            self.assertEqual(
                self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0],
                before_audit,
            )
            self.assertEqual(
                self.conn.execute("SELECT COUNT(*) FROM events WHERE id='evt-old'").fetchone()[0],
                1,
            )
        code, out, err = self._cli("compliance", "retention", "--older-than", "-1")
        self.assertNotEqual(code, 0)
        self.assertIn("error: older_than_days must be a non-negative integer", err)
        self.assertFalse(path.exists())


class DpiaEgressUrlRedactionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _settings(self, pairs):
        for key, value in pairs:
            set_setting(self.conn, key, value)
        self.conn.commit()
        return compliance.dpia(self.conn)["egress_points"]["settings"]

    def test_dpia_redacts_url_userinfo_and_query_secrets(self):
        self.assertEqual(
            compliance._DPIA_URL_SETTINGS,
            ("model.base_url", "audit.sink.endpoint", "otel.endpoint"),
        )
        settings = self._settings(
            (
                (
                    "model.base_url",
                    "https://alice:URLSECRET_9f2a@api.example.test/v1",
                ),
                (
                    "audit.sink.endpoint",
                    "https://siem.example.test/v1/logs"
                    "?access_token=AUDITSECRET_4b7c&mode=live",
                ),
                (
                    "otel.endpoint",
                    "https://otel.example.test/v1/traces"
                    "?api_key=OTELSECRET_3c8d#frag",
                ),
            )
        )
        self.assertEqual(
            settings,
            {
                "model.base_url": "https://api.example.test/v1",
                "audit.sink.endpoint": (
                    "https://siem.example.test/v1/logs"
                    "?access_token=REDACTED&mode=live"
                ),
                "otel.endpoint": (
                    "https://otel.example.test/v1/traces?api_key=REDACTED"
                ),
            },
        )

    def test_dpia_url_allowlist_and_semicolon_separator(self):
        settings = self._settings(
            (
                (
                    "model.base_url",
                    "https://host/path?key=SECRET_KEY_123&mode=live"
                    "&version=2&api-version=2024-01",
                ),
                (
                    "audit.sink.endpoint",
                    "https://host/path?auth=SECRET_AUTH_123"
                    "&access_key=SECRET_ACCESS_789",
                ),
                (
                    "otel.endpoint",
                    "https://host/path?mode=live;access_token=SECRET_SEMI_456",
                ),
            )
        )
        self.assertEqual(
            settings["model.base_url"],
            "https://host/path?key=REDACTED&mode=live&version=2"
            "&api-version=2024-01",
        )
        self.assertEqual(
            settings["audit.sink.endpoint"],
            "https://host/path?auth=REDACTED&access_key=REDACTED",
        )
        self.assertEqual(
            settings["otel.endpoint"],
            "https://host/path?mode=live&access_token=REDACTED",
        )

    def test_dpia_url_helper_is_idempotent_and_fails_closed(self):
        for value in (
            "https://host/path",
            "https://host/path?mode=live&version=2",
        ):
            self.assertEqual(
                compliance._dpia_setting_value("model.base_url", value), value
            )
        for value in ("not a url", "https://", "//host/path"):
            self.assertEqual(
                compliance._dpia_setting_value("model.base_url", value),
                "[invalid URL]",
            )
        self.assertEqual(
            compliance._dpia_setting_value(
                "model.base_url",
                "https://host/path?api_key=SECRET#frag",
            ),
            "https://host/path?api_key=REDACTED",
        )
        self.assertEqual(
            compliance._dpia_setting_value("otel.enabled", "true"), "true"
        )
        for value in (
            "https://alice:URLSECRET_9f2a@api.example.test/v1",
            "https://siem.example.test/v1/logs"
            "?access_token=AUDITSECRET_4b7c&mode=live",
            "https://otel.example.test/v1/traces"
            "?api_key=OTELSECRET_3c8d#frag",
            "https://host/path?mode=live;access_token=SECRET_SEMI_456",
            "https://host/path?mode=live&version=2",
            "not a url",
            "[invalid URL]",
        ):
            once = compliance._dpia_setting_value("model.base_url", value)
            self.assertEqual(
                compliance._dpia_setting_value("model.base_url", once), once
            )

    def test_dpia_url_case_blank_values_and_malformed_inputs(self):
        self.assertEqual(
            compliance._dpia_setting_value(
                "model.base_url",
                "https://host/path?MODE=live&Version=2&Api-Version=2024-01",
            ),
            "https://host/path?MODE=live&Version=2&Api-Version=2024-01",
        )
        self.assertEqual(
            compliance._dpia_setting_value(
                "model.base_url",
                "https://host/path?mode=&token=&x",
            ),
            "https://host/path?mode=&token=REDACTED&x=REDACTED",
        )
        for value in ("http://[::1", "http://[bad"):
            self.assertEqual(
                compliance._dpia_setting_value("model.base_url", value),
                "[invalid URL]",
            )

    def test_dpia_document_never_contains_url_secrets(self):
        self._settings(
            (
                (
                    "model.base_url",
                    "https://alice:URLSECRET_9f2a@api.example.test/v1",
                ),
                (
                    "audit.sink.endpoint",
                    "https://siem.example.test/v1/logs"
                    "?access_token=AUDITSECRET_4b7c&mode=live",
                ),
                (
                    "otel.endpoint",
                    "https://otel.example.test/v1/traces"
                    "?api_key=OTELSECRET_3c8d#frag",
                ),
            )
        )
        rendered = json.dumps(compliance.dpia(self.conn))
        for secret in ("URLSECRET_9f2a", "AUDITSECRET_4b7c", "OTELSECRET_3c8d"):
            self.assertNotIn(secret, rendered)
        self.assertIn("https://api.example.test/v1", rendered)

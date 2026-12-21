import base64
import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import crypto, updater
from daythread.cli import main
from daythread.errors import ValidationError

ARCH = "aarch64-apple-darwin"
LINUX = "x86_64-unknown-linux-gnu"


class UpdateManifestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.seed, self.public = crypto.generate_ed25519_keypair()
        self.base = {"format": updater.FORMAT, "version": "0.10.0", "artifacts": {
            ARCH: {"url": "https://example.test/mac.dmg", "sha256": "a" * 64, "size_bytes": 123},
            LINUX: {"url": "https://example.test/linux.AppImage", "sha256": "b" * 64, "size_bytes": 456}},
            "published_at": "2026-01-05T00:00:00Z", "notes": "release notes", "channel": "stable"}

    def _sign(self, payload=None, seed=None):
        payload = copy.deepcopy(payload if payload is not None else self.base)
        payload.pop("signature", None)
        payload.pop("signature_alg", None)
        canonical = json.dumps({k: v for k, v in payload.items() if k != "public_key"},
                               sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        signed = dict(payload)
        signed["signature_alg"] = "ed25519"
        signed["signature"] = base64.b64encode(crypto.sign(seed or self.seed, canonical)).decode("ascii")
        return signed

    def _files(self, manifest, key_text=None):
        mpath, kpath = self.dir / "manifest.json", self.dir / "key.txt"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        kpath.write_text(key_text or base64.b64encode(self.public).decode("ascii") + "\n", encoding="utf-8")
        return str(mpath), str(kpath)

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _invalid(self, manifest, needle, key=None):
        with self.assertRaises(ValidationError) as ctx:
            updater.verify_manifest(manifest, self.public if key is None else key)
        self.assertIn(needle, str(ctx.exception))

    def _cli_error(self, argv, needle):
        rc, _, err = self._run(argv)
        self.assertNotEqual(rc, 0)
        self.assertIn(needle, err)
        self.assertNotIn("Traceback", err)

    def test_valid_signed_manifest_verifies(self):
        signed = self._sign()
        verified = updater.verify_manifest(signed, self.public)
        self.assertTrue(verified["signature_ok"])
        self.assertEqual((verified["version"], sorted(verified["artifacts"])), ("0.10.0", [ARCH, LINUX]))
        self.assertEqual((verified["published_at"], verified["notes"]), ("2026-01-05T00:00:00Z", "release notes"))
        payload = {k: v for k, v in signed.items() if k not in ("signature", "signature_alg", "public_key")}
        release_rule = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertEqual(updater.canonical_manifest_bytes(signed), release_rule)
        self.assertTrue(crypto.verify(self.public, release_rule, base64.b64decode(signed["signature"])))
        mpath, kpath = self._files(signed)
        rc, out, err = self._run(["--json", "update", "verify", "--manifest", mpath, "--public-key", kpath])
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(json.loads(out), {"ok": True, "format": updater.FORMAT, "version": "0.10.0", "artifacts": [ARCH, LINUX]})
        rc, out, _ = self._run(["update", "verify", "--manifest", mpath, "--public-key", kpath])
        self.assertEqual((rc, out.strip()), (0, "update manifest OK: version 0.10.0 (2 artifacts)"))

    def test_tampered_manifest_fails_signature(self):
        signed = self._sign()
        for path, value in ((("version",), "0.11.0"), (("artifacts", ARCH, "url"), "https://example.test/evil.dmg"),
                            (("artifacts", ARCH, "sha256"), "c" * 64), (("artifacts", ARCH, "size_bytes"), 124)):
            item = node = copy.deepcopy(signed)
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            self._invalid(item, "signature mismatch")
        mpath, kpath = self._files(item)
        self._cli_error(["--json", "update", "verify", "--manifest", mpath, "--public-key", kpath], "signature mismatch")

    def test_wrong_key_and_unsigned_manifest_fail(self):
        other_seed, other_public = crypto.generate_ed25519_keypair()
        signed = self._sign()
        self._invalid(signed, "signature mismatch", key=other_public)
        unsigned = {**signed}
        del unsigned["signature"]
        self._invalid(unsigned, "signature")
        self._invalid({**signed, "signature_alg": "rsa"}, "signature_alg")
        embedded = self._sign({**self.base, "public_key": base64.b64encode(self.public).decode()}, seed=other_seed)
        self._invalid(embedded, "signature mismatch")
        self.assertTrue(updater.verify_manifest(embedded, other_public)["signature_ok"])

    def test_malformed_signature_or_key_fails(self):
        signed = self._sign()
        for bad in ("not base64!!!", base64.b64encode(b"x" * 32).decode()):
            self._invalid({**signed, "signature": bad}, "signature")
        for bad_key in (b"short", base64.b64encode(b"x" * 31).decode(), "!!!", 123):
            self._invalid(signed, "invalid public key", key=bad_key)

    def test_manifest_schema_rejections(self):
        for key, bad, needle in (("format", "daythread.update.v2", "format"), ("version", "v1.2.3", "version"),
                                 ("version", "1.2", "version"),
                                 ("version", 123, "version"),
                                 ("published_at", "not-a-date", "published_at"), ("published_at", "2026-01-05T00:00:00+08:00", "published_at"),
                                 ("published_at", "2026-01-05T00:00:00", "published_at"), ("notes", 5, "notes")):
            payload = copy.deepcopy(self.base)
            payload[key] = bad
            self._invalid(self._sign(payload), needle)
        self._invalid(self._sign({**self.base, "artifacts": {}}), "artifacts")
        for field, bad in (("url", "http://example.test/mac.dmg"), ("url", "/mac.dmg"), ("sha256", "A" * 64),
                           ("sha256", "abc"), ("size_bytes", 0), ("size_bytes", -1), ("size_bytes", True)):
            payload = copy.deepcopy(self.base)
            payload["artifacts"][ARCH][field] = bad
            self._invalid(self._sign(payload), field)

    def test_version_parse_and_compare(self):
        self.assertEqual(updater.parse_version("0.10.0"), (0, 10, 0))
        self.assertGreater(updater.compare_versions("0.10.0", "0.9.0"), 0)
        self.assertEqual(updater.compare_versions("1.2.3", "1.2.3"), 0)
        self.assertLess(updater.compare_versions("1.2.3", "1.2.4"), 0)
        for bad in ("v1.2.3", "1.2", "1.2.3.4", "1.2.x", "", 123, True, None):
            with self.assertRaises(ValidationError) as ctx:
                updater.parse_version(bad)
            self.assertIn("version", str(ctx.exception))

    def test_check_update_decisions_and_missing_platform(self):
        signed = self._sign()
        newer = updater.check_update("0.9.0", signed, ARCH, self.public)
        self.assertEqual((newer["update_available"], newer["current"], newer["version"], newer["platform"]), (True, "0.9.0", "0.10.0", ARCH))
        self.assertEqual(newer["artifact"], {"url": "https://example.test/mac.dmg", "sha256": "a" * 64, "size_bytes": 123})
        for current in ("0.10.0", "0.11.0"):
            decision = updater.check_update(current, signed, ARCH, self.public)
            self.assertEqual((decision["update_available"], decision["artifact"]), (False, None))
        with self.assertRaises(ValidationError) as ctx:
            updater.check_update("0.9.0", signed, "x86_64-pc-windows-msvc", self.public)
        for needle in ("x86_64-pc-windows-msvc", ARCH, LINUX):
            self.assertIn(needle, str(ctx.exception))
        with self.assertRaises(ValidationError) as ctx:
            updater.check_update("bad", signed, ARCH, self.public)
        self.assertIn("current", str(ctx.exception))
        for platform in ("", None, 5):
            with self.assertRaises(ValidationError) as ctx:
                updater.check_update("0.9.0", signed, platform, self.public)
            self.assertIn("platform", str(ctx.exception))

    def test_cli_contract(self):
        signed = self._sign()
        mpath, kpath = self._files(signed)
        base = ["update", "verify", "--manifest", mpath, "--public-key", kpath]
        rc, out, err = self._run(["--json"] + base)
        self.assertEqual((rc, err, json.loads(out)),
                         (0, "", {"ok": True, "format": updater.FORMAT, "version": "0.10.0", "artifacts": [ARCH, LINUX]}))
        rc, out, err = self._run(base + ["--current", "0.9.0", "--platform", ARCH, "--json"])
        doc = json.loads(out)
        self.assertEqual((rc, err, doc["ok"], doc["update_available"], doc["platform"]), (0, "", True, True, ARCH))
        self.assertEqual(doc["artifact"], {"url": "https://example.test/mac.dmg", "sha256": "a" * 64, "size_bytes": 123})
        rc, out, _ = self._run(base + ["--current", "0.9.0", "--platform", ARCH])
        self.assertEqual((rc, out.strip()), (0, "update available: 0.9.0 -> 0.10.0 for " + ARCH))
        rc, out, _ = self._run(base + ["--current", "0.10.0", "--platform", ARCH])
        self.assertEqual((rc, out.strip()), (0, "up to date: 0.10.0 (manifest 0.10.0)"))
        for extra in (["--current", "0.9.0"], ["--platform", ARCH]):
            self._cli_error(base + extra, "--current and --platform")
        missing = ["update", "verify", "--manifest", str(self.dir / "missing.json"), "--public-key", kpath]
        self._cli_error(missing, "cannot be read")
        badjson = self.dir / "bad.json"
        badjson.write_text("{not json", encoding="utf-8")
        self._cli_error(["update", "verify", "--manifest", str(badjson), "--public-key", kpath], "not valid JSON")
        _, other_public = crypto.generate_ed25519_keypair()
        (self.dir / "key.txt").write_text(base64.b64encode(other_public).decode(), encoding="utf-8")
        self._cli_error(["--json", "update", "verify", "--manifest", mpath, "--public-key", kpath], "signature mismatch")
        (self.dir / "key.txt").write_text("!!!", encoding="utf-8")
        self._cli_error(["update", "verify", "--manifest", mpath, "--public-key", kpath], "invalid public key")
        (self.dir / "key.txt").write_text(base64.b64encode(self.public).decode(), encoding="utf-8")
        home = self.dir / "fresh-home"
        before = sorted(os.listdir(self.dir))
        rc, _, err = self._run(["--home", str(home), "--json"] + base)
        self.assertEqual((rc, err), (0, ""))
        self.assertFalse(home.exists())
        self.assertEqual(sorted(os.listdir(self.dir)), before)

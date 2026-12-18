"""#114 slice 1: keychain root-key storage, explicit fallback and `dt keys`."""

import base64
import io
import json
import os
import stat
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import crypto, keychain, sensitivity
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.errors import (
    KeyUnavailable,
    RootKeyMismatch,
    ValidationError,
)

ACCOUNT = "master:{}"


def _ok(stdout=""):
    return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")


class FakeBackend(keychain.KeychainBackend):
    mechanism = "linux-secret-tool"

    def __init__(self, available=True, value=None, fail_after_write=False):
        self.is_available = available
        self.value = value
        self.fail_after_write = fail_after_write
        self.set_calls = 0
        self.deleted = 0

    def available(self):
        return self.is_available

    def get(self):
        if self.fail_after_write and self.set_calls:
            return None
        return self.value

    def set(self, key):
        self.set_calls += 1
        self.value = bytes(key)

    def delete(self):
        self.deleted += 1
        self.value = None


class KeychainBackendTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        self.key = os.urandom(32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_macos_security_argv_and_roundtrip(self):
        value = base64.b64encode(self.key).decode("ascii")
        holder = {}

        def runner(argv, **kwargs):
            holder.setdefault("calls", []).append((argv, kwargs))
            command = argv[1]
            if command == "add-generic-password":
                holder["value"] = argv[-1]
                return _ok()
            if command == "find-generic-password":
                if "value" not in holder:
                    return types.SimpleNamespace(returncode=44, stdout="", stderr="")
                return _ok(holder["value"] + "\n")
            if command == "delete-generic-password":
                holder.pop("value", None)
                return _ok()
            raise AssertionError("unexpected security command: {}".format(command))

        backend = keychain.MacOSSecurityBackend(self.home, runner=runner)
        self.assertEqual(backend.mechanism, "macos-security")
        self.assertIsNone(backend.get())
        backend.set(self.key)
        self.assertEqual(backend.get(), self.key)
        backend.delete()
        self.assertIsNone(backend.get())
        account = ACCOUNT.format(keychain.home_key_id(self.home))
        calls = holder["calls"]
        self.assertEqual(calls[1][0], ["/usr/bin/security", "add-generic-password", "-U", "-a", account, "-s", "daythread", "-w", value])
        self.assertEqual(calls[2][0], ["/usr/bin/security", "find-generic-password", "-a", account, "-s", "daythread", "-w"])
        self.assertEqual(calls[3][0], ["/usr/bin/security", "delete-generic-password", "-a", account, "-s", "daythread"])
        self.assertTrue(all(call[1]["input"] is None for call in holder["calls"]))

    def test_linux_secret_tool_stdin_roundtrip(self):
        value = base64.b64encode(self.key).decode("ascii")
        holder = {}

        def runner(argv, **kwargs):
            holder.setdefault("calls", []).append((argv, kwargs))
            command = argv[1]
            if command == "store":
                holder["value"] = kwargs["input"].strip()
                return _ok()
            if command == "lookup":
                if "value" not in holder:
                    return types.SimpleNamespace(returncode=1, stdout="", stderr="")
                return _ok(holder["value"] + "\n")
            if command == "clear":
                holder.pop("value", None)
                return _ok()
            raise AssertionError("unexpected secret-tool command: {}".format(command))

        backend = keychain.LinuxSecretToolBackend(self.home, runner=runner)
        self.assertEqual(backend.mechanism, "linux-secret-tool")
        self.assertIsNone(backend.get())
        backend.set(self.key)
        self.assertEqual(backend.get(), self.key)
        backend.delete()
        self.assertIsNone(backend.get())
        account = ACCOUNT.format(keychain.home_key_id(self.home))
        calls = holder["calls"]
        self.assertEqual(calls[1][0], ["secret-tool", "store", "--label=daythread root key", "service", "daythread", "account", account])
        self.assertEqual(calls[1][1]["input"], value + "\n")
        self.assertEqual(calls[2][0], ["secret-tool", "lookup", "service", "daythread", "account", account])
        self.assertNotIn(value, " ".join(holder["calls"][1][0]))

    def test_windows_credential_manager_roundtrip(self):
        class FakeApi:
            def __init__(self):
                self.data = {}
                self.reads = []

            def read(self, target):
                self.reads.append(target)
                return self.data.get(target)

            def write(self, target, blob):
                self.data[target] = bytes(blob)

            def delete(self, target):
                self.data.pop(target, None)

        api = FakeApi()
        backend = keychain.WindowsCredentialManagerBackend(self.home, api=api)
        self.assertEqual(backend.mechanism, "windows-credential-manager")
        self.assertTrue(backend.available())
        self.assertIsNone(backend.get())
        backend.set(self.key)
        target = "Daythread:" + ACCOUNT.format(keychain.home_key_id(self.home))
        self.assertEqual(api.reads[-1], target)
        self.assertEqual(base64.b64decode(api.data[target]), self.key)
        self.assertEqual(backend.get(), self.key)
        backend.delete()
        self.assertIsNone(backend.get())


class KeychainPolicyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def use(self, backend):
        patcher = mock.patch("daythread.keychain.default_backend", return_value=backend)
        patcher.start()
        self.addCleanup(patcher.stop)
        return backend

    def run_cli(self, home, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--home", str(home), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_auto_uses_keychain_when_present(self):
        key = os.urandom(32)
        backend = self.use(FakeBackend(available=True, value=key))
        self.assertEqual(crypto.load_master_key_material(self.home, self.conn), key)
        self.assertEqual(backend.set_calls, 0)
        self.assertFalse((self.home / "master.key").exists())

    def test_auto_fallback_uses_file_and_status(self):
        self.use(FakeBackend(available=False))
        key = crypto.load_master_key_material(self.home, self.conn)
        self.assertEqual(len(key), 32)
        self.assertEqual(stat.S_IMODE((self.home / "master.key").stat().st_mode), 0o600)
        status = crypto.inspect_root_key(self.home)
        self.assertEqual((status["storage"], status["mechanism"]), ("fallback", "file"))
        self.assertTrue(status["fallback_file_present"])
        self.assertEqual(status["home_key_id"], keychain.home_key_id(self.home))
        self.assertNotIn(base64.b64encode(key).decode("ascii"), json.dumps(status))

    def test_keychain_mode_unavailable_fails_closed_without_file(self):
        self.use(FakeBackend(available=False))
        set_setting(self.conn, "key.storage", "keychain")
        with self.assertRaises(KeyUnavailable) as caught:
            crypto.load_master_key_material(self.home, self.conn)
        self.assertEqual(caught.exception.code, "key_unavailable")
        self.assertEqual(caught.exception.status, 503)
        with self.assertRaises(KeyUnavailable):
            crypto.load_or_create_master_key(self.home, self.conn)
        with self.assertRaises(KeyUnavailable):
            crypto.SecretVault(self.conn, self.home)
        self.assertFalse((self.home / "master.key").exists())
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM secrets").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM sensitive_keys").fetchone()[0], 0)
        set_setting(self.conn, "key.storage", "bogus")
        with self.assertRaises(ValidationError):
            crypto.load_master_key_material(self.home, self.conn)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_keys_status_json_and_no_secret_material(self):
        key = os.urandom(32)
        backend = self.use(FakeBackend(available=True, value=key))
        ring = sensitivity.SensitiveKeyRing(self.conn, self.home)
        ring.ensure_key("health")
        ring.ensure_key("secret")
        code, out, err = self.run_cli(self.home, "--json", "keys", "status")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(set(payload), {"root_key", "versions"})
        self.assertEqual(payload["root_key"], {
            "storage": "keychain", "mechanism": "linux-secret-tool",
            "home_key_id": keychain.home_key_id(self.home), "fallback_file_present": False,
        })
        self.assertEqual(payload["versions"]["health"]["active_version"], 1)
        self.assertEqual(payload["versions"]["secret"]["active_version"], 1)
        self.assertEqual(len(payload["versions"]["health"]["versions"]), 1)
        self.assertEqual(backend.set_calls, 0)
        self.assertNotIn(base64.b64encode(key).decode("ascii"), out + err)
        self.assertNotIn(key.hex(), out + err)
        db_text = " ".join(
            [r[0] or "" for r in self.conn.execute("SELECT detail FROM audit")]
            + [r[0] for r in self.conn.execute("SELECT name || '=' || value FROM metrics")]
            + [r[0] for r in self.conn.execute("SELECT key || '=' || value FROM settings")]
        )
        self.assertNotIn(base64.b64encode(key).decode("ascii"), db_text)
        self.assertNotIn(key.hex(), db_text)

        missing = Path(self.tmp.name) / "missing-home"
        missing.mkdir()
        self.use(FakeBackend(available=True))
        code, out, err = self.run_cli(missing, "keys", "status", "--json")
        self.assertEqual(code, 0)
        root = json.loads(out)["root_key"]
        self.assertEqual((root["storage"], root["mechanism"]), ("missing", "none"))

        fallback_home = Path(self.tmp.name) / "fallback-home"
        fallback_home.mkdir()
        (fallback_home / "master.key").write_bytes(os.urandom(32))
        code, out, err = self.run_cli(fallback_home, "keys", "status", "--json")
        self.assertEqual(code, 0)
        root = json.loads(out)["root_key"]
        self.assertEqual(root["storage"], "fallback")
        self.assertTrue(root["fallback_file_present"])

    def test_conflicting_sources_refused(self):
        backend = self.use(FakeBackend(available=True, value=os.urandom(32)))
        (self.home / "master.key").write_bytes(os.urandom(32))
        with self.assertRaises(RootKeyMismatch) as caught:
            crypto.load_master_key_material(self.home, self.conn)
        self.assertEqual((caught.exception.code, caught.exception.status), ("root_key_mismatch", 409))
        self.assertEqual(crypto.inspect_root_key(self.home)["storage"], "conflict")
        set_setting(self.conn, "key.storage", "keychain")
        with self.assertRaises(RootKeyMismatch):
            crypto.load_master_key_material(self.home, self.conn)
        self.assertEqual(backend.set_calls, 0)


if __name__ == "__main__":
    unittest.main()

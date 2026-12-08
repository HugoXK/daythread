"""``dt config show`` masks secret-valued settings (#431)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from daythread.cli import main


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ConfigShowRedactionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _set(self, key, value):
        code, out, err = run_cli(["--home", self.home, "config", "set", key, value])
        self.assertEqual(code, 0, err)
        return out

    def test_the_set_confirmation_does_not_echo_a_secret(self):
        out = self._set("audit.sink.token", "s3cr3t-siem-bearer")
        self.assertNotIn("s3cr3t-siem-bearer", out)
        self.assertIn("audit.sink.token = [REDACTED]", out)

    def test_show_masks_the_value_and_keeps_the_key(self):
        secret = "s3cr3t-siem-bearer"
        self._set("audit.sink.token", secret)
        self._set("budget.max_steps", "5")

        code, out, err = run_cli(["--home", self.home, "config", "show"])
        self.assertEqual(code, 0, err)
        self.assertNotIn(secret, out)
        self.assertIn("audit.sink.token", out)
        self.assertIn("[REDACTED]", out)
        # A non-secret setting is still shown in full.
        self.assertIn("budget.max_steps", out)
        self.assertIn("5", out)

    def test_json_masks_every_sensitive_marker(self):
        self._set("audit.sink.token", "bearer-1")
        self._set("oauth.github.client_secret_ref", "env:GH")
        self._set("api.password", "hunter2")
        self._set("model.egress", "local_only")

        code, out, err = run_cli(
            ["--home", self.home, "--json", "config", "show"]
        )
        self.assertEqual(code, 0, err)
        settings = json.loads(out)
        for key in (
            "audit.sink.token",
            "oauth.github.client_secret_ref",
            "api.password",
        ):
            self.assertEqual(settings[key], "[REDACTED]", key)
        self.assertEqual(settings["model.egress"], "local_only")

    def test_a_client_id_is_not_mistaken_for_a_secret(self):
        self._set("oauth.google.client_id", "public-client-id")

        code, out, err = run_cli(["--home", self.home, "config", "show"])
        self.assertEqual(code, 0, err)
        self.assertIn("public-client-id", out)

    def test_limits_and_switches_that_contain_token_are_not_hidden(self):
        self._set("budget.max_tokens", "1000")
        self._set("api.ui_embed_token", "0")
        self._set("oauth.google.token_url", "https://oauth.example.test/token")

        code, out, err = run_cli(["--home", self.home, "config", "show"])
        self.assertEqual(code, 0, err)
        self.assertNotIn("[REDACTED]", out)
        self.assertIn("1000", out)
        self.assertIn("https://oauth.example.test/token", out)

    def test_reveal_prints_the_value_on_request(self):
        secret = "s3cr3t-siem-bearer"
        self._set("audit.sink.token", secret)

        code, out, err = run_cli(
            ["--home", self.home, "config", "show", "--reveal"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn(secret, out)

        code, out, err = run_cli(
            ["--home", self.home, "--json", "config", "show", "--reveal"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["audit.sink.token"], secret)


if __name__ == "__main__":
    unittest.main()

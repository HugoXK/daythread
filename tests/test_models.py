import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import controls, crypto, models
from daythread.db import connect, init_db, set_setting
from daythread.errors import BudgetExceededError, ProviderError, ValidationError


class FailingProvider:
    name = "test.fail"
    local = True

    def complete(self, model, messages, temperature, max_tokens):
        raise RuntimeError("boom")


class FlakyProvider:
    name = "test.flaky"
    local = True

    def __init__(self):
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("transient")
        return models.ModelResponse("recovered", self.name, model)


class RemoteProvider:
    name = "test.remote"
    local = False

    def complete(self, model, messages, temperature, max_tokens):
        return models.ModelResponse("remote", self.name, model)


class ModelsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_echo_provider(self):
        gateway = models.ModelGateway(self.conn)
        response = gateway.chat([{"role": "user", "content": "hello"}])
        self.assertEqual(response.text, "echo: hello")
        self.assertEqual(response.provider, "local.echo")
        self.assertFalse(response.cached)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_cache_hit_is_encrypted(self):
        gateway = models.ModelGateway(self.conn, home=Path(self.tmp.name))
        messages = [{"role": "user", "content": "cached-secret"}]
        first = gateway.chat(messages)
        second = gateway.chat(messages)
        self.assertFalse(first.cached)
        self.assertTrue(second.cached)
        rows = self.conn.execute("SELECT cached FROM model_usage ORDER BY ts").fetchall()
        self.assertEqual([row["cached"] for row in rows], [0, 1])
        cached = self.conn.execute("SELECT response FROM model_cache").fetchone()["response"]
        self.assertNotIn("cached-secret", cached)

    def test_budget(self):
        set_setting(self.conn, "model.daily_token_budget", "1")
        gateway = models.ModelGateway(self.conn)
        gateway.chat([{"role": "user", "content": "one"}], use_cache=False)
        with self.assertRaises(BudgetExceededError):
            gateway.chat([{"role": "user", "content": "two"}], use_cache=False)

    def test_fallback(self):
        set_setting(self.conn, "model.provider", "test.fail")
        set_setting(self.conn, "model.fallback", "local.echo")
        gateway = models.ModelGateway(self.conn, {"test.fail": FailingProvider()})
        response = gateway.chat([{"role": "user", "content": "fallback"}])
        self.assertEqual(response.text, "echo: fallback")
        self.assertEqual(response.provider, "local.echo")

    def test_openai_provider_with_fake_transport(self):
        def opener(request):
            return json.dumps(
                {
                    "model": "fake-1",
                    "choices": [{"message": {"content": "hello from fake"}}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 4},
                }
            ).encode("utf-8")

        provider = models.OpenAICompatibleProvider(
            "https://example.invalid/v1", "test-key", opener=opener
        )
        response = provider.complete("fake-1", [{"role": "user", "content": "hi"}], 0.0, 16)
        self.assertEqual(response.text, "hello from fake")
        self.assertEqual(response.prompt_tokens, 3)
        self.assertEqual(response.completion_tokens, 4)

    def test_invalid_messages(self):
        gateway = models.ModelGateway(self.conn)
        with self.assertRaises(ValidationError):
            gateway.chat([])
        with self.assertRaises(ValidationError):
            gateway.chat([{"role": "invalid", "content": "x"}])

    def test_unknown_provider(self):
        set_setting(self.conn, "model.provider", "nope")
        gateway = models.ModelGateway(self.conn)
        with self.assertRaises(ProviderError):
            gateway.chat([{"role": "user", "content": "x"}])
        rows = self.conn.execute("SELECT ok FROM model_usage").fetchall()
        self.assertEqual([row["ok"] for row in rows], [0])

    def test_stream_echo(self):
        gateway = models.ModelGateway(self.conn)
        chunks = list(gateway.stream([{"role": "user", "content": "hello stream"}]))
        self.assertIn("echo:", "".join(chunks))

    def test_openai_sse_stream(self):
        def opener(request):
            return (
                b'data: {"choices":[{"delta":{"content":"hel"}}]}\n\n'
                b'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
                b"data: [DONE]\n\n"
            )

        provider = models.OpenAICompatibleProvider(
            "https://example.invalid/v1", "key", opener=opener
        )
        chunks = list(provider.stream("m", [{"role": "user", "content": "x"}], 0, 16))
        self.assertEqual("".join(chunks), "hello")

    def test_retry(self):
        set_setting(self.conn, "model.provider", "test.flaky")
        set_setting(self.conn, "model.retry_attempts", "2")
        set_setting(self.conn, "model.retry_backoff", "0")
        provider = FlakyProvider()
        gateway = models.ModelGateway(self.conn, {"test.flaky": provider})
        response = gateway.chat([{"role": "user", "content": "x"}])
        self.assertEqual(response.text, "recovered")
        self.assertEqual(provider.calls, 2)

    def test_egress_local_only(self):
        set_setting(self.conn, "model.provider", "test.remote")
        set_setting(self.conn, "model.egress", "local_only")
        gateway = models.ModelGateway(self.conn, {"test.remote": RemoteProvider()})
        with self.assertRaises(ProviderError):
            gateway.chat([{"role": "user", "content": "x"}])

    def test_list_models(self):
        data = models.list_models(self.conn)
        self.assertEqual(data["config"]["provider"], "local.echo")
        self.assertIn("local.echo", data["providers"])


class CountingRemoteProvider:
    name = "test.remote"
    local = False

    def __init__(self):
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        return models.ModelResponse("remote", self.name, model)


class SafeModeEgressTest(unittest.TestCase):
    """#358: safe mode is forced at the decision point.

    `enter_safe_mode` writes `model.egress=local_only`, but the review at
    `850a7f3` showed that a stored `model.egress=allow` made `config()` return
    `allow` and a remote provider was called once.  These tests count provider
    calls, so the assertion is "zero outbound calls", not just a message.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "model.provider", "test.remote")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _gateway(self):
        provider = CountingRemoteProvider()
        return models.ModelGateway(self.conn, {"test.remote": provider}), provider

    def test_stored_egress_allow_cannot_widen_safe_mode(self):
        set_setting(self.conn, "model.egress", "allow")
        controls.enter_safe_mode(self.conn)
        # The transition writes local_only, but a later write must not win.
        set_setting(self.conn, "model.egress", "allow")
        gateway, provider = self._gateway()
        self.assertEqual(gateway.config()["egress"], "local_only")
        with self.assertRaises(ProviderError) as caught:
            gateway.chat([{"role": "user", "content": "x"}], use_cache=False)
        self.assertEqual(provider.calls, 0)
        self.assertIn("egress policy local_only", str(caught.exception))
        self.assertIn("test.remote", str(caught.exception))

    def test_unreadable_safe_mode_flag_fails_closed(self):
        real_get_setting = controls.get_setting

        def flaky_get_setting(conn, key, default=None):
            if key == controls.SAFE_MODE_SETTING:
                raise sqlite3.OperationalError("database is locked")
            return real_get_setting(conn, key, default)

        gateway, provider = self._gateway()
        with mock.patch.object(controls, "get_setting", side_effect=flaky_get_setting):
            self.assertEqual(gateway.config()["egress"], "local_only")
            with self.assertRaises(ProviderError):
                gateway.chat([{"role": "user", "content": "x"}], use_cache=False)
        self.assertEqual(provider.calls, 0)


if __name__ == "__main__":
    unittest.main()

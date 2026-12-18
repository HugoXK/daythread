import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import controls, crypto, models
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.errors import BudgetExceededError, ProviderError, ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def route_row(
    task="chat",
    provider="test.a",
    model="a-1",
    priority=1,
    local_only=False,
    max_cost=0.0,
    max_latency_ms=500,
):
    return {
        "task": task,
        "provider": provider,
        "model": model,
        "priority": priority,
        "local_only": local_only,
        "max_cost": max_cost,
        "max_latency_ms": max_latency_ms,
    }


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


class CountingLocalProvider:
    """A local provider that counts calls, so a cache hit is observable."""

    name = "test.count"
    local = True

    def __init__(self):
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        return models.ModelResponse("answer-{}".format(self.calls), self.name, model)


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class CachePartitionTest(unittest.TestCase):
    """The response cache is partitioned by sensitivity (#95)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "model.provider", "test.count")
        self.provider = CountingLocalProvider()
        self.gateway = models.ModelGateway(
            self.conn, {"test.count": self.provider}, home=Path(self.tmp.name)
        )
        self.messages = [{"role": "user", "content": "the same words"}]

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _rows(self):
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT * FROM model_cache ORDER BY sensitivity"
            ).fetchall()
        ]

    def _expire(self):
        self.conn.execute(
            "UPDATE model_cache SET expires_at = ?", ("2000-01-01T00:00:00+00:00",)
        )
        self.conn.commit()

    def test_entries_are_partitioned_and_never_cross(self):
        self.gateway.chat(self.messages, sensitivity="normal")
        self.gateway.chat(self.messages, sensitivity="pii")
        self.assertEqual(self.provider.calls, 2)  # no cross-partition hit
        self.assertEqual(
            sorted(row["sensitivity"] for row in self._rows()), ["normal", "pii"]
        )
        self.assertTrue(self.gateway.chat(self.messages, sensitivity="pii").cached)
        self.assertEqual(self.provider.calls, 2)

    def test_secret_and_health_are_not_cached_by_default(self):
        for partition in ("secret", "health"):
            self.gateway.chat(self.messages, sensitivity=partition)
            self.assertFalse(
                self.gateway.chat(self.messages, sensitivity=partition).cached
            )
        self.assertEqual(self.provider.calls, 4)
        self.assertEqual(self._rows(), [])

    def test_sensitive_caching_is_an_explicit_opt_in(self):
        set_setting(self.conn, "model.cache_allow_sensitive", "1")
        self.gateway.chat(self.messages, sensitivity="secret")
        self.assertTrue(self.gateway.chat(self.messages, sensitivity="secret").cached)
        self.assertEqual([row["sensitivity"] for row in self._rows()], ["secret"])

    def test_an_unknown_partition_is_refused(self):
        with self.assertRaises(ValidationError) as caught:
            self.gateway.chat(self.messages, sensitivity="public")
        self.assertIn("public", str(caught.exception))
        self.assertEqual(self.provider.calls, 0)
        with self.assertRaises(ValidationError):
            self.gateway.clear_cache(partition="public")

    def test_a_row_stored_under_the_wrong_partition_is_a_miss(self):
        self.gateway.chat(self.messages, sensitivity="normal")
        self.conn.execute(
            "UPDATE model_cache SET sensitivity = 'pii'"
        )
        self.conn.commit()
        self.assertFalse(self.gateway.chat(self.messages, sensitivity="normal").cached)
        self.assertEqual(self.provider.calls, 2)

    def test_an_expired_row_is_a_miss_and_cleared_as_cold(self):
        self.gateway.chat(self.messages, sensitivity="normal")
        self._expire()
        stats = self.gateway.cache_stats()
        self.assertEqual((stats["expired"], stats["live"]), (1, 0))
        self.assertFalse(self.gateway.chat(self.messages, sensitivity="normal").cached)
        self.assertEqual(self.provider.calls, 2)
        self._expire()
        self.assertEqual(self.gateway.clear_cache(expired_only=True), 1)
        self.assertEqual(self._rows(), [])

    def test_ttl_zero_writes_nothing(self):
        set_setting(self.conn, "model.cache_ttl_hours", "0")
        self.gateway.chat(self.messages, sensitivity="normal")
        self.gateway.chat(self.messages, sensitivity="normal")
        self.assertEqual(self.provider.calls, 2)
        self.assertEqual(self._rows(), [])

    def test_stats_and_clear_report_each_partition(self):
        self.gateway.chat(self.messages, sensitivity="normal")
        self.gateway.chat(self.messages, sensitivity="pii")
        stats = self.gateway.cache_stats()
        self.assertEqual(
            (stats["live"], stats["expired"], stats["partitions"]),
            (2, 0, {"normal": 1, "pii": 1}),
        )
        self.assertEqual(self.gateway.clear_cache(partition="pii"), 1)
        self.assertEqual([row["sensitivity"] for row in self._rows()], ["normal"])
        self.assertEqual(self.gateway.clear_cache(), 1)
        self.assertEqual(self._rows(), [])
        actions = [
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit ORDER BY seq")
        ]
        self.assertIn("model.cache_cleared", actions)


class RouteProvider:
    """A local/remote fake whose answer names the provider and model used."""

    def __init__(self, name, local=True):
        self.name = name
        self.local = local
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        return models.ModelResponse(
            "{}:{}".format(self.name, model), self.name, model
        )


class RouterTest(unittest.TestCase):
    """#650: settings-backed, explainable task routing over the static chain."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        self.a = RouteProvider("test.a")
        self.b = RouteProvider("test.b")
        self.c = RouteProvider("test.c")
        self.remote = RouteProvider("test.remote", local=False)
        self.row = route_row
        self.messages = [{"role": "user", "content": "hello"}]
        self.gateway = models.ModelGateway(
            self.conn,
            {
                "test.a": self.a,
                "test.b": self.b,
                "test.c": self.c,
                "test.remote": self.remote,
            },
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _routes(self, *rows):
        set_setting(self.conn, "model.routes", json.dumps({"routes": list(rows)}))

    def _candidate(self, decision, provider):
        return next(
            item for item in decision["candidates"] if item["provider"] == provider
        )

    def _cli_home(self, routes, egress="allow"):
        home = Path(tempfile.mkdtemp(dir=self.tmp.name))
        code, _, err = run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        conn = connect(home / "daythread.db")
        try:
            set_setting(conn, "model.egress", egress)
            set_setting(conn, "model.routes", json.dumps({"routes": list(routes)}))
        finally:
            conn.close()
        return home

    def test_filter_then_rank(self):
        # The remote row has the best priority but fails the row's local_only
        # constraint.  The remaining rows rank by (priority, provider, model).
        self._routes(
            self.row(
                provider="test.remote", model="remote-1", priority=0, local_only=True
            ),
            self.row(provider="test.a", model="a-1", priority=2),
            self.row(provider="test.c", model="c-1", priority=1),
            self.row(provider="test.b", model="b-1", priority=1),
        )
        decision = self.gateway.route("chat")
        by_provider = {item["provider"]: item for item in decision["candidates"]}
        self.assertEqual(decision["task"], "chat")
        self.assertIsNone(decision["fallback"])
        self.assertTrue(by_provider["test.b"]["selected"])
        self.assertFalse(by_provider["test.c"]["selected"])
        self.assertFalse(by_provider["test.a"]["selected"])
        self.assertFalse(by_provider["test.remote"]["selected"])
        self.assertIn("local_only", by_provider["test.remote"]["reason"])
        accepted = [
            item["provider"]
            for item in decision["candidates"]
            if item["selected"] or item["reason"].startswith("accepted")
        ]
        self.assertEqual(accepted, ["test.b", "test.c", "test.a"])
        response = self.gateway.chat(self.messages, task="chat", use_cache=False)
        self.assertEqual(response.provider, "test.b")
        self.assertEqual((self.a.calls, self.b.calls, self.c.calls), (0, 1, 0))
        self.assertEqual(self.remote.calls, 0)

    def test_no_routes_keeps_static_chain(self):
        set_setting(self.conn, "model.provider", "test.fail")
        set_setting(self.conn, "model.fallback", "test.a")
        set_setting(self.conn, "model.retry_attempts", "1")
        gateway = models.ModelGateway(
            self.conn,
            {"test.fail": FailingProvider(), "test.a": self.a},
        )
        decision = gateway.route("chat")
        self.assertEqual(decision["candidates"], [])
        self.assertEqual(decision["fallback"], "static-chain")
        response = gateway.chat(self.messages, use_cache=False)
        self.assertEqual(response.provider, "test.a")
        self.assertEqual(self.a.calls, 1)
        set_setting(self.conn, "model.routes", "")
        self.assertEqual(gateway.route("chat")["fallback"], "static-chain")
        self.assertEqual(gateway.chat(self.messages, use_cache=False).provider, "test.a")
        self.assertEqual(self.a.calls, 2)

    def test_unknown_task_rejected(self):
        set_setting(self.conn, "model.provider", "test.a")
        with self.assertRaises(ValidationError) as caught:
            self.gateway.route("bogus")
        message = str(caught.exception)
        self.assertIn("bogus", message)
        for task in ("chat", "brief", "extract", "plan", "classify"):
            self.assertIn(task, message)
        with self.assertRaises(ValidationError):
            self.gateway.chat(self.messages, task="bogus", use_cache=False)
        self.assertEqual(self.a.calls, 0)

    def test_unknown_provider_rejected_before_call(self):
        set_setting(self.conn, "model.provider", "test.a")
        self._routes(self.row(provider="test.missing", model="m-1"))
        with self.assertRaises(ValidationError) as caught:
            self.gateway.route("chat")
        message = str(caught.exception)
        self.assertIn("test.missing", message)
        self.assertIn("known providers", message)
        with self.assertRaises(ValidationError):
            self.gateway.chat(self.messages, task="chat", use_cache=False)
        self.assertEqual(self.a.calls, 0)

    def test_invalid_constraints_rejected(self):
        set_setting(self.conn, "model.provider", "test.a")
        huge = 10 ** 400
        for field, value in (
            ("priority", huge),
            ("max_cost", huge),
            ("max_latency_ms", huge),
            ("max_cost", -1),
            ("max_latency_ms", 0),
        ):
            with self.subTest(field=field):
                row = self.row()
                row[field] = value
                self._routes(row)
                with self.assertRaises(ValidationError) as caught:
                    self.gateway.route("chat")
                message = str(caught.exception)
                self.assertIn("model.routes[0]", message)
                self.assertIn(field, message)
                with self.assertRaises(ValidationError):
                    self.gateway.chat(self.messages, task="chat", use_cache=False)
        self.assertEqual(self.a.calls, 0)

    def test_local_only_rejects_remote_candidate_without_call(self):
        set_setting(self.conn, "model.provider", "test.a")
        self._routes(
            self.row(provider="test.remote", model="remote-1", priority=0),
            self.row(provider="test.a", model="a-1", priority=1),
        )
        # Stored local_only.
        set_setting(self.conn, "model.egress", "local_only")
        decision = self.gateway.route("chat")
        remote = self._candidate(decision, "test.remote")
        local = self._candidate(decision, "test.a")
        self.assertFalse(remote["selected"])
        self.assertIn("local_only", remote["reason"])
        self.assertTrue(local["selected"])
        response = self.gateway.chat(self.messages, task="chat", use_cache=False)
        self.assertEqual(response.provider, "test.a")
        self.assertEqual(self.remote.calls, 0)
        # Safe mode forces local_only even if the stored egress setting is
        # widened afterwards.
        controls.enter_safe_mode(self.conn)
        set_setting(self.conn, "model.egress", "allow")
        decision = self.gateway.route("chat")
        remote = self._candidate(decision, "test.remote")
        self.assertFalse(remote["selected"])
        self.assertIn("local_only", remote["reason"])
        response = self.gateway.chat(self.messages, task="chat", use_cache=False)
        self.assertEqual(response.provider, "test.a")
        self.assertEqual(self.remote.calls, 0)
        self.assertEqual(self.a.calls, 2)

    def test_remote_local_ollama_rejected_for_local_only_and_sensitive(self):
        # A local.ollama runtime may be remote when allow_remote and
        # net.allow_hosts permit it; the row's local_only flag and the
        # health/secret partitions must still reject that endpoint.
        set_setting(self.conn, "model.egress", "allow")
        set_setting(self.conn, "model.local.allow_remote", "1")
        set_setting(self.conn, "net.allow_hosts", "192.168.1.10")
        set_setting(self.conn, "model.local.base_url", "http://192.168.1.10:11434")
        set_setting(self.conn, "model.provider", "test.a")
        completed = []

        def record_complete(*args, **kwargs):
            completed.append((args, kwargs))
            raise AssertionError("local.ollama.complete must not be called")

        with mock.patch.object(
            models.LocalOllamaProvider, "complete", record_complete
        ):
            # Row-level local_only rejects the remote endpoint.
            self._routes(
                self.row(
                    provider="local.ollama", model="llama3.2:1b",
                    priority=0, local_only=True,
                ),
                self.row(provider="test.a", model="a-1", priority=1),
            )
            decision = self.gateway.route("chat")
            ollama = self._candidate(decision, "local.ollama")
            self.assertFalse(ollama["selected"])
            self.assertIn("local_only", ollama["reason"])
            self.assertIn("not loopback", ollama["reason"])
            self.assertTrue(self._candidate(decision, "test.a")["selected"])
            response = self.gateway.chat(self.messages, task="chat", use_cache=False)
            self.assertEqual(response.provider, "test.a")

            # Sensitive partitions reject the remote endpoint even without
            # local_only on the row.
            self._routes(
                self.row(
                    provider="local.ollama", model="llama3.2:1b",
                    priority=0, local_only=False,
                ),
                self.row(provider="test.a", model="a-1", priority=1),
            )
            for partition in ("health", "secret"):
                with self.subTest(partition=partition):
                    decision = self.gateway.route("chat", sensitivity=partition)
                    ollama = self._candidate(decision, "local.ollama")
                    local = self._candidate(decision, "test.a")
                    self.assertFalse(ollama["selected"])
                    self.assertIn("sensitive", ollama["reason"])
                    self.assertIn(partition, ollama["reason"])
                    self.assertIn("not loopback", ollama["reason"])
                    self.assertTrue(local["selected"])
                    response = self.gateway.chat(
                        self.messages, task="chat",
                        sensitivity=partition, use_cache=False,
                    )
                    self.assertEqual(response.provider, "test.a")

            # Normal traffic may still select the remote runtime when the
            # operator enabled it and the row does not demand local_only.
            decision = self.gateway.route("chat")
            self.assertTrue(self._candidate(decision, "local.ollama")["selected"])

            # Effective egress local_only rejects the same endpoint too.
            set_setting(self.conn, "model.egress", "local_only")
            decision = self.gateway.route("chat")
            ollama = self._candidate(decision, "local.ollama")
            self.assertFalse(ollama["selected"])
            self.assertIn("egress local_only", ollama["reason"])
            self.assertIn("not loopback", ollama["reason"])
        self.assertEqual(completed, [])
        self.assertEqual(self.remote.calls, 0)

    def test_loopback_local_ollama_stays_local(self):
        set_setting(self.conn, "model.provider", "test.a")
        set_setting(self.conn, "model.local.base_url", "http://127.0.0.1:11434")
        self._routes(
            self.row(
                provider="local.ollama", model="llama3.2:1b",
                priority=0, local_only=True,
            ),
            self.row(provider="test.a", model="a-1", priority=1),
        )
        for sensitivity in ("normal", "health", "secret"):
            with self.subTest(sensitivity=sensitivity):
                decision = self.gateway.route("chat", sensitivity=sensitivity)
                ollama = self._candidate(decision, "local.ollama")
                self.assertTrue(ollama["selected"])
                self.assertEqual(ollama["reason"], "selected")
                self.assertFalse(self._candidate(decision, "test.a")["selected"])

    def test_sensitive_partition_cannot_route_remote(self):
        self._routes(
            self.row(provider="test.remote", model="remote-1", priority=0),
            self.row(provider="test.a", model="a-1", priority=1),
        )
        # Remote routing is allowed for normal traffic under egress=allow.
        self.assertTrue(
            self._candidate(self.gateway.route("chat"), "test.remote")["selected"]
        )
        for partition in ("health", "secret"):
            with self.subTest(partition=partition):
                decision = self.gateway.route("chat", sensitivity=partition)
                remote = self._candidate(decision, "test.remote")
                local = self._candidate(decision, "test.a")
                self.assertFalse(remote["selected"])
                self.assertIn("sensitive", remote["reason"])
                self.assertIn(partition, remote["reason"])
                self.assertTrue(local["selected"])
                response = self.gateway.chat(
                    self.messages, task="chat", sensitivity=partition, use_cache=False
                )
                self.assertEqual(response.provider, "test.a")
        self.assertEqual(self.remote.calls, 0)

    def test_explain_names_rejection_reasons(self):
        self._routes(
            self.row(provider="test.remote", model="remote-1", priority=0),
            self.row(provider="test.a", model="a-1", priority=1),
        )
        set_setting(self.conn, "model.egress", "local_only")
        decision = self.gateway.route("chat")
        self.assertTrue(all(item["reason"] for item in decision["candidates"]))
        self.assertEqual(
            {item["provider"]: item["selected"] for item in decision["candidates"]},
            {"test.remote": False, "test.a": True},
        )
        self.assertIn("local_only", self._candidate(decision, "test.remote")["reason"])
        home = self._cli_home(
            [
                self.row(task="brief", provider="openai.compatible", model="gpt-4.1"),
                self.row(task="brief", provider="local.echo", model="echo-1"),
            ],
            egress="local_only",
        )
        code, out, err = run_cli(
            ["--home", str(home), "model", "route", "--task", "brief", "--explain"])
        self.assertEqual(code, 0, err)
        self.assertIn("selected: local.echo/echo-1", out)
        self.assertIn("openai.compatible/gpt-4.1", out)
        self.assertIn("local_only", out)
        self.assertIn("selected", out)

    def test_all_filtered_reports_static_chain(self):
        set_setting(self.conn, "model.provider", "test.a")
        self._routes(
            self.row(provider="test.remote", model="remote-1", priority=0),
            self.row(provider="test.remote", model="remote-2", priority=1),
        )
        set_setting(self.conn, "model.egress", "local_only")
        decision = self.gateway.route("chat")
        self.assertEqual(decision["fallback"], "static-chain")
        self.assertEqual(len(decision["candidates"]), 2)
        self.assertTrue(
            all(
                not item["selected"] and "local_only" in item["reason"]
                for item in decision["candidates"]
            )
        )
        response = self.gateway.chat(self.messages, task="chat", use_cache=False)
        self.assertEqual(response.provider, "test.a")
        self.assertEqual(self.remote.calls, 0)
        self.assertEqual(self.a.calls, 1)

    def test_chat_uses_task_route_and_records_provider(self):
        set_setting(self.conn, "model.provider", "test.a")
        self._routes(self.row(task="extract", provider="test.b", model="b-route"))
        response = self.gateway.chat(self.messages, task="extract", use_cache=False)
        self.assertEqual(response.provider, "test.b")
        self.assertEqual(response.model, "b-route")
        self.assertEqual(response.text, "test.b:b-route")
        self.assertEqual((self.a.calls, self.b.calls), (0, 1))
        usage = self.conn.execute(
            "SELECT provider, model, task FROM model_usage ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(tuple(usage), ("test.b", "b-route", "extract"))
        audit = self.conn.execute(
            "SELECT target, detail FROM audit WHERE action = 'model.completed'"
        ).fetchone()
        self.assertEqual(audit["target"], "test.b")
        self.assertEqual(json.loads(audit["detail"])["task"], "extract")

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_cache_key_uses_resolved_provider(self):
        set_setting(self.conn, "model.provider", "test.a")
        self._routes(
            self.row(task="extract", provider="test.b", model="b-route"),
            self.row(task="chat", provider="test.a", model="a-route"),
        )
        gateway = models.ModelGateway(
            self.conn,
            {
                "test.a": self.a,
                "test.b": self.b,
            },
            home=Path(self.tmp.name),
        )
        first = gateway.chat(self.messages, task="extract", use_cache=True)
        self.assertEqual(first.provider, "test.b")
        self.assertFalse(first.cached)
        expected = models._cache_key(
            "test.b", "b-route", self.messages,
            gateway.config()["temperature"], None, "normal",
        )
        rows = self.conn.execute("SELECT key, sensitivity FROM model_cache").fetchall()
        self.assertEqual(
            [(row["key"], row["sensitivity"]) for row in rows],
            [(expected, "normal")],
        )
        second = gateway.chat(self.messages, task="chat", use_cache=True)
        self.assertEqual(second.provider, "test.a")
        self.assertFalse(second.cached)
        self.assertEqual((self.a.calls, self.b.calls), (1, 1))
        third = gateway.chat(self.messages, task="extract", use_cache=True)
        self.assertTrue(third.cached)
        self.assertEqual(third.provider, "test.b")
        self.assertEqual((self.a.calls, self.b.calls), (1, 1))

    def test_cli_model_route_explain_and_json(self):
        home = self._cli_home(
            [
                self.row(task="brief", provider="openai.compatible", model="gpt-4.1"),
                self.row(task="brief", provider="local.echo", model="echo-1"),
            ],
            egress="local_only",
        )
        code, out, err = run_cli(
            ["--home", str(home), "model", "route", "--task", "brief", "--explain"])
        self.assertEqual(code, 0, err)
        self.assertIn("selected: local.echo/echo-1", out)
        self.assertIn("openai.compatible", out)
        self.assertIn("local.echo", out)
        self.assertIn("local_only", out)
        self.assertIn("selected", out)
        code, out, err = run_cli(
            ["--home", str(home), "model", "route", "--task", "brief", "--json"])
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(set(document), {"task", "candidates", "fallback"})
        self.assertEqual(document["task"], "brief")
        self.assertIsNone(document["fallback"])
        self.assertEqual(
            {item["provider"]: item["selected"] for item in document["candidates"]},
            {"openai.compatible": False, "local.echo": True},
        )
        code, out, err = run_cli(
            ["--home", str(home), "model", "route", "--task", "bogus"])
        self.assertNotEqual(code, 0)
        self.assertIn("bogus", err)
        for task in ("chat", "brief", "extract", "plan", "classify"):
            self.assertIn(task, err)


if __name__ == "__main__":
    unittest.main()

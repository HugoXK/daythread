import contextlib
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from daythread import cli, controls, crypto, migrations, models
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.errors import BudgetExceededError, ProviderError, ValidationError

ROOT = Path(__file__).resolve().parent.parent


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
    weight=None,
):
    row = {
        "task": task,
        "provider": provider,
        "model": model,
        "priority": priority,
        "local_only": local_only,
        "max_cost": max_cost,
        "max_latency_ms": max_latency_ms,
    }
    if weight is not None:
        row["weight"] = weight
    return row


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


class CountingProvider:
    name = "local.echo"
    local = True

    def __init__(self):
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        return models.ModelResponse("counted", self.name, model)


class _CapabilityHandler(BaseHTTPRequestHandler):
    def _send(self, data, status=200):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/tags":
            self._send({"models": [{"name": name} for name in self.server.models]})
        else:
            self._send({"error": "not found"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/show":
            self.server.show_bodies.append(payload)
            if self.server.show_redirect:
                self.send_response(302)
                self.send_header("Location", "http://example.com/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send(self.server.show_payload)
            return
        if self.path == "/v1/chat/completions":
            self.server.chat_bodies.append(payload)
            self._send(
                {
                    "model": payload["model"],
                    "choices": [{"message": {"content": "hi there"}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 7},
                }
            )
            return
        self._send({"error": "not found"}, 404)

    def log_message(self, *args):
        return None


class _CapabilityServer:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CapabilityHandler)
        self.httpd.models = ["llama3.2:1b"]
        self.httpd.show_bodies = []
        self.httpd.chat_bodies = []
        self.httpd.show_payload = {
            "model_info": {"llama.context_length": 8192},
            "capabilities": ["completion", "tools"],
        }
        self.httpd.show_redirect = False
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return "http://127.0.0.1:{}".format(self.httpd.server_address[1])

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc_info):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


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

    def __init__(self, name, local=True, prompt_tokens=0, completion_tokens=0):
        self.name = name
        self.local = local
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        return models.ModelResponse(
            "{}:{}".format(self.name, model),
            self.name,
            model,
            prompt_tokens=self.prompt_tokens,
            completion_tokens=self.completion_tokens,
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
        self.assertEqual(
            set(document),
            {
                "task", "candidates", "fallback", "degraded",
                "degraded_reason", "spent_today_tokens", "budget_tokens",
            },
        )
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


class CapabilitiesMigrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_model_capabilities_table_upsert_and_pins(self):
        self.assertEqual(migrations.LATEST_VERSION, 63)
        entry = migrations.MIGRATIONS[-1]
        self.assertEqual(
            (entry.version, entry.name, entry.destructive),
            (63, "backup chunk store", True),
        )
        columns = {
            row["name"]: row
            for row in self.conn.execute(
                "PRAGMA table_info(model_capabilities)"
            ).fetchall()
        }
        self.assertEqual(set(columns), {"model", "caps_json", "checked_at"})
        self.assertEqual(
            [row["name"] for row in columns.values() if row["pk"]], ["model"]
        )
        first = {
            "model": "llama3.2:1b",
            "context_length": 8192,
            "streaming": True,
            "json_mode": True,
            "tool_calling": False,
            "checked_at": "2026-12-18T00:00:00Z",
        }
        models.store_capabilities(self.conn, first)
        self.assertEqual(
            models.get_capabilities(self.conn, "llama3.2:1b"), first
        )
        second = dict(
            first,
            context_length=4096,
            tool_calling=True,
            checked_at="2026-12-18T00:01:00Z",
        )
        models.store_capabilities(self.conn, second)
        rows = self.conn.execute(
            "SELECT model, caps_json, checked_at FROM model_capabilities"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["model"], "llama3.2:1b")
        self.assertEqual(json.loads(rows[0]["caps_json"]), second)
        self.assertEqual(rows[0]["checked_at"], "2026-12-18T00:01:00Z")
        self.assertIsNone(models.get_capabilities(self.conn, "other:1b"))


class LocalCapabilitiesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        self.addCleanup(self.conn.close)
        init_db(self.conn)

    def set(self, key, value):
        set_setting(self.conn, key, str(value))

    def configure(self, server):
        self.set("model.provider", "local.ollama")
        self.set("model.model", "")
        self.set("model.retry_attempts", "1")
        self.set("model.local.base_url", server.url)
        self.set("model.local.model", "llama3.2:1b")

    def _cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--home", str(self.home)] + list(argv))
        return code, out.getvalue(), err.getvalue()

    def _cli_set(self, key, value):
        code, out, err = self._cli("config", "set", key, value)
        self.assertEqual(code, 0, err)

    def _caps(self, *argv):
        return self._cli("model", "local", "caps", *argv)

    def test_probe_parses_context_length_and_capabilities(self):
        with _CapabilityServer() as server:
            server.httpd.show_payload = {
                "model_info": {
                    "llama.context_length": 8192,
                    "other.context_length": 4096,
                    "general.architecture": "llama",
                },
                "capabilities": ["completion", "tools", "vision"],
            }
            provider = models.LocalOllamaProvider(
                server.url, model="configured:1b"
            )
            with mock.patch.object(
                models, "utc_now", return_value="2026-12-18T00:00:00Z"
            ):
                explicit = provider.probe_capabilities("requested:2b")
                configured = provider.probe_capabilities()
                discovered = models.LocalOllamaProvider(
                    server.url
                ).probe_capabilities()
            server.httpd.show_payload = {
                "model_info": {"llama.context_length": 8192},
                "capabilities": ["completion"],
            }
            basic = provider.probe_capabilities("basic:1b")
        self.assertEqual(
            explicit,
            {
                "model": "requested:2b",
                "context_length": 8192,
                "streaming": True,
                "json_mode": True,
                "tool_calling": True,
                "checked_at": "2026-12-18T00:00:00Z",
            },
        )
        self.assertEqual(configured["model"], "configured:1b")
        self.assertEqual(discovered["model"], "llama3.2:1b")
        self.assertEqual(basic["model"], "basic:1b")
        self.assertTrue(basic["streaming"])
        self.assertTrue(basic["json_mode"])
        self.assertFalse(basic["tool_calling"])
        self.assertEqual(
            [item["model"] for item in server.httpd.show_bodies],
            ["requested:2b", "configured:1b", "llama3.2:1b", "basic:1b"],
        )

    def test_probe_rejects_unexpected_payload(self):
        with _CapabilityServer() as server:
            provider = models.LocalOllamaProvider(server.url)
            cases = (
                ([], "unexpected payload"),
                (
                    {
                        "capabilities": "completion",
                        "model_info": {"llama.context_length": 4096},
                    },
                    "capabilities",
                ),
                ({"capabilities": ["completion"]}, "context_length"),
                (
                    {
                        "capabilities": ["completion"],
                        "model_info": {"llama.context_length": 0},
                    },
                    "context_length",
                ),
                (
                    {
                        "capabilities": ["completion"],
                        "model_info": {"llama.context_length": "8192"},
                    },
                    "context_length",
                ),
            )
            for payload, marker in cases:
                server.httpd.show_payload = payload
                with self.subTest(payload=payload):
                    with self.assertRaises(ProviderError) as raised:
                        provider.probe_capabilities()
                    self.assertIn(marker, str(raised.exception).lower())

    def test_probe_rejects_remote_under_local_only(self):
        self.set("model.local.base_url", "http://192.0.2.1:11434")
        self.set("model.local.allow_remote", "1")
        self.set("net.allow_hosts", "192.0.2.1")
        self.set("model.egress", "local_only")
        with self.assertRaises(ProviderError) as raised:
            models.local_provider(self.conn)
        self.assertIn("local_only", str(raised.exception))

    def test_probe_refuses_redirect(self):
        with _CapabilityServer() as server:
            server.httpd.show_redirect = True
            provider = models.LocalOllamaProvider(
                server.url, model="llama3.2:1b"
            )
            with self.assertRaises(ProviderError) as raised:
                provider.probe_capabilities()
        self.assertIn("redirect", str(raised.exception).lower())
        self.assertEqual(len(server.httpd.show_bodies), 1)

    def test_require_capability_names_model_and_capability(self):
        models.store_capabilities(
            self.conn,
            {
                "model": "llama3.2:1b",
                "context_length": 32,
                "streaming": True,
                "json_mode": True,
                "tool_calling": False,
                "checked_at": "2026-12-18T00:00:00Z",
            },
        )
        with self.assertRaises(ProviderError) as raised:
            models.require_capability(
                self.conn, "llama3.2:1b", "tool_calling"
            )
        message = str(raised.exception)
        self.assertIn("llama3.2:1b", message)
        self.assertIn("tool_calling", message)
        self.assertIn("False", message)
        with self.assertRaises(ValidationError) as raised:
            models.require_capability(self.conn, "llama3.2:1b", "vision")
        for name in (
            "context_length",
            "streaming",
            "json_mode",
            "tool_calling",
        ):
            self.assertIn(name, str(raised.exception))
        with self.assertRaises(ProviderError) as raised:
            models.require_capability(self.conn, "missing:1b", "streaming")
        self.assertIn("missing:1b", str(raised.exception))
        self.assertIn("streaming", str(raised.exception))
        with self.assertRaises(ProviderError) as raised:
            models.require_capability(
                self.conn, "llama3.2:1b", "context_length", minimum=64
            )
        self.assertIn("context_length", str(raised.exception))
        self.assertIn("32", str(raised.exception))

    def test_context_length_refusal_before_http_call(self):
        with _CapabilityServer() as server:
            server.httpd.show_payload = {
                "model_info": {"llama.context_length": 8},
                "capabilities": ["completion"],
            }
            self.configure(server)
            self.set("model.fallback", "local.echo")
            fallback = CountingProvider()
            gateway = models.ModelGateway(self.conn, {"local.echo": fallback})
            with self.assertRaises(ProviderError) as raised:
                gateway.chat(
                    [{"role": "user", "content": "x" * 200}],
                    use_cache=False,
                )
            message = str(raised.exception)
            self.assertIn("llama3.2:1b", message)
            self.assertIn("context_length", message)
            self.assertIn("8", message)
            self.assertIn("estimate", message.lower())
            self.assertEqual(server.httpd.chat_bodies, [])
            self.assertEqual(fallback.calls, 0)

    def test_missing_tool_calling_refused_without_fallback(self):
        with _CapabilityServer() as server:
            server.httpd.show_payload = {
                "model_info": {"llama.context_length": 8192},
                "capabilities": ["completion"],
            }
            self.configure(server)
            self.set("model.fallback", "local.echo")
            fallback = CountingProvider()
            gateway = models.ModelGateway(self.conn, {"local.echo": fallback})
            with self.assertRaises(ProviderError) as raised:
                gateway.chat(
                    [
                        {"role": "user", "content": "weather?"},
                        {"role": "tool", "content": "sunny"},
                    ],
                    use_cache=False,
                )
            message = str(raised.exception)
            self.assertIn("llama3.2:1b", message)
            self.assertIn("tool_calling", message)
            self.assertEqual(server.httpd.chat_bodies, [])
            self.assertEqual(fallback.calls, 0)

    def test_capabilities_probed_once_and_cached(self):
        with _CapabilityServer() as server:
            self.configure(server)
            gateway = models.ModelGateway(self.conn, home=self.home)
            for text in ("one", "one", "two"):
                response = gateway.chat([{"role": "user", "content": text}])
                self.assertEqual(response.text, "hi there")
        self.assertEqual(len(server.httpd.show_bodies), 1)
        self.assertEqual(len(server.httpd.chat_bodies), 2)
        rows = self.conn.execute(
            "SELECT COUNT(*) AS n FROM model_capabilities"
        ).fetchone()
        self.assertEqual(rows["n"], 1)

    def test_cli_local_caps_json_and_require(self):
        with _CapabilityServer() as server:
            self._cli_set("model.local.base_url", server.url)
            self._cli_set("model.local.model", "llama3.2:1b")
            code, out, err = self._caps("--json")
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["model"], "llama3.2:1b")
            self.assertEqual(data["context_length"], 8192)
            self.assertTrue(data["streaming"])
            self.assertTrue(data["json_mode"])
            self.assertTrue(data["tool_calling"])
            self.assertIn("checked_at", data)
            cli_conn = connect(self.home / "daythread.db")
            try:
                row = cli_conn.execute(
                    "SELECT model FROM model_capabilities"
                ).fetchone()
            finally:
                cli_conn.close()
            self.assertEqual(row["model"], "llama3.2:1b")
            code, out, err = self._caps("--require", "tool_calling")
            self.assertEqual(code, 0, err)
            self.assertIn("tool_calling", out)
            code, out, err = self._caps("--model", "qwen2.5:0.5b", "--json")
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["model"], "qwen2.5:0.5b")
            server.httpd.show_payload = {
                "model_info": {"llama.context_length": 8192},
                "capabilities": ["completion"],
            }
            code, out, err = self._caps("--require", "tool_calling")
            self.assertNotEqual(code, 0)
            self.assertIn("tool_calling", err)
            self.assertNotIn("Traceback", err)
            code, out, err = self._caps("--require", "bogus")
            self.assertNotEqual(code, 0)
            for name in (
                "context_length",
                "streaming",
                "json_mode",
                "tool_calling",
            ):
                self.assertIn(name, err)
            self.assertNotIn("Traceback", err)


class _LocalRuntimeHandler(BaseHTTPRequestHandler):
    def _record(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.requests.append(
            {"method": self.command, "path": self.path, "body": body})
        return body

    def _send(self, data, status=200, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _json(self, payload, status=200):
        self._send(json.dumps(payload).encode("utf-8"), status)

    def do_GET(self):
        self._record()
        server = self.server
        if self.path == "/health":
            if server.health_status == 200:
                self._json({"status": server.health_status_text})
            else:
                self._json({"error": "unavailable"}, server.health_status)
        elif self.path == "/v1/models":
            raw = server.v1_raw
            if raw is None:
                raw = json.dumps(
                    {"data": [{"id": name} for name in server.models]}
                ).encode("utf-8")
            self._send(raw)
        elif self.path == "/api/tags":
            self._json({"models": [{"name": n} for n in server.models]})
        elif self.path == "/api/version":
            self._json({"version": server.ollama_version})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        body = self._record()
        server = self.server
        if self.path == "/api/pull":
            server.pull_bodies.append(json.loads(body.decode("utf-8")))
            payload = {"status": "success"}
            if server.pull_digest is not None:
                payload["digest"] = server.pull_digest
            self._json(payload)
        elif self.path == "/v1/chat/completions":
            payload = json.loads(body.decode("utf-8"))
            server.chat_bodies.append(payload)
            if server.stream:
                chunk = (
                    'data: {"choices":[{"delta":{"content":"hel"}}]}\n\n'
                    'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
                    "data: [DONE]\n\n"
                ).encode("utf-8")
                self._send(chunk, content_type="text/event-stream")
            else:
                self._json({
                    "model": payload.get("model", ""),
                    "choices": [{"message": {"content": "hi there"}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 7},
                })
        else:
            self._json({"error": "not found"}, 404)

    def log_message(self, *args):
        return None


class FakeLocalRuntime:
    """A fake Ollama/llama.cpp loopback server for #654 tests."""

    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LocalRuntimeHandler)
        server = self.httpd
        server.requests, server.chat_bodies, server.pull_bodies = [], [], []
        server.models = ["zed:1b", "alpha:1b", "mike:2b"]
        server.health_status, server.health_status_text = 200, "ok"
        server.v1_raw = None
        server.ollama_version = "0.5.4"
        server.pull_digest = "sha256:" + "ab" * 32
        server.stream = False
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)

    @property
    def url(self):
        return "http://127.0.0.1:{}".format(self.httpd.server_address[1])

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc_info):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def _closed_local_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class LocalLlamaCppTest(unittest.TestCase):
    """#654: local.llamacpp runtime + explicit checksum-verified pull."""

    DIGEST = "ab" * 32

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        self.addCleanup(self.conn.close)
        init_db(self.conn)

    def set(self, key, value):
        set_setting(self.conn, key, value)

    def configure(self, base_url=None, kind="llamacpp",
                  provider="local.llamacpp", **extra):
        self.set("model.provider", provider)
        self.set("model.model", "")
        self.set("model.retry_attempts", "1")
        self.set("model.local.kind", kind)
        if base_url is not None:
            self.set("model.local.base_url", base_url)
        for key, value in extra.items():
            self.set(key, value)

    def gateway(self):
        return models.ModelGateway(self.conn)

    def _cli(self, *argv):
        return run_cli(["--home", str(self.home)] + list(argv))

    def test_kind_llamacpp_defaults_to_8080_and_honors_explicit_base_url(self):
        self.configure()
        provider = models.local_provider(self.conn)
        self.assertIsInstance(provider, models.LocalLlamaCppProvider)
        self.assertEqual(provider.name, "local.llamacpp")
        self.assertEqual(provider.base_url, "http://127.0.0.1:8080")
        with FakeLocalRuntime() as server:
            self.set("model.local.base_url", server.url)
            provider = models.local_provider(self.conn)
            self.assertEqual(provider.base_url, server.url)
            response = self.gateway().chat(
                [{"role": "user", "content": "hi"}], use_cache=False)
            self.assertEqual(response.text, "hi there")
            self.assertEqual(server.httpd.chat_bodies[0]["model"], "alpha:1b")

    def test_kind_llamacpp_rejects_remote_under_local_only(self):
        self.configure(base_url="http://192.168.1.10:8080",
                       **{"model.egress": "local_only"})
        for _ in range(2):
            with self.assertRaises(ProviderError) as raised:
                if _ == 0:
                    models.local_provider(self.conn)
                else:
                    self.gateway().chat(
                        [{"role": "user", "content": "hi"}], use_cache=False)
            self.assertIn("local_only", str(raised.exception))
            self.assertIn("not loopback", str(raised.exception))
        self.set("model.local.allow_remote", "1")
        self.set("net.allow_hosts", "192.168.1.10")
        with self.assertRaises(ProviderError) as raised:
            models.local_provider(self.conn)
        self.assertIn("local_only", str(raised.exception))

    def test_unknown_kind_rejected(self):
        self.set("model.local.kind", "lmstudio")
        with self.assertRaises(ProviderError) as raised:
            models.local_provider(self.conn)
        message = str(raised.exception)
        for text in ("lmstudio", "ollama", "llamacpp"):
            self.assertIn(text, message)

    def test_list_local_models_parses_v1_models_and_sorts(self):
        with FakeLocalRuntime() as server:
            self.configure(server.url)
            provider = models.local_provider(self.conn)
            self.assertEqual(provider.list_local_models(),
                             ["alpha:1b", "mike:2b", "zed:1b"])
            for raw in (b"not json", b'{"data": "nope"}', b'{"data": ["x"]}',
                        b'{"data": [{"x": 1}]}', b'{"data": [{"id": ""}]}',
                        b'{"data": [{"id": 5}]}'):
                with self.subTest(raw=raw):
                    server.httpd.v1_raw = raw
                    with self.assertRaises(ProviderError) as raised:
                        provider.list_local_models()
                    self.assertIn("/v1/models", str(raised.exception))

    def test_local_health_ok_and_503_degraded(self):
        with FakeLocalRuntime() as server:
            self.configure(server.url)
            health = models.local_provider(self.conn).local_health()
            self.assertEqual(health, {
                "base_url": server.url, "reachable": True, "version": "",
                "model": "alpha:1b", "degraded": False, "kind": "llamacpp"})
            server.httpd.health_status = 503
            health = models.local_provider(self.conn).local_health()
            self.assertEqual(health, {
                "base_url": server.url, "reachable": False, "version": "",
                "model": "", "degraded": True, "kind": "llamacpp"})
            server.httpd.health_status = 200
            server.httpd.health_status_text = "loading"
            health = models.local_provider(self.conn).local_health()
            self.assertFalse(health["reachable"])
            self.assertTrue(health["degraded"])
        dead = "http://127.0.0.1:{}".format(_closed_local_port())
        self.set("model.local.base_url", dead)
        health = models.local_provider(self.conn).local_health()
        self.assertFalse(health["reachable"])
        self.assertTrue(health["degraded"])

    def test_cli_local_status_json_has_kind(self):
        with FakeLocalRuntime() as server:
            code, _, err = self._cli(
                "config", "set", "model.local.base_url", server.url)
            self.assertEqual(code, 0, err)
            code, out, err = self._cli("model", "local", "status", "--json")
            self.assertEqual(code, 0, err)
            status = json.loads(out)
            self.assertEqual((status["kind"], status["reachable"]),
                             ("ollama", True))
            code, out, err = self._cli("model", "local", "list")
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines(), ["alpha:1b", "mike:2b", "zed:1b"])
            code, _, err = self._cli(
                "config", "set", "model.local.kind", "llamacpp")
            self.assertEqual(code, 0, err)
            code, out, err = self._cli("model", "local", "status", "--json")
            self.assertEqual(code, 0, err)
            status = json.loads(out)
            self.assertEqual(
                (status["kind"], status["reachable"], status["version"],
                 status["degraded"], status["model"]),
                ("llamacpp", True, "", False, "alpha:1b"))
            code, out, err = self._cli("model", "local", "list")
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines(), ["alpha:1b", "mike:2b", "zed:1b"])

    def test_chat_against_fake_llamacpp_records_provider_and_no_keep_alive(self):
        with FakeLocalRuntime() as server:
            self.configure(server.url, **{"model.local.keep_alive": "10m"})
            response = self.gateway().chat(
                [{"role": "user", "content": "hi"}], use_cache=False)
            self.assertEqual(response.text, "hi there")
            self.assertEqual(response.provider, "local.llamacpp")
            self.assertEqual(response.model, "alpha:1b")
            self.assertNotIn("keep_alive", server.httpd.chat_bodies[0])
            row = self.conn.execute(
                "SELECT provider, model FROM model_usage").fetchone()
            self.assertEqual(tuple(row), ("local.llamacpp", "alpha:1b"))
            audit = self.conn.execute(
                "SELECT target FROM audit WHERE action = 'model.completed'"
            ).fetchall()
            self.assertEqual([item["target"] for item in audit],
                             ["local.llamacpp"])

    def test_stream_against_fake_llamacpp(self):
        with FakeLocalRuntime() as server:
            server.httpd.stream = True
            self.configure(server.url)
            chunks = list(
                self.gateway().stream([{"role": "user", "content": "hi"}]))
            self.assertEqual("".join(chunks), "hello")
            request = server.httpd.chat_bodies[0]
            self.assertTrue(request["stream"])
            self.assertNotIn("keep_alive", request)
            row = self.conn.execute(
                "SELECT provider, cached FROM model_usage").fetchone()
            self.assertEqual(tuple(row), ("local.llamacpp", 0))

    def test_pull_not_called_by_chat_or_probe(self):
        with FakeLocalRuntime() as server:
            self.configure(server.url)
            self.gateway().chat(
                [{"role": "user", "content": "hi"}], use_cache=False)
            provider = models.local_provider(self.conn)
            provider.list_local_models()
            provider.local_health()
            self.set("model.local.kind", "ollama")
            self.set("model.provider", "local.ollama")
            ollama = models.local_provider(self.conn)
            ollama.list_local_models()
            ollama.local_health()
            self.gateway().chat(
                [{"role": "user", "content": "hi"}], use_cache=False)
            code, _, err = self._cli("model", "local", "status", "--json")
            self.assertEqual(code, 0, err)
            self.assertEqual(
                [r for r in server.httpd.requests if r["path"] == "/api/pull"],
                [])

    def test_cli_local_pull_checksum_match_and_mismatch(self):
        with FakeLocalRuntime() as server:
            code, _, err = self._cli(
                "config", "set", "model.local.base_url", server.url)
            self.assertEqual(code, 0, err)
            digest = "sha256:" + self.DIGEST
            server.httpd.pull_digest = digest
            code, out, err = self._cli(
                "model", "local", "pull", "llama3.2:1b",
                "--sha256", self.DIGEST.upper())
            self.assertEqual(code, 0, err)
            self.assertIn(digest, out)
            self.assertEqual(server.httpd.pull_bodies[-1],
                             {"name": "llama3.2:1b", "stream": False})
            server.httpd.pull_digest = self.DIGEST
            code, out, err = self._cli(
                "model", "local", "pull", "llama3.2:1b",
                "--sha256", "sha256:" + self.DIGEST.upper(), "--json")
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual((data["model"], data["digest"]),
                             ("llama3.2:1b", self.DIGEST))
            code, out, err = self._cli(
                "model", "local", "pull", "llama3.2:1b",
                "--sha256", "cd" * 32)
            self.assertNotEqual(code, 0)
            self.assertIn("checksum mismatch", err)
            self.assertEqual(out, "")
            server.httpd.pull_digest = None
            code, out, err = self._cli(
                "model", "local", "pull", "llama3.2:1b",
                "--sha256", self.DIGEST)
            self.assertNotEqual(code, 0)
            self.assertIn("checksum mismatch", err)
            self.assertEqual(out, "")
            server.httpd.pull_digest = "sha256:" + "ef" * 32
            code, out, err = self._cli(
                "model", "local", "pull", "llama3.2:1b")
            self.assertEqual(code, 0, err)
            self.assertIn("sha256:" + "ef" * 32, out)

    def test_pull_rejected_for_llamacpp_kind(self):
        with FakeLocalRuntime() as server:
            code, _, err = self._cli(
                "config", "set", "model.local.base_url", server.url)
            self.assertEqual(code, 0, err)
            code, _, err = self._cli(
                "config", "set", "model.local.kind", "llamacpp")
            self.assertEqual(code, 0, err)
            code, out, err = self._cli(
                "model", "local", "pull", "llama3.2:1b",
                "--sha256", self.DIGEST)
            self.assertNotEqual(code, 0)
            self.assertIn("llamacpp", err)
            self.assertIn("ollama", err)
            self.assertEqual(out, "")
            self.assertEqual(
                [r for r in server.httpd.requests if r["path"] == "/api/pull"],
                [])
            self.configure(server.url)
            with self.assertRaises(ProviderError) as raised:
                models.local_provider(self.conn).pull("llama3.2:1b")
            self.assertIn("llamacpp", str(raised.exception))


def seed_usage(conn, rows, task="chat", provider="test.a", model="a-1"):
    for index, (ok, latency, cached) in enumerate(rows, 1):
        conn.execute(
            "INSERT INTO model_usage(id, ts, provider, model, task, prompt_tokens, completion_tokens,"
            " latency_ms, ok, cached, error) VALUES(?, ?, ?, ?, ?, 1, 1, ?, ?, ?, NULL)",
            ("u{}".format(index), "2026-01-01T00:00:{:02d}+00:00".format(index),
             provider, model, task, latency, 1 if ok else 0, 1 if cached else 0),
        )
    conn.commit()


def _today_ts(seconds=1, day_offset=0):
    return (datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=day_offset, seconds=seconds)).isoformat()


def insert_usage(conn, rows, task="chat", provider="test.a", model="a-1"):
    conn.executemany(
        "INSERT INTO model_usage(id, ts, provider, model, task, prompt_tokens, completion_tokens, latency_ms, ok, cached, error) VALUES(?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL)",
        [(ident, ts, provider, model, task, prompt, completion, ok, cached) for ident, ts, prompt, completion, ok, cached in rows],
    )
    conn.commit()


def breaker_doc(*keys, failures=3, next_probe="2999-01-01T00:00:00+00:00"):
    entry = {"failures": failures, "opened_at": "2026-01-01T00:00:00+00:00", "next_probe_at": next_probe}
    return {key: entry for key in keys}


def failing_provider():
    provider = mock.Mock()
    provider.name = "test.a"
    provider.local = True
    provider.complete.side_effect = RuntimeError("probe failed")
    return provider


class _RouteBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        self.gateway = models.ModelGateway(self.conn)
        self.messages = [{"role": "user", "content": "hi"}]

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _set_breaker(self, *keys, **kw):
        set_setting(self.conn, "model.route_breaker", json.dumps(breaker_doc(*keys, **kw)))

    def _stored(self):
        row = self.conn.execute("SELECT value FROM settings WHERE key = 'model.route_breaker'").fetchone()
        return json.loads(row[0]) if row else {}

    def _configure(self, values):
        for key, value in values.items():
            set_setting(self.conn, key, value)

    def _routes(self, *rows):
        set_setting(self.conn, "model.routes", json.dumps({"routes": list(rows)}))

    def _health(self, provider="test.a", model="a-1", task="chat"):
        return models.route_health(self.conn, task, provider, model, self.gateway.config())


class RouteHealthTest(_RouteBase):
    """#651: health EWMA from model_usage rows and the per-route breaker."""

    def test_ewma_formula_and_cached_exclusion(self):
        seed_usage(self.conn, [(True, 100, False), (True, 999, True), (False, 300, False), (True, 500, False)])
        health = self._health()
        self.assertEqual(health["samples"], 3)
        self.assertAlmostEqual(health["success_rate"], 0.84)
        self.assertAlmostEqual(health["ewma_latency_ms"], 212.0)
        self.assertEqual(health["consecutive_failures"], 0)
        self.assertEqual(health["breaker"], "closed")
        self.assertIsNone(health["retry_after"])
        empty = self._health(model="no-history")
        self.assertEqual((empty["samples"], empty["consecutive_failures"], empty["success_rate"], empty["ewma_latency_ms"], empty["breaker"]), (0, 0, 1.0, 0.0, "closed"))
        set_setting(self.conn, "model.route_health.window", "2")
        health = self._health()
        self.assertEqual(health["samples"], 2)
        self.assertAlmostEqual(health["success_rate"], 0.2)
        self.assertAlmostEqual(health["ewma_latency_ms"], 340.0)

    def test_consecutive_failures_counts_trailing_rows(self):
        seed_usage(self.conn, [(True, 10, False), (False, 20, False), (False, 30, False), (True, 5, True)])
        health = self._health()
        self.assertEqual((health["samples"], health["consecutive_failures"]), (3, 2))
        self.assertAlmostEqual(health["success_rate"], 0.64)

    def test_breaker_opens_on_threshold(self):
        self._configure({"model.provider": "test.a", "model.model": "a-1", "model.retry_attempts": "1",
                         "model.breaker.failures": "2", "model.breaker.cooldown_s": "300"})
        provider = failing_provider()
        gateway = models.ModelGateway(self.conn, {"test.a": provider})
        for _ in range(2):
            with self.assertRaises(ProviderError):
                gateway.chat(self.messages, use_cache=False)
        self.assertEqual(provider.complete.call_count, 2)
        health = models.route_health(self.conn, "chat", "test.a", "a-1", gateway.config())
        self.assertEqual((health["breaker"], health["consecutive_failures"]), ("open", 2))
        self.assertIsNotNone(health["retry_after"])
        stored = self._stored()["chat|test.a|a-1"]
        self.assertEqual(stored["failures"], 2)
        self.assertIsNotNone(stored["opened_at"])
        self.assertIsNotNone(stored["next_probe_at"])
        with self.assertRaises(ProviderError) as caught:
            gateway.chat(self.messages, use_cache=False)
        self.assertIn("breaker-open", str(caught.exception))
        self.assertIn(stored["next_probe_at"], str(caught.exception))
        self.assertEqual(provider.complete.call_count, 2)

    def test_open_breaker_skips_candidate_without_call(self):
        a, b = RouteProvider("test.a"), RouteProvider("test.b")
        gateway = models.ModelGateway(self.conn, {"test.a": a, "test.b": b})
        self._routes(route_row(provider="test.a", model="a-1", priority=0), route_row(provider="test.b", model="b-1", priority=1))
        self._set_breaker("chat|test.a|a-1")
        decision = gateway.route("chat")
        by = {item["provider"]: item for item in decision["candidates"]}
        self.assertFalse(by["test.a"]["selected"])
        self.assertEqual(by["test.a"]["reason"], "breaker-open (retry after 2999-01-01T00:00:00+00:00)")
        self.assertEqual(by["test.a"]["health"]["breaker"], "open")
        self.assertTrue(by["test.b"]["selected"])
        self.assertEqual(by["test.b"]["health"]["breaker"], "closed")
        response = gateway.chat(self.messages, use_cache=False)
        self.assertEqual(response.provider, "test.b")
        self.assertEqual((a.calls, b.calls), (0, 1))

    def test_half_open_allows_single_probe_and_reopens_on_failure(self):
        self._configure({"model.retry_attempts": "2", "model.breaker.failures": "3",
                         "model.provider": "test.a", "model.model": "a-1"})
        provider = failing_provider()
        gateway = models.ModelGateway(self.conn, {"test.a": provider})
        self._routes(route_row(provider="test.a", model="a-1", priority=0))
        self._set_breaker("chat|test.a|a-1", failures=3, next_probe="2000-01-01T00:00:00+00:00")
        candidate = gateway.route("chat")["candidates"][0]
        self.assertTrue(candidate["selected"])
        self.assertEqual(candidate["reason"], "half-open probe")
        self.assertEqual(candidate["health"]["breaker"], "half-open")
        with self.assertRaises(ProviderError):
            gateway.chat(self.messages, use_cache=False)
        self.assertEqual(provider.complete.call_count, 1)
        self.assertEqual(self._health()["breaker"], "open")
        with self.assertRaises(ProviderError) as caught:
            gateway.chat(self.messages, use_cache=False)
        self.assertIn("breaker-open", str(caught.exception))
        self.assertEqual(provider.complete.call_count, 1)

    def test_success_closes_breaker_and_cache_hit_is_ignored(self):
        provider = RouteProvider("test.a")
        gateway = models.ModelGateway(self.conn, {"test.a": provider}, home=Path(self.tmp.name))
        self._routes(route_row(provider="test.a", model="a-1", priority=0))
        past = "2000-01-01T00:00:00+00:00"
        self._set_breaker("chat|test.a|a-1", failures=3, next_probe=past)
        first = gateway.chat(self.messages, use_cache=False)
        self.assertEqual((first.provider, provider.calls), ("test.a", 1))
        health = models.route_health(self.conn, "chat", "test.a", "a-1", gateway.config())
        self.assertEqual((health["breaker"], health["consecutive_failures"]), ("closed", 0))
        if not crypto.HAVE_CRYPTO:
            return
        self._set_breaker("chat|test.a|a-1", failures=3, next_probe=past)
        second = gateway.chat([{"role": "user", "content": "cached"}], use_cache=True)
        self.assertFalse(second.cached)
        self.assertEqual(provider.calls, 2)
        self._set_breaker("chat|test.a|a-1", failures=3, next_probe=past)
        hit = gateway.chat([{"role": "user", "content": "cached"}], use_cache=True)
        self.assertTrue(hit.cached)
        self.assertEqual(provider.calls, 2)
        health = models.route_health(self.conn, "chat", "test.a", "a-1", gateway.config())
        self.assertEqual(health["breaker"], "half-open")
        self.assertIsNone(health["retry_after"])


class RouterHealthTest(_RouteBase):
    """#651: route()/chat()/CLI honor health and the breaker."""

    def setUp(self):
        super().setUp()
        self.a = RouteProvider("test.a")
        self.b = RouteProvider("test.b")
        self.c = RouteProvider("test.c")
        self.remote = RouteProvider("test.remote", local=False)
        self.gateway = models.ModelGateway(
            self.conn,
            {"test.a": self.a, "test.b": self.b, "test.c": self.c, "test.remote": self.remote},
        )

    def _candidate(self, decision, provider):
        return next(item for item in decision["candidates"] if item["provider"] == provider)

    def test_route_rejects_open_breaker_and_selects_next_healthy(self):
        self._routes(
            route_row(provider="test.a", model="a-1", priority=0),
            route_row(provider="test.b", model="b-1", priority=1),
        )
        self._set_breaker("chat|test.a|a-1")
        decision = self.gateway.route("chat")
        self.assertFalse(self._candidate(decision, "test.a")["selected"])
        self.assertIn("breaker-open", self._candidate(decision, "test.a")["reason"])
        self.assertTrue(self._candidate(decision, "test.b")["selected"])
        self.assertEqual(self._candidate(decision, "test.b")["reason"], "selected")
        response = self.gateway.chat(self.messages, use_cache=False)
        self.assertEqual(response.provider, "test.b")
        self.assertEqual((self.a.calls, self.b.calls), (0, 1))

    def test_all_open_falls_back_to_static_chain_with_reasons(self):
        set_setting(self.conn, "model.provider", "test.c")
        set_setting(self.conn, "model.model", "c-1")
        self._routes(route_row(provider="test.a", model="a-1", priority=0), route_row(provider="test.b", model="b-1", priority=1))
        self._set_breaker("chat|test.a|a-1", "chat|test.b|b-1")
        decision = self.gateway.route("chat")
        self.assertEqual(decision["fallback"], "static-chain")
        self.assertTrue(all(not item["selected"] and item["reason"].startswith("breaker-open (retry after ") for item in decision["candidates"]))
        response = self.gateway.chat(self.messages, use_cache=False)
        self.assertEqual((response.provider, response.model), ("test.c", "c-1"))
        self.assertEqual((self.a.calls, self.b.calls, self.c.calls), (0, 0, 1))

    def test_static_chain_skips_open_breaker_and_fails_closed(self):
        self._configure({"model.provider": "test.a", "model.model": "a-1", "model.fallback": "test.b", "model.retry_attempts": "1"})
        self._set_breaker("chat|test.a|a-1", "chat|test.b|a-1")
        with self.assertRaises(ProviderError) as caught:
            self.gateway.chat(self.messages, use_cache=False)
        message = str(caught.exception)
        for part in ("breaker-open", "test.a", "test.b"):
            self.assertIn(part, message)
        self.assertEqual((self.a.calls, self.b.calls), (0, 0))
        usage = self.conn.execute("SELECT COUNT(*) FROM model_usage").fetchone()[0]
        self.assertEqual(usage, 0)
        self._set_breaker("chat|test.a|a-1")
        response = self.gateway.chat(self.messages, use_cache=False)
        self.assertEqual((response.provider, self.a.calls, self.b.calls), ("test.b", 0, 1))

    def test_egress_still_blocks_before_probe(self):
        self._configure({"model.provider": "test.a", "model.model": "a-1"})
        self._routes(route_row(provider="test.remote", model="remote-1", priority=0), route_row(provider="test.a", model="a-1", priority=1))
        self._set_breaker("chat|test.remote|remote-1", next_probe="2000-01-01T00:00:00+00:00")
        set_setting(self.conn, "model.egress", "local_only")
        decision = self.gateway.route("chat")
        remote = self._candidate(decision, "test.remote")
        self.assertFalse(remote["selected"])
        self.assertIn("local_only", remote["reason"])
        self.assertTrue(self._candidate(decision, "test.a")["selected"])
        self.assertEqual(remote["health"]["breaker"], "half-open")
        self.gateway.chat(self.messages, use_cache=False)
        self.assertEqual(self.remote.calls, 0)
        set_setting(self.conn, "model.egress", "allow")
        decision = self.gateway.route("chat", sensitivity="health")
        remote = self._candidate(decision, "test.remote")
        self.assertFalse(remote["selected"])
        self.assertIn("sensitive", remote["reason"])
        self.gateway.chat(self.messages, sensitivity="health", use_cache=False)
        self.assertEqual(self.remote.calls, 0)
        self._routes()
        set_setting(self.conn, "model.provider", "test.remote")
        set_setting(self.conn, "model.model", "remote-1")
        set_setting(self.conn, "model.fallback", "test.a")
        self._set_breaker("chat|test.remote|remote-1", next_probe="2000-01-01T00:00:00+00:00")
        before = self.a.calls
        response = self.gateway.chat(self.messages, sensitivity="health", use_cache=False)
        self.assertEqual((response.provider, response.model, self.remote.calls, self.a.calls), ("test.a", "remote-1", 0, before + 1))

    def test_provider_reported_pipe_is_contained_and_rejected(self):
        self._configure({"model.provider": "test.a", "model.model": "a-1"})
        self._routes(route_row(provider="test.a", model="a-1", priority=0))
        provider = mock.Mock()
        provider.name = "test.a"
        provider.local = True
        provider.complete.return_value = models.ModelResponse("ok", "test.a", "a|b")
        gateway = models.ModelGateway(self.conn, {"test.a": provider})
        response = gateway.chat(self.messages, use_cache=False)
        self.assertEqual(response.model, "a|b")
        self.assertEqual(list(self._stored()), ["chat|test.a|a-1"])
        self.assertEqual(gateway.config()["route_breaker"]["chat|test.a|a-1"]["failures"], 0)
        self.assertEqual(gateway.chat(self.messages, use_cache=False).model, "a|b")
        provider.complete.reset_mock()
        self._routes(route_row(provider="test.a", model="a|b", priority=0))
        with self.assertRaises(ValidationError):
            gateway.route("chat")
        self.assertEqual(provider.complete.call_count, 0)

    def test_response_model_alias_updates_resolved_breaker_pair(self):
        self._configure({"model.provider": "test.a", "model.model": "a-1",
                         "model.retry_attempts": "1", "model.breaker.failures": "2"})
        self._routes(route_row(provider="test.a", model="a-1", priority=0))
        alias = models.ModelResponse("ok", "test.a", "a-1-snapshot-2026")
        provider = mock.Mock()
        provider.name = "test.a"
        provider.local = True
        provider.complete.side_effect = [RuntimeError("boom"), alias, RuntimeError("boom")]
        gateway = models.ModelGateway(self.conn, {"test.a": provider})
        with self.assertRaises(ProviderError):
            gateway.chat(self.messages, use_cache=False)
        self.assertEqual(gateway.chat(self.messages, use_cache=False).model, "a-1-snapshot-2026")
        with self.assertRaises(ProviderError):
            gateway.chat(self.messages, use_cache=False)
        self.assertEqual(list(self._stored()), ["chat|test.a|a-1"])
        entry = self._stored()["chat|test.a|a-1"]
        self.assertEqual((entry["failures"], entry["opened_at"]), (1, None))
        health = self._health()
        self.assertEqual((health["breaker"], health["samples"], health["consecutive_failures"]), ("closed", 3, 1))

    def test_breaker_open_stops_retries_within_one_chat(self):
        self._configure({"model.provider": "test.a", "model.model": "a-1",
                         "model.retry_attempts": "3", "model.retry_backoff": "0",
                         "model.breaker.failures": "1"})
        self._routes(route_row(provider="test.a", model="a-1", priority=0))
        provider = failing_provider()
        gateway = models.ModelGateway(self.conn, {"test.a": provider})
        with self.assertRaises(ProviderError):
            gateway.chat(self.messages, use_cache=False)
        self.assertEqual(provider.complete.call_count, 1)
        self.assertEqual(self._health()["breaker"], "open")

    def _cli_home(self, breaker=None, usage=None):
        home = Path(tempfile.mkdtemp(dir=self.tmp.name))
        code, _, err = run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        conn = connect(home / "daythread.db")
        try:
            self._routes_for_cli(conn)
            if breaker:
                set_setting(conn, "model.route_breaker", json.dumps(breaker))
            if usage:
                seed_usage(conn, usage, provider="local.echo", model="echo-1")
        finally:
            conn.close()
        return home

    @staticmethod
    def _routes_for_cli(conn):
        rows = [route_row(task="brief", provider="openai.compatible", model="gpt-4.1", priority=0),
                route_row(task="brief", provider="local.echo", model="echo-1", priority=1)]
        set_setting(conn, "model.routes", json.dumps({"routes": rows}))

    def test_cli_route_explain_shows_health_and_breaker(self):
        home = self._cli_home(breaker=breaker_doc("brief|openai.compatible|gpt-4.1"),
                              usage=[(True, 40, False), (True, 60, False)])
        code, out, err = run_cli(["--home", str(home), "model", "route", "--task", "brief", "--explain"])
        self.assertEqual(code, 0, err)
        self.assertIn("selected: local.echo/echo-1", out)
        self.assertIn("openai.compatible/gpt-4.1", out)
        for part in ("breaker=open", "state=open", "success_rate=", "latency", "breaker=closed", "retry_after=2999-01-01T00:00:00+00:00"):
            self.assertIn(part, out)

    def test_cli_route_json_has_health_fields(self):
        home = self._cli_home(breaker=breaker_doc("brief|openai.compatible|gpt-4.1"))
        code, out, err = run_cli(["--home", str(home), "model", "route", "--task", "brief", "--json"])
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(
            set(document),
            {
                "task", "candidates", "fallback", "degraded",
                "degraded_reason", "spent_today_tokens", "budget_tokens",
            },
        )
        by = {item["provider"]: item for item in document["candidates"]}
        self.assertEqual(set(by["openai.compatible"]["health"]), {"success_rate", "ewma_latency_ms", "consecutive_failures", "samples", "breaker", "retry_after"})
        self.assertEqual(by["openai.compatible"]["health"]["breaker"], "open")
        self.assertEqual(by["local.echo"]["health"]["breaker"], "closed")
        self.assertTrue(by["local.echo"]["selected"])

    def test_invalid_window_threshold_and_corrupt_breaker_json_rejected(self):
        set_setting(self.conn, "model.provider", "test.a")
        cases = [
            ("model.route_health.window", "0"),
            ("model.route_health.window", "501"),
            ("model.route_health.window", "many"),
            ("model.breaker.failures", "0"),
            ("model.breaker.failures", "101"),
            ("model.breaker.cooldown_s", "-1"),
            ("model.breaker.cooldown_s", "86401"),
            ("model.route_breaker", "{not-json"),
            ("model.route_breaker", "[]"),
            ("model.route_breaker", '{"bad": []}'),
            ("model.route_breaker", '{"chat|test.a|a-1": {"failures": "x"}}'),
            ("model.route_breaker", '{"chat|test.a|a-1": {"failures": 1}}'),
            ("model.route_breaker", '{"chat|test.a|a-1": {"failures": 3, "opened_at": null, "next_probe_at": "2999-01-01T00:00:00+00:00"}}'),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                set_setting(self.conn, key, value)
                try:
                    for call in (
                        lambda: self.gateway.route("chat"),
                        lambda: self.gateway.chat(self.messages, task="chat", use_cache=False),
                    ):
                        with self.assertRaises(ValidationError) as caught:
                            call()
                        self.assertIn(key, str(caught.exception))
                finally:
                    self.conn.execute("DELETE FROM settings WHERE key = ?", (key,))
                    self.conn.commit()
        self.assertEqual(self.a.calls, 0)


class RouteCostTest(_RouteBase):
    def setUp(self):
        super().setUp()
        self.a, self.b, self.c, self.d, self.remote = (RouteProvider(n, local=n != "test.remote") for n in ("test.a", "test.b", "test.c", "test.d", "test.remote"))
        self.gateway = models.ModelGateway(self.conn, {p.name: p for p in (self.a, self.b, self.c, self.d, self.remote)})

    def test_prices_setting_validated(self):
        bad = ["{not-json", "[]",
               json.dumps({"test.a|a-1": {"input_per_1k": -1, "output_per_1k": 0}}),
               json.dumps({"test.a|a-1": {"input_per_1k": "x", "output_per_1k": 0}}),
               json.dumps({"test.a|a-1": {"input_per_1k": 1}}),
               json.dumps({"test.a": {"input_per_1k": 1, "output_per_1k": 1}}),
               json.dumps({"test.a|a|1": {"input_per_1k": 1, "output_per_1k": 1}})]
        entries = [None, None, "test.a|a-1", "test.a|a-1", "test.a|a-1", "test.a", "test.a|a|1"]
        for value, entry in zip(bad, entries):
            set_setting(self.conn, "model.prices", value)
            for call in (lambda: self.gateway.route("chat"),
                         lambda: self.gateway.chat(self.messages, use_cache=False),
                         lambda: models.route_cost(self.conn, "chat", "test.a", "a-1")):
                with self.assertRaises(ValidationError) as caught:
                    call()
                self.assertIn("model.prices", str(caught.exception))
                if entry:
                    self.assertIn(entry, str(caught.exception))
        set_setting(self.conn, "model.prices", "")
        self.assertEqual((self.a.calls, self.b.calls, self.remote.calls), (0, 0, 0))

    def test_cost_ewma_formula_and_cached_exclusion(self):
        self._configure({"model.prices": json.dumps({"test.a|a-1": {"input_per_1k": 2.0, "output_per_1k": 4.0}, "test.a|no-history": {"input_per_1k": 1.0, "output_per_1k": 1.0}})})
        insert_usage(self.conn, [("u1", _today_ts(1, -1), 1000, 0, 1, 0), ("u2", _today_ts(2, -1), 1000, 500, 1, 0), ("u3", _today_ts(3, -1), 500, 0, 0, 0), ("u4", _today_ts(4, -1), 100000, 100000, 1, 1)])
        self.assertEqual(models.route_cost(self.conn, "chat", "test.a", "a-1"), {"ewma_cost_per_call_usd": 2.12, "samples": 3, "known": True})
        self.assertEqual(models.route_cost(self.conn, "chat", "test.a", "no-history"), {"ewma_cost_per_call_usd": 0.0, "samples": 0, "known": True})
        insert_usage(self.conn, [("u5", _today_ts(5, -1), 10, 10, 1, 0), ("u6", _today_ts(6, -1), 20, 0, 1, 0)], model="unpriced")
        self.assertEqual(models.route_cost(self.conn, "chat", "test.a", "unpriced"), {"ewma_cost_per_call_usd": 0.0, "samples": 2, "known": False})

    def test_route_cost_window_follows_health_window(self):
        self._configure({"model.route_health.window": "2"})
        self._configure({"model.prices": json.dumps({"test.a|a-1": {"input_per_1k": 1.0, "output_per_1k": 0.0}})})
        insert_usage(self.conn, [("u1", _today_ts(1, -1), 10000, 0, 1, 0), ("u2", _today_ts(2, -1), 1000, 0, 1, 0), ("u3", _today_ts(3, -1), 3000, 0, 1, 0)])
        result = models.route_cost(self.conn, "chat", "test.a", "a-1")
        self.assertEqual((result["samples"], result["ewma_cost_per_call_usd"]), (2, 1.4))

    def test_score_formula_and_rank_order(self):
        self._configure({"model.prices": json.dumps({key: {"input_per_1k": rate, "output_per_1k": 0.0} for key, rate in (("test.a|a-1", 0.1), ("test.b|b-1", 0.2), ("test.c|c-1", 0.1), ("test.d|d-1", 0.1))})})
        self._routes(
            route_row(provider="test.b", model="b-1", priority=0, weight=1.0),
            route_row(provider="test.d", model="d-1", priority=1, weight=1.0),
            route_row(provider="test.c", model="c-1", priority=2, weight=1.0),
            route_row(provider="test.a", model="a-1", priority=3, weight=1.0),
        )
        for provider, model, rows in (
            ("test.a", "a-1", [("a1", _today_ts(1, -1), 10, 0, 1, 0)]),
            ("test.b", "b-1", [("b1", _today_ts(1, -1), 10, 0, 1, 0)]),
            ("test.c", "c-1", [("c1", _today_ts(1, -1), 10, 0, 1, 0), ("c2", _today_ts(2, -1), 10, 0, 0, 0)]),
            ("test.d", "d-1", [("d1", _today_ts(1, -1), 10, 0, 1, 0)]),
        ):
            insert_usage(self.conn, rows, provider=provider, model=model)
        decision = self.gateway.route("chat")
        self.assertEqual([c["provider"] for c in decision["candidates"]], ["test.d", "test.a", "test.b", "test.c"])
        self.assertEqual({c["provider"]: c["score"] for c in decision["candidates"]}, {"test.d": 0.9995, "test.a": 0.9995, "test.b": 0.999, "test.c": 0.7995})

    def test_defaults_reproduce_slice2_priority_order(self):
        self._routes(
            route_row(provider="test.a", model="a-1", priority=2),
            route_row(provider="test.b", model="b-1", priority=1),
            route_row(provider="test.c", model="c-1", priority=1),
            route_row(provider="test.remote", model="remote-1", priority=0),
        )
        decision = self.gateway.route("chat")
        self.assertEqual([c["provider"] for c in decision["candidates"]], ["test.remote", "test.b", "test.c", "test.a"])
        self.assertTrue(all(c["score"] == 0.0 for c in decision["candidates"]))
        self.assertTrue(all(c["cost"] == {"ewma_cost_per_call_usd": 0.0, "samples": 0, "known": False} for c in decision["candidates"]))

    def test_invalid_cost_weight_and_row_weight_rejected(self):
        self._routes(route_row(provider="test.a", model="a-1"))
        for value in ("-0.1", "10.1", "abc"):
            set_setting(self.conn, "model.route_cost.weight", value)
            with self.assertRaisesRegex(ValidationError, "model.route_cost.weight"):
                self.gateway.route("chat")
            with self.assertRaisesRegex(ValidationError, "model.route_cost.weight"):
                self.gateway.chat(self.messages, use_cache=False)
        set_setting(self.conn, "model.route_cost.weight", "0.5")
        for value in (-0.1, 10.1, "abc"):
            self._routes(route_row(provider="test.a", model="a-1", weight=value))
            with self.assertRaisesRegex(ValidationError, "model.routes\\[0\\].*weight"):
                self.gateway.route("chat")
            with self.assertRaisesRegex(ValidationError, "model.routes\\[0\\].*weight"):
                self.gateway.chat(self.messages, use_cache=False)
        self.assertEqual((self.a.calls, self.b.calls), (0, 0))

    def test_max_cost_and_unknown_price_rejected(self):
        self._configure({"model.prices": json.dumps({"test.a|a-1": {"input_per_1k": 1.0, "output_per_1k": 0.0}})})
        insert_usage(self.conn, [("u1", _today_ts(1, -1), 2, 0, 1, 0)])
        self._routes(route_row(provider="test.a", model="a-1", priority=0, max_cost=0.001))
        candidate = self.gateway.route("chat")["candidates"][0]
        self.assertEqual((candidate["selected"], candidate["reason"], candidate["cost"]["ewma_cost_per_call_usd"]), (False, "cost-over-max (usd 0.002 > 0.001)", 0.002))
        self.assertEqual(self.gateway.route("chat")["fallback"], "static-chain")
        self._routes(route_row(provider="test.a", model="a-1", priority=0, max_cost=0.003))
        self.assertTrue(self.gateway.route("chat")["candidates"][0]["selected"])
        self._routes(route_row(provider="test.b", model="b-1", priority=0, max_cost=0.01))
        candidate = self.gateway.route("chat")["candidates"][0]
        self.assertEqual((candidate["selected"], candidate["reason"]), (False, "cost-unknown (no model.prices entry)"))
        self._routes(route_row(provider="test.b", model="b-1", priority=0, max_cost=0.0))
        candidate = self.gateway.route("chat")["candidates"][0]
        self.assertTrue(candidate["selected"])
        self.assertEqual(candidate["cost"], {"ewma_cost_per_call_usd": 0.0, "samples": 0, "known": False})

    def test_max_latency_ms_enforced_when_health_has_samples(self):
        seed_usage(self.conn, [(True, 100, False)])
        self._routes(route_row(provider="test.a", model="a-1", priority=0, max_latency_ms=50))
        candidate = self.gateway.route("chat")["candidates"][0]
        self.assertEqual((candidate["selected"], candidate["reason"]), (False, "latency-over-max (ms 100.0 > 50.0)"))
        self._routes(route_row(provider="test.a", model="a-1", priority=0, max_latency_ms=200))
        self.assertTrue(self.gateway.route("chat")["candidates"][0]["selected"])
        self._routes(route_row(provider="test.b", model="b-1", priority=0, max_latency_ms=0.1))
        candidate = self.gateway.route("chat")["candidates"][0]
        self.assertEqual((candidate["selected"], candidate["health"]["samples"]), (True, 0))


class RouteDegradeTest(_RouteBase):
    REASON = "daily-token-budget-pct (spent 800 >= 80% of 1000)"

    def setUp(self):
        super().setUp()
        self.a, self.b, self.remote = (RouteProvider(n, local=n != "test.remote") for n in ("test.a", "test.b", "test.remote"))
        self.gateway = models.ModelGateway(self.conn, {p.name: p for p in (self.a, self.b, self.remote)})

    def _seed_spend(self, total):
        insert_usage(self.conn, [("s1", _today_ts(1), total, 0, 1, 0)], task="extract", provider="seed", model="s-1")

    def _metric(self, name):
        row = self.conn.execute("SELECT value FROM metrics WHERE name = ?", (name,)).fetchone()
        return None if row is None else row["value"]

    def _audit(self):
        rows = self.conn.execute("SELECT detail FROM audit WHERE action = 'model.completed' ORDER BY seq").fetchall()
        return [json.loads(row["detail"]) for row in rows]

    def test_threshold_triggers_degraded_rank_local_then_cheapest(self):
        self._configure({"model.daily_token_budget": "1000", "model.degrade_at_pct": "80"})
        self._configure({"model.prices": json.dumps({"test.a|a-1": {"input_per_1k": 1.0, "output_per_1k": 0.0}, "test.b|b-1": {"input_per_1k": 2.0, "output_per_1k": 0.0}, "test.remote|remote-1": {"input_per_1k": 0.1, "output_per_1k": 0.0}})})
        routes = []
        for provider, model, priority in (("test.a", "a-1", 5), ("test.b", "b-1", 4), ("test.remote", "remote-1", 0)):
            insert_usage(self.conn, [("h-{}".format(model), _today_ts(1, -1), 10, 0, 1, 0)], provider=provider, model=model)
            routes.append(route_row(provider=provider, model=model, priority=priority))
        self._routes(*routes)
        self._seed_spend(800)
        decision = self.gateway.route("chat", now=datetime.now(timezone.utc))
        self.assertTrue(decision["degraded"])
        self.assertEqual(decision["degraded_reason"], self.REASON)
        self.assertEqual((decision["spent_today_tokens"], decision["budget_tokens"]), (800, 1000))
        self.assertEqual([c["provider"] for c in decision["candidates"]], ["test.a", "test.b", "test.remote"])

    def test_below_threshold_or_unlimited_budget_not_degraded(self):
        self._configure({"model.daily_token_budget": "1000", "model.degrade_at_pct": "80"})
        self._routes(
            route_row(provider="test.remote", model="remote-1", priority=0),
            route_row(provider="test.b", model="b-1", priority=1),
            route_row(provider="test.a", model="a-1", priority=2),
        )
        insert_usage(self.conn, [("s1", _today_ts(1), 700, 99, 1, 0), ("s2", _today_ts(2), 400, 0, 1, 1), ("s3", _today_ts(3, -1), 500, 0, 1, 0)], task="extract", provider="seed", model="s-1")
        decision = self.gateway.route("chat")
        self.assertEqual((decision["degraded"], decision["degraded_reason"], decision["spent_today_tokens"], decision["budget_tokens"]), (False, None, 799, 1000))
        self.assertEqual([c["provider"] for c in decision["candidates"]], ["test.remote", "test.b", "test.a"])
        self.assertTrue(all(c["score"] == 0.0 for c in decision["candidates"]))
        self._configure({"model.daily_token_budget": "0"})
        decision = self.gateway.route("chat")
        self.assertEqual((decision["degraded"], decision["degraded_reason"], decision["spent_today_tokens"], decision["budget_tokens"]), (False, None, 799, 0))

    def test_degraded_never_bypasses_filters(self):
        self._configure({"model.daily_token_budget": "1000", "model.degrade_at_pct": "80", "model.egress": "local_only"})
        self._seed_spend(800)
        self._routes(
            route_row(provider="test.remote", model="remote-1", priority=0),
            route_row(provider="test.a", model="a-1", priority=1),
            route_row(provider="test.b", model="b-1", priority=2, max_cost=1.0),
        )
        self._set_breaker("chat|test.a|a-1")
        decision = self.gateway.route("chat")
        self.assertEqual((decision["degraded"], decision["fallback"]), (True, "static-chain"))
        by = {c["provider"]: c for c in decision["candidates"]}
        self.assertTrue(all(not c["selected"] for c in decision["candidates"]))
        self.assertIn("egress local_only", by["test.remote"]["reason"])
        self.assertTrue(by["test.a"]["reason"].startswith("breaker-open (retry after "))
        self.assertEqual(by["test.b"]["reason"], "cost-unknown (no model.prices entry)")
        self._configure({"model.egress": "allow", "model.route_breaker": ""})
        decision = self.gateway.route("chat")
        self.assertTrue(decision["degraded"])
        by = {c["provider"]: c for c in decision["candidates"]}
        self.assertEqual([by[k]["selected"] for k in ("test.a", "test.remote", "test.b")], [True, False, False])

    def test_invalid_degrade_at_pct_rejected(self):
        self._routes(route_row(provider="test.a", model="a-1"))
        for value in ("0", "101", "abc"):
            set_setting(self.conn, "model.degrade_at_pct", value)
            with self.assertRaisesRegex(ValidationError, "model.degrade_at_pct"):
                self.gateway.route("chat")
            with self.assertRaisesRegex(ValidationError, "model.degrade_at_pct"):
                self.gateway.chat(self.messages, use_cache=False)
        set_setting(self.conn, "model.degrade_at_pct", "80")
        self.assertEqual(self.a.calls, 0)

    def test_chat_records_degraded_metric_and_audit_fields(self):
        provider = RouteProvider("test.a", prompt_tokens=100, completion_tokens=200)
        gateway = models.ModelGateway(self.conn, {"test.a": provider})
        self._configure({"model.provider": "test.a", "model.model": "a-1", "model.daily_token_budget": "1000", "model.degrade_at_pct": "80"})
        self._configure({"model.prices": json.dumps({"test.a|a-1": {"input_per_1k": 1.0, "output_per_1k": 2.0}})})
        self._routes(route_row(provider="test.a", model="a-1", priority=0))
        self._seed_spend(800)
        gateway.chat(self.messages, task="chat", use_cache=False)
        self.assertEqual((self._metric("model.degraded"), self._metric("model.calls")), (1.0, 1.0))
        self.assertEqual(self._audit(), [{"model": "a-1", "task": "chat", "prompt_tokens": "[REDACTED]", "completion_tokens": "[REDACTED]", "degraded": True, "cost_usd": 0.5}])
        self._configure({"model.daily_token_budget": "0"})
        gateway.chat([{"role": "user", "content": "second"}], task="chat", use_cache=False)
        details = self._audit()
        self.assertEqual((len(details), details[1]["degraded"], details[1]["cost_usd"]), (2, False, 0.5))
        set_setting(self.conn, "model.prices", "")
        gateway.chat([{"role": "user", "content": "third"}], task="chat", use_cache=False)
        details = self._audit()
        self.assertEqual((len(details), details[2]["degraded"], details[2]["cost_usd"]), (3, False, None))
        self._configure({"model.daily_token_budget": "1000"})
        cached = models.ModelResponse("cached", "test.a", "a-1", cached=True)
        with mock.patch.object(gateway, "_get_cache", return_value=cached):
            hit = gateway.chat([{"role": "user", "content": "cached"}], task="chat", use_cache=True)
        self.assertTrue(hit.cached)
        self.assertEqual((len(self._audit()), self._metric("model.degraded"), self._metric("model.calls")), (3, 1.0, 3.0))

    def test_route_result_fields_and_cli_explain_and_json(self):
        self._configure({"model.daily_token_budget": "1000", "model.degrade_at_pct": "80"})
        self._configure({"model.prices": json.dumps({"test.a|a-1": {"input_per_1k": 1.0, "output_per_1k": 2.0}})})
        self._routes(route_row(provider="test.a", model="a-1", priority=1, weight=1.0))
        self._seed_spend(800)
        decision = self.gateway.route("chat")
        candidate = decision["candidates"][0]
        self.assertEqual((decision["degraded"], decision["degraded_reason"], decision["spent_today_tokens"], decision["budget_tokens"]), (True, self.REASON, 800, 1000))
        self.assertEqual((candidate["score"], candidate["cost"]), (1.0, {"ewma_cost_per_call_usd": 0.0, "samples": 0, "known": True}))
        self.assertIn("health", candidate)
        home = Path(tempfile.mkdtemp(dir=self.tmp.name))
        code, _, err = run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        with contextlib.closing(connect(home / "daythread.db")) as cli_conn:
            set_setting(cli_conn, "model.daily_token_budget", "1000")
            set_setting(cli_conn, "model.degrade_at_pct", "80")
            set_setting(cli_conn, "model.prices", json.dumps({"local.echo|echo-1": {"input_per_1k": 1.0, "output_per_1k": 2.0}}))
            set_setting(cli_conn, "model.routes", json.dumps({"routes": [route_row(provider="local.echo", model="echo-1", priority=1, weight=1.0)]}))
            insert_usage(cli_conn, [("s1", _today_ts(1), 800, 0, 1, 0)], task="extract", provider="seed", model="s-1")
        code, out, err = run_cli(["--home", str(home), "model", "route", "--task", "chat", "--explain"])
        self.assertEqual(code, 0, err)
        self.assertIn("degraded=true reason={} spent_today_tokens=800 budget_tokens=1000".format(self.REASON), out)
        self.assertIn("selected: local.echo/echo-1", out)
        self.assertIn("score=1.0 cost_usd=0.0 known=true", out)
        self.assertIn("breaker=closed state=closed", out)
        code, out, err = run_cli(["--home", str(home), "model", "route", "--task", "chat", "--json"])
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual((document["degraded"], document["degraded_reason"], document["spent_today_tokens"], document["budget_tokens"]), (True, self.REASON, 800, 1000))
        candidate = document["candidates"][0]
        self.assertEqual((candidate["score"], candidate["cost"]), (1.0, {"ewma_cost_per_call_usd": 0.0, "samples": 0, "known": True}))
        for key in ("success_rate", "ewma_latency_ms", "consecutive_failures", "samples", "breaker", "retry_after"):
            self.assertIn(key, candidate["health"])


class RouteBenchTest(unittest.TestCase):
    def _run(self, *extra):
        return subprocess.run([sys.executable, "scripts/bench_route.py", "--json", *extra], cwd=ROOT, capture_output=True, text=True, timeout=180)

    @staticmethod
    def _digest(paths):
        files = [p for path in paths for p in ([*Path(path).rglob("*")] if Path(path).is_dir() else [Path(path)]) if p.is_file()]
        return {str(p.relative_to(ROOT)): p.read_bytes() for p in files}

    def test_bench_runs_offline_and_gates_pass(self):
        watched = [ROOT / "bench", ROOT / ".github" / "workflows" / "bench-gate.yml"]
        before = self._digest(watched)
        first, second = self._run(), self._run()
        self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
        report = json.loads(first.stdout)
        self.assertEqual(set(report), {"requests", "seed", "routed_cost_usd", "static_cost_usd", "cost_reduction_pct", "route_ms", "degraded_calls", "fallback_calls", "gate"})
        self.assertEqual(set(report["gate"]), {"cost_reduction", "route_p95", "passed"})
        self.assertEqual((report["requests"], report["seed"]), (1000, 0))
        self.assertTrue(report["cost_reduction_pct"] >= 20.0 and report["route_ms"]["p95"] < 5.0)
        self.assertIs(report["gate"]["passed"], True)
        self.assertTrue(report["degraded_calls"] >= 1 and report["routed_cost_usd"] <= report["static_cost_usd"])
        self.assertEqual(self._digest(watched), before)
        first_cmp, second_cmp = dict(report), json.loads(second.stdout)
        self.assertEqual({k: v for k, v in first_cmp.items() if k != "route_ms"}, {k: v for k, v in second_cmp.items() if k != "route_ms"})

    def test_bench_exits_nonzero_when_gate_fails(self):
        normal = self._run()
        self.assertEqual(normal.returncode, 0, normal.stderr)
        baseline = json.loads(normal.stdout)
        baseline.pop("route_ms")
        self.assertTrue(baseline.pop("gate")["passed"])
        for flag, key in (("cost", "cost_reduction"), ("latency", "route_p95")):
            result = self._run("--self-test-fail", flag)
            self.assertNotEqual(result.returncode, 0)
            report = json.loads(result.stdout)
            self.assertEqual((report["gate"][key], report["gate"]["passed"]), (False, False))
            measured = {k: v for k, v in report.items() if k not in ("gate", "route_ms")}
            self.assertEqual(measured, baseline)


class _CountingLocalProvider:
    name = "local.ollama"
    local = True

    def __init__(self):
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        return models.ModelResponse("local answer", self.name, model)


class _FailBeforeChunkProvider:
    name = "local.llamacpp"
    local = True

    def stream(self, model, messages, temperature, max_tokens):
        raise ProviderError("connect_failed before first chunk")
        yield  # pragma: no cover

    def complete(self, model, messages, temperature, max_tokens):
        raise ProviderError("unreachable")


class _MidStreamFailureProvider:
    name = "local.llamacpp"
    local = True

    def stream(self, model, messages, temperature, max_tokens):
        yield "partial "
        raise ProviderError("stream read failed")

    def complete(self, model, messages, temperature, max_tokens):
        raise ProviderError("unreachable")


class LocalDegradedTest(unittest.TestCase):
    """#655: explicit degraded fallback, audit marker, status reason and bench."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        self.messages = [{"role": "user", "content": "hello"}]

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def set(self, key, value):
        set_setting(self.conn, key, value)

    def configure(self, values):
        for key, value in values.items():
            self.set(key, value)

    def _cli(self, *argv):
        return run_cli(["--home", str(self.home)] + list(argv))

    def _degraded_audit(self):
        rows = self.conn.execute(
            "SELECT target, detail FROM audit WHERE action = 'model.degraded'"
        ).fetchall()
        return [(row["target"], json.loads(row["detail"])) for row in rows]

    def test_local_failure_explicit_fallback_marks_degraded(self):
        dead = "http://127.0.0.1:{}".format(_closed_local_port())
        self.configure({
            "model.provider": "local.ollama", "model.model": "m1",
            "model.local.model": "m1", "model.local.base_url": dead,
            "model.fallback": "local.echo", "model.retry_attempts": "1",
            "model.breaker.failures": "10",
        })
        gateway = models.ModelGateway(self.conn, home=self.home)
        response = gateway.chat(
            [{"role": "user", "content": "secret-prompt-body"}], use_cache=False)
        self.assertEqual(response.provider, "local.echo")
        self.assertTrue(response.degraded)
        self.assertTrue(response.to_dict()["degraded"])
        audit = self._degraded_audit()
        self.assertEqual(len(audit), 1)
        target, detail = audit[0]
        self.assertEqual(target, "local.echo")
        self.assertEqual(
            (detail["provider_from"], detail["provider_to"]),
            ("local.ollama", "local.echo"))
        self.assertIn("ProviderError", detail["reason"])
        self.assertIn(dead, detail["reason"])
        self.assertNotIn("secret-prompt-body", json.dumps(detail))
        usage = [
            tuple(row) for row in self.conn.execute(
                "SELECT provider, ok FROM model_usage ORDER BY rowid")
        ]
        self.assertIn(("local.ollama", 0), usage)
        self.assertIn(("local.echo", 1), usage)

    def test_no_fallback_raises_and_never_returns_echo(self):
        dead = "http://127.0.0.1:{}".format(_closed_local_port())
        self.configure({
            "model.provider": "local.ollama", "model.model": "m1",
            "model.local.model": "m1", "model.local.base_url": dead,
            "model.fallback": "", "model.retry_attempts": "1",
        })
        gateway = models.ModelGateway(self.conn, home=self.home)
        with self.assertRaises(ProviderError) as caught:
            gateway.chat(
                [{"role": "user", "content": "hi"}], use_cache=False)
        self.assertIn("local.ollama", str(caught.exception))
        succeeded = [
            row["provider"] for row in self.conn.execute(
                "SELECT provider FROM model_usage WHERE ok = 1")
        ]
        self.assertNotIn("local.echo", succeeded)
        self.assertEqual(self._degraded_audit(), [])

    def test_successful_hit_and_cache_hit_not_degraded(self):
        with FakeLocalRuntime() as server:
            self.configure({
                "model.provider": "local.ollama", "model.model": "alpha:1b",
                "model.local.model": "alpha:1b",
                "model.local.base_url": server.url,
                "model.fallback": "local.echo",
            })
            gateway = models.ModelGateway(self.conn, home=self.home)
            first = gateway.chat(self.messages)
            second = gateway.chat(self.messages)
        self.assertEqual((first.provider, first.degraded), ("local.ollama", False))
        self.assertFalse(first.cached)
        self.assertEqual((second.provider, second.degraded), ("local.ollama", False))
        if crypto.HAVE_CRYPTO:
            self.assertTrue(second.cached)
        self.assertEqual(self._degraded_audit(), [])

    def test_degraded_response_not_cached(self):
        dead = "http://127.0.0.1:{}".format(_closed_local_port())
        self.configure({
            "model.provider": "local.ollama", "model.model": "m1",
            "model.local.model": "m1", "model.local.base_url": dead,
            "model.fallback": "local.echo", "model.retry_attempts": "1",
            "model.breaker.failures": "50",
        })
        gateway = models.ModelGateway(self.conn, home=self.home)
        messages = [{"role": "user", "content": "degraded-sample"}]
        first = gateway.chat(messages)
        second = gateway.chat(messages)
        self.assertTrue(first.degraded and second.degraded)
        primaries = self.conn.execute(
            "SELECT COUNT(*) FROM model_usage "
            "WHERE provider = 'local.ollama' AND ok = 0").fetchone()[0]
        fallbacks = self.conn.execute(
            "SELECT COUNT(*) FROM model_usage "
            "WHERE provider = 'local.echo' AND ok = 1").fetchone()[0]
        self.assertEqual((primaries, fallbacks), (2, 2))
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM model_cache").fetchone()[0], 0)

    def test_stream_failure_before_first_chunk_falls_back_with_audit_row(self):
        self.configure({
            "model.provider": "local.llamacpp", "model.model": "fake-1",
            "model.fallback": "local.echo", "model.retry_attempts": "1",
        })
        gateway = models.ModelGateway(
            self.conn, {"local.llamacpp": _FailBeforeChunkProvider()})
        chunks = list(gateway.stream([{"role": "user", "content": "hi"}]))
        self.assertEqual("".join(chunks), "echo: hi ")
        audit = self._degraded_audit()
        self.assertEqual(len(audit), 1)
        target, detail = audit[0]
        self.assertEqual(target, "local.echo")
        self.assertEqual(
            (detail["provider_from"], detail["provider_to"]),
            ("local.llamacpp", "local.echo"))
        self.assertIn("ProviderError", detail["reason"])

    def test_stream_failure_after_first_chunk_raises_no_splice(self):
        self.configure({
            "model.provider": "local.llamacpp", "model.model": "fake-1",
            "model.fallback": "local.echo", "model.retry_attempts": "1",
        })
        gateway = models.ModelGateway(
            self.conn, {"local.llamacpp": _MidStreamFailureProvider()})
        iterator = gateway.stream([{"role": "user", "content": "hi"}])
        self.assertEqual(next(iterator), "partial ")
        with self.assertRaises(ProviderError) as caught:
            next(iterator)
        self.assertIn("model stream failed", str(caught.exception))
        self.assertEqual(self._degraded_audit(), [])

    def test_open_route_breaker_skips_local_and_marks_degraded(self):
        self.configure({
            "model.provider": "local.ollama", "model.model": "llama",
            "model.local.model": "llama", "model.fallback": "local.echo",
            "model.retry_attempts": "1",
        })
        local = _CountingLocalProvider()
        gateway = models.ModelGateway(self.conn, {"local.ollama": local})
        self.set("model.routes", json.dumps(
            {"routes": [route_row(provider="local.ollama", model="llama", priority=0)]}))
        self.set("model.route_breaker", json.dumps(
            breaker_doc("chat|local.ollama|llama")))
        response = gateway.chat(self.messages, use_cache=False)
        self.assertEqual(local.calls, 0)
        self.assertEqual((response.provider, response.degraded), ("local.echo", True))
        audit = self._degraded_audit()
        self.assertEqual(len(audit), 1)
        _, detail = audit[0]
        self.assertEqual(
            (detail["provider_from"], detail["provider_to"]),
            ("local.ollama", "local.echo"))
        self.assertIn("breaker-open", detail["reason"])

    def test_all_open_no_fallback_raises_with_reasons(self):
        self.configure({
            "model.provider": "local.ollama", "model.model": "llama",
            "model.local.model": "llama", "model.fallback": "",
            "model.retry_attempts": "1",
        })
        local = _CountingLocalProvider()
        gateway = models.ModelGateway(self.conn, {"local.ollama": local})
        self.set("model.routes", json.dumps(
            {"routes": [route_row(provider="local.ollama", model="llama", priority=0)]}))
        self.set("model.route_breaker", json.dumps(
            breaker_doc("chat|local.ollama|llama")))
        with self.assertRaises(ProviderError) as caught:
            gateway.chat(self.messages, use_cache=False)
        message = str(caught.exception)
        self.assertIn("breaker-open", message)
        self.assertIn("local.ollama", message)
        self.assertEqual(local.calls, 0)
        self.assertEqual(self._degraded_audit(), [])

    def test_cli_local_status_json_degraded_reason(self):
        dead = "http://127.0.0.1:{}".format(_closed_local_port())
        code, _, err = self._cli("config", "set", "model.local.base_url", dead)
        self.assertEqual(code, 0, err)
        code, out, err = self._cli("model", "local", "status", "--json")
        self.assertEqual(code, 1)
        status = json.loads(out)
        self.assertEqual((status["reachable"], status["degraded"]), (False, True))
        self.assertIn("connect_failed", status["degraded_reason"])
        self.assertIn(dead, status["degraded_reason"])
        code, out, err = self._cli("model", "local", "status")
        self.assertEqual(code, 1)
        for line in ("base_url:", "kind:", "reachable:", "version:",
                     "model:", "degraded:", "degraded_reason:"):
            self.assertIn(line, out)
        with FakeLocalRuntime() as server:
            code, _, err = self._cli(
                "config", "set", "model.local.base_url", server.url)
            self.assertEqual(code, 0, err)
            code, _, err = self._cli(
                "config", "set", "model.local.model", "alpha:1b")
            self.assertEqual(code, 0, err)
            code, out, err = self._cli("model", "local", "status", "--json")
            self.assertEqual(code, 0, err)
            status = json.loads(out)
            self.assertEqual((status["degraded"], status["degraded_reason"]),
                             (False, None))
            code, _, err = self._cli(
                "config", "set", "model.local.model", "missing:9b")
            self.assertEqual(code, 0, err)
            code, out, err = self._cli("model", "local", "status", "--json")
            self.assertEqual(code, 0, err)
            self.assertIn("missing:9b", json.loads(out)["degraded_reason"])
            code, _, err = self._cli(
                "config", "set", "model.local.kind", "llamacpp")
            self.assertEqual(code, 0, err)
            server.httpd.v1_raw = b"not json"
            code, out, err = self._cli("model", "local", "status", "--json")
            self.assertEqual(code, 0, err)
            status = json.loads(out)
            self.assertTrue(status["degraded"])
            self.assertIn("discovery", status["degraded_reason"].lower())


class RouteLedgerTest(unittest.TestCase):
    """#712: ModelGateway.chat records one model.route.selected ledger event."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        self.a = RouteProvider("test.a")
        self.b = RouteProvider("test.b")
        self.remote = RouteProvider("test.remote", local=False)
        self.gateway = models.ModelGateway(
            self.conn,
            {"test.a": self.a, "test.b": self.b, "test.remote": self.remote},
        )
        self.messages = [{"role": "user", "content": "hello"}]

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _routes(self, *rows):
        set_setting(self.conn, "model.routes", json.dumps({"routes": list(rows)}))

    def _route_events(self, conn=None):
        conn = conn or self.conn
        rows = conn.execute(
            "SELECT payload, taint FROM events "
            "WHERE source = 'model' AND type = 'model.route.selected' "
            "ORDER BY rowid"
        ).fetchall()
        return [(json.loads(row["payload"]), row["taint"]) for row in rows]

    def test_chat_appends_model_route_selected_event(self):
        gateway = models.ModelGateway(self.conn)
        response = gateway.chat(
            [{"role": "user", "content": "hello"}], task="brief")
        self.assertEqual((response.provider, response.model), ("local.echo", "echo-1"))
        events = self._route_events()
        self.assertEqual(len(events), 1)
        payload, taint = events[0]
        self.assertEqual(taint, "trusted")
        self.assertEqual(
            set(payload),
            {"task", "provider", "model", "reason", "fallback",
             "degraded", "degraded_reason", "sensitivity"},
        )
        self.assertEqual(payload, {
            "task": "brief",
            "provider": "local.echo",
            "model": "echo-1",
            "reason": "static-chain",
            "fallback": "static-chain",
            "degraded": False,
            "degraded_reason": None,
            "sensitivity": "normal",
        })

    def test_chat_route_event_uses_selected_candidate_and_reason(self):
        self._routes(
            route_row(task="brief", provider="local.echo", model="echo-1",
                      priority=1, weight=10.0),
            route_row(task="brief", provider="local.echo", model="echo-2",
                      priority=5, weight=0.0),
        )
        response = self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual((response.provider, response.model), ("local.echo", "echo-1"))
        events = self._route_events()
        self.assertEqual(len(events), 1)
        payload, _ = events[0]
        self.assertEqual(payload, {
            "task": "brief",
            "provider": "local.echo",
            "model": "echo-1",
            "reason": "selected",
            "fallback": None,
            "degraded": False,
            "degraded_reason": None,
            "sensitivity": "normal",
        })
        self.assertNotIn("echo-2", json.dumps(payload))

    def test_chat_route_event_on_static_chain_fallback(self):
        set_setting(self.conn, "model.provider", "test.b")
        set_setting(self.conn, "model.model", "b-static")
        self._routes(
            route_row(task="brief", provider="test.remote", model="remote-1",
                      local_only=True),
        )
        response = self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual((response.provider, response.model), ("test.b", "b-static"))
        events = self._route_events()
        self.assertEqual(len(events), 1)
        payload, _ = events[0]
        self.assertEqual(payload, {
            "task": "brief",
            "provider": "test.b",
            "model": "b-static",
            "reason": "static-chain",
            "fallback": "static-chain",
            "degraded": False,
            "degraded_reason": None,
            "sensitivity": "normal",
        })

    def test_chat_route_event_has_no_prompt_or_secret_canary(self):
        canary = "PROMPT-CANARY-7f3a"
        api_key = "sk-route-canary-9f2e"
        messages = [{"role": "user", "content": canary + " please keep this secret"}]
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": api_key}):
            response = self.gateway.chat(
                messages, task="brief", sensitivity="secret")
        self.assertEqual(response.provider, "local.echo")
        events = self._route_events()
        self.assertEqual(len(events), 1)
        payload, _ = events[0]
        self.assertEqual(len(payload), 8)
        self.assertEqual(payload["sensitivity"], "secret")
        self.assertEqual(payload["task"], "brief")
        serialized = json.dumps(payload)
        for needle in (canary, api_key, "Authorization", "Bearer",
                       "please keep this secret", "echo:"):
            self.assertNotIn(needle, serialized)

    def test_chat_route_event_once_per_call_and_never_on_route_or_explain(self):
        gateway = models.ModelGateway(
            self.conn,
            {"test.a": self.a, "test.b": self.b},
            home=Path(self.tmp.name),
        )
        first = gateway.chat(self.messages, task="brief", use_cache=True)
        second = gateway.chat(self.messages, task="brief", use_cache=True)
        self.assertFalse(first.cached)
        self.assertTrue(second.cached)
        self.assertEqual(len(self._route_events()), 2)
        decision = gateway.route("brief")
        self.assertEqual(decision["task"], "brief")
        self.assertEqual(len(self._route_events()), 2)
        home = Path(tempfile.mkdtemp(dir=self.tmp.name))
        code, _, err = run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        cli_conn = connect(home / "daythread.db")
        try:
            set_setting(cli_conn, "model.provider", "local.echo")
            set_setting(cli_conn, "model.routes", json.dumps({"routes": [
                route_row(task="brief", provider="local.echo", model="echo-1",
                          priority=1, weight=1.0),
            ]}))
        finally:
            cli_conn.close()
        for flag in ("--json", "--explain"):
            code, out, err = run_cli(
                ["--home", str(home), "model", "route", "--task", "brief", flag])
            self.assertEqual(code, 0, err)
            cli_conn = connect(home / "daythread.db")
            try:
                self.assertEqual(self._route_events(cli_conn), [])
            finally:
                cli_conn.close()

    def test_chat_route_event_written_before_provider_failure(self):
        set_setting(self.conn, "model.provider", "test.fail")
        set_setting(self.conn, "model.model", "fail-1")
        set_setting(self.conn, "model.retry_attempts", "1")
        gateway = models.ModelGateway(self.conn, {"test.fail": FailingProvider()})
        with self.assertRaises(ProviderError):
            gateway.chat(self.messages, task="brief", use_cache=False)
        events = self._route_events()
        self.assertEqual(len(events), 1)
        payload, _ = events[0]
        self.assertEqual(payload["provider"], "test.fail")
        self.assertEqual(payload["model"], "fail-1")
        self.assertEqual(payload["reason"], "static-chain")
        self.assertEqual(payload["fallback"], "static-chain")
        set_setting(self.conn, "model.max_input_chars", "3")
        with self.assertRaises(ValidationError):
            gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual(len(self._route_events()), 1)

    def test_chat_route_event_carries_degraded_metadata(self):
        self.gateway.chat(self.messages, task="brief", use_cache=False)
        spent = models.spent_today_tokens(self.conn)
        self.assertGreater(spent, 0)
        budget = spent + 1
        pct = spent * 100 // budget
        set_setting(self.conn, "model.daily_token_budget", str(budget))
        set_setting(self.conn, "model.degrade_at_pct", str(pct))
        response = self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual(response.provider, "local.echo")
        payload, _ = self._route_events()[-1]
        self.assertTrue(payload["degraded"])
        self.assertEqual(
            payload["degraded_reason"],
            "daily-token-budget-pct (spent {} >= {}% of {})".format(
                spent, pct, budget),
        )


class RouteMetricsTest(_RouteBase):
    """#727: chat() emits route-selection, degradation, cost, latency and explain metrics."""

    def setUp(self):
        super().setUp()
        self.a = RouteProvider("test.a", prompt_tokens=100, completion_tokens=40)
        self.b = RouteProvider("test.b", prompt_tokens=50, completion_tokens=10)
        self.gateway = models.ModelGateway(
            self.conn,
            {"test.a": self.a, "test.b": self.b},
            home=Path(self.tmp.name),
        )
        self._configure({
            "model.provider": "test.a",
            "model.model": "a-1",
            "model.prices": json.dumps(
                {"test.a|a-1": {"input_per_1k": 2.0, "output_per_1k": 4.0}}
            ),
        })
        self.messages = [{"role": "user", "content": "hello"}]

    def _metric(self, name):
        row = self.conn.execute(
            "SELECT value FROM metrics WHERE name = ?", (name,)
        ).fetchone()
        return None if row is None else row["value"]

    def _route_names(self):
        return [row["name"] for row in self.conn.execute(
            "SELECT name FROM metrics WHERE name LIKE 'model.route.%' ORDER BY name"
        )]

    def _completed_detail(self):
        row = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'model.completed' "
            "ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return json.loads(row["detail"])

    def test_chat_increments_selected_counter_per_resolved_call(self):
        self._routes(route_row(task="brief", provider="test.a", model="a-1", priority=0))
        self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual(self._metric("model.route.selected.brief.test.a"), 1.0)
        self.assertIsNone(self._metric("model.route.degraded"))
        self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual(self._metric("model.route.selected.brief.test.a"), 2.0)

    def test_degraded_decision_increments_route_degraded(self):
        self._configure({"model.daily_token_budget": "1000", "model.degrade_at_pct": "80"})
        self._routes(route_row(task="brief", provider="test.a", model="a-1", priority=0))
        insert_usage(
            self.conn,
            [("s1", _today_ts(1), 800, 0, 1, 0)],
            task="extract",
            provider="seed",
            model="s-1",
        )
        response = self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual(response.provider, "test.a")
        self.assertEqual(self._metric("model.route.degraded"), 1.0)
        self.assertEqual(self._metric("model.route.selected.brief.test.a"), 1.0)

    def test_success_adds_cost_latency_and_explain_ms(self):
        self._routes(route_row(task="brief", provider="test.a", model="a-1", priority=0))
        response = self.gateway.chat(self.messages, task="brief", use_cache=False)
        detail = self._completed_detail()
        self.assertEqual(detail["cost_usd"], 0.36)
        self.assertEqual(self._metric("model.route.cost_usd"), detail["cost_usd"])
        self.assertGreaterEqual(response.latency_ms, 0.0)
        self.assertEqual(self._metric("model.route.latency_ms"), response.latency_ms)
        explain = self._metric("model.route.explain_ms")
        self.assertGreater(explain, 0.0)
        self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertGreater(self._metric("model.route.explain_ms"), explain)
        self.assertGreater(self._metric("model.route.latency_ms"), response.latency_ms)

        cost_before = self._metric("model.route.cost_usd")
        self._configure({"model.prices": ""})
        self.gateway.chat(self.messages, task="brief", use_cache=False)
        self.assertIsNone(self._completed_detail()["cost_usd"])
        self.assertEqual(self._metric("model.route.cost_usd"), cost_before)

        explain_before = self._metric("model.route.explain_ms")
        latency_before = self._metric("model.route.latency_ms")
        self._configure({
            "model.provider": "test.fail",
            "model.model": "fail-1",
            "model.retry_attempts": "1",
            "model.routes": "",
        })
        failing = models.ModelGateway(self.conn, {"test.fail": FailingProvider()})
        with self.assertRaises(ProviderError):
            failing.chat(self.messages, task="brief", use_cache=False)
        self.assertEqual(self._metric("model.route.cost_usd"), cost_before)
        self.assertEqual(self._metric("model.route.latency_ms"), latency_before)
        self.assertGreater(self._metric("model.route.explain_ms"), explain_before)
        self.assertEqual(self._metric("model.route.selected.brief.test.fail"), 1.0)

    def test_cache_hit_counts_selected_and_explain_only(self):
        if not crypto.HAVE_CRYPTO:
            self.skipTest("crypto backend unavailable for cache hit")
        self._routes(route_row(task="brief", provider="test.a", model="a-1", priority=0))
        first = self.gateway.chat(self.messages, task="brief", use_cache=True)
        self.assertFalse(first.cached)
        selected = self._metric("model.route.selected.brief.test.a")
        explain = self._metric("model.route.explain_ms")
        cost = self._metric("model.route.cost_usd")
        latency = self._metric("model.route.latency_ms")
        second = self.gateway.chat(self.messages, task="brief", use_cache=True)
        self.assertTrue(second.cached)
        self.assertEqual(self.a.calls, 1)
        self.assertEqual(self._metric("model.route.selected.brief.test.a"), selected + 1.0)
        self.assertGreater(self._metric("model.route.explain_ms"), explain)
        self.assertEqual(self._metric("model.route.cost_usd"), cost)
        self.assertEqual(self._metric("model.route.latency_ms"), latency)

    def test_route_and_explain_paths_emit_no_route_metrics(self):
        self._routes(route_row(task="brief", provider="test.a", model="a-1", priority=0))
        self.assertEqual(self.gateway.route("brief")["task"], "brief")
        self.assertEqual(self._route_names(), [])
        home = Path(tempfile.mkdtemp(dir=self.tmp.name))
        code, _, err = run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        cli_conn = connect(home / "daythread.db")
        try:
            set_setting(cli_conn, "model.provider", "local.echo")
            set_setting(cli_conn, "model.model", "echo-1")
            set_setting(cli_conn, "model.routes", json.dumps({"routes": [
                route_row(task="brief", provider="local.echo", model="echo-1",
                          priority=1, weight=1.0),
            ]}))
        finally:
            cli_conn.close()
        for flag in ("--json", "--explain"):
            code, _, err = run_cli(
                ["--home", str(home), "model", "route", "--task", "brief", flag]
            )
            self.assertEqual(code, 0, err)
        cli_conn = connect(home / "daythread.db")
        try:
            rows = cli_conn.execute(
                "SELECT name FROM metrics WHERE name LIKE 'model.route.%'"
            ).fetchall()
            self.assertEqual(rows, [])
        finally:
            cli_conn.close()

    def test_metric_name_sanitizes_provider_and_never_contains_prompt(self):
        weird = RouteProvider("test.weird/provider", local=True)
        gateway = models.ModelGateway(self.conn, {"test.weird/provider": weird})
        self._configure({
            "model.provider": "test.weird/provider",
            "model.model": "w-1",
            "model.prices": "",
        })
        self._routes(route_row(
            task="brief", provider="test.weird/provider", model="w-1", priority=0
        ))
        canary = "PROMPT-CANARY-7f3a"
        gateway.chat(
            [{"role": "user", "content": canary}], task="brief", use_cache=False
        )
        names = self._route_names()
        self.assertIn("model.route.selected.brief.test.weird_provider", names)
        all_names = [row["name"] for row in self.conn.execute(
            "SELECT name FROM metrics ORDER BY name"
        )]
        self.assertTrue(all(canary not in name for name in all_names))
        self.assertTrue(all(" " not in name and "/" not in name for name in names))

    def test_route_ledger_payload_unchanged(self):
        self._routes(route_row(task="brief", provider="test.a", model="a-1", priority=0))
        self.gateway.chat(self.messages, task="brief", use_cache=False)
        rows = self.conn.execute(
            "SELECT payload, taint FROM events WHERE source = 'model' "
            "AND type = 'model.route.selected' ORDER BY rowid"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        payload = json.loads(rows[0]["payload"])
        self.assertEqual(
            set(payload),
            {"task", "provider", "model", "reason", "fallback",
             "degraded", "degraded_reason", "sensitivity"},
        )
        self.assertEqual(payload["provider"], "test.a")
        self.assertEqual(payload["model"], "a-1")
        self.assertEqual(rows[0]["taint"], "trusted")

    def test_stream_emits_no_route_metrics_and_keeps_existing_counters(self):
        self._configure({"model.prices": ""})
        self._routes(route_row(task="brief", provider="test.a", model="a-1", priority=0))
        chunks = list(self.gateway.stream(self.messages, task="brief"))
        self.assertEqual("".join(chunks), "test.a:a-1")
        self.assertEqual(self._route_names(), [])
        self.assertEqual(self._metric("model.calls"), 1.0)
        self.assertEqual(self._metric("model.streams"), 1.0)


if __name__ == "__main__":
    unittest.main()

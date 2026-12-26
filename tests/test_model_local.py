"""Local Ollama provider: loopback-only transport, discovery, health, CLI (#317)."""

import contextlib
import io
import json
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from daythread import cli, models, net
from daythread.db import connect, init_db, set_setting
from daythread.errors import ProviderError, ValidationError


class _Handler(BaseHTTPRequestHandler):
    def _record(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.requests.append(
            {"method": self.command, "path": self.path, "body": body,
             "headers": dict(self.headers)}
        )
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
        if self.path == "/api/tags":
            if self.server.tags_raw is not None:
                self._send(self.server.tags_raw)
            else:
                self._json({"models": [{"name": name} for name in self.server.models]})
        elif self.path == "/api/version":
            self._json({"version": self.server.version})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        body = self._record()
        if self.path != "/v1/chat/completions":
            self._json({"error": "not found"}, 404)
            return
        self.server.chat_bodies.append(json.loads(body.decode("utf-8")))
        if self.server.redirect:
            self.send_response(302)
            self.send_header("Location", "http://example.com/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.server.stream:
            chunk = (
                'data: {"model":"llama3.2:1b","choices":[{"delta":{"content":"hel"}}]}\n\n'
                'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n'
                "data: [DONE]\n\n"
            ).encode("utf-8")
            self._send(chunk, content_type="text/event-stream")
            return
        if self.server.chat_raw is not None:
            self._send(self.server.chat_raw)
            return
        self._json(
            {
                "model": self.server.answer_model
                or self.server.chat_bodies[-1]["model"],
                "choices": [{"message": {"content": "hi there"}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 7},
            }
        )

    def log_message(self, *args):
        return None


class FakeOllama:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.requests = []
        self.httpd.chat_bodies = []
        self.httpd.models = ["llama3.2:1b", "qwen2.5:0.5b"]
        self.httpd.version = "0.5.4"
        self.httpd.answer_model = None
        self.httpd.tags_raw = None
        self.httpd.chat_raw = None
        self.httpd.redirect = False
        self.httpd.stream = False
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return "http://127.0.0.1:{}".format(self.httpd.server_address[1])

    @property
    def requests(self):
        return self.httpd.requests

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc_info):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def _closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class ModelLocalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        self.addCleanup(self.conn.close)
        init_db(self.conn)

    def set(self, key, value):
        set_setting(self.conn, key, str(value))

    def gateway(self):
        return models.ModelGateway(self.conn)

    def configure(self, base_url, **extra):
        self.set("model.provider", "local.ollama")
        self.set("model.model", "")
        self.set("model.retry_attempts", "1")
        self.set("model.local.base_url", base_url)
        for key, value in extra.items():
            self.set(key, value)

    def provider(self, base_url, **extra):
        self.configure(base_url, **extra)
        return models.local_provider(self.conn)

    def test_local_chat_roundtrip(self):
        with FakeOllama() as server:
            self.configure(server.url)
            response = self.gateway().chat([{"role": "user", "content": "hi"}], use_cache=False)
        self.assertEqual(response.text, "hi there")
        self.assertEqual(response.provider, "local.ollama")
        self.assertEqual(response.model, "llama3.2:1b")
        self.assertEqual((response.prompt_tokens, response.completion_tokens), (5, 7))
        row = self.conn.execute(
            "SELECT provider, model, prompt_tokens, completion_tokens FROM model_usage"
        ).fetchone()
        self.assertEqual(tuple(row), ("local.ollama", "llama3.2:1b", 5, 7))
        audit = self.conn.execute(
            "SELECT target FROM audit WHERE action = 'model.completed'"
        ).fetchall()
        self.assertEqual([item["target"] for item in audit], ["local.ollama"])

    @unittest.skipUnless(models.crypto.HAVE_CRYPTO, "encrypted cache requires crypto")
    def test_changing_installed_model_does_not_reuse_previous_answer(self):
        with FakeOllama() as server:
            self.configure(server.url)
            gateway = models.ModelGateway(self.conn, home=self.home)
            messages = [{"role": "user", "content": "same prompt"}]
            for name in ("alpha", "beta", "beta"):
                self.set("model.local.model", name)
                self.assertEqual(gateway.chat(messages).model, name)
            self.assertEqual([body["model"] for body in server.httpd.chat_bodies], ["alpha", "beta"])

    def test_local_chat_request_shape(self):
        with FakeOllama() as server:
            provider = self.provider(
                server.url,
                **{"model.local.keep_alive": "10m", "model.local.timeout_seconds": "2.5"},
            )
            self.assertEqual(provider.timeout, 2.5)
            provider.complete("ignored", [{"role": "user", "content": "hi"}], 0.2, 32)
            request = server.requests[-1]
            self.assertEqual((request["method"], request["path"]), ("POST", "/v1/chat/completions"))
            headers = {key.lower(): value for key, value in request["headers"].items()}
            self.assertEqual(headers.get("content-type"), "application/json")
            self.assertEqual(headers.get("authorization"), "Bearer ollama")
            body = server.httpd.chat_bodies[0]
            self.assertEqual(body["model"], "llama3.2:1b")
            self.assertEqual(body["messages"], [{"role": "user", "content": "hi"}])
            self.assertEqual(body["temperature"], 0.2)
            self.assertEqual(body["max_tokens"], 32)
            self.assertIs(body["stream"], False)
            self.assertEqual(body["keep_alive"], "10m")

    def test_local_stream_roundtrip(self):
        with FakeOllama() as server:
            server.httpd.stream = True
            provider = self.provider(server.url)
            chunks = list(provider.stream("m", [{"role": "user", "content": "hi"}], 0.2, 8))
        self.assertEqual("".join(chunks), "hello")

    def test_local_empty_model_resolves_from_discovery(self):
        with FakeOllama() as server:
            self.configure(server.url)
            gateway = self.gateway()
            first = gateway.chat([{"role": "user", "content": "one"}], use_cache=False)
            self.assertEqual(first.model, "llama3.2:1b")
            server.httpd.models = ["newest:7b"]
            second = gateway.chat([{"role": "user", "content": "two"}], use_cache=False)
        self.assertEqual(second.model, "newest:7b")
        self.assertEqual([body["model"] for body in server.httpd.chat_bodies],
                         ["llama3.2:1b", "newest:7b"])

    def test_local_usage_is_estimated_when_absent(self):
        with FakeOllama() as server:
            server.httpd.chat_raw = json.dumps(
                {"model": "llama3.2:1b", "choices": [{"message": {"content": "short answer"}}]}
            ).encode("utf-8")
            provider = self.provider(server.url)
            response = provider.complete("m", [{"role": "user", "content": "hi"}], 0.2, 8)
        self.assertGreater(response.prompt_tokens, 0)
        self.assertGreater(response.completion_tokens, 0)

    def test_local_discovery_sorted_and_empty(self):
        with FakeOllama() as server:
            server.httpd.models = ["zed:1b", "alpha:1b", "mike:2b"]
            provider = self.provider(server.url)
            self.assertEqual(provider.list_local_models(), ["alpha:1b", "mike:2b", "zed:1b"])
            server.httpd.models = []
            self.assertEqual(provider.list_local_models(), [])
            with self.assertRaises(ProviderError) as raised:
                provider.complete("", [{"role": "user", "content": "hi"}], 0.2, 8)
        self.assertIn("ollama serve", str(raised.exception))
        self.assertEqual(server.httpd.chat_bodies, [])

    def test_local_health_up_and_down(self):
        with FakeOllama() as server:
            health = self.provider(server.url).local_health()
        self.assertEqual(
            health,
            {"base_url": server.url, "reachable": True, "version": "0.5.4",
             "model": "llama3.2:1b", "degraded": False, "kind": "ollama"},
        )
        dead = "http://127.0.0.1:{}".format(_closed_port())
        down = self.provider(dead).local_health()
        self.assertEqual(
            down,
            {"base_url": dead, "reachable": False, "version": "", "model": "",
             "degraded": True, "kind": "ollama"},
        )

    def test_local_base_url_must_be_loopback(self):
        with FakeOllama() as server:
            port = server.httpd.server_address[1]
            for base in ("http://192.168.1.10:11434", "http://ollama.example.com"):
                with self.assertRaises(ProviderError) as raised:
                    self.provider(base)
                message = str(raised.exception)
                self.assertIn("model.local.allow_remote", message)
                self.assertIn("net.allow_hosts", message)
            remote = "http://192.168.1.10:{}".format(port)
            self.set("model.local.allow_remote", "1")
            with self.assertRaises(ProviderError) as raised:
                models.local_provider(self.conn)
            self.assertIn("net.allow_hosts", str(raised.exception))
            self.set("net.allow_hosts", "192.168.1.10")
            self.set("model.local.base_url", remote)
            models.local_provider(self.conn)  # allowlisted: allowed
            self.set("model.egress", "local_only")
            with self.assertRaises(ProviderError) as raised:
                models.local_provider(self.conn)
            self.assertIn("local_only", str(raised.exception))

    def test_local_loopback_literals(self):
        with FakeOllama() as server:
            self.set("model.local.allow_remote", "0")
            for base in (
                server.url,
                server.url.replace("127.0.0.1", "localhost"),
                server.url.replace("127.0.0.1", "[::1]"),
                server.url.replace("127.0.0.1", "[::ffff:127.0.0.1]"),
            ):
                self.set("model.local.base_url", base)
                models.local_provider(self.conn)  # construction is the guard
                target = net.parse_url(
                    base + "/api/version",
                    net.EgressPolicy(allow_private=True, allow_http=True),
                )
                self.assertTrue(net.is_loopback_host(target.host), base)

    def test_local_redirect_is_not_followed(self):
        with FakeOllama() as server:
            server.httpd.redirect = True
            provider = self.provider(server.url, **{"model.local.model": "m"})
            with self.assertRaises(ProviderError) as raised:
                provider.complete("m", [{"role": "user", "content": "hi"}], 0.2, 8)
        self.assertIn("redirect", str(raised.exception).lower())
        posts = [item for item in server.requests if item["method"] == "POST"]
        self.assertEqual(len(posts), 1)

    def test_local_only_permits_ollama_refuses_openai(self):
        with FakeOllama() as server:
            self.configure(server.url)
            self.set("model.egress", "local_only")
            response = self.gateway().chat([{"role": "user", "content": "hi"}], use_cache=False)
            self.assertEqual(response.provider, "local.ollama")
            self.set("model.provider", "openai.compatible")
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}):
                with self.assertRaises(ProviderError) as raised:
                    self.gateway().chat([{"role": "user", "content": "hi"}], use_cache=False)
        self.assertIn("local_only", str(raised.exception))

    def test_local_kind_unknown_is_refused(self):
        with FakeOllama() as server:
            self.configure(server.url, **{"model.local.kind": "vllm"})
            with self.assertRaises(ProviderError) as raised:
                self.gateway().chat([{"role": "user", "content": "hi"}], use_cache=False)
        self.assertIn("vllm", str(raised.exception))
        self.assertIn("ollama", str(raised.exception))
        self.assertIn("llamacpp", str(raised.exception))

    def test_local_malformed_payload_is_provider_error(self):
        with FakeOllama() as server:
            provider = self.provider(server.url)
            server.httpd.tags_raw = b"not json"
            with self.assertRaises(ProviderError) as raised:
                provider.list_local_models()
            self.assertIn("/api/tags", str(raised.exception))
            server.httpd.tags_raw = b'{"models": "nope"}'
            with self.assertRaises(ProviderError) as raised:
                provider.list_local_models()
            self.assertIn("/api/tags", str(raised.exception))

    def test_local_base_url_validation(self):
        cases = (
            ("127.0.0.1:11434", "scheme"),
            ("http://user:pass@127.0.0.1:11434", "credentials"),
            ("http://127.0.0.1:11434/v1", "path"),
            ("http://127.0.0.1:11434?x=1", "query"),
            ("http://" + "a" * net.MAX_URL_LENGTH, "MAX_URL_LENGTH"),
        )
        for base, marker in cases:
            with self.assertRaises(ValidationError) as raised:
                models.LocalOllamaProvider(base)
            self.assertIn("model.local.base_url", str(raised.exception))
            self.assertIn(marker, str(raised.exception))

    def test_local_timeout_and_keep_alive_validation(self):
        with self.assertRaises(ValidationError) as raised:
            models.LocalOllamaProvider("http://127.0.0.1:11434", timeout=0)
        self.assertIn("model.local.timeout_seconds", str(raised.exception))
        for keep_alive in ("", "soon", "5 minutes"):
            with self.assertRaises(ValidationError) as raised:
                models.LocalOllamaProvider("http://127.0.0.1:11434", keep_alive=keep_alive)
            self.assertIn("model.local.keep_alive", str(raised.exception))
        for keep_alive in ("5m", "1h", "-1"):
            models.LocalOllamaProvider("http://127.0.0.1:11434", keep_alive=keep_alive)

    def test_local_response_over_cap_is_provider_error(self):
        with FakeOllama() as server:
            server.httpd.chat_raw = b"x" * (net.LOOPBACK_MAX_BYTES + 1)
            provider = self.provider(server.url)
            with self.assertRaises(ProviderError) as raised:
                provider.complete("m", [{"role": "user", "content": "hi"}], 0.2, 8)
        self.assertIn("cap", str(raised.exception).lower())

    def test_cli_model_local_list_and_status(self):
        with FakeOllama() as server:
            self._cli_set("model.local.base_url", server.url)
            code, out, err = self._cli("model", "local", "list", "--json")
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out),
                             {"base_url": server.url, "models": ["llama3.2:1b", "qwen2.5:0.5b"]})
            code, out, err = self._cli("model", "local", "status", "--json")
            self.assertEqual(code, 0, err)
            status = json.loads(out)
            self.assertEqual(
                (status["reachable"], status["version"], status["degraded"]),
                (True, "0.5.4", False),
            )
            server.httpd.models = []
            code, out, err = self._cli("model", "local", "list")
            self.assertEqual(code, 1)
            self.assertIn("ollama serve", err)
        dead = "http://127.0.0.1:{}".format(_closed_port())
        self._cli_set("model.local.base_url", dead)
        code, out, err = self._cli("model", "local", "status", "--json")
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["reachable"])
        self.assertIn("ollama serve", err)
        self.assertNotIn("Traceback", err)

    def test_cli_model_list_does_not_contact_runtime(self):
        dead = "http://127.0.0.1:{}".format(_closed_port())
        self._cli_set("model.provider", "local.ollama")
        self._cli_set("model.local.base_url", dead)
        code, out, err = self._cli("--json", "model", "list")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertIn("local.ollama", data["providers"])
        self.assertEqual(data["config"]["local"]["base_url"], dead)
        self.assertEqual(data["config"]["local"]["kind"], "ollama")
        self.assertEqual(data["config"]["local"]["keep_alive"], "5m")

    def test_cli_ask_through_local_ollama(self):
        with FakeOllama() as server:
            self._cli_set("model.provider", "local.ollama")
            self._cli_set("model.model", "")
            self._cli_set("model.local.base_url", server.url)
            code, out, err = self._cli("ask", "hi")
        self.assertEqual(code, 0, err)
        self.assertIn("hi there", out)

    # -- CLI helpers -----------------------------------------------------

    def _cli_set(self, key, value):
        code, out, err = self._cli("config", "set", key, value)
        self.assertEqual(code, 0, err)

    def _cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--home", str(self.home)] + list(argv))
        return code, out.getvalue(), err.getvalue()


if __name__ == "__main__":
    unittest.main()

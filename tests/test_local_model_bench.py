"""Deterministic local-model bench (#655): loopback only, p95 gateway overhead."""

import contextlib
import json
import math
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from daythread import models, net
from daythread.db import connect, init_db, set_setting


def _p95(values):
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


class _BenchHandler(BaseHTTPRequestHandler):
    def _send(self, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        started = time.monotonic()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b"{}"
        if self.path == "/api/show":
            self._send({"model_info": {"llama.context_length": 4096},
                        "capabilities": ["completion"]})
            return
        if self.path == "/v1/chat/completions":
            payload = json.loads(body.decode("utf-8"))
            self._send({
                "model": payload.get("model", ""),
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": 4, "completion_tokens": 1},
            })
            self.server.handler_times.append(time.monotonic() - started)
            return
        self._send({"error": "not found"})

    def log_message(self, *args):
        return None


class _BenchServer:
    """In-process OpenAI-compatible loopback server for the local-model bench."""

    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _BenchHandler)
        self.httpd.handler_times = []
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


@contextlib.contextmanager
def _record_loopback_hosts(hosts):
    real_fetch = net.fetch_loopback
    real_create = socket.create_connection

    def record(host):
        hosts.append(host)
        if host not in ("127.0.0.1", "::1"):
            raise AssertionError("non-loopback host attempted: {!r}".format(host))

    def fetch(request, *args, **kwargs):
        url = request.full_url if hasattr(request, "full_url") else str(request)
        record(urlsplit(url).hostname or "")
        return real_fetch(request, *args, **kwargs)

    def create_connection(address, *args, **kwargs):
        record(str(address[0]))
        return real_create(address, *args, **kwargs)

    with mock.patch.object(net, "fetch_loopback", fetch), mock.patch.object(
        socket, "create_connection", create_connection
    ):
        yield


class LocalModelBenchTest(unittest.TestCase):
    REQUESTS = 100

    def test_bench_100_requests_stay_on_loopback_and_keep_p95_overhead_under_20ms(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        conn = connect(Path(tmp.name) / "daythread.db")
        self.addCleanup(conn.close)
        init_db(conn)
        hosts = []
        with _BenchServer() as server:
            for key, value in {
                "model.provider": "local.ollama",
                "model.model": "bench:1b",
                "model.local.model": "bench:1b",
                "model.local.base_url": server.url,
                "model.local.timeout_seconds": "5",
                "model.retry_attempts": "1",
            }.items():
                set_setting(conn, key, value)
            gateway = models.ModelGateway(conn)
            messages = [{"role": "user", "content": "bench prompt"}]
            client_times = []
            with _record_loopback_hosts(hosts):
                for _ in range(self.REQUESTS):
                    started = time.monotonic()
                    response = gateway.chat(messages, use_cache=False)
                    client_times.append(time.monotonic() - started)
                    self.assertEqual(
                        (response.provider, response.degraded),
                        ("local.ollama", False))
            handler_times = list(server.httpd.handler_times)
        self.assertEqual(len(handler_times), self.REQUESTS)
        overheads_ms = [
            (client - handler) * 1000.0
            for client, handler in zip(client_times, handler_times)
        ]
        p95 = _p95(overheads_ms)
        host_set = set(hosts)
        print(
            "local model bench: requests={} hosts={} p95_overhead_ms={:.3f} "
            "max_overhead_ms={:.3f}".format(
                self.REQUESTS, sorted(host_set), p95, max(overheads_ms)))
        self.assertTrue(host_set)
        self.assertLessEqual(host_set, {"127.0.0.1", "::1"})
        self.assertLess(p95, 20.0)


if __name__ == "__main__":
    unittest.main()

import json
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from daythread import connectors, db, models, net, oauth, sync
from daythread.errors import EgressDenied


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        self.server.requests.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "accept_encoding": self.headers.get("Accept-Encoding"),
                "host": self.headers.get("Host"),
            }
        )
        if self.path == "/json":
            self._send(200, b'{"ok": true}', "application/json")
        elif self.path == "/echo":
            body = json.dumps({"authorization": self.headers.get("Authorization")}).encode()
            self._send(200, body, "application/json")
        elif self.path == "/big":
            self._send(200, b"x" * 1000, "text/plain")
        elif self.path == "/huge-header":
            self.send_response(200)
            self.send_header("X-Big", "y" * 500)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/redirect-private":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/cross":
            self.send_response(302)
            self.send_header("Location", self.server.cross_url)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for line in (b"data: one\n", b"\n", b"data: two\n", b"\n"):
                self.wfile.write(line)
        else:
            self._send(404, b"{}", "application/json")

    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return None


class LocalServer:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.requests = []
        self.cross_url = ""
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


def local_policy(**kwargs):
    options = {
        "allow_private": True,
        "allow_http": True,
        "max_bytes": 64 * 1024,
        "max_header_bytes": 64 * 1024,
        "max_redirects": 3,
        "timeout": 5.0,
    }
    options.update(kwargs)
    return net.EgressPolicy(**options)


class UrlValidationTest(unittest.TestCase):
    def test_rejects_credentials_schemes_and_long_urls(self):
        policy = net.EgressPolicy()
        for url in (
            "ftp://example.com/file",
            "https://user:pass@example.com/",
            "https://example.com/" + "a" * net.MAX_URL_LENGTH,
            "https://",
        ):
            with self.assertRaises(EgressDenied):
                net.parse_url(url, policy)

    def test_plaintext_public_http_is_denied(self):
        with self.assertRaises(EgressDenied) as raised:
            net.parse_url("http://example.com/", net.EgressPolicy())
        self.assertEqual(raised.exception.reason, "plaintext_http")

    def test_idna_and_default_ports(self):
        target = net.parse_url("https://bücher.example/x?q=1", net.EgressPolicy())
        self.assertEqual(target.host, "xn--bcher-kva.example")
        self.assertEqual(target.port, 443)
        self.assertEqual(target.path, "/x?q=1")


class AddressPolicyTest(unittest.TestCase):
    def test_public_address_passes(self):
        self.assertEqual(
            net.vet_addresses("example.com", ["93.184.216.34"], net.EgressPolicy()),
            ("93.184.216.34",),
        )

    def test_private_and_metadata_are_denied(self):
        for address in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "::1", "fe80::1"):
            with self.assertRaises(EgressDenied):
                net.vet_addresses("example.com", [address], net.EgressPolicy())

    def test_metadata_stays_blocked_even_when_private_is_allowed(self):
        policy = net.EgressPolicy(allow_private=True)
        with self.assertRaises(EgressDenied) as raised:
            net.vet_addresses("169.254.169.254", ["169.254.169.254"], policy)
        self.assertEqual(raised.exception.reason, "blocked_address")
        self.assertEqual(
            net.vet_addresses("127.0.0.1", ["127.0.0.1"], policy), ("127.0.0.1",)
        )

    def test_mixed_answers_are_rejected(self):
        with self.assertRaises(EgressDenied):
            net.vet_addresses("rebind.example", ["93.184.216.34", "10.0.0.1"], net.EgressPolicy())

    def test_allowlist_permits_private_hosts(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"*.internal.example"}))
        self.assertEqual(
            net.vet_addresses("git.internal.example", ["10.0.0.7"], policy),
            ("10.0.0.7",),
        )
        with self.assertRaises(EgressDenied):
            net.vet_addresses("internal.example", ["10.0.0.7"], policy)


class FetchTest(unittest.TestCase):
    def setUp(self):
        net.reset_stats()

    def test_fetch_returns_body_with_identity_encoding(self):
        with LocalServer() as server:
            response = net.fetch(server.url + "/json", policy=local_policy())
            self.assertEqual(response.status, 200)
            self.assertEqual(response.json(), {"ok": True})
            self.assertEqual(server.httpd.requests[0]["accept_encoding"], "identity")
            self.assertIn("127.0.0.1", server.httpd.requests[0]["host"])

    def test_body_and_header_caps(self):
        with LocalServer() as server:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/big", policy=local_policy(max_bytes=100))
            self.assertEqual(raised.exception.reason, "response_too_large")
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(
                    server.url + "/huge-header", policy=local_policy(max_header_bytes=100)
                )
            self.assertEqual(raised.exception.reason, "headers_too_large")

    def test_redirect_to_metadata_is_denied(self):
        with LocalServer() as server:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/redirect-private", policy=local_policy())
            self.assertEqual(raised.exception.reason, "blocked_address")
            self.assertEqual(len(server.httpd.requests), 1)

    def test_redirect_loop_is_capped(self):
        with LocalServer() as server:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/loop", policy=local_policy(max_redirects=2))
            self.assertEqual(raised.exception.reason, "too_many_redirects")

    def test_cross_origin_redirect_strips_authorization(self):
        with LocalServer() as first, LocalServer() as second:
            first.httpd.cross_url = second.url + "/echo"
            request = urllib.request.Request(
                first.url + "/cross",
                headers={"Authorization": "Bearer secret", "X-Trace": "keep"},
            )
            response = net.fetch(request, policy=local_policy())
            self.assertEqual(json.loads(response.body)["authorization"], None)
            self.assertEqual(first.httpd.requests[0]["authorization"], "Bearer secret")
            self.assertEqual(second.httpd.requests[0]["authorization"], None)

    def test_stream_iterates_and_caps(self):
        with LocalServer() as server:
            with net.stream(server.url + "/stream", policy=local_policy()) as response:
                lines = b"".join(response)
            self.assertIn(b"data: one", lines)
            with self.assertRaises(EgressDenied):
                with net.stream(
                    server.url + "/stream", policy=local_policy(max_bytes=4)
                ) as response:
                    list(response)

    def test_error_statuses_raise_http_error_like_urlopen(self):
        with LocalServer() as server:
            with self.assertRaises(urllib.error.HTTPError) as raised:
                net.fetch(server.url + "/missing", policy=local_policy())
            self.assertEqual(raised.exception.code, 404)
            self.assertEqual(json.loads(raised.exception.read()), {})

    def test_denial_is_audited_and_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = db.connect(Path(tmp) / "db.sqlite")
            db.init_db(conn)
            try:
                with net.bind(conn):
                    with self.assertRaises(EgressDenied):
                        net.fetch("https://127.0.0.1:9/")
                row = conn.execute(
                    "SELECT action, target FROM audit WHERE action = 'net.denied'"
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["target"], "127.0.0.1")
                self.assertEqual(net.stats()["denied_by_reason"]["private_address"], 1)
            finally:
                conn.close()

    def test_check_url_reports_vetted_addresses(self):
        resolver = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch("daythread.net.socket.getaddrinfo", return_value=resolver):
            result = net.check_url("https://example.com/")
        self.assertTrue(result["ok"])
        self.assertEqual(result["addresses"], ["93.184.216.34"])

    def test_tls_pins_ip_but_keeps_hostname_for_sni(self):
        recorded = {}

        class FakeSocket:
            pass

        class FakeContext:
            verify_mode = 2
            post_handshake_auth = None
            check_hostname = False

            def wrap_socket(self, sock, server_hostname=None):
                recorded["server_hostname"] = server_hostname
                return sock

        connection = net._PinnedHTTPSConnection(
            "api.example.com", 443, "93.184.216.34", 5.0, FakeContext()
        )
        with mock.patch(
            "daythread.net.socket.create_connection", return_value=FakeSocket()
        ) as create:
            connection.connect()
        create.assert_called_once()
        self.assertEqual(create.call_args.args[0][0], "93.184.216.34")
        self.assertEqual(recorded["server_hostname"], "api.example.com")


class WiringTest(unittest.TestCase):
    def test_no_direct_urlopen_outside_guard(self):
        root = Path(__file__).resolve().parents[1] / "daythread"
        offenders = [
            path.name
            for path in root.glob("*.py")
            if path.name != "net.py" and "urlopen(" in path.read_text()
        ]
        self.assertEqual(offenders, [])

    def test_connector_http_uses_guard(self):
        response = mock.Mock()
        response.read.return_value = b'{"items": []}'
        with mock.patch("daythread.connectors.net.fetch", return_value=response) as fetch:
            payload = connectors._http_json(
                "https://api.example.com/items", {"access_token": "t"}
            )
        self.assertEqual(payload, {"items": []})
        fetch.assert_called_once()

    def test_model_provider_uses_guard(self):
        response = mock.Mock()
        response.read.return_value = b'{"choices": [{"message": {"content": "hi"}}]}'
        provider = models.OpenAICompatibleProvider("https://api.example.com/v1", "key")
        with mock.patch("daythread.models.net.fetch", return_value=response) as fetch:
            result = provider.complete("m", [{"role": "user", "content": "hi"}], 0.2, 10)
        self.assertEqual(result.text, "hi")
        fetch.assert_called_once()

    def test_oauth_and_relay_use_guard(self):
        response = mock.Mock()
        response.read.return_value = b'{"access_token": "a", "expires_in": 10}'
        with mock.patch("daythread.oauth.net.fetch", return_value=response) as fetch:
            payload = oauth._token_request("https://oauth.example.com/token", {"code": "c"})
        self.assertEqual(payload["access_token"], "a")
        fetch.assert_called_once()
        response.read.return_value = b'{"ok": true}'
        with mock.patch("daythread.sync.net.fetch", return_value=response) as fetch:
            payload = sync._relay_request(
                "POST", "https://relay.example.com/push", token="t", payload={}
            )
        self.assertEqual(payload, {"ok": True})
        fetch.assert_called_once()


if __name__ == "__main__":
    unittest.main()

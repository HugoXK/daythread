import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from daythread import db, net
from daythread.errors import EgressDenied


class UrlValidationTest(unittest.TestCase):
    def test_rejects_credentials_schemes_and_long_urls(self):
        policy = net.EgressPolicy()
        for url in (
            "ftp://example.com/file",
            "https://user:pass@example.com/",
            "https://example.com/" + "a" * net.MAX_URL_LENGTH,
            "https://",
            "https://example.com:99999/",
        ):
            with self.assertRaises(EgressDenied):
                net.parse_url(url, policy)

    def test_plaintext_public_http_is_denied_by_default(self):
        with self.assertRaises(EgressDenied) as raised:
            net.parse_url("http://example.com/", net.EgressPolicy())
        self.assertEqual(raised.exception.reason, "plaintext_http")
        target = net.parse_url("http://127.0.0.1:8080/", net.EgressPolicy(allow_private=True))
        self.assertEqual(target.port, 8080)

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

    def test_private_loopback_and_link_local_are_denied(self):
        cgnat = ("100.64.0.1", "100.127.255.254", "::ffff:100.64.0.1")
        for address in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "::1", "fe80::1", *cgnat):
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

    def test_cgnat_is_blocked_even_when_private_is_allowed(self):
        policy = net.EgressPolicy(allow_private=True)
        for address in ("100.64.0.1", "100.127.255.254", "::ffff:100.64.0.1"):
            with self.assertRaises(EgressDenied) as raised:
                net.vet_addresses("example.com", [address], policy)
            self.assertEqual(raised.exception.reason, "blocked_address", address)

    def test_allow_private_still_admits_lan_addresses(self):
        policy = net.EgressPolicy(allow_private=True)
        self.assertEqual(net.vet_addresses("lan.example", ["10.0.0.5"], policy), ("10.0.0.5",))
        self.assertEqual(
            net.vet_addresses("lan.example", ["192.168.1.10"], policy), ("192.168.1.10",)
        )

    def test_multicast_and_nat64_stay_blocked_with_private_access(self):
        policy = net.EgressPolicy(allow_private=True)
        for address in ("224.0.0.1", "ff02::1", "64:ff9b::a9fe:a9fe"):
            with self.assertRaises(EgressDenied) as raised:
                net.vet_addresses("example.com", [address], policy)
            self.assertEqual(raised.exception.reason, "blocked_address")

    def test_mixed_answers_are_rejected(self):
        with self.assertRaises(EgressDenied) as raised:
            net.vet_addresses("rebind.example", ["93.184.216.34", "10.0.0.1"], net.EgressPolicy())
        self.assertEqual(raised.exception.reason, "private_address")

    def test_allowlist_permits_private_hosts(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"*.internal.example"}))
        self.assertEqual(
            net.vet_addresses("git.internal.example", ["10.0.0.7"], policy),
            ("10.0.0.7",),
        )
        with self.assertRaises(EgressDenied):
            net.vet_addresses("internal.example", ["10.0.0.7"], policy)


class PolicySettingsTest(unittest.TestCase):
    def test_policy_reads_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = db.connect(Path(tmp) / "db.sqlite")
            db.init_db(conn)
            try:
                db.set_setting(conn, "net.allow_hosts", "api.example.com, *.internal.example")
                db.set_setting(conn, "net.allow_private", "1")
                db.set_setting(conn, "net.max_bytes", "1024")
                policy = net.policy_from(conn)
                self.assertTrue(policy.allow_private)
                self.assertEqual(policy.max_bytes, 1024)
                self.assertEqual(
                    policy.allow_hosts,
                    frozenset({"api.example.com", "*.internal.example"}),
                )
                with net.bind(conn):
                    self.assertTrue(net.current_policy().allow_private)
                self.assertFalse(net.current_policy().allow_private)
            finally:
                conn.close()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        self.server.requests.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "accept_encoding": self.headers.get("Accept-Encoding"),
            }
        )
        if self.path == "/json":
            self._send(200, b'{"ok": true}')
        elif self.path == "/big":
            self._send(200, b"x" * 1000)
        elif self.path == "/huge-header":
            self.send_response(200)
            self.send_header("X-Big", "y" * 500)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/redirect-private":
            self._redirect("http://169.254.169.254/latest/meta-data")
        elif self.path == "/loop":
            self._redirect("/loop")
        elif self.path == "/cross":
            self._redirect(self.server.cross_url)
        elif self.path == "/stream":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"data: one\n\ndata: two\n\n")
        else:
            self._send(404, b"{}")

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        return None


class LocalServer:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.requests = []
        self.httpd.cross_url = ""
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
    options = {"allow_private": True, "allow_http": True, "max_bytes": 65536, "timeout": 5.0}
    options.update(kwargs)
    return net.EgressPolicy(**options)


class TransportTest(unittest.TestCase):
    def test_fetch_returns_body_with_identity_encoding(self):
        with LocalServer() as server:
            response = net.fetch(server.url + "/json", policy=local_policy())
            self.assertEqual((response.status, response.json()), (200, {"ok": True}))
            self.assertEqual(server.httpd.requests[0]["accept_encoding"], "identity")

    def test_redirects_are_revalidated_and_capped(self):
        with LocalServer() as server:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/redirect-private", policy=local_policy())
            self.assertEqual(raised.exception.reason, "blocked_address")
            self.assertEqual(len(server.httpd.requests), 1)
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/loop", policy=local_policy(max_redirects=2))
            self.assertEqual(raised.exception.reason, "too_many_redirects")

    def test_cross_origin_redirect_strips_authorization(self):
        with LocalServer() as first, LocalServer() as second:
            first.httpd.cross_url = second.url + "/json"
            request = urllib.request.Request(
                first.url + "/cross",
                headers={"Authorization": "Bearer secret", "X-Trace": "keep"},
            )
            net.fetch(request, policy=local_policy())
            self.assertEqual(
                [first.httpd.requests[0]["authorization"], second.httpd.requests[0]["authorization"]],
                ["Bearer secret", None],
            )


if __name__ == "__main__":
    unittest.main()

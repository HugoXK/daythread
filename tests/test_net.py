import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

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


class GuardEntryTest(unittest.TestCase):
    """The denial has to be reachable through ``net.open``, not only through the policy function.

    A transport that re-resolves the host or that skips ``vet_addresses`` would
    still pass a policy-only test while opening CGNAT at runtime.
    """

    def test_cgnat_is_refused_through_the_open_path(self):
        policy = net.EgressPolicy(allow_private=True)
        for address in (
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:100.64.0.1",
            "::ffff:100.100.100.200",
        ):
            with mock.patch("daythread.net._resolve", return_value=[address]):
                with self.assertRaises(EgressDenied) as raised:
                    net.open("https://example.com/", policy=policy)
            self.assertEqual(raised.exception.reason, "blocked_address", address)

    def test_allowed_addresses_pass_the_open_path_vetting(self):
        policy = net.EgressPolicy(allow_private=True)
        for address in ("127.0.0.1", "10.0.0.5", "192.168.1.10"):
            with mock.patch("daythread.net._resolve", return_value=[address]):
                with mock.patch(
                    "daythread.net._single_hop", side_effect=RuntimeError("vetted")
                ):
                    with self.assertRaises(RuntimeError) as raised:
                        net.open("https://lan.example/", policy=policy)
            self.assertEqual(str(raised.exception), "vetted", address)

    def test_private_host_is_refused_through_the_open_path_by_default(self):
        with mock.patch("daythread.net._resolve", return_value=["10.0.0.5"]):
            with self.assertRaises(EgressDenied) as raised:
                net.open("https://lan.example/")
        self.assertEqual(raised.exception.reason, "private_address")


class TlsPinningTest(unittest.TestCase):
    """The socket connects to the vetted IP, TLS still names the original host.

    Either half alone can pass while the other is broken: pinning without
    ``server_hostname`` validates a certificate against the wrong name, and
    keeping the hostname without pinning re-resolves the name.
    """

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


if __name__ == "__main__":
    unittest.main()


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

    def test_body_and_header_caps(self):
        with LocalServer() as server:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/big", policy=local_policy(max_bytes=100))
            self.assertEqual(raised.exception.reason, "response_too_large")
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/huge-header", policy=local_policy(max_header_bytes=100))
            self.assertEqual(raised.exception.reason, "headers_too_large")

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

class TransportCleanupTest(unittest.TestCase):
    """A denied hop must not leave its socket open.

    CPython's refcounting hides the leak when a caller drops the exception, so the
    close path is observed on fakes rather than inferred from fd counts: it must not
    depend on how the caller handles what was raised.
    """

    class _Fake:
        """close() is observable; everything else is inert."""
        status = 200
        headers: list = []

        def __init__(self, response=None):
            self._response = response
            self.closed = False

        def getresponse(self):
            return self._response

        def getheader(self, name):
            return None

        def read(self, amount=-1):
            return b""

        def close(self):
            self.closed = True

        putrequest = putheader = endheaders = staticmethod(lambda *args, **kwargs: None)

    def _hop(self, response, connection, stream=False):
        policy = net.EgressPolicy(allow_private=True, timeout=5.0)
        target = net.parse_url("http://127.0.0.1/", policy)
        with mock.patch.object(net, "_resolve", return_value=["127.0.0.1"]), \
                mock.patch.object(net, "vet_addresses", return_value=["127.0.0.1"]), \
                mock.patch.object(net, "_PinnedHTTPConnection", return_value=connection):
            return net._single_hop("GET", target, {}, None, policy, stream=stream)

    def test_denied_headers_close_the_socket(self):
        response = self._Fake()
        connection = self._Fake(response)
        denied = EgressDenied("too many header bytes", reason="headers_too_large")
        with mock.patch.object(net, "_headers_from", side_effect=denied):
            with self.assertRaises(EgressDenied):
                self._hop(response, connection)
        self.assertTrue(response.closed, "response left open after headers_too_large")
        self.assertTrue(connection.closed, "connection left open after headers_too_large")

    def test_streaming_response_keeps_the_socket_until_closed(self):
        response = self._Fake()
        connection = self._Fake(response)
        with mock.patch.object(net, "_headers_from", return_value={}):
            result, _headers, _status, _location = self._hop(response, connection, stream=True)
        self.assertFalse(connection.closed, "the streaming response did not take ownership")
        result.close()
        self.assertTrue(connection.closed)

    def test_read_phase_failures_are_mapped_to_read_failed(self):
        cases = ((ConnectionResetError("reset"), "read_failed"),
                 (TimeoutError("timed out"), "read_failed"),
                 (EgressDenied("too large", reason="response_too_large"), "response_too_large"))
        for exc, reason in cases:
            response = self._Fake()
            connection = self._Fake(response)

            response.read = mock.Mock(side_effect=exc)
            with mock.patch.object(net, "_headers_from", return_value={}), \
                    self.assertRaises(EgressDenied) as raised:
                self._hop(response, connection)
            self.assertEqual(raised.exception.reason, reason)
            self.assertTrue(response.closed, reason)
            self.assertTrue(connection.closed, reason)

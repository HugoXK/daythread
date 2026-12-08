import io
import json
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from daythread import cli, connectors, db, models, net, oauth, sync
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

    def test_multicast_and_nat64_stay_blocked_with_private_access(self):
        # `#150`: all three report is_global=True to ipaddress, so they pass
        # the `not is_global` private check; only the always-blocked branch
        # keeps them out when net.allow_private=1.
        policy = net.EgressPolicy(allow_private=True)
        for address in ("224.0.0.1", "ff02::1", "64:ff9b::a9fe:a9fe"):
            with self.assertRaises(EgressDenied) as raised:
                net.vet_addresses("example.com", [address], policy)
            self.assertEqual(raised.exception.reason, "blocked_address", address)

    def test_sixtofour_embedded_addresses_follow_the_plain_ipv4_verdict(self):
        # 6to4 (2002::/16) embeds an IPv4 address in bytes 2-5. After
        # decoding, the verdict must match the bare IPv4 address at this tip:
        # CGNAT and link-local are always blocked, while loopback and RFC1918
        # stay admitted under allow_private=1 exactly as 127.0.0.1 and
        # 10.0.0.1 are. The decode must not turn 2002::/16 into a blanket deny.
        def verdict(address):
            try:
                net.vet_addresses("example.com", [address], policy)
                return ("allowed",)
            except EgressDenied as denied:
                return ("denied", denied.reason)

        policy = net.EgressPolicy(allow_private=True)
        for plain, embedded in (
            ("100.64.1.1", "2002:6440:0101::"),   # CGNAT
            ("169.254.169.254", "2002:a9fe:a9fe::"),  # link-local metadata
            ("127.0.0.1", "2002:7f00:0001::"),   # loopback
            ("10.0.0.1", "2002:0a00:0001::"),    # RFC1918
        ):
            self.assertEqual(verdict(embedded), verdict(plain), embedded)
        for address in ("100.64.1.1", "2002:6440:0101::", "169.254.169.254", "2002:a9fe:a9fe::"):
            self.assertEqual(verdict(address), ("denied", "blocked_address"), address)
        # vet_addresses returns the compiled form of each vetted address.
        self.assertEqual(
            net.vet_addresses("example.com", ["2002:0808:0808::"], policy),
            ("2002:808:808::",),
        )

    def test_sixtofour_decode_does_not_change_the_default_policy(self):
        # 2002::/16 is non-global to ipaddress, so the default policy still
        # denies 6to4 as private_address; the decode only feeds the
        # always-blocked set. Where the embedded address is itself always
        # blocked (CGNAT here), that stronger reason wins, as it already does
        # for 169.254.169.254.
        with self.assertRaises(EgressDenied) as raised:
            net.vet_addresses("example.com", ["2002:0808:0808::"], net.EgressPolicy())
        self.assertEqual(raised.exception.reason, "private_address")
        with self.assertRaises(EgressDenied) as raised:
            net.vet_addresses("example.com", ["2002:6440:0101::"], net.EgressPolicy())
        self.assertEqual(raised.exception.reason, "blocked_address")

    def test_allowlist_does_not_waive_an_always_blocked_sixtofour_answer(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"internal.example"}))
        self.assertEqual(
            net.vet_addresses("internal.example", ["10.0.0.7"], policy),
            ("10.0.0.7",),
        )
        with self.assertRaises(EgressDenied) as raised:
            net.vet_addresses("internal.example", ["2002:6440:0101::"], policy)
        self.assertEqual(raised.exception.reason, "blocked_address")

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


class PlaintextGateTest(unittest.TestCase):
    """An allowlist entry is a destination control; it must not waive transport.

    ``parse_url`` used to ask ``permits_private(host)``, so allowlisting a
    public host silently switched off the plaintext gate. The verdict needs the
    resolved address class, which only exists after ``vet_addresses``: the
    allowlist keeps governing destination and private-address blocking, and
    ``net.allow_http`` stays the only plaintext waiver for public answers.
    """

    GLOBAL = ["93.184.216.34"]
    MIXED = ["93.184.216.34", "127.0.0.1"]

    def test_allowlisted_public_host_is_still_denied_plaintext(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"example.com"}))
        with mock.patch("daythread.net._resolve", return_value=self.GLOBAL):
            with self.assertRaises(EgressDenied) as raised:
                net.check_url("http://example.com/", policy)
        self.assertEqual(raised.exception.reason, "plaintext_http")

    def test_allowlisted_public_host_opens_with_allow_http(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"example.com"}), allow_http=True)
        with mock.patch("daythread.net._resolve", return_value=self.GLOBAL):
            payload = net.check_url("http://example.com/", policy)
        self.assertTrue(payload["allowlisted"])
        self.assertEqual(payload["addresses"], self.GLOBAL)

    def test_permitted_loopback_keeps_plaintext_allowed(self):
        for policy in (
            net.EgressPolicy(allow_private=True),
            net.EgressPolicy(allow_hosts=frozenset({"127.0.0.1"})),
        ):
            with mock.patch("daythread.net._resolve", return_value=["127.0.0.1"]):
                payload = net.check_url("http://127.0.0.1:8080/", policy)
            self.assertEqual(payload["addresses"], ["127.0.0.1"])

    def test_unpermitted_targets_are_denied_plaintext(self):
        # The regression list: a naive "judge by address class" rewrite would
        # turn these into implicit accepts.
        for host in ("127.0.0.1", "10.1.2.3"):
            with self.assertRaises(EgressDenied) as raised:
                net.check_url("http://{}/".format(host), net.EgressPolicy())
            self.assertEqual(raised.exception.reason, "plaintext_http", host)

    def test_open_path_denies_allowlisted_public_plaintext_without_dialling(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"example.com"}))
        with mock.patch("daythread.net._resolve", return_value=self.GLOBAL), \
                mock.patch("daythread.net._connect") as connect:
            with self.assertRaises(EgressDenied) as raised:
                net.open("http://example.com/", policy=policy)
        self.assertEqual(raised.exception.reason, "plaintext_http")
        connect.assert_not_called()

    def test_mixed_answers_deny_plaintext_on_check_url(self):
        # One private answer must not switch the gate off for the whole host:
        # vet_addresses vets every answer, so the transport verdict must too.
        for policy in (
            net.EgressPolicy(allow_hosts=frozenset({"mixed.example"})),
            net.EgressPolicy(allow_private=True),
        ):
            with mock.patch("daythread.net._resolve", return_value=self.MIXED):
                with self.assertRaises(EgressDenied) as raised:
                    net.check_url("http://mixed.example/", policy)
            self.assertEqual(raised.exception.reason, "plaintext_http")
            self.assertEqual(raised.exception.host, "mixed.example")

    def test_mixed_answers_deny_plaintext_on_open_path_without_dialling(self):
        policy = net.EgressPolicy(allow_private=True)
        with mock.patch("daythread.net._resolve", return_value=self.MIXED), \
                mock.patch("daythread.net._connect") as connect:
            with self.assertRaises(EgressDenied) as raised:
                net.open("http://mixed.example/", policy=policy)
        self.assertEqual(raised.exception.reason, "plaintext_http")
        connect.assert_not_called()

    def test_private_only_answers_still_dial_under_allow_private(self):
        # Non-regression for the tighten: a host with no global answer stays
        # governed by the destination control, not the transport one.
        policy = net.EgressPolicy(allow_private=True)
        with mock.patch("daythread.net._resolve", return_value=["127.0.0.1"]), \
                mock.patch("daythread.net._connect", side_effect=RuntimeError("vetted")):
            with self.assertRaises(RuntimeError) as raised:
                net.open("http://127.0.0.1:8080/", policy=policy)
        self.assertEqual(str(raised.exception), "vetted")

    def test_mixed_answers_still_open_with_allow_http(self):
        # allow_http is the transport waiver, so it waives a mixed set too.
        policy = net.EgressPolicy(allow_private=True, allow_http=True)
        with mock.patch("daythread.net._resolve", return_value=self.MIXED):
            payload = net.check_url("http://mixed.example/", policy)
        self.assertEqual(payload["addresses"], self.MIXED)

    def test_open_path_still_dials_with_allow_http(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"example.com"}), allow_http=True)
        with mock.patch("daythread.net._resolve", return_value=self.GLOBAL), \
                mock.patch("daythread.net._connect", side_effect=RuntimeError("vetted")):
            with self.assertRaises(RuntimeError) as raised:
                net.open("http://example.com/", policy=policy)
        self.assertEqual(str(raised.exception), "vetted")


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


HOP_BODY = 12 * 1024 * 1024


class _Handler(BaseHTTPRequestHandler):
    def _record(self, body=b""):
        entry = {
            "path": self.path,
            "method": self.command,
            "body": body,
            "content_length": self.headers.get("Content-Length"),
            "authorization": self.headers.get("Authorization"),
            "accept_encoding": self.headers.get("Accept-Encoding"),
        }
        self.server.requests.append(entry)
        return entry

    def do_GET(self):  # noqa: N802 - http.server API
        self._record()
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
            self._write(b"data: one\n\ndata: two\n\n")
        elif self.path == "/dup-cookies":
            self.send_response(200)
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2; HttpOnly")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/short":
            # Declares a body it does not send, then closes: the transport must not
            # call ten bytes a complete response.
            self.send_response(200)
            self.send_header("Content-Length", "100")
            self.end_headers()
            self._write(b"0123456789")
            self.close_connection = True
        elif self.path == "/eof-body":
            # No Content-Length at all: the body ends at EOF, where a short read is
            # not an error.
            self.send_response(200)
            self.end_headers()
            self._write(b"0123456789")
            self.close_connection = True
        elif self.path == "/budget-single":
            self.send_response(200)
            self.send_header("Content-Length", str(HOP_BODY))
            self.end_headers()
            self._write(b"x" * HOP_BODY)
        elif self.path.startswith("/budget-redirect/"):
            hop = int(self.path.rsplit("/", 1)[1])
            self.send_response(302)
            self.send_header("Location", "/budget-redirect/{}".format(hop + 1))
            self.send_header("Content-Length", str(HOP_BODY))
            self.end_headers()
            self._write(b"x" * HOP_BODY)
        elif self.path == "/307":
            self._redirect("/echo", status=307)
        elif self.path == "/303":
            self._redirect("/echo", status=303)
        elif self.path == "/echo":
            self._send(200, b"")
        else:
            self._send(404, b"{}")

    def do_POST(self):  # noqa: N802 - http.server API
        declared = self.headers.get("Content-Length")
        length = int(declared) if declared else 0
        body = self.rfile.read(length) if length else b""
        self._record(body)
        if self.path == "/307":
            self._redirect("/echo", status=307)
        elif self.path == "/303":
            self._redirect("/echo", status=303)
        elif self.path == "/echo":
            self._send(200, b"")
        else:
            self._send(404, b"{}")

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self._write(body)

    def _write(self, data):
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            # The guard closed the socket early (a deliberate denial): that is the
            # behaviour under test, not a server failure.
            self.close_connection = True

    def _redirect(self, location, status=302):
        self.send_response(status)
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


class TransportBudgetTest(unittest.TestCase):
    def test_duplicate_headers_keep_every_value(self):
        with LocalServer() as server:
            response = net.fetch(server.url + "/dup-cookies", policy=local_policy())
            self.assertEqual(
                response.header_values("Set-Cookie"), ["a=1", "b=2; HttpOnly"]
            )
            self.assertEqual(
                response.header_values("set-cookie"), ["a=1", "b=2; HttpOnly"]
            )
            # Compatibility rule pinned, not assumed: the mapping stays last-wins.
            self.assertEqual(response.headers["set-cookie"], "b=2; HttpOnly")
            self.assertEqual(response.headers["Set-Cookie"], "b=2; HttpOnly")

    def test_truncated_body_denies_and_eof_body_does_not(self):
        with LocalServer() as server:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/short", policy=local_policy())
            self.assertEqual(raised.exception.reason, "incomplete_body")
            message = str(raised.exception)
            self.assertIn("100", message)
            self.assertIn("10", message)
            response = net.fetch(server.url + "/eof-body", policy=local_policy())
            self.assertEqual(response.read(), b"0123456789")

    def test_empty_post_declares_content_length_zero(self):
        with LocalServer() as server:
            net.fetch(
                urllib.request.Request(server.url + "/echo", method="POST"),
                policy=local_policy(),
            )
            net.fetch(server.url + "/echo", policy=local_policy())
            self.assertEqual(
                server.httpd.requests[0]["content_length"], "0"
            )
            self.assertEqual(server.httpd.requests[0]["method"], "POST")
            self.assertIsNone(server.httpd.requests[1]["content_length"])
            self.assertEqual(server.httpd.requests[1]["method"], "GET")

    def test_redirect_budget_is_per_call_not_per_hop(self):
        cap = HOP_BODY
        policy = local_policy(max_bytes=cap, max_redirects=3, timeout=30.0)
        with LocalServer() as server:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/budget-redirect/1", policy=policy)
            self.assertEqual(raised.exception.reason, "response_too_large")
            message = str(raised.exception)
            self.assertIn(str(cap), message)
            self.assertIn("call", message)
            # The cap value did not move: one response of exactly `max_bytes` passes.
            net.reset_stats()
            response = net.fetch(server.url + "/budget-single", policy=policy)
            self.assertEqual(len(response.read()), cap)
            self.assertEqual(net.stats()["allowed_bytes_total"], cap)
            self.assertEqual(net.stats()["allowed_total"], 1)


class AddressFallbackTest(unittest.TestCase):
    def test_address_fallback_skips_dead_and_never_dials_unvetted(self):
        real_create = net.socket.create_connection
        attempts = []

        def dial(address, timeout=None, source_address=None):
            attempts.append(address[0])
            if address[0] == "127.0.0.2":
                raise ConnectionRefusedError("connection refused")
            return real_create(address, timeout, source_address)

        with LocalServer() as server:
            url = server.url + "/json"
            with mock.patch("daythread.net._resolve", return_value=["127.0.0.2", "127.0.0.1"]), \
                    mock.patch("daythread.net.socket.create_connection", side_effect=dial):
                response = net.fetch(url, policy=local_policy())
            self.assertEqual(response.json(), {"ok": True})
            self.assertEqual(attempts, ["127.0.0.2", "127.0.0.1"])

        attempts.clear()
        with mock.patch("daythread.net._resolve", return_value=["10.0.0.5"]), \
                mock.patch("daythread.net.socket.create_connection", side_effect=dial):
            with self.assertRaises(EgressDenied) as raised:
                net.fetch("http://127.0.0.1/", policy=local_policy(allow_private=False))
        self.assertEqual(raised.exception.reason, "private_address")
        self.assertEqual(attempts, [], "an address that fails vetting was dialled")


class RedirectMethodTest(unittest.TestCase):
    def test_redirect_methods_preserve_or_rewrite(self):
        with LocalServer() as server:
            request = urllib.request.Request(
                server.url + "/307", data=b"payload", method="POST"
            )
            net.fetch(request, policy=local_policy())
            self.assertEqual(
                [(entry["path"], entry["method"], entry["body"]) for entry in server.httpd.requests],
                [("/307", "POST", b"payload"), ("/echo", "POST", b"payload")],
            )
        with LocalServer() as server:
            request = urllib.request.Request(
                server.url + "/303", data=b"payload", method="POST"
            )
            net.fetch(request, policy=local_policy())
            self.assertEqual(
                [(entry["path"], entry["method"], entry["body"]) for entry in server.httpd.requests],
                [("/303", "POST", b"payload"), ("/echo", "GET", b"")],
            )
            self.assertIsNone(server.httpd.requests[1]["content_length"])


class CloseFailureTest(unittest.TestCase):
    """A failing close() must not replace an in-flight denial or fail a success."""

    def _failing_close(self):
        return mock.patch(
            "http.client.HTTPResponse.close", side_effect=OSError("close failed")
        )

    def test_body_denial_survives_a_failing_close(self):
        with LocalServer() as server, self._failing_close() as mocked:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/big", policy=local_policy(max_bytes=100))
        self.assertEqual(raised.exception.reason, "response_too_large")
        self.assertTrue(mocked.called, "the close path was not exercised")

    def test_header_denial_survives_a_failing_close(self):
        with LocalServer() as server, self._failing_close() as mocked:
            with self.assertRaises(EgressDenied) as raised:
                net.fetch(server.url + "/huge-header", policy=local_policy(max_header_bytes=100))
        self.assertEqual(raised.exception.reason, "headers_too_large")
        self.assertTrue(mocked.called, "the close path was not exercised")

    def test_read_failure_survives_a_failing_close(self):
        with LocalServer() as server, self._failing_close() as mocked:
            with mock.patch(
                "daythread.net._read_body", side_effect=OSError("connection reset")
            ):
                with self.assertRaises(EgressDenied) as raised:
                    net.fetch(server.url + "/json", policy=local_policy())
        self.assertEqual(raised.exception.reason, "read_failed")
        self.assertTrue(mocked.called, "the close path was not exercised")

    def test_successful_call_survives_a_failing_close(self):
        with LocalServer() as server, self._failing_close() as mocked:
            response = net.fetch(server.url + "/json", policy=local_policy())
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b'{"ok": true}')
        self.assertTrue(mocked.called, "the close path was not exercised")

    def _fake_stream(self, readline_results, close_effect=None):
        response = mock.Mock()
        response.status = 200
        response.readline.side_effect = readline_results
        response.close = mock.Mock(side_effect=close_effect)
        connection = mock.Mock()
        connection.close = mock.Mock(side_effect=close_effect)
        budget = mock.Mock()
        stream = net.StreamResponse(connection, response, {}, "http://127.0.0.1/x", budget, 5.0)
        return stream, response, connection, budget

    def test_streaming_denial_survives_a_failing_close(self):
        stream, response, connection, budget = self._fake_stream(
            [b"data: one\n"], close_effect=OSError("close failed")
        )
        budget.charge_body.side_effect = EgressDenied(
            "too large", reason="response_too_large"
        )
        with self.assertRaises(EgressDenied) as raised:
            list(stream)
        self.assertEqual(raised.exception.reason, "response_too_large")
        response.close.assert_called_once()
        connection.close.assert_called_once()

    def test_streaming_success_survives_a_failing_close(self):
        stream, response, connection, budget = self._fake_stream(
            [b"data: one\n", b"data: two\n", b""], close_effect=OSError("close failed")
        )
        with stream:
            body = b"".join(stream)
        self.assertEqual(body, b"data: one\ndata: two\n")
        response.close.assert_called_once()
        connection.close.assert_called_once()


class AuditTest(unittest.TestCase):
    def test_denial_is_audited_and_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = db.connect(Path(tmp) / "db.sqlite")
            db.init_db(conn)
            try:
                net.reset_stats()
                with net.bind(conn):
                    with self.assertRaises(EgressDenied):
                        net.fetch("https://127.0.0.1:9/")
                row = conn.execute(
                    "SELECT action, target FROM audit WHERE action = 'net.denied'"
                ).fetchone()
                self.assertEqual((row["action"], row["target"]), ("net.denied", "127.0.0.1"))
                self.assertEqual(net.stats()["denied_by_reason"]["private_address"], 1)
            finally:
                conn.close()


class WiringTest(unittest.TestCase):
    def test_no_direct_urlopen_outside_guard(self):
        root = Path(__file__).resolve().parents[1] / "daythread"
        offenders = [
            path.name
            for path in root.glob("*.py")
            if path.name != "net.py" and "urlopen(" in path.read_text()
        ]
        self.assertEqual(offenders, [])

    def test_call_sites_use_guard(self):
        response = mock.Mock()
        response.read.return_value = b'{"items": []}'
        with mock.patch("daythread.connectors.net.fetch", return_value=response):
            payload = connectors._http_json("https://api.example.com/items", {"access_token": "t"})
        self.assertEqual(payload, {"items": []})

        response.read.return_value = b'{"choices": [{"message": {"content": "hi"}}]}'
        provider = models.OpenAICompatibleProvider("https://api.example.com/v1", "key")
        with mock.patch("daythread.models.net.fetch", return_value=response):
            result = provider.complete("m", [{"role": "user", "content": "hi"}], 0.2, 10)
        self.assertEqual(result.text, "hi")

        response.read.return_value = b'{"access_token": "a", "expires_in": 10}'
        with mock.patch("daythread.oauth.net.fetch", return_value=response):
            self.assertEqual(
                oauth._token_request("https://oauth.example.com/token", {"code": "c"})[
                    "access_token"
                ],
                "a",
            )

        response.read.return_value = b'{"ok": true}'
        with mock.patch("daythread.sync.net.fetch", return_value=response):
            self.assertEqual(
                sync._relay_request("POST", "https://relay.example.com/push", token="t", payload={}),
                {"ok": True},
            )

class CliNetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.resolver = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(self.home), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_check_reports_vetted_addresses(self):
        # `check_url` promises "without opening a connection"; pin it here, where
        # a resolve happens, or a future helper could dial and still look green.
        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver), \
                mock.patch(
                    "daythread.net.socket.create_connection",
                    side_effect=AssertionError("net check opened a connection"),
                ), \
                mock.patch(
                    "daythread.net.socket.socket",
                    side_effect=AssertionError("net check opened a socket"),
                ):
            code, out, _ = self.run_cli("net", "check", "https://example.com/")
        self.assertEqual(code, 0)
        self.assertIn("93.184.216.34", out)
        self.assertIn("allowlisted: False", out)

    def test_allowlisted_public_host_is_denied_plaintext(self):
        code, _, err = self.run_cli("config", "set", "net.allow_hosts", "example.com")
        self.assertEqual(code, 0, err)
        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver):
            code, out, err = self.run_cli("net", "check", "http://example.com/")
        self.assertEqual(code, 5, out + err)
        self.assertIn("plaintext_http", out + err)

    def test_check_json_and_denial_exit(self):
        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver):
            code, out, _ = self.run_cli("net", "check", "https://example.com/", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["addresses"], ["93.184.216.34"])
        code, out, err = self.run_cli("net", "check", "http://10.0.0.1/")
        self.assertEqual(code, 5)
        self.assertIn("plaintext_http", err + out)

    def test_allowlist_lifecycle(self):
        code, out, _ = self.run_cli("net", "allowlist", "add", "*.internal.example")
        self.assertEqual(code, 0)
        code, out, _ = self.run_cli("net", "allowlist", "ls")
        self.assertIn("*.internal.example", out)
        code, _, _ = self.run_cli("net", "allowlist", "rm", "*.internal.example")
        self.assertEqual(code, 0)
        code, out, _ = self.run_cli("net", "allowlist", "ls")
        self.assertIn("no allowlisted hosts", out)

    def test_check_uses_the_configured_policy(self):
        for key, value in (("net.allow_private", "1"), ("net.allow_http", "1")):
            code, _, err = self.run_cli("config", "set", key, value)
            self.assertEqual(code, 0, err)
        code, _, err = self.run_cli("net", "allowlist", "add", "127.0.0.1")
        self.assertEqual(code, 0, err)

        code, out, err = self.run_cli("net", "check", "http://127.0.0.1:8080/")
        self.assertEqual(code, 0, err)
        self.assertIn("allowlisted: True", out)

        # the global --json must win over the subparser default, in both positions
        for argv in (
            ("net", "check", "http://127.0.0.1:8080/", "--json"),
            ("--json", "net", "check", "http://127.0.0.1:8080/"),
        ):
            code, out, _ = self.run_cli(*argv)
            self.assertEqual(code, 0, argv)
            payload = json.loads(out)
            self.assertTrue(payload["allowlisted"], argv)

        # the command reads the configured policy, not ambient state: with a
        # deny-all ambient policy the database configuration must still win.
        with mock.patch("daythread.net.current_policy", return_value=net.EgressPolicy()):
            code, out, err = self.run_cli("net", "check", "http://127.0.0.1:8080/")
            self.assertEqual(code, 0, err)
            self.assertIn("allowlisted: True", out)

        # the reported url is redacted: a query string never survives
        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver):
            code, out, _ = self.run_cli(
                "net", "check", "https://example.com/hooks/T1?token=SECRET", "--json"
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["url"], "https://example.com/hooks/T1")
        self.assertNotIn("SECRET", out)

    def test_allowlist_rejects_urls(self):
        code, out, err = self.run_cli("net", "allowlist", "add", "https://example.com/x")
        self.assertEqual(code, 2)
        self.assertIn("allowlist entries", out + err)

    def test_allowlist_rejects_a_comma_in_one_entry(self):
        # `net.allow_hosts` is comma-joined on write and split on every read,
        # so a comma typed into one entry silently becomes two grants:
        # `add 'a,b.example'` stored `a` and `b.example`, and `rm 'a,b.example'`
        # then removed nothing while exiting 0. A comma is not legal in a
        # hostname (RFC 1123), so it is refused on write with the same rc and
        # message a space already produces.
        code, out, err = self.run_cli("net", "allowlist", "add", "a,b.example")
        self.assertEqual(code, 2)
        self.assertEqual(
            err.strip().splitlines()[0],
            "error: allowlist entries are hostnames or *.suffix patterns, "
            "got 'a,b.example'",
        )
        self.assertNotIn("Traceback (most recent call last)", out + err)
        code, out, _ = self.run_cli("net", "allowlist", "ls")
        self.assertEqual(code, 0)
        self.assertIn("no allowlisted hosts", out)

    def test_allowlist_rm_rejects_a_comma_instead_of_silently_removing_nothing(self):
        # The comma form is not an entry, so `rm` used to exit 0 having
        # removed nothing. It now fails the same way `add` does.
        code, _, err = self.run_cli("net", "allowlist", "rm", "a,b.example")
        self.assertEqual(code, 2)
        self.assertIn("allowlist entries are hostnames or *.suffix patterns", err)

    def test_allowlist_json_is_advertised_on_parent_add_and_rm(self):
        # Documented `--json` must work on the whole `allowlist` surface, not
        # only `ls`: the parent form lists, and add/rm report the new state.
        code, out, err = self.run_cli("net", "allowlist", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])

        code, out, err = self.run_cli(
            "net", "allowlist", "add", "*.internal.example", "--json"
        )
        self.assertEqual(code, 0, err)
        self.assertIn("*.internal.example", json.loads(out))

        code, out, err = self.run_cli(
            "net", "allowlist", "rm", "*.internal.example", "--json"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])

    def test_non_ascii_allowlist_entry_matches_the_punycode_host(self):
        # `bücher.example` is decoded to `xn--bcher-kva.example` before the
        # guard sees a request, so a raw-string allowlist entry never matches.
        # Normalise the entry on the way in, and both sides of the comparison.
        code, _, err = self.run_cli("net", "allowlist", "add", "bücher.example")
        self.assertEqual(code, 0, err)
        code, out, _ = self.run_cli("net", "allowlist", "ls")
        self.assertIn("xn--bcher-kva.example", out)

        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver):
            code, out, err = self.run_cli(
                "net", "check", "https://bücher.example/", "--json"
            )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["allowlisted"])

        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver):
            code, out, err = self.run_cli(
                "net", "check", "https://xn--bcher-kva.example/", "--json"
            )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["allowlisted"])

    def test_non_ascii_invalid_allowlist_entry_is_rejected(self):
        # The docs promise rejection for a non-ASCII entry that cannot be
        # punycoded, and only for that: an entry that is rejected must not be
        # left behind in the "accepted but never matches" state.
        code, out, err = self.run_cli("net", "allowlist", "add", "bücher..example")
        self.assertNotEqual(code, 0)
        self.assertIn("not valid IDNA", out + err)
        code, out, _ = self.run_cli("net", "allowlist", "ls")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "no allowlisted hosts")

    def test_legacy_invalid_entry_can_still_be_removed(self):
        # An entry written before normalisation existed, and which cannot be
        # normalised, must stay removable: `rm` is the only in-band way to drop
        # it, so refusing it would strand the row in the setting.
        code, _, err = self.run_cli(
            "config", "set", "net.allow_hosts", "bücher..example"
        )
        self.assertEqual(code, 0, err)
        code, out, _ = self.run_cli("net", "allowlist", "ls")
        self.assertEqual(code, 0)
        self.assertIn("bücher..example", out)

        code, _, err = self.run_cli("net", "allowlist", "rm", "bücher..example")
        self.assertEqual(code, 0, err)
        code, out, _ = self.run_cli("net", "allowlist", "ls")
        self.assertEqual(out.strip(), "no allowlisted hosts")

        conn = db.connect(self.home / "daythread.db")
        try:
            rows = conn.execute(
                "SELECT actor, target FROM audit WHERE action = 'net.allowlist_rm'"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(
            [(row["actor"], row["target"]) for row in rows],
            [("user", "bücher..example")],
        )

    def test_allowlist_edits_are_audited(self):
        code, _, err = self.run_cli("net", "allowlist", "add", "*.internal.example")
        self.assertEqual(code, 0, err)
        code, _, err = self.run_cli("net", "allowlist", "rm", "*.internal.example")
        self.assertEqual(code, 0, err)
        conn = db.connect(self.home / "daythread.db")
        try:
            rows = conn.execute(
                "SELECT actor, action, target FROM audit "
                "WHERE action IN ('net.allowlist_add', 'net.allowlist_rm') "
                "ORDER BY ts"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(
            [(row["action"], row["target"]) for row in rows],
            [
                ("net.allowlist_add", "*.internal.example"),
                ("net.allowlist_rm", "*.internal.example"),
            ],
        )
        self.assertTrue(all(row["actor"] for row in rows))

    def test_check_json_names_policy_agreement_as_allowed(self):
        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver):
            code, out, _ = self.run_cli("net", "check", "https://example.com/", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["allowed"])
        self.assertNotIn("ok", payload)

        with mock.patch("daythread.net.socket.getaddrinfo", return_value=self.resolver):
            code, out, _ = self.run_cli("net", "check", "https://example.com/")
        self.assertEqual(code, 0)
        self.assertIn("allowed:", out)

if __name__ == "__main__":
    unittest.main()

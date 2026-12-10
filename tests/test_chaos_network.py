"""Network fault injection: refused, timed out, half-open (#112, slice 3).

The egress guard is the only way out of the process, so these tests stage the
faults at its socket seam and assert the contract a caller can rely on: the
failure arrives as ``EgressDenied`` with a reason code that names it, the pinned
connection and the response are closed rather than leaked, an unreachable
address does not hide a reachable one, and the connector client maps the fault
to ``ProviderError`` without retrying a non-idempotent write.

Every test runs inside ``no_real_network``; the empty recorder is the proof that
the path issued no real DNS or TCP.
"""

import time
import unittest

from daythread import connectors, net
from daythread.errors import EgressDenied, ProviderError
from tests.chaos import network

URL = "https://connector.example/v1/items"


class EgressFaultTest(unittest.TestCase):
    def test_a_refused_syn_is_named_and_the_connection_is_closed(self):
        with network.no_real_network() as dials:
            with network.vetted_addresses(network.PUBLIC_IP):
                with network.connection_fault("refused") as made:
                    with self.assertRaises(EgressDenied) as caught:
                        net.fetch(URL)
        self.assertEqual(caught.exception.reason, "connect_failed")
        self.assertEqual(caught.exception.host, network.PUBLIC_HOST)
        self.assertIn("Connection refused", str(caught.exception))
        self.assertEqual(len(made), 1)
        self.assertTrue(made[0].closed)
        self.assertEqual(dials.calls, [])

    def test_a_connect_timeout_is_reported_within_the_call_budget(self):
        started = time.monotonic()
        with network.no_real_network() as dials:
            with network.vetted_addresses(network.PUBLIC_IP):
                with network.connection_fault("connect_timeout") as made:
                    with self.assertRaises(EgressDenied) as caught:
                        net.fetch(URL)
        elapsed = time.monotonic() - started
        self.assertEqual(caught.exception.reason, "connect_failed")
        self.assertIn("timed out", str(caught.exception))
        self.assertLess(elapsed, 1.0)
        self.assertTrue(made[0].closed)
        self.assertEqual(dials.calls, [])

    def test_a_half_open_connection_is_closed_not_leaked(self):
        with network.no_real_network() as dials:
            with network.vetted_addresses(network.PUBLIC_IP):
                with network.connection_fault("half_open") as made:
                    with self.assertRaises(EgressDenied) as caught:
                        net.fetch(URL)
        self.assertEqual(caught.exception.reason, "connect_failed")
        self.assertIn("timed out", str(caught.exception))
        # The request really went out before the peer went quiet: this is not a
        # failure to connect, it is a failure to hear back.
        self.assertEqual(made[0].request[0], "GET")
        self.assertTrue(made[0].closed)
        self.assertEqual(dials.calls, [])

    def test_one_unreachable_address_does_not_hide_a_reachable_one(self):
        response = network.FakeResponse(
            body=b'{"ok": true}', headers=[("Content-Length", "12")]
        )
        with network.no_real_network() as dials:
            with network.vetted_addresses(network.PUBLIC_IP, network.PUBLIC_IP_ALT):
                with network.connection_fault(["refused", "ok"], response=response) as made:
                    got = net.fetch(URL)
        self.assertEqual(got.status, 200)
        self.assertEqual(got.json(), {"ok": True})
        self.assertEqual(
            [connection.address for connection in made],
            [network.PUBLIC_IP, network.PUBLIC_IP_ALT],
        )
        self.assertEqual(dials.calls, [])

    def test_a_body_that_stalls_after_the_headers_is_read_failed(self):
        response = network.FakeResponse(read_error=TimeoutError("timed out"))
        with network.no_real_network() as dials:
            with network.vetted_addresses(network.PUBLIC_IP):
                with network.connection_fault("ok", response=response) as made:
                    with self.assertRaises(EgressDenied) as caught:
                        net.fetch(URL)
        self.assertEqual(caught.exception.reason, "read_failed")
        self.assertIn("timed out", str(caught.exception))
        self.assertTrue(response.closed)
        self.assertTrue(made[0].closed)
        self.assertEqual(dials.calls, [])

    def test_the_zero_network_tripwire_catches_a_real_dial(self):
        """The empty recorder above means nothing only if the wire actually trips."""
        with self.assertRaises(network.NetworkTouched):
            with network.no_real_network():
                network.socket.create_connection(("127.0.0.1", 9), 0.01)


class ConnectorClientFaultTest(unittest.TestCase):
    def test_a_network_fault_is_not_retried_and_the_token_is_redacted(self):
        seen = []

        def opener(request):
            seen.append(request.full_url)
            raise OSError("connection refused while sending access_token=SECRET")

        with network.no_real_network() as dials:
            with self.assertRaises(ProviderError) as caught:
                connectors._http_json(
                    "https://connector.example/x?access_token=SECRET",
                    {"access_token": "SECRET"},
                    opener,
                )
        # Retrying a network fault would re-send a write that may have landed.
        self.assertEqual(len(seen), 1)
        self.assertIn("connector request failed", str(caught.exception))
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertEqual(dials.calls, [])


if __name__ == "__main__":
    unittest.main()

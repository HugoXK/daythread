import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()

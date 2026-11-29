import unittest

from daythread import net
from daythread.errors import EgressDenied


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
            net.vet_addresses(
                "rebind.example", ["93.184.216.34", "10.0.0.1"], net.EgressPolicy()
            )

    def test_allowlist_permits_private_hosts(self):
        policy = net.EgressPolicy(allow_hosts=frozenset({"*.internal.example"}))
        self.assertEqual(
            net.vet_addresses("git.internal.example", ["10.0.0.7"], policy),
            ("10.0.0.7",),
        )
        with self.assertRaises(EgressDenied):
            net.vet_addresses("internal.example", ["10.0.0.7"], policy)


class PolicySettingsTest(unittest.TestCase):
    def test_default_policy_is_deny_by_default(self):
        policy = net.default_policy()
        self.assertFalse(policy.allow_private)
        self.assertFalse(policy.allow_http)
        self.assertEqual(policy.allow_hosts, frozenset())
        self.assertEqual(net.policy_from(None), policy)

    def test_redact_url_drops_query_and_credentials(self):
        self.assertEqual(
            net._redact_url("https://user:pass@example.com/path?q=1#frag"),
            "https://example.com/path",
        )

    def test_host_matches_exact_and_wildcard(self):
        self.assertTrue(net._host_matches("git.internal.example", "*.internal.example"))
        self.assertFalse(net._host_matches("internal.example", "*.internal.example"))
        self.assertTrue(net._host_matches("Example.COM.", "example.com"))

    def test_denial_counts_are_recorded(self):
        net.reset_stats()
        with self.assertRaises(EgressDenied):
            net.vet_addresses("example.com", ["127.0.0.1"], net.EgressPolicy())
        self.assertEqual(net.stats()["denied_total"], 1)
        net.reset_stats()


if __name__ == "__main__":
    unittest.main()

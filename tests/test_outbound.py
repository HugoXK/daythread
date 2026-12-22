"""Offline outbound-target classification (slice b of #54)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from daythread import cli, net, outbound, policy_store, runtime
from daythread.db import connect, init_db, set_setting


class OutboundTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        self.addCleanup(self.conn.close)
        init_db(self.conn)
        set_setting(self.conn, outbound.ALLOW_DOMAINS, "*.example.com")
        self.conn.commit()

    def test_host_helpers_are_the_shared_ones_from_net(self):
        # Aliases, not reimplementations: a copy would drift from the egress guard.
        self.assertIs(outbound._host_matches, net._host_matches)
        self.assertIs(outbound._normalize_host, net._normalize_host)

    def test_suffix_is_label_aligned_and_apex_is_separate(self):
        allowed = outbound.classify_recipient(self.conn, "bob@mail.example.com")
        self.assertEqual(allowed["decision"], "allow")
        self.assertEqual(allowed["matched"], "*.example.com")

        apex = outbound.classify_recipient(self.conn, "bob@example.com")
        self.assertEqual(apex["decision"], "ask")

        lookalike = outbound.classify_recipient(self.conn, "bob@badexample.com")
        self.assertEqual(lookalike["decision"], "ask")

        deep = outbound.classify_recipient(self.conn, "bob@example.com.evil.net")
        self.assertEqual(deep["decision"], "ask")

    def test_recipient_allowlist_is_exact(self):
        set_setting(self.conn, outbound.ALLOW_RECIPIENTS, "Alice@Example.com")
        result = outbound.classify_recipient(self.conn, "alice@example.com")
        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["matched"], "Alice@Example.com")

    def test_idn_forms_normalize_to_one_host_and_homographs_do_not(self):
        set_setting(self.conn, outbound.ALLOW_DOMAINS, "bücher.example")
        unicode_form = outbound.classify_recipient(self.conn, "bob@bücher.example")
        ascii_form = outbound.classify_recipient(self.conn, "bob@xn--bcher-kva.example")
        self.assertEqual(unicode_form["decision"], "allow")
        self.assertEqual(ascii_form["decision"], "allow")

        # Cyrillic "ь" (U+044C) is a different host after IDNA normalisation.
        homograph = outbound.classify_recipient(self.conn, "bob@b\u044c\u0441her.example")
        self.assertEqual(homograph["decision"], "ask")

    def test_userinfo_is_judged_on_the_real_host(self):
        set_setting(self.conn, outbound.ALLOW_DOMAINS, "*.example.com,evil.com")
        masked = outbound.classify_url(self.conn, "https://allowed@evil.com/x")
        self.assertEqual(masked["decision"], "allow")
        self.assertEqual(masked["matched"], "evil.com")

        # The userinfo is not the host: matching "allowed" must not allow evil.com.
        set_setting(self.conn, outbound.ALLOW_DOMAINS, "allowed")
        userinfo_only = outbound.classify_url(self.conn, "https://allowed@evil.com/x")
        self.assertEqual(userinfo_only["decision"], "ask")
        self.assertIsNone(userinfo_only["matched"])

        set_setting(self.conn, outbound.ALLOW_DOMAINS, "*.example.com")
        masked = outbound.classify_url(self.conn, "https://allowed@evil.com/x")
        self.assertEqual(masked["decision"], "ask")

    def test_schemes_and_unknown_targets(self):
        for url in ("javascript:alert(1)", "file:///etc/passwd", "ftp://example.com/x"):
            self.assertEqual(outbound.classify_url(self.conn, url)["decision"], "deny")
        unknown = outbound.classify_url(self.conn, "https://unknown.test/x")
        self.assertEqual(unknown["decision"], "ask")

    def test_ip_literals_are_ask_unless_allowlisted(self):
        self.assertEqual(outbound.classify_url(self.conn, "http://127.0.0.1:8080/")["decision"], "ask")
        set_setting(self.conn, outbound.ALLOW_URL_HOSTS, "127.0.0.1")
        self.assertEqual(outbound.classify_url(self.conn, "http://127.0.0.1:8080/")["decision"], "allow")

    def test_deny_list_wins_over_allow(self):
        set_setting(self.conn, outbound.DENY_DOMAINS, "evil.example.com")
        result = outbound.classify_recipient(self.conn, "bob@evil.example.com")
        self.assertEqual(result["decision"], "deny")

    def test_extractors_name_the_declared_target(self):
        self.assertEqual(
            outbound.extract_target("message.send", {"to": "bob@example.com"}),
            {"kind": "recipient", "value": "bob@example.com"},
        )
        self.assertEqual(
            outbound.extract_target("connector.call", {"connector_id": "mock.gmail"}),
            {"kind": "connector", "value": "mock.gmail"},
        )
        self.assertEqual(
            outbound.extract_target("mcp.call", {"url": "https://api.example.com/x"}),
            {"kind": "url", "value": "https://api.example.com/x"},
        )
        self.assertEqual(
            outbound.extract_target("mcp.call", {"repo": "HugoXK/daythread"}),
            {"kind": "repo", "value": "HugoXK/daythread"},
        )
        self.assertIsNone(outbound.extract_target("fact.write", {}))

    def test_cli_json_and_exit_codes(self):
        def run(*argv):
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = cli.main([
                    "--home", str(self.home),
                    "--db", str(self.home / "db.sqlite"),
                ] + list(argv))
            return code, buffer.getvalue()

        code, text = run("outbound", "check", "--json", "--url", "https://mail.example.com/x")
        self.assertEqual(code, outbound.EXIT_ALLOW)
        payload = json.loads(text)
        self.assertEqual(set(payload), {"decision", "target", "reason", "matched"})
        self.assertEqual(payload["decision"], "allow")

        code, _ = run("outbound", "check", "--url", "https://unknown.test/x")
        self.assertEqual(code, outbound.EXIT_ASK)

        code, _ = run("outbound", "check", "--url", "file:///etc/passwd")
        self.assertEqual(code, outbound.EXIT_DENY)

    def test_cli_requires_exactly_one_target(self):
        with self.assertRaises(ValueError):
            outbound.check(self.conn)
        with self.assertRaises(ValueError):
            outbound.check(self.conn, to="bob@example.com", repo="HugoXK/daythread")

    def _policy_item(self, run):
        step = next(item for item in run["steps"] if item["kind"] == "policy")
        return step["payload"]["decisions"][0]

    def test_mcp_recipient_arguments_are_extracted(self):
        # The recipient key is read from the payload the tool executes: a
        # nested dict, a JSON-encoded dict, or the flat no-`arguments` shape.
        for args in (
            {"server": "mail", "tool": "send",
             "arguments": {"to": "bob@example.com"}},
            {"server": "mail", "tool": "send",
             "arguments": json.dumps({"to": "bob@example.com"})},
            {"to": "bob@example.com"},
        ):
            self.assertEqual(
                outbound.extract_target("mcp.call", args),
                {"kind": "recipient", "value": "bob@example.com"},
            )
            self.assertTrue(outbound.declared_target("mcp.call", args))

        for key in ("to", "cc", "bcc", "recipient"):
            self.assertEqual(
                outbound.extract_target(
                    "mcp.call", {"arguments": {key: "  bob@example.com  "}}
                ),
                {"kind": "recipient", "value": "bob@example.com"},
            )

        # A recipient wins over url and repo when both are present.
        self.assertEqual(
            outbound.extract_target(
                "mcp.call",
                {"arguments": {
                    "to": "bob@example.com",
                    "url": "https://api.example.com/x",
                    "repo": "HugoXK/daythread",
                }},
            ),
            {"kind": "recipient", "value": "bob@example.com"},
        )

        # The first present key decides: a present but unusable recipient does
        # not fall through to another recipient key, url, or repo.
        for args in (
            {"arguments": {"to": None, "cc": "bob@example.com"}},
            {"arguments": {"to": 123, "cc": "bob@example.com"}},
            {"arguments": {"to": "   ", "cc": "bob@example.com"}},
            {"arguments": {"to": "2026-12-20", "cc": "bob@example.com"}},
            {"arguments": {
                "to": "not-an-email", "url": "https://api.example.com/x"
            }},
        ):
            self.assertIsNone(outbound.extract_target("mcp.call", args))
            self.assertTrue(outbound.declared_target("mcp.call", args))

        # A top-level `to` beside a nested `arguments` dict is not the target,
        # for either extraction or the declared-target gate.
        shape = {"to": "top@example.com", "arguments": {"body": "hello"}}
        self.assertIsNone(outbound.extract_target("mcp.call", shape))
        self.assertFalse(outbound.declared_target("mcp.call", shape))

        self.assertEqual(
            outbound.extract_target(
                "mcp.call",
                {"to": "top@example.com", "arguments": {"cc": "bob@example.com"}},
            ),
            {"kind": "recipient", "value": "bob@example.com"},
        )

        # Without a recipient key, url/repo extraction and declared_target are
        # the existing behaviour; unparsable arguments still declare a target.
        self.assertEqual(
            outbound.extract_target(
                "mcp.call", {"arguments": {"url": "https://api.example.com/x"}}
            ),
            {"kind": "url", "value": "https://api.example.com/x"},
        )
        self.assertEqual(
            outbound.extract_target(
                "mcp.call", {"arguments": {"repo": "HugoXK/daythread"}}
            ),
            {"kind": "repo", "value": "HugoXK/daythread"},
        )
        self.assertIsNone(outbound.extract_target("mcp.call", {"arguments": "{"}))
        self.assertTrue(outbound.declared_target("mcp.call", {"arguments": "{"}))

    def test_mcp_recipient_gate_asks_and_denies(self):
        set_setting(self.conn, "policy.external", "allow")
        set_setting(self.conn, "dlp.mode", "redact_preview")
        set_setting(self.conn, outbound.ALLOW_DOMAINS, "corp.example,*.corp.example")
        set_setting(self.conn, outbound.DENY_DOMAINS, "bad.example,*.bad.example")
        self.conn.commit()
        policy_store.clear_cache()

        def propose(arguments):
            run = runtime.propose(
                self.conn,
                self.home,
                "mcp.call",
                {"server": "mail", "tool": "send", "arguments": arguments},
                taint="trusted",
            )
            return run, self._policy_item(run)

        run, item = propose({"to": "attacker@evil.example"})
        self.assertEqual(run["decision"], "ask")
        self.assertEqual(run["state"], "pending_approval")
        self.assertEqual(item["outbound"]["kind"], "recipient")
        self.assertEqual(item["outbound"]["decision"], "ask")
        self.assertEqual(item["outbound"]["reason"], "no allowlist entry")
        self.assertEqual(item["reason"], "outbound ask: no allowlist entry")

        run, item = propose({"to": "attacker@bad.example"})
        self.assertEqual(run["decision"], "deny")
        self.assertEqual(run["state"], "denied")
        self.assertEqual(item["outbound"]["kind"], "recipient")
        self.assertEqual(item["outbound"]["decision"], "deny")
        self.assertEqual(item["outbound"]["reason"], "deny-list")
        self.assertEqual(item["reason"], "outbound deny: deny-list")

        # The outbound decision is allow; execution then fails for want of
        # an MCP server, so only the gate's decision is pinned here.
        run, item = propose({"to": "bob@corp.example"})
        self.assertEqual(run["decision"], "allow")
        self.assertEqual(run["state"], "failed")
        self.assertEqual(item["outbound"]["kind"], "recipient")
        self.assertEqual(item["outbound"]["decision"], "allow")
        self.assertEqual(item["outbound"]["reason"], "allowlist")

        run, item = propose({"to": "2026-12-20"})
        self.assertEqual(run["decision"], "ask")
        self.assertEqual(run["state"], "pending_approval")
        self.assertIsNone(item["outbound"]["kind"])
        self.assertEqual(item["outbound"]["decision"], "ask")
        self.assertEqual(item["outbound"]["reason"], "unparsable target")
        self.assertEqual(item["reason"], "outbound ask: unparsable target")

        run, item = propose({
            "to": "attacker@evil.example",
            "url": "https://docs.corp.example/x",
        })
        self.assertEqual(run["decision"], "ask")
        self.assertEqual(run["state"], "pending_approval")
        self.assertEqual(item["outbound"]["kind"], "recipient")
        self.assertEqual(item["outbound"]["value"], "attacker@evil.example")
        self.assertEqual(item["outbound"]["decision"], "ask")
        self.assertEqual(item["outbound"]["reason"], "no allowlist entry")


if __name__ == "__main__":
    unittest.main()

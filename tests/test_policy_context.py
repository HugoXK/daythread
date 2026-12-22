import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import policy, policy_store, runtime
from daythread.db import connect, init_db


class PolicyContextTest(unittest.TestCase):
    def setUp(self):
        policy_store.clear_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.conn = connect(self.home / "db.sqlite")
        self.addCleanup(self.conn.close)
        self.addCleanup(policy_store.clear_cache)
        init_db(self.conn)

    def _request(self, tool, args, taint="trusted"):
        return runtime.policy_request({"id": "1", "tool": tool, "args": args}, taint)

    def test_message_send_reads_top_level_args_only(self):
        expected = {"taint": "trusted", "source": "cli", "recipient_domain": "example.com"}
        self.assertEqual(self._request("message.send", {"to": "maya@example.com", "source": "cli"}).context, expected)
        nested = {"to": "top@example.com", "source": "top-cli",
                  "arguments": {"to": "nested@example.com", "source": "nested-cli"}}
        self.assertEqual(self._request("message.send", nested).context, {**expected, "source": "top-cli"})
        for args in ({"arguments": {"to": "nested@example.com"}}, "not-a-dict"):
            self.assertEqual(self._request("message.send", args).context, {"taint": "trusted"})

    def test_connector_and_mcp_calls_read_only_their_nested_arguments(self):
        payload = {"source": " webhook ", "to": "Ops@Blocked.Example",
                   "url": "https://API.Example.com:8443/x", "repo": " Acme/Widgets ",
                   "time_window": "work-hours", "budget_state": "ok"}
        expected = {"taint": "trusted", "source": "webhook", "recipient_domain": "blocked.example",
                    "url_host": "api.example.com", "repo": "Acme/Widgets",
                    "time_window": "work-hours", "budget_state": "ok"}
        for tool, wrapper in (
            ("connector.call", {"connector": "local", "action": "send"}),
            ("mcp.call", {"server": "s", "tool": "t"}),
        ):
            with self.subTest(tool=tool):
                for arguments in (payload, json.dumps(payload)):
                    args = dict(wrapper, arguments=arguments, source="top-cli", to="top@example.com", url="https://top.example", repo="Top/Repo")
                    self.assertEqual(self._request(tool, args).context, expected)
                for extra in ({}, {"arguments": None}, {"arguments": 42},
                              {"arguments": ["source", "cli"]}, {"arguments": "{not-json"},
                              {"arguments": '["source", "cli"]'}, {"arguments": "null"}):
                    args = dict(wrapper, source="top-cli", **extra)
                    self.assertEqual(self._request(tool, args).context, {"taint": "trusted"})

    def test_recipient_domain_is_normalized_and_never_exposes_the_local_part(self):
        request = self._request("message.send", {"to": "Maya@Example.COM", "source": "cli"})
        self.assertEqual(request.context["recipient_domain"], "example.com")
        self.assertTrue(all("Maya" not in value for value in request.context.values()))
        self.assertEqual(self._request("message.send", {"to": "a@Example.COM."}).context["recipient_domain"], "example.com")
        for address in (None, 123, "not-an-address", "a@", "a@ bad", "a@\ud800"):
            self.assertNotIn("recipient_domain", self._request("message.send", {"to": address}).context)
        self.assertNotIn("recipient_domain", self._request("message.send", {}).context)
        rule = policy.Rule(id="wildcard.recipient", decision="ask", match={"recipient_domain": "*"})
        self.assertTrue(policy._matches(rule, request))
        self.assertFalse(policy._matches(rule, self._request("message.send", {"to": "a@"})))

    def test_url_host_is_extracted_from_the_first_http_url_without_network_access(self):
        with mock.patch("socket.socket", side_effect=AssertionError("socket opened")) as sock:
            request = self._request("mcp.call", {"arguments": {"url": "https://User:pw@EXAMPLE.com.:8443/a?b=1#c"}})
            self.assertEqual(request.context["url_host"], "example.com")
            leaked = ("User", "pw", "8443", "/a", "b=1", "#c")
            self.assertFalse(any(item in value for item in leaked for value in request.context.values()))
            connector = self._request("connector.call", {"arguments": json.dumps({"uri": "http://[2001:db8::1]/x"})})
            self.assertEqual(connector.context["url_host"], "2001:db8::1")
            for payload in ({"url": "ftp://example.com/x"}, {"url": "example.com/x"},
                            {"url": "https:///x"}, {"url": "https://\ud800/x"},
                            {"url": "ftp://bad.example/", "href": "https://later.example/"}):
                self.assertNotIn("url_host", self._request("mcp.call", {"arguments": payload}).context)
            sock.assert_not_called()

    def test_repo_and_direct_string_dimensions_are_validated_not_coerced(self):
        request = self._request("note.write", {"repo": " Acme/Widgets ", "source": " cli ",
                                                "time_window": "work-hours", "budget_state": "ok"},
                                taint="untrusted")
        self.assertEqual(request.context, {"taint": "untrusted", "source": "cli", "repo": "Acme/Widgets",
                                           "time_window": "work-hours", "budget_state": "ok"})
        for repo in ("Acme", "a/b/c", "a/", "/b", 123, ""):
            self.assertNotIn("repo", self._request("note.write", {"repo": repo}).context)
        for key in ("source", "time_window", "budget_state"):
            for value in (1, True, [], {}, "", "   "):
                self.assertNotIn(key, self._request("note.write", {key: value}).context)
        self.assertEqual(self._request("note.write", {"taint": "attacker"}, taint="trusted").context, {"taint": "trusted"})

    def test_missing_or_malformed_values_are_omitted_and_never_match_a_wildcard(self):
        request = self._request("note.write", {"path": "a.md"})
        self.assertNotIn("source", request.context)
        rule = policy.Rule(id="wildcard.source", decision="ask", match={"source": "*"})
        self.assertFalse(policy._matches(rule, request))
        verdict = policy.evaluate([rule], request)
        self.assertEqual((verdict.decision, verdict.rule_id), ("ask", None))
        allowed = self._request("note.write", {"path": "a.md", "source": "cli"})
        self.assertTrue(policy._matches(rule, allowed))
        self.assertEqual(policy.evaluate([rule], allowed).rule_id, "wildcard.source")

    def test_gate_uses_extracted_recipient_domain_and_keeps_audit_shape(self):
        activate = {"version": 1, "rules": [{"id": "deny.blocked.domain", "decision": "deny",
                                             "match": {"capability": "messages.send", "recipient_domain": "blocked.example"}}]}
        policy_store.activate(self.conn, activate)
        run = runtime.propose(self.conn, self.home, "message.send", {"to": "user@blocked.example", "subject": "x"})
        self.assertEqual(run["state"], "denied")
        policy_step = [step for step in run["steps"] if step["kind"] == "policy"][0]
        decision = policy_step["payload"]["decisions"][0]
        self.assertEqual((decision["rule_id"], decision["policy_version"]), ("deny.blocked.domain", 1))
        self.assertEqual(policy_step["payload"]["context"], {"taint": "trusted"})

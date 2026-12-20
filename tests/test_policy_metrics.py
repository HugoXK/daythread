import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from daythread import obs, policy, policy_store
from daythread.db import connect, init_db, set_setting
from daythread.server import ApiServer

DOC_ONE = {"version": 1, "rules": [
    {"id": "read.allow", "decision": "allow", "priority": 10, "match": {"risk": "read"}, "reason": "reads allowed"},
]}
DOC_TWO = {"version": 1, "rules": [
    {"id": "write.ask", "decision": "ask", "priority": 10, "match": {"risk": "write"}, "reason": "writes ask"},
]}
RULES = (
    policy.Rule(id="read.allow", decision="allow", priority=10,
                match={"risk": "read"}, reason="reads allowed"),
    policy.Rule(id="write.ask", decision="ask", priority=10,
                match={"risk": "write"}, reason="writes ask"),
    policy.Rule(id="destroy.deny", decision="deny", priority=10,
                match={"risk": "destructive"}, reason="destructive denied"),
)


def _line(text, prefix):
    for line in text.splitlines():
        if line.startswith(prefix):
            return line
    raise AssertionError("missing metric line starting with {!r}".format(prefix))


def _value(text, prefix):
    return float(_line(text, prefix).rsplit(" ", 1)[1])


def _decision(text, decision):
    prefix = 'daythread_policy_decisions_total{{decision="{}"}} '.format(decision)
    return _value(text, prefix)


def _deltas(before, after):
    return {
        "allow": after["decisions"]["allow"] - before["decisions"]["allow"],
        "ask": after["decisions"]["ask"] - before["decisions"]["ask"],
        "deny": after["decisions"]["deny"] - before["decisions"]["deny"],
        "denials": after["denials"] - before["denials"],
        "explain_count": after["explain_count"] - before["explain_count"],
    }


class PolicyMetricsTest(unittest.TestCase):
    def setUp(self):
        policy_store.clear_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()
        policy_store.clear_cache()

    def _get(self, path, auth=True, raw=False):
        headers = {"Authorization": "Bearer {}".format(self.token)} if auth else {}
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path), headers=headers
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                body, status = response.read(), response.status
        except urllib.error.HTTPError as exc:
            body, status = exc.read(), exc.code
        return status, body.decode("utf-8") if raw else json.loads(body)

    def _scrape(self, auth=True):
        return self._get("/metrics", auth=auth, raw=True)

    def _check(self, before, after, allow=0, ask=0, deny=0, denials=0, explain_count=0):
        self.assertEqual(_deltas(before, after), {"allow": allow, "ask": ask, "deny": deny, "denials": denials, "explain_count": explain_count})

    def test_evaluate_counts_decisions_and_denials(self):
        before = policy.metrics()
        self.assertEqual(set(before), {"decisions", "denials", "explain_count", "explain_ms_sum"})
        self.assertEqual(set(before["decisions"]), {"allow", "ask", "deny"})

        allow = policy.evaluate(RULES, policy.Request(risk="read"))
        self.assertEqual(
            (allow.decision, allow.rule_id, allow.reason, allow.priority),
            ("allow", "read.allow", "reads allowed", 10),
        )
        self.assertEqual(allow.specificity, policy.rule_specificity(RULES[0]))
        after_allow = policy.metrics()
        self._check(before, after_allow, allow=1)

        ask = policy.evaluate(RULES, policy.Request(risk="write"))
        self.assertEqual((ask.decision, ask.rule_id), ("ask", "write.ask"))
        after_ask = policy.metrics()
        self._check(after_allow, after_ask, ask=1)

        deny = policy.evaluate(RULES, policy.Request(risk="destructive"))
        self.assertEqual((deny.decision, deny.rule_id), ("deny", "destroy.deny"))
        after_deny = policy.metrics()
        self._check(after_ask, after_deny, deny=1, denials=1)

        again = policy.evaluate(RULES, policy.Request(risk="destructive"))
        self.assertEqual(again, deny)
        after_again = policy.metrics()
        self._check(after_deny, after_again, deny=1, denials=1)

        for bad_call in (
            lambda: policy.evaluate(RULES, SimpleNamespace(risk="bogus")),
            lambda: policy.evaluate((RULES[0], RULES[0]), policy.Request(risk="read")),
            lambda: policy.evaluate((), policy.Request(risk="read"), legacy={"read": "maybe"}),
        ):
            with self.assertRaises(policy.PolicyRuleError):
                bad_call()
        self.assertEqual(policy.metrics(), after_again)

    def test_explain_records_count_and_milliseconds(self):
        before = policy.metrics()
        with mock.patch.object(policy.time, "monotonic", side_effect=[10.0, 10.0125]):
            result = policy.explain(RULES, policy.Request(risk="read"))
        after = policy.metrics()
        self.assertEqual((result["decision"], result["rule_id"]), ("allow", "read.allow"))
        self.assertEqual(len(result["chain"]), 1)
        self._check(before, after, allow=1, explain_count=1)
        self.assertAlmostEqual(after["explain_ms_sum"] - before["explain_ms_sum"], 12.5, places=6)

        with self.assertRaises(policy.PolicyRuleError):
            policy.explain(RULES, SimpleNamespace(risk="bogus"))
        self.assertEqual(policy.metrics(), after)

        snapshot = policy.metrics()
        snapshot["decisions"]["allow"] = -1
        snapshot["denials"] = -1
        snapshot["explain_count"] = -1
        snapshot["explain_ms_sum"] = -1.0
        self.assertEqual(policy.metrics(), after)

    def test_prometheus_renders_policy_metrics(self):
        status, before_text = self._scrape()
        self.assertEqual(status, 200)
        for marker in ("# TYPE daythread_policy_decisions_total counter", "# TYPE daythread_policy_denials_total counter", "# TYPE daythread_policy_explain_ms summary", "# TYPE daythread_policy_version gauge"):
            self.assertIn(marker, before_text)
        before = {"allow": _decision(before_text, "allow"), "ask": _decision(before_text, "ask"), "deny": _decision(before_text, "deny"), "denials": _value(before_text, "daythread_policy_denials_total "), "explain_count": _value(before_text, "daythread_policy_explain_ms_count "), "explain_sum": _value(before_text, "daythread_policy_explain_ms_sum ")}
        before_line = _line(before_text, "daythread_policy_explain_ms_sum ")
        self.assertEqual(before_line, "daythread_policy_explain_ms_sum {:.3f}".format(before["explain_sum"]))
        if before["explain_sum"] == 0.0:
            self.assertEqual(before_line, "daythread_policy_explain_ms_sum 0.000")
        self.assertIn("daythread_policy_version 0", before_text)

        policy.evaluate(RULES, policy.Request(risk="read"))
        policy.evaluate(RULES, policy.Request(risk="write"))
        with mock.patch.object(policy.time, "monotonic", side_effect=[10.0, 10.0125]):
            explained = policy.explain(RULES, policy.Request(risk="destructive"))
        self.assertEqual(explained["decision"], "deny")

        status, after_text = self._scrape()
        self.assertEqual(status, 200)
        self.assertIn("# TYPE daythread_policy_decisions_total counter", after_text)
        for decision in ("allow", "ask", "deny"):
            self.assertEqual(_decision(after_text, decision), before[decision] + 1, decision)
        self.assertEqual(_value(after_text, "daythread_policy_denials_total "), before["denials"] + 1)
        self.assertEqual(_value(after_text, "daythread_policy_explain_ms_count "), before["explain_count"] + 1)
        after_sum = _value(after_text, "daythread_policy_explain_ms_sum ")
        self.assertAlmostEqual(after_sum - before["explain_sum"], 12.5, places=3)
        self.assertEqual("{:.3f}".format(after_sum - before["explain_sum"]), "12.500")
        self.assertRegex(
            _line(after_text, "daythread_policy_explain_ms_sum "),
            r"^daythread_policy_explain_ms_sum \d+\.\d{3}$",
        )

        conn = connect(self.db_path)
        snapshot = obs.snapshot(conn)
        conn.close()
        status, body = self._get("/v1/metrics")
        self.assertEqual(status, 200)
        self.assertEqual(set(body), set(snapshot))
        markers = ("policy_decisions", "policy_denials", "policy_explain", "policy_version")
        self.assertEqual([key for key in body if any(m in key for m in markers)], [])

        status, denied_text = self._scrape(auth=False)
        self.assertEqual(status, 401)
        self.assertNotIn("daythread_policy_decisions_total", denied_text)

    def test_policy_version_gauge_tracks_active_document(self):
        status, text = self._scrape()
        self.assertEqual(status, 200)
        self.assertIn("daythread_policy_version 0", text)

        conn = connect(self.db_path)
        try:
            for version, document in enumerate((DOC_ONE, DOC_TWO), 1):
                policy_store.activate(conn, document, created_by="test")
                self.assertEqual(policy_store.active_version(conn), version)
                status, text = self._scrape()
                self.assertEqual(status, 200)
                self.assertIn("daythread_policy_version {}".format(version), text)
            set_setting(conn, "policy.active_version", "not-an-integer")
            with self.assertRaises(policy_store.PolicyVersionError):
                policy_store.active_version(conn)
        finally:
            conn.close()

        status, text = self._scrape()
        self.assertEqual(status, 200)
        self.assertIn("daythread_policy_version NaN", text)
        for marker in ("# TYPE daythread_policy_decisions_total counter", "# TYPE daythread_policy_denials_total counter", "# TYPE daythread_policy_explain_ms summary", "daythread_policy_explain_ms_count ", "daythread_policy_explain_ms_sum "):
            self.assertIn(marker, text)


if __name__ == "__main__":
    unittest.main()

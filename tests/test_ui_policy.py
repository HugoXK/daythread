"""S9: read-only Policy panel on /ui/system."""

import re

from daythread import policy_store
from tests.test_ui_v2 import UiV2Test

DOC = {
    "version": 1,
    "rules": [
        {"id": "allow.read", "decision": "allow", "priority": 5, "enabled": True,
         "match": {"capability": "files.read", "recipient_domain": "corp.example"},
         "reason": "safe local read"},
        {"id": "deny.shell", "decision": "deny", "priority": 20, "enabled": False,
         "match": {"capability": "shell.exec", "repo": "org/repo"},
         "reason": "shell execution is disabled"},
    ],
}


class PolicyPanelTest(UiV2Test):
    def setUp(self):
        policy_store.clear_cache()
        super().setUp()

    def tearDown(self):
        policy_store.clear_cache()
        super().tearDown()

    def _panel(self, body):
        start = body.index('<section class="panel" data-policy-panel')
        return body[start:body.index("</section>", start) + len("</section>")]

    def _rows(self, tables):
        return {table: [tuple(row) for row in self.conn.execute("SELECT * FROM {}".format(table))]
                for table in tables}

    def _rule_row(self, body, rule_id):
        marker = 'data-policy-rule="{}"'.format(rule_id)
        at = body.index(marker)
        start = body.rfind("<li", 0, at)
        return body[start:body.index("</li>", at) + len("</li>")]

    def _match_spans(self, row):
        spans = re.findall(r'<span class="muted">(.*?)</span>', row)
        return [span for span in spans if "=" in span]

    def test_active_policy_renders_version_digest_rule_count_and_rules(self):
        policy_store.activate(self.conn, DOC)
        digest, rules = policy_store.load_version(self.conn, 1)
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        for marker in ("data-policy-panel", 'data-policy-version="1"',
                       'data-policy-rule-count="2"',
                       'data-policy-digest="{}"'.format(digest),
                       ">{}</code>".format(digest), "version 1", "2 rules",
                       ">enabled<", ">disabled<", "priority 5", "priority 20"):
            self.assertIn(marker, body)
        self.assertNotIn("document_json", body)
        row = 'data-policy-rule="{}" data-policy-decision="{}" data-policy-enabled="{}"'
        for rule in rules:
            self.assertIn(row.format(rule.id, rule.decision, "true" if rule.enabled else "false"), body)
            self.assertIn(rule.reason, body)
            for key in sorted(rule.match):
                self.assertIn("{}={}".format(key, rule.match[key]), body)

    def test_legacy_install_shows_the_legacy_message_without_rows(self):
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertIn("data-policy-panel", body)
        self.assertIn("No active policy document — legacy risk settings apply.", body)
        for marker in ("data-policy-version", "data-policy-rule-count", "data-policy-digest",
                       "data-policy-rule="):
            self.assertNotIn(marker, body)

    def test_tampered_active_policy_fails_soft_keeping_the_page(self):
        policy_store.activate(self.conn, DOC)
        self.conn.execute(
            "UPDATE policy_versions SET document_json = ? WHERE version = 1",
            ('{"version": 1, "rules": []}',),
        )
        self.conn.commit()
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        for marker in ("data-policy-panel", "Policy state is unreadable.", "data-system-health",
                       "data-scheduler-panel", "data-sync-status-panel"):
            self.assertIn(marker, body)
        for marker in ("data-policy-digest", "data-policy-rule=", "allow.read", "deny.shell"):
            self.assertNotIn(marker, body)
        self.conn.execute("UPDATE settings SET value = '99' WHERE key = 'policy.active_version'")
        self.conn.commit()
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertIn("Policy state is unreadable.", body)
        for marker in ("data-policy-version", "data-policy-digest", "data-policy-rule="):
            self.assertNotIn(marker, body)

    def test_rule_fields_are_escaped(self):
        policy_store.activate(
            self.conn,
            {"version": 1, "rules": [
                {"id": 'x"><script>alert(1)</script>', "decision": "deny", "priority": 7,
                 "enabled": True, "match": {"source": "<script>"},
                 "reason": "<img src=x onerror=1>"},
            ]},
        )
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        for marker in ("&lt;script&gt;", "&lt;img", "&quot;&gt;",
                       'data-policy-rule="x&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"'):
            self.assertIn(marker, body)
        for marker in ("<script>alert(1)</script>", "<img src=x onerror=1>"):
            self.assertNotIn(marker, body)

    def test_match_pairs_are_escaped_and_sorted(self):
        policy_store.activate(
            self.conn,
            {"version": 1, "rules": [
                {"id": "esc.order", "decision": "allow", "priority": 1, "enabled": True,
                 "match": {"source": "<script>", "capability": "files.read",
                           "recipient_domain": "corp.example"},
                 "reason": "safe local read"},
            ]},
        )
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        row = self._rule_row(body, "esc.order")
        self.assertEqual(
            self._match_spans(row),
            ["capability=files.read", "recipient_domain=corp.example", "source=&lt;script&gt;"],
        )

    def test_empty_reason_omits_the_reason_paragraph(self):
        policy_store.activate(
            self.conn,
            {"version": 1, "rules": [
                {"id": "no.reason", "decision": "allow", "priority": 1, "enabled": True,
                 "match": {"capability": "files.read"}, "reason": ""},
            ]},
        )
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        row = self._rule_row(body, "no.reason")
        self.assertNotIn('<p class="muted">', row)

    def test_panel_order_and_enabled_badge_are_tied_to_the_rule(self):
        policy_store.activate(self.conn, DOC)
        _, rules = policy_store.load_version(self.conn, 1)
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertLess(body.index("data-sync-status-panel"), body.index("data-policy-panel"))
        self.assertLess(body.index("data-policy-panel"), body.index("Advisory only"))
        for rule in rules:
            row = self._rule_row(body, rule.id)
            self.assertIn(
                'data-policy-enabled="{}"'.format("true" if rule.enabled else "false"), row
            )
            badge = re.search(r'<span class="badge ([^"]+)">([^<]*)</span></div>', row)
            self.assertIsNotNone(badge)
            self.assertEqual(badge.group(1), "ok" if rule.enabled else "tag")
            self.assertEqual(badge.group(2), "enabled" if rule.enabled else "disabled")

    def test_policy_panel_is_read_only_and_changes_no_state(self):
        policy_store.activate(self.conn, DOC)
        tables = ("policy_versions", "policy_rules", "settings", "events", "audit", "runs")
        before = self._rows(tables)
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertEqual(before, self._rows(tables))
        panel = self._panel(body)
        for marker in ("<form", "<button", "<script", 'method="post"', "fetch"):
            self.assertNotIn(marker, panel)
        policy_before = self._rows(("policy_versions", "policy_rules"))
        status, _, _ = self.post("/ui/system", {})
        self.assertEqual(status, 401)
        self.assertEqual(policy_before, self._rows(("policy_versions", "policy_rules")))

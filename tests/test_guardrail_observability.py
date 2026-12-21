import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import obs, policy_store, runtime
from daythread.db import connect, init_db, set_setting

SECRET = "AKIAIOSFODNN7EXAMPLE"
PHONE = "+14155550123"


class GuardrailObservabilityTest(unittest.TestCase):
    """#698: outbound/DLP gates emit counters and hash-only audit rows."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        policy_store.clear_cache()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _policy_item(self, run):
        step = next(item for item in run["steps"] if item["kind"] == "policy")
        return step["payload"]["decisions"][0]

    def _metrics(self):
        return obs.snapshot(self.conn)

    def _audits(self, action):
        return self.conn.execute(
            "SELECT actor, target, detail, trace_id FROM audit "
            "WHERE action = ? ORDER BY seq",
            (action,),
        ).fetchall()

    def test_clean_message_counts_scan_and_outbound_allow_without_audit(self):
        set_setting(self.conn, "outbound.allow_recipients", "bob@example")
        set_setting(self.conn, "dlp.mode", "ask")
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "bob@example", "subject": "Deck", "body": "hello"},
        )
        item = self._policy_item(run)
        metrics = self._metrics()
        self.assertEqual(metrics.get("dlp.scans"), 1.0)
        self.assertEqual(metrics.get("outbound.allowed"), 1.0)
        self.assertNotIn("outbound.asked", metrics)
        self.assertNotIn("outbound.blocked", metrics)
        self.assertEqual(
            [name for name in metrics if name.startswith("dlp.findings.")], []
        )
        self.assertEqual(self._audits("dlp.finding"), [])
        self.assertEqual(self._audits("outbound.blocked"), [])
        self.assertEqual(
            set(item),
            {
                "id", "tool", "risk", "decision", "rule_id",
                "reason", "specificity", "policy_version", "outbound",
            },
        )
        self.assertEqual(
            set(item["outbound"]),
            {"kind", "value", "decision", "reason", "matched"},
        )
        self.assertNotIn("dlp", item)

    def test_dlp_findings_metrics_and_audit_detail_have_no_raw_text(self):
        set_setting(self.conn, "dlp.mode", "block")
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "note.md", "content": "key {} phone {}".format(SECRET, PHONE)},
        )
        item = self._policy_item(run)
        metrics = self._metrics()
        self.assertEqual(metrics.get("dlp.scans"), 1.0)
        self.assertEqual(metrics.get("dlp.findings.secret"), 1.0)
        self.assertEqual(metrics.get("dlp.findings.pii"), 1.0)
        rows = self._audits("dlp.finding")
        self.assertEqual(len(rows), 2)
        expected_keys = {
            "step_id", "tool", "mode", "kind", "severity",
            "span", "sha256", "detector",
        }
        for row in rows:
            self.assertEqual(row["actor"], "agent")
            self.assertEqual(row["target"], item["id"])
            self.assertIsNone(row["trace_id"])
            detail = json.loads(row["detail"])
            self.assertEqual(set(detail), expected_keys)
            self.assertEqual(detail["step_id"], item["id"])
            self.assertEqual(detail["tool"], "note.write")
            self.assertEqual(detail["mode"], "block")
            self.assertNotIn(SECRET, row["detail"])
            self.assertNotIn(PHONE, row["detail"])
            self.assertNotIn("preview", row["detail"])
            self.assertNotIn("args", row["detail"])
            self.assertNotIn("key ", row["detail"])
        for audit in self.conn.execute("SELECT detail FROM audit").fetchall():
            self.assertNotIn(SECRET, audit["detail"])
            self.assertNotIn(PHONE, audit["detail"])

    def test_dlp_findings_severity_counted_per_finding(self):
        set_setting(self.conn, "dlp.mode", "redact_preview")
        runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "note.md", "content": "a {} b {}".format(SECRET, SECRET)},
        )
        metrics = self._metrics()
        self.assertEqual(metrics.get("dlp.scans"), 1.0)
        self.assertEqual(metrics.get("dlp.findings.secret"), 2.0)
        self.assertNotIn("dlp.findings.pii", metrics)
        self.assertEqual(len(self._audits("dlp.finding")), 2)

        set_setting(self.conn, "dlp.mode", "ask")
        fake = {
            "count": 1,
            "findings": [
                {
                    "kind": "odd",
                    "severity": "unexpected",
                    "span": [0, 1],
                    "sha256": "0" * 16,
                    "detector": "odd_detector",
                }
            ],
        }
        step = {"id": "s-odd", "tool": "note.write", "args": {"content": "hi"}}
        with mock.patch.object(runtime.dlp, "scan", return_value=fake), \
                mock.patch.object(runtime.dlp, "redact", return_value="[REDACTED]"):
            effect, detail = runtime._dlp_gate(self.conn, step)
        self.assertEqual(effect, "ask")
        self.assertEqual(detail["mode"], "ask")
        metrics = self._metrics()
        self.assertEqual(metrics.get("dlp.scans"), 2.0)
        self.assertEqual(metrics.get("dlp.findings.secret"), 2.0)
        self.assertEqual(
            sorted(name for name in metrics if name.startswith("dlp.findings.")),
            ["dlp.findings.secret"],
        )
        rows = self._audits("dlp.finding")
        self.assertEqual(len(rows), 3)
        odd = json.loads(rows[-1]["detail"])
        self.assertEqual(odd["severity"], "unexpected")
        self.assertEqual(odd["detector"], "odd_detector")

    def test_unparsable_target_counts_asked_without_blocked_audit(self):
        set_setting(self.conn, "dlp.mode", "redact_preview")
        unknown = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "nobody@unknown.example", "subject": "Deck", "body": "hello"},
        )
        self.assertEqual(self._policy_item(unknown)["outbound"]["decision"], "ask")
        self.assertEqual(self._metrics().get("outbound.asked"), 1.0)
        self.assertEqual(self._audits("outbound.blocked"), [])

        unparsable = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": 123, "subject": "Deck", "body": "hello"},
        )
        self.assertEqual(self._policy_item(unparsable)["outbound"]["decision"], "ask")
        self.assertEqual(self._metrics().get("outbound.asked"), 2.0)
        self.assertEqual(self._audits("outbound.blocked"), [])

        clean = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "note.md", "content": "hello"},
        )
        self.assertEqual(clean["state"], "completed")
        metrics = self._metrics()
        self.assertEqual(metrics.get("outbound.asked"), 2.0)
        self.assertEqual(metrics.get("outbound.allowed", 0.0), 0.0)
        self.assertEqual(metrics.get("outbound.blocked", 0.0), 0.0)
        self.assertEqual(metrics.get("dlp.scans"), 3.0)

    def test_outbound_deny_audits_hashed_target_only(self):
        set_setting(self.conn, "dlp.mode", "redact_preview")
        set_setting(self.conn, "outbound.deny_domains", "evil.example")
        recipient = "bob@evil.example"
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": recipient, "subject": "Deck", "body": "hello"},
        )
        item = self._policy_item(run)
        self.assertEqual(item["decision"], "deny")
        self.assertEqual(self._metrics().get("outbound.blocked"), 1.0)
        rows = self._audits("outbound.blocked")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["actor"], "agent")
        self.assertEqual(row["target"], item["id"])
        self.assertIsNone(row["trace_id"])
        detail = json.loads(row["detail"])
        self.assertEqual(
            set(detail),
            {
                "step_id", "tool", "kind", "decision",
                "reason", "matched", "value_sha256",
            },
        )
        self.assertEqual(detail["step_id"], item["id"])
        self.assertEqual(detail["tool"], "message.send")
        self.assertEqual(detail["kind"], "recipient")
        self.assertEqual(detail["decision"], "deny")
        self.assertEqual(detail["reason"], "deny-list")
        self.assertEqual(detail["matched"], "evil.example")
        self.assertEqual(
            detail["value_sha256"],
            hashlib.sha256(recipient.encode("utf-8")).hexdigest()[:16],
        )
        self.assertNotIn(recipient, row["detail"])
        self.assertNotIn("bob@", row["detail"])

    def test_url_credentials_never_reach_audit_detail(self):
        set_setting(self.conn, "dlp.mode", "redact_preview")
        set_setting(self.conn, "outbound.deny_domains", "evil.example")
        url = "https://user:pass@evil.example/collect?token=abc123"
        run = runtime.propose(
            self.conn,
            self.home,
            "mcp.call",
            {
                "server": "no-such-server",
                "tool": "fetch",
                "arguments": {"url": url},
            },
        )
        item = self._policy_item(run)
        self.assertEqual(item["decision"], "deny")
        rows = self._audits("outbound.blocked")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        detail = json.loads(row["detail"])
        self.assertEqual(detail["kind"], "url")
        self.assertEqual(
            detail["value_sha256"],
            hashlib.sha256(url.encode("utf-8")).hexdigest()[:16],
        )
        self.assertNotIn(url, row["detail"])
        self.assertNotIn("user:pass", row["detail"])
        self.assertNotIn("token=abc123", row["detail"])
        for audit in self.conn.execute("SELECT detail FROM audit").fetchall():
            self.assertNotIn("token=abc123", audit["detail"])

    def test_proposal_and_approval_recheck_each_count_once(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "nobody@unknown.example", "subject": "Deck", "body": "hello"},
        )
        self.assertEqual(run["state"], "pending_approval")
        metrics = self._metrics()
        self.assertEqual(metrics.get("dlp.scans"), 1.0)
        self.assertEqual(metrics.get("outbound.asked"), 1.0)
        self.assertEqual(metrics.get("dlp.findings.pii"), 1.0)
        self.assertEqual(len(self._audits("dlp.finding")), 1)

        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        metrics = self._metrics()
        self.assertEqual(metrics.get("dlp.scans"), 2.0)
        self.assertEqual(metrics.get("outbound.asked"), 2.0)
        self.assertEqual(metrics.get("dlp.findings.pii"), 2.0)
        rows = self._audits("dlp.finding")
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["target"] for row in rows}, {self._policy_item(run)["id"]})

    def test_invalid_dlp_mode_does_not_count_a_scan(self):
        set_setting(self.conn, "dlp.mode", "bogus")
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "note.md", "content": "hello"},
        )
        self.assertEqual(run["state"], "denied")
        item = self._policy_item(run)
        self.assertIn("invalid dlp.mode", item["reason"])
        self.assertNotIn("dlp.scans", self._metrics())

        no_target_step = {
            "id": "s1", "tool": "note.write", "args": {"path": "n.md", "content": "hi"},
        }
        self.assertEqual(
            runtime._outbound_gate(self.conn, no_target_step), (None, None)
        )
        self.assertEqual(
            [name for name in self._metrics() if name.startswith("outbound.")], []
        )

    def test_dlp_gate_telemetry_failure_fails_closed(self):
        step = {"id": "s1", "tool": "note.write", "args": {"path": "n.md", "content": "hi"}}
        with mock.patch("daythread.obs.incr", side_effect=RuntimeError("metrics down")):
            effect, detail = runtime._dlp_gate(self.conn, step)
        self.assertEqual(effect, "deny")
        self.assertEqual(
            detail, {"mode": "ask", "error": "dlp telemetry failed"}
        )

        finding_step = {
            "id": "s2",
            "tool": "note.write",
            "args": {"path": "n.md", "content": "key {}".format(SECRET)},
        }
        found = runtime.dlp.scan(runtime._payload_text(finding_step))
        self.assertEqual(found["count"], 1)
        with mock.patch("daythread.obs.audit", side_effect=RuntimeError("audit down")):
            effect, detail = runtime._dlp_gate(self.conn, finding_step)
        self.assertEqual(effect, "deny")
        self.assertEqual(
            detail,
            {
                "mode": "ask",
                "count": found["count"],
                "findings": found["findings"],
                "error": "dlp telemetry failed",
            },
        )

    def test_outbound_gate_telemetry_failure_fails_closed(self):
        set_setting(self.conn, "outbound.allow_recipients", "bob@example")
        allowed_step = {
            "id": "s1",
            "tool": "message.send",
            "args": {"to": "bob@example", "subject": "Deck", "body": "hi"},
        }
        with mock.patch("daythread.obs.incr", side_effect=RuntimeError("metrics down")):
            effect, detail = runtime._outbound_gate(self.conn, allowed_step)
        self.assertEqual(effect, "deny")
        self.assertEqual(
            detail,
            {
                "kind": "recipient",
                "value": "bob@example",
                "decision": "deny",
                "reason": "outbound telemetry failed",
                "matched": None,
            },
        )

        set_setting(self.conn, "outbound.deny_domains", "evil.example")
        denied_step = {
            "id": "s2",
            "tool": "message.send",
            "args": {"to": "bob@evil.example", "subject": "Deck", "body": "hi"},
        }
        with mock.patch("daythread.obs.audit", side_effect=RuntimeError("audit down")):
            effect, detail = runtime._outbound_gate(self.conn, denied_step)
        self.assertEqual(effect, "deny")
        self.assertEqual(
            detail,
            {
                "kind": "recipient",
                "value": "bob@evil.example",
                "decision": "deny",
                "reason": "outbound telemetry failed",
                "matched": None,
            },
        )

    def test_outbound_extraction_failure_denies_and_audits_hashless(self):
        step = {
            "id": "s1",
            "tool": "message.send",
            "args": {"to": "bob@example", "subject": "Deck", "body": "hi"},
        }
        with mock.patch.object(
            runtime.outbound, "extract_target", side_effect=RuntimeError("boom")
        ):
            effect, detail = runtime._outbound_gate(self.conn, step)
        self.assertEqual(effect, "deny")
        self.assertEqual(detail, {"error": "outbound target extraction failed"})
        self.assertEqual(self._metrics().get("outbound.blocked"), 1.0)
        rows = self._audits("outbound.blocked")
        self.assertEqual(len(rows), 1)
        payload = json.loads(rows[0]["detail"])
        self.assertEqual(
            set(payload),
            {
                "step_id", "tool", "kind", "decision",
                "reason", "matched", "value_sha256",
            },
        )
        self.assertEqual(payload["reason"], "outbound target extraction failed")
        self.assertIsNone(payload["kind"])
        self.assertIsNone(payload["matched"])
        self.assertIsNone(payload["value_sha256"])

    def test_outbound_classification_error_denies_with_hash(self):
        set_setting(self.conn, "dlp.mode", "redact_preview")
        step = {
            "id": "s1",
            "tool": "message.send",
            "args": {"to": "bob@example", "subject": "Deck", "body": "hi"},
        }
        with mock.patch.object(
            runtime.outbound, "classify", side_effect=RuntimeError("boom")
        ):
            effect, detail = runtime._outbound_gate(self.conn, step)
        self.assertEqual(effect, "deny")
        self.assertEqual(detail["reason"], "outbound classification failed")
        self.assertEqual(detail["decision"], "deny")
        payload = json.loads(self._audits("outbound.blocked")[0]["detail"])
        self.assertEqual(payload["reason"], "outbound classification failed")
        self.assertEqual(
            payload["value_sha256"],
            hashlib.sha256(b"bob@example").hexdigest()[:16],
        )
        self.assertEqual(payload["kind"], "recipient")
        self.assertIsNone(payload["matched"])

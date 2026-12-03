import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from daythread import cli, consent, policy, policy_store, runtime
from daythread.db import connect, init_db


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_write_is_auto_and_undoable(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "launch.md", "content": "three directions"},
            intent="capture",
        )
        self.assertEqual(run["state"], "completed")
        note = self.home / "notes" / "launch.md"
        self.assertTrue(note.exists())
        self.assertIn("three directions", note.read_text(encoding="utf-8"))

        undone = runtime.undo_run(self.conn, self.home, run["id"])
        self.assertEqual(undone["state"], "undone")
        self.assertFalse(note.exists())

    def test_external_requires_approval(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )
        self.assertEqual(run["state"], "pending_approval")
        sent = self.home / "outbox" / "sent.jsonl"
        self.assertFalse(sent.exists())

        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        self.assertTrue(sent.exists())
        self.assertIn("maya@example.com", sent.read_text(encoding="utf-8"))

    def test_irreversible_cannot_be_undone(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
        )
        runtime.approve(self.conn, self.home, run["id"])
        with self.assertRaises(ValueError):
            runtime.undo_run(self.conn, self.home, run["id"])

    def test_policy_deny_blocks_execution(self):
        policy.set_policy(self.conn, "external", "deny")
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())

    def test_task_create_and_undo(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "task.create",
            {"title": "Send investor update"},
        )
        self.assertEqual(run["state"], "completed")
        rows = self.conn.execute("SELECT * FROM tasks").fetchall()
        self.assertEqual(len(rows), 1)
        runtime.undo_run(self.conn, self.home, run["id"])
        rows = self.conn.execute("SELECT * FROM tasks").fetchall()
        self.assertEqual(len(rows), 0)

    def test_reject(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        rejected = runtime.reject(self.conn, run["id"])
        self.assertEqual(rejected["state"], "rejected")

    def test_path_escape_is_rejected(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "../escape.md", "content": "nope"},
        )
        self.assertEqual(run["state"], "failed")


# One tool per risk tier, so the table below exercises every legacy rule.
TIER_TOOLS = {
    "read": "task.list",
    "write": "task.create",
    "external": "message.send",
    "destructive": "shell.run",
}

# policy.decide() verdict -> the run state the gate must still reach.
EXPECTED_STATE = {"allow": "approved", "ask": "pending_approval", "deny": "denied"}


class PolicyRequestWiringTest(unittest.TestCase):
    """Slice d1 of #50: the gate passes a Request and records the winning rule."""

    def setUp(self):
        policy_store.clear_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
        policy_store.clear_cache()

    def _step(self, tool, step_id="1"):
        return {"id": step_id, "tool": tool, "args": {}, "depends_on": []}

    def test_decisions_match_legacy_decide_for_every_tier_and_policy_state(self):
        states = ("default", "allow", "deny")
        for risk, tool in TIER_TOOLS.items():
            for state in states:
                with self.subTest(risk=risk, policy=state):
                    policy.set_policy(
                        self.conn,
                        risk,
                        "allow" if state == "allow" else
                        "deny" if state == "deny" else policy.DEFAULTS[risk],
                    )
                    expected = policy.decide(self.conn, risk)
                    decisions = runtime._decisions(self.conn, [self._step(tool)])
                    self.assertEqual(decisions[0]["decision"], expected)
                    aggregate = runtime._aggregate(decisions)
                    self.assertEqual(aggregate["decision"], expected)
                    self.assertEqual(aggregate["state"], EXPECTED_STATE[expected])
                    if state == "deny":
                        self.assertEqual(decisions[0]["rule_id"], "legacy.{}".format(risk))

    def test_policy_step_records_rule_id_reason_and_specificity(self):
        policy.set_policy(self.conn, "external", "deny")
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        item = policy_step["payload"]["decisions"][0]
        self.assertEqual(
            (item["id"], item["tool"], item["risk"], item["decision"]),
            ("s1", "message.send", "external", "deny"),
        )
        self.assertEqual(item["rule_id"], "legacy.external")
        self.assertEqual(item["reason"], "legacy policy.external")
        self.assertGreater(item["specificity"], 0)
        self.assertIn("legacy.external", policy_step["payload"]["summary"])
        # No active document: the legacy compiler is named as such in the payload.
        self.assertIsNone(policy_step["payload"]["policy_version"])
        self.assertEqual(policy_step["payload"]["rule_ids"], ["legacy.external"])

    def test_active_document_replaces_legacy_rules_and_is_recorded(self):
        policy.set_policy(self.conn, "external", "allow")
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "active.no.external",
                        "decision": "deny",
                        "match": {"risk": "external"},
                        "reason": "active document denies external",
                    }
                ],
            },
        )
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        item = policy_step["payload"]["decisions"][0]
        self.assertEqual(item["rule_id"], "active.no.external")
        self.assertEqual(item["policy_version"], 1)
        self.assertEqual(policy_step["payload"]["policy_version"], 1)
        self.assertEqual(policy_step["payload"]["rule_ids"], ["active.no.external"])

    def test_unreadable_active_version_denies_instead_of_falling_back(self):
        self.conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES ('policy.active_version', '99')"
        )
        self.conn.commit()
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "x"},
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "notes" / "a.md").exists())
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        item = policy_step["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIsNone(item["rule_id"])
        self.assertIn("policy unavailable", item["reason"])
        self.assertIn("does not exist", item["policy_error"])
        self.assertIsNone(policy_step["payload"]["policy_version"])
        self.assertEqual(policy_step["payload"]["rule_ids"], [])

    def test_corrupted_active_document_denies(self):
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "allow.note",
                        "decision": "allow",
                        "match": {"tool": "note.write"},
                        "reason": "notes are allowed",
                    }
                ],
            },
        )
        self.conn.execute("UPDATE policy_versions SET document_json = 'not json'")
        self.conn.commit()
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "x"},
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "notes" / "a.md").exists())
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        item = policy_step["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIn("policy unavailable", item["reason"])

    def test_a_deleted_active_pointer_denies_instead_of_serving_legacy(self):
        # One DELETE must not widen the gate: the versions are still stored, so the
        # absence of the pointer is a load error, not an install that never activated.
        policy.set_policy(self.conn, "external", "allow")
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "active.no.external",
                        "decision": "deny",
                        "match": {"risk": "external"},
                        "reason": "active document denies external",
                    }
                ],
            },
        )
        self.conn.execute("DELETE FROM settings WHERE key = 'policy.active_version'")
        self.conn.commit()
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        item = policy_step["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIsNone(item["rule_id"])
        self.assertIn("policy unavailable", item["reason"])
        self.assertIn(
            "policy.active_version is unset but stored policy versions exist",
            item["policy_error"],
        )
        self.assertIsNone(policy_step["payload"]["policy_version"])

    def test_an_install_that_never_activated_keeps_its_legacy_rules(self):
        # The guard above must not turn a genuine legacy install into a deny.
        policy.set_policy(self.conn, "external", "deny")
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM policy_versions").fetchone()[0], 0
        )
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        item = policy_step["payload"]["decisions"][0]
        self.assertEqual(item["rule_id"], "legacy.external")
        self.assertIsNone(item["policy_version"])
        self.assertIsNone(item.get("policy_error"))
        self.assertIsNone(policy_step["payload"]["policy_version"])
        self.assertEqual(policy_step["payload"]["rule_ids"], ["legacy.external"])
        # the existence probe must not invent an attribution for the empty case
        self.assertIsNone(policy_step["payload"]["policy_error"])

    def test_a_missing_policy_versions_table_denies_instead_of_falling_back(self):
        # A different state from "table present but empty": the probe itself raises
        # OperationalError, and that must deny rather than reopen legacy.
        policy.set_policy(self.conn, "external", "allow")
        self.conn.execute("DROP TABLE policy_versions")
        self.conn.commit()
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())
        item = [s for s in run["steps"] if s["kind"] == "policy"][0]["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIsNone(item["rule_id"])
        self.assertIn("policy unavailable", item["reason"])
        self.assertIn("no such table: policy_versions", item["policy_error"])

    def test_an_unparsable_active_pointer_denies_instead_of_falling_back(self):
        # The pointer is present but unreadable, and versions are stored. Widening
        # the except tuple to ValueError must not turn this into legacy.
        policy.set_policy(self.conn, "external", "allow")
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "allow.note",
                        "decision": "allow",
                        "match": {"tool": "note.write"},
                        "reason": "notes are allowed",
                    }
                ],
            },
        )
        self.conn.execute(
            "UPDATE settings SET value = 'not-a-number' WHERE key = 'policy.active_version'"
        )
        self.conn.commit()
        policy_store.clear_cache()
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        item = [s for s in run["steps"] if s["kind"] == "policy"][0]["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIsNone(item["rule_id"])
        self.assertIn("policy unavailable", item["reason"])

    def test_an_empty_active_pointer_denies_instead_of_serving_legacy(self):
        # "Clear the pointer" is a write a caller can actually make: an empty value
        # is treated like a missing row by load_active(), so it needs its own fixture.
        policy.set_policy(self.conn, "external", "allow")
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "active.no.external",
                        "decision": "deny",
                        "match": {"risk": "external"},
                        "reason": "active document denies external",
                    }
                ],
            },
        )
        self.conn.execute(
            "UPDATE settings SET value = '' WHERE key = 'policy.active_version'"
        )
        self.conn.commit()
        policy_store.clear_cache()
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        item = policy_step["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIn("policy unavailable", item["reason"])
        self.assertIn(
            "policy.active_version is unset but stored policy versions exist",
            item["policy_error"],
        )
        self.assertIn(
            "policy.active_version is unset",
            policy_step["payload"]["policy_error"],
        )

    def test_a_warm_cache_does_not_serve_rules_after_the_pointer_is_deleted(self):
        # No clear_cache() here on purpose: v1 is read and cached first, then the
        # pointer is removed. A cache hit must not outrank the fail-closed path.
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "allow.note",
                        "decision": "allow",
                        "match": {"tool": "note.write"},
                        "reason": "notes are allowed",
                    }
                ],
            },
        )
        warm_version, warm_rules = policy_store.load_active(self.conn)
        self.assertEqual(warm_version, 1)
        self.assertTrue(warm_rules)
        self.conn.execute("DELETE FROM settings WHERE key = 'policy.active_version'")
        self.conn.commit()
        run = runtime.propose(
            self.conn, self.home, "note.write", {"path": "warm.md", "content": "x"}
        )
        self.assertEqual(run["state"], "denied")
        self.assertFalse((self.home / "notes" / "warm.md").exists())

    def test_a_stale_digest_denies_at_the_runtime_gate(self):
        # load_version() compares the bytes against the stored digest; a rewritten
        # document must not be evaluated. The cache is cleared because c2 serves a
        # version it already validated in this process.
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "allow.note",
                        "decision": "allow",
                        "match": {"tool": "note.write"},
                        "reason": "notes are allowed",
                    }
                ],
            },
        )
        self.conn.execute(
            "UPDATE policy_versions SET document_json = ? WHERE version = 1",
            ('{"version": 1, "rules": []}',),
        )
        self.conn.commit()
        policy_store.clear_cache()
        run = runtime.propose(
            self.conn, self.home, "note.write", {"path": "a.md", "content": "x"}
        )
        self.assertEqual(run["state"], "denied")
        item = [s for s in run["steps"] if s["kind"] == "policy"][0]["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIn("policy unavailable", item["reason"])
        self.assertIn("does not match its stored digest", item["policy_error"])

    def test_policy_rule_drift_denies_at_the_runtime_gate(self):
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "allow.note",
                        "decision": "allow",
                        "match": {"tool": "note.write"},
                        "reason": "notes are allowed",
                    }
                ],
            },
        )
        self.conn.execute(
            "DELETE FROM policy_rules WHERE version = 1 AND id = 'allow.note'"
        )
        self.conn.commit()
        policy_store.clear_cache()
        run = runtime.propose(
            self.conn, self.home, "note.write", {"path": "a.md", "content": "x"}
        )
        self.assertEqual(run["state"], "denied")
        item = [s for s in run["steps"] if s["kind"] == "policy"][0]["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIn("policy unavailable", item["reason"])
        self.assertIn("does not match its stored document", item["policy_error"])

    def test_a_standing_consent_cannot_rescue_a_fail_closed_deny(self):
        # The fail-closed path continues before consent.authorize(), and this fix
        # adds a third way into it. A grant must not turn that deny into an allow.
        policy_store.activate(
            self.conn,
            {
                "version": 1,
                "rules": [
                    {
                        "id": "active.no.external",
                        "decision": "deny",
                        "match": {"risk": "external"},
                        "reason": "active document denies external",
                    }
                ],
            },
        )
        self.conn.execute("DELETE FROM settings WHERE key = 'policy.active_version'")
        self.conn.commit()
        consent.grant(
            self.conn,
            principal="user",
            connector="local",
            action="message.send",
            resource="maya@example.com",
        )
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        self.assertEqual(run["state"], "denied")
        item = [s for s in run["steps"] if s["kind"] == "policy"][0]["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIsNone(item.get("consent_id"))
        self.assertIn("policy unavailable", item["reason"])

    def test_untrusted_taint_reaches_the_request_context(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "x"},
            taint="untrusted",
        )
        policy_step = [s for s in run["steps"] if s["kind"] == "policy"][0]
        self.assertEqual(policy_step["payload"]["context"]["taint"], "untrusted")
        self.assertEqual(policy_step["payload"]["principal"], "agent")
        # The same request the gate builds matches a taint rule.
        request = runtime.policy_request(self._step("message.send"), "untrusted")
        rule = policy.Rule(id="no.taint", decision="ask", match={"taint": "untrusted"})
        self.assertEqual(policy.evaluate([rule], request).rule_id, "no.taint")
        self.assertIsNone(
            policy.evaluate([rule], runtime.policy_request(self._step("message.send"), "trusted")).rule_id
        )

    def test_capability_is_wired_from_the_tool_spec(self):
        request = runtime.policy_request(self._step("message.send"), "trusted")
        self.assertEqual(request.capability, "messages.send")
        self.assertEqual(request.principal, "agent")
        self.assertIsNone(request.resource)

    def test_dt_show_prints_the_winning_rule(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.main(
                [
                    "--home", str(self.home),
                    "--db", str(self.home / "db.sqlite"),
                    "show", run["id"],
                ]
            )
        self.assertEqual(code, 0)
        printed = buffer.getvalue()
        self.assertIn("policy", printed)
        self.assertIn("legacy.external", printed)


if __name__ == "__main__":
    unittest.main()

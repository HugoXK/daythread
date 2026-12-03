import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from daythread import cli, policy, policy_store, runtime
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

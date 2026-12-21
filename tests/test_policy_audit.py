import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import controls, obs, policy, policy_store, runtime
from daythread.db import connect, get_setting, init_db, set_setting
from tests.test_policy_store import DOC, DOC_V2

SECRET = "AKIAIOSFODNN7EXAMPLE"


class PolicyMutationAuditTest(unittest.TestCase):
    def setUp(self):
        policy_store.clear_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
        policy_store.clear_cache()

    def _audits(self, action):
        return self.conn.execute(
            "SELECT actor, target, detail FROM audit WHERE action = ? ORDER BY seq",
            (action,),
        ).fetchall()

    def _event_count(self, kind):
        return self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE type = ?", (kind,)
        ).fetchone()[0]

    def test_activation_writes_one_policy_activated_audit_row(self):
        first = policy_store.activate(self.conn, DOC, created_by="alice")
        policy_store.activate(self.conn, DOC, created_by="alice")
        rows = self._audits("policy.activated")
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["actor"], "alice")
            self.assertEqual(row["target"], str(first["version"]))
            self.assertEqual(
                json.loads(row["detail"]),
                {
                    "version": first["version"],
                    "digest": policy_store.document_digest(DOC),
                    "rule_count": 2,
                    "created_by": "alice",
                },
            )
        self.assertEqual(self._event_count("policy.activated"), 2)

    def test_rollback_writes_one_policy_rollback_audit_row(self):
        policy_store.activate(self.conn, DOC, created_by="alice")
        policy_store.activate(self.conn, DOC_V2, created_by="bob")
        result = policy_store.rollback(self.conn, created_by="carol")
        rows = self._audits("policy.rollback")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "carol")
        self.assertEqual(rows[0]["target"], "1")
        self.assertEqual(
            json.loads(rows[0]["detail"]),
            {
                "version": result["version"],
                "digest": result["digest"],
                "rule_count": result["rule_count"],
                "created_by": "carol",
                "previous_version": 2,
            },
        )
        self.assertEqual(policy_store.active_version(self.conn), 1)
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.rollback(self.conn, version=1)
        self.assertEqual(len(self._audits("policy.rollback")), 1)

    def test_failed_activation_audit_keeps_previous_version_active(self):
        policy_store.activate(self.conn, DOC, created_by="alice")
        with mock.patch("daythread.obs.audit", side_effect=RuntimeError("audit down")):
            with self.assertRaises(RuntimeError):
                policy_store.activate(self.conn, DOC_V2, created_by="mallory")
        self.assertEqual(policy_store.active_version(self.conn), 1)
        versions = self.conn.execute(
            "SELECT version FROM policy_versions ORDER BY version"
        ).fetchall()
        self.assertEqual([row["version"] for row in versions], [1])
        self.assertEqual(self._event_count("policy.activated"), 1)
        self.assertEqual(policy_store.load_active(self.conn)[0], 1)

    def test_failed_rollback_audit_keeps_current_version_active(self):
        policy_store.activate(self.conn, DOC, created_by="alice")
        policy_store.activate(self.conn, DOC_V2, created_by="bob")
        with mock.patch("daythread.obs.audit", side_effect=RuntimeError("audit down")):
            with self.assertRaises(RuntimeError):
                policy_store.rollback(self.conn, created_by="carol")
        self.assertEqual(policy_store.active_version(self.conn), 2)
        self.assertEqual(self._event_count("policy.rollback"), 0)
        self.assertEqual(self._audits("policy.rollback"), [])

    def test_set_policy_audit_failure_rolls_back_setting(self):
        policy.set_policy(self.conn, "write", "allow")
        with mock.patch("daythread.obs.audit", side_effect=RuntimeError("audit down")):
            with self.assertRaises(RuntimeError):
                policy.set_policy(self.conn, "write", "deny")
        self.assertEqual(get_setting(self.conn, "policy.write"), "allow")
        self.assertEqual(self._event_count("policy.updated"), 1)
        self.assertEqual(len(self._audits("policy.updated")), 1)

    def test_set_policy_writes_ledger_and_audit_row(self):
        policy.set_policy(self.conn, "external", "deny")
        rows = self._audits("policy.updated")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "user")
        self.assertEqual(rows[0]["target"], "policy.external")
        self.assertEqual(
            json.loads(rows[0]["detail"]), {"risk": "external", "decision": "deny"}
        )
        events = self.conn.execute(
            "SELECT source, payload FROM events WHERE type = 'policy.updated'"
        ).fetchall()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["source"], "policy")
        self.assertEqual(
            json.loads(events[0]["payload"]), {"risk": "external", "decision": "deny"}
        )
        self.assertEqual(get_setting(self.conn, "policy.external"), "deny")

    def test_set_policy_rejects_invalid_without_writes(self):
        def counts():
            return (
                self._event_count("policy.updated"),
                len(self._audits("policy.updated")),
                self.conn.execute(
                    "SELECT COUNT(*) FROM settings WHERE key LIKE 'policy.%'"
                    " AND key != 'policy.active_version'"
                ).fetchone()[0],
            )

        before = counts()
        for risk, decision in (("nope", "allow"), ("write", "maybe")):
            with self.assertRaises(ValueError):
                policy.set_policy(self.conn, risk, decision)
        self.assertEqual(counts(), before)


class PolicyGateAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _audits(self, action="policy.denied"):
        return self.conn.execute(
            "SELECT actor, target, detail FROM audit WHERE action = ? ORDER BY seq",
            (action,),
        ).fetchall()

    @staticmethod
    def _step(step_id="s1", tool="note.write", args=None):
        if args is None:
            args = {"path": "a.md", "content": "x"}
        return {"id": step_id, "tool": tool, "args": args}

    def test_denied_step_writes_exactly_one_policy_denied_row(self):
        policy.set_policy(self.conn, "write", "deny")
        items = runtime._decisions(self.conn, [self._step()])
        self.assertEqual(items[0]["decision"], "deny")
        rows = self._audits()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "agent")
        self.assertEqual(rows[0]["target"], "s1")
        self.assertEqual(
            json.loads(rows[0]["detail"]),
            {
                "step_id": "s1",
                "tool": "note.write",
                "risk": "write",
                "decision": "deny",
                "rule_id": items[0]["rule_id"],
                "reason": items[0]["reason"],
                "policy_version": items[0]["policy_version"],
            },
        )

    def test_two_denied_steps_write_two_rows(self):
        policy.set_policy(self.conn, "write", "deny")
        items = runtime._decisions(self.conn, [self._step("s1"), self._step("s2")])
        self.assertEqual([item["decision"] for item in items], ["deny", "deny"])
        rows = self._audits()
        self.assertEqual([row["target"] for row in rows], ["s1", "s2"])
        self.assertEqual(
            [json.loads(row["detail"])["step_id"] for row in rows], ["s1", "s2"]
        )

    def test_allow_and_ask_write_no_policy_denied_row(self):
        items = runtime._decisions(
            self.conn,
            [
                {"id": "allow1", "tool": "memory.search", "args": {"query": "x"}},
                {
                    "id": "ask1",
                    "tool": "message.send",
                    "args": {"to": "maya@example.com", "subject": "s", "body": "hi"},
                },
            ],
        )
        self.assertEqual([item["decision"] for item in items], ["allow", "ask"])
        self.assertEqual(self._audits(), [])

    def test_policy_unavailable_deny_writes_policy_denied_row(self):
        policy_store.activate(self.conn, DOC)
        self.conn.execute(
            "DELETE FROM settings WHERE key = ?", (policy_store.ACTIVE_VERSION_KEY,)
        )
        self.conn.commit()
        items = runtime._decisions(self.conn, [self._step()])
        self.assertEqual(items[0]["decision"], "deny")
        self.assertIn("policy unavailable", items[0]["reason"])
        rows = self._audits()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "agent")
        self.assertEqual(rows[0]["target"], "s1")
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["decision"], "deny")
        self.assertIsNone(detail["rule_id"])
        self.assertEqual(detail["reason"], items[0]["reason"])
        self.assertEqual(detail["policy_version"], items[0]["policy_version"])

    def test_dlp_or_outbound_deny_override_writes_policy_denied_row(self):
        set_setting(self.conn, "dlp.mode", "block")
        items = runtime._decisions(
            self.conn,
            [self._step("s1", args={"path": "a.md", "content": "token " + SECRET})],
        )
        self.assertEqual(items[0]["decision"], "deny")
        self.assertIn("dlp block", items[0]["reason"])
        rows = self._audits()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "s1")
        self.assertIn("dlp block", json.loads(rows[0]["detail"])["reason"])
        set_setting(self.conn, "dlp.mode", "redact_preview")
        set_setting(self.conn, "outbound.deny_domains", "evil.example")
        items = runtime._decisions(
            self.conn,
            [
                self._step(
                    "s2",
                    "message.send",
                    {"to": "bob@evil.example", "subject": "s", "body": "hi"},
                )
            ],
        )
        self.assertEqual(items[0]["decision"], "deny")
        self.assertIn("outbound deny", items[0]["reason"])
        rows = self._audits()
        self.assertEqual([row["target"] for row in rows], ["s1", "s2"])

    def test_policy_denied_detail_has_no_args_or_secret(self):
        set_setting(self.conn, "dlp.mode", "block")
        items = runtime._decisions(
            self.conn,
            [
                self._step(
                    "s1",
                    args={"path": "private/token.txt", "content": "token " + SECRET},
                )
            ],
        )
        self.assertEqual(items[0]["decision"], "deny")
        rows = self._audits()
        self.assertEqual(len(rows), 1)
        raw = rows[0]["detail"]
        detail = json.loads(raw)
        self.assertNotIn("args", detail)
        self.assertNotIn("path", detail)
        self.assertNotIn("content", detail)
        self.assertNotIn(SECRET, raw)
        self.assertNotIn("private/token.txt", raw)

    def test_safe_mode_denial_writes_policy_denied_row(self):
        activated = policy_store.activate(self.conn, DOC)
        controls.enter_safe_mode(self.conn)
        home = Path(self.tmp.name)
        with self.assertRaises(runtime.PolicyDeniedError) as caught:
            runtime.propose(
                self.conn,
                home,
                "note.write",
                {"path": "a.md", "content": "x"},
            )
        self.assertIn("safe mode", str(caught.exception))
        self.assertIn("note.write", str(caught.exception))
        rows = self._audits()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "agent")
        self.assertEqual(rows[0]["target"], "s1")
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["risk"], "write")
        self.assertEqual(detail["decision"], "deny")
        self.assertIsNone(detail["rule_id"])
        self.assertIn("safe mode", detail["reason"])
        self.assertEqual(detail["policy_version"], activated["version"])
        runs = self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        self.assertEqual(runs, 0)
        self.assertFalse((home / "notes" / "a.md").exists())

    def test_denied_step_with_trace_records_run_id_and_trace_id(self):
        policy.set_policy(self.conn, "write", "deny")
        trace = {
            "trace_id": "a" * 32,
            "parent_span_id": "b" * 16,
            "run_id": "run-trace-test",
        }
        items = runtime._decisions(self.conn, [self._step()], trace=trace)
        self.assertEqual(items[0]["decision"], "deny")
        rows = self.conn.execute(
            "SELECT actor, target, detail, trace_id FROM audit "
            "WHERE action = 'policy.denied' ORDER BY seq"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["trace_id"], trace["trace_id"])
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["run_id"], trace["run_id"])

    def test_control_freeze_denial_writes_policy_denied_row(self):
        controls.freeze(self.conn, "external", "ops drill")
        home = Path(self.tmp.name)
        run = runtime.propose(
            self.conn,
            home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hello"},
        )
        self.assertEqual(run["state"], "denied")
        step = next(item for item in run["steps"] if item["kind"] == "policy")
        item = step["payload"]["decisions"][0]
        self.assertEqual(item["decision"], "deny")
        self.assertIn("frozen: external scope", item["reason"])
        rows = self._audits()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "agent")
        self.assertEqual(rows[0]["target"], "s1")
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["decision"], "deny")
        self.assertEqual(detail["reason"], item["reason"])
        self.assertIn("frozen: external scope", detail["reason"])
        self.assertEqual(detail["risk"], item["risk"])
        self.assertEqual(detail["policy_version"], item["policy_version"])

    def test_policy_denied_audit_failure_fails_closed(self):
        policy.set_policy(self.conn, "write", "deny")
        with mock.patch("daythread.obs.audit", side_effect=RuntimeError("audit down")):
            with self.assertRaises(RuntimeError):
                runtime._decisions(self.conn, [self._step()])
        self.assertEqual(self._audits(), [])
        real_audit = obs.audit
        calls = []

        def flaky(conn, action, **kwargs):
            calls.append(action)
            if len(calls) == 2:
                raise RuntimeError("audit down on second row")
            return real_audit(conn, action, **kwargs)

        with mock.patch("daythread.obs.audit", side_effect=flaky):
            with self.assertRaises(RuntimeError):
                runtime._decisions(self.conn, [self._step("s1"), self._step("s2")])
        rows = self._audits()
        self.assertEqual([row["target"] for row in rows], ["s1"])
        with mock.patch("daythread.obs.audit", side_effect=RuntimeError("audit down")):
            with self.assertRaises(RuntimeError):
                runtime.propose(
                    self.conn,
                    Path(self.tmp.name),
                    "note.write",
                    {"path": "a.md", "content": "x"},
                )
        runs = self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        self.assertEqual(runs, 0)


if __name__ == "__main__":
    unittest.main()

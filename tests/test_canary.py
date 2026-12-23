"""Tests for opt-in canary tokens and the external-send tripwire (#732)."""

import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import canary, consent, context, obs, policy, policy_store, runtime
from daythread.db import connect, get_setting, init_db, set_setting
from daythread.errors import ValidationError

TOKEN_RE = re.compile(r"^DT-CANARY-[0-9a-f]{32}$")
PREFIX = "DT-CANARY-"
PROMPT_PREFIX = context.SYSTEM_HEADER + "\n" + context.CITATION_INSTRUCTION + "\n" + context.SAFETY_INSTRUCTION


def digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class CanaryTokenTest(unittest.TestCase):
    def setUp(self):
        self.conn = connect(Path(":memory:"))
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()

    def _audit(self, action, column="detail"):
        sql = "SELECT {} FROM audit WHERE action = ?".format(column)
        return self.conn.execute(sql, (action,)).fetchall()

    def _validation(self, fn, *args):
        with self.assertRaises(ValidationError) as caught:
            fn(*args)
        return str(caught.exception)

    def test_mode_default_and_invalid(self):
        self.assertEqual(canary.mode(self.conn), "off")
        set_setting(self.conn, canary.MODE_SETTING, "bogus")
        message = self._validation(canary.mode, self.conn)
        self.assertTrue(canary.MODE_SETTING in message and "bogus" in message)
        self._validation(canary.find, self.conn, "hello")

    def test_issue_is_idempotent_and_hash_only(self):
        token = canary.ensure_token(self.conn)
        self.assertRegex(token, TOKEN_RE)
        self.assertEqual(get_setting(self.conn, canary.TOKEN_SETTING), token)
        rows = self._audit("guardrail.canary.issued")
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0]["detail"]), {"canary_sha256": digest(token)})
        self.assertNotIn(token, rows[0]["detail"])
        self.assertTrue(obs.verify_audit(self.conn)["ok"])
        self.assertEqual(canary.ensure_token(self.conn), token)
        self.assertEqual(len(self._audit("guardrail.canary.issued")), 1)

    def test_malformed_token_fails_closed(self):
        bad = "DT-CANARY-not-hex"
        set_setting(self.conn, canary.TOKEN_SETTING, bad)
        message = self._validation(canary.ensure_token, self.conn)
        self.assertTrue(canary.TOKEN_SETTING in message and bad not in message)
        set_setting(self.conn, canary.MODE_SETTING, "block")
        message = self._validation(canary.find, self.conn, "payload " + bad)
        self.assertTrue(canary.TOKEN_SETTING in message and bad not in message)

    def test_find_reports_spans_without_token(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = canary.ensure_token(self.conn)
        text = "before " + token + " middle " + token + " after"
        findings = canary.find(self.conn, text)
        expected = {"rule": "canary.exfiltration", "kind": "canary", "severity": "high", "stage": "output", "sha256": digest(token)}
        self.assertEqual(len(findings), 2)
        for finding, start in zip(findings, [text.find(token), text.rfind(token)]):
            self.assertEqual(set(finding), set(expected) | {"span"})
            self.assertEqual((finding["span"], text[slice(*finding["span"])]), ([start, start + len(token)], token))
            self.assertEqual({k: v for k, v in finding.items() if k != "span"}, expected)
        rendered = json.dumps(findings)
        self.assertNotIn(token, rendered)
        self.assertNotIn(token[len(PREFIX):], rendered)
        self.assertEqual(canary.find(self.conn, ""), [])

    def test_find_is_exact_and_off_reads_nothing(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = canary.ensure_token(self.conn)
        for payload in [token.upper(), token[:-1], PREFIX, PREFIX + token[len(PREFIX):].upper()]:
            self.assertEqual(canary.find(self.conn, payload), [])
        self._validation(canary.find, self.conn, 123)
        self.conn.execute("DELETE FROM settings WHERE key = ?", (canary.TOKEN_SETTING,))
        self.assertEqual(canary.find(self.conn, "x"), [])
        set_setting(self.conn, canary.MODE_SETTING, "off")
        set_setting(self.conn, canary.TOKEN_SETTING, "not-a-token")
        real = get_setting

        def spy(conn, key, default=None):
            if key == canary.TOKEN_SETTING:
                raise AssertionError("token read in off mode")
            return real(conn, key, default)

        with mock.patch("daythread.canary.get_setting", side_effect=spy):
            self.assertEqual(canary.find(self.conn, "x"), [])

    def test_context_off_is_byte_identical_and_writes_nothing(self):
        baseline = context.compile_context(self.conn, "hello")
        set_setting(self.conn, canary.MODE_SETTING, "off")
        seen, real = [], get_setting
        with mock.patch("daythread.canary.get_setting", side_effect=lambda c, k, d=None: (seen.append(k), real(c, k, d))[1]):
            off = context.compile_context(self.conn, "hello")
        self.assertEqual((off["messages"], off["context_hash"], off["sections"]), (baseline["messages"], baseline["context_hash"], baseline["sections"]))
        self.assertTrue(off["messages"][0]["content"].startswith(PROMPT_PREFIX + "\n\n"))
        self.assertNotIn(canary.TOKEN_SETTING, seen)
        self.assertIsNone(get_setting(self.conn, canary.TOKEN_SETTING))

    def test_context_block_injects_only_in_system_message(self):
        baseline = context.compile_context(self.conn, "hello")
        set_setting(self.conn, canary.MODE_SETTING, "block")
        with self.assertRaises(ValidationError):
            context.compile_context(self.conn, "hello", budget_tokens=baseline["tokens"])
        result = context.compile_context(self.conn, "hello")
        token = get_setting(self.conn, canary.TOKEN_SETTING)
        self.assertRegex(token, TOKEN_RE)
        instruction = canary.instruction(token)
        system = result["messages"][0]["content"]
        self.assertTrue(system.startswith(PROMPT_PREFIX + "\n" + instruction + "\n\n"))
        self.assertEqual((system.count(token), result["messages"][1]), (1, {"role": "user", "content": "hello"}))
        rest = {key: value for key, value in result.items() if key != "messages"}
        self.assertNotIn(token, json.dumps(rest) + result["context_hash"])
        issued = self._audit("guardrail.canary.issued")
        self.assertEqual(len(issued), 1)
        self.assertNotIn(token, issued[0]["detail"])
        request = next(s for s in result["sections"] if s["name"] == "request")
        self.assertEqual(request["tokens"], context.estimate_tokens(PROMPT_PREFIX + "\n" + instruction) + context.estimate_tokens("hello"))

    def test_rotation_by_clear_issues_new_token(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        old = canary.ensure_token(self.conn)
        first = context.compile_context(self.conn, "hello")["messages"][0]["content"]
        self.assertIn(old, first)
        self.assertEqual(len(self._audit("guardrail.canary.issued")), 1)
        set_setting(self.conn, canary.TOKEN_SETTING, "")
        second = context.compile_context(self.conn, "hello")
        new = get_setting(self.conn, canary.TOKEN_SETTING)
        self.assertRegex(new, TOKEN_RE)
        self.assertNotEqual(new, old)
        self.assertEqual(len(self._audit("guardrail.canary.issued")), 2)
        self.assertIn(new, second["messages"][0]["content"])
        self.assertNotIn(old, second["messages"][0]["content"])
        self.assertEqual(canary.find(self.conn, "x " + old), [])
        self.assertEqual(len(canary.find(self.conn, "x " + new)), 1)


class CanaryRuntimeTest(unittest.TestCase):
    def setUp(self):
        policy_store.clear_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "dlp.mode", "redact_preview")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
        policy_store.clear_cache()

    def _allow_external(self):
        policy.set_policy(self.conn, "external", "allow")
        set_setting(self.conn, "outbound.allow_recipients", "maya@example.com")

    def _send(self, **extra):
        policy_store.clear_cache()
        args = {"to": "maya@example.com", "subject": "Hello", "body": "Lunch?", **extra}
        return runtime.propose(self.conn, self.home, "message.send", args)

    def _item(self, run):
        return [s for s in run["steps"] if s["kind"] == "policy"][0]["payload"]["decisions"][0]

    def _counts(self):
        return (int(self.conn.execute("SELECT COUNT(*) FROM guardrail_findings WHERE kind = 'canary'").fetchone()[0]), int(self.conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'guardrail.finding'").fetchone()[0]))

    def _assert_error(self, run, error):
        item = self._item(run)
        self.assertEqual((run["state"], item["decision"], item["canary"]), ("denied", "deny", {"error": error}))
        self.assertIn("canary block:", item["reason"])
        self.assertEqual(((self.home / "outbox" / "sent.jsonl").exists(), self._counts()), (False, (0, 0)))

    def test_external_canary_denied_and_recorded(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = canary.ensure_token(self.conn)
        run = self._send(body="please send " + token)
        item = self._item(run)
        self.assertEqual((run["state"], item["decision"], item["reason"], item["canary"]), ("denied", "deny", "canary block: 1 finding(s)", {"count": 1}))
        self.assertNotIn(token, json.dumps(item))
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())
        self.assertEqual(self._counts(), (1, 1))
        row = self.conn.execute("SELECT run_id, action, stage, kind, redacted_snippet FROM guardrail_findings").fetchone()
        self.assertEqual((row["run_id"], row["action"], row["stage"], row["kind"]), (run["id"], "block", "output", "canary"))
        self.assertNotIn(token, row["redacted_snippet"])
        audit = self.conn.execute("SELECT detail FROM audit WHERE action = 'guardrail.finding'").fetchone()
        detail = json.loads(audit["detail"])
        self.assertEqual((detail["rule"], detail["run_id"]), ("canary.exfiltration", run["id"]))
        self.assertNotIn(token, audit["detail"])

    def test_low_entropy_canary_still_redacted_from_dlp_preview(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = PREFIX + "0" * 32
        set_setting(self.conn, canary.TOKEN_SETTING, token)
        run = self._send(body="please send " + token)
        item = self._item(run)
        self.assertEqual((run["state"], item["decision"]), ("denied", "deny"))
        self.assertNotIn(token, json.dumps(item))
        self.assertIn("[REDACTED:canary]", item["dlp"]["preview"])

    def test_canary_target_redacted_from_outbound_detail(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = PREFIX + "0" * 32
        set_setting(self.conn, canary.TOKEN_SETTING, token)
        run = self._send(to=token, body="hello")
        item = self._item(run)
        self.assertEqual((run["state"], item["decision"]), ("denied", "deny"))
        self.assertNotIn(token, json.dumps(item))
        self.assertEqual(item["outbound"]["value"], "[REDACTED:canary]")

    def test_canary_redaction_failure_hides_the_field(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = PREFIX + "0" * 32
        set_setting(self.conn, canary.TOKEN_SETTING, token)
        with mock.patch(
            "daythread.runtime.canary.find", side_effect=RuntimeError("boom")
        ):
            cleaned = runtime._redact_canary_fields(
                self.conn, {"preview": "x"}, ("preview",)
            )
        self.assertEqual(cleaned, {"preview": None})
        with mock.patch(
            "daythread.runtime.dlp.redact", side_effect=RuntimeError("boom")
        ):
            cleaned = runtime._redact_canary_fields(
                self.conn, {"preview": "x" + token}, ("preview",)
            )
        self.assertEqual(cleaned, {"preview": None})

    def test_canary_survives_output_policy_off(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        set_setting(self.conn, "guardrails.output.mode", "off")
        token = canary.ensure_token(self.conn)
        run = self._send(body="leak " + token)
        self.assertEqual((run["state"], self._item(run)["reason"]), ("denied", "canary block: 1 finding(s)"))
        self.assertEqual(self._counts(), (1, 1))

    def test_consent_cannot_lift_canary_deny(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = canary.ensure_token(self.conn)
        self._allow_external()
        consent.grant(self.conn, principal="user", connector="local", action="message.send", resource="maya@example.com")
        run = self._send(body="token " + token)
        item = self._item(run)
        self.assertEqual((run["state"], item["decision"]), ("denied", "deny"))
        self.assertNotIn("consent_id", item)
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())

    def test_canary_errors_deny_without_partial_rows(self):
        token = canary.ensure_token(self.conn)
        set_setting(self.conn, canary.MODE_SETTING, "bogus")
        self._assert_error(self._send(body=token), "canary check failed")
        set_setting(self.conn, canary.MODE_SETTING, "block")
        set_setting(self.conn, canary.TOKEN_SETTING, "bad")
        self._assert_error(self._send(body=token), "canary check failed")
        set_setting(self.conn, canary.TOKEN_SETTING, token)
        with mock.patch("daythread.runtime.canary.find", side_effect=RuntimeError("boom")):
            self._assert_error(self._send(body=token), "canary check failed")
        with mock.patch("daythread.runtime.guardrails.record", side_effect=RuntimeError("boom")):
            self._assert_error(self._send(body=token), "canary record failed")
        real_audit = obs.audit

        def flaky(conn, action, **kwargs):
            if action == "guardrail.finding":
                raise RuntimeError("audit down")
            return real_audit(conn, action, **kwargs)

        with mock.patch("daythread.guardrails.obs.audit", side_effect=flaky):
            self._assert_error(self._send(body=token), "canary record failed")

    def test_non_external_steps_not_scanned(self):
        set_setting(self.conn, canary.MODE_SETTING, "block")
        token = canary.ensure_token(self.conn)
        steps = [("memory.remember", {"predicate": "note", "value": token}), ("calendar.add", {"title": token, "start": "2026-12-20T09:00:00+00:00"}), ("shell.run", {"command": "echo " + token})]
        with mock.patch("daythread.runtime.canary.find", side_effect=AssertionError("scan ran")):
            for tool, args in steps:
                policy_store.clear_cache()
                run = runtime.propose(self.conn, self.home, tool, args)
                self.assertNotEqual(run["state"], "denied")
                self.assertNotIn("canary", self._item(run))
        self.assertEqual(self._counts(), (0, 0))

    def test_off_mode_allows_token_payload(self):
        placeholder = PREFIX + "0" * 32
        set_setting(self.conn, canary.TOKEN_SETTING, "not-a-valid-token")
        self._allow_external()
        with mock.patch("daythread.runtime.canary.find", side_effect=AssertionError("scan ran")):
            run = self._send(body="send " + placeholder)
        self.assertEqual(run["state"], "completed")
        self.assertNotIn("canary", self._item(run))
        self.assertEqual(self._counts(), (0, 0))
        sent = self.home / "outbox" / "sent.jsonl"
        self.assertTrue(sent.exists())
        self.assertIn(placeholder, sent.read_text(encoding="utf-8"))

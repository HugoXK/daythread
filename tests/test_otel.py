"""Tracing core slice 1 (#113): ids, hierarchy, allowlist, disabled path."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import cli, ledger, obs, otel, runtime
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import ValidationError

TRACE_ID = "a" * 32
HEX16 = re.compile(r"^[0-9a-f]{16}$")


class OtelCoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "otel.enabled", "true")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _spans(self):
        rows = self.conn.execute(
            "SELECT payload FROM events WHERE source = 'otel' AND type = 'span' "
            "ORDER BY rowid"
        ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def test_run_step_tool_ids_and_parents(self):
        with otel.span(
            self.conn, "run", trace_id=TRACE_ID, parent_span_id=None,
            attributes={"run.id": "run-1"},
        ) as run:
            self.assertIsNotNone(run)
            with otel.span(
                self.conn, "step", parent_span_id=run.span_id,
                attributes={"step.id": "s1", "step.kind": "note.write", "step.seq": 0},
            ):
                with otel.span(
                    self.conn, "tool", attributes={"tool.name": "note.write"}
                ) as tool:
                    self.assertIsNotNone(tool)

        spans = {span["name"]: span for span in self._spans()}
        self.assertEqual(set(spans), {"run", "step", "tool"})
        run_span, step_span, tool_span = (
            spans["run"], spans["step"], spans["tool"]
        )
        self.assertEqual(run_span["trace_id"], TRACE_ID)
        self.assertIsNone(run_span["parent_span_id"])
        self.assertRegex(run_span["span_id"], HEX16)
        self.assertEqual(step_span["parent_span_id"], run_span["span_id"])
        self.assertEqual(tool_span["parent_span_id"], step_span["span_id"])
        self.assertEqual(step_span["attributes"]["step.seq"], 0)
        for span in spans.values():
            self.assertEqual(span["status"], "ok")
            self.assertEqual(span["trace_id"], TRACE_ID)
        self.assertEqual(obs.snapshot(self.conn).get("otel.spans_recorded"), 3)

    def test_free_text_and_unknown_attributes_are_dropped(self):
        with otel.span(
            self.conn, "run", trace_id=TRACE_ID, parent_span_id=None,
            attributes={
                "run.id": "run-1",
                "prompt": "SECRET_PROMPT",
                "message": "SECRET_MESSAGE",
                "note": "SECRET_NOTE",
                "not.allowlisted": "SECRET_OTHER",
            },
        ) as run:
            self.assertIsNotNone(run)

        raw = json.dumps(self._spans())
        self.assertNotIn("SECRET_PROMPT", raw)
        self.assertNotIn("SECRET_MESSAGE", raw)
        self.assertNotIn("SECRET_NOTE", raw)
        self.assertNotIn("SECRET_OTHER", raw)
        attrs = self._spans()[0]["attributes"]
        self.assertEqual(attrs["run.id"], "run-1")
        self.assertTrue(set(attrs) <= set(otel.ATTRIBUTE_ALLOWLIST))
        self.assertGreaterEqual(
            obs.snapshot(self.conn).get("otel.attributes_dropped", 0), 4
        )

    def test_values_are_redacted_truncated_and_bad_values_dropped(self):
        set_setting(self.conn, "otel.enabled", "true")
        set_setting(self.conn, "otel.max_attribute_value", "16")
        token = "ghp_" + "A" * 36
        with otel.span(
            self.conn, "policy.evaluate", trace_id=TRACE_ID, parent_span_id=None,
            attributes={
                "policy.rule_id": token,
                "step.kind": "kind-" + "x" * 80,
                "tool.name": {1, 2, 3},
                "policy.decision": "AKIAIOSFODNN7EXAMPLE",
                "run.id": "run-1",
            },
        ) as span:
            self.assertIsNotNone(span)

        raw = json.dumps(self._spans())
        self.assertNotIn(token, raw)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", raw)
        attrs = self._spans()[0]["attributes"]
        self.assertLessEqual(len(attrs["step.kind"]), 16)
        self.assertNotIn("tool.name", attrs)
        self.assertGreaterEqual(
            obs.snapshot(self.conn).get("otel.attributes_dropped", 0), 1
        )

    def test_disabled_allocates_no_ids_or_spans(self):
        set_setting(self.conn, "otel.enabled", "false")
        with mock.patch(
            "daythread.otel.os.urandom", side_effect=AssertionError("urandom called")
        ):
            with otel.span(
                self.conn, "run", trace_id=TRACE_ID, parent_span_id=None,
                attributes={"run.id": "run-1"},
            ) as span:
                self.assertIsNone(span)
            self.assertIsNone(otel.current_span())
        self.assertEqual(self._spans(), [])
        self.assertEqual(
            obs.snapshot(self.conn).get("otel.spans_recorded", 0), 0
        )

    def test_orphan_span_is_not_recorded(self):
        with otel.span(self.conn, "step") as span:
            self.assertIsNone(span)
        self.assertEqual(self._spans(), [])
        self.assertEqual(obs.snapshot(self.conn).get("otel.spans_dropped"), 1)

    def test_invalid_settings_raise_validation_error(self):
        set_setting(self.conn, "otel.enabled", "maybe")
        with self.assertRaises(ValidationError):
            with otel.span(self.conn, "run", trace_id=TRACE_ID):
                pass
        set_setting(self.conn, "otel.enabled", "true")
        set_setting(self.conn, "otel.max_attributes", "0")
        with self.assertRaises(ValidationError):
            with otel.span(self.conn, "run", trace_id=TRACE_ID):
                pass

    def test_enable_and_disable_write_audit_rows(self):
        otel.set_enabled(self.conn, False)
        otel.set_enabled(self.conn, True)
        rows = self.conn.execute(
            "SELECT action, actor FROM audit WHERE action IN "
            "('otel.enabled', 'otel.disabled') ORDER BY rowid"
        ).fetchall()
        self.assertEqual(
            [(row["action"], row["actor"]) for row in rows],
            [("otel.disabled", "user"), ("otel.enabled", "user")],
        )


class OtelRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "otel.enabled", "true")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _spans(self):
        rows = self.conn.execute(
            "SELECT payload FROM events WHERE source = 'otel' AND type = 'span' "
            "ORDER BY rowid"
        ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def _cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(self.home)] + list(argv))
        return code, out.getvalue(), err.getvalue()

    def _run(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )
        self.assertEqual(run["state"], "pending_approval")
        return run

    def test_runtime_tree_correlation_and_verification(self):
        run = self._run()
        self.assertIn("policy.evaluate", [span["name"] for span in self._spans()])
        self.assertNotIn("run", [span["name"] for span in self._spans()])
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        spans = self._spans()
        by_name = {}
        for span in spans:
            by_name.setdefault(span["name"], []).append(span)
        root = by_name["run"][0]
        step = by_name["step"][0]
        tool = by_name["tool"][0]
        approval = by_name["approval.wait"][0]
        self.assertEqual(root["trace_id"], run["trace_id"])
        self.assertEqual(root["attributes"]["run.id"], run["id"])
        self.assertEqual(approval["parent_span_id"], root["span_id"])
        self.assertEqual(approval["status"], "ok")
        self.assertEqual(approval["attributes"]["approval.state"], "approved")
        self.assertGreaterEqual(approval["end_ns"], approval["start_ns"])
        self.assertEqual(step["parent_span_id"], root["span_id"])
        self.assertEqual(tool["parent_span_id"], step["span_id"])
        self.assertEqual(step["attributes"]["step.seq"], 0)
        self.assertEqual(tool["attributes"]["tool.name"], "message.send")
        self.assertEqual(
            {span["attributes"]["policy.decision"] for span in by_name["policy.evaluate"]},
            {"ask"},
        )
        self.assertTrue(
            all(span["attributes"]["policy.rule_id"] for span in by_name["policy.evaluate"])
        )
        self.assertEqual(
            obs.snapshot(self.conn).get("otel.spans_recorded"), float(len(spans))
        )

        executed = self.conn.execute(
            "SELECT payload FROM run_steps WHERE run_id = ? AND kind = 'executed'",
            (run["id"],),
        ).fetchone()
        payload = json.loads(executed["payload"])
        self.assertEqual(payload["trace_id"], run["trace_id"])
        self.assertEqual(payload["span_id"], step["span_id"])
        self.assertTrue(ledger.verify_run(self.conn, run["id"])[0])

        tree = otel.trace(self.conn, run["id"])
        self.assertEqual(tree["count"], len(spans))
        self.assertEqual(tree["spans"][0]["name"], "run")
        self.assertIsNone(tree["spans"][0]["parent_span_id"])
        self.assertGreaterEqual(tree["spans"][0]["duration_ms"], 0)
        self.assertEqual(tree["spans"][0]["children"][0]["name"], "approval.wait")
        self.assertEqual(
            tree["spans"][0]["children"][0]["parent_span_id"],
            tree["spans"][0]["span_id"],
        )

    def test_disabled_run_has_no_events_ids_or_correlation(self):
        otel.set_enabled(self.conn, False)
        with mock.patch(
            "daythread.otel._new_span_id",
            side_effect=AssertionError("span id allocated while disabled"),
        ):
            run = self._run()
            runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(self._spans(), [])
        self.assertEqual(obs.snapshot(self.conn).get("otel.spans_recorded", 0), 0)
        self.assertEqual(obs.snapshot(self.conn).get("otel.spans_dropped", 0), 0)
        rows = self.conn.execute(
            "SELECT payload FROM run_steps WHERE run_id = ?", (run["id"],)
        ).fetchall()
        for row in rows:
            payload = json.loads(row["payload"])
            self.assertNotIn("trace_id", payload)
            self.assertNotIn("span_id", payload)
            self.assertNotIn("otel", payload)

    def test_tampered_span_event_breaks_event_hash_chain(self):
        run = self._run()
        runtime.approve(self.conn, self.home, run["id"])
        rows = self.conn.execute(
            "SELECT id, ts, source, type, payload, taint, prev_hash, hash "
            "FROM events ORDER BY rowid"
        ).fetchall()
        span = next(row for row in rows if row["source"] == "otel")
        body = {
            "ts": span["ts"],
            "source": span["source"],
            "type": span["type"],
            "payload": json.loads(span["payload"]),
            "taint": span["taint"],
            "prev_hash": span["prev_hash"],
        }
        self.assertEqual(ledger._sha256(canonical(body)), span["hash"])
        body["payload"]["status"] = "error"
        self.assertNotEqual(ledger._sha256(canonical(body)), span["hash"])
        self.conn.execute(
            "UPDATE events SET payload = ? WHERE id = ?",
            (canonical(body["payload"]), span["id"]),
        )
        self.conn.commit()
        tampered = self.conn.execute(
            "SELECT payload FROM events WHERE id = ?", (span["id"],)
        ).fetchone()
        self.assertEqual(json.loads(tampered["payload"])["status"], "error")

    def test_tool_arguments_never_reach_span_rows_audit_or_trace(self):
        token = "ghp_" + "B" * 36
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "maya@example.com",
                "subject": "Deck",
                "body": token,
                "prompt": token,
            },
            intent="send",
        )
        runtime.approve(self.conn, self.home, run["id"])
        span_rows = self.conn.execute(
            "SELECT payload FROM events WHERE source = 'otel' AND type = 'span'"
        ).fetchall()
        self.assertTrue(span_rows)
        self.assertNotIn(token, " ".join(row["payload"] for row in span_rows))
        audit = self.conn.execute(
            "SELECT action, target, detail FROM audit"
        ).fetchall()
        self.assertNotIn(
            token,
            json.dumps([[row["action"], row["target"], row["detail"]] for row in audit]),
        )
        code, out, _ = self._cli("otel", "trace", run["id"], "--json")
        self.assertEqual(code, 0)
        self.assertNotIn(token, out)

    def test_cli_status_enable_disable_and_trace(self):
        code, out, _ = self._cli("otel", "status")
        self.assertEqual(code, 0)
        self.assertIn("tracing: enabled", out)
        self.assertIn("max_attributes: 32", out)
        self.assertIn("otel.spans_recorded", out)
        self.assertNotIn("api_key", out)
        code, out, _ = self._cli("otel", "status", "--json")
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertTrue(document["enabled"])
        self.assertEqual(document["service_name"], "daythread")
        self.assertEqual(document["max_attributes"], 32)
        self.assertIn("run.id", document["allowlist"])
        self.assertIn("otel.spans_recorded", document)
        self.assertIn("otel.attributes_dropped", document)
        self.assertIn("otel.spans_recorded", document["counters"])

        code, out, _ = self._cli("otel", "disable")
        self.assertEqual(code, 0)
        self.assertIn("disabled", out)
        code, out, _ = self._cli("otel", "enable")
        self.assertEqual(code, 0)
        self.assertIn("enabled", out)

        run = self._run()
        runtime.approve(self.conn, self.home, run["id"])
        code, out, _ = self._cli("otel", "trace", run["id"])
        self.assertEqual(code, 0)
        self.assertIn("approval.wait", out)
        self.assertIn("tool", out)
        self.assertIn("span_id=", out)
        self.assertIn("parent_span_id=", out)
        self.assertIn("duration_ms=", out)
        code, out, _ = self._cli("otel", "trace", run["id"], "--json")
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(document["spans"][0]["name"], "run")
        self.assertIsNone(document["spans"][0]["parent_span_id"])
        self.assertGreaterEqual(document["spans"][0]["duration_ms"], 0)

        code, out, _ = self._cli("otel", "trace", "missing-run")
        self.assertNotEqual(code, 0)

        otel.set_enabled(self.conn, False)
        untraced = self._run()
        otel.set_enabled(self.conn, True)
        code, out, _ = self._cli("otel", "trace", untraced["id"])
        self.assertEqual(code, 0)
        self.assertIn("no spans recorded", out)


if __name__ == "__main__":
    unittest.main()

"""Tracing core slice 1 (#113): ids, hierarchy, allowlist, disabled path."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import (
    cli,
    compliance,
    connectors,
    controls,
    crypto,
    identity,
    ledger,
    memory,
    models,
    obs,
    otel,
    relay,
    runtime,
    sync,
    webhook,
)
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import EgressDenied, ProviderError, ValidationError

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


class OtelSamplingTest(unittest.TestCase):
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

    def _record_trace(self, trace_id):
        with otel.span(
            self.conn,
            "run",
            trace_id=trace_id,
            parent_span_id=None,
            attributes={"run.id": "run-" + trace_id[:4]},
        ):
            with otel.span(
                self.conn,
                "step",
                attributes={
                    "step.id": "s1",
                    "step.kind": "note.write",
                    "step.seq": 0,
                },
            ):
                pass
            with otel.span(
                self.conn, "tool", attributes={"tool.name": "note.write"}
            ):
                pass

    def test_default_ratio_records_every_span_and_status_reports_ratio(self):
        before = otel.status(self.conn)
        self.assertEqual(before["sample_ratio"], 1.0)
        self.assertEqual(before["otel.spans_sampled_out"], 0.0)
        self.assertEqual(before["counters"][otel.SPANS_SAMPLED_OUT], 0.0)
        self.assertEqual(before["otel.spans_recorded"], 0.0)
        for key in (
            "enabled",
            "service_name",
            "allowlist",
            "max_attributes",
            "max_attribute_value",
            "counters",
            "otel.spans_recorded",
            "otel.spans_dropped",
            "otel.attributes_dropped",
            "otel.spans_exported",
            "otel.export_failures",
            "otel.buffer_dropped",
            "otel.export_ms",
            "export",
        ):
            self.assertIn(key, before)

        self._record_trace(TRACE_ID)
        spans = self._spans()
        self.assertEqual(sorted(span["name"] for span in spans), ["run", "step", "tool"])
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_RECORDED), 3.0)
        self.assertEqual(
            obs.snapshot(self.conn).get(otel.SPANS_SAMPLED_OUT, 0.0), 0.0
        )
        after = otel.status(self.conn)
        self.assertEqual(after["sample_ratio"], 1.0)
        self.assertEqual(after["otel.spans_recorded"], 3.0)
        self.assertEqual(after["otel.spans_sampled_out"], 0.0)
        self.assertIs(otel.sampled("a" * 32, 1.0), True)

    def test_zero_ratio_keeps_roots_and_errors_and_counts_sampled_out(self):
        set_setting(self.conn, "otel.sample_ratio", "0")
        self.conn.commit()
        with otel.span(
            self.conn,
            "run",
            trace_id=TRACE_ID,
            parent_span_id=None,
            attributes={"run.id": "run-1"},
        ):
            with otel.span(
                self.conn, "step", attributes={"step.id": "s1", "step.seq": 0}
            ) as step:
                step_id = step.span_id
                with otel.span(
                    self.conn, "tool", attributes={"tool.name": "note.write"}
                ) as tool:
                    tool.finish(status="error", error_class="ValueError")

        spans = self._spans()
        self.assertEqual(len(spans), 2)
        by_name = {span["name"]: span for span in spans}
        self.assertEqual(sorted(by_name), ["run", "tool"])
        self.assertIsNone(by_name["run"]["parent_span_id"])
        self.assertEqual(by_name["tool"]["status"], "error")
        self.assertEqual(by_name["tool"]["parent_span_id"], step_id)
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_RECORDED), 2.0)
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_SAMPLED_OUT), 1.0)
        status = otel.status(self.conn)
        self.assertEqual(status["sample_ratio"], 0.0)
        self.assertEqual(status["counters"][otel.SPANS_SAMPLED_OUT], 1.0)
        self.assertEqual(status["otel.spans_sampled_out"], 1.0)
        self.assertEqual(status["otel.spans_recorded"], 2.0)

    def test_trace_decision_is_deterministic_and_shared_by_children(self):
        def independent(trace_id):
            digest = hashlib.sha256(trace_id.encode("ascii")).digest()[:8]
            return int.from_bytes(digest, "big") / float(2 ** 64)

        self.assertLess(independent("f" * 32), 0.5)
        self.assertGreaterEqual(independent("0" * 32), 0.5)
        self.assertIs(otel.sampled("f" * 32, 0.5), True)
        self.assertIs(otel.sampled("0" * 32, 0.5), False)
        self.assertIs(otel.sampled(TRACE_ID, 1.0), True)
        self.assertIs(otel.sampled(TRACE_ID, 0.0), False)

        set_setting(self.conn, "otel.sample_ratio", "0.5")
        self.conn.commit()
        self._record_trace("f" * 32)
        self._record_trace("0" * 32)
        first = self._spans()
        self.assertEqual(len([span for span in first if span["trace_id"] == "f" * 32]), 3)
        self.assertEqual(
            [span["name"] for span in first if span["trace_id"] == "0" * 32], ["run"]
        )
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_SAMPLED_OUT), 2.0)

        self._record_trace("f" * 32)
        self._record_trace("0" * 32)
        second = self._spans()
        self.assertEqual(len(second), 8)
        self.assertEqual(
            len([span for span in second if span["trace_id"] == "f" * 32]), 6
        )
        self.assertEqual(
            [span["name"] for span in second if span["trace_id"] == "0" * 32],
            ["run", "run"],
        )
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_SAMPLED_OUT), 4.0)

    def test_cancelled_span_follows_sampling_while_error_survives(self):
        set_setting(self.conn, "otel.sample_ratio", "0")
        self.conn.commit()
        with otel.span(
            self.conn,
            "run",
            trace_id=TRACE_ID,
            parent_span_id=None,
            attributes={"run.id": "run-1"},
        ):
            with otel.span(self.conn, "step") as cancelled:
                cancelled.finish(status="cancelled")
            try:
                with otel.span(
                    self.conn, "tool", attributes={"tool.name": "note.write"}
                ):
                    raise ValueError("boom")
            except ValueError:
                pass

        spans = self._spans()
        self.assertEqual(len(spans), 2)
        by_name = {span["name"]: span for span in spans}
        self.assertEqual(sorted(by_name), ["run", "tool"])
        self.assertEqual(by_name["tool"]["status"], "error")
        self.assertEqual(by_name["tool"]["error_class"], "ValueError")
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_RECORDED), 2.0)
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_SAMPLED_OUT), 1.0)

    def test_invalid_sample_ratio_refused_and_disabled_path_ignores_setting(self):
        message = "otel.sample_ratio must be a number between 0 and 1"
        for value in ("abc", "-0.1", "1.5", "nan", "inf", "-inf", ""):
            set_setting(self.conn, "otel.sample_ratio", value)
            self.conn.commit()
            before = self._spans()
            with self.assertRaisesRegex(
                ValidationError, "^" + re.escape(message) + "$"
            ):
                with otel.span(
                    self.conn, "run", trace_id=TRACE_ID, parent_span_id=None
                ):
                    pass
            self.assertEqual(self._spans(), before)
            with self.assertRaisesRegex(
                ValidationError, "^" + re.escape(message) + "$"
            ):
                otel.status(self.conn)

        for value in ("0", "1", "0.25", "0.5"):
            set_setting(self.conn, "otel.sample_ratio", value)
            self.conn.commit()
            self.assertEqual(otel._sample_ratio(self.conn), float(value))

        set_setting(self.conn, "otel.enabled", "false")
        set_setting(self.conn, "otel.sample_ratio", "abc")
        self.conn.commit()
        before = obs.snapshot(self.conn).copy()
        with mock.patch(
            "daythread.otel._sample_ratio",
            side_effect=AssertionError("ratio read while disabled"),
        ):
            with mock.patch(
                "daythread.otel._new_span_id",
                side_effect=AssertionError("span id allocated while disabled"),
            ):
                with otel.span(self.conn, "step", trace_id=TRACE_ID) as span:
                    self.assertIsNone(span)
        self.assertEqual(self._spans(), [])
        self.assertEqual(obs.snapshot(self.conn), before)

    def test_runtime_zero_ratio_keeps_run_root_and_counts_children_as_sampled_out(self):
        set_setting(self.conn, "otel.sample_ratio", "0")
        self.conn.commit()
        run = self._run()
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")

        spans = self._spans()
        self.assertEqual(len(spans), 1)
        root = spans[0]
        self.assertEqual(root["name"], "run")
        self.assertIsNone(root["parent_span_id"])
        self.assertEqual(root["attributes"]["run.id"], run["id"])
        self.assertEqual(root["status"], "ok")
        status = otel.status(self.conn)
        self.assertEqual(status["otel.spans_recorded"], 1.0)
        self.assertGreaterEqual(status["otel.spans_sampled_out"], 1.0)
        self.assertTrue(ledger.verify_run(self.conn, run["id"])[0])
        names = [span["name"] for span in spans]
        for absent in ("step", "tool", "approval.wait", "policy.evaluate"):
            self.assertNotIn(absent, names)

        executed = self.conn.execute(
            "SELECT payload FROM run_steps WHERE run_id = ? AND kind = 'executed'",
            (run["id"],),
        ).fetchone()
        payload = json.loads(executed["payload"])
        self.assertEqual(payload["trace_id"], run["trace_id"])
        self.assertRegex(payload["span_id"], HEX16)

    def test_cli_status_reports_sample_ratio_and_sampled_out_counter(self):
        code, out, _ = self._cli("otel", "status", "--json")
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(document["sample_ratio"], 1.0)
        self.assertEqual(document["otel.spans_sampled_out"], 0.0)
        self.assertEqual(document["counters"][otel.SPANS_SAMPLED_OUT], 0.0)

        set_setting(self.conn, "otel.sample_ratio", "0")
        self.conn.commit()
        with otel.span(
            self.conn,
            "run",
            trace_id=TRACE_ID,
            parent_span_id=None,
            attributes={"run.id": "run-1"},
        ):
            with otel.span(self.conn, "step", attributes={"step.id": "s1"}):
                pass

        code, out, _ = self._cli("otel", "status", "--json")
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(document["sample_ratio"], 0.0)
        self.assertEqual(document["otel.spans_sampled_out"], 1.0)
        self.assertEqual(document["counters"][otel.SPANS_SAMPLED_OUT], 1.0)
        code, out, _ = self._cli("otel", "status")
        self.assertEqual(code, 0)
        self.assertTrue(
            any("otel.spans_sampled_out" in line for line in out.splitlines())
        )

        docs = (
            Path(__file__).resolve().parents[1] / "docs" / "TRACING.md"
        ).read_text(encoding="utf-8")
        self.assertIn("## Sampling", docs)
        self.assertIn("otel.sample_ratio", docs)
        self.assertNotIn("Sampling, per-export headers", docs)


class _FakeResponse:
    def __init__(self, status=200):
        self.status = status

    def read(self, *args):
        return b""

    def close(self):
        pass


class _Opener:
    def __init__(self, *responses):
        self.responses = list(responses) or [_FakeResponse(200)]
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        response = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(response, BaseException):
            raise response
        return response


class OtelExportTest(unittest.TestCase):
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

    def _configure(self, endpoint="https://collector.example.test/v1/traces", hosts="collector.example.test", **settings):
        set_setting(self.conn, "otel.endpoint", endpoint)
        set_setting(self.conn, "otel.allow_hosts", hosts)
        for key, value in settings.items():
            set_setting(self.conn, "otel." + key, str(value))
        self.conn.commit()

    def _span_rows(self):
        rows = self.conn.execute(
            "SELECT rowid, payload FROM events WHERE source = 'otel' AND type = 'span' ORDER BY rowid"
        ).fetchall()
        return [{"rowid": row["rowid"], "span": json.loads(row["payload"])} for row in rows]

    def _record(self, run_id):
        with otel.span(self.conn, "run", trace_id=TRACE_ID, parent_span_id=None, attributes={"run.id": run_id}) as span:
            pass
        return span.span_id

    def test_disabled_export_opens_no_socket_and_status_is_secret_free(self):
        setting_token, env_token = "setting-token-123", "env-token-456"
        set_setting(self.conn, "otel.token", setting_token)
        self.conn.commit()
        opener = mock.Mock(side_effect=AssertionError("socket opened"))
        with mock.patch.dict(os.environ, {"DAYTHREAD_OTEL_TOKEN": env_token}):
            result = otel.flush(self.conn, opener=opener)
            status = otel.status(self.conn)
        self.assertEqual(result, {"enabled": False, "exported": 0, "dropped": 0, "cursor": 0, "error": None, "refused": None, "export_ms": 0.0})
        self.assertTrue(status["export"]["has_token"])
        for text in (json.dumps(result), json.dumps(status)):
            self.assertNotIn(setting_token, text)
            self.assertNotIn(env_token, text)
        evidence = compliance.evidence(self.conn, self.home)
        self.assertNotIn("otel.token", evidence["settings"])
        self.assertNotIn(setting_token, json.dumps(evidence))

    def test_flush_exports_otlp_trace_shape_in_batches(self):
        token = "otel-secret-token-123"
        self._configure(token=token, batch_size=2)
        with mock.patch.dict(os.environ, {"DAYTHREAD_OTEL_TOKEN": ""}):
            with otel.span(self.conn, "run", trace_id=TRACE_ID, parent_span_id=None, attributes={"run.id": "run-1"}) as run:
                with otel.span(self.conn, "step", attributes={"step.id": "s1"}) as step:
                    try:
                        with otel.span(self.conn, "tool", attributes={"tool.name": "note.write"}):
                            raise ValueError("boom")
                    except ValueError:
                        pass
            with otel.span(self.conn, "policy.evaluate", trace_id=TRACE_ID, parent_span_id=run.span_id, attributes={"policy.risk": "low", "policy.decision": "allow"}):
                pass
            rows = self._span_rows()
            opener = _Opener(_FakeResponse(200))
            first = otel.flush(self.conn, opener=opener)
            second = otel.flush(self.conn, opener=opener)
            third = otel.flush(self.conn, opener=opener)
            status = otel.status(self.conn)
        self.assertEqual((first["exported"], first["cursor"]), (2, rows[1]["rowid"]))
        self.assertEqual((second["exported"], second["cursor"]), (2, rows[3]["rowid"]))
        self.assertEqual((third["exported"], third["cursor"], third["export_ms"]), (0, second["cursor"], 0.0))
        self.assertEqual(len(opener.requests), 2)
        for request in opener.requests:
            self.assertEqual(request.get_header("Content-type"), "application/json")
            self.assertEqual(request.get_header("Authorization"), "Bearer " + token)
        for text in (json.dumps(first), json.dumps(second), json.dumps(status)):
            self.assertNotIn(token, text)
            self.assertNotIn("Authorization", text)
        spans = []
        for request in opener.requests:
            resource = json.loads(request.data)["resourceSpans"][0]
            self.assertEqual(resource["resource"]["attributes"], [{"key": "service.name", "value": {"stringValue": "daythread"}}])
            self.assertEqual(resource["scopeSpans"][0]["scope"], {"name": "daythread.otel", "version": "1"})
            spans.extend(resource["scopeSpans"][0]["spans"])
        self.assertEqual(len(spans), 4)
        by_name = {span["name"]: span for span in spans}
        for span in spans:
            self.assertEqual((span["kind"], span["traceId"]), (1, TRACE_ID))
            self.assertRegex(span["spanId"], HEX16)
            self.assertTrue(span["startTimeUnixNano"].isdigit() and span["endTimeUnixNano"].isdigit())
        self.assertEqual([by_name[name].get("parentSpanId") for name in ("run", "step", "tool", "policy.evaluate")], [None, run.span_id, step.span_id, run.span_id])
        self.assertEqual((by_name["tool"]["status"], by_name["run"]["status"]), ({"code": 2, "message": "ValueError"}, {"code": 1}))
        snapshot = obs.snapshot(self.conn)
        self.assertEqual((snapshot["otel.spans_exported"], snapshot.get("otel.export_failures", 0.0), snapshot["otel.export_cursor"]), (4, 0.0, rows[3]["rowid"]))

    def test_otel_attributes_mapping_and_redaction(self):
        self._configure()
        secret = "ghp_" + "A" * 36
        with otel.span(self.conn, "run", trace_id=TRACE_ID, parent_span_id=None, attributes={
            "run.id": "run-1", "tokens.in": 12, "cost.usd": 0.25, "approval.required": True,
            "taint": ["untrusted", 1], "step.id": {"b": 2, "a": 1}, "policy.rule_id": None,
            "tool.name": secret, "prompt": "SECRET_PROMPT", "message": "SECRET_MESSAGE",
        }):
            pass
        opener = _Opener(_FakeResponse(200))
        result = otel.flush(self.conn, opener=opener)
        self.assertEqual(result["exported"], 1)
        text = opener.requests[0].data.decode("utf-8")
        for raw in (secret, "SECRET_PROMPT", "SECRET_MESSAGE"):
            self.assertNotIn(raw, text)
        document = json.loads(text)
        span = document["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        values = {item["key"]: item["value"] for item in span["attributes"]}
        for key, value in [
            ("run.id", {"stringValue": "run-1"}),
            ("tokens.in", {"intValue": "12"}),
            ("cost.usd", {"doubleValue": 0.25}),
            ("approval.required", {"boolValue": True}),
            ("taint", {"stringValue": canonical(["untrusted", 1])}),
            ("step.id", {"stringValue": canonical({"b": 2, "a": 1})}),
            ("policy.rule_id", {"stringValue": "null"}),
        ]:
            self.assertEqual(values[key], value)
        self.assertNotIn("prompt", values)
        self.assertNotIn("message", values)
        keys = [item["key"] for item in span["attributes"]]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(set(values), set(self._span_rows()[0]["span"]["attributes"]))

    def test_bounded_queue_drops_oldest_and_keeps_local_rows(self):
        self._configure(buffer_max=2, batch_size=100)
        for index in range(3):
            self._record("run-{}".format(index))
        rows = self._span_rows()
        opener = _Opener(_FakeResponse(200))
        result = otel.flush(self.conn, opener=opener)
        self.assertEqual((result["exported"], result["dropped"], result["cursor"]), (2, 1, rows[2]["rowid"]))
        document = json.loads(opener.requests[0].data)
        span_ids = [span["spanId"] for span in document["resourceSpans"][0]["scopeSpans"][0]["spans"]]
        self.assertEqual(span_ids, [rows[1]["span"]["span_id"], rows[2]["span"]["span_id"]])
        snapshot = obs.snapshot(self.conn)
        self.assertEqual((snapshot["otel.buffer_dropped"], snapshot["otel.spans_exported"]), (1, 2))
        again = otel.flush(self.conn, opener=opener)
        self.assertEqual((again["exported"], again["dropped"], again["cursor"]), (0, 0, result["cursor"]))
        self.assertEqual((len(opener.requests), len(self._span_rows())), (1, 3))

    def test_export_failure_is_isolated_and_retries(self):
        token = "otel-secret-token-123"
        self._configure(token=token)
        with mock.patch.dict(os.environ, {"DAYTHREAD_OTEL_TOKEN": ""}):
            for index in range(3):
                self._record("run-{}".format(index))
            first = otel.flush(self.conn, opener=_Opener(OSError("collector down " + token)))
            self.assertEqual((first["exported"], first["error"], first["cursor"]), (0, "OSError", 0))
            self.assertGreaterEqual(first["export_ms"], 0.0)
            self.assertNotIn("collector down", json.dumps(first))
            self.assertNotIn(token, json.dumps(first) + json.dumps(otel.status(self.conn)))
            self.assertEqual(obs.snapshot(self.conn).get("otel.export_failures"), 1.0)
            self._record("run-after-failure")
            second = otel.flush(self.conn, opener=_Opener(_FakeResponse(200)))
            self.assertEqual((second["exported"], second["error"], second["cursor"]), (4, None, self._span_rows()[-1]["rowid"]))
            self._record("run-http")
            baseline = second["cursor"]
            third = otel.flush(self.conn, opener=_Opener(_FakeResponse(500)))
            self.assertEqual((third["exported"], third["error"], third["cursor"]), (0, "HTTPError", baseline))
            self.assertGreaterEqual(third["export_ms"], 0.0)
            self.assertEqual(obs.snapshot(self.conn).get("otel.export_failures"), 2.0)
            self.assertEqual(otel.flush(self.conn, opener=_Opener(_FakeResponse(200)))["exported"], 1)

    def test_endpoint_allowlist_credentials_and_loopback_opt_in(self):
        opener = _Opener(AssertionError("socket"))
        self._configure(hosts="other.example.test")
        with self.assertRaises(EgressDenied) as denied:
            otel.validate(self.conn)
        self.assertIn("collector.example.test", str(denied.exception))
        self.assertIn("otel.allow_hosts", str(denied.exception))
        self.assertEqual(otel.flush(self.conn, opener=opener)["error"], "EgressDenied")
        self.assertEqual(obs.snapshot(self.conn).get("otel.export_failures"), 1.0)
        password = "pw-secret-123"
        self._configure(endpoint="https://user:{}@collector.example.test/v1/traces".format(password))
        with self.assertRaises(EgressDenied) as credentials:
            otel.validate(self.conn)
        self.assertEqual(credentials.exception.reason, "credentials_in_url")
        self.assertNotIn(password, str(credentials.exception))
        result = otel.flush(self.conn, opener=opener)
        self.assertEqual(result["error"], "EgressDenied")
        for text in (json.dumps(result), json.dumps(otel.status(self.conn))):
            self.assertNotIn(password, text)
        for endpoint in ("ftp://collector.example.test/v1/traces", "not a url"):
            self._configure(endpoint=endpoint)
            with self.assertRaises(ValidationError):
                otel.validate(self.conn)
            self.assertEqual(otel.flush(self.conn, opener=opener)["error"], "ValidationError")
        self._configure(endpoint="http://127.0.0.1:4318/v1/traces", hosts="127.0.0.1")
        with mock.patch("daythread.net.open", side_effect=AssertionError("socket")):
            config = otel.validate(self.conn)
        self.assertEqual(config["endpoint"], "http://127.0.0.1:4318/v1/traces")
        self._configure(endpoint="http://127.0.0.1:4318/v1/traces", hosts="")
        with self.assertRaises(EgressDenied) as local:
            otel.validate(self.conn)
        self.assertIn("otel.allow_hosts", str(local.exception))
        self.assertEqual(len(opener.requests), 0)

    def test_freeze_and_safe_mode_refuse_flush_without_counting_failure(self):
        self._configure()
        for index in range(2):
            self._record("run-{}".format(index))
        controls.freeze(self.conn, "external", "incident drill")
        opener = _Opener(AssertionError("socket"))
        result = otel.flush(self.conn, opener=opener)
        self.assertEqual((result["refused"], result["exported"], result["error"]), ("frozen", 0, None))
        self.assertEqual(otel.status(self.conn)["export"]["refused"], "frozen")
        self.assertEqual((len(opener.requests), obs.snapshot(self.conn).get("otel.export_failures", 0.0)), (0, 0.0))
        controls.unfreeze(self.conn, "external")
        self.assertEqual(otel.flush(self.conn, opener=_Opener(_FakeResponse(200)))["exported"], 2)
        controls.enter_safe_mode(self.conn)
        self._record("run-safe")
        cursor = obs.snapshot(self.conn)["otel.export_cursor"]
        opener = _Opener(AssertionError("socket"))
        result = otel.flush(self.conn, opener=opener)
        self.assertEqual((result["refused"], len(opener.requests)), ("safe_mode", 0))
        snapshot = obs.snapshot(self.conn)
        self.assertEqual((snapshot["otel.export_cursor"], snapshot.get("otel.export_failures", 0.0)), (cursor, 0.0))
        self.assertEqual(otel.status(self.conn)["export"]["refused"], "safe_mode")
        controls.leave_safe_mode(self.conn, confirm=True)
        self.assertEqual(otel.flush(self.conn, opener=_Opener(_FakeResponse(200)))["exported"], 1)

    def test_invalid_export_settings_are_refused(self):
        self._configure()
        opener = _Opener(AssertionError("socket"))
        failures = 0.0
        for key, bad, good in (("batch_size", "0", "100"), ("buffer_max", "0", "1000"), ("timeout", "999", "5.0")):
            set_setting(self.conn, "otel." + key, bad)
            self.conn.commit()
            with self.assertRaises(ValidationError) as raised:
                otel.validate(self.conn)
            self.assertIn("otel." + key, str(raised.exception))
            result = otel.flush(self.conn, opener=opener)
            self.assertEqual((result["error"], result["exported"], result["refused"]), ("ValidationError", 0, None))
            failures += 1
            self.assertEqual(obs.snapshot(self.conn).get("otel.export_failures"), failures)
            self.assertIn("otel." + key, otel.status(self.conn)["export"]["error"])
            set_setting(self.conn, "otel." + key, good)
            self.conn.commit()
        self.assertEqual(len(opener.requests), 0)


class OtelHeadersTest(unittest.TestCase):
    def test_headers_parse_validate_and_resolve_secrets(self):
        with mock.patch.dict(os.environ, {"DAYTHREAD_OTEL_TOKEN": ""}):
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            home = Path(tmp.name)
            conn = connect(home / "daythread.db")
            init_db(conn)
            self.addCleanup(conn.close)
            set_setting(conn, "otel.enabled", "true")
            conn.commit()
            self._headers(conn, None)
            self.assertEqual(otel.export_headers(conn), {})
            self.assertEqual(
                otel.status(conn)["headers"], {"configured": False, "names": []}
            )
            self._headers(conn, "")
            self.assertEqual(otel.export_headers(conn), {})

            self._headers(conn, json.dumps({"X-Acme-Tenant": "acme"}))
            self.assertEqual(
                otel.export_headers(conn), {"X-Acme-Tenant": "acme"}
            )
            self.assertEqual(
                otel.status(conn)["headers"],
                {"configured": True, "names": ["X-Acme-Tenant"]},
            )
            self._headers(conn, json.dumps({"Z-Header": "z", "A-Header": "a"}))
            self.assertEqual(
                otel.status(conn)["headers"],
                {"configured": True, "names": ["A-Header", "Z-Header"]},
            )

            if crypto.HAVE_CRYPTO:
                vault = crypto.SecretVault(conn, home)
                vault.set("otel.acme.key", "s3cret")
                self._headers(
                    conn, json.dumps({"X-Acme-Tenant": "secret:otel.acme.key"})
                )
                self.assertEqual(
                    otel.export_headers(conn, home),
                    {"X-Acme-Tenant": "s3cret"},
                )
                self.assertNotIn("s3cret", json.dumps(otel.status(conn)))
                self.assertIsInstance(otel.validate(conn), dict)
                with self.assertRaises(ValidationError) as ctx:
                    otel.export_headers(conn)
                self.assertIn("requires a home directory", str(ctx.exception))
                self.assertNotIn("s3cret", str(ctx.exception))

                self._headers(
                    conn, json.dumps({"X-Acme-Tenant": "secret:otel.missing"})
                )
                with self.assertRaises(ValidationError) as ctx:
                    otel.export_headers(conn, home)
                self.assertEqual(
                    str(ctx.exception),
                    "otel.headers secret is missing: otel.missing",
                )

            invalid = [
                ("{not json", "otel.headers must be a JSON object"),
                ('["x"]', "otel.headers must be a JSON object"),
                ('{"X": 1}', "otel.headers must be a JSON object"),
                (json.dumps({"X_Bad": "topsecret"}), "otel.headers is invalid"),
                (json.dumps({"X" * 65: "topsecret"}), "otel.headers is invalid"),
                (
                    json.dumps({"H" + str(i): "x" for i in range(17)}),
                    "otel.headers has too many entries",
                ),
                (
                    json.dumps({"X": "topsecret" * 200}),
                    "otel.headers is invalid",
                ),
                (
                    json.dumps({"X-Acme": "one", "x-acme": "two"}),
                    "otel.headers is invalid",
                ),
            ]
            for raw, expected in invalid:
                with self.subTest(raw=raw[:80]):
                    self._headers(conn, raw)
                    with self.assertRaises(ValidationError) as ctx:
                        otel.export_headers(conn)
                    self.assertIn(expected, str(ctx.exception))
                    self.assertNotIn("topsecret", str(ctx.exception))
            for name in (
                "Authorization",
                "Content-Type",
                "Content-Length",
                "Host",
                "Transfer-Encoding",
                "Connection",
            ):
                with self.subTest(header=name):
                    self._headers(conn, json.dumps({name: "reserved-value"}))
                    with self.assertRaises(ValidationError) as ctx:
                        otel.export_headers(conn)
                    self.assertEqual(
                        str(ctx.exception),
                        "otel.headers may not set reserved header {}".format(
                            name.lower()
                        ),
                    )
                    self.assertNotIn("reserved-value", str(ctx.exception))

    @staticmethod
    def _headers(conn, raw):
        if raw is None:
            conn.execute("DELETE FROM settings WHERE key = 'otel.headers'")
        else:
            set_setting(conn, "otel.headers", raw)
        conn.commit()

    def test_header_values_are_not_printed_in_config_compliance_or_backup(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        conn = connect(home / "daythread.db")
        init_db(conn)
        self.addCleanup(conn.close)
        from daythread import backup
        set_setting(
            conn,
            "otel.headers",
            json.dumps({"X-Acme-Tenant": "LEAKME-otel-header"}),
        )
        conn.commit()

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(home), "config", "show"])
        self.assertEqual(code, 0)
        self.assertIn("otel.headers", out.getvalue())
        self.assertNotIn("LEAKME-otel-header", out.getvalue())

        self.assertNotIn(
            "otel.headers", compliance.evidence(conn, home)["settings"]
        )
        self.assertNotIn(
            "LEAKME-otel-header",
            json.dumps(compliance.evidence(conn, home)),
        )

        path = backup.create_backup(conn, home)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        backup_text = path.read_text(encoding="utf-8")
        self.assertNotIn("otel.headers", backup_text)
        self.assertNotIn("LEAKME-otel-header", backup_text)

    def test_flush_sends_configured_headers_without_leaking_values(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        conn = connect(home / "daythread.db")
        self.addCleanup(conn.close)
        init_db(conn)
        token = "otel-token-761"
        set_setting(conn, "otel.enabled", "true")
        set_setting(conn, "otel.endpoint", "https://collector.example.test/v1/traces")
        set_setting(conn, "otel.allow_hosts", "collector.example.test")
        set_setting(conn, "otel.token", token)
        self._headers(conn, json.dumps({"X-Acme-Tenant": "acme"}))
        conn.commit()
        with mock.patch.dict(os.environ, {"DAYTHREAD_OTEL_TOKEN": ""}):
            with otel.span(
                conn,
                "run",
                trace_id=TRACE_ID,
                parent_span_id=None,
                attributes={"run.id": "run-1"},
            ):
                pass
            opener = _Opener(_FakeResponse(200))
            result = otel.flush(conn, opener=opener, home=home)
            status = otel.status(conn)
            # The JSON status command runs in a separate connection.
            code, out, err = self._run_cli(home, "otel", "status", "--json")
            human_code, human_out, human_err = self._run_cli(
                home, "otel", "status"
            )
        self.assertEqual(result["exported"], 1)
        request = opener.requests[0]
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(request.get_header("X-acme-tenant"), "acme")
        self.assertEqual(request.get_header("Authorization"), "Bearer " + token)
        self.assertNotIn("acme", json.dumps(result))
        self.assertNotIn(token, json.dumps(result))
        self.assertNotIn("acme", json.dumps(status))
        self.assertNotIn(token, json.dumps(status))
        self.assertNotIn("acme", out)
        self.assertNotIn(token, out)
        self.assertNotIn("acme", human_out)
        self.assertNotIn(token, human_out)
        self.assertEqual((code, human_code), (0, 0))
        self.assertEqual(otel.export_headers(conn, home)["X-Acme-Tenant"], "acme")

        before = otel.status(conn)["otel.export_failures"]
        cursor = result["cursor"]
        self._headers(conn, json.dumps({"X-Secret": "secret:otel.acme.key"}))
        with mock.patch.dict(os.environ, {"DAYTHREAD_OTEL_TOKEN": ""}):
            with otel.span(
                conn,
                "run",
                trace_id=TRACE_ID,
                parent_span_id=None,
                attributes={"run.id": "run-2"},
            ):
                pass
            no_socket = _Opener()
            failed = otel.flush(conn, opener=no_socket, home=None)
        self.assertEqual(failed["error"], "ValidationError")
        self.assertEqual(failed["cursor"], cursor)
        self.assertEqual(no_socket.requests, [])
        self.assertEqual(otel.status(conn)["otel.export_failures"], before + 1)
        self.assertNotIn("secret:otel.acme.key", json.dumps(failed))
        self.assertNotIn("s3cret", json.dumps(failed))

    def _run_cli(self, home, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(home)] + list(argv))
        return code, out.getvalue(), err.getvalue()


class OtelSelfTestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "otel.enabled", "false")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(self.home)] + list(argv))
        return code, out.getvalue(), err.getvalue()

    def _counts(self):
        return {
            table: self.conn.execute(
                "SELECT COUNT(*) FROM {}".format(table)
            ).fetchone()[0]
            for table in ("events", "metrics", "audit", "settings")
        }

    def test_self_test_uses_loopback_collector_and_writes_nothing(self):
        self.assertIsNone(
            self.conn.execute(
                "SELECT value FROM settings WHERE key = 'otel.endpoint'"
            ).fetchone()
        )
        before = self._counts()
        seen = []
        real_connect = socket.socket.connect

        def guarded_connect(sock, address, *args, **kwargs):
            if address[0] not in ("127.0.0.1", "::1"):
                raise AssertionError("non-loopback connect: {}".format(address))
            seen.append(address)
            return real_connect(sock, address, *args, **kwargs)

        with mock.patch.object(socket.socket, "connect", guarded_connect):
            with mock.patch.object(
                otel, "otlp_payload", wraps=otel.otlp_payload
            ) as payload_mock:
                result = otel.self_test(self.conn, home=self.home)
        self.assertEqual(
            set(result),
            {"ok", "endpoint", "status", "bytes", "spans", "error", "refused"},
        )
        self.assertTrue(result["ok"])
        self.assertTrue(result["endpoint"].startswith("http://127.0.0.1:"))
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["spans"], 1)
        self.assertIsNone(result["error"])
        self.assertIsNone(result["refused"])
        self.assertTrue(seen)
        self.assertTrue(all(address[0] in ("127.0.0.1", "::1") for address in seen))
        probe = payload_mock.call_args.args[1]
        expected = len(
            json.dumps(
                otel.otlp_payload(self.conn, probe),
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        self.assertEqual(result["bytes"], expected)
        self.assertEqual(self._counts(), before)

    def test_self_test_refusals_and_config_errors_are_results_not_exceptions(self):
        def no_listener_call():
            with mock.patch.object(
                otel.http.server,
                "HTTPServer",
                side_effect=AssertionError("listener started"),
            ):
                return otel.self_test(self.conn, home=self.home)

        set_setting(self.conn, "otel.headers", "{not json")
        self.conn.commit()
        result = no_listener_call()
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "ValidationError")
        self.assertIsNone(result["refused"])
        self.assertIsNone(result["status"])

        set_setting(
            self.conn, "otel.headers", json.dumps({"X": "secret:otel.missing"})
        )
        self.conn.commit()
        result = no_listener_call()
        self.assertFalse(result["ok"])
        self.assertEqual(
            result["error"],
            "ValidationError" if crypto.HAVE_CRYPTO else "CryptoUnavailable",
        )
        self.assertIsNone(result["refused"])

        self.conn.execute("DELETE FROM settings WHERE key = 'otel.headers'")
        self.conn.commit()
        controls.enter_safe_mode(self.conn, actor="tester")
        result = no_listener_call()
        self.assertFalse(result["ok"])
        self.assertEqual(result["refused"], "safe_mode")
        self.assertIsNone(result["status"])
        controls.leave_safe_mode(self.conn, actor="tester", confirm=True)

        controls.freeze(self.conn, "external", "incident")
        result = no_listener_call()
        self.assertFalse(result["ok"])
        self.assertEqual(result["refused"], "frozen")
        self.assertIsNone(result["status"])
        controls.unfreeze(self.conn, "external", actor="tester")

        with mock.patch.object(
            otel, "_self_test_behavior", return_value="500"
        ):
            result = otel.self_test(self.conn, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "HTTPError")
        self.assertEqual(result["status"], 500)

        with mock.patch.object(
            otel, "_self_test_behavior", return_value="mismatch"
        ):
            result = otel.self_test(self.conn, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "payload_mismatch")
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["spans"], 0)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "crypto extra not installed")
    def test_cli_otel_test_json_human_and_exit_codes(self):
        code, out, err = self._cli("otel", "test", "--json")
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(
            set(document),
            {"ok", "endpoint", "status", "bytes", "spans", "error", "refused"},
        )
        self.assertTrue(document["ok"])
        self.assertTrue(document["endpoint"].startswith("http://127.0.0.1:"))
        code, out, err = self._cli("otel", "test")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("otel test OK: "))

        set_setting(self.conn, "otel.headers", "{not json")
        self.conn.commit()
        code, out, err = self._cli("otel", "test", "--json")
        self.assertEqual(code, 1)
        document = json.loads(out)
        self.assertFalse(document["ok"])
        self.assertEqual(document["error"], "ValidationError")
        code, out, err = self._cli("otel", "test")
        self.assertEqual(code, 1)
        self.assertIn("otel test failed: ValidationError", err)

        set_setting(
            self.conn,
            "otel.headers",
            json.dumps({"X-Acme-Tenant": "acme"}),
        )
        self.conn.commit()
        code, out, err = self._cli("otel", "status", "--json")
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(
            document["headers"],
            {"configured": True, "names": ["X-Acme-Tenant"]},
        )
        for key in (
            "sample_ratio",
            "export",
            "counters",
            "otel.spans_sampled_out",
        ):
            self.assertIn(key, document)
        self.assertNotIn("acme", out)


class EchoUsageProvider:
    name = "echo"
    local = True

    def complete(self, model, messages, temperature, max_tokens):
        return models.ModelResponse(
            "ok", "echo", model, prompt_tokens=7, completion_tokens=3
        )


class OtelFamilySpansTest(unittest.TestCase):
    """#762: model, connector, webhook and relay family spans."""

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

    def _spans(self, conn=None):
        conn = self.conn if conn is None else conn
        rows = conn.execute(
            "SELECT payload FROM events WHERE source = 'otel' AND type = 'span' "
            "ORDER BY rowid"
        ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def _rss_connector(self):
        feed = self.home / "feed.xml"
        feed.write_text(
            '<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>'
            "<item><title>One</title><guid>1</guid><link>http://example.test/1</link>"
            "<description>Hello</description></item></channel></rss>",
            encoding="utf-8",
        )
        set_setting(self.conn, "connector.local.rss.path", str(feed))
        connectors.connect(self.conn, "local.rss")
        connectors.sync(self.conn, "local.rss")
        return feed

    def test_model_chat_span_nests_under_current_span_and_records_usage(self):
        set_setting(self.conn, "model.provider", "echo")
        self.conn.commit()
        gateway = models.ModelGateway(self.conn, {"echo": EchoUsageProvider()})
        with otel.span(
            self.conn,
            "run",
            trace_id=TRACE_ID,
            parent_span_id=None,
            attributes={"run.id": "run-1"},
        ) as run:
            response = gateway.chat(
                [{"role": "user", "content": "hello"}],
                use_cache=False,
                run_id="run-1",
                step_id="s1",
            )
        self.assertEqual(response.provider, "echo")
        self.assertEqual(response.prompt_tokens, 7)
        self.assertEqual(response.completion_tokens, 3)
        spans = [span for span in self._spans() if span["name"] == "model.chat"]
        self.assertEqual(len(spans), 1)
        span = spans[0]
        self.assertEqual(span["trace_id"], run.trace_id)
        self.assertEqual(span["parent_span_id"], run.span_id)
        attrs = span["attributes"]
        self.assertEqual(attrs["model.provider"], "echo")
        self.assertEqual(attrs["tokens.in"], 7)
        self.assertEqual(attrs["tokens.out"], 3)
        self.assertEqual(attrs["run.id"], "run-1")
        self.assertEqual(attrs["step.id"], "s1")
        self.assertNotIn("hello", json.dumps(spans))
        # A call with no run_id still nests when a span is active, but carries
        # no invented run/step ids.
        with otel.span(
            self.conn, "run", trace_id="b" * 32, parent_span_id=None
        ) as second_run:
            gateway.chat(
                [{"role": "user", "content": "hello"}], use_cache=False
            )
        second = [
            span
            for span in self._spans()
            if span["name"] == "model.chat" and span["trace_id"] == second_run.trace_id
        ]
        self.assertEqual(len(second), 1)
        self.assertNotIn("run.id", second[0]["attributes"])
        self.assertNotIn("step.id", second[0]["attributes"])

    def test_connector_sync_and_action_spans_nest_under_tool_span(self):
        self._rss_connector()
        with otel.span(
            self.conn,
            "tool",
            trace_id=TRACE_ID,
            parent_span_id=None,
            attributes={"tool.name": "connector.test"},
        ) as tool:
            connectors.connect(self.conn, "mock.gcal")
            connectors.sync(self.conn, "mock.gcal")
            result = connectors.call_action(
                self.conn, None, "local.rss", "list_entries", {}
            )
            with self.assertRaises(ValidationError):
                connectors.call_action(
                    self.conn,
                    None,
                    "local.rss",
                    "no_such_action",
                    {"token": "SECRET_ARG"},
                )
        self.assertEqual(result["result"]["count"], 1)
        spans = self._spans()
        children = [span for span in spans if span["parent_span_id"] == tool.span_id]
        syncs = [span for span in children if span["name"] == "connector.sync"]
        actions = [span for span in children if span["name"] == "connector.action"]
        self.assertEqual(len(syncs), 1)
        self.assertEqual(syncs[0]["attributes"]["connector.id"], "mock.gcal")
        self.assertEqual(len(actions), 2)
        ok = [span for span in actions if span["status"] == "ok"][0]
        err = [span for span in actions if span["status"] == "error"][0]
        self.assertEqual(ok["attributes"]["connector.id"], "local.rss")
        self.assertEqual(ok["attributes"]["connector.action"], "list_entries")
        self.assertEqual(err["error_class"], "ValidationError")
        self.assertNotIn("SECRET_ARG", json.dumps(spans))
        self.assertNotIn("count", json.dumps(spans))

    def test_webhook_ingest_standalone_root_span(self):
        payload = {"value": [{"title": "hello"}]}
        first = webhook.ingest(
            self.conn, "generic", payload, dedupe_key="evt-1"
        )
        second = webhook.ingest(
            self.conn, "generic", payload, dedupe_key="evt-1"
        )
        self.assertTrue(second["duplicate"])
        self.assertEqual(second["event_id"], first["event_id"])
        spans = [span for span in self._spans() if span["name"] == "webhook.ingest"]
        self.assertEqual(len(spans), 1)
        span = spans[0]
        self.assertIsNone(span["parent_span_id"])
        self.assertRegex(span["trace_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(span["attributes"]["webhook.source"], "generic")
        self.assertNotIn("hello", json.dumps(spans))

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_sync_push_and_pull_standalone_root_spans(self):
        root = self.home / "relay-test"
        home_a = root / "a"
        home_b = root / "b"
        home_a.mkdir(parents=True)
        home_b.mkdir(parents=True)
        conn_a = connect(home_a / "daythread.db")
        conn_b = connect(home_b / "daythread.db")
        init_db(conn_a)
        init_db(conn_b)
        server = None
        try:
            for conn in (conn_a, conn_b):
                set_setting(conn, "otel.enabled", "true")
                set_setting(conn, "net.allow_private", "1")
                set_setting(conn, "net.allow_http", "1")
                conn.commit()
            memory.add_fact(conn_a, "person", "maya", "role", "co-founder")
            dev_a = identity.init_identity(conn_a, home_a, name="a")
            dev_b = identity.init_identity(conn_b, home_b, name="b")
            server = relay.RelayServer(
                root / "relay",
                token="relay-token",
                port=0,
                trusted_devices={
                    dev_a["device_id"]: dev_a["public_key"],
                    dev_b["device_id"]: dev_b["public_key"],
                },
            ).start()
            pushed = sync.push(
                conn_a,
                home_a,
                "correct horse",
                server.url,
                "relay-token",
                remote_device="device-a",
            )
            pulled = sync.pull(
                conn_b,
                home_b,
                "correct horse",
                server.url,
                "relay-token",
                remote_device="device-a",
            )
            self.assertEqual(pushed["device_id"], "device-a")
            self.assertEqual(pulled["facts"], 1)
            push_spans = [
                span for span in self._spans(conn_a) if span["name"] == "sync.push"
            ]
            pull_spans = [
                span for span in self._spans(conn_b) if span["name"] == "sync.pull"
            ]
            self.assertEqual(len(push_spans), 1)
            self.assertEqual(len(pull_spans), 1)
            self.assertEqual(push_spans[0]["attributes"]["sync.direction"], "push")
            self.assertEqual(pull_spans[0]["attributes"]["sync.direction"], "pull")
            self.assertIsNone(push_spans[0]["parent_span_id"])
            self.assertIsNone(pull_spans[0]["parent_span_id"])
            self.assertRegex(push_spans[0]["trace_id"], r"^[0-9a-f]{32}$")
            self.assertRegex(pull_spans[0]["trace_id"], r"^[0-9a-f]{32}$")
            self.assertNotIn("relay-token", json.dumps(push_spans + pull_spans))
        finally:
            if server is not None:
                server.stop()
            conn_a.close()
            conn_b.close()

    def test_family_spans_disabled_and_invalid_settings_never_break_callers(self):
        self._rss_connector()
        connectors.connect(self.conn, "mock.gcal")
        set_setting(self.conn, "model.provider", "echo")
        self.conn.commit()
        gateway = models.ModelGateway(self.conn, {"echo": EchoUsageProvider()})
        set_setting(self.conn, "otel.enabled", "false")
        self.conn.commit()
        before = obs.snapshot(self.conn)
        spans_before = len(self._spans())
        with mock.patch.object(sync, "build_bundle", return_value={}), mock.patch.object(
            sync, "_relay_request", side_effect=ProviderError("relay unavailable")
        ):
            gateway.chat([{"role": "user", "content": "hello"}], use_cache=False)
            connectors.sync(self.conn, "mock.gcal")
            connectors.call_action(self.conn, None, "local.rss", "list_entries", {})
            webhook.ingest(
                self.conn,
                "generic",
                {"value": [{"title": "hello"}]},
                dedupe_key="evt-disabled",
            )
            with self.assertRaises(ProviderError):
                sync.push(
                    self.conn,
                    self.home,
                    "pw",
                    "http://relay.invalid",
                    "relay-token",
                    remote_device="device-a",
                    full=True,
                )
            with self.assertRaises(ProviderError):
                sync.pull(
                    self.conn,
                    self.home,
                    "pw",
                    "http://relay.invalid",
                    "relay-token",
                    remote_device="device-a",
                )
        after = obs.snapshot(self.conn)
        self.assertEqual(len(self._spans()), spans_before)
        for key in (
            "otel.spans_recorded",
            "otel.spans_sampled_out",
            "otel.spans_dropped",
        ):
            self.assertEqual(after.get(key, 0), before.get(key, 0), key)

        set_setting(self.conn, "otel.enabled", "true")
        self.conn.commit()
        recorded = after.get("otel.spans_recorded", 0)
        sampled = after.get("otel.spans_sampled_out", 0)
        for index, ratio in enumerate(("abc", "1.5", "nan", "")):
            set_setting(self.conn, "otel.sample_ratio", ratio)
            self.conn.commit()
            dropped_before = obs.snapshot(self.conn).get("otel.spans_dropped", 0)
            response = gateway.chat(
                [{"role": "user", "content": "hello"}], use_cache=False
            )
            self.assertEqual(response.provider, "echo")
            connectors.sync(self.conn, "mock.gcal")
            connectors.call_action(self.conn, None, "local.rss", "list_entries", {})
            webhook.ingest(
                self.conn,
                "generic",
                {"value": [{"title": "hello"}]},
                dedupe_key="evt-invalid-{}".format(index),
            )
            with mock.patch.object(sync, "build_bundle", return_value={}), mock.patch.object(
                sync, "_relay_request", side_effect=ProviderError("relay unavailable")
            ):
                with self.assertRaises(ProviderError):
                    sync.push(
                        self.conn,
                        self.home,
                        "pw",
                        "http://relay.invalid",
                        "relay-token",
                        remote_device="device-a",
                        full=True,
                    )
                with self.assertRaises(ProviderError):
                    sync.pull(
                        self.conn,
                        self.home,
                        "pw",
                        "http://relay.invalid",
                        "relay-token",
                        remote_device="device-a",
                    )
            dropped_after = obs.snapshot(self.conn).get("otel.spans_dropped", 0)
            self.assertEqual(dropped_after, dropped_before + 6, ratio)
            snapshot = obs.snapshot(self.conn)
            self.assertEqual(snapshot.get("otel.spans_recorded", 0), recorded, ratio)
            self.assertEqual(snapshot.get("otel.spans_sampled_out", 0), sampled, ratio)

    def test_family_span_names_and_allowlist_additions(self):
        # Current main's slice-1 set is run/step/tool/policy.evaluate/approval.wait;
        # the card's older eight-name list predates the current otel.py.
        for name in (
            "run",
            "step",
            "tool",
            "policy.evaluate",
            "approval.wait",
            "model.chat",
            "connector.sync",
            "connector.action",
            "webhook.ingest",
            "sync.push",
            "sync.pull",
        ):
            self.assertIn(name, otel.SPAN_NAMES)
        for key in (
            "model.provider",
            "connector.id",
            "connector.action",
            "webhook.source",
            "sync.direction",
        ):
            self.assertIn(key, otel.ATTRIBUTE_ALLOWLIST)
        before = obs.snapshot(self.conn).get("otel.spans_dropped", 0)
        with otel.family_span(self.conn, "not.a.span") as span:
            self.assertIsNone(span)
        after = obs.snapshot(self.conn).get("otel.spans_dropped", 0)
        self.assertEqual(after, before + 1)
        docs = (Path(__file__).resolve().parent.parent / "docs" / "TRACING.md").read_text(
            encoding="utf-8"
        )
        for term in (
            "model.chat",
            "connector.sync",
            "connector.action",
            "webhook.ingest",
            "sync.push",
            "sync.pull",
            "standalone root",
            "model.provider",
            "connector.id",
            "connector.action",
            "webhook.source",
            "sync.direction",
            "redacted",
        ):
            self.assertIn(term, docs)

    def test_zero_ratio_keeps_family_root_and_samples_out_child(self):
        set_setting(self.conn, "otel.sample_ratio", "0")
        self.conn.commit()
        payload = {"value": [{"title": "hello"}]}
        webhook.ingest(self.conn, "generic", payload, dedupe_key="evt-root")
        with otel.span(
            self.conn,
            "run",
            trace_id=TRACE_ID,
            parent_span_id=None,
            attributes={"run.id": "run-1"},
        ):
            webhook.ingest(self.conn, "generic", payload, dedupe_key="evt-child")
        spans = self._spans()
        self.assertEqual(
            sorted(span["name"] for span in spans), ["run", "webhook.ingest"]
        )
        root = [span for span in spans if span["name"] == "webhook.ingest"][0]
        self.assertIsNone(root["parent_span_id"])
        self.assertEqual(root["attributes"]["webhook.source"], "generic")
        self.assertNotIn("hello", json.dumps(spans))
        self.assertEqual(obs.snapshot(self.conn).get(otel.SPANS_RECORDED), 2.0)
        self.assertEqual(
            obs.snapshot(self.conn).get(otel.SPANS_SAMPLED_OUT), 1.0
        )


if __name__ == "__main__":
    unittest.main()

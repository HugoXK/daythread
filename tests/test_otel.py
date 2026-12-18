"""Tracing core slice 1 (#113): ids, hierarchy, allowlist, disabled path."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import obs, otel
from daythread.db import connect, init_db, set_setting
from daythread.errors import ValidationError

TRACE_ID = "a" * 32
HEX16 = re.compile(r"^[0-9a-f]{16}$")


class OtelCoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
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
            ) as step:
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
                "run.id": "run-1",
            },
        ) as span:
            self.assertIsNotNone(span)

        raw = json.dumps(self._spans())
        self.assertNotIn(token, raw)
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


if __name__ == "__main__":
    unittest.main()

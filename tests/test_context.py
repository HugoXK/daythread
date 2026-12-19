"""Tests for the deterministic context compiler (#662, slice A of #93)."""

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import context, memory, models, tasks
from daythread.cli import main
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import ValidationError

NOW = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
TEXT = "what is on my plate?"
SECTIONS = ["request", "task", "facts", "tasks", "calendar", "runs"]


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ContextCompileTest(unittest.TestCase):
    def setUp(self):
        self.conn = connect(Path(":memory:"))
        init_db(self.conn)
        facts = (
            ("f1", "name", {"first": "Ada", "tags": ["x"]}, "normal", "2026-12-19T09:05:00+00:00"),
            ("f2", "city", "Paris", "normal", "2026-12-19T09:02:00+00:00"),
            ("fsecret", "ssn", "SECRET-SSN-123", "secret", "2026-12-19T09:04:00+00:00"),
            ("fhealth", "condition", "asthma", "health", "2026-12-19T09:03:00+00:00"),
        )
        for fid, predicate, value, sensitivity, updated_at in facts:
            fact = memory.add_fact(
                self.conn, "person", "u1", predicate, value, sensitivity=sensitivity
            )
            self.conn.execute(
                "UPDATE facts SET id = ?, updated_at = ? WHERE id = ?", (fid, updated_at, fact["id"])
            )
        tasks.create_task(self.conn, "Buy milk", due="2026-12-19T12:00:00+00:00", task_id="t1")
        tasks.create_task(self.conn, "Call dentist", task_id="t2")
        for eid, title, start in (
            ("e1", "Standup", "2026-12-19T09:00:00+00:00"),
            ("e2", "Late", "2026-12-20T23:00:00+00:00"),
            ("e_prev", "Yesterday", "2026-12-18T23:59:59+00:00"),
            ("e_next", "Beyond", "2026-12-21T00:00:00+00:00"),
        ):
            self.conn.execute(
                "INSERT INTO calendar_events(id, title, start, source_run, created_at) "
                "VALUES(?, ?, ?, ?, ?)",
                (eid, title, start, None, "2026-12-19T00:00:00+00:00"),
            )
        for i in range(1, 7):
            stamp = "2026-12-19T08:%02d:00+00:00" % i
            self.conn.execute(
                "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
                "created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("r%d" % i, "test", "tool%d" % i, "{}", "done", "low", "allow", stamp, stamp),
            )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def compile(self, **kwargs):
        kwargs.setdefault("now", NOW)
        return context.compile_context(self.conn, TEXT, **kwargs)

    def test_sections_priority_order_and_rendering(self):
        result = self.compile()
        self.assertEqual([s["name"] for s in result["sections"]], SECTIONS)
        system = result["messages"][0]["content"]
        self.assertIn("task: chat", system)
        f1 = '- [fact:f1] person:u1 name = {"first": "Ada", "tags": ["x"]}'
        f2 = '- [fact:f2] person:u1 city = "Paris"'
        self.assertIn(f1, system)
        self.assertIn(f2, system)
        self.assertLess(system.index(f1), system.index(f2))
        self.assertNotIn("SECRET-SSN-123", system)
        self.assertNotIn("asthma", system)
        self.assertIn("- [task:t1] Buy milk (due: 2026-12-19T12:00:00+00:00)", system)
        self.assertIn("- [task:t2] Call dentist (due: none)", system)
        self.assertIn("- [event:e1] 2026-12-19T09:00:00+00:00 Standup", system)
        self.assertIn("- [event:e2] 2026-12-20T23:00:00+00:00 Late", system)
        self.assertNotIn("Yesterday", system)
        self.assertNotIn("Beyond", system)
        for i in range(2, 7):
            self.assertIn("- [run:r%d] tool%d done 2026-12-19T08:%02d:00+00:00" % (i, i, i), system)
        self.assertNotIn("[run:r1]", system)
        self.assertLess(system.index("facts:\n"), system.index("tasks:\n"))
        self.assertLess(system.index("tasks:\n"), system.index("calendar:\n"))
        self.assertLess(system.index("calendar:\n"), system.index("runs:\n"))
        self.assertEqual(result["messages"][1], {"role": "user", "content": TEXT})

    def test_same_inputs_and_budget_produce_identical_hash(self):
        first, second = self.compile(budget_tokens=500), self.compile(budget_tokens=500)
        for key in ("messages", "budget", "tokens", "dropped", "context_hash"):
            self.assertEqual(first[key], second[key])
        self.assertEqual(
            first["context_hash"],
            hashlib.sha256(canonical({"messages": first["messages"]}).encode("utf-8")).hexdigest(),
        )

    def test_tight_budget_drops_lowest_priority_items_first(self):
        system_min = (
            context.SYSTEM_HEADER + "\n\n" + "task: chat\n" + "facts:\n"
            + '- [fact:f1] person:u1 name = {"first": "Ada", "tags": ["x"]}'
        )
        budget = context.estimate_tokens(system_min) + context.estimate_tokens(TEXT)
        result = self.compile(budget_tokens=budget)
        self.assertEqual(result["tokens"], budget)
        self.assertEqual(result["messages"][0]["content"], system_min)
        self.assertEqual(
            [(item["section"], item["id"]) for item in result["dropped"]],
            [
                ("runs", "r2"), ("runs", "r3"), ("runs", "r4"), ("runs", "r5"), ("runs", "r6"),
                ("runs", None), ("calendar", "e2"), ("calendar", "e1"), ("calendar", None),
                ("tasks", "t2"), ("tasks", "t1"), ("tasks", None), ("facts", "f2"),
            ],
        )
        by_name = {section["name"]: section for section in result["sections"]}
        self.assertTrue(by_name["request"]["included"])
        self.assertTrue(by_name["task"]["included"])
        self.assertEqual(by_name["facts"]["items"], 1)
        self.assertEqual(by_name["facts"]["dropped_ids"], ["f2"])
        for name in ("tasks", "calendar", "runs"):
            self.assertFalse(by_name[name]["included"])
            self.assertEqual(by_name[name]["items"], 0)

    def test_section_dropped_whole_when_header_does_not_fit(self):
        system_min = context.SYSTEM_HEADER + "\n\n" + "task: chat"
        budget = context.estimate_tokens(system_min) + context.estimate_tokens(TEXT)
        result = self.compile(budget_tokens=budget)
        self.assertEqual(result["messages"][0]["content"], system_min)
        self.assertNotIn("facts:", result["messages"][0]["content"])
        facts = {s["name"]: s for s in result["sections"]}["facts"]
        self.assertFalse(facts["included"])
        self.assertEqual(facts["tokens"], 0)
        self.assertEqual(facts["dropped_ids"], ["f2", "f1", None])
        self.assertIn({"section": "facts", "id": None}, result["dropped"])

    def test_request_exceeds_budget_raises_before_provider_call(self):
        with mock.patch.object(models, "ModelGateway") as gateway:
            with self.assertRaises(ValidationError) as caught:
                context.answer_with_context(self.conn, None, "x" * 400, budget_tokens=5)
        self.assertRegex(str(caught.exception), r"request exceeds context budget \(\d+ > 5\)")
        gateway.assert_not_called()
        self.assertIsNone(
            self.conn.execute("SELECT 1 FROM audit WHERE action = 'context.compiled'").fetchone()
        )

    def test_default_budget_is_context_window_minus_max_tokens(self):
        set_setting(self.conn, "model.context_window", "600")
        set_setting(self.conn, "model.max_tokens", "100")
        self.assertEqual(self.compile()["budget"], 500)

    def test_invalid_window_max_tokens_and_budget_rejected(self):
        cases = [
            ("window-too-small", "255", None, None, "model.context_window"),
            ("window-not-int", "abc", None, None, "model.context_window"),
            ("max-not-int", "600", "abc", None, "model.max_tokens"),
            ("reserve-too-large", "300", "300", None, None),
            ("explicit-zero", "600", "100", 0, "context budget"),
            ("explicit-negative", "600", "100", -1, "context budget"),
            ("explicit-text", "600", "100", "x", "context budget"),
        ]
        for label, window, max_tokens, explicit, named in cases:
            with self.subTest(label=label):
                conn = connect(Path(":memory:"))
                init_db(conn)
                set_setting(conn, "model.context_window", window)
                if max_tokens is not None:
                    set_setting(conn, "model.max_tokens", max_tokens)
                with self.assertRaises(ValidationError) as caught:
                    context.compile_context(conn, "hi", now=NOW, budget_tokens=explicit)
                message = str(caught.exception)
                if named:
                    self.assertIn(named, message)
                else:
                    self.assertIn("model.context_window", message)
                    self.assertIn("model.max_tokens", message)
                conn.close()
        with self.assertRaises(ValidationError):
            self.compile(task="  ")

    def test_missing_table_degrades_and_keeps_other_sections(self):
        self.conn.execute("DROP TABLE tasks")
        self.conn.commit()
        first, second = self.compile(), self.compile()
        self.assertTrue(first["degraded"])
        self.assertEqual(first["errors"], [{"section": "tasks", "error": "unavailable"}])
        self.assertEqual(first["context_hash"], second["context_hash"])
        self.assertEqual(first["messages"], second["messages"])
        by_name = {s["name"]: s for s in first["sections"]}
        self.assertFalse(by_name["tasks"]["included"])
        self.assertEqual(by_name["tasks"]["items"], 0)
        system = first["messages"][0]["content"]
        for needle in ("fact:f1", "event:e1", "[run:r6]"):
            self.assertIn(needle, system)
        self.assertNotIn("tasks:", system)

    def test_audit_detail_and_metrics_recorded_without_content(self):
        text = "UNIQUE-USER-REQUEST-XYZ"
        result = context.compile_context(self.conn, text, now=NOW)
        metrics = {
            row["name"]: row["value"]
            for row in self.conn.execute(
                "SELECT name, value FROM metrics WHERE name LIKE 'context.%'"
            ).fetchall()
        }
        self.assertEqual(
            metrics,
            {
                "context.compiled": 1.0,
                "context.tokens": float(result["tokens"]),
                "context.dropped": float(len(result["dropped"])),
            },
        )
        row = self.conn.execute(
            "SELECT actor, target, detail FROM audit "
            "WHERE action = 'context.compiled' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        self.assertEqual((row["actor"], row["target"]), ("agent", "chat"))
        detail = json.loads(row["detail"])
        self.assertEqual(
            set(detail), {"sections", "tokens", "budget", "dropped", "degraded", "context_hash"}
        )
        # obs.redact masks any key containing "token" under the audit policy.
        self.assertEqual(detail["tokens"], "[REDACTED]")
        self.assertEqual(detail["budget"], result["budget"])
        self.assertEqual(detail["dropped"], len(result["dropped"]))
        self.assertEqual(detail["context_hash"], result["context_hash"])
        self.assertEqual(detail["sections"], SECTIONS)
        for needle in ("Ada", "Paris", "Buy milk", "Call dentist", "Standup", "Late", "tool6", text):
            self.assertNotIn(needle, row["detail"])


class FakeGateway:
    calls = []

    def __init__(self, conn, home=None):
        self.conn, self.home = conn, home

    def chat(self, messages, task="chat", use_cache=True, **kwargs):
        FakeGateway.calls.append(
            {"messages": messages, "task": task, "use_cache": use_cache, "kwargs": kwargs}
        )
        return models.ModelResponse("reply-text", "fake.provider", "fake-model")


class ContextCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        code, _, err = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, 0, err)
        self.db_path = Path(self.home) / "daythread.db"
        conn = connect(self.db_path)
        memory.add_fact(conn, "person", "u1", "name", "CLI-FACT-VALUE")
        tasks.create_task(conn, "CLI-TASK", task_id="t1")
        conn.close()
        FakeGateway.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def test_explain_context_does_not_call_provider(self):
        conn = connect(self.db_path)
        for i in range(4):
            memory.add_fact(conn, "person", "u1", "note%d" % i, "LONG-" + "Z" * 120)
        set_setting(conn, "model.context_window", "256")
        set_setting(conn, "model.max_tokens", "160")
        conn.close()
        with mock.patch.object(models, "ModelGateway", FakeGateway):
            code, out, err = run_cli(["--home", self.home, "ask", "--explain-context", "hello"])
        self.assertEqual(code, 0, err)
        lines = out.splitlines()
        self.assertRegex(
            lines[0], r"^budget=\d+ tokens=\d+ degraded=false context_hash=[0-9a-f]{64}$"
        )
        section_lines = [line for line in lines if line.startswith("section=")]
        self.assertEqual(len(section_lines), 6)
        self.assertEqual(
            [line.split()[0].split("=", 1)[1] for line in section_lines], SECTIONS
        )
        self.assertTrue([line for line in lines if line.startswith("dropped: ")])
        self.assertEqual(FakeGateway.calls, [])
        conn = connect(self.db_path)
        usage = conn.execute("SELECT COUNT(*) FROM model_usage").fetchone()[0]
        conn.close()
        self.assertEqual(usage, 0)

    def test_ask_context_sends_compiled_messages_and_json_omits_messages(self):
        with mock.patch.object(models, "ModelGateway", FakeGateway):
            code, out, err = run_cli(["--home", self.home, "ask", "--context", "hello"])
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "reply-text\n")
        self.assertEqual(len(FakeGateway.calls), 1)
        call = FakeGateway.calls[0]
        self.assertEqual([m["role"] for m in call["messages"]], ["system", "user"])
        self.assertEqual(call["messages"][1]["content"], "hello")
        self.assertIn("CLI-FACT-VALUE", call["messages"][0]["content"])
        self.assertFalse(call["use_cache"])
        self.assertEqual(call["task"], "chat")
        with mock.patch.object(models, "ModelGateway", FakeGateway):
            code, out, err = run_cli(
                ["--home", self.home, "--json", "ask", "--context", "hello",
                 "--task", "brief", "--sensitivity", "pii"]
            )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        for key in ("text", "provider", "model", "sections", "dropped", "tokens", "budget",
                    "context_hash", "degraded"):
            self.assertIn(key, data)
        self.assertNotIn("messages", data)
        self.assertEqual(data["text"], "reply-text")
        self.assertFalse(FakeGateway.calls[-1]["use_cache"])
        self.assertEqual(FakeGateway.calls[-1]["task"], "brief")
        self.assertEqual(FakeGateway.calls[-1]["kwargs"]["sensitivity"], "pii")

    def test_conflicting_flags_rejected_before_call(self):
        cases = [
            ["ask", "--context", "--explain-context", "hi"],
            ["ask", "--context", "--stream", "hi"],
            ["ask", "--explain-context", "--stream", "hi"],
        ]
        with mock.patch.object(models, "ModelGateway", FakeGateway):
            for argv in cases:
                with self.subTest(argv=argv):
                    code, _, err = run_cli(["--home", self.home] + argv)
                    self.assertNotEqual(code, 0)
                    self.assertIn("cannot be combined", err)
        self.assertEqual(FakeGateway.calls, [])


if __name__ == "__main__":
    unittest.main()

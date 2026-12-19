"""Tests for model tool-call parsing and routing (#661, L02b slice B of #92)."""

import json
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from unittest import mock

from daythread import migrations, models, obs, policy, runtime, tools
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import ValidationError


def tool_call(call_id, name, arguments):
    return {"id": call_id, "name": name, "arguments": arguments}


def openai_call(call_id, name, arguments):
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


class ToolCallProvider:
    """A fake provider that returns the given already-parsed tool calls."""

    name, local = "test.fake", True

    def __init__(self, calls, text="model text"):
        self.tool_calls = list(calls)
        self.text = text
        self.calls = []

    def complete(self, model, messages, temperature, max_tokens, **kwargs):
        self.calls.append({
            "model": model,
            "messages": [dict(message) for message in messages],
            "kwargs": dict(kwargs),
        })
        return models.ModelResponse(
            self.text, self.name, model,
            tool_calls=[dict(item) for item in self.tool_calls],
        )


class ModelToolCallBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "model.provider", "test.fake")
        set_setting(self.conn, "model.model", "fake-1")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _ask(self, fake, text="hello", allowlist=None, intent=None, task="chat", conn=None):
        real, providers = models.ModelGateway, {fake.name: fake}

        def factory(conn, home=None):
            return real(conn, providers, home=home)

        with mock.patch.object(models, "ModelGateway", factory):
            return models.ask_tool_call(
                conn or self.conn, self.home, text,
                task=task, allowlist=allowlist, intent=intent,
            )

    def _metric(self, name, conn=None):
        return obs.snapshot(conn or self.conn).get(name, 0.0)

    def _rows(self):
        return self.conn.execute(
            "SELECT * FROM model_tool_calls ORDER BY rowid"
        ).fetchall()


class ModelToolCallParseTest(ModelToolCallBase):
    def _gateway_complete(self, payload):
        captured = []

        def opener(request):
            captured.append(json.loads(request.data.decode("utf-8")))
            return json.dumps(payload).encode("utf-8")

        provider = models.OpenAICompatibleProvider(
            "http://example.invalid/v1", "test-key", opener=opener
        )
        set_setting(self.conn, "model.provider", "openai.compatible")
        set_setting(self.conn, "model.model", "m")
        gateway = models.ModelGateway(
            self.conn, providers={"openai.compatible": provider}
        )
        response = gateway.chat([{"role": "user", "content": "hi"}])
        return response, captured[-1]

    def test_openai_tool_calls_normalized_and_malformed_dropped(self):
        valid_one = openai_call("call-1", "task.list", {})
        valid_two = openai_call("call-2", "note.write", {"path": "a.md", "content": "x"})
        bad_json = {"id": "bad-1", "type": "function",
                    "function": {"name": "task.create", "arguments": "{not json"}}
        array_args = {"id": "bad-2", "type": "function",
                      "function": {"name": "task.create", "arguments": "[1, 2]"}}
        no_name = {"id": "bad-3", "type": "function",
                   "function": {"arguments": "{}"}}
        extra_key = dict(valid_one, extra="ignored")
        payload = {
            "model": "m",
            "choices": [{"message": {
                "content": "",
                "tool_calls": [extra_key, valid_two, bad_json, array_args, no_name],
            }}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }
        before = self._metric("model.tool_call_malformed")
        response, request = self._gateway_complete(payload)
        self.assertEqual(response.tool_calls, [
            {"id": "call-1", "name": "task.list", "arguments": {}},
            {"id": "call-2", "name": "note.write",
             "arguments": {"path": "a.md", "content": "x"}},
        ])
        self.assertEqual(self._metric("model.tool_call_malformed") - before, 3)
        self.assertNotIn("tools", request)

        non_list = {
            "model": "m",
            "choices": [{"message": {"content": "", "tool_calls": {"id": "x"}}}],
        }
        before = self._metric("model.tool_call_malformed")
        response, _ = self._gateway_complete(non_list)
        self.assertEqual(response.tool_calls, [])
        self.assertEqual(self._metric("model.tool_call_malformed") - before, 1)

        for bad in (
            {"id": "x", "type": "function", "function": {"name": "", "arguments": "{}"}},
            {"id": "x", "type": "function", "function": {"name": "task.list", "arguments": "1"}},
            {"id": "x", "type": "function", "function": {"name": "task.list", "arguments": "true"}},
            {"id": "x", "type": "function", "function": {"name": "task.list"}},
        ):
            before = self._metric("model.tool_call_malformed")
            response, _ = self._gateway_complete({
                "model": "m", "choices": [{"message": {"content": "", "tool_calls": [bad]}}],
            })
            self.assertEqual(response.tool_calls, [])
            self.assertEqual(self._metric("model.tool_call_malformed") - before, 1)

    def test_request_payload_carries_tools_only_when_given(self):
        captured = []

        def opener(request):
            captured.append(json.loads(request.data.decode("utf-8")))
            return json.dumps({
                "model": "m", "choices": [{"message": {"content": "hi"}}],
            }).encode("utf-8")

        provider = models.OpenAICompatibleProvider(
            "http://example.invalid/v1", "test-key", opener=opener
        )
        messages = [{"role": "user", "content": "hi"}]
        provider.complete("m", messages, 0.2, 10)
        baseline = {
            "model": "m", "messages": messages, "temperature": 0.2,
            "max_tokens": 10, "stream": False,
        }
        self.assertEqual(captured[-1], baseline)
        self.assertNotIn("tools", captured[-1])

        definitions = [{
            "type": "function",
            "function": {
                "name": "task.list",
                "description": tools.TOOLS["task.list"].description,
                "parameters": {"type": "object", "additionalProperties": True},
            },
        }]
        provider.complete("m", messages, 0.2, 10, tools=definitions)
        self.assertEqual(captured[-1]["tools"], definitions)
        without_tools = {key: value for key, value in captured[-1].items() if key != "tools"}
        self.assertEqual(without_tools, baseline)


class ModelToolCallRouteTest(ModelToolCallBase):
    def test_refused_outside_allowlist_creates_row_and_no_run(self):
        args = {"title": "not allowed"}
        fake = ToolCallProvider([tool_call("c1", "task.create", args)], text="calling")
        runs_before = self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        with mock.patch.object(
            runtime, "propose", side_effect=AssertionError("policy path reached")
        ):
            result = self._ask(fake, allowlist=["note.write"])
        self.assertIsNone(result["run"])
        self.assertEqual((result["text"], result["model"]), ("calling", "fake-1"))
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["status"], row["run_id"], row["tool"], row["model"]),
                         ("refused", None, "task.create", "fake-1"))
        self.assertEqual(row["args_hash"], sha256(canonical(args).encode("utf-8")).hexdigest())
        self.assertEqual(self._metric("model.tool_denials"), 1.0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0], runs_before)
        self.assertEqual(result["calls"][0]["status"], "refused")
        self.assertEqual(
            fake.calls[0]["kwargs"]["tools"],
            [{
                "type": "function",
                "function": {
                    "name": "note.write",
                    "description": tools.TOOLS["note.write"].description,
                    "parameters": {"type": "object", "additionalProperties": True},
                },
            }],
        )

    def test_unknown_tool_name_refused_even_if_registered_elsewhere(self):
        fake = ToolCallProvider([tool_call("c1", "ghost.tool", {"x": 1})])
        with mock.patch.object(
            runtime, "propose", side_effect=AssertionError("policy path reached")
        ):
            result = self._ask(fake, allowlist=["task.list"])
        self.assertIsNone(result["run"])
        row = self._rows()[0]
        self.assertEqual((row["status"], row["run_id"]), ("refused", None))
        self.assertEqual(self._metric("model.tool_denials"), 1.0)

    def test_invalid_allowlist_setting_rejected_before_any_call(self):
        cases = [
            ("setting", "{not json"),
            ("setting", '"task.create"'),
            ("setting", '["task.create", 5]'),
            ("setting", '["ghost.tool"]'),
        ]
        for index, (kind, value) in enumerate(cases):
            with self.subTest(kind=kind, value=value):
                conn = connect(Path(":memory:"))
                init_db(conn)
                set_setting(conn, "model.provider", "test.fake")
                set_setting(conn, "model.model", "fake-1")
                set_setting(conn, "model.tool_allowlist", value)
                fake = ToolCallProvider([tool_call("c1", "task.create", {})])
                with self.assertRaises(ValidationError) as caught:
                    self._ask(fake, conn=conn)
                self.assertIn("model.tool_allowlist", str(caught.exception))
                self.assertEqual(fake.calls, [])
                self.assertEqual(obs.snapshot(conn).get("model.calls", 0), 0)
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) FROM model_tool_calls").fetchone()[0], 0
                )
                conn.close()
        for explicit in ("task.create", ["ghost.tool"], [1]):
            with self.subTest(explicit=explicit):
                fake = ToolCallProvider([tool_call("c1", "task.create", {})])
                with self.assertRaises(ValidationError) as caught:
                    self._ask(fake, allowlist=explicit)
                self.assertIn("model.tool_allowlist", str(caught.exception))
                self.assertEqual(fake.calls, [])

    def test_second_call_recorded_ignored_and_never_proposed(self):
        fake = ToolCallProvider([
            tool_call("c1", "note.write", {"path": "first.md", "content": "one"}),
            tool_call("c2", "task.list", {}),
        ], text="two calls")
        result = self._ask(fake, allowlist=["note.write", "task.list"])
        self.assertEqual(result["run"]["state"], "pending_approval")
        rows = self._rows()
        self.assertEqual([row["status"] for row in rows], ["pending_approval", "ignored"])
        self.assertEqual([row["tool"] for row in rows], ["note.write", "task.list"])
        self.assertEqual(rows[0]["run_id"], result["run"]["id"])
        self.assertIsNone(rows[1]["run_id"])
        self.assertEqual([item["status"] for item in result["calls"]],
                         ["pending_approval", "ignored"])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 0)
        self.assertEqual(self._metric("model.tool_call_ignored"), 1.0)
        self.assertEqual(self._metric("model.tool_calls"), 1.0)
        self.assertFalse((self.home / "notes" / "first.md").exists())

    def test_reply_without_tool_calls_returns_text_and_creates_nothing(self):
        fake = ToolCallProvider([], text="plain answer")
        result = self._ask(fake, allowlist=["task.list"])
        self.assertEqual(result, {
            "run": None, "calls": [], "text": "plain answer", "model": "fake-1",
        })
        self.assertEqual(self._rows(), [])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)
        for name in ("model.tool_calls", "model.tool_denials",
                     "model.tool_call_malformed", "model.tool_call_ignored"):
            self.assertEqual(self._metric(name), 0.0)

    def test_write_call_becomes_pending_approval_with_untrusted_taint(self):
        args = {"path": "model-note.md", "content": "from model"}
        fake = ToolCallProvider([tool_call("c1", "note.write", args)])
        result = self._ask(fake, allowlist=["note.write"])
        run = result["run"]
        self.assertEqual(run["state"], "pending_approval")
        stored = runtime.get_run(self.conn, run["id"])
        self.assertEqual(stored["taint"], "untrusted")
        row = self._rows()[0]
        self.assertEqual((row["status"], row["run_id"]), ("pending_approval", run["id"]))
        self.assertEqual(self._metric("model.tool_calls"), 1.0)
        note = self.home / "notes" / "model-note.md"
        self.assertFalse(note.exists())
        runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(note.read_text(encoding="utf-8"), "from model")

    def test_read_call_completed_by_runtime_is_recorded_completed(self):
        fake = ToolCallProvider([tool_call("c1", "task.list", {})])
        result = self._ask(fake, allowlist=["task.list"])
        run = result["run"]
        self.assertEqual(run["state"], "completed")
        row = self._rows()[0]
        self.assertEqual((row["status"], row["run_id"]), ("completed", run["id"]))
        self.assertEqual(self._metric("model.tool_calls"), 1.0)

    def test_denied_call_recorded_denied(self):
        policy.set_policy(self.conn, "write", "deny")
        fake = ToolCallProvider([tool_call("c1", "note.write", {
            "path": "denied.md", "content": "no",
        })])
        result = self._ask(fake, allowlist=["note.write"])
        run = result["run"]
        self.assertEqual(run["state"], "denied")
        row = self._rows()[0]
        self.assertEqual((row["status"], row["run_id"]), ("denied", run["id"]))
        self.assertFalse((self.home / "notes" / "denied.md").exists())

    def test_tool_call_path_bypasses_cache_and_row_has_no_raw_text(self):
        args = {"path": "secret.md", "content": "ARG-SECRET"}
        fake = ToolCallProvider([tool_call("c1", "note.write", args)], text="REPLY-SECRET")
        before_hits = self._metric("model.cache_hits")
        first = self._ask(fake, text="PROMPT-SECRET", allowlist=["note.write"])
        second = self._ask(fake, text="PROMPT-SECRET", allowlist=["note.write"])
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(first["run"]["state"], "pending_approval")
        self.assertNotEqual(first["run"]["id"], second["run"]["id"])
        self.assertEqual(self._metric("model.cache_hits"), before_hits)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM model_cache").fetchone()[0], 0)
        rows = self._rows()
        self.assertEqual(len(rows), 2)
        for row in rows:
            rendered = json.dumps(dict(row))
            for marker in ("PROMPT-SECRET", "ARG-SECRET", "REPLY-SECRET", "secret.md"):
                self.assertNotIn(marker, rendered)
            self.assertEqual(
                row["args_hash"],
                sha256(canonical(args).encode("utf-8")).hexdigest(),
            )
        audit_rows = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE action LIKE 'model.tool%'"
        ).fetchone()[0]
        self.assertEqual(audit_rows, 0)


class ModelToolCallsMigrationTest(unittest.TestCase):
    def test_table_columns_index_and_fresh_migrate(self):
        conn = connect(Path(":memory:"))
        try:
            version = migrations.migrate(conn)
            self.assertEqual(version, migrations.LATEST_VERSION)
            columns = [row["name"] for row in conn.execute(
                "PRAGMA table_info(model_tool_calls)"
            )]
            self.assertEqual(columns, [
                "id", "run_id", "model", "tool", "args_hash", "status", "created_at",
            ])
            indexes = {row["name"] for row in conn.execute(
                "PRAGMA index_list(model_tool_calls)"
            )}
            self.assertIn("idx_model_tool_calls_run", indexes)
            migration = [m for m in migrations.MIGRATIONS if m.name == "model tool calls"]
            self.assertEqual(len(migration), 1)
            self.assertEqual(migration[0].version, migrations.LATEST_VERSION)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()

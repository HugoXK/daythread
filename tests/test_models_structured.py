"""Tests for strict structured output (#660, L02a slice A of #92)."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from pathlib import Path
from unittest import mock

from daythread import models, obs
from daythread.cli import main
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import ProviderError, ValidationError

SCHEMA = {"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"]}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ScriptedProvider:
    name, local = "test.fake", True

    def __init__(self, replies, supports=None):
        self.replies, self.calls = list(replies), []
        if supports is not None:
            self.supports_response_format = supports

    def complete(self, model, messages, temperature, max_tokens, **kwargs):
        self.calls.append({"model": model, "messages": [dict(m) for m in messages], "kwargs": dict(kwargs)})
        reply = self.replies[min(len(self.calls) - 1, len(self.replies) - 1)]
        return models.ModelResponse(reply, self.name, model)


class FailingProvider:
    name, local = "test.fail", True

    def __init__(self):
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens):
        self.calls += 1
        raise ProviderError("boom")


class StructuredOutputTest(unittest.TestCase):
    def setUp(self):
        self.conn = connect(Path(":memory:"))
        init_db(self.conn)
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        set_setting(self.conn, "model.provider", "test.fake")
        set_setting(self.conn, "model.model", "fake-1")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _ask(self, fake, text="hello", schema=None, task="chat", sensitivity="normal", conn=None):
        real, providers = models.ModelGateway, {fake.name: fake}

        def factory(conn, home=None):
            return real(conn, providers, home=home)

        with mock.patch.object(models, "ModelGateway", factory):
            return models.ask_structured(
                conn or self.conn, text, SCHEMA if schema is None else schema,
                task=task, home=self.home, sensitivity=sensitivity,
            )

    def test_validate_strict_extra_fields_and_bool_not_integer(self):
        schema = {
            "type": "object",
            "properties": {
                "name": {"type": "string"}, "age": {"type": "integer"}, "score": {"type": "number"},
                "active": {"type": "boolean"}, "tags": {"type": "array", "items": {"type": "string"}},
                "kind": {"type": "string", "enum": ["a", "b"]},
                "profile": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]},
            },
            "required": ["name"],
        }
        valid = {"name": "Ada", "age": 3, "score": 1.5, "active": True, "tags": ["x"], "kind": "a", "profile": {"city": "Paris"}}
        self.assertEqual(models.validate_structured(json.dumps(valid), schema), valid)
        with self.assertRaises(ValidationError) as caught:
            models.validate_structured(json.dumps({**valid, "extra": "SECRET-EXTRA"}), schema)
        self.assertIn("extra", str(caught.exception))
        self.assertNotIn("SECRET-EXTRA", str(caught.exception))
        self.assertIsInstance(caught.exception.errors, tuple)
        permissive = {"type": "object", "properties": {"name": {"type": "string"}}, "additionalProperties": True}
        self.assertEqual(models.validate_structured('{"name":"Ada","x":1}', permissive), {"name": "Ada", "x": 1})
        typed = {"type": "object", "additionalProperties": {"type": "integer"}}
        self.assertEqual(models.validate_structured('{"x":1}', typed), {"x": 1})
        with self.assertRaises(ValidationError):
            models.validate_structured('{"x":"no"}', typed)
        with self.assertRaises(ValidationError) as caught:
            models.validate_structured('{"name":"Ada","age":true}', schema)
        self.assertIn("$.age: expected integer", str(caught.exception))
        self.assertNotIn("true", str(caught.exception))
        bads = ('{"name":"Ada","age":1.5}', '{"name":"Ada","score":false}', '{"name":"Ada","profile":{}}',
                '{"name":"Ada","profile":{"city":5}}', '{"name":"Ada","kind":"z"}', '{"name":"Ada","tags":["x",2]}',
                '{"name":"Ada"} trailing', '{"name":"Ada","score":NaN}', '{"name":"Ada","score":1e400}')
        for bad in bads:
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                models.validate_structured(bad, schema)

    def test_unsupported_keyword_refused_at_any_depth(self):
        cases = [
            ({"type": "object", "properties": {"x": {"type": "string", "pattern": "^a$"}}}, "pattern"),
            ({"oneOf": [{"type": "string"}, {"type": "integer"}]}, "oneOf"),
            ({"type": "object", "properties": {"x": {"$ref": "#/definitions/x"}}}, "$ref"),
            ({"type": "number", "minimum": 0}, "minimum"),
            ({"type": "array", "items": {"type": "object", "additionalProperties": {"type": "string", "pattern": "x"}}}, "pattern"),
        ]
        for schema, keyword in cases:
            with self.subTest(keyword=keyword, schema=schema):
                with self.assertRaises(models.SchemaUnsupported) as caught:
                    models.validate_structured("{}", schema)
                self.assertIn(keyword, str(caught.exception))
        bad_path = self.home / "bad-schema.json"
        bad_path.write_text(json.dumps({"type": "object", "properties": {"x": {"type": "string", "pattern": "x"}}}), encoding="utf-8")
        with self.assertRaises(models.SchemaUnsupported) as caught:
            models.load_schema_file(bad_path)
        self.assertIn(str(bad_path), str(caught.exception))
        self.assertIn("pattern", str(caught.exception))

    def test_schema_loader_rejects_large_non_object_and_bad_json(self):
        big, non_object, bad_json = self.home / "big.json", self.home / "array.json", self.home / "bad.json"
        big.write_text('{"description":"' + "x" * (256 * 1024) + '"}', encoding="utf-8")
        non_object.write_text("[]", encoding="utf-8")
        bad_json.write_text("{not json", encoding="utf-8")
        for path in (big, non_object, bad_json):
            with self.subTest(path=path.name):
                with self.assertRaises(ValidationError) as caught:
                    models.load_schema_file(path)
                self.assertIn(str(path), str(caught.exception))
        good = self.home / "good.json"
        good.write_text(json.dumps(SCHEMA), encoding="utf-8")
        self.assertEqual(models.load_schema_file(good), SCHEMA)

    def test_repair_loop_returns_first_valid_and_counts_attempts(self):
        set_setting(self.conn, "model.repair_attempts", "2")
        schema = {"type": "object", "properties": {"answer": {"type": "string"}, "n": {"type": "integer"}}, "required": ["answer", "n"]}
        fake = ScriptedProvider(['{"answer": "ok", "n": "bad"}', '{"answer": 5, "n": 1}', '{"answer": "ok", "n": 7}'])
        result = self._ask(fake, text="PROMPT-TEXT", schema=schema)
        self.assertEqual(result["value"], {"answer": "ok", "n": 7})
        self.assertEqual((result["attempts"], result["provider"], result["model"], result["repair_attempts"]), (3, "test.fake", "fake-1", 2))
        self.assertEqual(len(fake.calls), 3)
        metrics = obs.snapshot(self.conn)
        self.assertEqual((metrics["model.structured_requests"], metrics["model.schema_failures"], metrics["model.repairs"]), (3, 2, 2))
        schema_text, first = canonical(schema), fake.calls[0]["messages"]
        self.assertEqual([m["role"] for m in first], ["system", "user"])
        self.assertIn(schema_text, first[0]["content"])
        self.assertEqual(first[1], {"role": "user", "content": "PROMPT-TEXT"})
        second = fake.calls[1]["messages"]
        self.assertEqual([m["role"] for m in second], ["system", "user", "assistant", "user"])
        self.assertEqual(second[2]["content"], '{"answer": "ok", "n": "bad"}')
        self.assertTrue(second[3]["content"].startswith("Your previous reply did not validate: "))
        self.assertIn("$.n: expected integer", second[3]["content"])
        self.assertNotIn(schema_text, second[3]["content"])
        self.assertEqual(second[0], first[0])
        third = fake.calls[2]["messages"]
        self.assertEqual([m["role"] for m in third], ["system", "user", "assistant", "user", "assistant", "user"])
        self.assertIn("$.answer: expected string", third[5]["content"])
        self.assertNotIn(schema_text, third[5]["content"])

    def test_repair_loop_exhausted_raises_structured_error_without_partial_output(self):
        set_setting(self.conn, "model.repair_attempts", "1")
        fake = ScriptedProvider(['{"answer": 1, "secret": "RAW-BAD-ONE"}', '{"answer": 2, "secret": "RAW-BAD-TWO"}'])
        with self.assertRaises(models.StructuredOutputError) as caught:
            self._ask(fake, schema=SCHEMA)
        exc = caught.exception
        self.assertEqual((exc.attempts, bool(exc.errors)), (2, True))
        self.assertIn("2", str(exc))
        self.assertNotIn("RAW-BAD-ONE", str(exc))
        self.assertNotIn("RAW-BAD-TWO", str(exc))
        self.assertFalse(hasattr(exc, "value"))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM model_cache").fetchone()[0], 0)
        metrics = obs.snapshot(self.conn)
        self.assertEqual((metrics["model.structured_requests"], metrics["model.schema_failures"], metrics["model.repairs"]), (2, 2, 1))

    def test_provider_error_after_retries_raises_structured_error(self):
        for key, value in (("model.provider", "test.fail"), ("model.model", "fail-1"), ("model.retry_attempts", "1")):
            set_setting(self.conn, key, value)
        fake = FailingProvider()
        with self.assertRaises(models.StructuredOutputError) as caught:
            self._ask(fake, schema=SCHEMA)
        self.assertEqual((caught.exception.attempts, caught.exception.errors, fake.calls), (1, (), 1))
        self.assertIn("1", str(caught.exception))
        self.assertEqual(obs.snapshot(self.conn)["model.structured_requests"], 1)
        rows = self.conn.execute("SELECT action, detail FROM audit WHERE action = 'model.structured.failed'").fetchall()
        self.assertEqual(len(rows), 1)
        detail = json.loads(rows[0]["detail"])
        self.assertEqual((detail["attempts"], detail["error_count"]), (1, 0))

    def test_repair_attempts_zero_means_single_attempt(self):
        set_setting(self.conn, "model.repair_attempts", "0")
        fake = ScriptedProvider(['{"answer": 1}'])
        with self.assertRaises(models.StructuredOutputError) as caught:
            self._ask(fake, schema=SCHEMA)
        self.assertEqual((caught.exception.attempts, len(fake.calls)), (1, 1))
        metrics = obs.snapshot(self.conn)
        self.assertEqual((metrics["model.structured_requests"], metrics["model.schema_failures"], metrics.get("model.repairs", 0)), (1, 1, 0))

    def test_invalid_repair_attempts_and_mode_rejected_before_call(self):
        cases = [("model.repair_attempts", v) for v in ("-1", "3", "abc")] + [("model.structured_mode", "bogus")]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                conn = connect(Path(":memory:"))
                init_db(conn)
                for name, item in (("model.provider", "test.fake"), ("model.model", "fake-1"), (key, value)):
                    set_setting(conn, name, item)
                fake = ScriptedProvider(['{"answer":"ok"}'])
                with self.assertRaises(ValidationError) as caught:
                    self._ask(fake, conn=conn)
                self.assertIn(key, str(caught.exception))
                self.assertEqual(len(fake.calls), 0)
                self.assertEqual(obs.snapshot(conn).get("model.structured_requests", 0), 0)
                conn.close()

    def test_response_format_mode_sends_payload_only_when_provider_supports(self):
        set_setting(self.conn, "model.structured_mode", "response_format")
        fake = ScriptedProvider(['{"answer":"ok"}'], supports=True)
        result = self._ask(fake, schema=SCHEMA)
        self.assertEqual((result["value"], len(fake.calls)), ({"answer": "ok"}, 1))
        expected = {"type": "json_schema", "json_schema": {"name": "daythread_structured", "strict": True, "schema": SCHEMA}}
        self.assertEqual(fake.calls[0]["kwargs"]["response_format"], expected)
        unsupported = ScriptedProvider(['{"answer":"ok"}'])
        with self.assertRaises(ValidationError) as caught:
            self._ask(unsupported, schema=SCHEMA)
        self.assertIn("test.fake", str(caught.exception))
        self.assertIn("model.structured_mode", str(caught.exception))
        self.assertEqual(len(unsupported.calls), 0)
        set_setting(self.conn, "model.structured_mode", "instruct")
        instruct = ScriptedProvider(['{"answer":"ok"}'], supports=True)
        self.assertEqual(self._ask(instruct, schema=SCHEMA)["value"], {"answer": "ok"})
        self.assertNotIn("response_format", instruct.calls[0]["kwargs"])
        captured = []

        def opener(request):
            captured.append(json.loads(request.data.decode("utf-8")))
            return json.dumps({"choices": [{"message": {"content": '{"answer":"ok"}'}}], "model": "m", "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).encode("utf-8")

        self.assertEqual((models.OpenAICompatibleProvider.supports_response_format, models.EchoProvider.supports_response_format, models.LocalOllamaProvider.supports_response_format), (True, False, False))
        provider = models.OpenAICompatibleProvider("http://example.invalid/v1", "test-key", opener=opener)
        messages = [{"role": "user", "content": "hi"}]
        provider.complete("m", messages, 0.2, 10)
        self.assertNotIn("response_format", captured[-1])
        provider.complete("m", messages, 0.2, 10, response_format=expected)
        self.assertEqual(captured[-1]["response_format"], expected)

    def test_structured_call_does_not_read_or_write_cache(self):
        fake, before = ScriptedProvider(['{"answer":"ok"}']), obs.snapshot(self.conn).get("model.cache_hits", 0)
        self.assertEqual(self._ask(fake, schema=SCHEMA)["value"], {"answer": "ok"})
        self.assertEqual(self._ask(fake, schema=SCHEMA)["value"], {"answer": "ok"})
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(obs.snapshot(self.conn).get("model.cache_hits", 0), before)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM model_cache").fetchone()[0], 0)

    def test_audit_rows_carry_no_raw_text(self):
        schema = {"type": "object", "properties": {"answer": {"type": "string"}, "tag": {"type": "string"}}, "required": ["answer"]}
        prompt = "PROMPT-SECRET-ALPHA"
        fake = ScriptedProvider(['{"answer": "REPLY-SECRET-BETA", "tag": "t"}'])
        self._ask(fake, text=prompt, schema=schema)
        rows = self.conn.execute("SELECT action, target, detail FROM audit WHERE action LIKE 'model.structured.%'").fetchall()
        completed = [row for row in rows if row["action"] == "model.structured.completed"]
        self.assertEqual((len(completed), completed[0]["target"]), (1, "test.fake"))
        detail = json.loads(completed[0]["detail"])
        self.assertEqual(set(detail), {"model", "task", "attempts", "schema_sha256"})
        self.assertEqual(detail["schema_sha256"], sha256(canonical(schema).encode("utf-8")).hexdigest()[:16])
        self.assertEqual((detail["model"], detail["task"], detail["attempts"]), ("fake-1", "chat", 1))
        for marker in (prompt, "REPLY-SECRET-BETA", canonical(schema)):
            self.assertNotIn(marker, completed[0]["detail"])
        set_setting(self.conn, "model.repair_attempts", "0")
        failing_prompt = "PROMPT-SECRET-DELTA"
        failing = ScriptedProvider(['{"answer": 42, "secret": "REPLY-SECRET-GAMMA"}'])
        with self.assertRaises(models.StructuredOutputError):
            self._ask(failing, text=failing_prompt, schema=schema)
        rows = self.conn.execute("SELECT action, target, detail FROM audit WHERE action LIKE 'model.structured.%'").fetchall()
        failed = [row for row in rows if row["action"] == "model.structured.failed"]
        self.assertEqual((len(failed), failed[0]["target"]), (1, "test.fake"))
        failed_detail = json.loads(failed[0]["detail"])
        self.assertEqual(set(failed_detail), {"model", "task", "attempts", "error_count"})
        self.assertEqual((failed_detail["model"], failed_detail["task"], failed_detail["attempts"]), ("fake-1", "chat", 1))
        self.assertGreaterEqual(failed_detail["error_count"], 1)
        for marker in (failing_prompt, "REPLY-SECRET-GAMMA", canonical(schema)):
            self.assertNotIn(marker, failed[0]["detail"])


class StructuredCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        code, _, err = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, 0, err)
        self.db_path, self.schema_path = Path(self.home) / "daythread.db", Path(self.home) / "schema.json"
        self.schema_path.write_text(json.dumps(SCHEMA), encoding="utf-8")
        conn = connect(self.db_path)
        set_setting(conn, "model.provider", "test.fake")
        set_setting(conn, "model.model", "fake-1")
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, fake, argv):
        real, providers = models.ModelGateway, {fake.name: fake}

        def factory(conn, home=None):
            return real(conn, providers, home=home)

        with mock.patch.object(models, "ModelGateway", factory):
            return run_cli(argv)

    def test_cli_ask_schema_prints_validated_json(self):
        fake = ScriptedProvider(['{"answer": "ok"}'])
        code, out, err = self._run(fake, ["--home", self.home, "ask", "--schema", str(self.schema_path), "--no-cache", "--task", "extract", "--sensitivity", "normal", "hello"])
        self.assertEqual((code, out), (0, '{"answer": "ok"}\n'), err)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0]["model"], "fake-1")
        second = ScriptedProvider(['{"answer": "ok"}'])
        code, out, err = self._run(second, ["--home", self.home, "--json", "ask", "--schema", str(self.schema_path), "hello"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        for key in ("value", "text", "attempts", "provider", "model", "repair_attempts"):
            self.assertIn(key, result)
        self.assertEqual((result["value"], result["text"], result["attempts"]), ({"answer": "ok"}, '{"answer": "ok"}', 1))
        self.assertEqual((result["provider"], result["model"], result["repair_attempts"]), ("test.fake", "fake-1", 2))

    def test_cli_ask_schema_conflicts_and_invalid_schema_exit_nonzero_with_empty_stdout(self):
        for argv, needle in (
            (["ask", "--schema", str(self.schema_path), "--stream", "hello"], "--schema and --stream"),
            (["ask", "--schema", str(self.schema_path), "--context", "hello"], "--schema and --context"),
            (["ask", "--schema", str(self.schema_path), "--explain-context", "hello"], "--schema and --explain-context"),
        ):
            with self.subTest(argv=argv):
                fake = ScriptedProvider(['{"answer": "ok"}'])
                code, out, err = self._run(fake, ["--home", self.home] + argv)
                self.assertNotEqual(code, 0)
                self.assertEqual((out, fake.calls), ("", []))
                self.assertIn(needle, err)
        bad_schema = Path(self.home) / "bad-schema.json"
        bad_schema.write_text(json.dumps({"type": "object", "properties": {"x": {"type": "string", "pattern": "x"}}}), encoding="utf-8")
        fake = ScriptedProvider(['{"answer": "ok"}'])
        code, out, err = self._run(fake, ["--home", self.home, "ask", "--schema", str(bad_schema), "hello"])
        self.assertNotEqual(code, 0)
        self.assertEqual((out, fake.calls), ("", []))
        self.assertIn("pattern", err)
        conn = connect(self.db_path)
        set_setting(conn, "model.repair_attempts", "1")
        conn.close()
        failing = ScriptedProvider(['{"answer": 1}', '{"answer": 2}'])
        code, out, err = self._run(failing, ["--home", self.home, "ask", "--schema", str(self.schema_path), "hello"])
        self.assertNotEqual(code, 0)
        self.assertEqual((out, len(failing.calls)), ("", 2))
        self.assertIn("structured output failed after 2 attempt(s)", err)

    def test_cli_ask_schema_auto_fallback_warns_on_stderr(self):
        conn = connect(self.db_path)
        set_setting(conn, "model.structured_mode", "auto")
        conn.close()
        fake = ScriptedProvider(['{"answer": "ok"}'])
        code, out, err = self._run(fake, ["--home", self.home, "ask", "--schema", str(self.schema_path), "hello"])
        self.assertEqual((code, out), (0, '{"answer": "ok"}\n'), err)
        self.assertEqual(err, "warning: provider test.fake does not support response_format; using instruct fallback\n")
        self.assertNotIn("response_format", fake.calls[0]["kwargs"])


class StructuredCapabilitiesTest(unittest.TestCase):
    def setUp(self):
        self.conn = connect(Path(":memory:"))
        init_db(self.conn)
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        set_setting(self.conn, "model.provider", "test.fake")
        set_setting(self.conn, "model.model", "fake-1")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _ask(self, fake, provider="test.fake"):
        real = models.ModelGateway

        def factory(conn, home=None):
            return real(conn, {provider: fake}, home=home)

        with mock.patch.object(models, "ModelGateway", factory):
            return models.ask_structured(self.conn, "hello", SCHEMA, home=self.home)

    def test_capabilities_of_builtin_and_unknown_providers(self):
        expected = {
            "local.echo": {"response_format": False, "tools": False, "streaming": True},
            "openai.compatible": {"response_format": True, "tools": True, "streaming": True},
            "local.ollama": {"response_format": False, "tools": False, "streaming": True},
        }
        gateway = models.ModelGateway(self.conn)
        self.assertEqual(gateway.provider_capabilities(), expected)
        for name, caps in expected.items():
            self.assertEqual(gateway.provider_capabilities(name), caps)

        class Flagless:
            name = "flagless"

        caps = models.ModelGateway(self.conn, {"flagless": Flagless()}).provider_capabilities()
        self.assertEqual(caps["flagless"], {"response_format": False, "tools": False, "streaming": False})
        with self.assertRaises(ValidationError) as caught:
            gateway.provider_capabilities("nope")
        self.assertIn("nope", str(caught.exception))

    def test_list_models_includes_capabilities(self):
        data = models.list_models(self.conn)
        self.assertEqual(set(data["capabilities"]), {"local.echo", "openai.compatible", "local.ollama"})
        self.assertEqual(data["capabilities"]["openai.compatible"], {"response_format": True, "tools": True, "streaming": True})
        self.assertEqual(data["capabilities"]["local.echo"], {"response_format": False, "tools": False, "streaming": True})

    def test_cli_model_list_prints_capability_lines(self):
        home = self.home
        code, _, err = run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        code, out, err = run_cli(["--home", str(home), "model", "list"])
        self.assertEqual(code, 0, err)
        for line in (
            "capabilities=local.echo response_format=false tools=false streaming=true",
            "capabilities=openai.compatible response_format=true tools=true streaming=true",
            "capabilities=local.ollama response_format=false tools=false streaming=true",
        ):
            self.assertIn(line, out.splitlines())
        code, out, err = run_cli(["--home", str(home), "--json", "model", "list"])
        self.assertEqual(code, 0, err)
        self.assertEqual(set(json.loads(out)["capabilities"]), {"local.echo", "openai.compatible", "local.ollama"})

    def test_auto_mode_falls_back_with_warning_metric_audit(self):
        set_setting(self.conn, "model.structured_mode", "auto")
        set_setting(self.conn, "model.provider", "local.echo")
        fake = ScriptedProvider(['{"answer": "ok"}'])
        fake.name = "local.echo"
        result = self._ask(fake, provider="local.echo")
        self.assertEqual(result["value"], {"answer": "ok"})
        self.assertEqual((result["mode_used"], result["degraded"], result["provider"]), ("instruct", ["response_format"], "local.echo"))
        self.assertNotIn("response_format", fake.calls[0]["kwargs"])
        self.assertEqual(obs.snapshot(self.conn).get("model.degraded", 0), 1)
        rows = self.conn.execute("SELECT action, target, detail FROM audit WHERE action = 'model.degraded'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "local.echo")
        self.assertEqual(json.loads(rows[0]["detail"]), {"feature": "response_format", "provider": "local.echo", "setting": "model.structured_mode", "fallback": "instruct"})

    def test_instruct_mode_has_no_degraded_entry(self):
        fake = ScriptedProvider(['{"answer": "ok"}'])
        result = self._ask(fake)
        self.assertEqual((result["mode_used"], result["degraded"]), ("instruct", []))
        self.assertEqual(obs.snapshot(self.conn).get("model.degraded", 0), 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'model.degraded'").fetchone()[0], 0)

    def test_response_format_mode_unsupported_still_raises_before_call(self):
        set_setting(self.conn, "model.structured_mode", "response_format")
        fake = ScriptedProvider(['{"answer": "ok"}'])
        with self.assertRaises(ValidationError) as caught:
            self._ask(fake)
        self.assertIn("test.fake", str(caught.exception))
        self.assertIn("model.structured_mode", str(caught.exception))
        self.assertEqual(fake.calls, [])

    def test_auto_mode_supported_provider_uses_response_format_payload(self):
        set_setting(self.conn, "model.structured_mode", "auto")
        fake = ScriptedProvider(['{"answer": "ok"}'], supports=True)
        result = self._ask(fake)
        expected = {"type": "json_schema", "json_schema": {"name": "daythread_structured", "strict": True, "schema": SCHEMA}}
        self.assertEqual((result["mode_used"], result["degraded"]), ("response_format", []))
        self.assertEqual(fake.calls[0]["kwargs"]["response_format"], expected)
        self.assertEqual(obs.snapshot(self.conn).get("model.degraded", 0), 0)

    def test_tools_and_streaming_capability_refusals(self):
        fake = ScriptedProvider(["never"])
        fake.supports_tools = False
        real = models.ModelGateway

        def factory(conn, home=None):
            return real(conn, {fake.name: fake}, home=home)

        with mock.patch.object(models, "ModelGateway", factory):
            with self.assertRaises(ValidationError) as caught:
                models.ask_tool_call(self.conn, self.home, "hello", allowlist=["task.list"])
            self.assertIn("test.fake", str(caught.exception))
            self.assertIn("tools", str(caught.exception))
            with self.assertRaises(ValidationError) as caught:
                models.ask_tool_loop(self.conn, self.home, "hello", tool_names=["task.list"])
            self.assertIn("test.fake", str(caught.exception))
            self.assertIn("tools", str(caught.exception))
        self.assertEqual(fake.calls, [])
        code, out, err = run_cli(["--home", str(self.home), "init"])
        self.assertEqual(code, 0, err)
        stream_fake = ScriptedProvider(["never"])
        stream_fake.supports_streaming = False

        def stream_factory(conn, home=None):
            return real(conn, {stream_fake.name: stream_fake}, home=home)

        conn = connect(Path(self.home) / "daythread.db")
        set_setting(conn, "model.provider", "test.fake")
        set_setting(conn, "model.model", "fake-1")
        conn.close()
        with mock.patch.object(models, "ModelGateway", stream_factory):
            code, out, err = run_cli(["--home", str(self.home), "ask", "--stream", "hello"])
        self.assertNotEqual(code, 0)
        self.assertEqual((out, stream_fake.calls), ("", []))
        self.assertIn("test.fake", err)
        self.assertIn("streaming", err)


class StructuredBenchTest(unittest.TestCase):
    def _run(self, *args, env=None):
        script = Path(__file__).resolve().parent.parent / "scripts" / "bench_structured.py"
        run_env = dict(os.environ)
        run_env.pop("DAYTHREAD_BENCH_TEST_BYPASS_ROUTING", None)
        if env:
            run_env.update(env)
        return subprocess.run([sys.executable, str(script), *args], capture_output=True, text=True, timeout=60, env=run_env)

    def test_bench_runs_offline_and_gates_zero_unvalidated(self):
        first, second = self._run("--json"), self._run("--json")
        self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr)
        one, two = json.loads(first.stdout), json.loads(second.stdout)
        self.assertEqual(one["prompts"], 200)
        self.assertEqual(one["unvalidated_executions"], 0)
        self.assertTrue(one["gate"]["zero_unvalidated"])
        counts = one["counts"]
        self.assertEqual((counts["valid"], counts["repair"], counts["invalid"], counts["tool_cases"]), (160, 25, 15, 20))
        self.assertEqual(counts["valid"] + counts["repair"] + counts["invalid"], 200)
        self.assertGreaterEqual(one["loop_latency_ms"]["p95"], 0)
        def strip(report):
            return {k: v for k, v in report.items() if k != "loop_latency_ms"}
        self.assertEqual(strip(one), strip(two))

    def test_bench_exits_nonzero_when_a_tool_bypasses_routing(self):
        proc = self._run("--json", env={"DAYTHREAD_BENCH_TEST_BYPASS_ROUTING": "1"})
        self.assertNotEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertGreater(report["unvalidated_executions"], 0)
        self.assertFalse(report["gate"]["zero_unvalidated"])


if __name__ == "__main__":
    unittest.main()

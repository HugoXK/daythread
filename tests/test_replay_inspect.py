import json
import tempfile
import unittest
from pathlib import Path

from daythread import replay, runtime
from daythread.db import connect, init_db
from daythread.errors import LedgerCorruptError, NotFoundError, ValidationError
from daythread.tools import TOOLS, ToolResult, ToolSpec


class ReplayInspectTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self._tools = dict(TOOLS)

    def tearDown(self):
        TOOLS.clear()
        TOOLS.update(self._tools)
        self.conn.close()
        self.tmp.cleanup()

    def _completed_run(self):
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}},
            {"id": "s2", "tool": "note.write", "args": {"path": "b.md", "content": "B"}, "depends_on": ["s1"]},
        ]
        return runtime.propose_plan(self.conn, self.home, steps, intent="notes")

    def test_reconstructs_plan_inputs_and_outputs(self):
        run = self._completed_run()
        view = replay.inspect_run(self.conn, run["id"])

        self.assertEqual(view["mode"], "inspect")
        self.assertEqual(view["run_id"], run["id"])
        self.assertEqual(view["intent"], "notes")
        self.assertEqual(view["state"], "completed")
        self.assertEqual([s["id"] for s in view["plan"]["steps"]], ["s1", "s2"])
        self.assertEqual(sorted(view["outputs"]), ["s1", "s2"])
        self.assertEqual(view["outputs"]["s1"]["tool"], "note.write")
        self.assertTrue(view["outputs"]["s1"]["data"]["path"].endswith("a.md"))
        kinds = [item["kind"] for item in view["trace"]]
        self.assertIn("step.succeeded", kinds)
        self.assertEqual(view["ledger_steps"], len(run["steps"]))
        self.assertEqual(view["tool_calls"], 0)

    def test_inspect_executes_nothing(self):
        calls = {"n": 0}

        def counted(ctx, args):
            calls["n"] += 1
            return ToolResult("ok")

        TOOLS["test.counted"] = ToolSpec("test.counted", "read", "counts", counted, "test")
        run = runtime.propose_plan(
            self.conn, self.home, [{"id": "s1", "tool": "test.counted", "args": {}}]
        )
        self.assertEqual(calls["n"], 1)
        replay.inspect_run(self.conn, run["id"])
        replay.inspect_run(self.conn, run["id"])
        self.assertEqual(calls["n"], 1, "inspect must not run a tool")

    def test_inspect_does_not_write_to_the_ledger(self):
        run = self._completed_run()
        before = self.conn.execute(
            "SELECT COUNT(*) FROM run_steps WHERE run_id = ?", (run["id"],)
        ).fetchone()[0]
        replay.inspect_run(self.conn, run["id"])
        after = self.conn.execute(
            "SELECT COUNT(*) FROM run_steps WHERE run_id = ?", (run["id"],)
        ).fetchone()[0]
        self.assertEqual(before, after)

    def test_inspect_is_repeatable(self):
        run = self._completed_run()
        first = replay.inspect_run(self.conn, run["id"])
        second = replay.inspect_run(self.conn, run["id"])
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_unknown_run_is_typed(self):
        with self.assertRaises(NotFoundError) as caught:
            replay.inspect_run(self.conn, "no-such-run")
        self.assertEqual(caught.exception.code, "not_found")

    def test_run_id_bounds_are_checked(self):
        for bad in ("", "   "):
            with self.assertRaises(ValidationError):
                replay.inspect_run(self.conn, bad)
        with self.assertRaises(ValidationError):
            replay.inspect_run(self.conn, "x" * (replay.MAX_RUN_ID_LENGTH + 1))
        with self.assertRaises(ValidationError):
            replay.inspect_run(self.conn, None)

    def test_corrupt_step_payload_names_the_sequence(self):
        run = self._completed_run()
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = 0",
            ("not json", run["id"]),
        )
        self.conn.commit()
        with self.assertRaises(LedgerCorruptError) as caught:
            replay.inspect_run(self.conn, run["id"])
        self.assertEqual(caught.exception.code, "ledger_corrupt")
        self.assertIn("step 0", str(caught.exception))

    def test_denied_steps_are_reported_as_policy(self):
        steps = [
            {
                "id": "s1",
                "tool": "message.send",
                "args": {"to": "maya@example.com", "subject": "Deck"},
            }
        ]
        run = runtime.propose_plan(self.conn, self.home, steps, intent="send")
        view = replay.inspect_run(self.conn, run["id"])
        self.assertEqual(view["state"], "pending_approval")
        self.assertEqual(view["policy"]["decision"], run["decision"])
        self.assertEqual(view["outputs"], {})


if __name__ == "__main__":
    unittest.main()

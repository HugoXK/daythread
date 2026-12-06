"""Saga compensation (#59): partial failures roll back completed steps.

A plan that fails halfway must not leave the local state half-changed.  The
tests below drive the public path (`propose_plan` -> execution -> failure) so
they fail when the compensation wiring is removed, not only when a helper is
renamed.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import planner, runtime, tools
from daythread.cli import main as cli_main
from daythread.db import connect, init_db


class SagaCompensationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def _failing_plan(self):
        return [
            {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "two.md", "content": "two"},
                "depends_on": ["s1"],
            },
            {
                "id": "s3",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s2"],
            },
        ]

    @staticmethod
    def _compensation_events(run):
        return [
            (event["kind"], (event["payload"] or {}).get("step_id"))
            for event in run["steps"]
            if str(event["kind"]).startswith("compensation.")
        ]

    def _fake_spec(self, handler, name="test.fake"):
        return tools.ToolSpec(name, "write", "test tool", handler)

    @staticmethod
    def _patched_get_tool(spec):
        real = tools.get_tool

        def lookup(name):
            return spec if name == spec.name else real(name)

        return lookup

    # -- reverse order and state -----------------------------------------
    def test_partial_failure_compensates_completed_steps_in_reverse_order(self):
        run = runtime.propose_plan(self.conn, self.home, self._failing_plan())

        self.assertEqual(run["state"], "compensated")
        self.assertEqual(run["on_failure"], "compensate")
        self.assertFalse(run["irreversible"])
        self.assertFalse((self.home / "notes" / "one.md").exists())
        self.assertFalse((self.home / "notes" / "two.md").exists())

        events = self._compensation_events(run)
        self.assertIn(("compensation.started", "s1"), events)
        self.assertIn(("compensation.succeeded", "s2"), events)
        succeeded = [step_id for kind, step_id in events if kind == "compensation.succeeded"]
        self.assertEqual(succeeded, ["s2", "s1"])

        rows = self.conn.execute(
            "SELECT step_id, status FROM compensations WHERE run_id = ? ORDER BY step_id",
            (run["id"],),
        ).fetchall()
        self.assertEqual([(row["step_id"], row["status"]) for row in rows], [("s1", "succeeded"), ("s2", "succeeded")])
        self.assertEqual(run["steps"][-1]["kind"], "run.compensated")

    def test_compensation_rerun_is_idempotent(self):
        run = runtime.propose_plan(self.conn, self.home, self._failing_plan())
        before = self._compensation_events(run)

        again = runtime.compensate_run(self.conn, self.home, run["id"])

        self.assertEqual(again["state"], "compensated")
        self.assertEqual(self._compensation_events(again), before)

    # -- missing recipe ---------------------------------------------------
    def test_missing_recipe_is_not_compensable_and_touches_nothing(self):
        spec = self._fake_spec(lambda ctx, args: tools.ToolResult(summary="nothing to undo"))
        steps = [
            {"id": "s1", "tool": "test.fake", "args": {}},
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]
        lookup = self._patched_get_tool(spec)
        with mock.patch.object(planner, "get_tool", side_effect=lookup), mock.patch.object(
            runtime, "get_tool", side_effect=lookup
        ):
            run = runtime.propose_plan(self.conn, self.home, steps)

        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("s1", run["error"])
        self.assertIn("not_compensable", run["error"])
        events = self._compensation_events(run)
        self.assertIn(("compensation.not_compensable", "s1"), events)
        self.assertNotIn("compensation.succeeded", [kind for kind, _ in events])

    # -- partial compensation failure -------------------------------------
    def test_compensation_failure_stops_before_earlier_steps(self):
        calls = []

        def boom(ctx, recipe):
            calls.append(recipe)
            raise RuntimeError("restore failed")

        with mock.patch.object(runtime, "apply_undo", side_effect=boom):
            run = runtime.propose_plan(self.conn, self.home, self._failing_plan())

        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("s2", run["error"])
        # The run stopped at the first failed compensation: s1 was never tried
        # and its file is still there for a human to inspect.
        self.assertEqual(len(calls), 1)
        self.assertTrue((self.home / "notes" / "one.md").exists())
        events = self._compensation_events(run)
        self.assertIn(("compensation.failed", "s2"), events)
        self.assertNotIn("compensation.succeeded", [kind for kind, _ in events])

    # -- preflight --------------------------------------------------------
    def test_irreversible_step_forces_stop_unless_opted_in(self):
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
            {
                "id": "s2",
                "tool": "message.send",
                "args": {"to": "maya@example.com", "subject": "Deck"},
                "depends_on": ["s1"],
            },
        ]
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertTrue(run["irreversible"])
        self.assertEqual(run["on_failure"], "stop")

        with self.assertRaises(ValueError) as declared:
            runtime.propose_plan(self.conn, self.home, steps, on_failure="compensate")
        self.assertIn("irreversible", str(declared.exception))

        opted_in = runtime.propose_plan(
            self.conn, self.home, steps, on_failure="compensate", allow_irreversible=True
        )
        self.assertEqual(opted_in["on_failure"], "compensate")

    # -- external compensation needs an explicit human gate ---------------
    def test_external_compensation_is_refused_without_approval(self):
        spec = self._fake_spec(
            lambda ctx, args: tools.ToolResult(
                summary="called out", undo={"kind": "connector.fake.undo", "id": "x"}
            )
        )
        steps = [
            {"id": "s1", "tool": "test.fake", "args": {}},
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]
        lookup = self._patched_get_tool(spec)
        with mock.patch.object(planner, "get_tool", side_effect=lookup), mock.patch.object(
            runtime, "get_tool", side_effect=lookup
        ):
            run = runtime.propose_plan(self.conn, self.home, steps)

        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("--allow-external", run["error"])
        self.assertIn(("compensation.denied", "s1"), self._compensation_events(run))

        with mock.patch.object(runtime, "apply_undo", return_value="undone externally"):
            retried = runtime.compensate_run(self.conn, self.home, run["id"], allow_external=True)
        self.assertEqual(retried["state"], "compensated")


def run_cli(argv):
    import io
    from contextlib import redirect_stderr, redirect_stdout

    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class SagaCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.plan_file = self.home / "plan.json"
        self.plan_file.write_text(
            json.dumps(
                {
                    "steps": [
                        {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
                        {
                            "id": "s2",
                            "tool": "note.write",
                            "args": {"path": "../escape.md", "content": "boom"},
                            "depends_on": ["s1"],
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        code, out, err = run_cli(["--home", str(self.home), "init"])
        self.assertEqual(code, 0, err)

    def tearDown(self):
        self.tmp.cleanup()

    def test_plan_file_compensates_by_default_and_prints_policy(self):
        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "--json",
                "plan",
                "--file",
                str(self.plan_file),
                "--execute",
            ]
        )
        self.assertEqual(code, 0, err)
        run = json.loads(out)
        self.assertEqual(run["state"], "compensated")
        self.assertEqual(run["on_failure"], "compensate")
        self.assertFalse((self.home / "notes" / "one.md").exists())

    def test_irreversible_compensate_needs_the_explicit_flag(self):
        self.plan_file.write_text(
            json.dumps(
                {
                    "steps": [
                        {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
                        {"id": "s2", "tool": "message.send", "args": {"to": "maya@example.com", "subject": "Deck"}},
                    ]
                }
            ),
            encoding="utf-8",
        )
        code, _, err = run_cli(
            [
                "--home",
                str(self.home),
                "plan",
                "--file",
                str(self.plan_file),
                "--execute",
                "--on-failure",
                "compensate",
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("allow_irreversible", err)

        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "--json",
                "plan",
                "--file",
                str(self.plan_file),
                "--execute",
                "--on-failure",
                "compensate",
                "--allow-irreversible",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["on_failure"], "compensate")

    def test_compensate_command_rolls_back_a_stopped_failure(self):
        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "--json",
                "plan",
                "--file",
                str(self.plan_file),
                "--execute",
                "--on-failure",
                "stop",
            ]
        )
        self.assertEqual(code, 0, err)
        stopped = json.loads(out)
        self.assertEqual(stopped["state"], "failed")
        self.assertTrue((self.home / "notes" / "one.md").exists())

        code, out, err = run_cli(["--home", str(self.home), "--json", "compensate", stopped["id"]])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["state"], "compensated")
        self.assertFalse((self.home / "notes" / "one.md").exists())

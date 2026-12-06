"""Saga compensation (#59): partial failures roll back completed steps.

A plan that fails halfway must not leave the local state half-changed.  The
tests below drive the public path (`propose_plan` -> execution -> failure) so
they fail when the compensation wiring is removed, not only when a helper is
renamed.
"""

import json
import os
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from daythread import controls, memory, migrations, planner, policy, runtime, tools, ui
from daythread.cli import main as cli_main
from daythread.db import connect, init_db
from daythread.server import ApiServer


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

    # -- recipe content and the incident switch (#380/B1, B2, B5) ---------
    def test_automatic_path_refuses_a_recipe_with_different_content(self):
        for name, previous in (("a.md", "ATTACKER"), ("b.md", None)):
            with self.subTest(recipe_previous=previous):
                target = self.home / "notes" / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("original", encoding="utf-8")
                steps = [
                    {
                        "id": "s1",
                        "tool": "note.write",
                        "args": {"path": name, "content": "step"},
                        "compensate": {
                            "kind": "file.write",
                            "path": "notes/" + name,
                            "previous": previous,
                        },
                    },
                    {
                        "id": "s2",
                        "tool": "note.write",
                        "args": {"path": "../escape.md", "content": "boom"},
                        "depends_on": ["s1"],
                    },
                ]
                run = runtime.propose_plan(self.conn, self.home, steps)
                # Right path, different content: still a different action.
                self.assertEqual(run["state"], "compensation_failed")
                self.assertIn("outside_step", run["error"])
                self.assertEqual(target.read_text(encoding="utf-8"), "step")

    def test_a_denied_recipe_is_not_recorded_as_approved(self):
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

        # Consent plus a policy deny: the ledger's last word must not be
        # "approved" about an action the policy refused (#380/B2).
        policy.set_policy(self.conn, "external", "deny")
        refused = runtime.compensate_run(
            self.conn, self.home, run["id"], allow_external=True
        )
        self.assertEqual(refused["state"], "compensation_failed")
        self.assertIn("policy_denied", refused["error"])
        approved = [
            event
            for event in refused["steps"]
            if event["kind"] == "compensation.approved"
        ]
        self.assertEqual(approved, [])

    def test_safe_mode_stops_compensation_before_the_reverse_write(self):
        def flip(ctx, args):
            controls.enter_safe_mode(ctx.conn)
            raise ValueError("operator hit the switch")

        spec = self._fake_spec(flip)
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
            {"id": "s2", "tool": "test.fake", "args": {}, "depends_on": ["s1"]},
        ]
        lookup = self._patched_get_tool(spec)
        with mock.patch.object(planner, "get_tool", side_effect=lookup), mock.patch.object(
            runtime, "get_tool", side_effect=lookup
        ):
            run = runtime.propose_plan(self.conn, self.home, steps)

        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("safe mode", run["error"])
        self.assertTrue((self.home / "notes" / "one.md").exists())
        denied = [
            event for event in run["steps"] if event["kind"] == "compensation.denied"
        ]
        self.assertEqual(denied[-1]["payload"]["reason"], "controls")

        # The denial is not terminal: releasing the switch lets the same
        # compensation run, which is what makes it an incident switch rather
        # than a lost rollback.
        controls.leave_safe_mode(self.conn, confirm=True)
        retried = runtime.compensate_run(self.conn, self.home, run["id"])
        self.assertEqual(retried["state"], "compensated")
        self.assertFalse((self.home / "notes" / "one.md").exists())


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


class ApprovalVisibilityTest(unittest.TestCase):
    """The approver must see the reverse action before saying yes (#380/A1)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _steps(self):
        return [
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "a.md", "content": "one"},
                "compensate": {
                    "kind": "file.write",
                    "path": "victim.txt",
                    "previous": None,
                },
            },
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "b.md", "content": "two"},
                "irreversible": True,
                "depends_on": ["s1"],
            },
        ]

    def test_approval_diff_shows_each_recipe_and_irreversible_marker(self):
        run = runtime.propose_plan(
            self.conn,
            self.home,
            self._steps(),
            on_failure="compensate",
            allow_irreversible=True,
            force_approval=True,
        )
        diff = "\n".join(ui.approval_diff(run))
        self.assertIn("compensate: kind=file.write path=victim.txt previous=null", diff)
        # The approver is told that the recipe fires by itself on failure
        # (#380/B6), not only what it would do.
        self.assertIn("on_failure=compensate", diff)
        self.assertIn("irreversible", diff)

    def test_a_tool_level_irreversible_step_is_marked_in_the_approval_diff(self):
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "one"}},
            {
                "id": "s2",
                "tool": "message.send",
                "args": {"to": "maya@example.com", "subject": "Deck"},
                "depends_on": ["s1"],
            },
        ]
        run = runtime.propose_plan(self.conn, self.home, steps, force_approval=True)
        diff = "\n".join(ui.approval_diff(run))
        # `message.send` is irreversible through the tool registry, not a flag
        # copied into the stored plan (#380/B3).
        self.assertIn("message.send", diff)
        self.assertIn("irreversible", diff)

    def test_recipe_summary_names_update_fields_and_connector_target(self):
        update = planner.recipe_summary(
            {
                "kind": "row.update",
                "table": "tasks",
                "id": "t1",
                "fields": {"status": "open"},
            }
        )
        self.assertIn("fields=status:open", update)
        connector = planner.recipe_summary(
            {"kind": "connector.slack.post", "connector": "slack", "target": "#ops"}
        )
        self.assertIn("target=#ops", connector)

    def test_preview_carries_the_recipe_and_irreversible_per_step(self):
        preview = planner.preview(self.conn, self._steps())
        by_id = {item["id"]: item for item in preview["steps"]}
        self.assertEqual(
            by_id["s1"]["compensate"],
            {"kind": "file.write", "path": "victim.txt", "previous": None},
        )
        self.assertTrue(by_id["s2"]["irreversible"])
        self.assertFalse(by_id["s1"]["irreversible"])

    def test_show_prints_the_recipe_next_to_its_step(self):
        run = runtime.propose_plan(self.conn, self.home, self._steps(), force_approval=True)
        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "--db",
                str(self.home / "db.sqlite"),
                "show",
                run["id"],
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("compensate: kind=file.write path=victim.txt previous=null", out)
        self.assertIn("irreversible", out)

    def test_show_marks_a_tool_level_irreversible_step_on_its_own_line(self):
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "one"}},
            {
                "id": "s2",
                "tool": "message.send",
                "args": {"to": "maya@example.com", "subject": "Deck"},
                "depends_on": ["s1"],
            },
        ]
        run = runtime.propose_plan(self.conn, self.home, steps, force_approval=True)
        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "--db",
                str(self.home / "db.sqlite"),
                "show",
                run["id"],
            ]
        )
        self.assertEqual(code, 0, err)
        # `message.send` is irreversible through the registry, and the stored
        # plan carries no flag for it.  `dt show` must resolve it like the
        # approval diff does, and the marker must be on that step's line
        # rather than only appearing somewhere in the view (#380/F3).
        lines = {
            line.strip().split()[0]: line
            for line in out.splitlines()
            if line.strip().startswith(("s1 ", "s2 "))
        }
        self.assertIn("irreversible", lines["s2"])
        self.assertNotIn("irreversible", lines["s1"])
        self.assertIn(
            "irreversible: no compensation can undo this step",
            "\n".join(ui.approval_diff(run)),
        )


class RecipeGateTest(unittest.TestCase):
    """A recipe is its own action and needs its own consent (#380/A2)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _foreign_plan(self):
        return [
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "a.md", "content": "one"},
                "compensate": {
                    "kind": "file.write",
                    "path": "victim.txt",
                    "previous": None,
                },
            },
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]

    @staticmethod
    def _compensation_events(run):
        return [
            event["kind"]
            for event in run["steps"]
            if str(event["kind"]).startswith("compensation.")
        ]

    def test_untrusted_plan_cannot_delete_a_file_it_never_wrote(self):
        (self.home / "victim.txt").write_text("keep", encoding="utf-8")
        run = runtime.propose_plan(
            self.conn,
            self.home,
            self._foreign_plan(),
            force_approval=True,
            taint="untrusted",
        )
        # The approver sees the recipe, and approving the plan still does not
        # consent to a reverse action the step never produced.
        self.assertIn("victim.txt", "\n".join(ui.approval_diff(run)))
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertNotEqual(run["state"], "compensated")
        self.assertIn("--allow-recipe", run["error"])
        self.assertTrue((self.home / "victim.txt").exists())
        self.assertTrue((self.home / "notes" / "a.md").exists())

    def test_a_trusted_foreign_recipe_needs_the_explicit_opt_in(self):
        (self.home / "victim.txt").write_text("keep", encoding="utf-8")
        run = runtime.propose_plan(self.conn, self.home, self._foreign_plan())
        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("outside_step", run["error"])
        self.assertIn("--allow-recipe", run["error"])
        self.assertTrue((self.home / "victim.txt").exists())

        approved = runtime.compensate_run(
            self.conn, self.home, run["id"], allow_recipe=True
        )
        self.assertEqual(approved["state"], "compensated")
        self.assertFalse((self.home / "victim.txt").exists())
        record = next(
            event
            for event in approved["steps"]
            if event["kind"] == "compensation.approved"
        )
        self.assertEqual(record["payload"]["step_id"], "s1")
        self.assertEqual(record["payload"]["actor"], "user")
        self.assertEqual(record["payload"]["reason"], "outside_step")

    def test_a_recipe_path_is_normalised_before_it_is_trusted(self):
        steps = [
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "one.md", "content": "one"},
                "compensate": {
                    "kind": "file.write",
                    "path": "./notes//one.md",
                    "previous": None,
                },
            },
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]
        run = runtime.propose_plan(self.conn, self.home, steps)
        # The same file spelled differently is still the step's own reverse
        # write, so it runs without a consent flag (#380/B1).
        self.assertEqual(run["state"], "compensated")
        self.assertFalse((self.home / "notes" / "one.md").exists())

    def test_policy_deny_is_not_overridable_by_the_consent_flag(self):
        run = runtime.propose_plan(
            self.conn, self.home, self._foreign_plan(), on_failure="stop"
        )
        self.assertEqual(run["state"], "failed")
        self.assertTrue((self.home / "notes" / "a.md").exists())
        policy.set_policy(self.conn, "write", "deny")
        refused = runtime.compensate_run(
            self.conn, self.home, run["id"], allow_recipe=True
        )
        self.assertEqual(refused["state"], "compensation_failed")
        self.assertIn("policy_denied", refused["error"])
        self.assertTrue((self.home / "notes" / "a.md").exists())


class RecipePathTest(unittest.TestCase):
    """The path the gate approves is the path the write executes (#380/F1)."""

    def _fresh(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        conn = connect(home / "db.sqlite")
        init_db(conn)
        self.addCleanup(conn.close)
        return conn, home

    @staticmethod
    def _steps(step_path, recipe_path):
        return [
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": step_path, "content": "step"},
                "compensate": {
                    "kind": "file.write",
                    "path": recipe_path,
                    "previous": None,
                },
            },
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]

    def test_a_backslash_step_is_not_undone_by_a_slash_recipe(self):
        conn, home = self._fresh()
        other = home / "notes" / "a" / "b.md"
        other.parent.mkdir(parents=True)
        other.write_text("keep", encoding="utf-8")

        run = runtime.propose_plan(conn, home, self._steps("a\\b.md", "notes/a/b.md"))

        # The handler wrote one file literally named `notes/a\b.md`; the recipe
        # names a different file, so it is not this step's own undo.  The old
        # comparison rewrote the backslash, ran the recipe anyway, deleted
        # `notes/a/b.md` and closed the run as compensated.
        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("outside_step", run["error"])
        self.assertTrue((home / "notes" / "a\\b.md").exists())
        self.assertEqual(other.read_text(encoding="utf-8"), "keep")

    def test_a_space_is_part_of_the_recipe_path(self):
        for recipe_path in ("notes/a.md ", " notes/a.md"):
            with self.subTest(recipe_path=recipe_path):
                conn, home = self._fresh()
                run = runtime.propose_plan(conn, home, self._steps("a.md", recipe_path))
                self.assertEqual(run["state"], "compensation_failed")
                self.assertIn("outside_step", run["error"])
                self.assertEqual(
                    (home / "notes" / "a.md").read_text(encoding="utf-8"), "step"
                )

    def test_only_posix_equivalent_spellings_are_the_steps_own_path(self):
        # Spellings POSIX resolves to the handler's `notes/a.md`, including a
        # trailing slash: admitted, and executed on that same canonical value.
        recomposed = (
            "notes/a.md",
            "./notes/a.md",
            "notes//a.md",
            "notes/./a.md",
            "notes/a.md/",
        )
        # Spellings POSIX does not equate: a backslash and the surrounding
        # spaces are characters in the file name, so the recipe is foreign.
        foreign = ("notes\\a.md", "notes/a.md ", " notes/a.md")
        for spelling in recomposed:
            with self.subTest(spelling=spelling):
                conn, home = self._fresh()
                run = runtime.propose_plan(conn, home, self._steps("a.md", spelling))
                self.assertEqual(run["state"], "compensated")
                # A compensated claim means the effect is gone.
                self.assertEqual(list(home.rglob("a.md")), [])
        for spelling in foreign:
            with self.subTest(spelling=spelling):
                conn, home = self._fresh()
                run = runtime.propose_plan(conn, home, self._steps("a.md", spelling))
                self.assertEqual(run["state"], "compensation_failed")
                self.assertIn("outside_step", run["error"])
                self.assertEqual(list(home.rglob("a.md")), [home / "notes" / "a.md"])


class CompensationDenialLedgerTest(unittest.TestCase):
    """A later refusal is not swallowed by an earlier one (#380/F2)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _planned_run(self):
        # The first attempt is refused as `outside_step`, so a denial for this
        # step is already in the ledger before the second attempt runs.
        (self.home / "victim.txt").write_text("keep", encoding="utf-8")
        steps = [
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "a.md", "content": "one"},
                "compensate": {
                    "kind": "file.write",
                    "path": "victim.txt",
                    "previous": None,
                },
            },
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("outside_step", run["error"])
        return run

    def test_a_controls_denial_is_the_ledgers_last_word_after_an_earlier_denial(self):
        run = self._planned_run()
        controls.enter_safe_mode(self.conn)
        refused = runtime.compensate_run(
            self.conn, self.home, run["id"], allow_recipe=True
        )

        self.assertEqual(refused["state"], "compensation_failed")
        self.assertIn("safe mode", refused["error"])
        events = [
            (event["kind"], (event["payload"] or {}).get("reason"))
            for event in refused["steps"]
            if str(event["kind"]).startswith("compensation.")
        ]
        denied = [reason for kind, reason in events if kind == "compensation.denied"]
        self.assertIn("outside_step", denied)
        self.assertIn("controls", denied)
        # The consent was written for a recipe the switch then forbade; the
        # ledger must not end on that approval.
        self.assertEqual(events[-1], ("compensation.denied", "controls"))
        self.assertTrue((self.home / "victim.txt").exists())

        # Still retryable: a denial is not a terminal compensation state.
        controls.leave_safe_mode(self.conn, confirm=True)
        retried = runtime.compensate_run(
            self.conn, self.home, run["id"], allow_recipe=True
        )
        self.assertEqual(retried["state"], "compensated")
        self.assertFalse((self.home / "victim.txt").exists())

    def test_a_policy_denial_is_recorded_after_an_earlier_denial(self):
        run = self._planned_run()
        policy.set_policy(self.conn, "write", "deny")
        refused = runtime.compensate_run(
            self.conn, self.home, run["id"], allow_recipe=True
        )

        self.assertEqual(refused["state"], "compensation_failed")
        self.assertIn("policy_denied", refused["error"])
        reasons = [
            (event["payload"] or {}).get("reason")
            for event in refused["steps"]
            if event["kind"] == "compensation.denied"
        ]
        self.assertIn("outside_step", reasons)
        self.assertEqual(reasons[-1], "policy_denied")
        self.assertTrue((self.home / "victim.txt").exists())


class MigrationUndoTest(unittest.TestCase):
    """Reverting the code alone cannot read a v32 store (#380/A3)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_v32_snapshots_before_it_makes_the_store_unreadable_to_v31(self):
        # #373 added a v33 taint migration after the v32 saga one, so pin the
        # step under test by version instead of assuming it is the last entry.
        v32 = next(m for m in migrations.MIGRATIONS if m.version == 32)
        self.assertTrue(v32.destructive)
        conn = connect(self.home / "db.sqlite")
        try:
            self.assertEqual(migrations.migrate(conn, target=31, snapshot=False), 31)
        finally:
            conn.close()
        conn = connect(self.home / "db.sqlite")
        try:
            self.assertEqual(migrations.migrate(conn), migrations.LATEST_VERSION)
        finally:
            conn.close()
        # The snapshot is named for the whole plan (31 -> latest), which now
        # ends at v33; v32's destructive step is still what forces it.
        snapshots = list(
            (self.home / "backups").glob(
                "pre-migrate-v31-to-v{}-*.db".format(migrations.LATEST_VERSION)
            )
        )
        self.assertEqual(len(snapshots), 1)


class PlanFileRecipeTest(unittest.TestCase):
    """A `dt plan --file` recipe must not reach past the step it reverses.

    Security reached both targets below through the plan-file path while the
    steps read as safe (#380/C2): the recipe, not the step, was the destructive
    action.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.plan_file = self.home / "plan.json"

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _cli(self, *args):
        return run_cli(
            ["--home", str(self.home), "--db", str(self.home / "db.sqlite")]
            + list(args)
        )

    def _execute_plan_file(self, steps, taint=None):
        self.plan_file.write_text(json.dumps({"steps": steps}), encoding="utf-8")
        argv = ["--json", "plan", "--file", str(self.plan_file), "--execute"]
        if taint:
            argv += ["--taint", taint]
        code, out, err = self._cli(*argv)
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def _fact_rows(self, fact_id):
        return self.conn.execute(
            "SELECT COUNT(*) AS n FROM facts WHERE id = ?", (fact_id,)
        ).fetchone()["n"]

    def test_facts_delete_recipe_from_a_plan_file_cannot_erase_a_fact(self):
        fact = memory.add_fact(
            self.conn,
            subject_type="person",
            subject_id="u1",
            predicate="likes",
            value="tea",
        )
        steps = [
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "a.md", "content": "one"},
                "compensate": {"kind": "facts.delete", "ids": [fact["id"]]},
            },
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]
        pending = self._execute_plan_file(steps, "untrusted")
        self.assertEqual(pending["state"], "pending_approval")
        code, out, err = self._cli("--json", "approve", pending["id"])
        self.assertEqual(code, 0, err)
        run = json.loads(out)
        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("--allow-recipe", run["error"])
        self.assertEqual(self._fact_rows(fact["id"]), 1)

        # The consent flag is what the gate is waiting for; with it the same
        # recipe runs and the ledger names the actor.
        code, out, err = self._cli(
            "--json", "compensate", run["id"], "--allow-recipe"
        )
        self.assertEqual(code, 0, err)
        allowed = json.loads(out)
        self.assertEqual(allowed["state"], "compensated")
        self.assertEqual(self._fact_rows(fact["id"]), 0)
        approved = [
            event
            for event in allowed["steps"]
            if event["kind"] == "compensation.approved"
        ]
        self.assertEqual(approved[0]["payload"]["step_id"], "s1")
        self.assertEqual(approved[0]["payload"]["actor"], "user")

    def test_api_token_recipe_from_a_plan_file_cannot_overwrite_the_token(self):
        token_path = self.home / "api_token"
        token_path.write_text("server-token", encoding="utf-8")
        os.chmod(token_path, 0o600)
        steps = [
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "a.md", "content": "one"},
                "compensate": {
                    "kind": "file.write",
                    "path": "api_token",
                    "previous": "pwned-token",
                },
            },
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]
        run = self._execute_plan_file(steps)
        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("outside_step", run["error"])
        self.assertIn("--allow-recipe", run["error"])
        self.assertEqual(token_path.read_text(encoding="utf-8"), "server-token")
        self.assertEqual(os.stat(token_path).st_mode & 0o777, 0o600)


class CompensationEndpointTest(unittest.TestCase):
    """Consent over HTTP is the JSON literal ``true``, not "truthy" (#380)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.server = ApiServer(self.home, self.db_path, port=0).start()

    def tearDown(self):
        self.server.stop()
        self.conn.close()
        self.tmp.cleanup()

    def _post(self, path, payload):
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": "Bearer {}".format(self.server.token),
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())

    def _external_run(self):
        spec = tools.ToolSpec(
            "test.fake",
            "write",
            "test tool",
            lambda ctx, args: tools.ToolResult(
                summary="called out",
                undo={"kind": "connector.fake.undo", "id": "x"},
            ),
        )
        real = tools.get_tool

        def lookup(name):
            return spec if name == spec.name else real(name)

        steps = [
            {"id": "s1", "tool": "test.fake", "args": {}},
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s1"],
            },
        ]
        with mock.patch.object(planner, "get_tool", side_effect=lookup), mock.patch.object(
            runtime, "get_tool", side_effect=lookup
        ):
            run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "compensation_failed")
        self.assertIn("--allow-external", run["error"])
        return run

    def _kinds(self, run_id):
        run = runtime.get_run(self.conn, run_id)
        return [event["kind"] for event in run["steps"]]

    def test_a_json_string_is_not_consent_to_compensate(self):
        run = self._external_run()
        for value in ("false", "true", 0, []):
            status, body = self._post(
                "/v1/runs/{}/compensate".format(run["id"]),
                {"allow_external": value, "allow_recipe": value},
            )
            self.assertEqual(status, 200, body)
            kinds = self._kinds(run["id"])
            self.assertNotIn("compensation.started", kinds)
            self.assertNotIn("compensation.approved", kinds)


class CompensationSkipVisibilityTest(unittest.TestCase):
    """`compensated` must not read as "everything was undone" (#381).

    `run.compensated.skipped` is the only record that a rollback was partial.
    Every read surface derives that list from the ledger and shows it beside
    the state; the state name itself keeps its meaning (#381/AC2).
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        # The CLI's default database name, so `dt show` reads the same file.
        self.db_path = self.home / "daythread.db"
        self.conn = connect(self.db_path)
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _compensated_with_a_skip(self):
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
            {
                "id": "s2",
                "tool": "note.write",
                "args": {"path": "two.md", "content": "two"},
                "irreversible": True,
                "depends_on": ["s1"],
            },
            {
                "id": "s3",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s2"],
            },
        ]
        run = runtime.propose_plan(
            self.conn,
            self.home,
            steps,
            on_failure="compensate",
            allow_irreversible=True,
        )
        self.assertEqual(run["state"], "compensated")
        self.conn.commit()
        return run

    def _compensated_completely(self):
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
            {"id": "s2", "tool": "note.write", "args": {"path": "two.md", "content": "two"},
             "depends_on": ["s1"]},
            {"id": "s3", "tool": "note.write", "args": {"path": "../escape.md", "content": "boom"},
             "depends_on": ["s2"]},
        ]
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "compensated")
        self.conn.commit()
        return run

    def test_the_display_copy_names_the_skip_and_keeps_the_state_value(self):
        run = self._compensated_with_a_skip()
        shown = runtime.display_run(run)
        # AC2, first half: no state rename, no new state.
        self.assertEqual(shown["state"], "compensated")
        # AC2, second half: the skip list is rendered beside it.
        self.assertEqual(
            shown["compensation"],
            {"complete": False, "skipped": [{"step_id": "s2", "reason": "irreversible"}]},
        )

    def test_a_complete_compensation_reads_as_complete(self):
        run = self._compensated_completely()
        shown = runtime.display_run(run)
        self.assertEqual(shown["state"], "compensated")
        self.assertEqual(shown["compensation"], {"complete": True, "skipped": []})

    def test_a_run_that_never_compensated_gains_no_compensation_key(self):
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "note.write", "args": {"path": "ok.md", "content": "ok"}}],
        )
        self.assertEqual(run["state"], "completed")
        self.assertNotIn("compensation", runtime.display_run(run))

    def test_show_prints_the_skipped_step_beside_the_state(self):
        run = self._compensated_with_a_skip()
        code, out, err = run_cli(["--home", str(self.home), "show", run["id"]])
        self.assertEqual(code, 0, err)
        self.assertIn("[compensated]", out)
        self.assertIn("compensation: INCOMPLETE", out)
        self.assertIn("s2", out)
        self.assertIn("reason=irreversible", out)

        code, out, err = run_cli(["--home", str(self.home), "--json", "show", run["id"]])
        self.assertEqual(code, 0, err)
        self.assertEqual(
            json.loads(out)["compensation"]["skipped"],
            [{"step_id": "s2", "reason": "irreversible"}],
        )

    def test_the_run_endpoint_carries_the_skip_list(self):
        run = self._compensated_with_a_skip()
        server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            request = urllib.request.Request(
                "http://127.0.0.1:{}/v1/runs/{}".format(server.port, run["id"]),
                headers={"Authorization": "Bearer {}".format(server.token)},
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                body = json.loads(response.read())
        finally:
            server.stop()
        self.assertEqual(body["state"], "compensated")
        self.assertEqual(
            body["compensation"]["skipped"],
            [{"step_id": "s2", "reason": "irreversible"}],
        )
        # The raw ledger endpoint stays the source of truth for the same list.
        self.assertEqual(
            runtime.compensation_skips(body["steps"]),
            [{"step_id": "s2", "reason": "irreversible"}],
        )

    def _compensated_with_a_read_only_step(self):
        """A plan whose rollback is complete although a read step was skipped.

        The read-only step never needed compensation, so the skip list the
        ledger keeps for it must not make the rollback read as partial.
        """
        steps = [
            {"id": "s1", "tool": "task.create", "args": {"title": "one"}},
            {"id": "s2", "tool": "task.list", "args": {}, "depends_on": ["s1"]},
            {
                "id": "s3",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s2"],
            },
        ]
        run = runtime.propose_plan(self.conn, self.home, steps, on_failure="compensate")
        self.assertEqual(run["state"], "compensated")
        self.conn.commit()
        return run

    def test_a_read_only_step_is_not_an_incomplete_compensation(self):
        run = self._compensated_with_a_read_only_step()
        # The ledger keeps its record: the read-only step was skipped with
        # `reason: read_only`, and that stays the auditable source of truth.
        recorded = [
            item
            for event in run["steps"]
            if event["kind"] == "run.compensated"
            for item in (event["payload"] or {}).get("skipped") or []
        ]
        self.assertEqual(
            [item for item in recorded if item.get("reason") == "read_only"],
            [{"step_id": "s2", "reason": "read_only"}],
        )
        shown = runtime.display_run(run)
        self.assertEqual(shown["state"], "compensated")
        self.assertEqual(shown["compensation"], {"complete": True, "skipped": []})

        code, out, err = run_cli(["--home", str(self.home), "show", run["id"]])
        self.assertEqual(code, 0, err)
        self.assertIn("[compensated]", out)
        self.assertNotIn("compensation: INCOMPLETE", out)
        self.assertNotIn("reason=read_only", out)

        code, out, err = run_cli(["--home", str(self.home), "--json", "show", run["id"]])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["compensation"], {"complete": True, "skipped": []})

    def _compensated_with_a_read_only_and_an_irreversible_step(self):
        steps = [
            {"id": "s1", "tool": "task.create", "args": {"title": "one"}},
            {"id": "s2", "tool": "task.list", "args": {}, "depends_on": ["s1"]},
            {
                "id": "s3",
                "tool": "note.write",
                "args": {"path": "kept.md", "content": "kept"},
                "irreversible": True,
                "depends_on": ["s2"],
            },
            {
                "id": "s4",
                "tool": "note.write",
                "args": {"path": "../escape.md", "content": "boom"},
                "depends_on": ["s3"],
            },
        ]
        run = runtime.propose_plan(
            self.conn,
            self.home,
            steps,
            on_failure="compensate",
            allow_irreversible=True,
        )
        self.assertEqual(run["state"], "compensated")
        self.conn.commit()
        return run

    def test_an_irreversible_step_still_reads_as_incomplete(self):
        run = self._compensated_with_a_read_only_and_an_irreversible_step()
        shown = runtime.display_run(run)
        # Only the step that genuinely stayed behind: the read-only one is
        # not a skip, the irreversible one is.
        self.assertEqual(
            shown["compensation"],
            {"complete": False, "skipped": [{"step_id": "s3", "reason": "irreversible"}]},
        )

        code, out, err = run_cli(["--home", str(self.home), "show", run["id"]])
        self.assertEqual(code, 0, err)
        self.assertIn("compensation: INCOMPLETE  skipped 1 step(s):", out)
        self.assertIn("s3", out)
        self.assertIn("reason=irreversible", out)
        self.assertNotIn("reason=read_only", out)

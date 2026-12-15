"""Meta-tests for the chaos scenario runner (#546).

A green runner proves nothing by itself, so these tests stage stubs that are
deliberately wrong and assert the invariants catch them, then check the
retention and exit-code contract from outside the process where it matters.
"""

import contextlib
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from daythread import runtime
from tests.chaos import harness

REPO = Path(__file__).resolve().parents[1]
SCENARIOS = REPO / "bench" / "chaos" / "scenarios"


def _load(name):
    """The raw JSON, for tests that mutate it before validating."""
    return json.loads((SCENARIOS / (name + ".json")).read_text(encoding="utf-8"))


def _scenario(name):
    return harness.load_scenario(SCENARIOS / (name + ".json"))


def _approve_then_die(drop):
    """A body shaped like the shipped crash scenarios, killed before step s2.

    ``drop`` commits ``DELETE FROM run_steps WHERE seq >= 3`` from inside the
    product at the fault point, after the body's own snapshot and before the
    kill; the control run does exactly the same without the delete.
    """

    def body(ctx, handle):
        run = runtime.propose_plan(
            ctx.conn, ctx.home, harness.NOTE_STEPS, force_approval=True
        )
        ctx.run_id = run["id"]
        ctx.observe()
        original = runtime._execute_step

        def execute(conn, home, run, step, *args, **kwargs):
            if step.get("id") == "s2":
                if drop:
                    conn.execute(
                        "DELETE FROM run_steps WHERE run_id = ? AND seq >= 3",
                        (ctx.run_id,),
                    )
                    conn.commit()
                raise harness.crash.ProcessKilled("killed before s2")
            return original(conn, home, run, step, *args, **kwargs)

        with mock.patch.object(runtime, "_execute_step", execute):
            runtime.approve(ctx.conn, ctx.home, run["id"])

    return body


def _stub_spec(invariant, **overrides):
    spec = {
        "name": "stub",
        "fault": "network",
        "point": "connection_fault",
        "invariant": [invariant],
        "expect": "pass",
        "asserts": ["counter:webhooks.ingested"],
    }
    spec.update(overrides)
    return spec


class ScenarioSetTest(unittest.TestCase):
    def test_every_checked_in_scenario_loads_with_a_unique_name(self):
        paths = sorted(SCENARIOS.glob("*.json"))
        self.assertGreaterEqual(len(paths), 4)
        names = [harness.load_scenario(path)["name"] for path in paths]
        self.assertEqual(len(names), len(set(names)), names)


class ContractTest(unittest.TestCase):
    def test_a_pass_scenario_uses_a_real_sqlite_file_and_leaves_the_tree_alone(self):
        before = harness.repository_snapshot(REPO)
        outcome = harness.run_scenario(_scenario("network-refused"))
        self.assertEqual(outcome.exit_code, 0, outcome.record())
        self.assertEqual(outcome.result, "pass")
        self.assertTrue(outcome.db_is_file)
        self.assertNotEqual(str(outcome.db_path), ":memory:")
        self.assertEqual(harness.repository_snapshot(REPO), before)

    def test_the_unset_flag_refuses_before_anything_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                key: value
                for key, value in os.environ.items()
                if key != harness.ENV_FLAG
            }
            env["TMPDIR"] = tmp
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tests.chaos.harness",
                    str(SCENARIOS / "network-refused.json"),
                ],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "")
            self.assertIn(harness.ENV_FLAG, proc.stderr)
            self.assertIn("no-ops", proc.stderr)
            self.assertEqual(os.listdir(tmp), [])


class MetaTest(unittest.TestCase):
    def test_a_non_idempotent_stub_is_caught(self):
        def idempotent(ctx, handle):
            ctx.effect("delivery", "ada@example.test")

        control = harness.run_scenario(
            _stub_spec("no_duplicate_effect"), work=idempotent, inject=False
        )
        self.assertEqual(control.exit_code, 0, control.record())

        def non_idempotent(ctx, handle):
            ctx.effect("delivery", "ada@example.test")
            ctx.effect("delivery", "ada@example.test")

        caught = harness.run_scenario(
            _stub_spec("no_duplicate_effect"), work=non_idempotent, inject=False
        )
        self.assertEqual(caught.result, "fail")
        self.assertEqual(caught.exit_code, 4)
        self.assertEqual(caught.invariant, "no_duplicate_effect")
        self.assertIn("more than once", caught.detail)

    def test_a_stub_that_loses_a_committed_row_is_caught(self):
        def keep(ctx, handle):
            run = runtime.propose_plan(
                ctx.conn, ctx.home, harness.NOTE_STEPS, force_approval=True
            )
            ctx.run_id = run["id"]
            ctx.observe()

        control = harness.run_scenario(
            _stub_spec("ledger_preserved"), work=keep, inject=False
        )
        self.assertEqual(control.exit_code, 0, control.record())

        def lose(ctx, handle):
            keep(ctx, handle)
            ctx.conn.execute(
                "DELETE FROM run_steps WHERE run_id = ?", (ctx.run_id,)
            )
            ctx.conn.commit()

        caught = harness.run_scenario(
            _stub_spec("ledger_preserved"), work=lose, inject=False
        )
        self.assertEqual(caught.result, "fail")
        self.assertEqual(caught.exit_code, 4)
        self.assertEqual(caught.invariant, "ledger_preserved")
        self.assertIn("lost committed ledger rows", caught.detail)
        # AC8: the report names the invariant, and the home plus its SQLite
        # file are still on disk for the operator.
        self.assertTrue(caught.home_kept)
        self.assertTrue(Path(caught.home).is_dir())
        self.assertTrue(Path(caught.db_path).is_file())

    def test_a_crash_that_lost_a_committed_row_is_caught(self):
        """The invariant must run on the killed path, not only on ``pass``."""

        def lose_then_die(ctx, handle):
            run = runtime.propose_plan(
                ctx.conn, ctx.home, harness.NOTE_STEPS, force_approval=True
            )
            ctx.run_id = run["id"]
            ctx.observe()
            ctx.conn.execute("DELETE FROM run_steps WHERE run_id = ?", (ctx.run_id,))
            ctx.conn.commit()
            raise harness.crash.ProcessKilled("killed after losing a committed row")

        caught = harness.run_scenario(
            _stub_spec("ledger_preserved"), work=lose_then_die, inject=False
        )
        self.assertEqual(caught.exit_code, 4, caught.record())
        self.assertEqual(caught.reason, "invariant_violated")
        self.assertEqual(caught.invariant, "ledger_preserved")
        self.assertIn("lost committed ledger rows", caught.detail)
        self.assertIn("crashed:", caught.detail)
        self.assertTrue(caught.home_kept)

    def test_a_loss_committed_between_the_snapshot_and_the_fault_is_caught(self):
        """The window must reach the last commit before the fault, not stop at observe()."""

        caught = harness.run_scenario(
            _stub_spec("ledger_preserved", expect="fail", expect_reason="crashed"),
            work=_approve_then_die(drop=True),
            inject=False,
        )
        record = caught.record()
        self.assertEqual(record["exit"], 4, record)
        self.assertEqual(record["reason"], "invariant_violated")
        self.assertEqual(record["invariant"], "ledger_preserved")
        self.assertIn("lost committed ledger rows", record["detail"])
        # approve's step rows are in scope: seven rows were committed when the
        # product dropped the ledger to three, so the comparison must see seven.
        self.assertEqual(record["observed_rows"], 7, record)
        self.assertEqual(record["final_rows"], 3, record)

    def test_the_same_run_without_the_loss_stays_green(self):
        """The control must differ from the loss, not produce the same record."""

        control = harness.run_scenario(
            _stub_spec("ledger_preserved", expect="fail", expect_reason="crashed"),
            work=_approve_then_die(drop=False),
            inject=False,
        )
        record = control.record()
        self.assertEqual(record["exit"], 1, record)
        self.assertEqual(record["reason"], "crashed")
        self.assertEqual(record["invariant"], "")
        self.assertEqual(record["observed_rows"], record["final_rows"], record)

    def test_a_committed_row_rewritten_in_place_counts_as_a_loss(self):
        """Preserved means the same row, not only the same (kind, step_id)."""

        def rewrite_then_finish(ctx, handle):
            run = runtime.propose_plan(
                ctx.conn, ctx.home, harness.NOTE_STEPS, force_approval=True
            )
            ctx.run_id = run["id"]
            ctx.observe()
            ctx.conn.execute(
                "UPDATE run_steps SET hash = 'rewritten' WHERE run_id = ? AND seq = 0",
                (ctx.run_id,),
            )
            ctx.conn.commit()

        caught = harness.run_scenario(
            _stub_spec("ledger_preserved"), work=rewrite_then_finish, inject=False
        )
        record = caught.record()
        self.assertEqual(record["exit"], 4, record)
        self.assertEqual(record["invariant"], "ledger_preserved")
        self.assertIn("lost committed ledger rows", record["detail"])

    def test_a_run_that_never_snapshots_cannot_pass_ledger_preserved(self):
        """A completed run must not compare the store against itself."""

        def delete_without_observe(ctx, handle):
            run = runtime.propose_plan(
                ctx.conn, ctx.home, harness.NOTE_STEPS, force_approval=True
            )
            ctx.run_id = run["id"]
            ctx.conn.execute("DELETE FROM run_steps WHERE run_id = ?", (ctx.run_id,))
            ctx.conn.commit()

        caught = harness.run_scenario(
            _stub_spec("ledger_preserved"), work=delete_without_observe, inject=False
        )
        self.assertEqual(caught.exit_code, 4, caught.record())
        self.assertEqual(caught.reason, "invariant_violated")
        self.assertEqual(caught.invariant, "ledger_preserved")
        self.assertIn("snapshotted", caught.detail)
        self.assertTrue(caught.home_kept)

    def test_a_runner_taken_snapshot_cannot_pass_ledger_preserved(self):
        """The runner's post-fault backstop is not a pre-fault snapshot."""

        def commit_then_die_without_observing(ctx, handle):
            run = runtime.propose_plan(
                ctx.conn, ctx.home, harness.NOTE_STEPS, force_approval=True
            )
            ctx.run_id = run["id"]
            raise harness.crash.ProcessKilled("killed without taking a snapshot")

        caught = harness.run_scenario(
            _stub_spec("ledger_preserved"),
            work=commit_then_die_without_observing,
            inject=False,
        )
        record = caught.record()
        self.assertEqual(record["exit"], 4, record)
        self.assertEqual(record["reason"], "invariant_violated")
        self.assertEqual(record["invariant"], "ledger_preserved")
        # The runner snapshotted rows, so this cannot be the empty-ledger
        # branch: the provenance is what marks the snapshot unusable.
        self.assertEqual(record["observed_by"], "runner", record)
        self.assertGreater(record["observed_rows"], 0, record)
        self.assertEqual(record["observed_rows"], record["final_rows"], record)
        self.assertIn("runner", record["detail"])
        self.assertTrue(record["home_kept"])

    def test_an_observer_with_no_committed_rows_is_reported(self):
        """The body branch still refuses an empty pre-fault ledger."""

        def observe_before_any_commit(ctx, handle):
            ctx.observe()

        caught = harness.run_scenario(
            _stub_spec("ledger_preserved"),
            work=observe_before_any_commit,
            inject=False,
        )
        record = caught.record()
        self.assertEqual(record["exit"], 4, record)
        self.assertEqual(record["invariant"], "ledger_preserved")
        self.assertEqual(record["observed_by"], "body", record)
        self.assertIn("no committed rows", record["detail"])

    def test_a_body_error_does_not_satisfy_expect_fail(self):
        """A typo in a scenario body is not the fault the file declares."""

        def typo(ctx, handle):
            raise TypeError("no such attribute")

        caught = harness.run_scenario(
            _stub_spec(
                "no_duplicate_effect", expect="fail", expect_reason="crashed"
            ),
            work=typo,
            inject=False,
        )
        record = caught.record()
        self.assertEqual(record["exit"], 4, record)
        self.assertEqual(record["reason"], "unexpected_failure")
        self.assertIn("crashed", record["detail"])
        self.assertIn("no such attribute", record["detail"])


class KilledRunTest(unittest.TestCase):
    def test_a_crashed_run_still_checks_the_always_checked_invariant(self):
        forced = {"home_isolated": lambda ctx: "forced for this test"}
        with mock.patch.dict(harness.INVARIANTS, forced):
            outcome = harness.run_scenario(_scenario("crash-between-steps"))
        record = outcome.record()
        self.assertEqual(record["result"], "fail")
        self.assertEqual(record["exit"], 4, record)
        self.assertEqual(record["reason"], "invariant_violated")
        self.assertEqual(record["invariant"], "home_isolated")
        self.assertIn("home_isolated", record["detail"])
        self.assertIn("crashed:", record["detail"])
        self.assertIn("home_isolated", record["invariants_checked"])
        self.assertIn("ledger_preserved", record["invariants_checked"])

    def test_a_crash_snapshots_the_ledger_before_the_fault(self):
        outcome = harness.run_scenario(_scenario("crash-between-steps"))
        record = outcome.record()
        self.assertEqual(record["reason"], "crashed")
        self.assertEqual(record["exit"], 1)
        self.assertEqual(record["observed_by"], "body", record)
        self.assertGreater(record["observed_rows"], 0, record)
        # The snapshot is extended at every commit, so it reaches the rows
        # approve committed and ends at the last commit before the fault.
        self.assertEqual(record["observed_rows"], record["final_rows"], record)
        self.assertIn("ledger_preserved", record["invariants_checked"])
        self.assertIn("home_isolated", record["invariants_checked"])
        self.assertTrue(record["home_kept"])

    def test_the_delivery_scenario_crashes_after_one_effect(self):
        outcome = harness.run_scenario(_scenario("crash-after-delivery"))
        record = outcome.record()
        self.assertEqual(record["reason"], "crashed")
        self.assertEqual(record["exit"], 1)
        self.assertEqual(record["expect_reason"], "crashed", record)
        self.assertTrue(record["home_kept"])
        self.assertEqual(record["effect_count"], 1, record)
        self.assertIn("ledger_preserved", record["invariants_checked"])


class ValidationTest(unittest.TestCase):
    def test_expect_fail_requires_a_declared_reason(self):
        spec = _load("crash-after-delivery")
        spec.pop("expect_reason")
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(spec, "bench/chaos/scenarios/broken.json")
        message = str(caught.exception)
        self.assertIn("needs 'expect_reason'", message)
        self.assertIn("crashed", message)

    def test_expect_reason_is_refused_without_expect_fail(self):
        spec = _load("network-refused")
        spec["expect_reason"] = "crashed"
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(spec, "bench/chaos/scenarios/broken.json")
        self.assertIn("only applies to expect: fail", str(caught.exception))

    def test_an_unknown_expect_reason_is_refused(self):
        spec = _load("crash-after-delivery")
        spec["expect_reason"] = "typo"
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(spec, "bench/chaos/scenarios/broken.json")
        self.assertIn("'typo'", str(caught.exception))

    def test_a_scenario_without_an_invariant_is_rejected(self):
        spec = _load("crash-between-steps")
        spec.pop("invariant")
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(spec, "bench/chaos/scenarios/broken.json")
        message = str(caught.exception)
        self.assertIn("invariant", message)
        self.assertIn("bench/chaos/scenarios/broken.json", message)

    def _main(self, path):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {harness.ENV_FLAG: "1"}):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = harness.main([str(path)])
        return code, out.getvalue(), err.getvalue()

    def test_invalid_inputs_exit_2_with_the_value_the_set_and_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            fault = _load("network-refused")
            fault["fault"] = "meltdown"
            point = _load("network-refused")
            point["point"] = "nope"
            for name, spec, needles in (
                ("fault.json", fault, ("'meltdown'", "accepted:")),
                ("point.json", point, ("'nope'", "exposes:")),
            ):
                path = Path(tmp) / name
                path.write_text(json.dumps(spec), encoding="utf-8")
                code, stdout, stderr = self._main(path)
                self.assertEqual(code, 2, stderr)
                self.assertEqual(stdout, "")
                for needle in needles:
                    self.assertIn(needle, stderr)
                self.assertIn(str(path), stderr)

    def test_a_missing_scenario_file_is_a_usage_error(self):
        proc = subprocess.run(
            [sys.executable, "-m", "tests.chaos.harness", "does-not-exist.json"],
            cwd=str(REPO),
            env=dict(os.environ, **{harness.ENV_FLAG: "1"}),
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not found", proc.stderr)


class PlatformTest(unittest.TestCase):
    def test_an_unsupported_fault_is_recorded_and_exits_3(self):
        decline = harness.unsupported_point("no monotonic source on this platform")
        with mock.patch.object(harness.POINTS["frozen_egress_clock"], "opener", decline):
            outcome = harness.run_scenario(_scenario("clock-frozen-egress"))
        self.assertEqual(outcome.result, "unsupported")
        self.assertEqual(outcome.exit_code, 3)
        self.assertIn("monotonic", outcome.detail)
        self.assertTrue(outcome.home_kept)


class RetentionTest(unittest.TestCase):
    def test_a_crash_keeps_an_absolute_home_with_its_sqlite_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env[harness.ENV_FLAG] = "1"
            env["TMPDIR"] = tmp
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tests.chaos.harness",
                    str(SCENARIOS / "crash-between-steps.json"),
                ],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            record = json.loads(proc.stdout.strip().splitlines()[-1])
            home = Path(record["home"])
            self.assertTrue(record["home_kept"])
            self.assertEqual(record["result"], "fail")
            self.assertTrue(home.is_absolute())
            self.assertTrue(home.is_dir())
            self.assertNotIn(harness.default_repo_root().resolve(), home.parents)
            self.assertEqual(Path(record["db"]).parent, home)
            self.assertTrue(Path(record["db"]).is_file())
            self.assertGreater(record["ledger_rows"], 0, record)

            connection = sqlite3.connect(str(record["db"]))
            try:
                self.assertEqual(
                    connection.execute("PRAGMA integrity_check").fetchone()[0], "ok"
                )
                self.assertGreater(
                    connection.execute("SELECT count(*) FROM run_steps").fetchone()[0],
                    0,
                )
                state = connection.execute("SELECT state FROM runs").fetchone()[0]
            finally:
                connection.close()
            self.assertEqual(state, "running")

    @unittest.skipUnless(hasattr(signal, "SIGALRM"), "needs SIGALRM")
    def test_a_timeout_is_reported_and_keeps_the_home(self):
        def slow(ctx, handle):
            time.sleep(2.0)

        outcome = harness.run_scenario(
            _stub_spec("home_isolated"), work=slow, inject=False, timeout=0.1
        )
        self.assertEqual(outcome.reason, "timeout")
        self.assertNotEqual(outcome.exit_code, 0)
        self.assertTrue(outcome.home_kept)
        self.assertTrue(Path(outcome.home).is_dir())


if __name__ == "__main__":
    unittest.main()

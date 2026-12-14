"""Bounded parallel DAG execution with deterministic ledger commits (#58, D01)."""

import io
import random
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from daythread import budgets, memory, runtime
from daythread.db import connect, init_db, set_setting
from daythread.tools import TOOLS, ToolResult, ToolSpec


class ParallelRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self._tools = dict(TOOLS)

        def sleeper(ctx, args):
            time.sleep(float(args.get("seconds", 0.2)))
            return ToolResult("slept", data={"seconds": args.get("seconds")})

        def boom(ctx, args):
            raise RuntimeError("branch failed")

        TOOLS["test.sleep"] = ToolSpec("test.sleep", "read", "sleep", sleeper, "test")
        def spend(ctx, args):
            budgets.record_model_usage(
                ctx.conn,
                ctx.run_id,
                args.get("label"),
                "test",
                "test-model",
                600,
                400,
            )
            return ToolResult("spent", data={"tokens": 1000})

        TOOLS["test.boom"] = ToolSpec("test.boom", "read", "fails", boom, "test")
        TOOLS["test.spend"] = ToolSpec("test.spend", "read", "spend", spend, "test")
        # The tool bills its tokens inside the step, so its launch-time
        # estimate is zero (#290): exactly the case the scheduler cannot see.
        previous = budgets.TOOL_ESTIMATES.get("test.spend")
        budgets.TOOL_ESTIMATES["test.spend"] = {
            "tool_calls": 1,
            "egress_bytes": 0,
            "seconds": 0.01,
            "tokens": 0,
        }
        self.addCleanup(self._restore_estimate, previous)

    def tearDown(self):
        TOOLS.clear()
        TOOLS.update(self._tools)
        self.conn.close()
        self.tmp.cleanup()

    def run_plan(self, steps, budget=None):
        return runtime.propose_plan(self.conn, self.home, steps, budget=budget)

    def ledger(self, run):
        return [
            (step["kind"], step["payload"].get("step_id"))
            for step in run["steps"]
            if step["kind"] in ("step.started", "step.succeeded", "step.failed")
        ]


    @staticmethod
    def _restore_estimate(previous):
        if previous is None:
            budgets.TOOL_ESTIMATES.pop("test.spend", None)
        else:
            budgets.TOOL_ESTIMATES["test.spend"] = previous

    def _spend_steps(self, count):
        steps = []
        for index in range(count):
            steps.append(
                {
                    "id": "s{}".format(index + 1),
                    "tool": "test.spend",
                    "args": {"label": "s{}".format(index + 1)},
                }
            )
        return steps

    def test_token_cap_wave_stops_at_one_step_like_serial(self):
        # #290 probe: four steps that each record 1000 tokens against a 1000
        # token cap.  Serial stops after the first step; parallel must not
        # report "completed" with 4000.
        set_setting(self.conn, "runtime.max_parallel", "4")
        run = self.run_plan(self._spend_steps(4), budget={"max_tokens": 1000})
        used = budgets.used(self.conn, run["id"])
        self.assertEqual(run["state"], "failed")
        self.assertEqual(used["tokens"], 1000.0)
        started = [
            step for step in run["steps"] if step["kind"] == "step.started"
        ]
        self.assertEqual(len(started), 1)

    def test_parallel_is_never_stricter_than_serial_on_tokens(self):
        set_setting(self.conn, "runtime.max_parallel", "4")
        parallel = self.run_plan(self._spend_steps(4), budget={"max_tokens": 3000})
        set_setting(self.conn, "runtime.max_parallel", "1")
        serial = self.run_plan(self._spend_steps(4), budget={"max_tokens": 3000})
        self.assertEqual(parallel["state"], serial["state"])
        self.assertEqual(
            budgets.used(self.conn, parallel["id"])["tokens"],
            budgets.used(self.conn, serial["id"])["tokens"],
        )

    def test_token_launch_width_never_double_charges(self):
        set_setting(self.conn, "runtime.max_parallel", "4")
        run = self.run_plan(self._spend_steps(4), budget={"max_tokens": 5000})
        self.assertEqual(run["state"], "completed")
        used = budgets.used(self.conn, run["id"])
        self.assertEqual(used["tokens"], 4000.0)
        self.assertEqual(used["steps"], 4.0)

    def test_independent_steps_overlap(self):
        # #554: any wall-clock ratio measures the host as much as the runtime.
        # A fixed 0.35 s bound failed at 0.371 s on a loaded runner, and even
        # the serial-versus-parallel ratio can flip when one of the two runs
        # alone gets hit by a scheduler stall.  Assert the interleaving itself
        # and keep the clock out of the pass/fail decision: both steps meet at
        # a barrier that releases only when both are inside the tool, so the
        # assertion fails whenever the scheduler runs them one after another,
        # however loaded the machine is.  The barrier timeout is a liveness
        # bound, not a timing threshold: it is reached only on the failing
        # path, where the peer never arrives.
        set_setting(self.conn, "runtime.max_parallel", "2")
        rendezvous = threading.Barrier(2, timeout=10)
        intervals = []
        lock = threading.Lock()

        def meeting(ctx, args):
            entered = time.monotonic()
            try:
                rendezvous.wait()
            except threading.BrokenBarrierError:
                raise RuntimeError(
                    "the peer step never started: independent steps did not "
                    "overlap"
                )
            left = time.monotonic()
            with lock:
                intervals.append((args.get("id"), entered, left))
            return ToolResult("met", data={"id": args.get("id")})

        TOOLS["test.meet"] = ToolSpec("test.meet", "read", "meets", meeting, "test")
        run = self.run_plan(
            [
                {"id": "s1", "tool": "test.meet", "args": {"id": "s1"}},
                {"id": "s2", "tool": "test.meet", "args": {"id": "s2"}},
            ]
        )
        self.assertEqual(
            run["state"],
            "completed",
            "the run did not complete: {}".format(run.get("error")),
        )
        self.assertEqual(len(intervals), 2, "a step never reached the barrier")
        first, second = sorted(intervals, key=lambda item: item[1])
        # The direct record the ratio was standing in for: the later step was
        # already running while the earlier one was still inside its tool.
        self.assertLess(
            second[1],
            first[2],
            "step {} started after step {} had finished; the two intervals did "
            "not overlap".format(second[0], first[0]),
        )

    def test_ids_that_sort_before_their_parent_still_complete(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        # "a" sorts before its parent "z": a flat id sort would block z's
        # replay, so commit order has to be topological.
        run = self.run_plan(
            [
                {"id": "z", "tool": "test.sleep", "args": {"seconds": 0.05}},
                {"id": "a", "tool": "test.sleep", "args": {"seconds": 0.02}, "depends_on": ["z"]},
            ]
        )
        self.assertEqual(run["state"], "completed")
        self.assertEqual(
            tuple(self.ledger(run)),
            (
                ("step.started", "z"),
                ("step.succeeded", "z"),
                ("step.started", "a"),
                ("step.succeeded", "a"),
            ),
        )

    def test_ledger_order_is_topological_not_completion_order(self):
        # 20 runs of one shape with a randomised root duration: the ledger
        # order must not follow which branch finished first.
        set_setting(self.conn, "runtime.max_parallel", "2")
        orders = set()
        for _ in range(20):
            root_seconds = random.choice([0.02, 0.2])
            run = self.run_plan(
                [
                    {"id": "z", "tool": "test.sleep", "args": {"seconds": root_seconds}},
                    {"id": "a", "tool": "test.sleep", "args": {"seconds": 0.02}, "depends_on": ["z"]},
                ]
            )
            self.assertEqual(run["state"], "completed")
            orders.add(tuple(self.ledger(run)))
        self.assertEqual(len(orders), 1, "ledger order followed completion order")
        self.assertEqual(
            orders.pop(),
            (
                ("step.started", "z"),
                ("step.succeeded", "z"),
                ("step.started", "a"),
                ("step.succeeded", "a"),
            ),
        )

    def test_fail_fast_cancels_steps_not_yet_started(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        set_setting(self.conn, "runtime.failure_policy", "fail_fast")
        run = self.run_plan(
            [
                {"id": "s1", "tool": "test.boom", "args": {}},
                {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.2}},
                {"id": "s3", "tool": "test.sleep", "args": {"seconds": 0.2}},
            ]
        )
        self.assertEqual(run["state"], "failed")
        kinds = [(step["kind"], step["payload"].get("step_id")) for step in run["steps"]]
        self.assertIn(("step.failed", "s1"), kinds)
        self.assertIn(("step.skipped", "s3"), kinds)
        self.assertNotIn(("step.succeeded", "s3"), kinds)
        self.assertNotIn(("step.started", "s3"), kinds)

    def test_continue_runs_independent_branches_and_skips_dependents(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        set_setting(self.conn, "runtime.failure_policy", "continue")
        run = self.run_plan(
            [
                {"id": "s1", "tool": "test.boom", "args": {}},
                {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.05}},
                {"id": "s3", "tool": "test.sleep", "args": {"seconds": 0.05}, "depends_on": ["s1"]},
            ]
        )
        self.assertEqual(run["state"], "failed")
        # The run must fail for the reason the step failed, not for its
        # bookkeeping consequence: a skipped dependent is not the cause.
        self.assertEqual(run["error"], "RuntimeError: branch failed")
        self.assertEqual(run["checkpoint"]["completed"], ["s2"])
        self.assertEqual(run["checkpoint"]["failed"], ["s1"])
        kinds = [(step["kind"], step["payload"].get("step_id")) for step in run["steps"]]
        self.assertIn(("step.failed", "s1"), kinds)
        self.assertIn(("step.succeeded", "s2"), kinds)
        self.assertIn(("step.skipped", "s3"), kinds)
        self.assertNotIn(("step.started", "s3"), kinds)

    def test_cancel_while_a_step_runs_still_commits_its_events(self):
        set_setting(self.conn, "runtime.max_parallel", "2")

        def cancel_mid_step(ctx, args):
            other = connect(Path(ctx.home) / "db.sqlite")
            try:
                other.execute(
                    "UPDATE runs SET state = 'cancelled', updated_at = ? WHERE id = ?",
                    (runtime.utc_now(), ctx.run_id),
                )
                other.commit()
            finally:
                other.close()
            time.sleep(float(args.get("seconds", 0.3)))
            return ToolResult("cancelled while running", data={})

        TOOLS["test.cancel"] = ToolSpec(
            "test.cancel", "read", "cancel", cancel_mid_step, "test"
        )
        run = self.run_plan(
            [
                {"id": "s1", "tool": "test.cancel", "args": {"seconds": 0.3}},
                {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.05}},
            ]
        )
        self.assertEqual(run["state"], "cancelled")
        kinds = [(step["kind"], step["payload"].get("step_id")) for step in run["steps"]]
        # Both steps ran to completion before the cancel was observed; their
        # side effects stand, so their ledger events have to stand too.
        self.assertIn(("step.started", "s1"), kinds)
        self.assertIn(("step.succeeded", "s1"), kinds)
        self.assertIn(("step.started", "s2"), kinds)
        self.assertIn(("step.succeeded", "s2"), kinds)
        self.assertEqual(run["steps"][-1]["kind"], "cancelled")
        # Nothing is in flight once the run stops, so the checkpoint must not
        # keep the launch-time copy of the running map.
        self.assertEqual(run["checkpoint"]["running"], {})
        self.assertEqual(run["checkpoint"]["completed"], ["s1", "s2"])

    def test_budget_trip_commits_the_step_already_running(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        run = self.run_plan(
            [
                {"id": "s1", "tool": "test.sleep", "args": {"seconds": 0.02}},
                {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.3}},
                {"id": "s3", "tool": "test.sleep", "args": {"seconds": 0.02}},
            ],
            budget={"max_steps": 2},
        )
        self.assertEqual(run["state"], "failed")
        self.assertEqual(run["error"], "max_steps budget exceeded")
        kinds = [(step["kind"], step["payload"].get("step_id")) for step in run["steps"]]
        # s2 was already running when s1's completion tripped the cap; it ran,
        # so its rows must be in the chain even though s3 never launched.
        self.assertIn(("step.succeeded", "s1"), kinds)
        self.assertIn(("step.started", "s2"), kinds)
        self.assertIn(("step.succeeded", "s2"), kinds)
        self.assertIn(("step.skipped", "s3"), kinds)
        self.assertEqual(run["checkpoint"]["running"], {})
        self.assertEqual(run["checkpoint"]["completed"], ["s1", "s2"])

    def test_a_charge_failure_on_the_parallel_path_fails_the_run(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        with mock.patch.object(
            budgets, "charge_step", side_effect=RuntimeError("ledger boom")
        ):
            run = self.run_plan(
                [
                    {"id": "s1", "tool": "test.sleep", "args": {"seconds": 0.02}},
                    {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.02}},
                ]
            )
        # Uncaught on this path, the ledger error escaped ``approve()`` and the
        # run stayed "running" with its lease held: the same #281 defect, one
        # execution path over.  A successful step whose charge could not be
        # booked ends the run terminal instead.
        self.assertEqual(run["state"], "failed")
        self.assertEqual(
            run["error"], "budget_charge_failed: RuntimeError: ledger boom"
        )
        row = runtime.get_run(self.conn, run["id"])
        self.assertEqual(row["state"], "failed")
        self.assertIsNone(row["lease_owner"])
        # The failing charge must not abort the commit loop behind it: both
        # steps ran, so both canonical commits are in the chain.
        kinds = [(step["kind"], step["payload"].get("step_id")) for step in run["steps"]]
        self.assertIn(("step.succeeded", "s1"), kinds)
        self.assertIn(("step.succeeded", "s2"), kinds)
        self.assertEqual(run["checkpoint"]["running"], {})
        self.assertEqual(len(run["checkpoint"]["completed"]), 2)
        # And the lost charge is recorded once per step, not lost with it.
        audits = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'budget.charge_failed'"
        ).fetchone()[0]
        self.assertEqual(audits, 2)
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.charge_failed'"
        ).fetchone()
        self.assertEqual(metric["value"], 2.0)

    def test_max_steps_is_enforced_before_launching_a_wave(self):
        set_setting(self.conn, "runtime.max_parallel", "3")
        run = self.run_plan(
            [
                {"id": "s1", "tool": "test.sleep", "args": {"seconds": 0.1}},
                {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.1}},
                {"id": "s3", "tool": "test.sleep", "args": {"seconds": 0.1}},
                {"id": "s4", "tool": "test.sleep", "args": {"seconds": 0.1}},
            ],
            budget={"max_steps": 2},
        )
        self.assertEqual(run["state"], "failed")
        self.assertEqual(run["error"], "max_steps budget exceeded")
        kinds = [(step["kind"], step["payload"].get("step_id")) for step in run["steps"]]
        succeeded = [row for row in kinds if row[0] == "step.succeeded"]
        # In-flight steps count against the cap: a wave must not launch past
        # it and then report the run as completed.
        self.assertEqual(len(succeeded), 2)
        self.assertEqual(run["checkpoint"]["running"], {})
        self.assertEqual(len(run["checkpoint"]["completed"]), 2)

    def test_max_steps_reserves_captured_but_unreplayed_outcomes(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        # Three ready steps, cap 2.  The done batch pops a finished step out of
        # ``running_ids`` and its outcome waits in ``outcomes`` until
        # ``commit_ready`` replays it -- which can stall behind an earlier step
        # that has not finished yet.  In that window the finished step is
        # neither completed nor running, so a guard that counts only those two
        # sets launches a third step over the cap.  One run passes by luck, so
        # iterate.
        for attempt in range(10):
            run = self.run_plan(
                [
                    {"id": "s1", "tool": "test.sleep", "args": {"seconds": 0.1}},
                    {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.1}},
                    {"id": "s3", "tool": "test.sleep", "args": {"seconds": 0.1}},
                ],
                budget={"max_steps": 2},
            )
            with self.subTest(attempt=attempt):
                self.assertEqual(run["state"], "failed")
                self.assertIn("max_steps", run["error"])
                kinds = [
                    (step["kind"], step["payload"].get("step_id"))
                    for step in run["steps"]
                ]
                started = [row for row in kinds if row[0] == "step.started"]
                succeeded = [row for row in kinds if row[0] == "step.succeeded"]
                self.assertEqual(len(started), 2)
                self.assertEqual(len(succeeded), 2)

    def test_max_steps_counts_failed_steps_under_continue(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        set_setting(self.conn, "runtime.failure_policy", "continue")
        # A failed step leaves ``completed``, ``running_ids`` and ``outcomes``
        # once its rows replay, so a reservation built only from those sets
        # empties itself and the next wave launches past the cap: four failing
        # steps spent 4.0 against a cap of 2 while the run still reported
        # "RuntimeError: branch failed".  The cap must count every launched and
        # billed step, whatever its outcome.
        for attempt in range(10):
            run = self.run_plan(
                [
                    {"id": "s1", "tool": "test.boom", "args": {}},
                    {"id": "s2", "tool": "test.boom", "args": {}},
                    {"id": "s3", "tool": "test.boom", "args": {}},
                    {"id": "s4", "tool": "test.boom", "args": {}},
                ],
                budget={"max_steps": 2},
            )
            with self.subTest(attempt=attempt):
                self.assertEqual(run["state"], "failed")
                self.assertEqual(run["error"], "max_steps budget exceeded")
                started = [
                    step for step in run["steps"] if step["kind"] == "step.started"
                ]
                self.assertEqual(len(started), 2)
                used = budgets.used(self.conn, run["id"])
                self.assertEqual(used.get("steps"), 2.0)
                # Both failing steps stay on the audit trail even though the
                # budget is the reason nothing else launched.
                self.assertEqual(run["checkpoint"]["failed"], ["s1", "s2"])

    def test_max_steps_cap_survives_resume_under_continue(self):
        set_setting(self.conn, "runtime.max_parallel", "2")
        set_setting(self.conn, "runtime.failure_policy", "continue")
        # ``resume_run`` re-queues every step that is not ``completed``, so a
        # launch set seeded only from ``completed`` forgot the failed steps and
        # every resume handed the run another full ``max_steps``: four failing
        # steps at cap 2 started s1,s2, spent 2.0, and after one resume started
        # s1,s2,s1,s2 and spent 4.0.  The cap counts launches for the run, not
        # for one segment.
        steps = [
            {"id": "s1", "tool": "test.boom", "args": {}},
            {"id": "s2", "tool": "test.boom", "args": {}},
            {"id": "s3", "tool": "test.boom", "args": {}},
            {"id": "s4", "tool": "test.boom", "args": {}},
        ]
        run = self.run_plan(steps, budget={"max_steps": 2})
        self.assertEqual(run["state"], "failed")
        self.assertEqual(run["error"], "max_steps budget exceeded")
        self.assertEqual(
            len([s for s in run["steps"] if s["kind"] == "step.started"]), 2
        )

        for segment in (1, 2):
            with self.subTest(segment=segment):
                run = runtime.resume_run(self.conn, self.home, run["id"])
                self.assertEqual(run["state"], "failed")
                self.assertEqual(run["error"], "max_steps budget exceeded")
                # Ledger rows accumulate across segments, so the second resumed
                # segment still shows exactly the two original launches.
                self.assertEqual(
                    len([s for s in run["steps"] if s["kind"] == "step.started"]), 2
                )
                self.assertEqual(
                    budgets.used(self.conn, run["id"]).get("steps"), 2.0
                )

    def test_wave_reserves_in_flight_spend_for_the_next_launch(self):
        # Pre-existing fail-open, not something this slice introduced:
        # ``charge_step`` bills a parallel step when its rows replay, so every
        # launch decision inside a wave read the pre-wave total and the whole
        # wave passed a cap it was about to break by a multiple.  Register the
        # probe's estimate first: a bare ``test.sleep`` is an unknown tool whose
        # UNKNOWN_ESTIMATE is 100k tokens / 10 MB egress / 120 s, so the refusal
        # could come from the wrong dimension.
        budgets.TOOL_ESTIMATES["test.quantum"] = {
            "tool_calls": 1,
            "egress_bytes": 0,
            "seconds": 1,
            "tokens": 0,
        }
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.quantum", None)

        def quantum(ctx, args):
            time.sleep(float(args.get("seconds", 0.05)))
            return ToolResult("quantum", data={})

        TOOLS["test.quantum"] = ToolSpec("test.quantum", "read", "cheap", quantum, "test")

        def run_case(scope, parallel, count):
            # ``count`` is the number of ready steps.  The p=2/n=2 case is its
            # own case on purpose: it is the cheapest shape that over-spent the
            # cap before the reservation existed (two launches against
            # ``max_tool_calls=1``, run still "completed"), and a
            # ``budget_exceeded``-string assertion on the wider 4-step shapes
            # alone would not have caught it.
            steps = [
                {"id": "s{}".format(index), "tool": "test.quantum", "args": {}}
                for index in range(1, count + 1)
            ]
            # A fresh database per case: a day cap is a ledger total, so reusing
            # one connection would make the second case start above the cap.
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            home = Path(tmp.name)
            conn = connect(home / "db.sqlite")
            self.addCleanup(conn.close)
            init_db(conn)
            set_setting(conn, "runtime.max_parallel", str(parallel))
            if scope == "day":
                budgets.set_limits(conn, "day", {"max_tool_calls": 1})
                run = runtime.propose_plan(conn, home, steps)
            else:
                run = runtime.propose_plan(
                    conn, home, steps, budget={"max_tool_calls": 1}
                )
            self.assertNotEqual(run["state"], "completed")
            started = [
                step for step in run["steps"] if step["kind"] == "step.started"
            ]
            self.assertLessEqual(len(started), 1)
            used = budgets.used(conn, run["id"])
            # The reservation must not be written to the ledger: a step that did
            # replay is charged once, so usage equals the number that started.
            self.assertEqual(used.get("tool_calls", 0.0), float(len(started)))
            self.assertLessEqual(used.get("tool_calls", 0.0), 1.0)
            self.assertIn("budget_exceeded:tool_calls", run["error"])
            if scope == "day":
                self.assertEqual(
                    budgets.daily_totals(conn).get("tool_calls"), 1.0
                )

        for scope in ("run", "day"):
            # The narrow case first: p=2 launches at most two, and n=2 is the
            # smallest plan that still tries to start a second step.
            for parallel, count in ((2, 2), (4, 4)):
                with self.subTest(scope=scope, parallel=parallel, steps=count):
                    run_case(scope, parallel, count)

    def test_parallel_memory_steps_keep_the_event_chain_linear(self):
        set_setting(self.conn, "runtime.max_parallel", "4")

        def remember(ctx, args):
            memory.add_fact(
                ctx.conn,
                "self",
                "me",
                "likes",
                args.get("value", "x"),
                source="test",
            )
            return ToolResult("remembered", data={})

        TOOLS["test.remember"] = ToolSpec(
            "test.remember", "read", "remember", remember, "test"
        )
        # Five waves: the race window is small, so one wave can pass by luck
        # (the reviewer saw 17 of 20 runs fork; a single wave would be a coin
        # flip in the green direction too).
        for wave in range(5):
            run = self.run_plan(
                [
                    {"id": "s1", "tool": "test.remember", "args": {"value": "tea-{}".format(wave)}},
                    {"id": "s2", "tool": "test.remember", "args": {"value": "coffee-{}".format(wave)}},
                    {"id": "s3", "tool": "test.remember", "args": {"value": "water-{}".format(wave)}},
                    {"id": "s4", "tool": "test.remember", "args": {"value": "juice-{}".format(wave)}},
                ]
            )
            self.assertEqual(run["state"], "completed")
        rows = self.conn.execute(
            "SELECT prev_hash, hash FROM events ORDER BY rowid"
        ).fetchall()
        self.assertGreaterEqual(len(rows), 4)
        # Every append reads the last hash and commits; without a critical
        # section the workers read the same predecessor and fork the chain.
        self.assertEqual(rows[0]["prev_hash"], "")
        for previous, current in zip(rows, rows[1:]):
            self.assertEqual(current["prev_hash"], previous["hash"])

    def test_dependencies_still_serialise(self):
        set_setting(self.conn, "runtime.max_parallel", "3")
        run = self.run_plan(
            [
                {"id": "s1", "tool": "test.sleep", "args": {"seconds": 0.05}},
                {"id": "s2", "tool": "test.sleep", "args": {"seconds": 0.05}, "depends_on": ["s1"]},
                {"id": "s3", "tool": "test.sleep", "args": {"seconds": 0.05}, "depends_on": ["s2"]},
            ]
        )
        self.assertEqual(run["state"], "completed")
        self.assertEqual(
            tuple(self.ledger(run)),
            (
                ("step.started", "s1"),
                ("step.succeeded", "s1"),
                ("step.started", "s2"),
                ("step.succeeded", "s2"),
                ("step.started", "s3"),
                ("step.succeeded", "s3"),
            ),
        )

    def test_max_parallel_is_clamped(self):
        with redirect_stderr(io.StringIO()):
            set_setting(self.conn, "runtime.max_parallel", "99")
            self.assertEqual(runtime._max_parallel(self.conn), 8)
            set_setting(self.conn, "runtime.max_parallel", "0")
            self.assertEqual(runtime._max_parallel(self.conn), 1)
            set_setting(self.conn, "runtime.max_parallel", "two")
            self.assertEqual(runtime._max_parallel(self.conn), 1)
        set_setting(self.conn, "runtime.max_parallel", "3")
        self.assertEqual(runtime._max_parallel(self.conn), 3)


class ParallelBudgetTest(unittest.TestCase):
    """#361: a parallel run must not be stricter than the same steps serially.

    An unknown tool is one the plan ran but ``TOOL_ESTIMATES`` does not price;
    ``budgets.UNKNOWN_ESTIMATE`` guesses 10 MB of egress per step.  Reserving
    that placeholder for every outstanding step made a 20-step / 50 ms run at
    ``max_parallel=4`` abort with ``budget_exceeded:egress_bytes`` while the
    tool reported ``bytes_out: 0`` and the run reported ``used 0``; the same
    steps serially never tripped it.
    """

    STEPS = 20

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self._tools = dict(TOOLS)
        self._estimates = dict(budgets.TOOL_ESTIMATES)

        def sleeper(ctx, args):
            time.sleep(float(args.get("seconds", 0.05)))
            return ToolResult("slept", data={"bytes_out": args.get("bytes_out", 0)})

        TOOLS["test.unknown_egress"] = ToolSpec(
            "test.unknown_egress", "read", "sleeps, unpriced", sleeper, "test"
        )

        def reporter(ctx, args):
            time.sleep(float(args.get("seconds", 0.01)))
            return ToolResult("sent", data={"bytes_out": args.get("bytes_out", 0)})

        TOOLS["test.report_egress"] = ToolSpec(
            "test.report_egress", "write", "reports its bytes", reporter, "test"
        )
        budgets.TOOL_ESTIMATES["test.report_egress"] = {
            "tool_calls": 1,
            "egress_bytes": 1_000_000,
            "seconds": 0.01,
            "tokens": 0,
        }
        # The unknown path is the point here: a registration left behind by
        # another module must not silently turn the probe into a priced tool.
        budgets.TOOL_ESTIMATES.pop("test.unknown_egress", None)

    def tearDown(self):
        TOOLS.clear()
        TOOLS.update(self._tools)
        budgets.TOOL_ESTIMATES.clear()
        budgets.TOOL_ESTIMATES.update(self._estimates)
        self.conn.close()
        self.tmp.cleanup()

    @staticmethod
    def _steps(tool, count, seconds, **extra):
        return [
            {
                "id": "s{:02d}".format(index),
                "tool": tool,
                "args": dict({"seconds": seconds}, **extra),
            }
            for index in range(count)
        ]

    def test_unknown_tool_parallel_is_not_stricter_than_serial(self):
        # AC1: the shape from the bench that produced 7/10 (then 9/10)
        # completions.  The bar is 10/10, not "usually passes".
        set_setting(self.conn, "runtime.max_parallel", "4")
        steps = self._steps("test.unknown_egress", self.STEPS, 0.05)
        failures = []
        for attempt in range(1, 11):
            run = runtime.propose_plan(self.conn, self.home, steps)
            if run["state"] != "completed":
                failures.append((attempt, run["state"], run["error"]))
        self.assertEqual(
            failures,
            [],
            "parallel aborted where the same steps serially complete",
        )

    def test_serial_baseline_unchanged(self):
        # AC2: the control.  One step at a time never reserved anything, so it
        # must keep completing after the parallel reservation is bounded.
        set_setting(self.conn, "runtime.max_parallel", "1")
        steps = self._steps("test.unknown_egress", self.STEPS, 0.05)
        for attempt in range(1, 4):
            run = runtime.propose_plan(self.conn, self.home, steps)
            self.assertEqual(
                run["state"], "completed", "serial attempt {}: {}".format(
                    attempt, run["error"]
                )
            )

    def test_measured_overrun_still_stops_the_run(self):
        # AC3: dropping the placeholder reservation must not turn the egress
        # cap into a suggestion.  s1 measures 6 MB against a 5 MB cap, s2 keeps
        # the wave busy, and s3 must never launch.
        set_setting(self.conn, "runtime.max_parallel", "2")
        steps = [
            {"id": "s1", "tool": "test.report_egress", "args": {"bytes_out": 6_000_000}},
            {
                "id": "s2",
                "tool": "test.report_egress",
                "args": {"bytes_out": 0, "seconds": 0.2},
            },
            {"id": "s3", "tool": "test.report_egress", "args": {"bytes_out": 0}},
        ]
        run = runtime.propose_plan(
            self.conn, self.home, steps, budget={"max_egress_bytes": 5_000_000}
        )
        self.assertEqual(run["state"], "failed", run["error"])
        self.assertTrue(
            run["error"].startswith("budget_exceeded:egress_bytes"), run["error"]
        )
        # The message renders the measured total with 6 significant digits.
        self.assertIn("used 6e+06", run["error"])
        self.assertEqual(
            budgets.used(self.conn, run_id=run["id"])["egress_bytes"], 6_000_000.0
        )
        kinds = [(step["kind"], step["payload"].get("step_id")) for step in run["steps"]]
        self.assertNotIn(("step.started", "s3"), kinds)

    def test_priced_tool_still_reserves_in_flight(self):
        # AC4: two 1 MB estimates against a 1.5 MB cap.  The first may run; the
        # second is refused while the first is still in flight, exactly as on a
        # serial run it would be refused against the measured total.
        set_setting(self.conn, "runtime.max_parallel", "2")
        steps = [
            {"id": "s1", "tool": "test.report_egress", "args": {"seconds": 0.2}},
            {"id": "s2", "tool": "test.report_egress", "args": {"seconds": 0.01}},
        ]
        run = runtime.propose_plan(
            self.conn, self.home, steps, budget={"max_egress_bytes": 1_500_000}
        )
        self.assertEqual(run["state"], "failed", run["error"])
        self.assertTrue(
            run["error"].startswith("budget_exceeded:egress_bytes"), run["error"]
        )
        started = [
            step["payload"].get("step_id")
            for step in run["steps"]
            if step["kind"] == "step.started"
        ]
        self.assertEqual(started, ["s1"])

    def test_parked_outcomes_do_not_multiply_the_reservation(self):
        # Deterministic form of AC1: the first id in commit order stalls, so
        # every fast step behind it parks in ``outcomes`` waiting to replay.
        # Counting a 10 MB placeholder per parked step aborted the run before
        # the stall cleared, on measured usage of zero.
        set_setting(self.conn, "runtime.max_parallel", "3")
        steps = [
            {"id": "a00", "tool": "test.unknown_egress", "args": {"seconds": 0.5}}
        ]
        steps.extend(
            {
                "id": "b{:02d}".format(index),
                "tool": "test.unknown_egress",
                "args": {"seconds": 0.01},
            }
            for index in range(7)
        )
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "completed", run["error"])
        self.assertEqual(
            budgets.used(self.conn, run_id=run["id"])["egress_bytes"], 0.0
        )

    def test_unknown_tool_still_flagged(self):
        # AC5: the placeholder stops reserving, it does not stop flagging.
        set_setting(self.conn, "runtime.max_parallel", "4")
        steps = self._steps("test.unknown_egress", 4, 0.01)
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "completed", run["error"])
        estimate = budgets.estimate_step(self.conn, steps[0])
        self.assertFalse(estimate["known"])
        self.assertTrue(estimate["requires_confirmation"])
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.unpriced_steps'"
        ).fetchone()
        self.assertIsNotNone(metric)
        self.assertGreaterEqual(metric["value"], 4.0)

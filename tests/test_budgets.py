"""Budget envelope dimensions, predictive stop, and the auditable cost ledger (#61)."""

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import approvals, budgets, models, runtime
from daythread.db import connect, get_setting, init_db, set_setting, utc_now
from daythread.errors import BudgetExceededError
from daythread.tools import TOOLS, ToolResult, ToolSpec


def _force_approved(conn, run_id):
    """Put a run in ``approved`` with a recorded decision, without ``approve()``.

    This test bypasses the CLI to lose the lease mid-run; the fail-closed check
    in ``execute_run`` (#443) still requires a decided binding, so the forced
    run records one too.
    """
    binding = approvals.latest(conn, run_id)
    approvals.mark_approved(
        conn, binding["id"], "test", expires_at="2099-01-01T00:00:00+00:00"
    )
    conn.execute(
        "UPDATE runs SET state = 'approved', lease_owner = NULL,"
        " lease_until = NULL WHERE id = ?",
        (run_id,),
    )
    conn.commit()


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        from daythread.cli import main

        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class BudgetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _plan(self, *steps):
        return runtime.propose_plan(
            self.conn, self.home, list(steps), force_approval=True
        )

    def _write_steps(self, count):
        return [
            {"id": "s{}".format(index), "tool": "note.write",
             "args": {"path": "n{}.md".format(index), "content": "x"}}
            for index in range(1, count + 1)
        ]

    # -- each dimension -----------------------------------------------------

    def test_every_dimension_stops_before_the_next_step(self):
        dimensions = {
            "max_tokens": ("tokens", "token"),
            "max_cost_usd": ("cost_usd", "usd"),
            "max_tool_calls": ("tool_calls", "call"),
            "max_egress_bytes": ("egress_bytes", "byte"),
        }
        for limit, (dimension, unit) in dimensions.items():
            with self.subTest(limit=limit):
                self.conn.execute("DELETE FROM cost_ledger")
                self.conn.commit()
                budgets.set_limits(self.conn, "run", {limit: 5})
                run = self._plan(*self._write_steps(1))
                budgets.record_usage(self.conn, run["id"], None, dimension, 5, unit)
                result = runtime.approve(self.conn, self.home, run["id"])
                self.assertEqual(result["state"], "failed")
                self.assertIn("budget_exceeded", result["error"])
                self.assertIn(dimension, result["error"])
                # Nothing was charged: the stop is before the step, not after it.
                self.assertEqual(
                    budgets.used(self.conn, run_id=run["id"]).get(dimension), 5
                )
                budgets.set_limits(self.conn, "run", {limit: None})

    def test_step_and_second_budgets_come_from_the_envelope(self):
        budgets.set_limits(self.conn, "run", {"max_steps": 1})
        run = self._plan(*self._write_steps(3))
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "failed")
        self.assertIn("max_steps", result["error"])
        budgets.set_limits(self.conn, "run", {"max_steps": None})
        budgets.set_limits(self.conn, "run", {"max_seconds": 0})
        run = self._plan(*self._write_steps(1))
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "failed")
        self.assertIn("max_seconds", result["error"])

    def test_check_raises_a_typed_error_naming_the_dimension(self):
        run = self._plan(*self._write_steps(1))
        budgets.set_limits(self.conn, "run", {"max_tool_calls": 0})
        step = run["plan"]["steps"][0]
        with self.assertRaises(BudgetExceededError) as raised:
            budgets.check(self.conn, run, step)
        self.assertEqual(raised.exception.details["dimension"], "tool_calls")
        self.assertEqual(raised.exception.details["limit"], 0)

    def test_estimate_is_worst_case_and_unknown_tools_estimate_high(self):
        known = budgets.estimate_step(self.conn, {"tool": "note.write", "args": {}})
        self.assertTrue(known["known"])
        self.assertGreaterEqual(known["tool_calls"], 1)
        self.assertIn("egress_bytes", known)
        unknown = budgets.estimate_step(self.conn, {"tool": "not.a.tool", "args": {}})
        self.assertFalse(unknown["known"])
        for dimension in ("tokens", "cost_usd", "egress_bytes"):
            self.assertGreaterEqual(unknown[dimension], known[dimension])

    def test_unknown_model_rate_estimates_high_and_requires_confirmation(self):
        set_setting(self.conn, "model.provider", "acme")
        set_setting(self.conn, "model.model", "unpriced-1")
        estimate = budgets.estimate_model(self.conn, {"id": "s1", "tool": "brief.generate", "args": {}})
        self.assertTrue(estimate["requires_confirmation"])
        self.assertGreater(estimate["cost_usd"], 0)

    # -- ledger and aggregates ---------------------------------------------

    def test_daily_aggregate_equals_the_sum_of_rows(self):
        for index in range(3):
            budgets.record_usage(
                self.conn, "run-a", "s1", "tokens", 10 + index, "token",
                provider="local.echo", model="echo-1",
            )
        rows = self.conn.execute(
            "SELECT dimension, SUM(amount) AS total FROM cost_ledger GROUP BY dimension"
        ).fetchall()
        expected = {row["dimension"]: row["total"] for row in rows}
        self.assertEqual(budgets.daily_totals(self.conn), expected)
        self.assertEqual(expected["tokens"], 33)

    def test_usage_is_written_by_the_gateway_not_self_reported(self):
        run = self._plan(*self._write_steps(1))
        before = self.conn.execute("SELECT COUNT(*) FROM cost_ledger").fetchone()[0]
        response = models.ask(
            self.conn, "hello budget", run_id=run["id"], step_id="s1"
        )
        self.assertGreater(response.prompt_tokens, 0)
        rows = self.conn.execute(
            "SELECT dimension, amount FROM cost_ledger WHERE run_id = ? AND step_id = 's1'",
            (run["id"],),
        ).fetchall()
        self.assertGreater(self.conn.execute("SELECT COUNT(*) FROM cost_ledger").fetchone()[0], before)
        dimensions = {row["dimension"]: row["amount"] for row in rows}
        self.assertEqual(
            dimensions["tokens"], response.prompt_tokens + response.completion_tokens
        )
        self.assertIn("cost_usd", dimensions)

    def test_tool_result_usage_fields_are_ignored(self):
        # A tool that claims it used nothing must not be able to lower the
        # ledger: the runtime measures steps and tool calls itself.
        run = runtime.propose_plan(
            self.conn, self.home,
            [{"id": "s1", "tool": "note.write",
              "args": {"path": "claimed.md", "content": "x"}}],
        )
        used = budgets.used(self.conn, run_id=run["id"])
        self.assertEqual(used["tool_calls"], 1)
        self.assertEqual(used["steps"], 1)

    def test_run_and_day_budgets_are_independent(self):
        budgets.set_limits(self.conn, "run", {"max_tool_calls": 100})
        budgets.set_limits(self.conn, "day", {"max_tool_calls": 1})
        first = self._plan(*self._write_steps(1))
        runtime.approve(self.conn, self.home, first["id"])
        second = self._plan(*self._write_steps(1))
        result = runtime.approve(self.conn, self.home, second["id"])
        self.assertEqual(result["state"], "failed")
        self.assertIn("day", result["error"])
        self.assertIn("tool_calls", result["error"])

    def test_ledger_is_what_the_daily_window_reads(self):
        yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).replace(
            microsecond=0
        ).isoformat()
        self.conn.execute(
            "INSERT INTO cost_ledger(id, run_id, step_id, dimension, amount, unit, provider, model, created_at)"
            " VALUES ('old', 'r', NULL, 'tokens', 999, 'token', NULL, NULL, ?)",
            (yesterday,),
        )
        self.conn.commit()
        budgets.record_usage(self.conn, "r2", None, "tokens", 5, "token")
        self.assertEqual(budgets.daily_totals(self.conn).get("tokens"), 5)

    def test_resume_cannot_reset_a_budget(self):
        run = self._plan(*self._write_steps(3))
        budgets.set_limits(self.conn, "run", {"max_tool_calls": 100})
        # The checkpoint carries the high-water mark; a truncated ledger must not
        # lower it, or resume would restore a spent budget.
        budgets.persist_state(self.conn, run["id"], {"tool_calls": 5})
        self.conn.execute("DELETE FROM cost_ledger WHERE run_id = ?", (run["id"],))
        self.conn.commit()
        self.assertEqual(budgets.used(self.conn, run_id=run["id"])["tool_calls"], 5)

    def test_overshoot_is_at_most_the_estimate_for_one_step(self):
        budgets.set_limits(self.conn, "run", {"max_tool_calls": 2})
        run = self._plan(*self._write_steps(5))
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "failed")
        self.assertIn("tool_calls", result["error"])
        used = budgets.used(self.conn, run_id=run["id"])["tool_calls"]
        self.assertLessEqual(used, 2)

    def test_state_carries_limits_used_and_remaining(self):
        run = self._plan(*self._write_steps(1))
        budgets.set_limits(self.conn, "run", {"max_tokens": 1000})
        runtime.approve(self.conn, self.home, run["id"])
        state = budgets.state(self.conn, run_id=run["id"])
        self.assertEqual(state["run"]["limits"]["tokens"], 1000)
        self.assertEqual(state["run"]["used"]["steps"], 1)
        self.assertEqual(state["run"]["remaining"]["tokens"], 1000)
        self.assertIn("day", state)
        self.assertEqual(state["table_version"], budgets.COST_TABLE_VERSION)

    def test_exhaustion_is_audited_and_measured(self):
        budgets.set_limits(self.conn, "run", {"max_tool_calls": 1})
        run = self._plan(*self._write_steps(2))
        runtime.approve(self.conn, self.home, run["id"])
        actions = [
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit ORDER BY ts").fetchall()
        ]
        self.assertIn("budget.exceeded", actions)
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.exceeded.tool_calls'"
        ).fetchone()
        self.assertIsNotNone(metric)
        self.assertGreaterEqual(metric["value"], 1)


    # -- measured, not claimed ----------------------------------------------

    def test_a_step_that_fails_after_its_side_effect_is_still_charged(self):
        marker = self.home / "marker.txt"

        def write_then_fail(ctx, args):
            marker.write_text("wrote", encoding="utf-8")
            raise RuntimeError("failed after the side effect")

        TOOLS["test.write_then_fail"] = ToolSpec(
            "test.write_then_fail", "write", "writes then raises", write_then_fail,
            "test",
        )
        self.addCleanup(TOOLS.pop, "test.write_then_fail", None)
        run = self._plan({"id": "s1", "tool": "test.write_then_fail", "args": {}})
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "failed")
        self.assertTrue(marker.exists())
        used = budgets.used(self.conn, run_id=run["id"])
        self.assertEqual(used["tool_calls"], 1)
        self.assertEqual(used["steps"], 1)
        self.assertGreater(used["seconds"], 0.0)

    def test_the_seconds_cap_kills_the_step_instead_of_letting_it_overshoot(self):
        budgets.set_limits(self.conn, "day", {"max_seconds": 5})
        budgets.TOOL_ESTIMATES["test.sleep_past_the_cap"] = {
            "tool_calls": 1,
            "egress_bytes": 0,
            "seconds": 5,
            "tokens": 0,
        }

        def slow(ctx, args):
            time.sleep(6)
            return {"ok": True}

        # "write" keeps the plan pending so approve() runs it under test control.
        TOOLS["test.sleep_past_the_cap"] = ToolSpec(
            "test.sleep_past_the_cap", "write", "sleeps past the cap", slow, "test",
        )
        self.addCleanup(TOOLS.pop, "test.sleep_past_the_cap", None)
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.sleep_past_the_cap", None)
        try:
            run = self._plan(
                {"id": "s1", "tool": "test.sleep_past_the_cap", "args": {}}
            )
            started = time.monotonic()
            result = runtime.approve(self.conn, self.home, run["id"])
            elapsed = time.monotonic() - started
        finally:
            # The connection is closed after the test; reset the cap while it is
            # still open so the next test is not capped.
            budgets.set_limits(self.conn, "day", {"max_seconds": None})
        self.assertEqual(result["state"], "failed")
        # Killed by the in-step seconds cap, not run to completion (6 s).
        self.assertLess(elapsed, 7.0)
        # The kill is reported as a budget decision, not as a plain tool timeout,
        # and it names both the allowance and the time the step actually spent.
        self.assertTrue(
            result["error"].startswith("budget_exceeded:seconds"), result["error"]
        )
        self.assertIn("allowance", result["error"])
        audits = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'budget.exceeded'"
        ).fetchall()
        self.assertEqual(len(audits), 1)
        detail = json.loads(audits[0]["detail"])
        self.assertEqual(detail["dimension"], "seconds")
        self.assertGreater(detail["allowance"], 0.0)
        self.assertGreater(detail["elapsed"], 0.0)
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.exceeded.seconds'"
        ).fetchone()
        self.assertIsNotNone(metric)
        self.assertEqual(metric["value"], 1.0)
        used = budgets.used(self.conn, run_id=run["id"])
        self.assertGreater(used["seconds"], 0.0)
        self.assertLessEqual(used["seconds"], 7.0)
        self.assertEqual(used["tool_calls"], 1)
        self.assertEqual(used["steps"], 1)

    def test_a_pre_step_seconds_denial_records_once(self):
        budgets.set_limits(self.conn, "day", {"max_seconds": 1})
        budgets.TOOL_ESTIMATES["test.costly_step"] = {
            "tool_calls": 1,
            "egress_bytes": 0,
            "seconds": 5,
            "tokens": 0,
        }
        TOOLS["test.costly_step"] = ToolSpec(
            "test.costly_step", "write", "never runs", lambda ctx, args: {"ok": True},
            "test",
        )
        self.addCleanup(TOOLS.pop, "test.costly_step", None)
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.costly_step", None)
        try:
            run = self._plan({"id": "s1", "tool": "test.costly_step", "args": {}})
            result = runtime.approve(self.conn, self.home, run["id"])
        finally:
            budgets.set_limits(self.conn, "day", {"max_seconds": None})
        self.assertEqual(result["state"], "failed")
        # The pre-step denial keeps its own shape: refused before the call, so
        # exactly one record and an empty ledger for this run.
        self.assertTrue(
            result["error"].startswith("budget_exceeded:seconds"), result["error"]
        )
        audits = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'budget.exceeded'"
        ).fetchone()[0]
        self.assertEqual(audits, 1)
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.exceeded.seconds'"
        ).fetchone()
        self.assertIsNotNone(metric)
        self.assertEqual(metric["value"], 1.0)
        rows = self.conn.execute(
            "SELECT COUNT(*) FROM cost_ledger WHERE run_id = ?", (run["id"],)
        ).fetchone()[0]
        self.assertEqual(rows, 0)

    def test_a_plain_step_timeout_does_not_look_like_a_budget_kill(self):
        set_setting(self.conn, "runtime.step_timeout_seconds", "0.3")

        def slow(ctx, args):
            time.sleep(2)
            return {"ok": True}

        TOOLS["test.slow_no_cap"] = ToolSpec(
            "test.slow_no_cap", "write", "slow, no cap", slow, "test",
        )
        self.addCleanup(TOOLS.pop, "test.slow_no_cap", None)
        run = self._plan({"id": "s1", "tool": "test.slow_no_cap", "args": {}})
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "failed")
        # No cap in play: the step's own timeout still reads as a timeout and
        # leaves no budget trail, so the three cases stay distinguishable.
        self.assertTrue(
            result["error"].startswith("TimeoutError: step timed out after"),
            result["error"],
        )
        audits = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'budget.exceeded'"
        ).fetchone()[0]
        self.assertEqual(audits, 0)
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.exceeded.seconds'"
        ).fetchone()
        self.assertIsNone(metric)

    # -- a ledger write must not replace the step's outcome (#281) ----------

    def test_a_charge_failure_does_not_replace_the_step_error(self):
        def boom(ctx, args):
            raise ValueError("tool boom")

        TOOLS["test.tool_boom"] = ToolSpec(
            "test.tool_boom", "write", "raises", boom, "test"
        )
        self.addCleanup(TOOLS.pop, "test.tool_boom", None)
        run = self._plan({"id": "s1", "tool": "test.tool_boom", "args": {}})
        with mock.patch.object(
            budgets, "charge_step", side_effect=RuntimeError("ledger boom")
        ):
            result = runtime.approve(self.conn, self.home, run["id"])
        # The step's own error is what the caller sees and what the run records;
        # the charge failure never replaces it.
        self.assertEqual(result["state"], "failed")
        self.assertIn("ValueError", result["error"])
        self.assertIn("tool boom", result["error"])
        self.assertNotIn("ledger boom", result["error"])
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "failed")
        self.assertIn("ValueError", runtime.get_run(self.conn, run["id"])["error"])
        # The charge failure is recorded separately: one audit row carrying the
        # step id and the exception class, plus one metric.
        audits = self.conn.execute(
            "SELECT target, detail FROM audit WHERE action = 'budget.charge_failed'"
        ).fetchall()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["target"], run["id"])
        detail = json.loads(audits[0]["detail"])
        self.assertEqual(detail["step_id"], "s1")
        self.assertEqual(detail["error"], "RuntimeError")
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.charge_failed'"
        ).fetchone()
        self.assertEqual(metric["value"], 1.0)

    def test_a_charge_failure_after_success_ends_the_run(self):
        run = self._plan(
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "a.md", "content": "x"},
            }
        )
        with mock.patch.object(
            budgets, "charge_step", side_effect=RuntimeError("ledger boom")
        ):
            result = runtime.approve(self.conn, self.home, run["id"])
        # A successful step whose charge could not be booked still ends terminal,
        # never "running" with a held lease, and approve() returns instead of
        # raising the ledger error out of the API.
        self.assertEqual(result["state"], "failed")
        self.assertIn("budget_charge_failed", result["error"])
        self.assertIn("RuntimeError", result["error"])
        row = runtime.get_run(self.conn, run["id"])
        self.assertEqual(row["state"], "failed")
        self.assertIsNone(row["lease_owner"])

    def test_a_charge_failure_leaves_a_claimable_run(self):
        run = self._plan(
            {
                "id": "s1",
                "tool": "note.write",
                "args": {"path": "b.md", "content": "x"},
            }
        )
        with mock.patch.object(
            budgets, "charge_step", side_effect=RuntimeError("ledger boom")
        ):
            runtime.approve(self.conn, self.home, run["id"])
        row = runtime.get_run(self.conn, run["id"])
        # No manual SQL: the run is terminal with its lease released, so the one
        # supported claim path refuses it cleanly instead of handing out a lease
        # the old owner still holds.
        self.assertEqual(row["state"], "failed")
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(runtime._claim_run(self.conn, run["id"], "owner-b"))
        # And the supported resume path re-queues it without a state edit.
        resumed = runtime.resume_run(self.conn, self.home, run["id"])
        self.assertEqual(resumed["state"], "completed")
    # -- measured vs estimated egress (#279) --------------------------------

    def test_a_reported_byte_count_is_booked_not_the_estimate(self):
        budgets.TOOL_ESTIMATES["test.report_bytes"] = {
            "tool_calls": 1,
            "egress_bytes": 0,
            "seconds": 0.1,
            "tokens": 0,
        }

        def report(ctx, args):
            return ToolResult("sent", data={"bytes_out": 5000})

        TOOLS["test.report_bytes"] = ToolSpec(
            "test.report_bytes", "write", "reports its bytes", report, "test",
        )
        self.addCleanup(TOOLS.pop, "test.report_bytes", None)
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.report_bytes", None)
        run = self._plan({"id": "s1", "tool": "test.report_bytes", "args": {}})
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "completed", result["error"])
        rows = self.conn.execute(
            "SELECT amount, estimated FROM cost_ledger"
            " WHERE run_id = ? AND dimension = 'egress_bytes'",
            (run["id"],),
        ).fetchall()
        self.assertEqual(len(rows), 1)
        # The measurement wins over the table's 0 B, and the row says so.
        self.assertEqual(rows[0]["amount"], 5000.0)
        self.assertEqual(rows[0]["estimated"], 0)
        state = budgets.state(self.conn, run_id=run["id"])
        self.assertEqual(state["run"]["measured"]["egress_bytes"], 5000.0)
        self.assertEqual(state["run"]["estimated"]["egress_bytes"], 0.0)

    def test_an_unmeasured_step_is_marked_estimated(self):
        budgets.TOOL_ESTIMATES["test.no_measure"] = {
            "tool_calls": 1,
            "egress_bytes": 1_000_000,
            "seconds": 0.1,
            "tokens": 0,
        }

        def silent(ctx, args):
            return ToolResult("ok")

        TOOLS["test.no_measure"] = ToolSpec(
            "test.no_measure", "write", "reports nothing", silent, "test",
        )
        self.addCleanup(TOOLS.pop, "test.no_measure", None)
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.no_measure", None)
        run = self._plan({"id": "s1", "tool": "test.no_measure", "args": {}})
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "completed", result["error"])
        row = self.conn.execute(
            "SELECT amount, estimated FROM cost_ledger"
            " WHERE run_id = ? AND dimension = 'egress_bytes'",
            (run["id"],),
        ).fetchone()
        self.assertEqual(row["amount"], 1_000_000.0)
        # A table figure is booked as an estimate, never as a measurement.
        self.assertEqual(row["estimated"], 1)
        state = budgets.state(self.conn, run_id=run["id"])
        self.assertEqual(state["run"]["measured"]["egress_bytes"], 0.0)
        self.assertEqual(state["run"]["estimated"]["egress_bytes"], 1_000_000.0)

    def test_the_cap_refuses_the_step_that_crosses_it(self):
        budgets.set_limits(self.conn, "day", {"max_egress_bytes": 50_000_000})
        budgets.TOOL_ESTIMATES["test.send_30mb"] = {
            "tool_calls": 1,
            "egress_bytes": 30_000_000,
            "seconds": 0.1,
            "tokens": 0,
        }

        def send(ctx, args):
            return ToolResult("sent", data={"bytes_out": 30_000_000})

        TOOLS["test.send_30mb"] = ToolSpec(
            "test.send_30mb", "write", "sends 30 MB", send, "test",
        )
        self.addCleanup(TOOLS.pop, "test.send_30mb", None)
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.send_30mb", None)
        try:
            run = self._plan(
                {"id": "s1", "tool": "test.send_30mb", "args": {}},
                {"id": "s2", "tool": "test.send_30mb", "args": {}},
            )
            result = runtime.approve(self.conn, self.home, run["id"])
        finally:
            budgets.set_limits(self.conn, "day", {"max_egress_bytes": None})
        self.assertEqual(result["state"], "failed")
        # The first step really sent 30 MB, so the second is refused on the
        # measured total rather than on the table figure alone.
        self.assertTrue(
            result["error"].startswith("budget_exceeded:egress_bytes"), result["error"]
        )
        self.assertEqual(budgets.used(self.conn, run_id=run["id"])["egress_bytes"], 30_000_000)
        audits = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'budget.exceeded'"
        ).fetchone()[0]
        self.assertEqual(audits, 1)
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'budget.exceeded.egress_bytes'"
        ).fetchone()
        self.assertIsNotNone(metric)
        self.assertEqual(metric["value"], 1.0)
        rows = self.conn.execute(
            "SELECT COUNT(*) FROM cost_ledger WHERE run_id = ? AND dimension = 'egress_bytes'",
            (run["id"],),
        ).fetchone()[0]
        self.assertEqual(rows, 1)

    def test_the_day_split_sums_only_todays_rows(self):
        # day.used is windowed to today, so day.measured/estimated must be too:
        # otherwise the split sums rows from earlier days and, just after a UTC
        # midnight, day.measured alone can exceed day.used (#294 review).
        budgets.record_usage(
            self.conn, None, None, "egress_bytes", 15_000_000, estimated=False
        )
        self.conn.execute(
            "UPDATE cost_ledger SET created_at = '2000-01-01T00:00:00+00:00'"
            " WHERE dimension = 'egress_bytes'"
        )
        self.conn.commit()
        budgets.record_usage(
            self.conn, None, None, "egress_bytes", 5_000_000, estimated=False
        )
        state = budgets.state(self.conn)
        self.assertEqual(state["day"]["used"]["egress_bytes"], 5_000_000.0)
        self.assertEqual(state["day"]["measured"]["egress_bytes"], 5_000_000.0)
        self.assertEqual(state["day"]["estimated"]["egress_bytes"], 0.0)
        self.assertEqual(
            state["day"]["used"]["egress_bytes"],
            state["day"]["measured"]["egress_bytes"]
            + state["day"]["estimated"]["egress_bytes"],
        )

    def test_an_infinite_report_falls_back_to_the_estimate(self):
        # inf passes a bare ">= 0" check and then fails the charge with a
        # validation error; it has to be treated as "not reported" instead.
        budgets.TOOL_ESTIMATES["test.infinite"] = {
            "tool_calls": 1,
            "egress_bytes": 1_000_000,
            "seconds": 0.1,
            "tokens": 0,
        }

        def report(ctx, args):
            return ToolResult("sent", data={"bytes_out": float("inf")})

        TOOLS["test.infinite"] = ToolSpec(
            "test.infinite", "write", "reports infinity", report, "test",
        )
        self.addCleanup(TOOLS.pop, "test.infinite", None)
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.infinite", None)
        run = self._plan({"id": "s1", "tool": "test.infinite", "args": {}})
        result = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(result["state"], "completed", result["error"])
        row = self.conn.execute(
            "SELECT amount, estimated FROM cost_ledger"
            " WHERE run_id = ? AND dimension = 'egress_bytes'",
            (run["id"],),
        ).fetchone()
        self.assertEqual(row["amount"], 1_000_000.0)
        self.assertEqual(row["estimated"], 1)

    def test_the_text_table_shows_the_measured_estimate_split(self):
        budgets.record_usage(
            self.conn, None, None, "egress_bytes", 5000, estimated=False
        )
        budgets.record_usage(
            self.conn, None, None, "egress_bytes", 1_000_000, estimated=True
        )
        code, out, err = run_cli(
            ["--home", str(self.home), "budget", "show", "--day"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("MEASURED", out)
        self.assertIn("ESTIMATED", out)
        row = [
            line for line in out.splitlines() if line.strip().startswith("egress_bytes")
        ]
        self.assertEqual(len(row), 1, out)
        self.assertIn("5000", row[0])
        self.assertIn("1e+06", row[0])

    # -- configuration ------------------------------------------------------

    def test_set_rejects_unknown_dimensions_and_negative_values(self):
        with self.assertRaises(ValueError):
            budgets.set_limits(self.conn, "run", {"max_nonsense": 1})
        with self.assertRaises(ValueError):
            budgets.set_limits(self.conn, "run", {"max_tokens": -1})
        with self.assertRaises(ValueError):
            budgets.set_limits(self.conn, "week", {"max_tokens": 1})
        with self.assertRaises(ValueError):
            budgets.set_limits(self.conn, "run", {"max_tokens": "many"})

    def test_run_limits_read_the_existing_settings(self):
        set_setting(self.conn, "budget.max_steps", "7")
        self.assertEqual(budgets.run_limits(self.conn)["max_steps"], 7)
        budgets.set_limits(self.conn, "run", {"max_steps": 3})
        self.assertEqual(budgets.run_limits(self.conn)["max_steps"], 3)
        self.assertEqual(get_setting(self.conn, "budget.max_steps"), "7")

    # -- surfaces -----------------------------------------------------------

    def test_cli_show_and_set_round_trip(self):
        run = self._plan(*self._write_steps(1))
        runtime.approve(self.conn, self.home, run["id"])
        code, out, err = run_cli([
            "--home", str(self.home), "budget", "show",
            "--run", run["id"], "--json",
        ])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["run"]["used"]["steps"], 1)

        code, out, err = run_cli([
            "--home", str(self.home), "budget", "set",
            "--run", "max_tokens=123", "--day", "max_tool_calls=9", "--json",
        ])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["run"]["max_tokens"], 123)
        self.assertEqual(payload["day"]["max_tool_calls"], 9)

        code, out, err = run_cli([
            "--home", str(self.home), "budget", "set", "--run", "max_nope=1",
        ])
        self.assertEqual(code, 2)
        self.assertIn("max_nope", err)
        self.assertNotIn("Traceback", err)

    def test_cli_show_needs_a_scope(self):
        code, out, err = run_cli(["--home", str(self.home), "budget", "show"])
        self.assertEqual(code, 2)
        self.assertIn("--run", err)


class LeaseChurnBudgetTest(unittest.TestCase):
    """#280: a lease-lost step keeps its seconds, so churn cannot spend free."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        self._tools = dict(TOOLS)

    def tearDown(self):
        TOOLS.clear()
        TOOLS.update(self._tools)
        self.conn.close()
        self.tmp.cleanup()

    def _churn_run(self, max_seconds=1):
        """A two-step run whose steps each estimate 0.6 s against a 1 s cap."""

        def slow(ctx, args):
            time.sleep(0.6)
            return ToolResult("slow")

        TOOLS["test.churn_slow"] = ToolSpec(
            "test.churn_slow", "write", "slow", slow, "test"
        )
        budgets.TOOL_ESTIMATES["test.churn_slow"] = {
            "tool_calls": 1,
            "egress_bytes": 0,
            "seconds": 0.6,
            "tokens": 0,
        }
        self.addCleanup(budgets.TOOL_ESTIMATES.pop, "test.churn_slow", None)
        budgets.set_limits(self.conn, "run", {"max_seconds": max_seconds})
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [
                {"id": "s1", "tool": "test.churn_slow", "args": {}},
                {"id": "s2", "tool": "test.churn_slow", "args": {}},
            ],
            force_approval=True,
        )
        _force_approved(self.conn, run["id"])
        return run

    def _started_step_ids(self, run_id):
        """Steps of ``run_id`` whose launch the ledger recorded (#558 AC2)."""
        rows = self.conn.execute(
            "SELECT payload FROM run_steps WHERE run_id = ?"
            " AND kind IN ('step.started', 'execution_started') ORDER BY seq",
            (run_id,),
        ).fetchall()
        return [json.loads(row["payload"]).get("step_id") for row in rows]

    def _assert_interrupted_after_launch(self, run_id, step_id):
        """A seconds-cap failure is only the #280 shape if a step did launch.

        A pre-launch refusal and an interrupted step both end with
        ``state == "failed"`` and ``budget_exceeded:seconds`` in the error, so
        the error text alone cannot tell them apart (#558 AC2); the launch
        record is what separates them.
        """
        self.assertIn(step_id, self._started_step_ids(run_id))

    def test_lease_churn_cannot_evade_the_seconds_cap(self):
        from daythread.errors import LeaseLostError

        run = self._churn_run()
        beats = []

        def lose(conn, run_id, owner, token=None):
            beats.append(run_id)
            conn.execute(
                "UPDATE runs SET lease_owner = ?, lease_until = ? WHERE id = ?",
                ("winner", "2999-01-01T00:00:00+00:00", run_id),
            )
            conn.commit()
            raise LeaseLostError("run lease lost for {}".format(run_id))

        # #558: _elapsed_seconds is faked flat on purpose. The guarantee under
        # test is the ledger charge (a churned step keeps its seconds), while
        # the wall-clock precheck is a different guard: left on real time it
        # races this case's 0.6 s step plus coverage/runner overhead against
        # the 1 s cap, and a slow runner then refuses the run before any step
        # launches - so _heartbeat never runs and the expected LeaseLostError
        # cannot be raised (the 3.10 failure at head 2a0b30cc). Timing
        # assumption, stated where the next reader will need it: step one
        # spends 0.6 s, so step two's 0.6 s estimate does not fit the cap.
        with mock.patch("daythread.runtime._elapsed_seconds", return_value=0.0):
            with mock.patch("daythread.runtime._heartbeat", side_effect=lose):
                with self.assertRaises(LeaseLostError):
                    runtime.execute_run(self.conn, self.home, run["id"])
            # #558 AC2: the loser was interrupted after launch, not refused
            # before it - the heartbeat ran exactly once and step one's launch
            # is on the record.
            self.assertEqual(beats, [run["id"]])
            self._assert_interrupted_after_launch(run["id"], "s1")
            # The loser charged nothing, but the 0.6 s it spent are on record.
            self.assertEqual(
                budgets.used(self.conn, run_id=run["id"]).get("seconds", 0.0), 0.0
            )
            done = self.conn.execute(
                "SELECT result FROM idempotency WHERE run_id = ?", (run["id"],)
            ).fetchone()
            self.assertIn("duration_seconds", done["result"])

            # The resume starts now: the point of #280 is that the seconds the
            # previous owner spent are in the ledger, not that wall clock
            # remembers them.
            self.conn.execute(
                "UPDATE runs SET lease_owner = NULL, lease_until = ?, created_at = ?"
                " WHERE id = ?",
                ("2000-01-01T00:00:00+00:00", utc_now(), run["id"]),
            )
            self.conn.commit()
            finished = runtime.execute_run(self.conn, self.home, run["id"])

        # The resumed step is billed its measured 0.6 s, which the cap sees:
        # step two now projects past the remaining second and is refused,
        # instead of the churn handing it a fresh allowance.
        self.assertEqual(finished["state"], "failed")
        self.assertIn("budget_exceeded:seconds", finished["error"])
        spent = budgets.used(self.conn, run_id=run["id"]).get("seconds", 0.0)
        self.assertGreaterEqual(spent, 0.6)
        self.assertLessEqual(spent, 1.0 + 0.6)

    def test_seconds_refusal_before_launch_is_not_an_interruption(self):
        """The historical shape: the precheck refuses the run before any launch.

        This is what a loaded runner produced at head ``2a0b30cc``: the run
        failed with ``budget_exceeded:seconds`` although no step ever started.
        The two assertions the old test used (state and error text) pass here,
        which is why #558 needs the launch record to tell the shapes apart.
        """
        run = self._churn_run()
        beats = []

        def beat(*args, **kwargs):
            beats.append(args)

        # 2 s "elapsed" against the 1 s cap, without sleeping: the same
        # refusal the wall-clock precheck makes on a slow runner.
        with mock.patch("daythread.runtime._heartbeat", side_effect=beat):
            with mock.patch("daythread.runtime._elapsed_seconds", return_value=2.0):
                finished = runtime.execute_run(self.conn, self.home, run["id"])

        self.assertEqual(finished["state"], "failed")
        self.assertIn("budget_exceeded:seconds", finished["error"])
        self.assertEqual(beats, [])
        self.assertEqual(self._started_step_ids(run["id"]), [])
        with self.assertRaises(AssertionError):
            self._assert_interrupted_after_launch(run["id"], "s1")

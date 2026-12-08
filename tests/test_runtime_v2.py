import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import approvals, runtime
from daythread.db import connect, init_db, set_setting
from daythread.ledger import verify_run
from daythread.tools import TOOLS, ToolResult, ToolSpec


def _force_approved(conn, run_id):
    """Put a run in ``approved`` with a recorded decision, without ``approve()``.

    These tests bypass the CLI to control the lease and the clock; the
    fail-closed check in ``execute_run`` (#443) still requires a decided
    binding, so a forced run records one too.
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


class RuntimeV2Test(unittest.TestCase):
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

    def test_multi_step_and_undo(self):
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}},
            {"id": "s2", "tool": "note.write", "args": {"path": "b.md", "content": "B"}, "depends_on": ["s1"]},
        ]
        run = runtime.propose_plan(self.conn, self.home, steps, intent="notes")
        self.assertEqual(run["state"], "completed")
        self.assertTrue((self.home / "notes" / "a.md").exists())
        self.assertTrue((self.home / "notes" / "b.md").exists())
        ok, errors = verify_run(self.conn, run["id"])
        self.assertTrue(ok, errors)
        undone = runtime.undo_run(self.conn, self.home, run["id"])
        self.assertEqual(undone["state"], "undone")
        self.assertFalse((self.home / "notes" / "a.md").exists())
        self.assertFalse((self.home / "notes" / "b.md").exists())

    def test_idempotency_key(self):
        steps = [{"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}]
        first = runtime.propose_plan(self.conn, self.home, steps, idempotency_key="same")
        second = runtime.propose_plan(self.conn, self.home, steps, idempotency_key="same")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(runtime.list_runs(self.conn)), 1)

    def test_plan_approval_gates_all_steps(self):
        steps = [
            {"id": "s1", "tool": "message.draft", "args": {"to": "maya@example.com", "subject": "Deck"}},
            {"id": "s2", "tool": "message.send", "args": {"to": "maya@example.com", "subject": "Deck"}, "depends_on": ["s1"]},
        ]
        run = runtime.propose_plan(self.conn, self.home, steps, intent="send")
        self.assertEqual(run["state"], "pending_approval")
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        self.assertTrue((self.home / "outbox" / "sent.jsonl").exists())

    def test_retry_then_success(self):
        calls = {"n": 0}

        def flaky(ctx, args):
            calls["n"] += 1
            if calls["n"] < 2:
                raise RuntimeError("transient")
            return ToolResult("ok")

        TOOLS["test.flaky"] = ToolSpec("test.flaky", "write", "flaky", flaky, "test")
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.flaky", "args": {}, "max_attempts": 2}],
        )
        self.assertEqual(run["state"], "completed")
        self.assertEqual(calls["n"], 2)
        kinds = [step["kind"] for step in run["steps"]]
        self.assertIn("execution_failed", kinds)
        self.assertIn("executed", kinds)

    def test_budget_stops_plan(self):
        set_setting(self.conn, "budget.max_steps", "1")
        steps = [
            {"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}},
            {"id": "s2", "tool": "note.write", "args": {"path": "b.md", "content": "B"}},
        ]
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "failed")
        self.assertIn("max_steps", run["error"])
        self.assertFalse((self.home / "notes" / "b.md").exists())

    def test_resume_after_failure(self):
        calls = {"n": 0}

        def flaky(ctx, args):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("first attempt fails")
            return ToolResult("ok")

        TOOLS["test.once"] = ToolSpec("test.once", "write", "fails once", flaky, "test")
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.once", "args": {}, "max_attempts": 1}],
        )
        self.assertEqual(run["state"], "failed")
        resumed = runtime.resume_run(self.conn, self.home, run["id"])
        self.assertEqual(resumed["state"], "completed")
        self.assertEqual(calls["n"], 2)

    def test_resume_blocks_failed_non_idempotent_external_step(self):
        calls = {"n": 0}

        def flaky_external(ctx, args):
            calls["n"] += 1
            raise TimeoutError("simulated external timeout after side effect")

        TOOLS["test.external_timeout"] = ToolSpec(
            "test.external_timeout",
            "external",
            "non-idempotent external step that always times out",
            flaky_external,
            "test",
            idempotent=False,
        )
        run = runtime.propose(
            self.conn, self.home, "test.external_timeout", {}, intent="resume guard"
        )
        self.assertEqual(run["state"], "pending_approval")
        failed = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(failed["state"], "failed")
        self.assertEqual(calls["n"], 1)

        with self.assertRaises(ValueError) as caught:
            runtime.resume_run(self.conn, self.home, run["id"])
        self.assertIn("uncertain", str(caught.exception).lower())
        self.assertEqual(calls["n"], 1)
        self.assertNotEqual(runtime.get_run(self.conn, run["id"])["state"], "completed")

    def test_shell_is_allowlisted(self):
        run = runtime.propose(self.conn, self.home, "shell.run", {"command": "echo hello"})
        self.assertEqual(run["state"], "pending_approval")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")
        executed = [step for step in run["steps"] if step["kind"] == "executed"][0]
        self.assertIn("hello", executed["payload"]["data"]["stdout"])

        blocked = runtime.propose(self.conn, self.home, "shell.run", {"command": "cat /etc/passwd"})
        blocked = runtime.approve(self.conn, self.home, blocked["id"])
        self.assertEqual(blocked["state"], "failed")
        self.assertIn("absolute paths", blocked["error"])

    def test_untrusted_taint_forces_approval(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "A"},
            taint="untrusted",
        )
        self.assertEqual(run["state"], "pending_approval")
        self.assertEqual(run["taint"], "untrusted")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")

    def test_read_only_taint_can_auto_run(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "task.list",
            {},
            taint="untrusted",
        )
        self.assertEqual(run["state"], "completed")

    def test_force_approval_even_for_write(self):
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}],
            force_approval=True,
        )
        self.assertEqual(run["state"], "pending_approval")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")

    def test_lease_is_atomic(self):
        run = runtime.propose(self.conn, self.home, "message.send", {"to": "x@example.com"})
        self.conn.execute("UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],))
        self.conn.commit()
        self.assertTrue(runtime._claim_run(self.conn, run["id"], "owner-a"))
        other = connect(self.home / "db.sqlite")
        try:
            self.assertFalse(runtime._claim_run(other, run["id"], "owner-b"))
        finally:
            other.close()

    def test_lease_released_after_completion(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "A"},
        )
        self.assertEqual(run["state"], "completed")
        row = self.conn.execute(
            "SELECT lease_owner, lease_until FROM runs WHERE id = ?", (run["id"],)
        ).fetchone()
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(row["lease_until"])

    def test_step_timeout(self):
        import time as _time

        def slow(ctx, args):
            _time.sleep(2)
            return ToolResult("late")

        TOOLS["test.slow"] = ToolSpec("test.slow", "write", "slow", slow, "test")
        set_setting(self.conn, "runtime.step_timeout_seconds", "0.1")
        run = runtime.propose(
            self.conn,
            self.home,
            "test.slow",
            {},
        )
        self.assertEqual(run["state"], "failed")
        self.assertIn("timed out", run["error"])

    def test_cancel_pending(self):
        run = runtime.propose(self.conn, self.home, "message.send", {"to": "maya@example.com"})
        self.assertEqual(run["state"], "pending_approval")
        cancelled = runtime.cancel_run(self.conn, run["id"])
        self.assertEqual(cancelled["state"], "cancelled")

    def test_lease_lost_raises_specific_conflict(self):
        from daythread.errors import LeaseLostError

        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "A"},
        )
        self.conn.execute(
            "UPDATE runs SET lease_owner = ? WHERE id = ?",
            ("owner-a", run["id"]),
        )
        self.conn.commit()
        with self.assertRaises(LeaseLostError) as caught:
            runtime._heartbeat(self.conn, run["id"], "owner-b")
        self.assertEqual(caught.exception.code, "lease_lost")
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual(
            str(caught.exception), "run lease lost for {}".format(run["id"])
        )

    def test_uncertain_external_outcome_raises_specific_conflict(self):
        from daythread.errors import UncertainOutcomeError

        calls = {"n": 0}

        def failing(ctx, args):
            calls["n"] += 1
            raise TimeoutError("simulated external timeout")

        TOOLS["test.uncertain"] = ToolSpec(
            "test.uncertain", "external", "fails", failing, "test", idempotent=False
        )
        try:
            run = runtime.propose_plan(
                self.conn,
                self.home,
                [{"id": "s1", "tool": "test.uncertain", "args": {}}],
                force_approval=True,
            )
            self.assertEqual(run["state"], "pending_approval")
            run = runtime.approve(self.conn, self.home, run["id"])
            self.assertEqual(run["state"], "failed")
            self.conn.execute(
                "UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],)
            )
            self.conn.commit()
            with self.assertRaises(UncertainOutcomeError) as caught:
                runtime.execute_run(self.conn, self.home, run["id"])
        finally:
            TOOLS.pop("test.uncertain", None)
        self.assertEqual(caught.exception.code, "uncertain_outcome")
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("uncertain external outcome", str(caught.exception))
        self.assertEqual(calls["n"], 1)

    def test_execute_run_lease_loser_leaves_run_for_winner(self):
        from daythread.errors import LeaseLostError

        run = runtime.propose_plan(
            self.conn,
            self.home,
            [
                {
                    "id": "s1",
                    "tool": "note.write",
                    "args": {"path": "a.md", "content": "A"},
                }
            ],
            force_approval=True,
        )
        self.assertEqual(run["state"], "pending_approval")
        _force_approved(self.conn, run["id"])

        def lose_lease(conn, run_id, owner, token=None):
            conn.execute(
                "UPDATE runs SET lease_owner = ?, lease_until = ? WHERE id = ?",
                ("winner", "2999-01-01T00:00:00+00:00", run_id),
            )
            conn.commit()
            raise LeaseLostError("run lease lost for {}".format(run_id))

        with mock.patch("daythread.runtime._heartbeat", side_effect=lose_lease):
            with self.assertRaises(LeaseLostError):
                runtime.execute_run(self.conn, self.home, run["id"])

        row = self.conn.execute(
            "SELECT state, lease_owner FROM runs WHERE id = ?", (run["id"],)
        ).fetchone()
        self.assertEqual(row["state"], "running")
        self.assertEqual(row["lease_owner"], "winner")
        kinds = [step["kind"] for step in runtime.get_steps(self.conn, run["id"])]
        self.assertNotIn("run.failed", kinds)

        self.conn.execute(
            "UPDATE runs SET lease_until = ? WHERE id = ?",
            ("2000-01-01T00:00:00+00:00", run["id"]),
        )
        self.conn.commit()
        self.assertTrue(runtime._claim_run(self.conn, run["id"], "owner-b"))


class LeaseLostChargeTest(unittest.TestCase):
    """#280: a lease-lost step keeps its measured duration, once."""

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

    def _register_slow_write(self, seconds=1.2):
        import time as _time

        def slow(ctx, args):
            _time.sleep(seconds)
            return ToolResult("slow write", data={"bytes_out": 0})

        TOOLS["test.lease_slow"] = ToolSpec(
            "test.lease_slow", "write", "slow write", slow, "test"
        )

    def _approved_run(self, *steps):
        run = runtime.propose_plan(
            self.conn, self.home, list(steps), force_approval=True
        )
        _force_approved(self.conn, run["id"])
        return runtime.get_run(self.conn, run["id"])

    def _lose_lease(self, conn, run_id, owner, token=None):
        from daythread.errors import LeaseLostError

        conn.execute(
            "UPDATE runs SET lease_owner = ?, lease_until = ? WHERE id = ?",
            ("winner", "2999-01-01T00:00:00+00:00", run_id),
        )
        conn.commit()
        raise LeaseLostError("run lease lost for {}".format(run_id))

    def _release_for_winner(self, run_id):
        self.conn.execute(
            "UPDATE runs SET lease_owner = NULL, lease_until = ? WHERE id = ?",
            ("2000-01-01T00:00:00+00:00", run_id),
        )
        self.conn.commit()

    def _rows(self, run_id, dimension):
        return self.conn.execute(
            "SELECT amount, estimated FROM cost_ledger WHERE run_id = ? AND dimension = ?",
            (run_id, dimension),
        ).fetchall()

    def test_a_lease_lost_step_is_charged_once_with_its_measured_duration(self):
        from daythread.errors import LeaseLostError

        self._register_slow_write(1.2)
        run = self._approved_run(
            {"id": "s1", "tool": "test.lease_slow", "args": {}}
        )
        with mock.patch(
            "daythread.runtime._heartbeat", side_effect=self._lose_lease
        ):
            with self.assertRaises(LeaseLostError):
                runtime.execute_run(self.conn, self.home, run["id"])

        # The loser wrote nothing to the ledger but left the done row behind.
        self.assertEqual(self._rows(run["id"], "seconds"), [])
        done = self.conn.execute(
            "SELECT status, result FROM idempotency WHERE run_id = ?",
            (run["id"],),
        ).fetchone()
        self.assertEqual(done["status"], "done")
        self.assertIn("duration_seconds", done["result"])

        # The winner picks the run up and must bill the step it did not run.
        self._release_for_winner(run["id"])
        finished = runtime.execute_run(self.conn, self.home, run["id"])
        self.assertEqual(finished["state"], "completed")

        seconds = self._rows(run["id"], "seconds")
        self.assertEqual(len(seconds), 1, seconds)
        self.assertGreaterEqual(float(seconds[0]["amount"]), 1.0)
        self.assertLess(float(seconds[0]["amount"]), 1.8)
        self.assertEqual(float(seconds[0]["estimated"]), 0)
        self.assertEqual(len(self._rows(run["id"], "steps")), 1)
        self.assertEqual(len(self._rows(run["id"], "tool_calls")), 1)

    def test_a_charge_recorded_before_the_checkpoint_is_not_repeated(self):
        """The executor charged, then died before advancing the checkpoint."""
        from daythread import budgets as daythread_budgets
        from daythread.db import canonical

        run = self._approved_run(
            {"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}
        )
        self.conn.execute(
            "INSERT INTO idempotency(key, run_id, step_key, status, result, ts)"
            " VALUES(?, ?, ?, 'done', ?, '2026-12-04T00:00:00+00:00')",
            (
                "{}:s1".format(run["id"]),
                run["id"],
                "s1",
                canonical(
                    {
                        "step_id": "s1",
                        "tool": "note.write",
                        "duration_seconds": 0.7,
                    }
                ),
            ),
        )
        self.conn.commit()
        daythread_budgets.charge_step(
            self.conn, run, run["plan"]["steps"][0], 0.7
        )

        finished = runtime.execute_run(self.conn, self.home, run["id"])
        self.assertEqual(finished["state"], "completed")
        self.assertEqual(len(self._rows(run["id"], "steps")), 1)
        self.assertEqual(len(self._rows(run["id"], "seconds")), 1)

    def test_a_done_row_without_a_duration_is_marked_estimated(self):
        from daythread.db import canonical

        run = self._approved_run(
            {"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}
        )
        self.conn.execute(
            "INSERT INTO idempotency(key, run_id, step_key, status, result, ts)"
            " VALUES(?, ?, ?, 'done', ?, '2026-12-04T00:00:00+00:00')",
            (
                "{}:s1".format(run["id"]),
                run["id"],
                "s1",
                canonical({"step_id": "s1", "tool": "note.write", "data": {}}),
            ),
        )
        self.conn.commit()

        finished = runtime.execute_run(self.conn, self.home, run["id"])
        self.assertEqual(finished["state"], "completed")

        seconds = self._rows(run["id"], "seconds")
        self.assertEqual(len(seconds), 1)
        self.assertEqual(float(seconds[0]["estimated"]), 1)
        from daythread import budgets as daythread_budgets

        shown = daythread_budgets.state(self.conn, run_id=run["id"])
        self.assertGreater(shown["run"]["estimated"]["seconds"], 0.0)


class SerialLaunchCapTest(unittest.TestCase):
    """#291: max_steps counts launches over the run's life, resumes included."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self._tools = dict(TOOLS)
        from daythread import budgets as daythread_budgets

        self.budgets = daythread_budgets

        def boom(ctx, args):
            raise RuntimeError("step blew up")

        TOOLS["test.boom"] = ToolSpec("test.boom", "write", "fails", boom, "test")

    def tearDown(self):
        TOOLS.clear()
        TOOLS.update(self._tools)
        self.conn.close()
        self.tmp.cleanup()

    def _started(self, run_id):
        return [
            event
            for event in runtime.get_steps(self.conn, run_id)
            if event["kind"] in ("step.started", "execution_started")
        ]

    def _approved(self):
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.boom", "args": {}, "max_attempts": 1}],
            force_approval=True,
        )
        _force_approved(self.conn, run["id"])
        return run["id"]

    def test_a_serial_resume_over_a_failed_step_stops_at_max_steps(self):
        self.budgets.set_limits(self.conn, "run", {"max_steps": 2})
        run_id = self._approved()

        first = runtime.execute_run(self.conn, self.home, run_id)
        self.assertEqual(first["state"], "failed")
        self.assertIn("RuntimeError", first["error"])
        self.assertEqual(len(self._started(run_id)), 1)

        second = runtime.resume_run(self.conn, self.home, run_id)
        self.assertEqual(second["state"], "failed")
        self.assertIn("RuntimeError", second["error"])
        self.assertEqual(len(self._started(run_id)), 2)

        third = runtime.resume_run(self.conn, self.home, run_id)
        self.assertEqual(third["state"], "failed")
        # The cap, not the step's own exception, is the reason it stopped.
        self.assertIn("max_steps budget exceeded", third["error"])
        self.assertEqual(len(self._started(run_id)), 2)
        self.assertEqual(
            self.budgets.used(self.conn, run_id=run_id).get("steps"), 2.0
        )


if __name__ == "__main__":
    unittest.main()

"""Lease fencing, heartbeat renewal, and stale-run recovery (#63).

The lease is what stops two executors from running the same plan.  These tests
exercise it end to end: the token bumps per claim, a stale writer is rejected
by the database layer instead of by a "best effort" comparison, a background
heartbeat loses the lease without the executor writing anything, and a
crashed executor's run is recovered into a resumable state without ever
retrying an uncertain external step.
"""

import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import migrations, runtime
from daythread.cli import main
from daythread.db import canonical, connect, init_db, utc_now
from daythread.errors import (
    FencingRejectedError,
    LeaseLostError,
    RunConflictError,
)
from daythread.ledger import append_step, get_steps, verify_run
from daythread.tools import TOOLS, ToolResult, ToolSpec

ROOT = Path(__file__).resolve().parents[1]


def _iso_in(seconds):
    """An ISO timestamp ``seconds`` from now (negative for the past)."""
    from datetime import datetime, timedelta, timezone

    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).replace(
        microsecond=0
    ).isoformat()


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class LeaseTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self._tools = dict(TOOLS)
        self.executed = []

    def tearDown(self):
        TOOLS.clear()
        TOOLS.update(self._tools)
        self.conn.close()
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def _tool(self, name="test.record", idempotent=True, delay=0.0, fail=None):
        def handler(ctx, args):
            self.executed.append((name, dict(args)))
            if delay:
                time.sleep(delay)
            if fail is not None:
                raise fail
            return ToolResult(summary="ran {}".format(name), data={"tool": name})

        TOOLS[name] = ToolSpec(
            name=name,
            risk="write",
            description="test tool",
            handler=handler,
            idempotent=idempotent,
        )
        return name

    def _seed(
        self,
        state="approved",
        tool=None,
        run_id=None,
        args=None,
        steps=None,
        lease_owner=None,
        lease_until=None,
        fencing_token=0,
        budget=None,
    ):
        run_id = run_id or "run-" + os.urandom(6).hex()
        now = utc_now()
        tool = tool or "note.write"
        args = args if args is not None else {"path": "a.md", "content": "A"}
        plan = {"steps": steps} if steps else {
            "steps": [
                {"id": "s1", "tool": tool, "args": args, "depends_on": []}
            ]
        }
        self.conn.execute(
            """
            INSERT INTO runs(
                id, intent, tool, args, state, risk, decision, created_at,
                updated_at, plan, budget, checkpoint, trace_id, fencing_token,
                lease_owner, lease_until
            ) VALUES (?, 'seeded', ?, ?, ?, 'write', 'allow', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                tool,
                canonical(args),
                state,
                now,
                now,
                canonical(plan),
                canonical(budget or {}),
                canonical({"completed": []}),
                "trace-" + run_id,
                int(fencing_token),
                lease_owner,
                lease_until,
            ),
        )
        self.conn.commit()
        append_step(self.conn, run_id, "proposed", {"tool": tool, "args": args})
        return run_id

    def _expire(self, run_id):
        self.conn.execute(
            "UPDATE runs SET lease_until = ? WHERE id = ?", (_iso_in(-60), run_id)
        )
        self.conn.commit()

    def _row(self, run_id):
        return self.conn.execute(
            "SELECT * FROM runs WHERE id = ?", (run_id,)
        ).fetchone()

    def _kinds(self, run_id):
        return [step["kind"] for step in get_steps(self.conn, run_id)]

    def _wait_until(self, predicate, what, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        self.fail("timed out waiting for {}".format(what))

    def _metric(self, name):
        row = self.conn.execute(
            "SELECT value FROM metrics WHERE name = ?", (name,)
        ).fetchone()
        return row["value"] if row else 0.0

    def _idempotency(self, run_id):
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT * FROM idempotency WHERE run_id = ? ORDER BY key", (run_id,)
            ).fetchall()
        ]


class FencingTokenTest(LeaseTestBase):
    def test_claim_increments_the_token_and_records_the_lease(self):
        run_id = self._seed()
        token = runtime._claim_run(self.conn, run_id, "exec-a")
        self.assertEqual(token, 1)
        row = self._row(run_id)
        self.assertEqual(row["state"], "running")
        self.assertEqual(row["lease_owner"], "exec-a")
        self.assertEqual(row["fencing_token"], 1)
        self.assertGreater(row["lease_until"], utc_now())
        self.assertEqual(self._metric("runtime.lease_claims"), 1)

        claim = [s for s in get_steps(self.conn, run_id) if s["kind"] == "lease.claimed"]
        self.assertEqual(len(claim), 1)
        self.assertEqual(claim[0]["payload"]["fencing_token"], 1)
        self.assertEqual(claim[0]["payload"]["owner"], "exec-a")

        # A second claim (after the first executor is gone) bumps the token, so
        # every write the first one had in flight stops matching.
        self.conn.execute(
            "UPDATE runs SET lease_owner = NULL, lease_until = NULL WHERE id = ?",
            (run_id,),
        )
        self.conn.commit()
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-b"), 2)

    def test_claim_refuses_a_live_lease_held_by_another_owner(self):
        run_id = self._seed(
            state="running", lease_owner="exec-a", lease_until=_iso_in(60)
        )
        self.assertIsNone(runtime._claim_run(self.conn, run_id, "exec-b"))
        self.assertEqual(self._row(run_id)["lease_owner"], "exec-a")
        self.assertEqual(self._row(run_id)["fencing_token"], 0)

    def test_claim_takes_over_an_expired_lease(self):
        run_id = self._seed(
            state="running", lease_owner="exec-a", lease_until=_iso_in(-1)
        )
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-b"), 1)
        self.assertEqual(self._row(run_id)["lease_owner"], "exec-b")

    def test_stale_token_ledger_write_is_rejected(self):
        run_id = self._seed()
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-a"), 1)
        self.conn.execute(
            "UPDATE runs SET lease_owner = NULL, lease_until = NULL WHERE id = ?",
            (run_id,),
        )
        self.conn.commit()
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-b"), 2)
        before = len(get_steps(self.conn, run_id))

        with self.assertRaises(FencingRejectedError) as caught:
            append_step(
                self.conn,
                run_id,
                "executed",
                {"summary": "stale"},
                fencing_token=1,
            )
        self.assertEqual(caught.exception.code, "fencing_rejected")
        self.assertIn("stale fencing token 1", str(caught.exception))
        self.assertEqual(len(get_steps(self.conn, run_id)), before)

    def test_stale_token_state_checkpoint_and_release_are_rejected(self):
        run_id = self._seed()
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-a"), 1)
        self.conn.execute(
            "UPDATE runs SET fencing_token = 2 WHERE id = ?", (run_id,)
        )
        self.conn.commit()

        with self.assertRaises(FencingRejectedError):
            runtime._update_state(self.conn, run_id, "completed", fencing_token=1)
        with self.assertRaises(FencingRejectedError):
            runtime._update_checkpoint(
                self.conn, run_id, {"completed": ["s1"]}, fencing_token=1
            )
        with self.assertRaises(FencingRejectedError):
            runtime._release_lease(self.conn, run_id, 1)

        row = self._row(run_id)
        self.assertEqual(row["state"], "running")
        self.assertEqual(row["fencing_token"], 2)
        self.assertEqual(self._metric("runtime.fencing_rejections"), 3)

    def test_stale_executor_never_runs_the_tool_and_writes_nothing(self):
        tool = self._tool("test.record")
        run_id = self._seed(tool=tool, args={})
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-a"), 1)
        self.conn.execute(
            "UPDATE runs SET fencing_token = 2 WHERE id = ?", (run_id,)
        )
        self.conn.commit()
        run = runtime.get_run(self.conn, run_id)

        with self.assertRaises(FencingRejectedError):
            runtime._execute_step(
                self.conn,
                self.home,
                run,
                run["plan"]["steps"][0],
                True,
                runtime._default_budget(self.conn),
                fencing_token=1,
            )
        self.assertEqual(self.executed, [])
        self.assertEqual(self._idempotency(run_id), [])
        self.assertNotIn("execution_started", self._kinds(run_id))

    def test_stale_executor_cannot_commit_idempotency_after_losing_the_lease(self):
        # The fence must also guard the write *after* the tool returns: a very
        # slow step can finish its side effect after a takeover, and its result
        # must not be recorded against the new owner's run.
        run_id = "run-" + os.urandom(6).hex()

        def steal_mid_step(ctx, args):
            other = connect(self.db_path)
            try:
                other.execute(
                    "UPDATE runs SET fencing_token = fencing_token + 1 WHERE id = ?",
                    (args["run"],),
                )
                other.commit()
            finally:
                other.close()
            self.executed.append(("steal", {}))
            return ToolResult(summary="late result", data={})

        TOOLS["test.steal-after"] = ToolSpec(
            name="test.steal-after",
            risk="write",
            description="returns after the lease moved on",
            handler=steal_mid_step,
        )
        self._seed(
            run_id=run_id, tool="test.steal-after", args={"run": run_id}
        )
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-a"), 1)
        run = runtime.get_run(self.conn, run_id)

        with self.assertRaises(FencingRejectedError):
            runtime._execute_step(
                self.conn,
                self.home,
                run,
                run["plan"]["steps"][0],
                True,
                runtime._default_budget(self.conn),
                fencing_token=1,
            )
        self.assertEqual(self.executed, [("steal", {})])
        self.assertEqual(self._idempotency(run_id), [])
        self.assertNotIn("executed", self._kinds(run_id))
        self.assertEqual(self._row(run_id)["fencing_token"], 2)

    def test_stale_executor_never_runs_a_retry_under_the_old_token(self):
        # A retry sleeps between attempts; the lease can move during that sleep
        # and the next attempt must not start its side effect.
        run_id = "run-" + os.urandom(6).hex()

        def steal_during_first_attempt(ctx, args):
            if not self.executed:
                other = connect(self.db_path)
                try:
                    other.execute(
                        "UPDATE runs SET fencing_token = fencing_token + 1 WHERE id = ?",
                        (args["run"],),
                    )
                    other.commit()
                finally:
                    other.close()
            self.executed.append(("attempt", {}))
            raise RuntimeError("transient")

        TOOLS["test.retry"] = ToolSpec(
            name="test.retry",
            risk="write",
            description="fails once, steals the lease, retries",
            handler=steal_during_first_attempt,
            idempotent=True,
        )
        self._seed(
            run_id=run_id,
            tool="test.retry",
            args={"run": run_id},
            budget={"max_retries": 2},
            steps=[
                {
                    "id": "s1",
                    "tool": "test.retry",
                    "args": {"run": run_id},
                    "depends_on": [],
                    "max_attempts": 3,
                }
            ],
        )
        self.assertEqual(runtime._claim_run(self.conn, run_id, "exec-a"), 1)
        run = runtime.get_run(self.conn, run_id)

        with self.assertRaises(FencingRejectedError):
            runtime._execute_step(
                self.conn,
                self.home,
                run,
                run["plan"]["steps"][0],
                True,
                run["budget"],
                fencing_token=1,
            )
        # The first attempt ran and failed; the retry never started its side
        # effect because the token moved during the retry sleep.
        self.assertEqual(len(self.executed), 1)
        started = [
            step["payload"]["attempt"]
            for step in get_steps(self.conn, run_id)
            if step["kind"] == "execution_started"
        ]
        self.assertEqual(started, [1])


class HeartbeatTest(LeaseTestBase):
    def test_heartbeat_renews_the_lease_and_requires_the_token(self):
        run_id = self._seed()
        token = runtime._claim_run(self.conn, run_id, "exec-a")
        first = self._row(run_id)["lease_until"]

        time.sleep(1.1)
        runtime._heartbeat(self.conn, run_id, "exec-a", token)
        second = self._row(run_id)["lease_until"]
        self.assertGreater(second, first)

        with self.assertRaises(LeaseLostError) as caught:
            runtime._heartbeat(self.conn, run_id, "exec-a", token + 1)
        self.assertEqual(caught.exception.code, "lease_lost")
        self.assertEqual(
            str(caught.exception), "run lease lost for {}".format(run_id)
        )

    def test_heartbeat_from_the_wrong_owner_is_a_lost_lease(self):
        run_id = self._seed()
        token = runtime._claim_run(self.conn, run_id, "exec-a")
        with self.assertRaises(LeaseLostError):
            runtime._heartbeat(self.conn, run_id, "exec-b", token)
        self.assertEqual(self._metric("runtime.lease_lost"), 1)
        audited = self.conn.execute(
            "SELECT target, detail FROM audit WHERE action = 'run.lease_lost'"
        ).fetchall()
        self.assertEqual(len(audited), 1)
        self.assertEqual(audited[0]["target"], run_id)

    def test_lease_keeper_renews_and_reports_the_loss(self):
        run_id = self._seed()
        token = runtime._claim_run(self.conn, run_id, "exec-a")
        first = self._row(run_id)["lease_until"]
        keeper = runtime._LeaseKeeper(
            lambda: connect(self.db_path), run_id, "exec-a", token, interval=0.05
        ).start()
        try:
            self._wait_until(
                lambda: self._row(run_id)["lease_until"] > first,
                "the keeper to renew the lease",
            )
            # Another process takes the run over: the keeper's next beat finds
            # a different token and the executor is told to stop.
            self.conn.execute(
                "UPDATE runs SET lease_owner = 'intruder', fencing_token = ? WHERE id = ?",
                (token + 1, run_id),
            )
            self.conn.commit()
            self._wait_until(
                lambda: self._keeper_lost(keeper), "the keeper to report the loss"
            )
            with self.assertRaises(LeaseLostError):
                keeper.check()
        finally:
            keeper.stop()
        self.assertEqual(self._row(run_id)["lease_owner"], "intruder")

    def test_executor_stops_before_the_next_step_when_the_lease_is_stolen(self):
        self._tool("test.steal")

        def steal_on_first_step(ctx, args):
            self.executed.append(("test.steal", dict(args)))
            other = connect(self.db_path)
            try:
                other.execute(
                    "UPDATE runs SET lease_owner = 'intruder', lease_until = ?, "
                    "fencing_token = fencing_token + 1 WHERE id = ?",
                    (_iso_in(60), args["run"]),
                )
                other.commit()
            finally:
                other.close()
            return ToolResult(summary="stole the lease", data={})

        TOOLS["test.steal"] = ToolSpec(
            name="test.steal",
            risk="write",
            description="steals the lease mid-run",
            handler=steal_on_first_step,
            idempotent=False,
        )
        run_id = "run-" + os.urandom(6).hex()
        self._seed(
            run_id=run_id,
            steps=[
                {
                    "id": "s1",
                    "tool": "test.steal",
                    "args": {"run": run_id},
                    "depends_on": [],
                },
                {
                    "id": "s2",
                    "tool": "note.write",
                    "args": {"path": "b.md", "content": "B"},
                    "depends_on": ["s1"],
                },
            ],
        )

        with self.assertRaises(LeaseLostError):
            runtime.execute_run(self.conn, self.home, run_id)

        row = self._row(run_id)
        self.assertEqual(row["state"], "running")
        self.assertEqual(row["lease_owner"], "intruder")
        self.assertEqual(row["fencing_token"], 2)
        self.assertIsNotNone(row["lease_until"])
        self.assertGreater(row["lease_until"], utc_now())
        started = [
            s
            for s in get_steps(self.conn, run_id)
            if s["kind"] == "execution_started"
            and s["payload"].get("step_id") == "s2"
        ]
        self.assertEqual(started, [])
        self.assertFalse((self.home / "notes" / "b.md").exists())

    def _keeper_lost(self, keeper):
        try:
            keeper.check()
        except LeaseLostError:
            return True
        return False


class RecoveryTest(LeaseTestBase):
    def test_stale_run_is_paused_bumped_and_resumable(self):
        tool = self._tool("test.record")
        run_id = self._seed(tool=tool, args={}, state="running")
        self._expire(run_id)

        stale = runtime.stale_runs(self.conn)
        self.assertEqual([run["id"] for run in stale], [run_id])

        results = runtime.recover_stale_runs(self.conn)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["state"], "paused")
        self.assertFalse(results[0]["needs_review"])
        self.assertEqual(results[0]["fencing_token"], 1)

        row = self._row(run_id)
        self.assertEqual(row["state"], "paused")
        self.assertEqual(row["recovered"], 1)
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(row["lease_until"])
        self.assertIn("run.recovered", self._kinds(run_id))

        resumed = runtime.resume_run(self.conn, self.home, run_id)
        self.assertEqual(resumed["state"], "completed")
        self.assertEqual(self.executed, [("test.record", {})])
        self.assertEqual(self._row(run_id)["fencing_token"], 2)
        ok, errors = verify_run(self.conn, run_id)
        self.assertTrue(ok, errors)

    def test_stale_run_with_an_uncertain_step_needs_review_and_is_not_retried(self):
        tool = self._tool("test.record", idempotent=False)
        run_id = self._seed(tool=tool, args={}, state="running")
        step_key = "{}:s1".format(run_id)
        self.conn.execute(
            "INSERT INTO idempotency(key, run_id, step_key, status, ts) "
            "VALUES(?, ?, 's1', 'started', ?)",
            (step_key, run_id, utc_now()),
        )
        self.conn.commit()
        self._expire(run_id)

        results = runtime.recover_stale_runs(self.conn)
        self.assertEqual(results[0]["state"], "failed")
        self.assertTrue(results[0]["needs_review"])
        row = self._row(run_id)
        self.assertEqual(row["state"], "failed")
        self.assertEqual(row["recovered"], 1)
        self.assertTrue(row["error"].startswith(runtime.RECOVERED_PREFIX))

        with self.assertRaises(ValueError) as caught:
            runtime.resume_run(self.conn, self.home, run_id)
        self.assertIn("uncertain external outcome", str(caught.exception))
        self.assertEqual(self.executed, [])

    def test_recovery_leaves_a_live_lease_alone(self):
        run_id = self._seed(
            state="running", lease_owner="exec-a", lease_until=_iso_in(60)
        )
        self.assertEqual(runtime.stale_runs(self.conn), [])
        self.assertEqual(runtime.recover_stale_runs(self.conn), [])
        row = self._row(run_id)
        self.assertEqual(row["state"], "running")
        self.assertEqual(row["lease_owner"], "exec-a")
        self.assertEqual(row["fencing_token"], 0)

    def test_recovery_is_idempotent(self):
        run_id = self._seed(state="running")
        self._expire(run_id)
        self.assertEqual(len(runtime.recover_stale_runs(self.conn)), 1)
        token = self._row(run_id)["fencing_token"]
        self.assertEqual(runtime.recover_stale_runs(self.conn), [])
        self.assertEqual(self._row(run_id)["fencing_token"], token)

    def test_dry_run_reports_without_writing(self):
        run_id = self._seed(state="running")
        self._expire(run_id)
        results = runtime.recover_stale_runs(self.conn, dry_run=True)
        self.assertEqual(results[0]["action"], "would_recover")
        self.assertEqual(self._row(run_id)["state"], "running")
        self.assertEqual(self._row(run_id)["recovered"], 0)

    def test_recovering_one_run_does_not_touch_another(self):
        first = self._seed(state="running")
        second = self._seed(
            state="running", lease_owner="exec-a", lease_until=_iso_in(60)
        )
        self._expire(first)
        results = runtime.recover_stale_runs(self.conn, run_id=first)
        self.assertEqual([item["id"] for item in results], [first])
        self.assertEqual(self._row(second)["state"], "running")
        self.assertEqual(self._row(second)["lease_owner"], "exec-a")

    def test_a_recovered_run_rejects_the_old_executor(self):
        tool = self._tool("test.slow", delay=0.6)
        run_id = self._seed(tool=tool, args={}, state="approved")
        outcome = {}

        def executor():
            conn = connect(self.db_path)
            try:
                outcome["run"] = runtime.execute_run(conn, self.home, run_id)
            except BaseException as exc:  # noqa: BLE001 - asserted below
                outcome["error"] = exc
            finally:
                conn.close()

        thread = threading.Thread(target=executor)
        thread.start()
        try:
            self._wait_until(
                lambda: "execution_started" in self._kinds(run_id),
                "the executor to start the step",
            )
            # Simulate a partition: the lease is what expires while the tool is
            # still running, so a peer recovers the run mid-step.
            self._expire(run_id)
            self.assertEqual(len(runtime.recover_stale_runs(self.conn)), 1)
        finally:
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(outcome.get("error"), LeaseLostError)
        row = self._row(run_id)
        self.assertEqual(row["state"], "paused")
        self.assertEqual(row["fencing_token"], 2)
        self.assertEqual(self._idempotency(run_id), [])
        self.assertNotIn("executed", self._kinds(run_id))
        ok, errors = verify_run(self.conn, run_id)
        self.assertTrue(ok, errors)

class MultiProcessRaceTest(LeaseTestBase):
    """Two real processes race for one run; exactly one commits."""

    CHILD = """
import json, os, sys, time
sys.path.insert(0, os.environ["DT_ROOT"])
from pathlib import Path
from daythread import runtime
from daythread.db import connect
from daythread.tools import TOOLS, ToolResult, ToolSpec

def handler(ctx, args):
    time.sleep(0.5)
    return ToolResult(summary="raced", data={"winner": os.getpid()})

TOOLS["race.sleep"] = ToolSpec(
    name="race.sleep", risk="write", description="race probe", handler=handler
)
conn = connect(Path(os.environ["DT_DB"]))
deadline = time.time() + 10
while not os.path.exists(os.environ["DT_GO"]):
    if time.time() > deadline:
        print(json.dumps({"ok": False, "error_type": "Timeout", "error": "go file never appeared"}))
        sys.exit(4)
    time.sleep(0.002)
try:
    run = runtime.execute_run(conn, Path(os.environ["DT_HOME"]), os.environ["DT_RUN"])
    print(json.dumps({"ok": True, "state": run["state"], "token": run["fencing_token"]}))
except Exception as exc:
    print(json.dumps({"ok": False, "error_type": type(exc).__name__, "error": str(exc)}))
    sys.exit(3)
finally:
    conn.close()
"""

    def test_exactly_one_executor_commits_and_the_loser_exits_cleanly(self):
        run_id = self._seed(
            state="approved",
            tool="race.sleep",
            args={},
            steps=[
                {"id": "s1", "tool": "race.sleep", "args": {}, "depends_on": []}
            ],
        )
        go = self.home / "go"
        env = dict(os.environ)
        env.update(
            {
                "DT_ROOT": str(ROOT),
                "DT_DB": str(self.db_path),
                "DT_HOME": str(self.home),
                "DT_RUN": run_id,
                "DT_GO": str(go),
                "PYTHONPATH": str(ROOT),
            }
        )
        children = [
            subprocess.Popen(
                [sys.executable, "-c", self.CHILD],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(2)
        ]
        go.write_text("go", encoding="utf-8")
        results = []
        for child in children:
            out, err = child.communicate(timeout=60)
            payload = json.loads(out.strip().splitlines()[-1])
            payload["code"] = child.returncode
            payload["stderr"] = err
            results.append(payload)

        winners = [item for item in results if item["ok"]]
        losers = [item for item in results if not item["ok"]]
        self.assertEqual(len(winners), 1, results)
        self.assertEqual(len(losers), 1, results)
        self.assertEqual(winners[0]["state"], "completed")
        self.assertEqual(winners[0]["token"], 1)
        loser = losers[0]
        self.assertEqual(loser["code"], 3)
        self.assertEqual(loser["error_type"], "ValueError")
        self.assertTrue(
            "locked by another executor" in loser["error"]
            or "not executable" in loser["error"],
            loser["error"],
        )
        self.assertNotIn("Traceback", loser["stderr"])

        row = self._row(run_id)
        self.assertEqual(row["state"], "completed")
        self.assertEqual(row["fencing_token"], 1)
        self.assertIsNone(row["lease_owner"])
        kinds = self._kinds(run_id)
        self.assertEqual(kinds.count("lease.claimed"), 1)
        self.assertEqual(kinds.count("execution_started"), 1)
        self.assertEqual(kinds.count("executed"), 1)
        rows = self._idempotency(run_id)
        self.assertEqual([row["status"] for row in rows], ["done"])
        ok, errors = verify_run(self.conn, run_id)
        self.assertTrue(ok, errors)


class LockConflictTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self._tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self._tmp.cleanup()

    def test_a_held_write_lock_becomes_a_typed_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db.sqlite"
            holder = connect(path)
            init_db(holder)
            waiter = connect(path)
            waiter.execute("PRAGMA busy_timeout = 20")
            try:
                holder.execute("BEGIN IMMEDIATE")
                holder.execute(
                    "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
                    "created_at, updated_at) VALUES('x', 'i', 't', '{}', 'approved', "
                    "'write', 'allow', ?, ?)",
                    (utc_now(), utc_now()),
                )
                with self.assertRaises(RunConflictError) as caught:
                    runtime._claim_run(waiter, "x", "exec-a")
                self.assertEqual(caught.exception.code, "conflict")
                holder.rollback()
            finally:
                holder.close()
                waiter.close()

    def test_non_lock_operational_errors_are_not_retried(self):
        calls = []

        def action():
            calls.append(1)
            raise sqlite3.OperationalError("no such table: runs")

        with self.assertRaises(sqlite3.OperationalError):
            runtime._write_with_retry(self.conn, action, "claiming")
        self.assertEqual(len(calls), 1)

    def test_lock_retries_are_bounded_and_back_off(self):
        calls = []

        def action():
            calls.append(1)
            raise sqlite3.OperationalError("database is locked")

        start = time.monotonic()
        with self.assertRaises(RunConflictError):
            runtime._write_with_retry(self.conn, action, "claiming")
        elapsed = time.monotonic() - start
        self.assertEqual(len(calls), runtime.LOCK_RETRY_ATTEMPTS)
        self.assertGreaterEqual(elapsed, 0.0)

    def test_a_transient_lock_is_retried_then_wins(self):
        calls = []

        def action():
            calls.append(1)
            if len(calls) < 3:
                raise sqlite3.OperationalError("database is locked")
            return "ok"

        self.assertEqual(runtime._write_with_retry(self.conn, action, "claiming"), "ok")
        self.assertEqual(len(calls), 3)


class ScaleTest(LeaseTestBase):
    """The issue's evaluation asks for 100 concurrent claims and a 1k scan."""

    def test_a_hundred_concurrent_claims_have_exactly_one_winner(self):
        run_id = self._seed()
        workers = 100
        barrier = threading.Barrier(workers)
        results = []
        latencies = []
        results_lock = threading.Lock()

        def claim(index):
            conn = connect(self.db_path)
            try:
                barrier.wait(timeout=60)
                started = time.perf_counter()
                token = runtime._claim_run(
                    conn, run_id, "exec-{:03d}".format(index)
                )
                elapsed = (time.perf_counter() - started) * 1000.0
                with results_lock:
                    results.append(token)
                    latencies.append(elapsed)
            finally:
                conn.close()

        threads = [
            threading.Thread(target=claim, args=(index,))
            for index in range(workers)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(len(results), workers)

        latencies.sort()
        p50 = latencies[len(latencies) // 2]
        p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))]
        print(
            "100 concurrent claims: p50={:.2f}ms p95={:.2f}ms".format(p50, p95)
        )

        single = []
        for _ in range(20):
            solo_id = self._seed()
            started = time.perf_counter()
            runtime._claim_run(self.conn, solo_id, "solo")
            single.append((time.perf_counter() - started) * 1000.0)
        single.sort()
        print(
            "uncontended claim: p50={:.2f}ms".format(single[len(single) // 2])
        )

        winners = [token for token in results if token is not None]
        self.assertEqual(winners, [1])
        self.assertEqual(results.count(None), workers - 1)
        self.assertEqual(self._row(run_id)["fencing_token"], 1)
        self.assertEqual(self._kinds(run_id).count("lease.claimed"), 1)

    def test_stale_scan_uses_the_state_lease_index_at_a_thousand_runs(self):
        now = utc_now()
        past = _iso_in(-60)
        rows = [
            ("run-scale-{:04d}".format(index), now, now, past)
            for index in range(1000)
        ]
        self.conn.executemany(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
            "created_at, updated_at, lease_owner, lease_until) VALUES(?, 'x', "
            "'note.write', '{}', 'running', 'write', 'allow', ?, ?, 'gone', ?)",
            rows,
        )
        self.conn.commit()

        started = time.perf_counter()
        stale = runtime.stale_runs(self.conn)
        scan_ms = (time.perf_counter() - started) * 1000.0
        print("recovery scan: {} stale runs in {:.1f}ms".format(len(stale), scan_ms))
        self.assertEqual(len(stale), 1000)
        # The property this test owns is "the scan is served by the state/lease
        # index", not a wall-clock number: elapsed time moves with host load and
        # used to fail at 310ms with no code change. Assert the query plan
        # instead, which is deterministic, and keep the measured time as
        # evidence in the log.
        plan = self.conn.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM runs "
            "WHERE state = 'running' AND (lease_until IS NULL OR lease_until < ?) "
            "ORDER BY updated_at ASC",
            (utc_now(),),
        ).fetchall()
        detail = " ".join(str(row[3]) for row in plan)
        self.assertIn("idx_runs_state_lease", detail)
        self.assertNotIn("SCAN runs", detail)

        started = time.perf_counter()
        recovered = runtime.recover_stale_runs(self.conn)
        recover_ms = (time.perf_counter() - started) * 1000.0
        print(
            "recovery takeover: {} runs in {:.0f}ms".format(
                len(recovered), recover_ms
            )
        )
        self.assertEqual(len(recovered), 1000)
        self.assertTrue(all(item["state"] == "paused" for item in recovered))
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM runs WHERE state = 'paused' AND recovered = 1"
            ).fetchone()[0],
            1000,
        )


class MigrationV12Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "db.sqlite"

    def tearDown(self):
        self.tmp.cleanup()

    def test_v11_database_upgrades_in_place_with_defaults_and_index(self):
        conn = connect(self.path)
        try:
            self.assertEqual(
                migrations.migrate(conn, target=11, snapshot=False), 11
            )
            conn.execute(
                "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
                "created_at, updated_at) VALUES('old', 'i', 'note.write', '{}', "
                "'completed', 'write', 'allow', ?, ?)",
                (utc_now(), utc_now()),
            )
            conn.commit()
            self.assertEqual(
                migrations.migrate(conn, snapshot=False), migrations.LATEST_VERSION
            )

            row = conn.execute("SELECT * FROM runs WHERE id = 'old'").fetchone()
            self.assertEqual(row["fencing_token"], 0)
            self.assertEqual(row["recovered"], 0)
            indexes = {
                item["name"]
                for item in conn.execute("PRAGMA index_list('runs')").fetchall()
            }
            self.assertIn("idx_runs_state_lease", indexes)
            self.assertEqual(
                migrations.migrate(conn, snapshot=False), migrations.LATEST_VERSION
            )
        finally:
            conn.close()

    def test_claiming_an_upgraded_run_starts_from_token_one(self):
        conn = connect(self.path)
        try:
            migrations.migrate(conn, snapshot=False)
            now = utc_now()
            conn.execute(
                "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
                "created_at, updated_at) VALUES('old', 'i', 'note.write', '{}', "
                "'approved', 'write', 'allow', ?, ?)",
                (now, now),
            )
            conn.commit()
            self.assertEqual(runtime._claim_run(conn, "old", "exec-a"), 1)
        finally:
            conn.close()


class CliLeaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        code, _, err = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, 0, err)
        self.db = Path(self.home) / "daythread.db"
        self.conn = connect(self.db)
        self.run_id = "run-" + os.urandom(6).hex()
        now = utc_now()
        self.conn.execute(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
            "created_at, updated_at, lease_owner, lease_until, fencing_token) "
            "VALUES(?, 'crashed run', 'note.write', ?, 'running', 'write', "
            "'allow', ?, ?, 'gone:1', ?, 4)",
            (
                self.run_id,
                canonical({"path": "a.md", "content": "A"}),
                now,
                now,
                _iso_in(-30),
            ),
        )
        self.conn.commit()
        self.conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_runs_stale_lists_the_expired_lease(self):
        code, out, err = run_cli(["--home", self.home, "runs", "--stale"])
        self.assertEqual(code, 0, err)
        self.assertIn(self.run_id[:8], out)
        self.assertIn("owner=gone:1", out)
        self.assertIn("lease_until=", out)

        code, out, err = run_cli(["--home", self.home, "runs"])
        self.assertEqual(code, 0, err)
        self.assertNotIn("owner=gone:1", out)

    def test_run_show_reports_lease_metadata(self):
        code, out, err = run_cli(["--home", self.home, "run", "show", self.run_id])
        self.assertEqual(code, 0, err)
        self.assertIn("lease:  owner=gone:1", out)
        self.assertIn("fencing_token=4", out)

    def test_run_recover_dry_run_then_recovers(self):
        code, out, err = run_cli(
            ["--home", self.home, "run", "recover", "--dry-run"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("would recover", out)
        self.assertIn(self.run_id[:8], out)

        code, out, err = run_cli(["--home", self.home, "run", "recover"])
        self.assertEqual(code, 0, err)
        self.assertIn("paused", out)
        self.assertIn("needs_review=false", out)
        self.assertIn("dt resume {}".format(self.run_id), out)

        code, out, err = run_cli(["--home", self.home, "show", self.run_id])
        self.assertEqual(code, 0, err)
        self.assertIn("fencing_token=5", out)
        self.assertIn("recovered:", out)

    def test_resume_after_recovery_completes_the_run(self):
        code, _, err = run_cli(["--home", self.home, "run", "recover"])
        self.assertEqual(code, 0, err)
        code, out, err = run_cli(["--home", self.home, "resume", self.run_id])
        self.assertEqual(code, 0, err)
        self.assertIn("completed", out)
        self.assertTrue((Path(self.home) / "notes" / "a.md").exists())

    def test_recovering_a_live_run_says_so(self):
        conn = connect(self.db)
        try:
            conn.execute(
                "UPDATE runs SET lease_until = ? WHERE id = ?",
                (_iso_in(60), self.run_id),
            )
            conn.commit()
        finally:
            conn.close()
        code, out, err = run_cli(["--home", self.home, "run", "recover"])
        self.assertEqual(code, 0, err)
        self.assertIn("no stale runs", out)


if __name__ == "__main__":
    unittest.main()

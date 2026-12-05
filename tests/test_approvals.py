import hashlib
import io
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import approvals, backup, migrations, runtime
from daythread.cli import main as cli_main
from daythread.db import SCHEMA, canonical, connect, init_db
from daythread.errors import ApprovalStaleError


def _sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class ApprovalBindingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _pending_run(self):
        return runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )

    def _plan_text(self, run_id):
        row = self.conn.execute(
            "SELECT plan FROM runs WHERE id = ?", (run_id,)
        ).fetchone()
        return row["plan"]

    def _mutate_plan(self, run_id):
        mutated = canonical(
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "someone-else@example.com",
                            "subject": "Deck",
                            "body": "hi",
                        },
                        "depends_on": [],
                        "max_attempts": 2,
                    }
                ]
            }
        )
        self.conn.execute(
            "UPDATE runs SET plan = ? WHERE id = ?", (mutated, run_id)
        )
        self.conn.commit()
        return mutated

    def _mark_executable(self, run_id):
        row = approvals.latest(self.conn, run_id)
        approvals.mark_approved(self.conn, row["id"], "user", "2026-12-05T00:00:00Z")
        self.conn.execute(
            "UPDATE runs SET state = 'approved' WHERE id = ?", (run_id,)
        )
        self.conn.commit()

    def _sent(self):
        return self.home / "outbox" / "sent.jsonl"

    def test_a_pending_run_records_the_diff_hash_the_approver_will_see(self):
        run = self._pending_run()
        self.assertEqual(run["state"], "pending_approval")
        rows = approvals.for_run(self.conn, run["id"])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        plan_text = self._plan_text(run["id"])
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["diff_json"], plan_text)
        self.assertEqual(row["diff_hash"], _sha256(plan_text))
        self.assertEqual(row["legacy"], 0)
        self.assertIsNone(row["decided_at"])
        self.assertIsNone(row["approver"])

    def test_approve_records_the_approver_and_the_decision_time(self):
        run = self._pending_run()
        approved = runtime.approve(self.conn, self.home, run["id"], approver="alice")
        self.assertEqual(approved["state"], "completed")
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["status"], "approved")
        self.assertEqual(row["approver"], "alice")
        self.assertIsNotNone(row["decided_at"])
        self.assertTrue(self._sent().exists())

    def test_a_plan_mutated_after_the_request_is_refused_at_approval(self):
        run = self._pending_run()
        self._mutate_plan(run["id"])
        with self.assertRaises(ApprovalStaleError):
            runtime.approve(self.conn, self.home, run["id"])
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["status"], "stale")
        state = self.conn.execute(
            "SELECT state FROM runs WHERE id = ?", (run["id"],)
        ).fetchone()["state"]
        self.assertEqual(state, "pending_approval")
        # F6: no decision was recorded either. Without this assertion,
        # deleting the pre-approve hash check stays green because execution
        # refuses the mutated plan later, after the row was already bound.
        self.assertIsNone(row["approver"])
        self.assertIsNone(row["decided_at"])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND kind = 'approval'",
                (run["id"],),
            ).fetchone()[0],
            0,
        )
        self.assertFalse(self._sent().exists())

    def test_a_plan_mutated_after_approval_is_refused_at_execution(self):
        run = self._pending_run()
        self._mark_executable(run["id"])
        self._mutate_plan(run["id"])
        with self.assertRaises(ApprovalStaleError):
            runtime.execute_run(self.conn, self.home, run["id"])
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["status"], "stale")
        state = self.conn.execute(
            "SELECT state FROM runs WHERE id = ?", (run["id"],)
        ).fetchone()["state"]
        self.assertEqual(state, "pending_approval")
        self.assertFalse(self._sent().exists())

    def test_an_interrupted_approve_leaves_the_run_pending_and_unexecutable(self):
        run = self._pending_run()
        with mock.patch.object(
            approvals, "mark_approved", side_effect=RuntimeError("disk full")
        ):
            with self.assertRaises(RuntimeError):
                runtime.approve(self.conn, self.home, run["id"])
        state = self.conn.execute(
            "SELECT state FROM runs WHERE id = ?", (run["id"],)
        ).fetchone()["state"]
        self.assertEqual(state, "pending_approval")
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["status"], "pending")
        self.assertIsNone(row["approver"])
        self.assertIsNone(row["decided_at"])
        self._mutate_plan(run["id"])
        with self.assertRaises(ValueError):
            runtime.execute_run(self.conn, self.home, run["id"])
        self.assertFalse(self._sent().exists())
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM run_steps WHERE run_id = ? AND kind = 'approval'",
                (run["id"],),
            ).fetchone()[0],
            0,
        )

    def test_concurrent_stale_execution_records_one_stale_step(self):
        run = self._pending_run()
        self._mark_executable(run["id"])
        self._mutate_plan(run["id"])

        barrier = threading.Barrier(2)
        original = runtime.get_run
        seen = [0]
        guard = threading.Lock()

        def gated(conn, run_id):
            with guard:
                first = seen[0] < 2
                if first:
                    seen[0] += 1
            if first:
                barrier.wait(timeout=10)
            return original(conn, run_id)

        errors = []

        def worker():
            conn = connect(self.home / "daythread.db")
            try:
                try:
                    runtime.execute_run(conn, self.home, run["id"])
                except Exception as exc:  # noqa: BLE001 - collected below
                    errors.append(exc)
            finally:
                conn.close()

        with mock.patch.object(runtime, "get_run", gated):
            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=20)

        self.assertEqual(len(errors), 2, errors)
        self.assertEqual(
            sum(isinstance(exc, ApprovalStaleError) for exc in errors), 1, errors
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM run_steps"
                " WHERE run_id = ? AND kind = 'approval.stale'",
                (run["id"],),
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self._sent().exists())

    def test_execution_refuses_a_binding_whose_hash_does_not_match_its_diff(self):
        run = self._pending_run()
        self._mark_executable(run["id"])
        row = approvals.latest(self.conn, run["id"])
        other = canonical(
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {"to": "other@example.com", "body": "hi"},
                        "depends_on": [],
                        "max_attempts": 2,
                    }
                ]
            }
        )
        # Make runs.plan hash to the value the binding claims, so only a
        # re-hash of diff_json can detect that it describes a different plan.
        self.conn.execute(
            "UPDATE approvals SET diff_hash = ? WHERE id = ?",
            (_sha256(other), row["id"]),
        )
        self.conn.execute(
            "UPDATE runs SET plan = ? WHERE id = ?", (other, run["id"])
        )
        self.conn.commit()
        with self.assertRaises(ApprovalStaleError):
            runtime.execute_run(self.conn, self.home, run["id"])
        self.assertEqual(
            approvals.latest(self.conn, run["id"])["status"], approvals.STALE
        )
        self.assertFalse(self._sent().exists())

    def test_execution_refuses_an_expired_binding(self):
        run = self._pending_run()
        self._mark_executable(run["id"])
        row = approvals.latest(self.conn, run["id"])
        self.conn.execute(
            "UPDATE approvals SET expires_at = ? WHERE id = ?",
            ("2000-01-01T00:00:00+00:00", row["id"]),
        )
        self.conn.commit()
        with self.assertRaises(ApprovalStaleError) as caught:
            runtime.execute_run(self.conn, self.home, run["id"])
        self.assertIn("expired", str(caught.exception))
        self.assertEqual(
            approvals.latest(self.conn, run["id"])["status"], approvals.EXPIRED
        )
        self.assertFalse(self._sent().exists())

    def test_a_second_approve_after_the_stale_refusal_binds_the_new_plan(self):
        run = self._pending_run()
        mutated = self._mutate_plan(run["id"])
        with self.assertRaises(ApprovalStaleError):
            runtime.approve(self.conn, self.home, run["id"])
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        rows = approvals.for_run(self.conn, run["id"])
        self.assertEqual([row["status"] for row in rows], ["stale", "approved"])
        self.assertEqual(rows[1]["diff_json"], mutated)
        self.assertEqual(rows[1]["diff_hash"], _sha256(mutated))
        self.assertTrue(self._sent().exists())

    def test_reject_records_the_refusal_against_the_requested_diff(self):
        run = self._pending_run()
        rejected = runtime.reject(self.conn, run["id"], approver="bob")
        self.assertEqual(rejected["state"], "rejected")
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["status"], "rejected")
        self.assertEqual(row["approver"], "bob")
        self.assertIsNotNone(row["decided_at"])

    def test_an_unchanged_plan_executes(self):
        run = self._pending_run()
        self._mark_executable(run["id"])
        finished = runtime.execute_run(self.conn, self.home, run["id"])
        self.assertEqual(finished["state"], "completed")
        self.assertEqual(approvals.latest(self.conn, run["id"])["status"], "approved")

    def test_a_pending_run_without_a_record_is_bound_when_it_is_approved(self):
        run = self._pending_run()
        self.conn.execute(
            "DELETE FROM approvals WHERE run_id = ?", (run["id"],)
        )
        self.conn.commit()
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["status"], "approved")
        self.assertEqual(row["diff_hash"], _sha256(self._plan_text(run["id"])))

    def test_a_backup_round_trip_keeps_the_approval_record(self):
        run = self._pending_run()
        payload = backup.build_payload(self.conn)
        restored = connect(self.home / "restored.db")
        try:
            init_db(restored)
            backup.restore_payload(restored, payload, replace=True)
            row = approvals.for_run(restored, run["id"])[0]
        finally:
            restored.close()
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["diff_hash"], _sha256(self._plan_text(run["id"])))

    def test_show_prints_the_approval_id_hash_and_status(self):
        run = self._pending_run()
        row = approvals.latest(self.conn, run["id"])
        # The CLI opens its own connection, so the row must be committed.
        self.conn.commit()
        code, out, err = _run_cli(["--home", str(self.home), "show", run["id"]])
        self.assertEqual(code, 0, err)
        self.assertIn(row["id"], out)
        self.assertIn(row["diff_hash"], out)
        self.assertIn("pending", out)


class LegacyApprovalBackfillTest(unittest.TestCase):
    """A v28 database keeps its approval steps as historical rows (`legacy=1`)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "legacy.sqlite")
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES('schema_version', '1')"
        )
        self.conn.commit()
        migrations.apply(
            self.conn,
            migrations.plan(
                self.conn, 28, migrations=migrations.MIGRATIONS[:28]
            ),
            snapshot=False,
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _seed_v28_run(self):
        plan_text = canonical(
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {"to": "maya@example.com"},
                        "depends_on": [],
                        "max_attempts": 2,
                    }
                ]
            }
        )
        now = "2026-12-04T10:00:00Z"
        self.conn.execute(
            """
            INSERT INTO runs(
                id, intent, tool, args, state, risk, decision, created_at,
                updated_at, plan, checkpoint, trace_id, taint
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "run-legacy",
                "send",
                "message.send",
                canonical({"to": "maya@example.com"}),
                "completed",
                "external",
                "ask",
                now,
                now,
                plan_text,
                canonical({"completed": ["s1"]}),
                "trace-legacy",
                "trusted",
            ),
        )
        self.conn.execute(
            """
            INSERT INTO run_steps(
                id, run_id, seq, kind, payload, prev_hash, hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "step-approval",
                "run-legacy",
                3,
                "approval",
                canonical({"approver": "user"}),
                "0" * 64,
                "f" * 64,
                now,
            ),
        )
        self.conn.commit()
        return plan_text

    def test_approval_steps_are_backfilled_without_rewriting_the_ledger(self):
        plan_text = self._seed_v28_run()
        before = [
            dict(row)
            for row in self.conn.execute(
                "SELECT id, kind, payload, hash FROM run_steps ORDER BY seq"
            )
        ]
        migrations.apply(
            self.conn, migrations.plan(self.conn, 30), snapshot=False
        )
        after = [
            dict(row)
            for row in self.conn.execute(
                "SELECT id, kind, payload, hash FROM run_steps ORDER BY seq"
            )
        ]
        self.assertEqual(before, after)
        row = approvals.for_run(self.conn, "run-legacy")[0]
        self.assertEqual(row["status"], "approved")
        self.assertEqual(row["legacy"], 1)
        self.assertEqual(row["approver"], "user")
        self.assertEqual(row["diff_json"], plan_text)
        self.assertEqual(row["diff_hash"], _sha256(plan_text))


if __name__ == "__main__":
    unittest.main()

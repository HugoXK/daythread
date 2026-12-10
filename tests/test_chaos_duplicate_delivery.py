"""Duplicate-delivery scenarios for #112 slice 2: an irreversible step may not run twice.

``message.send`` is external, non-idempotent and irreversible. Two crashes
bracket its effect: before the isolated child runs (nothing delivered) and after
it returned (delivered, result never recorded). In both cases recovery cannot prove the
outcome, so the run ends ``failed`` with ``needs_review:`` and ``resume_run``
refuses. The outbox is the witness: one line after the after-delivery crash,
none after the before-delivery crash.
"""

import tempfile
import unittest
from pathlib import Path

from daythread import runtime
from daythread.db import connect, init_db
from tests.chaos.delivery import (
    DeliveryKilled,
    expire_lease,
    kill_after_delivery,
    kill_before_delivery,
    ledger_kinds,
    sent_records,
)

SEND = [
    {
        "id": "s1",
        "tool": "message.send",
        "args": {"to": "ada@example.test", "subject": "report", "body": "one"},
    }
]


class DuplicateDeliveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db = self.home / "db.sqlite"
        self.conn = connect(self.db)
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _reopen(self):
        self.conn.close()
        self.conn = connect(self.db)

    def _status(self, run_id, step_id="s1"):
        row = self.conn.execute(
            "SELECT status FROM idempotency WHERE key = ?",
            ("{}:{}".format(run_id, step_id),),
        ).fetchone()
        return None if row is None else row["status"]

    def _crash(self, kill, tool="message.send"):
        run = runtime.propose_plan(self.conn, self.home, SEND, force_approval=True)
        with self.assertRaises(DeliveryKilled):
            with kill(tool):
                runtime.approve(self.conn, self.home, run["id"])
        return run["id"]

    def _recover_failed(self, run_id):
        self._reopen()
        expire_lease(self.conn, run_id)
        recovered = runtime.recover_stale_runs(self.conn, run_id)
        self.assertEqual(len(recovered), 1, recovered)
        result = recovered[0]
        self.assertEqual(result["state"], "failed")
        self.assertTrue(result["needs_review"])
        self.assertTrue(result["error"].startswith(runtime.RECOVERED_PREFIX))
        return result

    def test_a_delivered_but_unrecorded_step_is_never_delivered_again(self):
        run_id = self._crash(kill_after_delivery)

        # The effect is on disk, but the store never recorded a result.
        self.assertEqual(len(sent_records(self.home)), 1)
        self.assertEqual(self._status(run_id), "started")
        crashed = runtime.get_run(self.conn, run_id)
        self.assertEqual(crashed["state"], "running")
        self.assertNotIn("step.succeeded", ledger_kinds(self.conn, run_id))

        result = self._recover_failed(run_id)
        self.assertIn("step(s) s1", result["error"])
        recovered_step = runtime.get_run(self.conn, run_id)["steps"][-1]
        self.assertEqual(recovered_step["kind"], "run.recovered")
        self.assertTrue(recovered_step["payload"]["needs_review"])

        with self.assertRaises(ValueError) as caught:
            runtime.resume_run(self.conn, self.home, run_id)
        self.assertIn("uncertain external outcome", str(caught.exception))
        self.assertEqual(self._status(run_id), "started")
        self.assertEqual(len(sent_records(self.home)), 1)  # never twice

        self.assertEqual(runtime.recover_stale_runs(self.conn, run_id), [])

    def test_a_crash_before_the_effect_still_forbids_a_blind_retry(self):
        run_id = self._crash(kill_before_delivery)
        self.assertEqual(sent_records(self.home), [])
        self.assertEqual(self._status(run_id), "started")

        self._recover_failed(run_id)
        with self.assertRaises(ValueError):
            runtime.resume_run(self.conn, self.home, run_id)
        self.assertEqual(sent_records(self.home), [])  # no retry, no delivery


if __name__ == "__main__":
    unittest.main()

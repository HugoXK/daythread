"""Crash scenarios for #112 slice 1: kill, restart, recover, resume.

Each scenario runs on a real SQLite file in a temp home, kills the process at a
defined point, then does what an operator would: expire the lease, recover,
resume. The assertions are the invariants -- committed ledger rows are not lost
(pre-crash kinds still appear, in order), recovery is terminal and idempotent,
and no side effect happens twice. The restart is modelled by reopening the file.
"""

import tempfile
import unittest
from pathlib import Path

from daythread import runtime
from daythread.db import connect, init_db
from tests.chaos.crash import (
    ProcessKilled,
    crash_at_tool_call,
    crash_before_step,
    expire_lease,
    ledger_kinds,
)

STEPS = [
    {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
    {"id": "s2", "tool": "note.write", "args": {"path": "two.md", "content": "two"}},
    {"id": "s3", "tool": "note.write", "args": {"path": "three.md", "content": "three"}},
]


class CrashScenarioTest(unittest.TestCase):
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
        """Drop the crashed connection and open the file as a restart would."""
        self.conn.close()
        self.conn = connect(self.db)

    def _recover(self, run_id):
        expire_lease(self.conn, run_id)
        recovered = runtime.recover_stale_runs(self.conn, run_id)
        self.assertEqual(len(recovered), 1, recovered)
        return recovered[0]

    def _assert_kinds_preserved(self, before, after):
        position = 0
        for kind in after:
            if position < len(before) and kind == before[position]:
                position += 1
        self.assertEqual(position, len(before), "ledger lost a committed row")

    def test_a_kill_between_steps_pauses_and_resumes_without_replaying(self):
        run = runtime.propose_plan(self.conn, self.home, STEPS, force_approval=True)
        with self.assertRaises(ProcessKilled):
            with crash_before_step("s2"):
                runtime.approve(self.conn, self.home, run["id"])

        crashed = runtime.get_run(self.conn, run["id"])
        self.assertEqual(crashed["state"], "running")
        self.assertTrue((self.home / "notes" / "one.md").exists())
        self.assertFalse((self.home / "notes" / "two.md").exists())
        before = ledger_kinds(self.conn, run["id"])
        self.assertIn("step.succeeded", before)
        # s2 never started: no step.started event names it.
        self.assertNotIn(
            "s2", [event["payload"].get("step_id") for event in crashed["steps"]]
        )

        self._reopen()
        recovered = self._recover(run["id"])
        self.assertEqual(recovered["state"], "paused")
        self.assertEqual(runtime.recover_stale_runs(self.conn, run["id"]), [])

        resumed = runtime.resume_run(self.conn, self.home, run["id"])
        self.assertEqual(resumed["state"], "completed")
        for name in ("one.md", "two.md", "three.md"):
            self.assertTrue((self.home / "notes" / name).exists(), name)

        after = ledger_kinds(self.conn, run["id"])
        self._assert_kinds_preserved(before, after)
        succeeded = [
            event["payload"].get("step_id")
            for event in runtime.get_run(self.conn, run["id"])["steps"]
            if event["kind"] == "step.succeeded"
        ]
        self.assertEqual(sorted(succeeded), ["s1", "s2", "s3"])

    def test_a_kill_mid_step_does_not_duplicate_the_side_effect(self):
        run = runtime.propose_plan(self.conn, self.home, STEPS, force_approval=True)
        with self.assertRaises(ProcessKilled):
            with crash_at_tool_call("note.write", call=2):
                runtime.approve(self.conn, self.home, run["id"])

        crashed = runtime.get_run(self.conn, run["id"])
        self.assertEqual(crashed["state"], "running")
        before = ledger_kinds(self.conn, run["id"])
        self.assertEqual(before.count("step.started"), 2)
        self.assertIn(
            "s2", [event["payload"].get("step_id") for event in crashed["steps"]]
        )

        self._reopen()
        recovered = self._recover(run["id"])
        self.assertEqual(recovered["state"], "paused")  # note.write is idempotent
        resumed = runtime.resume_run(self.conn, self.home, run["id"])
        self.assertEqual(resumed["state"], "completed")

        for name, content in (("one.md", "one"), ("two.md", "two"), ("three.md", "three")):
            path = self.home / "notes" / name
            self.assertEqual(path.read_text(encoding="utf-8"), content, name)
        after = ledger_kinds(self.conn, run["id"])
        self._assert_kinds_preserved(before, after)
        self.assertEqual(after.count("step.started"), 4)  # s2 twice, never tripled

if __name__ == "__main__":
    unittest.main()

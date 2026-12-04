"""Determinism: injectable ids/clock and the not_replayable marker (#284)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from daythread import replay, runtime
from daythread.db import connect, init_db
from daythread.determinism import Clock, IdSource

FIXED_NOW = "2026-01-02T03:04:05+00:00"


class FixedSource(IdSource):
    def __init__(self, run_id, trace_id=None):
        self._run_id = run_id
        self._trace_id = trace_id or "trace-" + run_id

    def run_id(self):
        return self._run_id

    def trace_id(self):
        return self._trace_id


class FixedClock(Clock):
    def now(self):
        return FIXED_NOW


class DeterminismTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _plan(self, conn=None, **kwargs):
        steps = [{"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}]
        return runtime.propose_plan(
            conn or self.conn, self.home, steps, force_approval=True, **kwargs
        )

    def test_fixed_sources_produce_identical_ids_and_timestamps(self):
        ids = FixedSource("run-fixed-1")

        def plan_in_fresh_home():
            with tempfile.TemporaryDirectory() as tmp:
                conn = connect(Path(tmp) / "db.sqlite")
                init_db(conn)
                try:
                    return self._plan(conn, id_source=ids, clock=FixedClock())
                finally:
                    conn.close()

        first = plan_in_fresh_home()
        second = plan_in_fresh_home()
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["trace_id"], second["trace_id"])
        self.assertEqual(first["created_at"], second["created_at"])
        self.assertEqual(first["created_at"], FIXED_NOW)

    def test_uninjected_run_is_marked_with_its_sources(self):
        run = self._plan()
        self.assertEqual(run["not_replayable"], '["id_source","clock"]')

    def test_inspect_surfaces_not_replayable_sources(self):
        run = self._plan(id_source=FixedSource("run-injected"))
        inspected = replay.inspect_run(self.conn, run["id"])
        self.assertEqual(
            inspected["not_replayable"],
            {"recorded": True, "sources": ["clock"]},
        )

        # A run written before the column existed reads as "marker absent",
        # not as a replayable run.
        self.conn.execute(
            "UPDATE runs SET not_replayable = NULL WHERE id = ?", (run["id"],)
        )
        self.conn.commit()
        absent = replay.inspect_run(self.conn, run["id"])
        self.assertEqual(
            absent["not_replayable"], {"recorded": False, "sources": None}
        )

    def test_replay_path_calls_no_direct_uuid4_or_now(self):
        source = Path(replay.__file__).read_text(encoding="utf-8")
        self.assertNotIn("uuid4(", source)
        self.assertNotIn("datetime.now(", source)

        class ExplodingSource(IdSource):
            def run_id(self):
                raise AssertionError("run_id must come from the caller's source")

        with self.assertRaises(AssertionError):
            self._plan(id_source=ExplodingSource())

    def test_default_run_still_mints_ids(self):
        run = self._plan()
        self.assertEqual(len(run["id"]), 32)
        self.assertEqual(len(run["trace_id"]), 32)
        self.assertNotEqual(run["id"], run["trace_id"])
        other = self._plan()
        self.assertNotEqual(run["id"], other["id"])


if __name__ == "__main__":
    unittest.main()

"""Dry-run replay with a side-effect diff (#249, T07.3)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import determinism, recordings, replay, runtime, tools
from daythread.db import connect, init_db, set_setting, utc_now
from daythread.errors import LedgerCorruptError, NotFoundError, ValidationError


class _Ids(determinism.IdSource):
    """Injected ids: the run is replayable and every run gets its own id."""

    count = 0

    def run_id(self):
        _Ids.count += 1
        return "run-dry-{}".format(_Ids.count)

    def trace_id(self):
        return "trace-dry"


class _Clock(determinism.Clock):
    """Injected clock; real time, because the seconds budget is measured from it."""

    def now(self):
        return utc_now()


class Base(unittest.TestCase):
    def setUp(self):
        _Ids.count = 0
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def run_plan(self, steps):
        return runtime.propose_plan(
            self.conn, self.home, steps, id_source=_Ids(), clock=_Clock()
        )

    def record(self, run_id, step_id, adapter="mcp", response=None):
        return recordings.record(
            self.conn,
            run_id,
            step_id,
            adapter,
            request={"probe": True},
            response_json=json.dumps({"ok": True} if response is None else response),
        )


class DryRunTest(Base):
    def test_local_only_run_replays_with_empty_diff(self):
        run = self.run_plan([{"id": "s1", "tool": "task.list", "args": {}}])

        out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["mode"], "dry-run")
        self.assertEqual(out["status"], "identical")
        self.assertEqual(out["diff"], {"files": [], "rows": [], "outbound": []})
        self.assertEqual(out["steps"][0]["source"], "executed")
        self.assertEqual(out["tool_calls"], 1)

    def test_replay_document_is_stable_across_two_runs(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "task.create", "args": {"title": "ship it"}}]
        )

        first = replay.dry_run(self.conn, run["id"])
        second = replay.dry_run(self.conn, run["id"])
        for doc in (first, second):
            doc.pop("temp_home")

        self.assertEqual(first, second)


class DiffTest(Base):
    def test_file_side_effect_is_reported_with_hash(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "note.write", "args": {"path": "notes/a.md", "content": "A"}}]
        )

        out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "different")
        self.assertEqual(len(out["diff"]["files"]), 1)
        entry = out["diff"]["files"][0]
        self.assertEqual(entry["step_id"], "s1")
        self.assertEqual(entry["path"], "notes/a.md")
        self.assertEqual(entry["op"], "added")
        self.assertEqual(entry["sha256"], hashlib.sha256(b"A").hexdigest())

    def test_overwriting_a_replayed_file_is_a_change(self):
        run = self.run_plan(
            [
                {"id": "s1", "tool": "note.write", "args": {"path": "notes/a.md", "content": "A"}},
                {
                    "id": "s2",
                    "tool": "note.write",
                    "args": {"path": "notes/a.md", "content": "B"},
                    "depends_on": ["s1"],
                },
            ]
        )

        out = replay.dry_run(self.conn, run["id"])

        ops = [(entry["step_id"], entry["op"]) for entry in out["diff"]["files"]]
        self.assertEqual(ops, [("s1", "added"), ("s2", "changed")])
        self.assertEqual(
            out["diff"]["files"][1]["previous_sha256"], hashlib.sha256(b"A").hexdigest()
        )

    def test_row_side_effect_is_reported_with_table_and_pk(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "task.create", "args": {"title": "ship it"}}]
        )

        out = replay.dry_run(self.conn, run["id"])

        expected = "{}:{}".format(run["id"], "s1")
        task_id = hashlib.sha1(expected.encode("utf-8")).hexdigest()[:32]
        self.assertIn(
            {"table": "tasks", "pk": task_id, "op": "insert"}, out["diff"]["rows"]
        )
        # Engine bookkeeping (sync op log, device id) is not a side effect of the
        # step the user asked about.
        self.assertEqual([row["table"] for row in out["diff"]["rows"]], ["tasks"])


class FailClosedTest(Base):
    def test_missing_recording_stops_at_the_step(self):
        run = self.run_plan(
            [
                {"id": "s1", "tool": "note.write", "args": {"path": "notes/a.md", "content": "A"}},
                {"id": "s2", "tool": "mcp.call", "args": {"server": "srv", "tool": "search"}},
                {
                    "id": "s3",
                    "tool": "note.write",
                    "args": {"path": "notes/b.md", "content": "B"},
                    "depends_on": ["s1", "s2"],
                },
            ]
        )
        self.assertEqual(run["state"], "pending_approval")

        out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "missing_recording")
        self.assertEqual(
            out["missing"], {"step_id": "s2", "adapter": "mcp", "reason": "absent"}
        )
        self.assertEqual([entry["step_id"] for entry in out["diff"]["files"]], ["s1"])
        self.assertNotIn("s3", [step["step_id"] for step in out["steps"]])

    def test_corrupt_recording_is_reported_not_raised(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "mcp.call", "args": {"server": "srv", "tool": "search"}}]
        )
        self.conn.execute(
            "INSERT INTO run_recordings(run_id, step_id, adapter, request_hash,"
            " response_json, created_at) VALUES(?,?,?,?,?,?)",
            (run["id"], "s1", "mcp", "0" * 64, "{not json", utc_now()),
        )
        self.conn.commit()

        out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "missing_recording")
        self.assertEqual(out["missing"]["reason"], "corrupt")

    def test_truncated_recording_is_refused(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "mcp.call", "args": {"server": "srv", "tool": "search"}}]
        )
        self.record(
            run["id"], "s1", response={"truncated": True, "original_bytes": 300000, "preview": "x"}
        )

        out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "missing_recording")
        self.assertEqual(out["missing"]["reason"], "truncated")


class IsolationTest(Base):
    def test_recorded_external_step_never_connects(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "mcp.call", "args": {"server": "srv", "tool": "search"}}]
        )
        self.record(run["id"], "s1")

        with mock.patch("socket.socket.connect", side_effect=AssertionError("connect")):
            out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "identical")
        self.assertEqual(
            out["diff"]["outbound"],
            [
                {
                    "step_id": "s1",
                    "adapter": "mcp",
                    "target": "srv:search",
                    "attempted": False,
                    "suppressed": True,
                    "request_hash": hashlib.sha256(
                        json.dumps({"probe": True}, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest(),
                }
            ],
        )

    def test_source_run_is_not_mutated(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}]
        )
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db_file = self.home / "db.sqlite"
        before_hash = hashlib.sha256(db_file.read_bytes()).hexdigest()
        before_rows = self._row_counts()

        replay.dry_run(self.conn, run["id"])

        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.assertEqual(hashlib.sha256(db_file.read_bytes()).hexdigest(), before_hash)
        self.assertEqual(self._row_counts(), before_rows)

    def _row_counts(self):
        return {
            table: self.conn.execute('SELECT COUNT(*) FROM "{}"'.format(table)).fetchone()[0]
            for table in ("runs", "run_steps", "run_recordings", "idempotency")
        }


class ModelStepTest(Base):
    """A model-mediated step is a recorded boundary, not a local re-execution."""

    def test_model_step_is_replayed_from_its_recording_without_a_provider_call(self):
        set_setting(self.conn, "model.provider", "test.provider")
        with mock.patch(
            "daythread.models.ask", return_value=mock.Mock(text="Recap: nothing pending.")
        ) as ask:
            run = self.run_plan([{"id": "s1", "tool": "brief.generate", "args": {}}])
        self.assertEqual(ask.call_count, 1)

        stored = recordings.get_recording(self.conn, run["id"], "s1", "model")
        self.assertFalse(stored["corrupt"])
        self.assertEqual(stored["adapter"], "model")

        def refuse(ctx, args):
            raise AssertionError("model step was re-executed")

        spec = tools.TOOLS["brief.generate"]
        patched = tools.ToolSpec(
            "brief.generate", spec.risk, "refuse", refuse, spec.capability
        )
        with mock.patch.dict(tools.TOOLS, {"brief.generate": patched}):
            with mock.patch("daythread.models.ask", side_effect=AssertionError("provider")):
                out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "identical")
        self.assertEqual(out["steps"][0]["source"], "recording")
        self.assertEqual(out["error"], None)
        self.assertEqual(
            [(o["step_id"], o["adapter"], o["attempted"]) for o in out["diff"]["outbound"]],
            [("s1", "model", False)],
        )


class DeterminismTest(Base):
    def test_not_replayable_is_refused_before_execution(self):
        run = runtime.propose_plan(
            self.conn, self.home, [{"id": "s1", "tool": "task.list", "args": {}}]
        )
        self.assertEqual(run["not_replayable"], '["id_source","clock"]')

        with mock.patch(
            "daythread.replay.tempfile.mkdtemp",
            side_effect=AssertionError("dry-run executed before the determinism check"),
        ):
            out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "not_replayable")
        self.assertEqual(out["not_replayable"]["sources"], ["id_source", "clock"])
        self.assertEqual(out["steps"], [])


class CleanupTest(Base):
    def test_temp_home_is_removed_on_both_paths(self):
        ok = self.run_plan(
            [{"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}]
        )
        gone = self.run_plan(
            [{"id": "s1", "tool": "mcp.call", "args": {"server": "srv", "tool": "search"}}]
        )

        for run in (ok, gone):
            out = replay.dry_run(self.conn, run["id"])
            self.assertTrue(out["temp_home"])
            self.assertFalse(Path(out["temp_home"]).exists(), out["temp_home"])


class InputValidationTest(Base):
    def test_unknown_adapter_is_refused_before_execution(self):
        run = self.run_plan(
            [{"id": "s1", "tool": "mcp.call", "args": {"server": "srv", "tool": "search"}}]
        )

        with mock.patch.dict(recordings.TOOL_ADAPTERS, clear=True):
            with mock.patch(
                "daythread.replay.tempfile.mkdtemp",
                side_effect=AssertionError("executed before the routing check"),
            ):
                with self.assertRaises(ValidationError) as raised:
                    replay.dry_run(self.conn, run["id"])

        self.assertIn("no adapter", str(raised.exception))

    def test_bad_step_sequence_is_refused_before_execution(self):
        run = self.run_plan([{"id": "s1", "tool": "task.list", "args": {}}])
        self.conn.execute(
            "UPDATE runs SET plan = ? WHERE id = ?",
            (json.dumps({"steps": [{"tool": "task.list", "args": {}}]}), run["id"]),
        )
        self.conn.commit()

        with mock.patch(
            "daythread.replay.tempfile.mkdtemp",
            side_effect=AssertionError("executed before the plan check"),
        ):
            with self.assertRaises(LedgerCorruptError):
                replay.dry_run(self.conn, run["id"])

    def test_run_id_bounds_and_unknown_run(self):
        with self.assertRaises(ValidationError):
            replay.dry_run(self.conn, "x" * 129)
        with self.assertRaises(ValidationError):
            replay.dry_run(self.conn, "")
        with self.assertRaises(NotFoundError):
            replay.dry_run(self.conn, "run-does-not-exist")

    def test_running_run_is_refused(self):
        run = self.run_plan([{"id": "s1", "tool": "task.list", "args": {}}])
        self.conn.execute("UPDATE runs SET state = 'running' WHERE id = ?", (run["id"],))
        self.conn.commit()

        with self.assertRaises(ValidationError):
            replay.dry_run(self.conn, run["id"])


class StepFailureTest(Base):
    def test_local_step_failure_is_reported_not_raised(self):
        run = self.run_plan([{"id": "s1", "tool": "task.done", "args": {"id": "missing"}}])
        self.assertEqual(run["state"], "failed")

        out = replay.dry_run(self.conn, run["id"])

        self.assertEqual(out["status"], "step_failed")
        self.assertEqual(out["error"]["step_id"], "s1")
        self.assertEqual(out["error"]["error_type"], "KeyError")


if __name__ == "__main__":
    unittest.main()

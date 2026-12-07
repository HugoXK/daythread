"""Recorded external adapter responses (#247, T07.1)."""

import json
import tempfile
import unittest
from pathlib import Path

from daythread import backup, export, ledger, migrations, recordings, runtime, syncops
from daythread.db import connect, init_db
from daythread.errors import RecordingError


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def count(self):
        return self.conn.execute("SELECT COUNT(*) FROM run_recordings").fetchone()[0]

    def row(self):
        return self.conn.execute("SELECT * FROM run_recordings").fetchone()


class MigrationTest(Base):
    def test_fresh_and_upgraded_db_have_run_recordings(self):
        def exists():
            return self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
                " AND name='run_recordings'"
            ).fetchone() is not None

        self.assertTrue(exists())
        self.assertEqual(
            migrations.current_version(self.conn), migrations.LATEST_VERSION
        )
        columns = {r["name"] for r in self.conn.execute("PRAGMA table_info(run_recordings)")}
        self.assertEqual(
            columns,
            {"id", "run_id", "step_id", "adapter", "request_hash",
             "response_json", "created_at"},
        )
        self.assertIsNotNone(
            self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
                " AND name='idx_run_recordings_run'"
            ).fetchone()
        )

        # Roll back to the v27 shape and let the engine upgrade it. Every later
        # migration goes with it: the registry must be contiguous, so leaving
        # v29's row behind reads as drift, not as a v27 database.
        self.conn.execute("DROP TABLE run_recordings")
        self.conn.execute("DELETE FROM schema_migrations WHERE version >= 28")
        self.conn.execute("DROP TABLE IF EXISTS entity_merge_moves")
        self.conn.execute("DROP TABLE IF EXISTS entity_merge_splits")
        self.conn.execute("UPDATE meta SET value = '27' WHERE key = 'schema_version'")
        self.conn.commit()
        self.assertFalse(exists())
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        self.assertTrue(exists())
        self.assertEqual(self.count(), 0)


class RecordingWriteTest(Base):
    def test_one_row_per_external_call_and_stable_request_hash(self):
        request = {"to": "maya@example.com", "subject": "Deck"}
        for _ in range(2):
            self.assertIsNone(
                recordings.record_step(
                    self.conn, "run-1", "s1", "message.send", "external", request,
                    {"ok": True},
                )
            )
        first = recordings.get_recording(self.conn, "run-1", "s1", "file")
        self.assertEqual(self.count(), 1)  # a retry upserts, never a second row
        self.assertEqual(len(first["request_hash"]), 64)
        self.assertEqual(first["request_hash"], first["request_hash"].lower())
        self.assertTrue(set(first["request_hash"]) <= set("0123456789abcdef"))

        recordings.record_step(
            self.conn, "run-1", "s1", "message.send", "external",
            {"to": "sam@example.com"}, {"ok": True},
        )
        self.assertEqual(self.count(), 1)
        self.assertNotEqual(
            first["request_hash"],
            recordings.get_recording(self.conn, "run-1", "s1", "file")["request_hash"],
        )

    def test_runtime_writes_one_row_per_external_call(self):
        run = runtime.propose(
            self.conn, self.home, "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
        )
        runtime.approve(self.conn, self.home, run["id"])
        rows = self.conn.execute(
            "SELECT * FROM run_recordings WHERE run_id = ?", (run["id"],)
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["adapter"], "file")
        executed = [s for s in ledger.get_steps(self.conn, run["id"]) if s["kind"] == "executed"]
        self.assertNotIn("recording_error", executed[0]["payload"])

        # A local-only write is reproduced by the dry-run, so it is not recorded.
        local = runtime.propose(self.conn, self.home, "task.create", {"title": "deck"})
        self.assertEqual(local["state"], "completed")
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM run_recordings WHERE run_id = ?", (local["id"],)
            ).fetchone()[0],
            0,
        )
        self.assertIsNone(recordings.adapter_for_tool("task.create", "write"))
        self.assertEqual(recordings.adapter_for_tool("message.send", "external"), "file")
        self.assertEqual(recordings.adapter_for_tool("connector.call", "external"), "connector")


class RedactionTest(Base):
    def test_a_token_in_a_response_is_redacted_before_insert(self):
        literal = "tok_live_5f4d3c2b1a"
        recordings.record_step(
            self.conn, "run-1", "s1", "connector.call", "external",
            {"action": "read"}, {"token": literal, "items": [1, 2]},
        )
        row = self.row()
        for column in ("run_id", "step_id", "adapter", "request_hash",
                       "response_json", "created_at"):
            self.assertNotIn(literal, str(row[column]))
        self.assertEqual(json.loads(row["response_json"])["token"], "[REDACTED]")

    def test_unredactable_value_writes_no_row_and_sets_recording_error(self):
        marker = recordings.record_step(
            self.conn, "run-1", "s1", "message.send", "external",
            {}, {"to": "sk-abcdefghijklmnopqrstuvwx@example.com"},
        )
        self.assertEqual(marker["code"], "recording_error")
        self.assertEqual(self.count(), 0)
        self.assertIsNone(recordings.get_recording(self.conn, "run-1", "s1", "file"))

        # The run is not aborted; the executed row carries the marker.
        run = runtime.propose(
            self.conn, self.home, "message.send",
            {"to": "sk-abcdefghijklmnopqrstuvwx@example.com", "subject": "Deck"},
        )
        runtime.approve(self.conn, self.home, run["id"])
        executed = [s for s in ledger.get_steps(self.conn, run["id"]) if s["kind"] == "executed"]
        self.assertEqual(executed[0]["payload"]["recording_error"]["code"], "recording_error")
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM run_recordings WHERE run_id = ?", (run["id"],)
            ).fetchone()[0],
            0,
        )


    def test_a_token_as_a_map_key_writes_no_row(self):
        token = "ghp_" + "A" * 36
        response = json.dumps({"items": [{"ok": True}], token: {"value": "x"}})
        with self.assertRaises(RecordingError):
            recordings.record(
                self.conn, "run-1", "s1", "mcp", request={}, response_json=response
            )
        self.assertEqual(self.count(), 0)
        marker = recordings.record_step(
            self.conn, "run-1", "s1", "mcp.call", "external",
            {"tool": "search"}, {"items": [{"ok": True}], token: {"value": "x"}},
        )
        self.assertEqual(marker["code"], "recording_error")
        for row in self.conn.execute("SELECT * FROM run_recordings").fetchall():
            for column in row:
                self.assertNotIn(token, str(column))


class BoundsTest(Base):
    def test_oversized_response_is_marked_truncated(self):
        big = "x" * (recordings.MAX_RESPONSE_BYTES + 1024)
        recordings.record_step(
            self.conn, "run-1", "s1", "mcp.call", "external", {"tool": "search"}, {"body": big}
        )
        stored = json.loads(self.row()["response_json"])
        self.assertTrue(stored["truncated"])
        self.assertGreater(stored["original_bytes"], recordings.MAX_RESPONSE_BYTES)
        self.assertLessEqual(len(stored["preview"]), recordings.PREVIEW_BYTES)

    def test_truncated_preview_is_bounded_in_bytes_not_characters(self):
        # 1024 characters of 2-byte UTF-8 would keep ~2 KiB if sliced by char.
        big = "\u00e9" * (recordings.MAX_RESPONSE_BYTES + 1024)
        recordings.record_step(
            self.conn, "run-1", "s1", "mcp.call", "external", {"tool": "search"}, {"body": big}
        )
        stored = json.loads(self.row()["response_json"])
        self.assertTrue(stored["truncated"])
        self.assertLessEqual(
            len(stored["preview"].encode("utf-8")), recordings.PREVIEW_BYTES
        )

    def test_unknown_adapter_is_refused(self):
        with self.assertRaises(RecordingError) as raised:
            recordings.record(
                self.conn, "run-1", "s1", "carrier-pigeon", request={}, response_json="{}"
            )
        self.assertEqual(raised.exception.code, "recording_error")
        self.assertEqual(self.count(), 0)

    def test_bad_input_is_refused_before_any_write(self):
        for run_id, step_id, adapter, response in (
            ("", "s1", "mcp", "{}"),
            ("run-1", "", "mcp", "{}"),
            ("run-1", "s1", "", "{}"),
            ("run-1", "s1", "mcp", {"a": 1}),
            ("run-1", "s1", "mcp", "not json"),
        ):
            with self.assertRaises(RecordingError):
                recordings.record(
                    self.conn, run_id, step_id, adapter,
                    request={}, response_json=response,
                )
        self.assertEqual(self.count(), 0)


class FailureIsolationTest(Base):
    def test_non_serialisable_request_returns_marker(self):
        marker = recordings.record_step(
            self.conn, "run-1", "s1", "message.send", "external",
            {"blob": b"x"}, {"ok": True},
        )
        self.assertEqual(marker["code"], "recording_error")
        self.assertIn("not JSON-serialisable", marker["message"])
        with self.assertRaises(RecordingError):
            recordings.record(
                self.conn, "run-1", "s1", "mcp",
                request={"blob": b"x"}, response_json="{}",
            )
        self.assertEqual(self.count(), 0)

    def test_db_write_failure_sets_recording_error_and_step_continues(self):
        # A real SQLite failure, not a mock: the table is gone, so the INSERT
        # raises sqlite3.OperationalError inside record().
        self.conn.execute("DROP TABLE run_recordings")
        self.conn.commit()
        marker = recordings.record_step(
            self.conn, "run-1", "s1", "connector.call", "external",
            {"action": "read"}, {"ok": 1},
        )
        self.assertEqual(marker["code"], "recording_error")
        self.assertIn("could not be stored", marker["message"])
        with self.assertRaises(RecordingError) as caught:
            recordings.record(
                self.conn, "run-1", "s1", "mcp", request={}, response_json="{}"
            )
        self.assertIn("could not be stored", str(caught.exception))

        # End to end: the step still executes and carries the marker.
        run = runtime.propose(
            self.conn, self.home, "message.send",
            {"to": "maya@example.com", "subject": "Deck"},
        )
        runtime.approve(self.conn, self.home, run["id"])
        executed = [s for s in ledger.get_steps(self.conn, run["id"]) if s["kind"] == "executed"]
        self.assertEqual(executed[0]["payload"]["recording_error"]["code"], "recording_error")
        self.assertIn("could not be stored", executed[0]["payload"]["recording_error"]["message"])


class AdapterRoutingTest(Base):
    def test_routing_covers_the_reachable_adapters(self):
        # ``model`` became reachable when #249's dry-run started reading a
        # model-mediated step from its recording instead of calling a provider.
        self.assertEqual(
            set(recordings.TOOL_ADAPTERS.values()), {"file", "connector", "mcp", "model"}
        )
        self.assertEqual(recordings.adapter_for_tool("brief.generate", "read"), "model")
        # ``clock`` has no step boundary to record: time is a determinism source
        # stored on the run, not an adapter response.
        self.assertIsNone(recordings.adapter_for_tool("clock.now", "read"))
        self.assertIsNone(recordings.adapter_for_tool("note.write", "read"))

    def test_model_mediated_step_writes_a_model_row(self):
        # Row-level: a model step is recorded even though its risk is ``read``,
        # because ``model`` is an always-recorded boundary.
        self.assertIsNone(
            recordings.record_step(
                self.conn, "run-1", "s1", "brief.generate", "read", {},
                {"brief": {"kind": "morning", "items": ["mail"]}},
            )
        )
        found = recordings.get_recording(self.conn, "run-1", "s1", "model")
        self.assertFalse(found["corrupt"])
        self.assertEqual(found["response"]["brief"]["kind"], "morning")
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.row()["adapter"], "model")


class BackupTest(Base):
    def test_backup_payload_carries_recordings(self):
        recordings.record_step(
            self.conn, "run-1", "s1", "mcp.call", "external", {"tool": "search"},
            {"items": ["a"]},
        )
        payload = backup.build_payload(self.conn)
        self.assertIn("run_recordings", payload["tables"])
        self.assertEqual([r["run_id"] for r in payload["tables"]["run_recordings"]], ["run-1"])


class LookupTest(Base):
    def test_absent_and_corrupt_recordings_never_raise(self):
        self.assertIsNone(recordings.get_recording(self.conn, "run-x", "s1", "mcp"))
        self.assertIsNone(recordings.get_recording(self.conn, "run-x", "s1", "nope"))
        self.conn.execute(
            "INSERT INTO run_recordings(run_id, step_id, adapter, request_hash,"
            " response_json, created_at) VALUES(?,?,?,?,?,?)",
            ("run-1", "s1", "mcp", "0" * 64, "{not json", "2026-01-01T00:00:00Z"),
        )
        self.conn.commit()
        found = recordings.get_recording(self.conn, "run-1", "s1", "mcp")
        self.assertTrue(found["corrupt"])
        self.assertIsNone(found["response"])


class SyncTest(Base):
    def test_recordings_are_not_exported_by_default(self):
        recordings.record_step(
            self.conn, "run-1", "s1", "mcp.call", "external", {"tool": "search"},
            {"items": ["a"]},
        )
        self.assertNotIn("run_recordings", syncops.SYNCABLE_TABLES)
        self.assertIn("run_recordings", syncops.LOCAL_ONLY_TABLES)
        self.assertNotIn("run_recordings", export.export_json(self.conn))
        explicit = export.export_json(self.conn, include_recordings=True)
        self.assertEqual(explicit["run_recordings"][0]["adapter"], "mcp")

    def test_export_marks_corrupt_recording_instead_of_raising(self):
        self.conn.execute(
            "INSERT INTO run_recordings(run_id, step_id, adapter, request_hash,"
            " response_json, created_at) VALUES(?,?,?,?,?,?)",
            ("run-1", "s1", "mcp", "0" * 64, "{not json", "2026-01-01T00:00:00Z"),
        )
        self.conn.commit()
        exported = export.export_json(self.conn, include_recordings=True)
        entry = exported["run_recordings"][0]
        self.assertTrue(entry["corrupt"])
        self.assertIsNone(entry["response"])
        self.assertTrue(recordings.get_recording(self.conn, "run-1", "s1", "mcp")["corrupt"])


if __name__ == "__main__":
    unittest.main()

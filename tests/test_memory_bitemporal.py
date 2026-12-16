"""Bitemporal memory (#70): valid time, recorded time, as-of queries, export."""

import io
import json
import sqlite3
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import export, memory, migrations, obs
from daythread.cli import main
from daythread.db import connect, init_db
from daythread.server import ApiServer

T1 = "2026-01-01T00:00:00+00:00"
T2 = "2026-02-01T00:00:00+00:00"
T3 = "2026-03-01T00:00:00+00:00"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class BitemporalBase(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        migrations.migrate(self.conn)

    def tearDown(self):
        self.conn.close()

    def _set_times(self, fact_id, when, valid_from=None):
        self.conn.execute(
            "UPDATE facts SET recorded_at = ?, updated_at = ?, valid_from = COALESCE(?, valid_from) WHERE id = ?",
            (when, when, valid_from, fact_id),
        )
        self.conn.execute(
            "UPDATE fact_history SET recorded_at = ?, ts = ? WHERE fact_id = ?",
            (when, when, fact_id),
        )
        self.conn.commit()

    def _retime_history(self, fact_id, action, when):
        self.conn.execute(
            "UPDATE fact_history SET recorded_at = ?, ts = ? WHERE fact_id = ? AND action = ?",
            (when, when, fact_id, action),
        )
        self.conn.commit()


class MigrationV48Test(BitemporalBase):
    def test_v48_backfills_columns_and_builds_indexes(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        migrations.migrate(conn, target=47, snapshot=False)
        conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object, confidence, "
            "provenance, created_by, updated_at, valid_from) VALUES "
            "('legacy', 'person', 'maya', 'role', 'founder', 0.8, '[]', 'user', ?, ?)",
            (T2, T1),
        )
        conn.execute(
            "INSERT INTO fact_history(id, fact_id, event_id, action, before, after, ts) "
            "VALUES ('h1', 'legacy', NULL, 'add', NULL, NULL, ?)",
            (T1,),
        )
        conn.commit()
        self.assertEqual(migrations.migrate(conn, target=48, snapshot=False), 48)
        fact = conn.execute("SELECT * FROM facts WHERE id = 'legacy'").fetchone()
        self.assertEqual(fact["recorded_at"], T2)
        hist = conn.execute("SELECT * FROM fact_history WHERE id = 'h1'").fetchone()
        self.assertEqual(hist["recorded_at"], T1)
        indexes = {
            row["name"]
            for row in conn.execute("PRAGMA index_list(facts)").fetchall()
        }
        self.assertIn("idx_facts_valid_time", indexes)
        self.assertIn("idx_facts_recorded_at", indexes)
        conn.close()


class TimelineTest(BitemporalBase):
    def test_valid_and_recorded_are_distinct(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "role", "founder", valid_from=T1
        )
        self._set_times(fact["id"], T1, valid_from=T1)
        memory.edit_fact(self.conn, fact["id"], value="ceo")
        self._retime_history(fact["id"], "update", T2)
        # recorded_at of the fact row is the knowledge instant and is never rewritten.
        row = memory.get_fact(self.conn, fact["id"])
        self.assertEqual(row["recorded_at"], T1)
        at_t1 = memory.as_of(self.conn, T1, "recorded")
        self.assertEqual([f["object"] for f in at_t1], ["founder"])
        at_t2 = memory.as_of(self.conn, T2, "recorded")
        self.assertEqual([f["object"] for f in at_t2], ["ceo"])
        # Valid-time view at T1 returns the fact valid at T1 with its current value.
        valid_t1 = memory.as_of(self.conn, T1, "valid")
        self.assertEqual([f["id"] for f in valid_t1], [fact["id"]])
        self.assertEqual(valid_t1[0]["object"], "ceo")

    def test_supersede_preserves_both_timelines_and_history(self):
        old = memory.add_fact(self.conn, "person", "maya", "role", "founder")
        self._set_times(old["id"], T1, valid_from=T1)
        new = memory.supersede_fact(self.conn, old["id"], "ceo")
        self._set_times(new["id"], T2, valid_from=T2)
        self._retime_history(new["id"], "add", T2)
        self._retime_history(old["id"], "supersede", T2)
        self.conn.execute(
            "UPDATE facts SET updated_at = ?, valid_to = ? WHERE id = ?",
            (T2, T2, old["id"]),
        )
        self.conn.commit()
        # Valid timeline: old until T2, new from T2.
        self.assertEqual(
            [f["object"] for f in memory.as_of(self.conn, T1, "valid")], ["founder"]
        )
        self.assertEqual(
            [f["object"] for f in memory.as_of(self.conn, T2, "valid")], ["ceo"]
        )
        # Recorded timeline before the supersede sees the old belief, not the new fact.
        self.assertEqual(
            [f["object"] for f in memory.as_of(self.conn, T1, "recorded")], ["founder"]
        )
        self.assertEqual(
            [f["object"] for f in memory.as_of(self.conn, T2, "recorded")], ["ceo"]
        )
        entries = memory.history(self.conn, old["id"])
        supersede = [e for e in entries if e["action"] == "supersede"][0]
        self.assertEqual(supersede["after"]["superseded_by"], new["id"])
        self.assertEqual(supersede["recorded_at"], T2)
        add_new = [
            e for e in memory.history(self.conn, new["id"]) if e["action"] == "add"
        ][0]
        self.assertEqual(add_new["event_id"], supersede["event_id"])
        self.assertEqual(add_new["recorded_at"], T2)

    def test_delete_is_preserved_across_timelines(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "founder")
        self._set_times(fact["id"], T1, valid_from=T1)
        memory.edit_fact(self.conn, fact["id"], value="ceo")
        self._retime_history(fact["id"], "update", T2)
        memory.delete_fact(self.conn, fact["id"])
        self._retime_history(fact["id"], "delete", T3)
        for timeline in ("valid", "recorded"):
            for stamp in (T1, T2, T3):
                self.assertEqual(memory.as_of(self.conn, stamp, timeline), [])
        shown = memory.as_of(self.conn, T2, "recorded", include_deleted=True)
        self.assertEqual(len(shown), 1)
        self.assertIsNotNone(shown[0]["deleted_at"])

    def test_malformed_timestamp_and_timezone(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "role", "founder", valid_from="2026-01-01T08:00:00+08:00"
        )
        self._set_times(fact["id"], T1, valid_from="2026-01-01T00:00:00+00:00")
        with self.assertRaises(ValueError):
            memory.as_of(self.conn, "not-a-timestamp", "recorded")
        with self.assertRaises(ValueError):
            memory.as_of(self.conn, "", "valid")
        # 08:00+08:00 is the same instant as 00:00Z.
        rows = memory.as_of(self.conn, "2026-01-01T08:00:00+08:00", "valid")
        self.assertEqual([f["id"] for f in rows], [fact["id"]])

    def test_valid_to_before_valid_from_is_rejected(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "role", "founder", valid_from=T1
        )
        self.conn.execute(
            "UPDATE facts SET valid_to = ? WHERE id = ?",
            ("2025-01-01T00:00:00+00:00", fact["id"]),
        )
        self.conn.commit()
        with self.assertRaises(ValueError):
            memory.as_of(self.conn, T2, "valid")

    def test_history_missing_returns_current_row_and_flags_incomplete(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "founder")
        self._set_times(fact["id"], T1, valid_from=T1)
        self.conn.execute("DELETE FROM fact_history WHERE fact_id = ?", (fact["id"],))
        self.conn.commit()
        rows = memory.as_of(self.conn, T2, "recorded")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["history_incomplete"])
        self.assertEqual(rows[0]["object"], "founder")

    def test_clock_skew_is_visible_and_ordered(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "founder")
        self._set_times(fact["id"], T1, valid_from=T1)
        # A history instant ahead of the fact's recorded_at is not hidden.
        self._retime_history(fact["id"], "add", T3)
        rows = memory.as_of(self.conn, T2, "recorded")
        self.assertEqual([f["id"] for f in rows], [fact["id"]])
        self.assertTrue(rows[0]["history_incomplete"])

    def test_sensitivity_policy_at_both_times(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "founder")
        self._set_times(fact["id"], T1, valid_from=T1)
        memory.edit_fact(self.conn, fact["id"], sensitivity="secret")
        self._retime_history(fact["id"], "update", T2)
        # At T1 the snapshot said normal, but the current row is secret: hidden.
        self.assertEqual(memory.as_of(self.conn, T1, "recorded"), [])
        self.assertEqual(memory.as_of(self.conn, T1, "valid"), [])
        self.assertEqual(len(memory.as_of(self.conn, T1, "valid", include_sensitive=True)), 1)

    def test_as_of_now_equals_current_view(self):
        memory.add_fact(self.conn, "person", "maya", "role", "founder")
        second = memory.add_fact(self.conn, "person", "sam", "role", "engineer")
        memory.edit_fact(self.conn, second["id"], value="staff engineer")
        memory.add_fact(self.conn, "person", "lee", "role", "intern", sensitivity="secret")
        later = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
        current = memory.list_facts(self.conn)
        historical = memory.as_of(self.conn, later, "recorded")
        def strip(rows):
            return sorted(
                (
                    {k: v for k, v in row.items() if k != "history_incomplete"}
                    for row in rows
                ),
                key=lambda row: row["id"],
            )
        self.assertEqual(strip(historical), strip(current))

    def test_as_of_metrics_are_recorded(self):
        memory.add_fact(self.conn, "person", "maya", "role", "founder")
        memory.as_of(self.conn, T1, "recorded")
        metrics = obs.snapshot(self.conn)
        self.assertGreaterEqual(metrics["memory.as_of_queries"], 1.0)
        self.assertIn("memory.as_of_ms", metrics)


class ExportAsOfTest(BitemporalBase):
    def test_export_snapshot_redacts_secrets_and_audits(self):
        normal = memory.add_fact(self.conn, "person", "maya", "role", "founder")
        self._set_times(normal["id"], T1, valid_from=T1)
        secret = memory.add_fact(
            self.conn, "person", "maya", "token", "hunter2-secret",
            sensitivity="secret",
        )
        self._set_times(secret["id"], T1, valid_from=T1)
        replacement = memory.supersede_fact(self.conn, normal["id"], "ceo")
        self._set_times(replacement["id"], T2, valid_from=T2)
        self._retime_history(normal["id"], "supersede", T2)
        self.conn.execute(
            "UPDATE facts SET updated_at = ? WHERE id = ?", (T2, normal["id"])
        )
        self.conn.commit()
        first = export.export_json(
            self.conn, include_sensitive=True, as_of=T1, timeline="recorded"
        )
        self.assertEqual(
            sorted(f["object"] for f in first["facts"]),
            ["[redacted: sensitivity=secret]", "founder"],
        )
        self.assertNotIn("hunter2-secret", json.dumps(first))
        self.assertTrue(first["redacted"])
        self.assertEqual(first["as_of"], "2026-01-01T00:00:00+00:00")
        second = export.export_json(
            self.conn, include_sensitive=True, as_of=T2, timeline="recorded"
        )
        objects = {f["object"] for f in second["facts"]}
        self.assertIn("ceo", objects)
        self.assertNotIn("founder", objects)
        self.assertIn("[redacted: sensitivity=secret]", objects)
        self.assertNotIn("hunter2-secret", json.dumps(second))
        self.assertIn("[redacted: sensitivity=secret]", json.dumps(
            export.export_json(self.conn, include_sensitive=True, as_of=T1, timeline="valid")
        ))
        markdown = export.export_markdown(
            self.conn, as_of=T1, timeline="recorded"
        )
        self.assertIn("As of 2026-01-01T00:00:00+00:00 (recorded time)", markdown)
        actions = [row["action"] for row in obs.audit_history(self.conn, limit=50)]
        self.assertIn("memory.exported_as_of", actions)
        metrics = obs.snapshot(self.conn)
        self.assertGreaterEqual(metrics["memory.time_travel_exports"], 1.0)
        audit_rows = [
            row for row in obs.audit_history(self.conn, limit=50)
            if row["action"] == "memory.exported_as_of"
        ]
        self.assertNotIn("hunter2-secret", json.dumps(audit_rows))


class CliAsOfTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "daythread.db"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *argv):
        return run_cli(["--home", str(self.home), *argv])

    def test_fact_as_of_and_export_cli(self):
        code, out, err = self.cli(
            "--json", "fact", "add", "--type", "person", "--subject", "maya",
            "--predicate", "role", "--value", "founder",
        )
        self.assertEqual(code, 0, err)
        fact = json.loads(out)
        code, out, err = self.cli(
            "--json", "fact", "as-of", fact["recorded_at"], "--recorded"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual([row["object"] for row in json.loads(out)], ["founder"])
        code, out, err = self.cli("export", "--format", "json", "--as-of", fact["recorded_at"])
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(document["timeline"], "valid")
        self.assertEqual(len(document["facts"]), 1)
        code, out, err = self.cli(
            "export", "--as-of", "bad-timestamp"
        )
        self.assertNotEqual(code, 0)
        code, out, err = self.cli(
            "fact", "as-of", "bad-timestamp", "--valid"
        )
        self.assertNotEqual(code, 0)
        self.assertIn("invalid timestamp", err)


class ApiAsOfTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def request(self, method, path, payload=None):
        headers = {"Authorization": "Bearer {}".format(self.token)}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}

    def test_facts_as_of_and_export_routes(self):
        status, fact = self.request(
            "POST",
            "/v1/facts",
            {
                "subject_type": "person",
                "subject_id": "maya",
                "predicate": "role",
                "value": "founder",
            },
        )
        self.assertEqual(status, 201)
        stamp = fact["recorded_at"]
        status, rows = self.request(
            "GET", "/v1/facts?as_of={}&timeline=recorded".format(
                urllib.parse.quote(stamp, safe="")
            )
        )
        self.assertEqual(status, 200)
        self.assertEqual([row["object"] for row in rows], ["founder"])
        status, document = self.request(
            "GET", "/v1/export?as_of={}&timeline=valid".format(
                urllib.parse.quote(stamp, safe="")
            )
        )
        self.assertEqual(status, 200)
        self.assertEqual(document["timeline"], "valid")
        self.assertTrue(document["redacted"])
        status, body = self.request(
            "GET", "/v1/facts?as_of=not-a-timestamp&timeline=recorded"
        )
        self.assertEqual(status, 400)
        self.assertIn("invalid timestamp", json.dumps(body))


if __name__ == "__main__":
    unittest.main()

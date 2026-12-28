import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import backup, maintenance, runtime
from daythread.db import connect, init_db

OLD = "2000-01-01T00:00:00+00:00"
NOW = (datetime.now(timezone.utc) - timedelta(days=1)).replace(microsecond=0).isoformat()


class MaintenanceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.conn.execute(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, created_at, updated_at) VALUES('old-run','x','note.write','{}','completed','write','allow',?,?)",
            (OLD, OLD),
        )
        self.conn.execute(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, created_at, updated_at) VALUES('pending-run','x','message.send','{}','pending_approval','external','ask',?,?)",
            (OLD, OLD),
        )
        self.conn.execute(
            "INSERT INTO run_steps(id, run_id, seq, kind, payload, prev_hash, hash, created_at) VALUES('step-old','old-run',0,'executed','{}','','hash',?)",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO run_steps(id, run_id, seq, kind, payload, prev_hash, hash, created_at) VALUES('step-pending','pending-run',0,'proposed','{}','','hash',?)",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO events(id, ts, source, type, payload, hash) VALUES('evt-old', ?, 'x', 'y', '{}', 'h')",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO events(id, ts, source, type, payload, hash) VALUES('evt-new', ?, 'x', 'y', '{}', 'h')",
            (NOW,),
        )
        self.conn.execute(
            "INSERT INTO audit(id, ts, actor, action, detail) VALUES('audit-old', ?, 'user', 'x', '{}')",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO model_usage(id, ts, provider, model, task, ok) VALUES('mu-old', ?, 'p', 'm', 't', 1)",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO connector_items(id, connector, kind, external_id, payload, ts) VALUES('ci-old','c','calendar','e','{}',?)",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO messages(id, external_id, sender, subject, snippet, body, ts) VALUES('msg-old','e','a','s','sn','b',?)",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO candidates(id, kind, title, score, urgency, actionability, novelty, created_at) VALUES('cand-old','t','t',1,1,1,1,?)",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO webhook_events(id, source, dedupe_key, payload, ts, status) VALUES('wh-old','demo','k1','{}',?,'accepted')",
            (OLD,),
        )
        self.conn.execute(
            "INSERT INTO webhook_events(id, source, dedupe_key, payload, ts, status) VALUES('wh-new','demo','k2','{}',?,'accepted')",
            (NOW,),
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_stats(self):
        data = maintenance.stats(self.conn)
        self.assertEqual(data["counts"]["runs"], 2)
        self.assertEqual(data["counts"]["webhook_events"], 2)
        self.assertGreater(data["db_bytes"], 0)

    def test_prune_removes_old_operational_rows_but_keeps_pending(self):
        removed = maintenance.prune(
            self.conn, older_than_days=30, keep_recent_runs=0, now=datetime.fromisoformat(NOW)
        )
        self.assertGreater(removed["events"], 0)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM runs WHERE id='old-run'").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM runs WHERE id='pending-run'").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM events WHERE id='evt-new'").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM events WHERE id='evt-old'").fetchone()[0], 0
        )
        # Audit retention is gated on export/anchoring: pruning an unchained
        # row would leave a seq gap and break `dt audit --verify`.
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM audit WHERE id='audit-old'").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM messages WHERE id='msg-old'").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM webhook_events WHERE id='wh-old'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM webhook_events WHERE id='wh-new'"
            ).fetchone()[0],
            1,
        )

    def test_prune_removes_the_approval_diff_with_the_run(self):
        secret = "sk-live-prune-secret-354"
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": secret},
            intent="send",
        )
        runtime.approve(self.conn, self.home, run["id"])
        self.conn.execute(
            "UPDATE runs SET updated_at = ? WHERE id = ?", (OLD, run["id"])
        )
        self.conn.commit()
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM approvals").fetchone()[0], 1
        )

        removed = maintenance.prune(
            self.conn, older_than_days=30, keep_recent_runs=0
        )
        self.assertEqual(removed.get("approvals"), 1)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE run_id = ?", (run["id"],)
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM runs WHERE id = ?", (run["id"],)
            ).fetchone()[0],
            0,
        )
        self.assertNotIn(secret, json.dumps(backup.build_payload(self.conn)))
        tables = [
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master"
                " WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        ]
        for table in tables:
            for row in self.conn.execute("SELECT * FROM {}".format(table)):
                self.assertNotIn(secret, repr(tuple(row)), table)

    def test_prune_keep_recent_runs(self):
        maintenance.prune(self.conn, older_than_days=30, keep_recent_runs=10)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM runs WHERE id='old-run'").fetchone()[0], 1
        )

class PruneClockTest(unittest.TestCase):
    """`prune(now=...)` must pick one instant regardless of the offset given.

    Every retention comparison is lexicographic against stored UTC strings, so
    an aware clock in another offset used to emit a cutoff like
    `2026-12-08T00:00:00+08:00` that sorts after rows it should keep and
    deleted them (#515).
    """

    INSIDE = "2026-12-07T17:00:00+00:00"  # after the cutoff
    OUTSIDE = "2026-12-07T15:00:00+00:00"  # before it
    REFERENCE = datetime(2026, 12, 8, 16, 0, tzinfo=timezone.utc)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        for run_id, stamp in (("run-inside", self.INSIDE), ("run-outside", self.OUTSIDE)):
            self.conn.execute(
                "INSERT INTO runs(id, intent, tool, args, state, risk, decision,"
                " created_at, updated_at) VALUES(?, 'x', 'note.write', '{}',"
                " 'completed', 'write', 'allow', ?, ?)",
                (run_id, stamp, stamp),
            )
        for event_id, stamp in (("evt-inside", self.INSIDE), ("evt-outside", self.OUTSIDE)):
            self.conn.execute(
                "INSERT INTO events(id, ts, source, type, payload, hash)"
                " VALUES(?, ?, 'x', 'y', '{}', 'h')",
                (event_id, stamp),
            )
        # api_rate has its own fixed two-day window, not `older_than_days`.
        self.conn.execute(
            "INSERT INTO api_rate(key, window_start, count) VALUES('k-inside', ?, 1)",
            (int(self.REFERENCE.timestamp()),),
        )
        self.conn.execute(
            "INSERT INTO api_rate(key, window_start, count) VALUES('k-outside', ?, 1)",
            (int(self.REFERENCE.timestamp()) - 3 * 86400,),
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _only_new_rows_survive(self, now):
        removed = maintenance.prune(
            self.conn, older_than_days=1, keep_recent_runs=0, now=now
        )
        for table, column, keep in (
            ("runs", "id", "run-inside"),
            ("events", "id", "evt-inside"),
            ("api_rate", "key", "k-inside"),
        ):
            left = {
                row[0]
                for row in self.conn.execute("SELECT {} FROM {}".format(column, table))
            }
            self.assertEqual(left, {keep}, table)
        self.assertEqual(removed["runs"], 1)
        self.assertEqual(removed["events"], 1)
        self.assertEqual(removed["api_rate"], 1)

    def test_aware_offset_clock_is_normalized_to_utc(self):
        # 2026-12-09T00:00+08:00 is the same instant as REFERENCE.
        self._only_new_rows_survive(
            datetime(2026, 12, 9, 0, 0, tzinfo=timezone(timedelta(hours=8)))
        )

    def test_the_same_instant_in_utc_agrees(self):
        self._only_new_rows_survive(self.REFERENCE)

    def test_a_naive_clock_is_read_as_utc(self):
        self._only_new_rows_survive(self.REFERENCE.replace(tzinfo=None))



if __name__ == "__main__":
    unittest.main()

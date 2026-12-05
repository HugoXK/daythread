import json
import tempfile
import unittest
from pathlib import Path

from daythread import backup, maintenance, runtime
from daythread.db import connect, init_db

OLD = "2000-01-01T00:00:00+00:00"
NOW = "2026-11-26T00:00:00+00:00"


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
            self.conn, older_than_days=30, keep_recent_runs=0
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


if __name__ == "__main__":
    unittest.main()

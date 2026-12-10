import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import db as db_module
from daythread import memory, migrations, obs, privacy
from daythread.db import connect, init_db


def _after(fact, days):
    return datetime.fromisoformat(fact["updated_at"]) + timedelta(days=days)


class MemoryLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_new_fact_has_lifecycle_defaults(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.assertEqual(fact["importance"], 0.5)
        self.assertEqual(fact["score"], 0.5)
        self.assertFalse(fact["pinned"])
        self.assertFalse(fact["decay_exempt"])
        self.assertEqual(fact["decay_base"], 1.0)
        self.assertIsNone(fact["archived_at"])
        self.assertIsNone(fact["last_decayed_at"])
        self.assertIsNone(fact["last_decay_factor"])

    def test_pin_exempts_decay_and_is_audited(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        pinned = memory.pin_fact(self.conn, fact["id"])
        self.assertTrue(pinned["pinned"])
        count = memory.decay(self.conn, now=_after(fact, 365))
        self.assertEqual(count, 0)
        after = memory.get_fact(self.conn, fact["id"])
        self.assertEqual(after["score"], 0.5)
        self.assertIsNone(after["last_decayed_at"])
        actions = [entry["action"] for entry in memory.history(self.conn, fact["id"])]
        self.assertIn("pin", actions)
        audits = [row["action"] for row in obs.audit_history(self.conn, limit=20)]
        self.assertIn("memory.pinned", audits)
        self.assertEqual(obs.snapshot(self.conn)["memory.pinned"], 1.0)

    def test_decay_exempt_is_independent_from_pinning(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.set_decay_exempt(self.conn, fact["id"], True)
        self.assertEqual(memory.decay(self.conn, now=_after(fact, 90)), 0)
        explanation = memory.explain_score(self.conn, fact["id"], now=_after(fact, 90))
        self.assertTrue(explanation["excluded_from_decay"])
        self.assertEqual(explanation["exclusion_reason"], "decay_exempt")

    def test_pinned_importance_never_uses_decay_age(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "role", "co-founder", importance=0.8
        )
        memory.pin_fact(self.conn, fact["id"])
        old = (datetime.now(timezone.utc) - timedelta(days=365)).isoformat()
        self.conn.execute(
            "UPDATE facts SET updated_at = ? WHERE id = ?", (old, fact["id"])
        )
        self.conn.commit()
        updated = memory.set_importance(self.conn, fact["id"], 0.9)
        self.assertAlmostEqual(updated["score"], 0.9, places=6)
        explanation = memory.explain_score(self.conn, fact["id"])
        self.assertAlmostEqual(explanation["projected_score"], 0.9, places=6)
        self.assertEqual(explanation["exclusion_reason"], "pinned")

    def test_decay_halves_at_each_half_life_and_is_idempotent(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "role", "co-founder", importance=0.8
        )
        anchor = datetime.fromisoformat(fact["updated_at"])
        self.assertEqual(
            memory.decay(self.conn, now=anchor + timedelta(days=30)), 1
        )
        first = memory.get_fact(self.conn, fact["id"])
        self.assertAlmostEqual(first["score"], 0.4, places=6)
        self.assertAlmostEqual(first["last_decay_factor"], 0.5, places=6)
        self.assertEqual(
            memory.decay(self.conn, now=anchor + timedelta(days=30)), 1
        )
        second = memory.get_fact(self.conn, fact["id"])
        self.assertAlmostEqual(second["score"], 0.4, places=6)
        self.assertEqual(
            memory.decay(self.conn, now=anchor + timedelta(days=60)), 1
        )
        third = memory.get_fact(self.conn, fact["id"])
        self.assertAlmostEqual(third["score"], 0.2, places=6)

    def test_decay_skips_archived_and_unreadable_timestamps(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.archive_fact(self.conn, fact["id"])
        broken = memory.add_fact(self.conn, "person", "sam", "role", "engineer")
        self.conn.execute(
            "UPDATE facts SET updated_at = 'not-a-date' WHERE id = ?", (broken["id"],)
        )
        self.conn.commit()
        self.assertEqual(memory.decay(self.conn, now=_after(fact, 90)), 0)
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["score"], 0.5)
        self.assertGreaterEqual(obs.snapshot(self.conn)["memory.decay_skipped"], 1.0)

    def test_custom_half_life_is_bounded_and_validated(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        with self.assertRaises(ValueError):
            memory.explain_score(self.conn, fact["id"], half_life_days=0)
        with self.assertRaises(ValueError):
            memory.decay(self.conn, half_life_days=-1)
        explanation = memory.explain_score(
            self.conn, fact["id"], half_life_days=0.01
        )
        self.assertEqual(explanation["half_life_days"], 1.0)

    def test_importance_recomputes_score_and_validates_range(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        raised = memory.set_importance(self.conn, fact["id"], 0.9)
        self.assertEqual(raised["importance"], 0.9)
        self.assertAlmostEqual(raised["score"], 0.9, places=6)
        for bad in (-0.01, 1.01, "high", None, True):
            with self.assertRaises(ValueError):
                memory.set_importance(self.conn, fact["id"], bad)
        self.assertEqual(
            [entry["action"] for entry in memory.history(self.conn, fact["id"])],
            ["add", "importance"],
        )

    def test_archive_is_a_tier_not_a_delete(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        archived = memory.archive_fact(self.conn, fact["id"], reason="test")
        self.assertIsNotNone(archived["archived_at"])
        self.assertIsNone(archived["deleted_at"])
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(memory.search_facts(self.conn, "co-founder"), [])
        self.assertEqual(len(memory.list_facts(self.conn, include_archived=True)), 1)
        self.assertEqual(
            len(memory.search_facts(self.conn, "co-founder", include_archived=True)), 1
        )
        restored = memory.restore_fact(self.conn, fact["id"])
        self.assertIsNone(restored["archived_at"])
        self.assertEqual(len(memory.list_facts(self.conn)), 1)
        actions = [entry["action"] for entry in memory.history(self.conn, fact["id"])]
        self.assertEqual(actions, ["add", "archive", "restore"])

    def test_restore_resets_the_decay_clock_so_it_is_not_rearchived(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.archive_fact(self.conn, fact["id"])
        memory.restore_fact(self.conn, fact["id"])
        self.assertEqual(memory.archive_stale(self.conn), 0)
        self.assertIsNone(memory.get_fact(self.conn, fact["id"])["archived_at"])

    def test_archive_rejects_deleted_facts(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.delete_fact(self.conn, fact["id"])
        with self.assertRaises(ValueError):
            memory.archive_fact(self.conn, fact["id"])
        with self.assertRaises(ValueError):
            memory.pin_fact(self.conn, fact["id"])
        with self.assertRaises(ValueError):
            memory.set_importance(self.conn, fact["id"], 0.9)

    def test_archive_stale_only_touches_old_low_score_unpinned_facts(self):
        old_low = memory.add_fact(self.conn, "person", "old", "note", "stale")
        old_high = memory.add_fact(self.conn, "person", "high", "note", "valuable")
        old_pinned = memory.add_fact(self.conn, "person", "pinned", "note", "keep")
        old_exempt = memory.add_fact(
            self.conn, "person", "exempt", "note", "keep", decay_exempt=True
        )
        recent_low = memory.add_fact(self.conn, "person", "recent", "note", "stale")
        memory.pin_fact(self.conn, old_pinned["id"])
        stamp = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
        for fact, score in (
            (old_low, 0.05),
            (old_high, 0.9),
            (old_pinned, 0.01),
            (old_exempt, 0.01),
        ):
            self.conn.execute(
                "UPDATE facts SET updated_at = ?, score = ? WHERE id = ?",
                (stamp, score, fact["id"]),
            )
        self.conn.commit()
        archived = memory.archive_stale(
            self.conn, score_threshold=0.2, min_age_days=90
        )
        self.assertEqual(archived, 1)
        self.assertIsNotNone(memory.get_fact(self.conn, old_low["id"])["archived_at"])
        self.assertIsNone(memory.get_fact(self.conn, old_high["id"])["archived_at"])
        self.assertIsNone(memory.get_fact(self.conn, old_pinned["id"])["archived_at"])
        self.assertIsNone(memory.get_fact(self.conn, old_exempt["id"])["archived_at"])
        self.assertIsNone(memory.get_fact(self.conn, recent_low["id"])["archived_at"])
        self.assertEqual(obs.snapshot(self.conn)["memory.archived"], 1.0)
        archived_entry = [
            entry
            for entry in memory.history(self.conn, old_low["id"])
            if entry["action"] == "archive"
        ][0]
        self.assertIsNone(archived_entry["before"]["archived_at"])
        self.assertIsNotNone(archived_entry["after"]["archived_at"])
        source = self.conn.execute(
            "SELECT source FROM events WHERE id = ?", (archived_entry["event_id"],)
        ).fetchone()
        self.assertEqual(source["source"], "scheduler")

    def test_archive_stale_never_hides_an_open_conflict(self):
        first = memory.add_fact(self.conn, "person", "maya", "timezone", "A")
        second = memory.add_fact(self.conn, "person", "maya", "timezone", "B")
        self.assertEqual(len(memory.list_conflict_clusters(self.conn)), 1)
        stamp = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
        for fact in (first, second):
            self.conn.execute(
                "UPDATE facts SET updated_at = ?, score = 0.01 WHERE id = ?",
                (stamp, fact["id"]),
            )
        self.conn.commit()
        self.assertEqual(
            memory.archive_stale(self.conn, score_threshold=0.2, min_age_days=90),
            0,
        )
        self.assertIsNone(memory.get_fact(self.conn, first["id"])["archived_at"])
        self.assertIsNone(memory.get_fact(self.conn, second["id"])["archived_at"])
        self.assertEqual(len(memory.list_conflict_clusters(self.conn)), 1)

    def test_held_for_conflict_counts_only_rows_the_hold_saved(self):
        first = memory.add_fact(self.conn, "person", "maya", "timezone", "A")
        second = memory.add_fact(self.conn, "person", "maya", "timezone", "B")
        self.assertEqual(len(memory.list_conflict_clusters(self.conn)), 1)
        stamp = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
        for fact in (first, second):
            self.conn.execute(
                "UPDATE facts SET score = 0.01 WHERE id = ?", (fact["id"],)
            )
        # Only the first member is old enough to archive, so the hold saves one.
        self.conn.execute(
            "UPDATE facts SET updated_at = ? WHERE id = ?", (stamp, first["id"])
        )
        spare = memory.add_fact(self.conn, "person", "maya", "nickname", "m")
        self.conn.execute(
            "UPDATE facts SET score = 0.01, updated_at = ? WHERE id = ?",
            (stamp, spare["id"]),
        )
        self.conn.commit()

        self.assertEqual(
            memory.archive_stale(self.conn, score_threshold=0.2, min_age_days=90), 1
        )
        rows = [
            row
            for row in obs.audit_history(self.conn)
            if row["action"] == "memory.archived"
        ]
        self.assertTrue(rows)
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["count"], 1)
        self.assertEqual(detail["held_for_conflict"], 1)
        self.assertEqual(len(memory.list_conflict_clusters(self.conn)), 1)

    def test_archive_stale_thresholds_are_clamped(self):
        fact = memory.add_fact(self.conn, "person", "old", "note", "stale")
        stamp = (datetime.now(timezone.utc) - timedelta(days=5000)).isoformat()
        self.conn.execute(
            "UPDATE facts SET updated_at = ?, score = 1.0 WHERE id = ?",
            (stamp, fact["id"]),
        )
        self.conn.commit()
        self.assertEqual(
            memory.archive_stale(
                self.conn, score_threshold=99, min_age_days=99999
            ),
            1,
        )
        fallback = memory.add_fact(self.conn, "person", "older", "note", "stale")
        self.conn.execute(
            "UPDATE facts SET updated_at = ?, score = 0.01 WHERE id = ?",
            (stamp, fallback["id"]),
        )
        self.conn.commit()
        self.assertEqual(
            memory.archive_stale(
                self.conn,
                score_threshold=float("nan"),
                min_age_days=float("nan"),
            ),
            1,
        )
        fallback_string = memory.add_fact(self.conn, "person", "string", "note", "stale")
        self.conn.execute(
            "UPDATE facts SET updated_at = ?, score = 0.01 WHERE id = ?",
            (stamp, fallback_string["id"]),
        )
        self.conn.commit()
        self.assertEqual(
            memory.archive_stale(
                self.conn, score_threshold="not-a-number", min_age_days="also-bad"
            ),
            1,
        )
        immediate = memory.add_fact(self.conn, "person", "immediate", "note", "stale")
        self.conn.execute(
            "UPDATE facts SET updated_at = ?, score = 0.01 WHERE id = ?",
            (stamp, immediate["id"]),
        )
        self.conn.commit()
        self.assertEqual(
            memory.archive_stale(
                self.conn, score_threshold=0.2, min_age_days=0
            ),
            1,
        )

    def test_explain_score_is_deterministic_and_content_free(self):
        fact = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "role",
            "co-founder",
            metadata={"note": "private content"},
        )
        moment = _after(fact, 15)
        first = memory.explain_score(self.conn, fact["id"], now=moment)
        second = memory.explain_score(self.conn, fact["id"], now=moment)
        self.assertEqual(first, second)
        serialized = repr(first)
        self.assertNotIn("co-founder", serialized)
        self.assertNotIn("private content", serialized)
        self.assertAlmostEqual(first["age_days"], 15.0, places=3)
        self.assertAlmostEqual(first["decay_factor"], 0.5 ** 0.5, places=6)
        self.assertFalse(first["pinned"])
        self.assertFalse(first["excluded_from_decay"])

    def test_touch_raises_the_decay_base_without_exceeding_the_cap(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        for _ in range(30):
            memory.touch(self.conn, fact["id"])
        touched = memory.get_fact(self.conn, fact["id"])
        self.assertEqual(touched["decay_base"], memory.MAX_SCORE)
        self.assertLessEqual(touched["score"], memory.MAX_SCORE)

    def test_dsar_export_and_hard_forget_include_archived_and_pinned_facts(self):
        archived = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        pinned = memory.add_fact(self.conn, "person", "maya", "timezone", "UTC")
        memory.archive_fact(self.conn, archived["id"])
        memory.pin_fact(self.conn, pinned["id"])
        exported = privacy.export_subject(self.conn, "maya")
        self.assertEqual(
            {fact["id"] for fact in exported["facts"]},
            {archived["id"], pinned["id"]},
        )
        counts = privacy.forget_subject(self.conn, "maya", hard=True)
        self.assertEqual(counts["facts"], 2)
        with self.assertRaises(KeyError):
            memory.get_fact(self.conn, archived["id"])
        with self.assertRaises(KeyError):
            memory.get_fact(self.conn, pinned["id"])

    def test_lifecycle_stats_counts_only_live_rows(self):
        pinned = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        archived = memory.add_fact(self.conn, "person", "sam", "role", "engineer")
        deleted = memory.add_fact(self.conn, "person", "kim", "role", "designer")
        memory.pin_fact(self.conn, pinned["id"])
        memory.archive_fact(self.conn, archived["id"])
        memory.delete_fact(self.conn, deleted["id"])
        stats = memory.lifecycle_stats(self.conn)
        self.assertEqual(stats["pinned"], 1)
        self.assertEqual(stats["archived"], 1)
        self.assertEqual(stats["active"], 2)


class MemoryLifecycleMigrationTest(unittest.TestCase):
    def test_v15_database_upgrades_to_the_latest_version_and_second_migrate_is_a_no_op(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = connect(Path(tmp) / "db.sqlite")
            try:
                conn.executescript(db_module.SCHEMA)
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES('schema_version', '1')"
                )
                conn.commit()
                self.assertEqual(
                    migrations.migrate(conn, target=15, snapshot=False), 15
                )
                conn.execute(
                    """
                    INSERT INTO facts(
                        id, subject_type, subject_id, predicate, object,
                        confidence, provenance, created_by, updated_at
                    ) VALUES('v15', 'person', 'maya', 'role', 'founder',
                             0.8, '[]', 'user', '2020-01-01T00:00:00+00:00')
                    """
                )
                conn.commit()
                self.assertEqual(
                    migrations.migrate(
                        conn, target=migrations.LATEST_VERSION, snapshot=False
                    ),
                    migrations.LATEST_VERSION,
                )
                columns = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(facts)").fetchall()
                }
                self.assertTrue(
                    {
                        "pinned",
                        "importance",
                        "archived_at",
                        "decay_exempt",
                        "last_decayed_at",
                        "last_decay_factor",
                        "decay_base",
                    }.issubset(columns)
                )
                tables = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "import_runs",
                        "conflict_clusters",
                        "conflict_members",
                        "ledger_checkpoints",
                    }.issubset(tables)
                )
                indexes = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'index'"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "idx_facts_archive",
                        "idx_import_runs_created",
                        "idx_conflict_clusters_status",
                        "idx_conflict_clusters_key",
                        "idx_ledger_checkpoints_run",
                    }.issubset(indexes)
                )
                row = conn.execute("SELECT * FROM facts WHERE id = 'v15'").fetchone()
                self.assertEqual(row["pinned"], 0)
                self.assertEqual(row["importance"], 0.5)
                self.assertEqual(row["decay_base"], 1.0)
                before = conn.total_changes
                self.assertEqual(
                    migrations.migrate(
                        conn, target=migrations.LATEST_VERSION, snapshot=False
                    ),
                    migrations.LATEST_VERSION,
                )
                self.assertEqual(conn.total_changes, before)
                self.assertEqual(
                    conn.execute("PRAGMA integrity_check").fetchone()[0], "ok"
                )
            finally:
                conn.close()

    def test_v11_database_upgrades_with_lifecycle_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = connect(Path(tmp) / "db.sqlite")
            try:
                conn.executescript(db_module.SCHEMA)
                conn.execute(
                    "INSERT INTO meta(key, value) VALUES('schema_version', '1')"
                )
                conn.commit()
                migrations.migrate(conn, target=11, snapshot=False)
                conn.execute(
                    """
                    INSERT INTO facts(
                        id, subject_type, subject_id, predicate, object,
                        confidence, provenance, created_by, updated_at
                    ) VALUES('legacy', 'person', 'maya', 'role', 'founder',
                             0.8, '[]', 'user', '2020-01-01T00:00:00+00:00')
                    """
                )
                conn.commit()
                self.assertEqual(
                    migrations.migrate(conn, target=migrations.LATEST_VERSION, snapshot=False),
                    migrations.LATEST_VERSION,
                )
                row = conn.execute("SELECT * FROM facts WHERE id = 'legacy'").fetchone()
                self.assertEqual(row["pinned"], 0)
                self.assertEqual(row["decay_exempt"], 0)
                self.assertEqual(row["importance"], 0.5)
                self.assertEqual(row["decay_base"], 1.0)
                self.assertIsNone(row["archived_at"])
                self.assertIsNone(row["last_decayed_at"])
                self.assertIsNone(row["last_decay_factor"])
                tables = {
                    item["name"]
                    for item in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                self.assertIn("import_runs", tables)
                self.assertIn("conflict_clusters", tables)
                self.assertIn("conflict_members", tables)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()

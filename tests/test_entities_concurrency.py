"""Concurrency and audit regressions for entity merge/split (#306 review).

The merge and split write the move log and the rows in one transaction, so the
plan they act on must be the state they write. These cases pin the two failures
a review reproduced with a second writer: a fact committed between the snapshot
and the first write, and a fact moved after the split's plan read.
"""

import io
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import backup, entities, memory
from daythread.cli import main
from daythread.db import connect, init_db


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def entity(self, name):
        return entities.create_entity(self.conn, "person", name)

    def fact(self, name):
        return memory.add_fact(self.conn, "person", name, "role", "designer")

    def scalar(self, sql, params=()):
        return self.conn.execute(sql, params).fetchone()[0]


class MergeSnapshotLockTest(_Base):
    def test_merge_takes_the_write_lock_before_it_reads_the_move_list(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        self.fact("Maya Chen")
        other = connect(self.home / "db.sqlite", timeout=0.05)
        self.addCleanup(other.close)
        locked = []
        fired = []

        def trace(sql):
            if fired or "SELECT id FROM facts WHERE entity_id" not in sql:
                return
            fired.append(sql)
            try:
                other.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                locked.append(str(exc))
            else:
                other.rollback()

        self.conn.set_trace_callback(trace)
        entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        self.conn.set_trace_callback(None)

        self.assertTrue(fired, "the merge must read the fact list it will move")
        self.assertTrue(locked, "a second writer must not get the write lock during the snapshot")
        self.assertIn("lock", locked[0].lower())


class MergeValidationLockTest(_Base):
    def test_merge_takes_the_write_lock_before_it_validates(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        other = connect(self.home / "db.sqlite", timeout=0.05)
        self.addCleanup(other.close)
        fired = []
        locked = []

        def trace(sql):
            if fired or "SELECT COUNT(*) FROM facts WHERE entity_id IN" not in sql:
                return
            fired.append(sql)
            try:
                other.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                locked.append(str(exc))
            else:
                other.rollback()

        self.conn.set_trace_callback(trace)
        entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        self.conn.set_trace_callback(None)

        self.assertTrue(fired, "the merge must read the sensitive-fact count")
        self.assertTrue(
            locked,
            "a second writer must not get the write lock during validation",
        )
        self.assertIn("lock", locked[0].lower())


class SplitGuardTest(_Base):
    def test_a_fact_moved_after_the_plan_read_is_kept_and_the_split_completes(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        third = self.entity("Maya C. (other)")
        moved = self.fact("Maya Chen")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        fired = []
        mutated = []

        def trace(sql):
            if "SELECT entity_id FROM facts WHERE id" in sql and not fired:
                fired.append(sql)
                return
            if fired and not mutated and sql.lstrip().startswith("UPDATE facts SET entity_id"):
                mutated.append(sql)
                self.conn.execute(
                    "UPDATE facts SET entity_id = ? WHERE id = ?", (third["id"], moved["id"])
                )

        self.conn.set_trace_callback(trace)
        split = entities.split(self.conn, merge["id"], actor="dev1")
        self.conn.set_trace_callback(None)

        self.assertTrue(mutated, "the split's guarded update must have run")
        self.assertEqual(split["restored_facts"], [])
        self.assertEqual(split["kept_facts"], [moved["id"]])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM entity_merge_splits"), 1)
        self.assertIsNone(
            self.scalar("SELECT merged_into FROM entities WHERE id = ?", (source["id"],))
        )
        self.assertEqual(
            self.scalar("SELECT entity_id FROM facts WHERE id = ?", (moved["id"],)),
            third["id"],
            "the review's third-entity move must not be clobbered",
        )
        self.assertEqual(
            self.scalar("SELECT entity_id FROM facts WHERE id = ?", (moved["id"],)),
            third["id"],
            "the row stays where the concurrent writer put it",
        )


class RestoreIsolationTest(_Base):
    def test_a_malformed_row_does_not_leave_the_restore_transaction_open(self):
        payload = backup.build_payload(self.conn)
        payload["tables"]["tasks"] = ["not-an-object"]
        second = tempfile.TemporaryDirectory()
        self.addCleanup(second.cleanup)
        restored = connect(Path(second.name) / "db.sqlite")
        self.addCleanup(restored.close)
        init_db(restored)
        before = restored.isolation_level

        with self.assertRaises(Exception):
            backup.restore_payload(restored, payload)

        self.assertEqual(restored.isolation_level, before)
        self.assertFalse(restored.in_transaction)
        self.assertEqual(restored.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 0)


class KeptAliasSplitTest(_Base):
    def test_an_alias_moved_after_the_plan_read_is_kept_and_the_split_completes(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        third = self.entity("Maya C. (other)")
        entities.add_alias(self.conn, source["id"], "M C")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        mutated = []

        def trace(sql):
            if mutated or not sql.lstrip().startswith("UPDATE entity_aliases"):
                return
            mutated.append(sql)
            self.conn.execute(
                "UPDATE entity_aliases SET entity_id = ? WHERE alias = ?",
                (third["id"], "m c"),
            )

        self.conn.set_trace_callback(trace)
        split = entities.split(self.conn, merge["id"], actor="dev1")
        self.conn.set_trace_callback(None)

        self.assertTrue(mutated, "the split's guarded alias update must have run")
        self.assertEqual(split["restored_aliases"], ["maya chen"])
        self.assertEqual(split["kept_aliases"], ["m c"])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM entity_merge_splits"), 1)
        self.assertEqual(
            self.scalar("SELECT entity_id FROM entity_aliases WHERE alias = 'm c'"),
            third["id"],
            "the alias stays where the concurrent writer put it",
        )


class ZeroMoveMergeTest(_Base):
    def test_a_merge_that_moves_nothing_is_still_splittable(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        # The target already owns the spelling, so the merge installs nothing
        # and repoints nothing: the shape that used to leave no move log.
        entities.add_alias(self.conn, target["id"], "Maya Chen")

        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        self.assertEqual(merge["facts_moved"], [])
        self.assertEqual(merge["aliases_moved"], [])
        self.assertIsNone(merge["alias_installed"])
        self.assertEqual(
            self.scalar(
                "SELECT COUNT(*) FROM entity_merge_moves WHERE merge_id = ? AND kind = 'noop'",
                (merge["id"],),
            ),
            1,
            "a zero-move merge must leave exactly one v29 noop marker",
        )
        self.assertIsNone(
            self.conn.execute(
                "SELECT 1 FROM entity_merge_moves WHERE merge_id = ? AND kind != 'noop'",
                (merge["id"],),
            ).fetchone(),
            "the sentinel must be the only move row",
        )

        split = entities.split(self.conn, merge["id"], actor="dev1")
        self.assertEqual(split["restored_facts"], [])
        self.assertEqual(split["restored_aliases"], [])
        self.assertEqual(split["kept_facts"], [])
        self.assertEqual(split["kept_aliases"], [])
        self.assertIsNone(
            self.scalar("SELECT merged_into FROM entities WHERE id = ?", (source["id"],))
        )
        self.assertEqual(
            self.scalar("SELECT entity_id FROM entity_aliases WHERE alias = 'maya chen'"),
            target["id"],
            "the alias the target already owned must stay with the target",
        )


    def test_a_noop_split_twice_says_already_split(self):
        # The no-op shape records a split row like any other, so a second split
        # must report "already been split" -- not fall through to the empty-log
        # refusal, which would read as "this merge was never splittable".
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        entities.add_alias(self.conn, target["id"], "Maya Chen")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        entities.split(self.conn, merge["id"], actor="dev1")

        with self.assertRaises(ValueError) as caught:
            entities.split(self.conn, merge["id"], actor="dev1")

        message = str(caught.exception).lower()
        self.assertIn("already been split", message)
        self.assertNotIn("no move log", message)


class AliasAuditTest(_Base):
    def test_alias_add_and_remove_are_audited_and_ledgered(self):
        entity = self.entity("Maya Chen")
        # The CLI opens its own connection; commit the fixture so it can see it.
        self.conn.commit()

        code, _, err = run_cli([
            "--home", str(self.home), "--db", str(self.home / "db.sqlite"),
            "entity", "alias", "add", "Maya C.", entity["id"],
        ])
        self.assertEqual(code, 0, err)
        added = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'entity.alias_added' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(added, "alias add must write an audit row")
        self.assertIn("maya c.", added["detail"])
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM events WHERE type = 'entity.alias_added'"), 1
        )

        code, _, err = run_cli([
            "--home", str(self.home), "--db", str(self.home / "db.sqlite"),
            "entity", "alias", "rm", "Maya C.",
        ])
        self.assertEqual(code, 0, err)
        removed = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'entity.alias_removed' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(removed, "alias rm must write an audit row")
        self.assertIn("maya c.", removed["detail"])
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM events WHERE type = 'entity.alias_removed'"), 1
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

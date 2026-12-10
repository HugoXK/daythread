"""A backfill unit must not run twice when two migrators overlap (#119).

``migrations.backfill`` reads its marker once, before the unit loop.  Two
``dt db migrate`` processes that both read the same position and then take the
write lock in turn both execute that unit: the marker write is
``INSERT ... ON CONFLICT DO UPDATE``, so the duplicate is accepted silently and
the unit's data writes happen twice.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import db, migrations

# A version no real migration uses.  `db.init_db` applies every registry
# migration, so a fake backfill numbered with an applied version looks finished
# and runs no unit; and `MIGRATIONS + (migration,)` must stay uniquely
# versioned.  Both broke when v43 landed (#524).
VERSION = migrations.LATEST_VERSION + 1


class ConcurrentBackfillTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "db.sqlite"
        self.conn = db.connect(self.path)
        self.addCleanup(self.conn.close)
        db.init_db(self.conn)

    def test_a_unit_another_migrator_committed_while_we_waited_is_not_run_twice(self):
        ran = []
        other = db.connect(self.path)
        self.addCleanup(other.close)
        real_begin = migrations._begin_immediate
        state = {"advance": True}

        def begin(conn):
            if state["advance"]:
                state["advance"] = False
                # The other migrator commits units 0 and 1 in the gap between
                # this connection's marker read and its first write lock.
                other.execute(
                    "INSERT OR REPLACE INTO migration_backfills"
                    "(version, name, position, total, updated_at)"
                    f" VALUES({VERSION}, 'backfill rows', 2, 4, 'x')"
                )
                other.commit()
            real_begin(conn)

        def unit(index):
            ran.append(index)

        with mock.patch.object(migrations, "_begin_immediate", begin):
            migrations.backfill(self.conn, VERSION, "backfill rows", 4, unit)

        self.assertEqual(ran, [2, 3])

    def test_a_backfill_another_migrator_completed_while_we_waited_runs_no_unit(self):
        """Completion deletes the marker, so a missing row is not "not started"."""
        ran = []
        other = db.connect(self.path)
        self.addCleanup(other.close)
        real_begin = migrations._begin_immediate
        state = {"advance": True}

        def begin(conn):
            if state["advance"]:
                state["advance"] = False
                # The other migrator finished every unit, recorded the version
                # and deleted the marker in one transaction, all in the gap
                # between this connection's marker read and its first lock.
                other.execute(
                    "INSERT OR REPLACE INTO migration_backfills"
                    "(version, name, position, total, updated_at)"
                    f" VALUES({VERSION}, 'backfill rows', 4, 4, 'x')"
                )
                other.execute(
                    "INSERT OR REPLACE INTO schema_migrations"
                    "(version, name, checksum, applied_at, duration_ms, legacy)"
                    f" VALUES({VERSION}, 'backfill rows', 'x', 'x', 0, 0)"
                )
                other.execute(
                    f"DELETE FROM migration_backfills WHERE version = {VERSION}"
                )
                other.commit()
            real_begin(conn)

        def unit(index):
            ran.append(index)

        with mock.patch.object(migrations, "_begin_immediate", begin):
            migrations.backfill(self.conn, VERSION, "backfill rows", 4, unit)

        self.assertEqual(ran, [])

    def test_migrate_does_not_record_a_backfill_a_peer_finished_meanwhile(self):
        ran = []
        other = db.connect(self.path)
        self.addCleanup(other.close)
        real_begin = migrations._begin_immediate
        calls = {"n": 0}

        def unit(index):
            ran.append(index)

        def apply_backfill(conn):
            migrations.backfill(conn, VERSION, "backfill rows", 4, unit)

        migration = migrations.Migration(
            VERSION, "backfill rows", apply_backfill, kind="backfill"
        )
        registry = migrations.MIGRATIONS + (migration,)

        def begin(conn):
            calls["n"] += 1
            if calls["n"] == 2:
                # Call 1 is the engine's own `already` check; this is the
                # first lock inside the backfill, so the peer finishes here.
                other.execute(
                    "INSERT OR REPLACE INTO schema_migrations"
                    "(version, name, checksum, applied_at, duration_ms, legacy)"
                    f" VALUES({VERSION}, 'backfill rows', 'x', 'x', 0, 0)"
                )
                other.execute(
                    f"DELETE FROM migration_backfills WHERE version = {VERSION}"
                )
                other.commit()
            real_begin(conn)

        with mock.patch.object(migrations, "MIGRATIONS", registry):
            with mock.patch.object(migrations, "_begin_immediate", begin):
                migrations.migrate(self.conn, snapshot=False)

        self.assertEqual(ran, [])
        rows = self.conn.execute(
            f"SELECT COUNT(*) FROM schema_migrations WHERE version = {VERSION}"
        ).fetchone()[0]
        self.assertEqual(rows, 1)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

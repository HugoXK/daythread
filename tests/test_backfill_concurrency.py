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
                    " VALUES(43, 'backfill rows', 2, 4, 'x')"
                )
                other.commit()
            real_begin(conn)

        def unit(index):
            ran.append(index)

        with mock.patch.object(migrations, "_begin_immediate", begin):
            migrations.backfill(self.conn, 43, "backfill rows", 4, unit)

        self.assertEqual(ran, [2, 3])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

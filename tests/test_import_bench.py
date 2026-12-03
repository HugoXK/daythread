"""Numeric import suite (#76): 1k notes, the card's wall-clock bounds.

The Markdown importer is the adoption path for existing note systems, so a
vault that is small in notes but slow in import is a regression a unit test
cannot see. This suite imports a generated 1,000-note vault three times the way
a user would (dry run, first import, re-import), asserts the bounds from the
card, and pins that a second import adds no fact and no duplicate.

Bounds are generous on purpose: they are acceptance ceilings from the card, not
a benchmark of this host, so the suite stays honest on a slow CI runner without
weakening the contract.
"""

import tempfile
import time
import unittest
from pathlib import Path

from daythread import memory, memory_import
from daythread.db import connect, init_db

NOTES = 1000
DRY_RUN_SECONDS = 2.0
IMPORT_SECONDS = 10.0
REIMPORT_SECONDS = 2.0


class ImportBenchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.vault = self.home / "vault"
        self.vault.mkdir()
        for index in range(NOTES):
            (self.vault / "note-{:04d}.md".format(index)).write_text(
                "# Person {}\n- role: engineer\n- city: Shanghai\n".format(index),
                encoding="utf-8",
            )
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _timed(self, **kwargs):
        started = time.perf_counter()
        result = memory_import.import_markdown(
            self.conn, str(self.vault), vault_name="bench", **kwargs
        )
        return time.perf_counter() - started, result

    def test_one_thousand_notes_import_within_the_card_bounds(self):
        dry_seconds, dry = self._timed(dry_run=True)
        self.assertEqual(dry["counts"]["new"], NOTES * 2)
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertLessEqual(
            dry_seconds,
            DRY_RUN_SECONDS,
            "dry run took {:.3f}s for {} notes".format(dry_seconds, NOTES),
        )

        import_seconds, first = self._timed()
        self.assertEqual(first["counts"]["new"], NOTES * 2)
        self.assertEqual(first["errors"], [])
        self.assertLessEqual(
            import_seconds,
            IMPORT_SECONDS,
            "import took {:.3f}s for {} notes".format(import_seconds, NOTES),
        )

        reimport_seconds, second = self._timed()
        self.assertEqual(second["counts"]["new"], 0)
        self.assertEqual(second["counts"]["updated"], 0)
        self.assertEqual(second["counts"]["skipped"], NOTES * 2)
        self.assertLessEqual(
            reimport_seconds,
            REIMPORT_SECONDS,
            "re-import took {:.3f}s for {} notes".format(reimport_seconds, NOTES),
        )

        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], NOTES * 2
        )
        duplicates = self.conn.execute(
            """
            SELECT subject_type, subject_id, predicate, object, COUNT(*) AS n
            FROM facts
            GROUP BY subject_type, subject_id, predicate, object
            HAVING n > 1
            """
        ).fetchall()
        self.assertEqual(duplicates, [])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE kind = 'import'"
            ).fetchone()[0],
            NOTES * 2,
        )

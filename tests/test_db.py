"""Connection-level tests: the first-open WAL switch must not escape as a traceback."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from daythread.db import connect
from daythread.errors import DaythreadError


class ConnectLockRaceTest(unittest.TestCase):
    """A lost write-lock race at the journal-mode switch (#205)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "daythread.db"

    def _hold_write_lock(self) -> sqlite3.Connection:
        holder = sqlite3.connect(str(self.path), timeout=0.1)
        holder.execute("CREATE TABLE IF NOT EXISTS probe (x INTEGER)")
        holder.execute("BEGIN IMMEDIATE")
        holder.execute("INSERT INTO probe VALUES (1)")
        return holder

    def test_lost_race_raises_daythread_error_then_succeeds_after_release(self):
        holder = self._hold_write_lock()
        try:
            with self.assertRaises(DaythreadError) as raised:
                connect(self.path, timeout=0.6)
        finally:
            holder.rollback()
            holder.close()
        message = str(raised.exception)
        self.assertIn("locked by another process", message)
        self.assertIn(str(self.path), message)
        # The type alone cannot prove the mapping ran: DaythreadError never
        # derives from OperationalError, so the cause is what pins it.
        self.assertIsInstance(raised.exception.__cause__, sqlite3.OperationalError)

        conn = connect(self.path, timeout=0.6)
        try:
            journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(journal_mode, "wal")

    def test_unopenable_path_is_a_daythread_error_not_a_retry(self):
        directory = Path(self._tmp.name) / "not-a-database"
        directory.mkdir()
        with self.assertRaises(DaythreadError) as raised:
            connect(directory, timeout=0.6)
        message = str(raised.exception)
        self.assertIn("cannot open", message)
        self.assertIn(str(directory), message)
        self.assertIsInstance(raised.exception.__cause__, sqlite3.OperationalError)

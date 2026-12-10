import tempfile
import unittest
from pathlib import Path

from daythread import migrations
from daythread.db import connect, init_db


class MigrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_latest_version(self):
        self.assertEqual(migrations.current_version(self.conn), migrations.LATEST_VERSION)

    def test_v2_columns(self):
        columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(facts)")}
        for expected in ("sensitivity", "tags", "metadata", "score", "supersedes"):
            self.assertIn(expected, columns)
        run_columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(runs)")}
        for expected in ("plan", "budget", "checkpoint", "trace_id", "idempotency_key"):
            self.assertIn(expected, run_columns)

    def test_migrate_is_idempotent(self):
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)

    def test_v42_connector_token_columns(self):
        columns = {
            row["name"] for row in self.conn.execute("PRAGMA table_info(connectors)")
        }
        self.assertIn("token_version", columns)
        self.assertIn("last_refresh_at", columns)
        self.conn.execute(
            "INSERT INTO connectors(id, version, status, scopes) "
            "VALUES('mock.gcal', '1.0.0', 'connected', '[]')"
        )
        row = self.conn.execute(
            "SELECT token_version, last_refresh_at FROM connectors "
            "WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertEqual(row["token_version"], 1)
        self.assertIsNone(row["last_refresh_at"])

    def test_reopen_keeps_version(self):
        path = self.home / "db.sqlite"
        self.conn.close()
        self.conn = connect(path)
        self.assertEqual(migrations.current_version(self.conn), migrations.LATEST_VERSION)


class ModelCachePartitionMigrationTest(unittest.TestCase):
    """A cache row written before v40 is attributed to ``normal`` (#95)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "v39.sqlite")
        self.v39 = tuple(
            item for item in migrations.MIGRATIONS if item.version <= 39
        )
        migrations.migrate(self.conn, 39, migrations=self.v39)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _insert_legacy_row(self):
        self.conn.execute(
            """
            INSERT INTO model_cache(key, provider, model, response, created_at, expires_at)
            VALUES('legacy', 'local.echo', 'echo-1', '{}', ?, ?)
            """,
            ("2026-01-01T00:00:00+00:00", "2026-01-02T00:00:00+00:00"),
        )
        self.conn.commit()

    def test_a_legacy_row_is_backfilled_to_normal(self):
        self._insert_legacy_row()
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        row = self.conn.execute(
            "SELECT sensitivity FROM model_cache WHERE key = 'legacy'"
        ).fetchone()
        self.assertEqual(row["sensitivity"], "normal")

    def test_the_partition_index_exists_after_the_migration(self):
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        indexes = {
            row["name"]
            for row in self.conn.execute("PRAGMA index_list(model_cache)")
        }
        self.assertIn("idx_model_cache_partition", indexes)


if __name__ == "__main__":
    unittest.main()

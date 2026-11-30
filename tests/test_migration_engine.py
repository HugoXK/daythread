import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import db, migrations
from daythread.cli import main
from daythread.errors import MigrationDriftError, MigrationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _explode(conn):
    conn.execute("CREATE TABLE explosion(x INTEGER)")
    conn.execute("INSERT INTO explosion VALUES (1)")
    raise RuntimeError("boom")


def _slow_create(conn):
    import time

    time.sleep(0.2)
    conn.execute("CREATE TABLE slow_table(x INTEGER)")


class RegistryTest(unittest.TestCase):
    def test_registry_is_contiguous_and_ordered(self):
        versions = [item.version for item in migrations.MIGRATIONS]
        self.assertEqual(versions, list(range(1, migrations.LATEST_VERSION + 1)))
        self.assertEqual(migrations.LATEST_VERSION, 8)
        for item in migrations.MIGRATIONS:
            self.assertTrue(item.name)
            self.assertEqual(len(item.checksum), 64)

    def test_checksums_are_stable(self):
        first = [item.checksum for item in migrations.MIGRATIONS]
        second = [item.checksum for item in migrations.MIGRATIONS]
        self.assertEqual(first, second)

    def test_registry_rejects_unordered_versions(self):
        broken = (
            migrations.Migration(1, "a", migrations._migrate_v1),
            migrations.Migration(3, "c", migrations._migrate_v3),
            migrations.Migration(2, "b", migrations._migrate_v2),
        )
        with self.assertRaises(MigrationError):
            migrations._registry(broken)


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.path = self.home / "db.sqlite"
        self.conn = db.connect(self.path)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_empty_database_migrates_from_zero(self):
        self.assertEqual(migrations.current_version(self.conn), 0)
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        rows = self.conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        ).fetchall()
        self.assertEqual(
            [row[0] for row in rows],
            list(range(1, migrations.LATEST_VERSION + 1)),
        )
        self.assertEqual(
            self.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok"
        )

    def test_init_db_records_registry(self):
        db.init_db(self.conn)
        status = migrations.status(self.conn)
        self.assertEqual(status["current"], migrations.LATEST_VERSION)
        self.assertEqual(len(status["applied"]), migrations.LATEST_VERSION)
        self.assertEqual(status["drift"], [])
        self.assertFalse(status["needs_bootstrap"])

    def test_migrate_is_idempotent_and_write_free(self):
        migrations.migrate(self.conn)
        before = self.conn.total_changes
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        self.assertEqual(self.conn.total_changes, before)

    def test_target_limits_the_batch(self):
        self.assertEqual(migrations.migrate(self.conn, target=5), 5)
        self.assertEqual(migrations.current_version(self.conn), 5)
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)

    def test_forward_only_target_is_refused(self):
        migrations.migrate(self.conn, target=5)
        with self.assertRaises(MigrationError):
            migrations.plan(self.conn, target=3)

    def test_target_beyond_build_is_refused(self):
        with self.assertRaises(MigrationError):
            migrations.plan(self.conn, target=99)

    def test_checksum_drift_fails_closed_then_can_be_rebaselined(self):
        migrations.migrate(self.conn)
        self.conn.execute(
            "UPDATE schema_migrations SET checksum = ? WHERE version = 2", ("0" * 64,)
        )
        self.conn.commit()
        plan = migrations.plan(self.conn)
        self.assertEqual([item["kind"] for item in plan.drift], ["checksum"])
        with self.assertRaises(MigrationDriftError):
            migrations.migrate(self.conn)
        self.assertEqual(migrations.current_version(self.conn), migrations.LATEST_VERSION)
        self.assertEqual(
            migrations.migrate(self.conn, accept_drift=True),
            migrations.LATEST_VERSION,
        )
        self.assertEqual(migrations.plan(self.conn).drift, ())
        audit = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'schema.drift_accepted'"
        ).fetchone()[0]
        self.assertEqual(audit, 1)

    def test_version_mismatch_is_structural_and_not_waivable(self):
        migrations.migrate(self.conn)
        self.conn.execute(
            "UPDATE meta SET value = ? WHERE key = 'schema_version'",
            (str(migrations.LATEST_VERSION - 1),),
        )
        self.conn.commit()
        plan = migrations.plan(self.conn)
        self.assertIn("version_mismatch", [item["kind"] for item in plan.drift])
        with self.assertRaises(MigrationDriftError):
            migrations.migrate(self.conn, accept_drift=True)

    def test_newer_database_is_refused(self):
        migrations.migrate(self.conn)
        self.conn.execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'")
        self.conn.commit()
        plan = migrations.plan(self.conn)
        self.assertEqual(plan.drift[0]["kind"], "newer_database")
        with self.assertRaises(MigrationDriftError):
            migrations.migrate(self.conn)

    def test_failed_migration_rolls_back_only_itself(self):
        bad = migrations.Migration(10, "explode", _explode)
        with mock.patch.object(migrations, "MIGRATIONS", migrations.MIGRATIONS + (bad,)):
            with self.assertRaises(RuntimeError):
                migrations.migrate(self.conn)
        self.assertEqual(
            migrations.current_version(self.conn), migrations.LATEST_VERSION
        )
        self.assertIsNone(
            self.conn.execute(
                "SELECT name FROM sqlite_master WHERE name = 'explosion'"
            ).fetchone()
        )
        self.assertIsNone(
            self.conn.execute(
                "SELECT 1 FROM schema_migrations WHERE version = 10"
            ).fetchone()
        )

    def test_destructive_batch_snapshots_first(self):
        migrations.migrate(self.conn, target=4)
        bad = migrations.Migration(10, "drop cache", migrations._migrate_v5, destructive=True)
        with mock.patch.object(migrations, "MIGRATIONS", migrations.MIGRATIONS + (bad,)):
            migrations.migrate(self.conn)
        backups = list((self.home / "backups").glob("pre-migrate-v4-to-v10-*.db"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].stat().st_mode & 0o777, 0o600)

    def test_plan_does_not_write(self):
        migrations.plan(self.conn)
        self.assertIsNone(
            self.conn.execute(
                "SELECT name FROM sqlite_master WHERE name = 'schema_migrations'"
            ).fetchone()
        )

    def test_concurrent_migrators_apply_once(self):
        migrations.migrate(self.conn)
        slow = migrations.Migration(10, "slow", _slow_create)
        errors = []
        results = []
        barrier = threading.Barrier(2)

        def worker():
            conn = db.connect(self.path)
            try:
                barrier.wait()
                results.append(migrations.migrate(conn, snapshot=False))
            except Exception as exc:  # pragma: no cover - assertion reports it
                errors.append(exc)
            finally:
                conn.close()

        with mock.patch.object(migrations, "MIGRATIONS", migrations.MIGRATIONS + (slow,)):
            threads = [
                threading.Thread(target=worker),
                threading.Thread(target=worker),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
        self.assertEqual(errors, [])
        self.assertEqual(results, [10, 10])
        count = self.conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = 10"
        ).fetchone()[0]
        self.assertEqual(count, 1)


class ReviewFixTest(unittest.TestCase):
    """Regression tests for the three blockers and N2 on PR #133."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "t.db"
        self.conn = db.connect(self.path)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_v1_checksum_covers_the_imported_base_schema(self):
        baseline = migrations.MIGRATIONS[0].checksum
        original = db.SCHEMA
        try:
            db.SCHEMA = (
                original
                + "\nCREATE TABLE IF NOT EXISTS injected_blind_spot(x INTEGER);\n"
            )
            self.assertNotEqual(migrations.MIGRATIONS[0].checksum, baseline)
        finally:
            db.SCHEMA = original

    def test_base_schema_edit_after_migrating_is_drift(self):
        original = db.SCHEMA
        try:
            db.SCHEMA = (
                original
                + "\nCREATE TABLE IF NOT EXISTS injected_blind_spot(x INTEGER);\n"
            )
            migrations.migrate(self.conn, snapshot=False)
        finally:
            db.SCHEMA = original
        kinds = [item["kind"] for item in migrations.status(self.conn)["drift"]]
        self.assertIn("checksum", kinds)

    def test_no_version_nine_before_its_consumer_exists(self):
        self.assertEqual(migrations.LATEST_VERSION, 8)
        self.assertNotIn(9, [item.version for item in migrations.MIGRATIONS])
        migrations.migrate(self.conn, snapshot=False)
        row = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE name = 'webhook_subscriptions'"
        ).fetchone()
        self.assertIsNone(row)

    def test_apply_reports_only_the_versions_it_wrote(self):
        stale = migrations.plan(self.conn)
        other = db.connect(self.path)
        try:
            migrations.migrate(other, snapshot=False)
        finally:
            other.close()
        result = migrations.apply(self.conn, stale, snapshot=False)
        self.assertEqual(result.applied, ())
        self.assertEqual(result.version, migrations.LATEST_VERSION)

    def test_snapshot_is_private_before_backup_even_if_chmod_fails(self):
        migrations.migrate(self.conn, target=4, snapshot=False)
        snapdir = Path(self.tmp.name) / "snaps"
        snap_plan = migrations.plan(self.conn, 8)
        with mock.patch("daythread.migrations.os.chmod", side_effect=OSError("nope")):
            with self.assertWarns(RuntimeWarning):
                path = migrations._snapshot(self.conn, snap_plan, snapdir)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


class MigrationCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "daythread.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_status_on_missing_database_does_not_create_it(self):
        code, out, _ = run_cli(["--home", str(self.home), "db", "status", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["current"], 0)
        self.assertEqual(len(payload["pending"]), migrations.LATEST_VERSION)
        self.assertFalse(self.db_path.exists())

    def test_global_json_flag_is_not_shadowed_by_the_subparser_default(self):
        code, out, _ = run_cli(["--home", str(self.home), "--json", "db", "status"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["current"], 0)
        code, out, _ = run_cli(["--home", str(self.home), "--json", "db", "migrate"])
        self.assertEqual(code, 0)
        versions = [row["version"] for row in json.loads(out)["applied"]]
        self.assertEqual(versions, list(range(1, migrations.LATEST_VERSION + 1)))

    def test_dry_run_does_not_create_or_migrate(self):
        code, out, _ = run_cli(
            ["--home", str(self.home), "db", "migrate", "--dry-run", "--json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["pending"][0]["version"], 1)
        self.assertFalse(self.db_path.exists())

    def test_migrate_then_status_and_verify(self):
        code, out, _ = run_cli(["--home", str(self.home), "db", "migrate"])
        self.assertEqual(code, 0)
        self.assertIn("migrated v0 -> v8", out)
        code, out, _ = run_cli(["--home", str(self.home), "db", "status"])
        self.assertEqual(code, 0)
        self.assertIn("v8 (latest)", out)
        code, out, _ = run_cli(["--home", str(self.home), "db", "verify"])
        self.assertEqual(code, 0)
        self.assertIn("verdict:     ok", out)

    def test_verify_fails_on_tampered_checksum(self):
        run_cli(["--home", str(self.home), "db", "migrate"])
        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            "UPDATE schema_migrations SET checksum = ? WHERE version = 3", ("0" * 64,)
        )
        conn.commit()
        conn.close()
        code, _, err = run_cli(["--home", str(self.home), "db", "verify", "--json"])
        self.assertEqual(code, 1)
        self.assertIn("changed after it was applied", err)

    def test_accept_drift_repairs_checksums(self):
        run_cli(["--home", str(self.home), "db", "migrate"])
        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            "UPDATE schema_migrations SET checksum = ? WHERE version = 3", ("0" * 64,)
        )
        conn.commit()
        conn.close()
        code, _, _ = run_cli(
            ["--home", str(self.home), "db", "migrate", "--accept-drift"]
        )
        self.assertEqual(code, 0)
        code, _, err = run_cli(["--home", str(self.home), "db", "verify"])
        self.assertEqual(code, 0, err)
    def test_concurrent_migrate_json_reports_only_applied_versions(self):
        real_plan = migrations.plan
        real_migrate = migrations.migrate
        state = {"busy": False}

        def plan_then_lose(conn, target=None, **kwargs):
            stale = real_plan(conn, target, **kwargs)
            if not state["busy"] and stale.pending:
                state["busy"] = True
                try:
                    other = db.connect(self.db_path)
                    try:
                        real_migrate(other, snapshot=False)
                    finally:
                        other.close()
                finally:
                    state["busy"] = False
            return stale

        with mock.patch.object(migrations, "plan", side_effect=plan_then_lose):
            code, out, _ = run_cli(["--home", str(self.home), "db", "migrate", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["pending_applied"], [])
        self.assertEqual(payload["to"], migrations.LATEST_VERSION)

    def test_concurrent_migrate_human_line_reports_only_applied_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            db_path = home / "daythread.db"
            real_plan = migrations.plan
            real_migrate = migrations.migrate
            state = {"busy": False}

            def plan_then_lose(conn, target=None, **kwargs):
                stale = real_plan(conn, target, **kwargs)
                if not state["busy"] and stale.pending:
                    state["busy"] = True
                    try:
                        other = db.connect(db_path)
                        try:
                            real_migrate(other, snapshot=False)
                        finally:
                            other.close()
                    finally:
                        state["busy"] = False
                return stale

            with mock.patch.object(migrations, "plan", side_effect=plan_then_lose):
                code, out, _ = run_cli(["--home", str(home), "db", "migrate"])
        self.assertEqual(code, 0)
        self.assertIn("migrated v0 -> v8 (0 steps", out)
        self.assertNotIn("8 steps", out)



if __name__ == "__main__":
    unittest.main()

import io
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from unittest import mock

from daythread import db, migrations
from daythread.cli import main
from daythread.errors import MigrationDriftError, MigrationError


class MigrationSourceHygieneTest(unittest.TestCase):
    def test_every_migration_function_is_defined_once(self):
        import ast

        source = Path(migrations.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        names = [node.name for node in tree.body if isinstance(node, ast.FunctionDef)]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        self.assertEqual(duplicates, [])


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
        # v22 adds the evidence graph (``evidence``/``fact_evidence``); v23 adds
        # the entity graph (``entities``/``entity_aliases``/``entity_merges``);
        # v25 adds the delta sync op log; v26 marks estimated ledger rows;
        # v27 records which replay sources a run could not inject; v28 redacts
        # replay recordings; v29 adds the entity merge move log and split records;
        # v30 adds the approval records; v31 adds the operational controls; v32
        # adds the saga compensation state and index; v33 adds the per-entity
        # taint sources; v34 adds the local embedding store; v35 adds the webhook
        # dead-letter queue and renewal state; v36 adds the per-second control
        # counters; v37 adds the connector quotas and usage windows; v38 adds
        # the approval scope and session binding; v39 adds notification retry
        # state; v40 adds the model cache sensitivity partition; v41 adds the
        # local event log; v42 adds the OAuth token version and last refresh
        # columns; v43 adds the durable wait columns and the human_tasks table;
        # v44 adds the devices table (key material and trust store); v45 adds the
        # extraction candidate review queue; v46 adds device_pairings, v47 adds
        # the guardrail findings store, v48 adds bitemporal recorded_at
        # columns and indexes, v49 adds the encrypted blob sync tables, v50
        # adds the sensitivity key ring and unlock audit tables, v51 adds
        # the connector publisher trust registry and bundle signatures, v52
        # adds the MCP server pin columns and schema history table, and v53
        # adds the bounded MCP client session table.
        self.assertEqual(migrations.LATEST_VERSION, 62)
        self.assertEqual(len(set(versions)), len(versions))
        self.assertTrue(all(earlier < later for earlier, later in zip(versions, versions[1:])))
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
        bad = migrations.Migration(migrations.LATEST_VERSION + 1, "explode", _explode)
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
                "SELECT 1 FROM schema_migrations WHERE version = ?",
                (migrations.LATEST_VERSION + 1,),
            ).fetchone()
        )

    def test_destructive_batch_snapshots_first(self):
        migrations.migrate(self.conn, target=4)
        bad = migrations.Migration(
            migrations.LATEST_VERSION + 1,
            "drop cache",
            migrations._migrate_v5,
            destructive=True,
        )
        with mock.patch.object(migrations, "MIGRATIONS", migrations.MIGRATIONS + (bad,)):
            migrations.migrate(self.conn)
        pattern = "pre-migrate-v4-to-v{}-*.db".format(migrations.LATEST_VERSION + 1)
        backups = list((self.home / "backups").glob(pattern))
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
        slow = migrations.Migration(migrations.LATEST_VERSION + 1, "slow", _slow_create)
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
        expected = migrations.LATEST_VERSION + 1
        self.assertEqual(results, [expected, expected])
        count = self.conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = ?",
            (expected,),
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

    def test_version_nine_ships_with_its_consumer(self):
        # v9 was dropped while #129 was closed and nothing read the table; the
        # version is born in the commit that adds a consumer (see c1bf684).
        # `>=` is deliberate: later migrations must not force an edit here.
        self.assertGreaterEqual(migrations.LATEST_VERSION, 9)
        self.assertIn(9, [item.version for item in migrations.MIGRATIONS])
        migrations.migrate(self.conn, snapshot=False)
        row = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE name = 'webhook_subscriptions'"
        ).fetchone()
        self.assertIsNotNone(row)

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


class MigrationLockTest(unittest.TestCase):
    """A write lock that outlives ``busy_timeout`` is a domain error, not SQLite's."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "locked.db"
        self.conn = db.connect(self.path)
        migrations.migrate(self.conn, target=1, snapshot=False)
        self.holder = sqlite3.connect(str(self.path), timeout=0.1)

    def tearDown(self):
        self.holder.close()
        self.conn.close()
        self.tmp.cleanup()

    def test_locked_begin_immediate_becomes_migration_error(self):
        self.holder.execute("BEGIN IMMEDIATE")
        self.holder.execute("INSERT INTO meta(key, value) VALUES('held', '1')")
        self.conn.execute("PRAGMA busy_timeout = 100")
        with self.assertRaises(MigrationError) as raised:
            migrations.migrate(self.conn, snapshot=False)
        message = str(raised.exception)
        self.assertIn("locked", message)
        self.assertIsInstance(raised.exception.__cause__, sqlite3.OperationalError)

        self.holder.rollback()
        self.conn.execute("PRAGMA busy_timeout = 5000")
        self.assertEqual(
            migrations.migrate(self.conn, snapshot=False),
            migrations.LATEST_VERSION,
        )


class BackfillResumeTest(unittest.TestCase):
    """#119: a data backfill commits per unit and resumes from its marker."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.path = self.home / "db.sqlite"
        self.conn = db.connect(self.path)
        self.conn.execute("CREATE TABLE IF NOT EXISTS backfill_rows(n INTEGER PRIMARY KEY)")
        self.conn.commit()
        # Derive the fixture's version from the registry: a literal collides with
        # whatever migration main added last, and the duplicate makes every
        # assertion below fail on the setup error instead of on the behaviour.
        self.version = max(item.version for item in migrations.MIGRATIONS) + 1

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _migration(self, total=25, fail_at=None):
        def apply(conn):
            def unit(index):
                if fail_at is not None and index == fail_at:
                    raise RuntimeError("injected failure at {}".format(index))
                conn.execute(
                    "INSERT OR IGNORE INTO backfill_rows(n) VALUES(?)", (index,)
                )
            migrations.backfill(conn, self.version, "test backfill", total, unit)
        return migrations.Migration(
            self.version, "test backfill", apply, kind="backfill"
        )

    def _migrate(self, **kwargs):
        registry = migrations.MIGRATIONS + (self._migration(**kwargs),)
        with mock.patch.object(migrations, "MIGRATIONS", registry):
            return migrations.migrate(self.conn, snapshot=False)

    def _rows(self):
        return self.conn.execute("SELECT COUNT(*) FROM backfill_rows").fetchone()[0]

    def test_a_kill_resumes_from_the_marker_and_a_second_run_is_a_no_op(self):
        with self.assertRaises(MigrationError) as caught:
            self._migrate(fail_at=12)
        message = str(caught.exception)
        self.assertIn("v{}".format(self.version), message)
        self.assertIn("test backfill", message)
        self.assertIn("marker 12", message)
        self.assertEqual(
            migrations.current_version(self.conn), migrations.LATEST_VERSION
        )
        self.assertEqual(self._rows(), 12)
        interrupted = migrations.status(self.conn)["interrupted"]
        self.assertEqual(
            [(item["version"], item["position"], item["total"]) for item in interrupted],
            [(self.version, 12, 25)],
        )
        self.assertEqual(self._migrate(), self.version)
        self.assertEqual(self._rows(), 25)
        self.assertEqual(migrations.status(self.conn)["interrupted"], [])
        self.assertEqual(self._migrate(), self.version)
        self.assertEqual(self._rows(), 25)

    def test_the_cli_resumes_an_interrupted_backfill_and_reruns_as_a_no_op(self):
        with self.assertRaises(MigrationError):
            self._migrate(fail_at=7)
        registry = migrations.MIGRATIONS + (self._migration(),)
        with mock.patch.object(migrations, "MIGRATIONS", registry):
            code, _, err = run_cli(
                ["--home", str(self.home), "--db", str(self.path), "db", "migrate"]
            )
            self.assertEqual(code, 0, err)
            code, _, err = run_cli(
                ["--home", str(self.home), "--db", str(self.path), "db", "migrate"]
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(self._rows(), 25)
        self.assertEqual(migrations.current_version(self.conn), self.version)
        self.assertEqual(migrations.status(self.conn)["interrupted"], [])

    def test_registry_refuses_an_unknown_kind_and_a_destructive_backfill(self):
        def noop(conn):
            return None
        # Free versions, not a literal: a version the registry already carries
        # raises the duplicate-version error first, so the test would pass
        # without ever reaching the kind and destructiveness rules.
        unknown = self.version
        destructive = self.version + 1
        with self.assertRaises(MigrationError) as caught:
            migrations._registry(migrations.MIGRATIONS + (
                migrations.Migration(unknown, "x", noop, kind="nope"),
            ))
        self.assertIn("unknown kind", str(caught.exception))
        with self.assertRaises(MigrationError) as caught:
            migrations._registry(migrations.MIGRATIONS + (
                migrations.Migration(
                    destructive, "x", noop, kind="backfill", destructive=True
                ),
            ))
        self.assertIn("cannot be destructive", str(caught.exception))

    def test_status_renders_an_interrupted_marker(self):
        with self.assertRaises(MigrationError):
            self._migrate(fail_at=3)
        code, out, _ = run_cli(
            ["--home", str(self.home), "--db", str(self.path), "db", "status"]
        )
        self.assertEqual(code, 0)
        self.assertIn(
            "interrupted: v{} (test backfill) at marker 3/25".format(self.version), out
        )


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
        self.assertIn("migrated v0 -> v{}".format(migrations.LATEST_VERSION), out)
        code, out, _ = run_cli(["--home", str(self.home), "db", "status"])
        self.assertEqual(code, 0)
        self.assertIn("v{} (latest)".format(migrations.LATEST_VERSION), out)
        code, out, _ = run_cli(["--home", str(self.home), "db", "verify"])
        self.assertEqual(code, 0)
        self.assertIn("verdict:     ok", out)

    def test_bounded_target_refuses_without_a_snapshot_and_writes_nothing(self):
        code, _, _ = run_cli(
            ["--home", str(self.home), "db", "migrate", "--target", "1",
             "--no-snapshot"]
        )
        self.assertEqual(code, 0)
        code, _, err = run_cli(
            ["--home", str(self.home), "db", "migrate", "--target", "2"]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("v2", err)
        self.assertIn("snapshot", err)
        code, out, _ = run_cli(["--home", str(self.home), "db", "status", "--json"])
        self.assertEqual(json.loads(out)["current"], 1)
        code, _, _ = run_cli(
            ["--home", str(self.home), "db", "migrate", "--target", "2",
             "--no-snapshot"]
        )
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", str(self.home), "db", "status", "--json"])
        self.assertEqual(json.loads(out)["current"], 2)

    def test_bounded_target_with_a_destructive_step_snapshots_and_proceeds(self):
        code, _, _ = run_cli(
            ["--home", str(self.home), "db", "migrate", "--target", "4",
             "--no-snapshot"]
        )
        self.assertEqual(code, 0)
        code, _, err = run_cli(
            ["--home", str(self.home), "db", "migrate", "--target", "5"]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(list(
            (self.home / "backups").glob("pre-migrate-v4-to-v5-*.db")
        ))

    def test_verify_fails_on_tampered_checksum(self):
        run_cli(["--home", str(self.home), "db", "migrate"])
        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            "UPDATE schema_migrations SET checksum = ? WHERE version = 3", ("0" * 64,)
        )
        conn.commit()
        conn.close()
        code, _, err = run_cli(["--home", str(self.home), "db", "verify", "--json"])
        self.assertEqual(code, 4)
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
        self.assertIn("migrated v0 -> v{} (0 steps".format(migrations.LATEST_VERSION), out)
        self.assertNotIn("8 steps", out)



class _FrozenDatetime(datetime):
    """Freeze the snapshot timestamp so a test can plant a file at its name."""

    @classmethod
    def now(cls, tz=None):
        return cls(2026, 1, 2, 3, 4, 5, tzinfo=tz)


class SchemaDriftShapeTest(unittest.TestCase):
    """#206: accepting v1 drift must not hide a SCHEMA table never created."""

    INJECTED = "newer_release_table"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "daythread.db"
        code, _, err = run_cli(["--home", str(self.home), "db", "migrate"])
        self.assertEqual(code, 0, err)

    def tearDown(self):
        self.tmp.cleanup()

    def _drifted_schema(self, declaration=None):
        # v1's checksum reads db.SCHEMA at call time, so editing the module
        # attribute is exactly the "engineer injects a table into SCHEMA" shape
        # the issue measured: drift on v1, table never created. The declaration
        # is a parameter because comment placement and quoting must not change
        # which tables the guard sees.
        if declaration is None:
            declaration = "CREATE TABLE IF NOT EXISTS {} (id TEXT PRIMARY KEY);".format(
                self.INJECTED
            )
        return mock.patch.object(db, "SCHEMA", db.SCHEMA + "\n" + declaration + "\n")

    def _tables(self):
        conn = sqlite3.connect(str(self.db_path))
        try:
            return {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        finally:
            conn.close()

    def _v1_checksum(self):
        conn = sqlite3.connect(str(self.db_path))
        try:
            row = conn.execute(
                "SELECT checksum FROM schema_migrations WHERE version = 1"
            ).fetchone()
            return row[0] if row else None
        finally:
            conn.close()

    def test_verify_reports_v1_drift_after_schema_is_edited(self):
        with self._drifted_schema():
            code, _, err = run_cli(["--home", str(self.home), "db", "verify"])
        self.assertEqual(code, 4)
        self.assertIn("migration v1", err)
        self.assertNotIn(self.INJECTED, self._tables())

    def test_accept_drift_refuses_and_names_missing_schema_table(self):
        before = self._v1_checksum()
        with self._drifted_schema():
            code, _, err = run_cli(
                ["--home", str(self.home), "db", "migrate", "--accept-drift"]
            )
        self.assertEqual(code, 4, err)
        self.assertIn(self.INJECTED, err)
        self.assertIn("refusing to accept drift", err)
        # The alarm was not cleared and the table was not conjured.
        self.assertNotIn(self.INJECTED, self._tables())
        self.assertEqual(self._v1_checksum(), before)
        with self._drifted_schema():
            code, _, _ = run_cli(["--home", str(self.home), "db", "verify"])
        self.assertEqual(code, 4)

    def _assert_refuses(self, declaration, table):
        before = self._v1_checksum()
        with self._drifted_schema(declaration):
            code, _, err = run_cli(
                ["--home", str(self.home), "db", "migrate", "--accept-drift"]
            )
        self.assertEqual(code, 4, err)
        self.assertIn(table, err)
        self.assertIn("refusing to accept drift", err)
        self.assertNotIn(table, self._tables())
        self.assertEqual(self._v1_checksum(), before)
        with self._drifted_schema(declaration):
            code, _, _ = run_cli(["--home", str(self.home), "db", "verify"])
        self.assertEqual(code, 4)

    def test_accept_drift_refuses_declaration_behind_a_line_comment(self):
        # A "--" comment stays in the same split_statements() chunk as the
        # statement after it, so a parser anchored at the chunk start loses the
        # declaration. Deriving the set from SQLite must not care.
        self._assert_refuses(
            "-- added next release\n"
            "CREATE TABLE IF NOT EXISTS commented_table (id TEXT PRIMARY KEY);",
            "commented_table",
        )

    def test_accept_drift_refuses_declaration_behind_a_block_comment(self):
        self._assert_refuses(
            "/* added next release */\n"
            "CREATE TABLE IF NOT EXISTS block_commented_table (id TEXT PRIMARY KEY);",
            "block_commented_table",
        )

    def test_accept_drift_refuses_quoted_table_name_with_a_space(self):
        self._assert_refuses(
            'CREATE TABLE IF NOT EXISTS "odd table" (id TEXT PRIMARY KEY);',
            "odd table",
        )

    def test_accept_drift_refuses_schema_qualified_table_name(self):
        self._assert_refuses(
            "CREATE TABLE IF NOT EXISTS main.qualified_table (id TEXT PRIMARY KEY);",
            "qualified_table",
        )

    def test_accept_drift_still_rebaselines_when_schema_is_present(self):
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                "CREATE TABLE {} (id TEXT PRIMARY KEY)".format(self.INJECTED)
            )
            conn.commit()
        finally:
            conn.close()
        before = self._v1_checksum()
        with self._drifted_schema():
            code, _, err = run_cli(
                ["--home", str(self.home), "db", "migrate", "--accept-drift"]
            )
        self.assertEqual(code, 0, err)
        self.assertNotEqual(self._v1_checksum(), before)
        with self._drifted_schema():
            code, _, err = run_cli(["--home", str(self.home), "db", "verify"])
        self.assertEqual(code, 0, err)


class SnapshotFileHardeningTest(unittest.TestCase):
    """#203: the pre-migration copy must never reuse an existing path."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "daythread.db"
        self.conn = db.connect(self.db_path)
        migrations.migrate(self.conn, target=4, snapshot=False)
        self.snapdir = self.home / "snaps"
        self.snap_plan = migrations.plan(self.conn, migrations.LATEST_VERSION)
        self.name = "pre-migrate-v{}-to-v{}-20260102T030405Z-{}.db".format(
            self.snap_plan.current, self.snap_plan.target, os.getpid()
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _snapshot(self):
        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            return migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

    def test_a_planted_file_at_the_snapshot_name_is_never_copied_into(self):
        self.snapdir.mkdir(parents=True, exist_ok=True)
        planted = self.snapdir / self.name
        planted_conn = sqlite3.connect(str(planted))
        try:
            planted_conn.execute("CREATE TABLE marker(x INTEGER)")
            planted_conn.commit()
        finally:
            planted_conn.close()
        os.chmod(str(planted), 0o644)

        path = self._snapshot()

        self.assertNotEqual(Path(path), planted)
        # The original file keeps its bytes and its mode: it was neither
        # truncated, replaced, nor used as the copy destination.
        self.assertEqual(planted.stat().st_mode & 0o777, 0o644)
        check = sqlite3.connect(str(planted))
        try:
            names = {
                row[0]
                for row in check.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        finally:
            check.close()
        self.assertEqual(names, {"marker"})
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_a_symlink_at_the_snapshot_name_is_refused(self):
        self.snapdir.mkdir(parents=True, exist_ok=True)
        target = self.home / "elsewhere.bin"
        target.write_bytes(b"not a database and never a snapshot")
        link = self.snapdir / self.name
        os.symlink(str(target), str(link))

        with self.assertRaises(MigrationError):
            self._snapshot()

        self.assertEqual(target.read_bytes(), b"not a database and never a snapshot")
        self.assertTrue(link.is_symlink())

    def test_a_connect_failure_leaves_no_snapshot_file(self):
        self.snapdir.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with mock.patch.object(
                migrations.sqlite3,
                "connect",
                side_effect=sqlite3.OperationalError("cannot open"),
            ):
                with self.assertRaises(MigrationError):
                    migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

        self.assertEqual(list(self.snapdir.glob("*.db")), [])

    def test_a_mode_relaxed_after_the_copy_removes_the_snapshot(self):
        real_chmod = os.chmod
        self.snapdir.mkdir(parents=True, exist_ok=True)
        # Stand in for anything that widens the mode between creation and the
        # verification: the file must not survive as a readable snapshot.
        with mock.patch.object(
            migrations.os,
            "chmod",
            side_effect=lambda p, mode: real_chmod(str(p), 0o644),
        ):
            with self.assertRaises(MigrationError):
                self._snapshot()

        self.assertEqual(list(self.snapdir.glob("*.db")), [])

    def test_a_failed_backup_leaves_no_partial_snapshot(self):
        class _BrokenSource:
            # sqlite3.Connection is immutable, so the failure is injected on
            # the source object instead of on the method.

            def __init__(self, path):
                self.db_path = path

            def execute(self, *args, **kwargs):
                return self

            def fetchone(self):
                return (0, "main", str(self.db_path))

            def backup(self, destination):
                raise RuntimeError("boom")

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with self.assertRaises(RuntimeError):
                migrations._snapshot(_BrokenSource(self.db_path), self.snap_plan, self.snapdir)

        self.assertEqual(list(self.snapdir.glob("*.db")), [])

    def test_a_name_swapped_before_the_copy_is_refused_and_the_foreign_file_kept(self):
        """#222 AC1/AC2: the path must still name the inode ``O_EXCL`` created.

        The swap is monkeypatched inside ``sqlite3.connect``: the exclusive
        create has already happened and no byte of the copy is written yet, so
        the window is exercised deterministically without a sleep or a racing
        thread. On a mismatch nothing may be written through the swapped name
        and the foreign file must be left exactly as it was.
        """
        self.snapdir.mkdir(parents=True, exist_ok=True)
        target = self.snapdir / self.name
        foreign = self.home / "foreign.db"
        foreign_conn = sqlite3.connect(str(foreign))
        try:
            foreign_conn.execute("CREATE TABLE marker(x INTEGER)")
            foreign_conn.commit()
        finally:
            foreign_conn.close()
        foreign_bytes = foreign.read_bytes()
        os.chmod(str(foreign), 0o640)
        ours = self.home / "moved-aside.db"
        real_connect = sqlite3.connect

        def swap_then_connect(*args, **kwargs):
            if target.exists() and not ours.exists():
                os.rename(str(target), str(ours))
                os.replace(str(foreign), str(target))
            return real_connect(*args, **kwargs)

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with mock.patch.object(
                migrations.sqlite3, "connect", side_effect=swap_then_connect
            ):
                with self.assertRaises(MigrationError) as caught:
                    migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

        self.assertIn(str(target), str(caught.exception))
        # (b) the foreign file keeps its bytes and its mode: it was neither
        # copied into nor chmod-ed.
        self.assertEqual(target.read_bytes(), foreign_bytes)
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        # (c) snaps/ holds only the foreign file: nothing of ours was adopted
        # into it, and our own half-made file was moved out of the directory.
        self.assertEqual([p.name for p in self.snapdir.iterdir()], [self.name])

    def test_a_create_error_other_than_a_collision_names_the_path(self):
        """#222 AC3: a non-``FileExistsError`` from ``os.open`` is not retried."""
        self.snapdir.mkdir(parents=True, exist_ok=True)
        denied = PermissionError(13, "Permission denied")

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with mock.patch.object(migrations.os, "open", side_effect=denied):
                with self.assertRaises(MigrationError) as caught:
                    migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

        self.assertEqual(
            str(caught.exception),
            "could not create the pre-migration snapshot at {}: {}".format(
                self.snapdir / self.name, denied
            ),
        )
        self.assertEqual(list(self.snapdir.iterdir()), [])

    def test_sixteen_taken_names_exhaust_the_suffix_search(self):
        """#222 AC3: sixteen attempts, and this test pins the bound.

        The bare name plus ``-1``..``-15`` are all planted. If
        ``_MAX_SNAPSHOT_ATTEMPTS`` grows, a ``-16`` file is created instead of
        the raise; if it shrinks, the message names a different count. Either
        way this test fails, which is what "pins the bound" means here.
        """
        self.snapdir.mkdir(parents=True, exist_ok=True)
        for attempt in range(16):
            if attempt:
                stale = self.snapdir / (
                    "pre-migrate-v{}-to-v{}-20260102T030405Z-{}-{}.db".format(
                        self.snap_plan.current, self.snap_plan.target, os.getpid(), attempt
                    )
                )
            else:
                stale = self.snapdir / self.name
            stale.write_bytes(b"stale")

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with self.assertRaises(MigrationError) as caught:
                migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

        self.assertEqual(
            str(caught.exception),
            "could not create the pre-migration snapshot at {}: 16 names already "
            "exist".format(self.snapdir / self.name),
        )
        # No seventeenth name was tried and no planted file was disturbed.
        self.assertEqual(len(list(self.snapdir.iterdir())), 16)

    def test_a_failing_unlink_in_discard_does_not_replace_the_original_error(self):
        """#222 AC3: ``_discard_snapshot`` swallows the unlink error silently."""
        self.snapdir.mkdir(parents=True, exist_ok=True)

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with mock.patch.object(
                migrations.sqlite3,
                "connect",
                side_effect=sqlite3.OperationalError("cannot open"),
            ):
                with mock.patch.object(
                    migrations.os, "unlink", side_effect=OSError("read-only")
                ):
                    with self.assertRaises(MigrationError) as caught:
                        migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

        self.assertIn("could not open the pre-migration snapshot", str(caught.exception))
        self.assertIsInstance(caught.exception.__cause__, sqlite3.OperationalError)
        # The swallowed unlink left our snapshot behind rather than letting a
        # second, unrelated exception replace the caller's one.
        self.assertEqual([p.name for p in self.snapdir.iterdir()], [self.name])

    def test_an_inspect_error_before_the_copy_is_mapped_and_the_file_removed(self):
        """#205 F3: a failing pre-connect ``lstat`` is not a traceback.

        ``_assert_snapshot_inode`` runs before ``sqlite3.connect``, when the
        only thing at the name is the empty file from the exclusive create. A
        raw ``OSError`` there used to escape ``_snapshot`` as a traceback and
        leave that file in ``snaps/`` looking like a usable backup.
        """
        self.snapdir.mkdir(parents=True, exist_ok=True)
        target = self.snapdir / self.name
        denied = PermissionError(13, "Permission denied")
        real_lstat = os.lstat
        seen = []

        def one_shot_lstat(path, *args, **kwargs):
            seen.append(path)
            if len(seen) == 1:
                raise denied
            return real_lstat(path, *args, **kwargs)

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with mock.patch.object(migrations.os, "lstat", side_effect=one_shot_lstat):
                with self.assertRaises(MigrationError) as caught:
                    migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

        self.assertEqual(
            str(caught.exception),
            "could not inspect the pre-migration snapshot at {}: {}".format(
                target, denied
            ),
        )
        self.assertIs(caught.exception.__cause__, denied)
        # The empty file created a moment earlier is not left behind.
        self.assertEqual(list(self.snapdir.iterdir()), [])

    def test_an_inspect_error_after_the_connect_is_mapped_and_closes_the_handle(self):
        """#205 F4: the second ``lstat`` is wrapped and its handle is closed.

        ``_assert_snapshot_inode`` runs again after ``sqlite3.connect`` has
        resolved the name, and an ``OSError`` from that call is neither a
        ``MigrationError`` nor followed by a ``destination.close()``. The raw
        error used to escape and the connection stayed open until GC.
        """
        self.snapdir.mkdir(parents=True, exist_ok=True)
        target = self.snapdir / self.name
        denied = PermissionError(13, "Permission denied")
        real_lstat = os.lstat
        real_connect = sqlite3.connect
        seen = []
        opened = []

        def failing_second_lstat(path, *args, **kwargs):
            seen.append(path)
            if len(seen) == 1:
                return real_lstat(path, *args, **kwargs)
            raise denied

        def recording_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            opened.append(conn)
            return conn

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with mock.patch.object(
                migrations.os, "lstat", side_effect=failing_second_lstat
            ):
                with mock.patch.object(
                    migrations.sqlite3, "connect", side_effect=recording_connect
                ):
                    with self.assertRaises(MigrationError) as caught:
                        migrations._snapshot(self.conn, self.snap_plan, self.snapdir)

        self.assertEqual(
            str(caught.exception),
            "could not inspect the pre-migration snapshot at {}: {}".format(
                target, denied
            ),
        )
        self.assertIs(caught.exception.__cause__, denied)
        self.assertEqual(len(opened), 1)
        # The destination opened for the copy is closed, not left to the GC.
        with self.assertRaises(sqlite3.ProgrammingError):
            opened[0].execute("SELECT 1")
        self.assertEqual(list(self.snapdir.iterdir()), [])

    def test_a_failed_backup_discards_only_the_name_still_owned(self):
        """#205 F5: the backup-failure cleanup re-proves identity before unlink.

        The copy is the longest window in ``_snapshot``, so a writer with access
        to ``snaps/`` can swap the name after the last ``_assert_snapshot_inode``
        and before the failure is unwound. Discarding by name there would
        ``unlink`` a file this process never created.
        """
        self.snapdir.mkdir(parents=True, exist_ok=True)
        target = self.snapdir / self.name
        foreign = self.home / "foreign.db"
        foreign.write_bytes(b"not ours")
        ours = self.home / "moved-aside.db"

        class _SwappingBrokenSource:
            # sqlite3.Connection is immutable, so the failure is injected on
            # the source object, the same shape as the #222 backup test.
            def __init__(self, path):
                self.db_path = path

            def execute(self, *args, **kwargs):
                return self

            def fetchone(self):
                return (0, "main", str(self.db_path))

            def backup(self, destination):
                os.rename(str(target), str(ours))
                os.replace(str(foreign), str(target))
                raise RuntimeError("boom")

        with mock.patch.object(migrations, "datetime", _FrozenDatetime):
            with self.assertRaises(RuntimeError):
                migrations._snapshot(
                    _SwappingBrokenSource(self.db_path), self.snap_plan, self.snapdir
                )

        # The foreign file keeps its bytes: the cleanup did not unlink a name
        # that had stopped being ours, and our own file was moved aside by the
        # swap rather than by this process.
        self.assertEqual(target.read_bytes(), b"not ours")
        self.assertTrue(ours.exists())
        self.assertEqual([p.name for p in self.snapdir.iterdir()], [self.name])


if __name__ == "__main__":
    unittest.main()
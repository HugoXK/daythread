"""Circuit breaker registry, classification, backoff, and runtime wiring."""

import io
import random
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import breakers, runtime
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.tools import TOOLS, ToolResult, ToolSpec


class _HttpError(Exception):
    def __init__(self, message, status=500, retry_after=None):
        super().__init__(message)
        self.status = status
        if retry_after is not None:
            self.retry_after = retry_after


def _moment(offset_seconds=0):
    return datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)


class BreakerUnitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_classification_covers_the_three_classes(self):
        self.assertEqual(breakers.classify(_HttpError("boom", 503)), breakers.RETRYABLE)
        self.assertEqual(breakers.classify(_HttpError("boom", 429)), breakers.RETRYABLE)
        self.assertEqual(breakers.classify(TimeoutError("read timed out")), breakers.RETRYABLE)
        self.assertEqual(breakers.classify(_HttpError("denied", 401)), breakers.NON_RETRYABLE)
        self.assertEqual(breakers.classify(_HttpError("bad", 422)), breakers.NON_RETRYABLE)
        self.assertEqual(
            breakers.classify(RuntimeError("invalid api key")), breakers.NON_RETRYABLE
        )
        self.assertEqual(
            breakers.classify(ConnectionResetError("connection reset by peer")),
            breakers.UNCERTAIN,
        )
        self.assertEqual(
            breakers.classify(RuntimeError("socket reset after send")), breakers.UNCERTAIN
        )
        self.assertEqual(breakers.classify(ValueError("nope")), breakers.NON_RETRYABLE)

    def test_backoff_is_full_jitter_and_capped(self):
        rng = random.Random(7)
        first = breakers.backoff_delay(1, base=0.05, cap=2.0, rng=rng)
        self.assertGreaterEqual(first, 0.0)
        self.assertLessEqual(first, 0.05)
        deep = [breakers.backoff_delay(9, base=0.05, cap=2.0, rng=rng) for _ in range(50)]
        self.assertTrue(all(0.0 <= value <= 2.0 for value in deep))
        # Full jitter: a deterministic draw of 0.5 stays strictly below the cap.
        class Half:
            def random(self):
                return 0.5
        self.assertAlmostEqual(breakers.backoff_delay(3, 0.1, 1.0, rng=Half()), 0.2)

    def test_retry_after_is_read_from_the_exception_or_headers(self):
        self.assertEqual(breakers.retry_after(_HttpError("x", 429, retry_after=7)), 7.0)

        class Headers(dict):
            pass

        exc = _HttpError("x", 429)
        exc.headers = Headers({"Retry-After": "2.5"})
        self.assertEqual(breakers.retry_after(exc), 2.5)
        self.assertIsNone(breakers.retry_after(RuntimeError("x")))

    def test_retryable_failures_open_and_persist(self):
        set_setting(self.conn, "runtime.breaker_threshold", "2")
        key = "connector.http"
        breakers.record_failure(self.conn, key, breakers.RETRYABLE)
        row = breakers.get(self.conn, key)
        self.assertEqual(row["state"], breakers.CLOSED)
        self.assertEqual(row["failures"], 1)
        state = breakers.record_failure(self.conn, key, breakers.RETRYABLE)
        self.assertEqual(state, breakers.OPEN)
        row = breakers.get(self.conn, key)
        self.assertIsNotNone(row["opened_at"])
        self.assertIsNotNone(row["next_probe_at"])
        # Durable: a fresh connection still sees the open breaker.
        reopened = connect(self.home / "db.sqlite")
        try:
            self.assertEqual(breakers.get(reopened, key)["state"], breakers.OPEN)
        finally:
            reopened.close()
        with self.assertRaises(breakers.BreakerOpenError):
            breakers.allow(self.conn, key)

    def test_auth_failure_never_opens_the_breaker(self):
        set_setting(self.conn, "runtime.breaker_threshold", "1")
        key = "tool.auth"
        for _ in range(5):
            state = breakers.record_failure(self.conn, key, breakers.NON_RETRYABLE)
        self.assertEqual(state, breakers.CLOSED)
        self.assertEqual(breakers.allow(self.conn, key), breakers.CLOSED)
        actions = [entry["action"] for entry in breakers.obs.audit_history(self.conn)]
        self.assertNotIn("breaker.opened", actions)

    def test_half_open_probe_is_single_flight_and_closes_on_success(self):
        set_setting(self.conn, "runtime.breaker_threshold", "1")
        set_setting(self.conn, "runtime.breaker_cooldown_seconds", "10")
        set_setting(self.conn, "runtime.breaker_max_cooldown_seconds", "600")
        key = "tool.probe"
        breakers.record_failure(self.conn, key, breakers.RETRYABLE)
        with self.assertRaises(breakers.BreakerOpenError):
            breakers.allow(self.conn, key, now=_moment(1))
        self.assertEqual(
            breakers.allow(self.conn, key, now=_moment(11)), breakers.HALF_OPEN
        )
        # The probe is in flight: a second caller fails fast.
        with self.assertRaises(breakers.BreakerOpenError):
            breakers.allow(self.conn, key, now=_moment(11))
        breakers.record_success(self.conn, key)
        row = breakers.get(self.conn, key)
        self.assertEqual(row["state"], breakers.CLOSED)
        self.assertEqual(row["failures"], 0)
        self.assertIsNone(row["opened_at"])
        self.assertIsNone(row["next_probe_at"])

    def test_failed_probe_reopens_with_a_longer_cooldown(self):
        set_setting(self.conn, "runtime.breaker_threshold", "1")
        set_setting(self.conn, "runtime.breaker_cooldown_seconds", "10")
        set_setting(self.conn, "runtime.breaker_max_cooldown_seconds", "600")
        key = "tool.probe2"
        breakers.record_failure(self.conn, key, breakers.RETRYABLE)
        first = breakers.get(self.conn, key)
        breakers.allow(self.conn, key, now=_moment(11))
        breakers.record_failure(self.conn, key, breakers.RETRYABLE, now=_moment(11))
        second = breakers.get(self.conn, key)
        self.assertEqual(second["state"], breakers.OPEN)
        first_window = (
            datetime.fromisoformat(first["next_probe_at"])
            - datetime.fromisoformat(first["opened_at"])
        ).total_seconds()
        second_window = (
            datetime.fromisoformat(second["next_probe_at"])
            - datetime.fromisoformat(second["opened_at"])
        ).total_seconds()
        self.assertGreater(second_window, first_window)

    def test_retry_after_extends_the_cooldown_but_not_past_the_cap(self):
        set_setting(self.conn, "runtime.breaker_threshold", "1")
        set_setting(self.conn, "runtime.breaker_cooldown_seconds", "5")
        set_setting(self.conn, "runtime.breaker_max_cooldown_seconds", "60")
        key = "tool.rate"
        breakers.record_failure(self.conn, key, breakers.RETRYABLE, retry_after_seconds=30)
        row = breakers.get(self.conn, key)
        window = (
            datetime.fromisoformat(row["next_probe_at"])
            - datetime.fromisoformat(row["opened_at"])
        ).total_seconds()
        self.assertAlmostEqual(window, 30.0, delta=1.0)
        breakers.record_failure(self.conn, key, breakers.RETRYABLE, retry_after_seconds=9999)
        row = breakers.get(self.conn, key)
        window = (
            datetime.fromisoformat(row["next_probe_at"])
            - datetime.fromisoformat(row["opened_at"])
        ).total_seconds()
        self.assertAlmostEqual(window, 60.0, delta=1.0)

    def test_reset_is_explicit_and_audited(self):
        set_setting(self.conn, "runtime.breaker_threshold", "1")
        breakers.record_failure(self.conn, "tool.reset", breakers.RETRYABLE)
        self.assertFalse(breakers.reset(self.conn, "tool.unknown"))
        self.assertTrue(breakers.reset(self.conn, "tool.reset"))
        self.assertEqual(breakers.get(self.conn, "tool.reset")["state"], breakers.CLOSED)
        actions = [entry["action"] for entry in breakers.obs.audit_history(self.conn)]
        self.assertIn("breaker.reset", actions)

    def test_key_for_uses_provider_and_action(self):
        self.assertEqual(breakers.key_for("connector.call", {}), "connector.call")
        self.assertEqual(
            breakers.key_for(
                "connector.call", {"provider": "google", "action": "calendar.list"}
            ),
            "google.calendar.list",
        )

    def test_admission_cost_stays_under_a_millisecond(self):
        samples = []
        for _ in range(1000):
            started = time.perf_counter()
            breakers.allow(self.conn, "tool.hot")
            samples.append(time.perf_counter() - started)
        samples.sort()
        p95 = samples[int(len(samples) * 0.95) - 1]
        self.assertLess(p95, 0.001, "breaker admission p95 {:.6f}s".format(p95))


class BreakerMigrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "db.sqlite"

    def tearDown(self):
        self.tmp.cleanup()

    def test_fresh_install_reaches_v10_with_the_table(self):
        from daythread import migrations

        conn = connect(self.path)
        try:
            init_db(conn)
            self.assertEqual(migrations.current_version(conn), migrations.LATEST_VERSION)
            self.assertEqual(migrations.LATEST_VERSION, 10)
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='circuit_breakers'"
            ).fetchone()
            self.assertIsNotNone(row)
        finally:
            conn.close()

    def test_upgrade_from_v9_keeps_existing_data_and_adds_the_table(self):
        from daythread import migrations

        conn = connect(self.path)
        try:
            migrations.migrate(conn, target=9, snapshot=False)
            conn.execute(
                "INSERT INTO facts(id, subject_type, subject_id, predicate, object, "
                "confidence, provenance, created_by, updated_at) "
                "VALUES('f1', 'person', 'p1', 'likes', 'tea', 1.0, 'test', "
                "'test', '2026-12-02T00:00:00Z')"
            )
            conn.commit()
            self.assertIsNone(
                conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name='circuit_breakers'"
                ).fetchone()
            )
            version = migrations.migrate(conn, snapshot=False)
            self.assertEqual(version, 10)
            self.assertIsNotNone(
                conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name='circuit_breakers'"
                ).fetchone()
            )
            fact = conn.execute("SELECT object FROM facts WHERE id = 'f1'").fetchone()
            self.assertEqual(fact["object"], "tea")
        finally:
            conn.close()


class BreakerRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self._tools = dict(TOOLS)

    def tearDown(self):
        TOOLS.clear()
        TOOLS.update(self._tools)
        self.conn.close()
        self.tmp.cleanup()

    def _register(self, name, handler, idempotent=True):
        TOOLS[name] = ToolSpec(name, "write", "test tool", handler, "test", idempotent=idempotent)

    def test_retryable_errors_retry_then_close_the_breaker(self):
        calls = {"n": 0}

        def flaky(ctx, args):
            calls["n"] += 1
            if calls["n"] < 3:
                raise _HttpError("upstream 503", 503)
            return ToolResult("ok")

        self._register("test.retry", flaky)
        set_setting(self.conn, "budget.max_retries", "2")
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.retry", "args": {}, "max_attempts": 3}],
        )
        self.assertEqual(run["state"], "completed")
        self.assertEqual(calls["n"], 3)
        row = breakers.get(self.conn, "test.retry")
        self.assertEqual(row["state"], breakers.CLOSED)
        failed = [step for step in run["steps"] if step["kind"] in ("execution_failed", "step.failed")]
        self.assertEqual(len(failed), 2)
        self.assertTrue(
            all(step["payload"]["error_class"] == breakers.RETRYABLE for step in failed)
        )

    def test_uncertain_non_idempotent_never_retries(self):
        calls = {"n": 0}

        def uncertain(ctx, args):
            calls["n"] += 1
            raise ConnectionResetError("connection reset after send")

        self._register("test.uncertain", uncertain, idempotent=False)
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.uncertain", "args": {}, "max_attempts": 3}],
        )
        self.assertEqual(run["state"], "failed")
        self.assertEqual(calls["n"], 1)
        failed = [step for step in run["steps"] if step["kind"] in ("execution_failed", "step.failed")]
        self.assertEqual(failed[0]["payload"]["error_class"], breakers.UNCERTAIN)
        self.assertEqual(breakers.get(self.conn, "test.uncertain")["state"], breakers.CLOSED)

    def test_auth_errors_surface_immediately(self):
        calls = {"n": 0}

        def denied(ctx, args):
            calls["n"] += 1
            raise _HttpError("unauthorized", 401)

        self._register("test.auth", denied)
        run = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.auth", "args": {}, "max_attempts": 3}],
        )
        self.assertEqual(run["state"], "failed")
        self.assertEqual(calls["n"], 1)
        self.assertIn("unauthorized", run["error"])
        self.assertEqual(breakers.get(self.conn, "test.auth")["state"], breakers.CLOSED)

    def test_open_breaker_refuses_without_calling_the_tool(self):
        set_setting(self.conn, "runtime.breaker_threshold", "1")
        set_setting(self.conn, "runtime.breaker_cooldown_seconds", "600")
        calls = {"n": 0}

        def always_down(ctx, args):
            calls["n"] += 1
            raise _HttpError("upstream 503", 503)

        self._register("test.down", always_down)
        first = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.down", "args": {}, "max_attempts": 1}],
        )
        self.assertEqual(first["state"], "failed")
        self.assertEqual(calls["n"], 1)
        self.assertEqual(breakers.get(self.conn, "test.down")["state"], breakers.OPEN)
        second = runtime.propose_plan(
            self.conn,
            self.home,
            [{"id": "s1", "tool": "test.down", "args": {}, "max_attempts": 3}],
        )
        self.assertEqual(second["state"], "failed")
        self.assertIn("circuit breaker open", second["error"])
        self.assertEqual(calls["n"], 1)


class BreakerCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--home", str(self.home)] + argv)
        return code, out.getvalue(), err.getvalue()

    def test_list_shows_persisted_state_and_reset_closes_it(self):
        conn = connect(self.home / "daythread.db")
        try:
            init_db(conn)
            set_setting(conn, "runtime.breaker_threshold", "1")
            breakers.record_failure(conn, "tool.cli", breakers.RETRYABLE)
        finally:
            conn.close()

        code, out, _ = self._run(["breaker", "list"])
        self.assertEqual(code, 0)
        self.assertIn("tool.cli", out)
        self.assertIn("open", out)

        code, out, _ = self._run(["breaker", "reset", "tool.cli"])
        self.assertEqual(code, 0)
        self.assertIn("closed", out)

        code, out, _ = self._run(["breaker", "list", "--json"])
        self.assertEqual(code, 0)
        self.assertIn('"state": "closed"', out)

        code, _, err = self._run(["breaker", "reset", "tool.missing"])
        self.assertEqual(code, 1)
        self.assertIn("no breaker recorded", err)


if __name__ == "__main__":
    unittest.main()

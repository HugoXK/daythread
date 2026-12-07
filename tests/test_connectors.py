import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

from daythread import connector_governor as governor
from daythread import connectors, maintenance, obs
from daythread.cli import main as cli_main
from daythread.db import connect, init_db
from daythread.errors import EgressDenied, ProviderError, ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class ConnectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_list_and_connect(self):
        items = connectors.list_connectors(self.conn)
        ids = {item["id"] for item in items}
        self.assertTrue(
            {
                "mock.gcal",
                "mock.gmail",
                "google.calendar",
                "google.gmail",
                "microsoft.calendar",
                "microsoft.mail",
            }
            <= ids
        )
        self.assertTrue(all(item["status"] == "available" for item in items))
        connected = connectors.connect(self.conn, "mock.gmail")
        self.assertEqual(connected["status"], "connected")

    def test_sync_is_idempotent(self):
        connectors.connect(self.conn, "mock.gmail")
        first = connectors.sync(self.conn, "mock.gmail")
        second = connectors.sync(self.conn, "mock.gmail")
        self.assertEqual(first["inserted"], 2)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(len(connectors.list_items(self.conn, "mock.gmail")), 2)
        self.assertEqual(len(connectors.list_messages(self.conn)), 2)

    def test_calendar_sync(self):
        connectors.connect(self.conn, "mock.gcal")
        result = connectors.sync(self.conn, "mock.gcal")
        self.assertEqual(result["inserted"], 2)
        rows = self.conn.execute("SELECT * FROM calendar_events").fetchall()
        self.assertEqual(len(rows), 2)

    def test_sync_failure_is_recorded_and_cleared(self):
        connectors.connect(self.conn, "mock.gcal")
        spec = connectors.REGISTRY["mock.gcal"]
        original = spec.sync

        def fail(*_args, **_kwargs):
            raise ProviderError("provider is down")

        spec.sync = fail
        try:
            with self.assertRaises(ProviderError):
                connectors.sync(self.conn, "mock.gcal")
        finally:
            spec.sync = original
        row = self.conn.execute(
            "SELECT error FROM connectors WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertIn("provider is down", row["error"])
        failed = next(
            item
            for item in connectors.list_connectors(self.conn)
            if item["id"] == "mock.gcal"
        )
        self.assertIn("provider is down", failed["error"])

        connectors.sync(self.conn, "mock.gcal")
        row = self.conn.execute(
            "SELECT error FROM connectors WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertIsNone(row["error"])

    def test_sync_requires_connection(self):
        with self.assertRaises(ValueError):
            connectors.sync(self.conn, "mock.gmail")

    def test_disconnect(self):
        connectors.connect(self.conn, "mock.gmail")
        connectors.disconnect(self.conn, "mock.gmail")
        with self.assertRaises(ValueError):
            connectors.sync(self.conn, "mock.gmail")

    def test_unknown(self):
        with self.assertRaises(KeyError):
            connectors.connect(self.conn, "nope")


class _Clock:
    """Controllable UTC clock: the governor must never read wall time itself."""

    def __init__(self):
        self.now = datetime(2026, 12, 7, 4, 41, 5, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now = self.now + timedelta(seconds=seconds)


class GovernorTest(unittest.TestCase):
    """DoR tests for #88 (shared connector rate-limit governor)."""

    MANIFEST = {
        "id": "example.echo",
        "version": "0.1.0",
        "actions": [{"name": "echo"}, {"name": "write_note"}],
        "rate_limits": {"requests_per_minute": 10, "burst": 2, "per": "connector"},
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        self.clock = _Clock()
        self.governor = governor.ConnectorGovernor(self.conn, clock=self.clock)
        self.governor.seed_from_manifest(self.MANIFEST)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _burst(self, action="echo", lane=governor.BACKGROUND, calls=100):
        allowed = 0
        last = None
        for _ in range(calls):
            last = self.governor.acquire("example.echo", action, lane=lane)
            if last.allowed:
                allowed += 1
        return allowed, last

    def test_token_bucket_and_window_reset(self):
        allowed, last = self._burst(calls=100)
        self.assertEqual(allowed, 10)
        self.assertFalse(last.allowed)
        self.assertEqual(last.reason, "minute_quota")
        self.clock.advance(60)
        again = self.governor.acquire("example.echo", "echo")
        self.assertTrue(again.allowed)
        self.assertEqual(again.minute_count, 1)

    def test_retry_after_and_header_parse(self):
        self.assertEqual(governor.parse_retry_after("120"), 120)
        self.assertEqual(governor.parse_retry_after("9" * 40), governor.MAX_RETRY_AFTER)
        self.assertIsNone(governor.parse_retry_after("soon"))
        self.assertIsNone(governor.parse_retry_after("-5"))
        self.assertIsNone(governor.parse_retry_after("1.5"))
        info = self.governor.observe_headers(
            "example.echo",
            "echo",
            {"Retry-After": "30", "X-RateLimit-Remaining": "0", "X-RateLimit-Limit": "10"},
        )
        self.assertEqual(info["retry_after"], 30)
        denied = self.governor.acquire("example.echo", "echo")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "retry_after")
        self.assertGreater(denied.retry_after_ms, 0)
        self.clock.advance(31)
        self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)

    def test_restart_preserves_quota(self):
        for _ in range(3):
            self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)
        restarted = governor.ConnectorGovernor(self.conn, clock=self.clock)
        allowed, last = 0, None
        for _ in range(20):
            last = restarted.acquire("example.echo", "echo")
            if last.allowed:
                allowed += 1
        self.assertEqual(allowed, 7)
        self.assertEqual(last.reason, "minute_quota")

    def test_interactive_burst_lane(self):
        allowed, _ = self._burst(lane=governor.BACKGROUND, calls=10)
        self.assertEqual(allowed, 10)
        self.assertFalse(
            self.governor.acquire("example.echo", "echo", lane=governor.BACKGROUND).allowed
        )
        self.assertTrue(
            self.governor.acquire("example.echo", "echo", lane=governor.INTERACTIVE).allowed
        )
        self.assertTrue(
            self.governor.acquire("example.echo", "echo", lane=governor.INTERACTIVE).allowed
        )
        third = self.governor.acquire("example.echo", "echo", lane=governor.INTERACTIVE)
        self.assertFalse(third.allowed)
        self.assertEqual(third.reason, "minute_quota")
        self.assertGreater(obs.snapshot(self.conn).get("connector.burst_rejections", 0), 0)

    def test_clock_jump_keeps_window_keys(self):
        minute_key, day_key = self.governor.window_keys()
        self.assertTrue(minute_key.startswith("m:"))
        self.assertTrue(day_key.startswith("d:"))
        self.clock.advance(-900)  # clock jumps backwards
        decision = self.governor.acquire("example.echo", "echo")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.minute_count, 1)
        self.assertGreaterEqual(decision.retry_after_ms, 0)
        self.assertTrue(decision.window.startswith("m:"))
        self.clock.advance(86400)
        self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)

    def test_corrupt_state_resets_to_conservative_defaults(self):
        minute_key, _ = self.governor.window_keys()
        self.conn.execute(
            "INSERT INTO connector_usage(connector, action, window_start, count) VALUES(?, ?, ?, ?)",
            ("example.echo", "echo", minute_key, "not-a-number"),
        )
        self.conn.commit()
        with self.assertLogs("daythread.connector_governor", level="WARNING"):
            decision = self.governor.acquire("example.echo", "echo")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.minute_count, 1)
        row = self.conn.execute(
            "SELECT count FROM connector_usage WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", minute_key),
        ).fetchone()
        self.assertEqual(int(row["count"]), 1)

    def test_governor_unavailable_fails_closed(self):
        self.conn.execute("DROP TABLE connector_usage")
        self.conn.commit()
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "governor_unavailable")

    def test_governor_unavailable_when_connector_limits_is_unreadable(self):
        self.conn.execute("DROP TABLE connector_limits")
        self.conn.commit()
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "governor_unavailable")

    def test_governor_unavailable_when_a_stored_limit_is_corrupt(self):
        self.conn.execute(
            "UPDATE connector_limits SET rpm = ? WHERE connector = ? AND action = ?",
            ("not-a-number", "example.echo", "echo"),
        )
        self.conn.commit()
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "governor_unavailable")

    def test_quota_exceeded_typed_error_and_audit(self):
        for _ in range(10):
            self.governor.require("example.echo", "echo")
        with self.assertRaises(EgressDenied) as caught:
            self.governor.require("example.echo", "echo")
        self.assertEqual(caught.exception.reason, "minute_quota")
        self.assertEqual(caught.exception.code, "egress_denied")
        count_sql = "SELECT count(*) FROM audit WHERE action = 'connector.quota_exceeded'"
        self.assertEqual(self.conn.execute(count_sql).fetchone()[0], 1)
        with self.assertRaises(EgressDenied):
            self.governor.require("example.echo", "echo")
        self.assertEqual(self.conn.execute(count_sql).fetchone()[0], 1)  # no retry storm
        self.assertGreaterEqual(obs.snapshot(self.conn).get("connector.rate_limited", 0), 2)

    def test_input_validation_and_connector_cannot_raise_quota(self):
        with self.assertRaises(ValidationError):
            self.governor.seed_from_manifest(
                {
                    "id": "bad",
                    "actions": [{"name": "a"}],
                    "rate_limits": {"requests_per_minute": 0},
                }
            )
        with self.assertRaises(ValidationError):
            self.governor.seed_from_manifest(
                {
                    "id": "bad",
                    "actions": [{"name": "a"}],
                    "rate_limits": {"requests_per_minute": 2, "burst": 5},
                }
            )
        with self.assertRaises(ValidationError):
            self.governor.acquire("example.echo", "delete_everything")
        raised = self.governor.seed_from_manifest(
            {
                "id": "example.echo",
                "actions": [{"name": "echo"}, {"name": "write_note"}],
                "rate_limits": {"requests_per_minute": 600, "burst": 20},
            }
        )
        self.assertTrue(all(item["kept"] for item in raised))
        self.assertEqual(self.governor.limits("example.echo", "echo")["rpm"], 10)

    def test_explain_does_not_spend_a_slot(self):
        first = self.governor.explain("example.echo", "echo")
        self.assertTrue(first["allowed"])
        self.assertEqual(first["minute_count"], 0)
        self.assertEqual(self.governor.explain("example.echo", "echo")["minute_count"], 0)
        self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)
        self.assertEqual(
            self.governor.explain("example.echo", "echo")["minute_count"], 1
        )

    def test_explain_at_quota_writes_nothing(self):
        for _ in range(10):
            self.assertTrue(self.governor.acquire("example.echo", "echo").allowed)
        audit_sql = "SELECT COUNT(*) FROM audit WHERE action = ?"
        marker_sql = (
            "SELECT COUNT(*) FROM connector_usage WHERE window_start LIKE 'a:%'"
        )
        before_audit = self.conn.execute(
            audit_sql, (governor.AUDIT_ACTION,)
        ).fetchone()[0]
        before_markers = self.conn.execute(marker_sql).fetchone()[0]
        before_metrics = obs.snapshot(self.conn)
        document = self.governor.explain("example.echo", "echo")
        self.assertFalse(document["allowed"])
        self.assertEqual(document["reason"], "minute_quota")
        # A read-only explain must not claim a denial that never happened.
        self.assertEqual(before_audit, 0)
        self.assertEqual(
            self.conn.execute(audit_sql, (governor.AUDIT_ACTION,)).fetchone()[0],
            before_audit,
        )
        self.assertEqual(before_markers, 0)
        self.assertEqual(self.conn.execute(marker_sql).fetchone()[0], before_markers)
        self.assertEqual(obs.snapshot(self.conn), before_metrics)

    def test_stale_read_cannot_over_admit(self):
        # Two processes can read the same window before either charges; the
        # conditional upsert must still refuse the second spend.  Patching the
        # read simulates the stale one deterministically.
        self.governor.set_limits("example.echo", "echo", rpm=1, daily=100, burst=1)
        self.governor._read_count = lambda *args, **kwargs: 0
        first = self.governor.acquire("example.echo", "echo")
        self.assertTrue(first.allowed)
        second = self.governor.acquire("example.echo", "echo")
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason, "minute_quota")
        row = self.conn.execute(
            "SELECT count FROM connector_usage"
            " WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", first.window),
        ).fetchone()
        self.assertEqual(int(row["count"]), 1)

    def test_denial_does_not_spend_half_a_slot(self):
        self.governor.set_limits("example.echo", "echo", rpm=1, daily=100, burst=1)
        self.governor._read_count = lambda *args, **kwargs: 0
        first = self.governor.acquire("example.echo", "echo")
        self.assertTrue(first.allowed)
        denied = self.governor.acquire("example.echo", "echo")
        self.assertEqual(denied.reason, "minute_quota")
        # The minute guard refused the charge, and the day charge made before
        # it in the same transaction was rolled back: no half-spent slot.
        day = self.conn.execute(
            "SELECT count FROM connector_usage"
            " WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", first.day_window),
        ).fetchone()
        minute = self.conn.execute(
            "SELECT count FROM connector_usage"
            " WHERE connector=? AND action=? AND window_start=?",
            ("example.echo", "echo", first.window),
        ).fetchone()
        self.assertEqual(int(day["count"]), 1)
        self.assertEqual(int(minute["count"]), 1)
        self.assertGreaterEqual(obs.snapshot(self.conn).get("connector.rate_limited", 0), 1)

    def test_daily_denial_leaves_counts_untouched(self):
        self.governor.set_limits("example.echo", "echo", rpm=5, daily=1, burst=1)
        first = self.governor.acquire("example.echo", "echo")
        self.assertTrue(first.allowed)
        denied = self.governor.acquire("example.echo", "echo")
        self.assertEqual(denied.reason, "daily_quota")
        rows = {
            row["window_start"]: int(row["count"])
            for row in self.conn.execute(
                "SELECT window_start, count FROM connector_usage"
                " WHERE connector=? AND action=?",
                ("example.echo", "echo"),
            )
        }
        self.assertEqual(rows[first.day_window], 1)
        self.assertEqual(rows[first.window], 1)

    def test_usage_trim_keeps_recent_windows(self):
        decision = self.governor.acquire("example.echo", "echo")
        self.assertTrue(decision.allowed)
        self.conn.executemany(
            "INSERT INTO connector_usage(connector, action, window_start, count)"
            " VALUES(?, ?, ?, ?)",
            [
                ("example.echo", "echo", "m:2000-01-01T00:00", 4),
                ("example.echo", "echo", "d:2000-01-01", 4),
                (
                    "example.echo",
                    "echo",
                    "a:m:2000-01-01T00:00:minute_quota:echo",
                    1,
                ),
            ],
        )
        self.conn.commit()
        self.assertEqual(self.governor.trim(), 3)
        left = {
            row["window_start"]
            for row in self.conn.execute(
                "SELECT window_start FROM connector_usage WHERE connector=? AND action=?",
                ("example.echo", "echo"),
            )
        }
        self.assertEqual(left, {decision.window, decision.day_window})
        self.assertEqual(
            self.governor.explain("example.echo", "echo")["minute_count"], 1
        )
        with self.assertRaises(ValidationError):
            self.governor.trim(older_than_days=0)

    def test_maintenance_prune_trims_usage(self):
        self.governor.acquire("example.echo", "echo")
        self.conn.execute(
            "INSERT INTO connector_usage(connector, action, window_start, count)"
            " VALUES(?, ?, ?, ?)",
            ("example.echo", "echo", "m:2000-01-01T00:00", 2),
        )
        self.conn.commit()
        removed = maintenance.prune(self.conn)
        self.assertEqual(removed.get("connector_usage"), 1)

    def test_corrupt_reset_is_audited(self):
        minute_key, _ = self.governor.window_keys()
        self.conn.execute(
            "INSERT INTO connector_usage(connector, action, window_start, count)"
            " VALUES(?, ?, ?, ?)",
            ("example.echo", "echo", minute_key, "not-a-number"),
        )
        self.conn.commit()
        with self.assertLogs("daythread.connector_governor", level="WARNING"):
            self.governor.acquire("example.echo", "echo")
        rows = self.conn.execute(
            "SELECT target, detail FROM audit WHERE action = ?",
            (governor.RESET_AUDIT_ACTION,),
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "example.echo:echo")
        self.assertIn(minute_key, rows[0]["detail"])

    def test_parse_http_date_retry_after(self):
        self.assertEqual(
            governor.parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), 0
        )
        future = format_datetime(
            datetime.now(timezone.utc) + timedelta(seconds=90), usegmt=True
        )
        seconds = governor.parse_retry_after(future)
        self.assertIsNotNone(seconds)
        self.assertTrue(1 <= seconds <= 90)
        self.assertIsNone(governor.parse_retry_after("not a date and not seconds"))
        self.assertEqual(
            governor.parse_retry_after("Wed, 21 Oct 2037 07:28:00 GMT"),
            governor.MAX_RETRY_AFTER,
        )

    def test_cli_limits_and_explain(self):
        home = self.tmp.name
        code, _, _ = run_cli(["--home", home, "init"])
        self.assertEqual(code, 0)
        code, out, err = run_cli(
            ["--home", home, "connector", "limits", "mock.gmail", "--json"]
        )
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(document[0]["connector"], "mock.gmail")
        self.assertGreater(document[0]["rpm"], 0)
        code, out, err = run_cli(
            [
                "--home",
                home,
                "connector",
                "governor",
                "mock.gmail",
                "list_messages",
                "--explain",
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        decision = json.loads(out)
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["action"], "list_messages")
        code, out, err = run_cli(
            ["--home", home, "connector", "governor", "mock.gmail", "nope", "--json"]
        )
        self.assertEqual(code, 1)
        self.assertIn("error", err + out)


if __name__ == "__main__":
    unittest.main()

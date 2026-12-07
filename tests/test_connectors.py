import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import connector_governor as governor
from daythread import connectors, obs
from daythread.cli import main as cli_main
from daythread.db import connect, init_db
from daythread.errors import EgressDenied, ValidationError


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

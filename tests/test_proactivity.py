import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import controls, entities, memory, migrations, proactivity
from daythread.db import connect, init_db, set_setting
from daythread.errors import NotFoundError, PolicyDeniedError, ValidationError

NOON = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
NIGHT = datetime(2026, 11, 26, 3, 0, tzinfo=timezone.utc)


class ProactivityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_signal_dedupe(self):
        first = proactivity.ingest_signal(
            self.conn, "calendar", "conflict", {"title": "Overlap"}, dedupe_key="k", now=NOON
        )
        second = proactivity.ingest_signal(
            self.conn, "calendar", "conflict", {"title": "Overlap"}, dedupe_key="k", now=NOON
        )
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(proactivity.list_signals(self.conn)), 1)

    def test_signal_dedupe_is_scoped_by_source(self):
        first = proactivity.ingest_signal(
            self.conn, "calendar", "event", {"title": "Overlap"}, dedupe_key="k", now=NOON
        )
        second = proactivity.ingest_signal(
            self.conn,
            "tasks",
            "event",
            {"title": "Overlap"},
            dedupe_key="k",
            now=NOON,
        )
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["taint"], "trusted")
        self.assertEqual(second["taint"], "trusted")
        self.assertEqual(len(proactivity.list_signals(self.conn)), 2)

    def test_untrusted_signal_is_not_deduped_against_trusted(self):
        trusted = proactivity.ingest_signal(
            self.conn, "calendar", "event", {"title": "Overlap"}, dedupe_key="k", now=NOON
        )
        untrusted = proactivity.ingest_signal(
            self.conn,
            "calendar",
            "event",
            {"title": "Overlap"},
            dedupe_key="k",
            taint="untrusted",
            now=NOON,
        )
        self.assertNotEqual(trusted["id"], untrusted["id"])
        self.assertEqual(trusted["taint"], "trusted")
        self.assertEqual(untrusted["taint"], "untrusted")
        self.assertEqual(len(proactivity.list_signals(self.conn)), 2)

    def test_quiet_hours(self):
        self.assertTrue(proactivity.can_interrupt(self.conn, NOON))
        self.assertFalse(proactivity.can_interrupt(self.conn, NIGHT))

    def test_budget(self):
        for _ in range(3):
            proactivity.record_interrupt(self.conn, NOON)
        self.assertFalse(proactivity.can_interrupt(self.conn, NOON))
        budget = proactivity.ensure_budget(self.conn, NOON)
        self.assertEqual(budget["sent"], 3)

    def test_candidates_and_feedback(self):
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, due, created_at, updated_at) VALUES('t1', 'Ship it', 'open', ?, ?, ?)",
            (NOON.date().isoformat(), NOON.isoformat(), NOON.isoformat()),
        )
        self.conn.commit()
        memory.add_fact(self.conn, "self", "self", "commitment", "send deck")
        proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "Review launch"}, dedupe_key="d", now=NOON
        )
        result = proactivity.proactive(self.conn, now=NOON, deliver=True)
        self.assertGreaterEqual(len(result["selected"]), 1)
        self.assertGreater(result["budget"]["sent"], 0)
        candidate = result["selected"][0]
        proactivity.feedback(self.conn, candidate["id"], "accept")
        accepted = proactivity.list_candidates(self.conn, status="accepted")
        self.assertEqual(accepted[0]["id"], candidate["id"])

    def test_delivery_deferred_at_night(self):
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, due, created_at, updated_at) VALUES('t1', 'Ship it', 'open', ?, ?, ?)",
            (NIGHT.date().isoformat(), NIGHT.isoformat(), NIGHT.isoformat()),
        )
        self.conn.commit()
        result = proactivity.proactive(self.conn, now=NIGHT, deliver=True)
        self.assertTrue(result["deferred"])
        self.assertEqual(result["selected"], [])
        self.assertEqual(result["budget"]["sent"], 0)


class QuietWindowsTest(unittest.TestCase):
    """#630: local-time quiet windows and travel periods, stored as UTC."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "proactivity.quiet_start", "22")
        set_setting(self.conn, "proactivity.quiet_end", "7")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _utc(self, *parts):
        return datetime(*parts, tzinfo=timezone.utc)

    def _disable_legacy_rule(self):
        set_setting(self.conn, "proactivity.quiet_start", "0")
        set_setting(self.conn, "proactivity.quiet_end", "0")

    def test_quiet_window_local_to_utc_and_evaluated_by_instant(self):
        self._disable_legacy_rule()
        item = proactivity.add_quiet_window(
            self.conn,
            "2026-01-05T22:00:00",
            "2026-01-06T07:00:00",
            "America/New_York",
            "sleep",
        )
        self.assertEqual(item["start_utc"], "2026-01-06T03:00:00Z")
        self.assertEqual(item["end_utc"], "2026-01-06T12:00:00Z")
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 3, 30)))
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 12, 30)))
        listed = proactivity.list_quiet_windows(self.conn)
        self.assertEqual([row["id"] for row in listed], [item["id"]])
        desk = proactivity.add_quiet_window(
            self.conn,
            "2026-01-06T08:00:00",
            "2026-01-06T10:00:00",
            "America/New_York",
            "desk",
        )
        self.assertEqual(desk["start_utc"], "2026-01-06T13:00:00Z")
        self.assertEqual(desk["end_utc"], "2026-01-06T15:00:00Z")
        # Membership is by UTC instant, not by the caller's zone.
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 14, 0)))
        set_setting(self.conn, "proactivity.timezone", "Europe/Berlin")
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 14, 0)))
        self.assertEqual(
            [row["id"] for row in proactivity.list_quiet_windows(self.conn)],
            [item["id"], desk["id"]],
        )

    def test_dst_spring_forward_no_skip_or_double_fire(self):
        self._disable_legacy_rule()
        item = proactivity.add_quiet_window(
            self.conn,
            "2026-03-07T22:00:00",
            "2026-03-08T07:00:00",
            "America/New_York",
            "sleep",
        )
        self.assertEqual(item["start_utc"], "2026-03-08T03:00:00Z")
        self.assertEqual(item["end_utc"], "2026-03-08T11:00:00Z")
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 3, 8, 10, 59)))
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 3, 8, 11, 0)))
        with self.assertRaises(ValidationError) as ctx:
            proactivity.add_quiet_window(
                self.conn,
                "2026-03-08T02:30:00",
                "2026-03-08T04:00:00",
                "America/New_York",
                "gap",
            )
        self.assertIn("2026-03-08T02:30:00", str(ctx.exception))
        # Fall back: the ambiguous 01:30 wall time resolves to fold=0 (EDT).
        fold = proactivity.add_quiet_window(
            self.conn,
            "2026-11-01T01:30:00",
            "2026-11-01T02:30:00",
            "America/New_York",
            "ambiguous",
        )
        self.assertEqual(fold["start_utc"], "2026-11-01T05:30:00Z")
        fall = proactivity.add_quiet_window(
            self.conn,
            "2026-10-31T22:00:00",
            "2026-11-01T07:00:00",
            "America/New_York",
            "fall",
        )
        self.assertEqual(fall["start_utc"], "2026-11-01T02:00:00Z")
        self.assertEqual(fall["end_utc"], "2026-11-01T12:00:00Z")
        start = self._utc(2026, 11, 1, 2, 0)
        quiet = sum(
            1
            for minute in range(10 * 60)
            if proactivity._is_quiet(self.conn, start + timedelta(minutes=minute))
        )
        self.assertEqual(quiet, 600)
        self.assertFalse(
            proactivity._is_quiet(self.conn, start - timedelta(minutes=1))
        )
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 11, 1, 12, 0)))

    def test_travel_period_uses_local_zone_within_dates(self):
        item = proactivity.add_travel_period(
            self.conn, "2026-01-10", "2026-01-12", "Europe/Berlin"
        )
        self.assertEqual(item["timezone"], "Europe/Berlin")
        self.assertEqual(
            [row["id"] for row in proactivity.list_travel_periods(self.conn)],
            [item["id"]],
        )
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 10, 21, 30)))
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 9, 21, 30)))
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 13, 21, 30)))
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 12, 21, 30)))
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 12, 20, 30)))
        # The most recently started overlapping row wins.
        proactivity.add_travel_period(
            self.conn, "2026-01-11", "2026-01-12", "America/New_York"
        )
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 12, 21, 30)))
        # Equal start dates break ties by insertion order: the later row wins.
        proactivity.add_travel_period(
            self.conn, "2026-01-11", "2026-01-12", "Europe/Berlin"
        )
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 12, 21, 30)))

    def test_quiet_window_validation_names_value(self):
        cases = [
            (("2026-01-05T22:00:00", "2026-01-06T07:00:00", "Mars/Phobos", "sleep"), "Mars/Phobos"),
            (("2026-01-05T22:00:00", "2026-01-05T22:00:00", "UTC", "sleep"), "2026-01-05T22:00:00"),
            (("2026-01-05T22:00:00", "2026-01-06T07:00:00", "UTC", ""), "''"),
            (("not-a-date", "2026-01-06T07:00:00", "UTC", "sleep"), "not-a-date"),
        ]
        for args, needle in cases:
            with self.assertRaises(ValidationError) as ctx:
                proactivity.add_quiet_window(self.conn, *args)
            self.assertIn(needle, str(ctx.exception))
        for args, needle in [
            (("2026-01-10", "2026-01-12", "Mars/Phobos"), "Mars/Phobos"),
            (("2026-01-10", "2026-01-09", "UTC"), "2026-01-09"),
            (("10/01/2026", "2026-01-12", "UTC"), "10/01/2026"),
        ]:
            with self.assertRaises(ValidationError) as ctx:
                proactivity.add_travel_period(self.conn, *args)
            self.assertIn(needle, str(ctx.exception))
        set_setting(self.conn, "proactivity.timezone", "Not/AZone")
        with self.assertRaises(ValidationError) as ctx:
            proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 12, 0))
        message = str(ctx.exception)
        self.assertIn("proactivity.timezone", message)
        self.assertIn("Not/AZone", message)
        with self.assertRaises(ValidationError) as ctx:
            proactivity.add_quiet_window(
                self.conn,
                "2026-01-05T22:00:00",
                "2026-01-06T07:00:00",
                None,
                "sleep",
            )
        self.assertIn("None", str(ctx.exception))
        with self.assertRaises(ValidationError):
            proactivity.add_quiet_window(
                self.conn,
                "2026-01-05T22:00:00",
                "2026-01-06T07:00:00",
                "UTC",
                "x" * 501,
            )

    def test_local_timezone_setting_without_windows_or_travel(self):
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 12, 0)))
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 3, 0)))
        set_setting(self.conn, "proactivity.timezone", "Europe/Berlin")
        self.assertTrue(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 21, 30)))
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 20, 30)))
        # The legacy rule keeps start == end -> never quiet.
        set_setting(self.conn, "proactivity.quiet_start", "22")
        set_setting(self.conn, "proactivity.quiet_end", "22")
        self.assertFalse(proactivity._is_quiet(self.conn, self._utc(2026, 1, 6, 21, 30)))


class EmergencyLaneTest(unittest.TestCase):
    """#631: urgency lanes, allowlisted emergency bypass, and the hard cap."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.night = datetime(2026, 11, 26, 23, 0, tzinfo=timezone.utc)
        self.next_night = self.night + timedelta(days=1)

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def _cand(self, cid, kind="approval", score=0.9):
        _candidate(self.conn, cid, kind, cid, "new", self.night.isoformat(), score=score)
        self.conn.commit()

    def _emergency(self, moment=None):
        return self.conn.execute(
            "SELECT sent FROM emergency_interrupts WHERE date = ?",
            ((moment or self.night).date().isoformat(),),
        ).fetchone()

    def _status(self, cid):
        return self.conn.execute(
            "SELECT status FROM candidates WHERE id = ?", (cid,)
        ).fetchone()["status"]

    def _proactive(self, now=None, lane="emergency", deliver=True):
        return proactivity.proactive(
            self.conn, now=now or self.night, deliver=deliver, lane=lane
        )

    def test_emergency_bypasses_quiet_hours(self):
        self._cand("e1")
        result = self._proactive()
        self.assertEqual(result["lane"], "emergency")
        self.assertFalse(result["deferred"])
        self.assertIsNone(result["deferred_reason"])
        self.assertEqual([i["id"] for i in result["selected"]], ["e1"])
        self.assertEqual(self._emergency()["sent"], 1)
        self.assertEqual(proactivity.ensure_budget(self.conn, self.night)["sent"], 1)
        self.assertEqual(self._status("e1"), "delivered")
        self.conn.execute("UPDATE candidates SET status = 'new'")
        for table in ("emergency_interrupts", "budgets", "notifications", "briefings"):
            self.conn.execute("DELETE FROM " + table)
        self.conn.commit()
        normal = self._proactive(lane="normal")
        self.assertTrue(normal["deferred"])
        self.assertEqual(normal["deferred_reason"], "quiet")
        self.assertEqual(normal["selected"], [])
        self.assertEqual(normal["lane"], "normal")
        self.assertIsNone(self._emergency())
        self.assertEqual(proactivity.ensure_budget(self.conn, self.night)["sent"], 0)

    def test_emergency_hard_cap_refuses_cap_plus_one(self):
        set_setting(self.conn, "proactivity.emergency.max_per_day", "1")
        self._cand("e1")
        self.assertEqual([i["id"] for i in self._proactive()["selected"]], ["e1"])
        self._cand("e2")
        with self.assertRaises(ValidationError) as ctx:
            self._proactive(now=datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc))
        message = str(ctx.exception)
        self.assertIn("emergency", message)
        self.assertIn("cap", message)
        self.assertEqual(self._emergency()["sent"], 1)
        self.assertEqual(self._status("e2"), "new")
        self.assertEqual(proactivity.ensure_budget(self.conn, self.night)["sent"], 1)
        # With cap 1, two selected candidates in one call are refused whole.
        self.conn.execute("UPDATE candidates SET status = 'new'")
        self.conn.execute("DELETE FROM emergency_interrupts")
        self.conn.execute("DELETE FROM budgets")
        self._cand("e3")
        with self.assertRaises(ValidationError):
            self._proactive()
        self.assertIsNone(self._emergency())

    def test_emergency_cap_resets_next_utc_date(self):
        set_setting(self.conn, "proactivity.emergency.max_per_day", "1")
        self._cand("e1")
        self._proactive()
        self._cand("e2")
        second = self._proactive(now=self.next_night)
        self.assertEqual([i["id"] for i in second["selected"]], ["e2"])
        self.assertEqual(self._emergency(self.night)["sent"], 1)
        self.assertEqual(self._emergency(self.next_night)["sent"], 1)

    def test_emergency_allowlist_refuses_non_allowlisted_kind(self):
        self._cand("s1", kind="suggestion")
        with self.assertRaises(ValidationError) as ctx:
            self._proactive()
        message = str(ctx.exception)
        self.assertIn("suggestion", message)
        self.assertIn("approval", message)
        self.assertIsNone(self._emergency())
        self.assertEqual(proactivity.ensure_budget(self.conn, self.night)["sent"], 0)
        self.assertEqual(self._status("s1"), "new")

    def test_emergency_allowlist_setting_is_honoured_and_validated(self):
        set_setting(self.conn, "proactivity.emergency.allowlist", "approval,followup")
        self._cand("f1", kind="followup")
        result = self._proactive()
        self.assertEqual([i["id"] for i in result["selected"]], ["f1"])
        for raw in ("", "approval,approval", "approval,"):
            set_setting(self.conn, "proactivity.emergency.allowlist", raw)
            with self.assertRaises(ValidationError) as ctx:
                self._proactive()
            message = str(ctx.exception)
            self.assertIn("proactivity.emergency.allowlist", message)
            self.assertIn(repr(raw), message)

    def test_emergency_respects_frozen_kill_switch(self):
        controls.freeze(self.conn, "proactivity", "test")
        self._cand("e1")
        result = self._proactive()
        self.assertTrue(result["deferred"])
        self.assertEqual(result["deferred_reason"], "frozen")
        self.assertEqual(result["selected"], [])
        self.assertIsNone(self._emergency())
        self.assertEqual(self._status("e1"), "new")

    def test_emergency_cap_validation_names_key(self):
        self._cand("e1")
        for raw in ("one", "-1"):
            set_setting(self.conn, "proactivity.emergency.max_per_day", raw)
            with self.assertRaises(ValidationError) as ctx:
                self._proactive()
            message = str(ctx.exception)
            self.assertIn("proactivity.emergency.max_per_day", message)
            self.assertIn(raw, message)

    def test_cli_proactive_lane_and_unknown_lane_rejected(self):
        with mock.patch.object(proactivity, "generate_candidates",
                               side_effect=AssertionError("touched")):
            with self.assertRaises(ValidationError) as ctx:
                proactivity.proactive(self.conn, lane="pager")
        message = str(ctx.exception)
        for word in ("pager", "normal", "high", "emergency"):
            self.assertIn(word, message)
        home = self.home / "lane-cli"
        self.assertEqual(_run_cli(["--home", str(home), "init"])[0], 0)
        conn = connect(home / "daythread.db")
        try:
            _candidate(conn, "c1", "approval", "CLI approval", "new",
                       self.night.isoformat(), score=0.9)
            set_setting(conn, "proactivity.quiet_start", "0")
            set_setting(conn, "proactivity.quiet_end", "24")
            conn.commit()
        finally:
            conn.close()
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            from daythread.cli import main

            main(["--home", str(home), "proactive", "--lane", "pager"])
        self.assertNotEqual(caught.exception.code, 0)
        for word in ("normal", "high", "emergency"):
            self.assertIn(word, err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "proactive", "--lane", "emergency", "--deliver"]
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["lane"], "emergency")
        self.assertEqual([i["id"] for i in result["selected"]], ["c1"])
        code, out, err = _run_cli(["--home", str(home), "--json", "proactive", "--deliver"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["lane"], "normal")
        code, out, err = _run_cli(["--home", str(home), "proactive", "--lane", "high"])
        self.assertEqual(code, 0, err)
        self.assertIn("lane=high", out.splitlines()[0])


REPORT_NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
WEEK_START = "2026-11-30"


def _candidate(conn, cid, kind, title, status, created_at, score=0.5):
    conn.execute(
        """
        INSERT INTO candidates(
            id, signal_id, kind, title, body, score, urgency, actionability,
            novelty, status, created_at
        ) VALUES(?, NULL, ?, ?, '{}', ?, 0.5, 0.5, 0.5, ?, ?)
        """,
        (cid, kind, title, score, status, created_at),
    )


def _feedback(conn, fid, target, action, ts):
    conn.execute(
        "INSERT INTO feedback(id, target, action, ts) VALUES(?, ?, ?, ?)",
        (fid, target, action, ts),
    )


class WeeklyReportTest(unittest.TestCase):
    """#102: numbers come from the ledger/feedback tables, not the renderer."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _fixture(self):
        _candidate(self.conn, "c1", "task", "Send investor update", "delivered", "2026-11-30T09:00:00+00:00")
        _candidate(self.conn, "c2", "task", "Book the offsite", "accepted", "2026-12-01T10:00:00+00:00")
        _candidate(self.conn, "c3", "approval", "Sensitive merger with Initech", "muted", "2026-12-02T11:00:00+00:00")
        _candidate(self.conn, "c4", "commitment", "Renew the lease", "new", "2026-12-02T11:30:00+00:00")
        _feedback(self.conn, "f1", "c2", "accept", "2026-12-01T10:05:00+00:00")
        _feedback(self.conn, "f2", "c3", "mute", "2026-12-02T11:05:00+00:00")
        _feedback(self.conn, "f3", "c3", "mute", "2026-12-02T11:06:00+00:00")
        _feedback(self.conn, "f4", "outside", "ignore", "2026-12-02T11:07:00+00:00")
        for day, sent in (("2026-11-30", 2), ("2026-12-01", 1), ("2026-12-02", 0)):
            self.conn.execute(
                "INSERT INTO budgets(date, sent, max_sent) VALUES(?, ?, 3)",
                (day, sent),
            )
        self.conn.commit()

    def test_missing_source_is_explicitly_incomplete(self):
        self._fixture()
        self.conn.execute("DROP TABLE budgets")
        self.conn.commit()
        report = proactivity.weekly_report(
            self.conn, now=REPORT_NOW, home=self.home, deliver=False
        )
        self.assertTrue(report["incomplete"])
        self.assertIn("budgets", report["incomplete_reason"])
        self.assertEqual(report["counts"]["interrupts"], 0)
        rendered = proactivity.render_report(report)
        self.assertIn("INCOMPLETE", rendered)
        self.assertIn("not a zero week", rendered)

    def test_counts_match_fixture(self):
        self._fixture()
        report = proactivity.weekly_report(
            self.conn, now=REPORT_NOW, home=self.home, deliver=True
        )
        counts = report["counts"]
        self.assertEqual(counts["delivered_by_kind"], {"approval": 1, "task": 2})
        self.assertEqual(counts["feedback"], {"accept": 1, "ignore": 1, "mute": 2})
        self.assertEqual(counts["deferred"]["total"], 1)
        self.assertEqual(counts["deferred"]["reasons"], {"undetermined": 1})
        self.assertEqual(counts["false_positives"], 2)
        self.assertEqual(counts["interrupts"], 3)
        self.assertEqual(len(counts["budget"]), 3)
        self.assertEqual(counts["emergency_lane"], 0)
        self.assertEqual(len(counts["top_muted_topics"]), 1)
        self.assertEqual(counts["top_muted_topics"][0]["count"], 2)
        self.assertEqual(len(report["checksum"]), 64)
        self.assertEqual(report["week_start"], WEEK_START)
        self.assertEqual(report["week_end"], "2026-12-06")
        again = proactivity.weekly_report(
            self.conn, now=REPORT_NOW, home=self.home, deliver=True
        )
        self.assertEqual(again["id"], report["id"])
        self.assertTrue(again["replayed"])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM proactivity_reports").fetchone()[0],
            1,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE kind = 'proactivity_report'"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM proactivity_reports").fetchone()[0],
            1,
        )

    def test_empty_week_is_zero_report(self):
        report = proactivity.weekly_report(
            self.conn, now=REPORT_NOW, home=self.home, deliver=True
        )
        counts = report["counts"]
        self.assertEqual(counts["delivered_by_kind"], {})
        self.assertEqual(counts["feedback"], {"accept": 0, "ignore": 0, "mute": 0})
        self.assertEqual(counts["deferred"]["total"], 0)
        self.assertEqual(counts["interrupts"], 0)
        self.assertEqual(counts["false_positives"], 0)
        self.assertEqual(counts["top_muted_topics"], [])
        self.assertEqual(report["status"], "delivered")
        self.assertIsNotNone(report["delivered_at"])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE kind = 'proactivity_report'"
            ).fetchone()[0],
            1,
        )

    def test_optout_suppresses_digest(self):
        set_setting(self.conn, "proactivity.report.optout", "1")
        self._fixture()
        report = proactivity.weekly_report(
            self.conn, now=REPORT_NOW, home=self.home, deliver=True
        )
        self.assertEqual(report["status"], "suppressed")
        self.assertIsNone(report["delivered_at"])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE kind = 'proactivity_report'"
            ).fetchone()[0],
            0,
        )

    def test_no_raw_content(self):
        self._fixture()
        report = proactivity.weekly_report(
            self.conn, now=REPORT_NOW, home=self.home, deliver=True
        )
        rendered = proactivity.render_report(report)
        dump = json.dumps(report, sort_keys=True) + rendered
        self.assertNotIn("Initech", dump)
        self.assertNotIn("Sensitive merger", dump)
        self.assertNotIn("Send investor update", dump)
        topic = report["counts"]["top_muted_topics"][0]["topic_hash"]
        self.assertIn(topic, rendered)
        notification = self.conn.execute(
            "SELECT body FROM notifications WHERE kind = 'proactivity_report'"
        ).fetchone()
        self.assertNotIn("Initech", notification["body"])

    def test_week_label_timezone_and_validation(self):
        report = proactivity.weekly_report(
            self.conn,
            week="2026-W49",
            timezone_name="Asia/Shanghai",
            now=REPORT_NOW,
            home=self.home,
            deliver=False,
        )
        self.assertEqual(report["week_start"], WEEK_START)
        self.assertEqual(report["week_end"], "2026-12-06")
        self.assertEqual(report["timezone"], "Asia/Shanghai")
        last = proactivity.weekly_report(
            self.conn, week="last", now=REPORT_NOW, home=self.home, deliver=False
        )
        self.assertEqual(last["week_start"], "2026-11-23")
        with self.assertRaises(ValidationError):
            proactivity.weekly_report(
                self.conn, week="2026-W99", now=REPORT_NOW, deliver=False
            )
        with self.assertRaises(ValidationError):
            proactivity.weekly_report(
                self.conn, timezone_name="Not/AZone", now=REPORT_NOW, deliver=False
            )



    def test_timezone_week_bounds_use_local_monday(self):
        # 2026-11-29 16:30Z is Monday 00:30 in Shanghai, so the current week
        # starts on 2026-11-30 locally, not on the UTC Sunday's week.
        moment = datetime(2026, 11, 29, 16, 30, tzinfo=timezone.utc)
        report = proactivity.weekly_report(
            self.conn,
            week="current",
            timezone_name="Asia/Shanghai",
            now=moment,
            home=self.home,
            deliver=False,
        )
        self.assertEqual(report["week_start"], "2026-11-30")

    def test_utc_report_does_not_require_tzdata(self):
        # Bench children may read only under their home and sys.prefix; a
        # ZoneInfo("UTC") lookup would open /usr/share/zoneinfo and fail there.
        with mock.patch.object(
            proactivity, "ZoneInfo", side_effect=AssertionError("tzdata read")
        ):
            report = proactivity.weekly_report(
                self.conn,
                week="current",
                timezone_name="UTC",
                now=REPORT_NOW,
                deliver=False,
            )
        self.assertEqual(report["timezone"], "UTC")
        self.assertEqual(report["week_start"], WEEK_START)


class CommitmentTest(unittest.TestCase):
    """#103: explicit confirmation, due scanning and approval-gated follow-ups."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.now = datetime(2026, 12, 2, 9, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _proposal(self, **kwargs):
        from daythread import commitments

        params = {
            "description": "Send the deck to Maya",
            "counterparty": "maya@example.com",
            "due_at": self.now.isoformat(),
            "now": self.now,
        }
        params.update(kwargs)
        return commitments.propose(self.conn, **params)

    def test_confirm_before_tracking(self):
        from daythread import commitments

        commitment = self._proposal()
        self.assertEqual(commitment["status"], "proposed")
        self.assertEqual(commitments.scan_due(self.conn, now=self.now), [])
        confirmed = commitments.confirm(self.conn, commitment["id"], now=self.now)
        self.assertEqual(confirmed["status"], "active")
        due = commitments.scan_due(self.conn, now=self.now)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0]["kind"], "commitment_due")
        self.assertEqual(commitments.scan_due(self.conn, now=self.now)[0]["id"], due[0]["id"])

    def test_due_reminder_is_candidate_not_send(self):
        from daythread import commitments

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        before = self.conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0]
        due = commitments.scan_due(self.conn, now=self.now)
        self.assertTrue(due)
        after = self.conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0]
        self.assertEqual(before, after)
        self.assertFalse((self.home / "outbox" / "notifications.jsonl").exists())
        row = self.conn.execute(
            "SELECT status FROM candidates WHERE id = ?", (due[0]["id"],)
        ).fetchone()
        self.assertEqual(row["status"], "new")

    def test_snooze_and_drop(self):
        from daythread import commitments

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        commitments.snooze(
            self.conn,
            commitment["id"],
            until=(self.now + timedelta(days=2)).isoformat(),
            now=self.now,
        )
        self.assertEqual(commitments.scan_due(self.conn, now=self.now), [])
        woke = commitments.wake(self.conn, now=self.now + timedelta(days=3))
        self.assertEqual(woke, 1)
        self.assertTrue(commitments.scan_due(self.conn, now=self.now + timedelta(days=3)))
        commitments.drop(self.conn, commitment["id"], now=self.now)
        self.assertEqual(
            commitments.scan_due(self.conn, now=self.now + timedelta(days=4)), []
        )

    def test_completion_conflict_needs_review(self):
        from daythread import commitments

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        done = commitments.complete(
            self.conn, commitment["id"], evidence_id="event-1", now=self.now
        )
        self.assertEqual(done["status"], "done")
        self.assertEqual(
            commitments.complete(
                self.conn, commitment["id"], evidence_id="event-1", now=self.now
            )["status"],
            "done",
        )
        conflict = commitments.complete(
            self.conn, commitment["id"], evidence_id="event-2", now=self.now
        )
        self.assertEqual(conflict["status"], "needs_review")
        self.assertTrue(conflict["review_reason"])
        listed = commitments.list_commitments(self.conn, status="needs_review")
        self.assertEqual([item["id"] for item in listed], [commitment["id"]])

    def test_followup_requires_approval(self):
        from daythread import commitments

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        run = commitments.propose_followup(
            self.conn, self.home, commitment["id"], now=self.now
        )
        self.assertEqual(run["state"], "pending_approval")
        with self.assertRaises(PolicyDeniedError):
            commitments.send_followup(
                self.conn, self.home, commitment["id"], run["id"]
            )

    def test_date_only_due_today_is_confirmable(self):
        from daythread import commitments

        item = commitments.propose(
            self.conn,
            "Send the deck today",
            due_at=self.now.date().isoformat(),
            now=self.now,
        )
        self.assertEqual(item["status"], "proposed")
        confirmed = commitments.confirm(self.conn, item["id"], now=self.now)
        self.assertEqual(confirmed["status"], "active")

    def test_ambiguous_due_is_proposal(self):
        from daythread import commitments

        commitment = self._proposal(due_at="next Friday")
        self.assertEqual(commitment["status"], "proposed")
        self.assertIsNone(commitment["due_at"])
        self.assertTrue(commitment["needs_clarification"])
        with self.assertRaises(ValidationError):
            commitments.confirm(self.conn, commitment["id"], now=self.now)

    def test_out_of_order_timestamp_rejected(self):
        from daythread import commitments

        with self.assertRaises(ValidationError):
            self._proposal(due_at=(self.now - timedelta(days=1)).isoformat())
        commitment = self._proposal()
        with self.assertRaises(ValidationError):
            commitments.confirm(
                self.conn, commitment["id"], now=self.now + timedelta(days=2)
            )

    def test_opposite_direction_and_repeated_work_are_distinct(self):
        from daythread import commitments

        first = self._proposal()
        self.assertNotEqual(first["id"], self._proposal(direction="inbound")["id"])
        self.assertNotEqual(first["id"], self._proposal(sensitivity="secret")["id"])
        commitments.drop(self.conn, first["id"])
        self.assertNotEqual(first["id"], self._proposal()["id"])

    def test_duplicate_proposal_is_idempotent(self):
        first = self._proposal()
        second = self._proposal()
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM commitments").fetchone()[0], 1
        )

    def test_user_source_completion_is_accepted(self):
        from daythread import commitments

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        done = commitments.complete(
            self.conn,
            commitment["id"],
            evidence_id="event-user",
            now=self.now,
            source="user",
        )
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["completed_source"], "user")

    def test_connector_completion_requires_review(self):
        from daythread import commitments

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        review = commitments.complete(
            self.conn,
            commitment["id"],
            evidence_id="connector:event-42",
            now=self.now,
        )
        self.assertEqual(review["status"], "needs_review")
        self.assertIn("connector", review["review_reason"])

    def test_sensitive_commitment_is_not_reminded(self):
        from daythread import commitments

        commitment = self._proposal(sensitivity="secret")
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        self.assertEqual(commitments.scan_due(self.conn, now=self.now), [])

    def test_due_scan_rolls_back_a_partial_batch(self):
        from daythread import commitments

        for suffix in ("one", "two", "three"):
            commitment = self._proposal(description="Send deck " + suffix)
            commitments.confirm(self.conn, commitment["id"], now=self.now)
        self.conn.execute(
            """
            CREATE TRIGGER abort_third_candidate
            BEFORE INSERT ON candidates
            WHEN (SELECT COUNT(*) FROM candidates) >= 2
            BEGIN
                SELECT RAISE(ABORT, 'boom');
            END
            """
        )
        self.conn.commit()

        with self.assertRaises(sqlite3.IntegrityError):
            commitments.scan_due(self.conn, now=self.now)

        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 0
        )
        # A later commit must not resurrect rows from the failed batch.
        self.conn.commit()
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 0
        )

    def test_other_kind_title_does_not_hide_a_due_candidate(self):
        from daythread import commitments

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        existing = proactivity.add_candidate(
            self.conn,
            "calendar",
            "Commitment due: Send the deck to Maya",
            {"summary": "Overlap"},
            now=self.now,
        )
        due = commitments.scan_due(self.conn, now=self.now)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0]["kind"], "commitment_due")
        self.assertNotEqual(due[0]["id"], existing["id"])
        self.assertEqual(due[0]["body"]["commitment_id"], commitment["id"])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 2
        )

    def test_duplicate_descriptions_return_one_candidate(self):
        from daythread import commitments

        first = self._proposal(
            description="Send the same deck", counterparty="a@example.com"
        )
        second = self._proposal(
            description="Send the same deck", counterparty="b@example.com"
        )
        commitments.confirm(self.conn, first["id"], now=self.now)
        commitments.confirm(self.conn, second["id"], now=self.now)

        due = commitments.scan_due(self.conn, now=self.now)

        self.assertEqual(len(due), 1)
        self.assertEqual(len({item["id"] for item in due}), 1)

    def test_offset_due_is_compared_as_an_instant(self):
        # 09:00+08:00 is 01:00Z, already past at 09:00Z.
        with self.assertRaises(ValidationError):
            self._proposal(due_at="2026-12-02T09:00:00+08:00")
        future = self._proposal(due_at="2026-12-02T18:00:00+08:00")
        self.assertEqual(future["due_at"], "2026-12-02T10:00:00+00:00")

    def test_followup_requires_the_matching_run(self):
        from daythread import commitments, runtime

        commitment = self._proposal()
        commitments.confirm(self.conn, commitment["id"], now=self.now)
        other = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "someone@example.com", "subject": "Other", "body": "Other"},
            intent="not this commitment",
        )
        runtime.approve(self.conn, self.home, other["id"])
        with self.assertRaises(PolicyDeniedError):
            commitments.send_followup(
                self.conn, self.home, commitment["id"], other["id"]
            )



if __name__ == "__main__":
    unittest.main()


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        from daythread.cli import main

        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class BanditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def _signal_candidate(self, title="Review launch", kind="note", taint="trusted"):
        signal = proactivity.ingest_signal(
            self.conn,
            "demo",
            kind,
            {"title": title},
            dedupe_key=title,
            taint=taint,
            now=NOON,
        )
        for candidate in proactivity.generate_candidates(self.conn, now=NOON):
            if candidate["kind"] == "signal:{}".format(kind) and candidate["title"] == title:
                return signal, candidate
        self.fail("no candidate created for signal {}".format(signal["id"]))

    def _audit_count(self, action):
        return self.conn.execute(
            "SELECT COUNT(*) AS n FROM audit WHERE action = ?", (action,)
        ).fetchone()["n"]

    def test_arm_persists_and_cold_start_is_explained(self):
        _, candidate = self._signal_candidate()
        explained = proactivity.explain(self.conn, candidate["id"])
        self.assertEqual(explained["formula"], "cold-start")
        self.assertEqual(explained["weights_version"], 1)
        self.assertIsNone(explained["sampled_value"])
        self.assertEqual(explained["fallback_reason"], "cold-start")
        self.assertAlmostEqual(sum(explained["contributions"].values()), explained["score"], delta=1e-3)
        self.assertAlmostEqual(explained["score"], 0.56, places=3)
        self.assertEqual(explained["arm"]["pulls"], 0)
        self.assertEqual(explained["arm"]["arm_id"], "signal:note|afternoon|desktop")
        arm = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?",
            ("signal:note|afternoon|desktop",),
        ).fetchone()
        self.assertIsNotNone(arm)
        self.assertEqual(arm["pulls"], 0)
        self.assertAlmostEqual(arm["alpha"], 1.0)
        self.assertAlmostEqual(arm["beta"], 1.0)

        self.conn.close()
        self.conn = connect(self.db_path)
        again = proactivity.explain(self.conn, candidate["id"])
        self.assertEqual(again["formula"], "cold-start")
        self.assertEqual(again["arm"]["pulls"], 0)
        self.assertIsNotNone(
            self.conn.execute(
                "SELECT 1 FROM proactivity_arms WHERE arm_id = ?",
                ("signal:note|afternoon|desktop",),
            ).fetchone()
        )

    def test_feedback_updates_arm_rewards_decay_and_bounds(self):
        _, first = self._signal_candidate("First")
        result = proactivity.feedback(self.conn, first["id"], "accept")
        self.assertEqual(result["reward"], 1)
        self.assertEqual(result["arm_id"], "signal:note|afternoon|desktop")
        arm = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?", (result["arm_id"],)
        ).fetchone()
        self.assertAlmostEqual(arm["alpha"], 1.98, places=6)
        self.assertAlmostEqual(arm["beta"], 0.98, places=6)
        self.assertEqual(arm["pulls"], 1)

        _, second = self._signal_candidate("Second")
        ignored = proactivity.feedback(self.conn, second["id"], "ignore")
        self.assertEqual(ignored["reward"], 0)
        arm = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?", (result["arm_id"],)
        ).fetchone()
        self.assertAlmostEqual(arm["alpha"], 1.98 * 0.98, places=6)
        self.assertAlmostEqual(arm["beta"], 0.98 * 0.98, places=6)

        _, third = self._signal_candidate("Third")
        muted = proactivity.feedback(self.conn, third["id"], "mute")
        self.assertEqual(muted["reward"], -1)
        arm = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?", (result["arm_id"],)
        ).fetchone()
        self.assertAlmostEqual(arm["beta"], 0.98 * 0.98 * 0.98 + 1.0, places=6)

        with self.assertRaises(ValidationError) as caught:
            proactivity.feedback(self.conn, first["id"], "shrug")
        self.assertIsInstance(caught.exception, ValueError)

        self.conn.execute(
            "UPDATE proactivity_arms SET alpha = 999999.0, beta = 1e-9 WHERE arm_id = ?",
            (result["arm_id"],),
        )
        self.conn.commit()
        _, fourth = self._signal_candidate("Fourth")
        proactivity.feedback(self.conn, fourth["id"], "accept")
        arm = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?", (result["arm_id"],)
        ).fetchone()
        self.assertLessEqual(arm["alpha"], 1e6)
        self.assertGreaterEqual(arm["alpha"], 1e-6)
        self.assertLessEqual(arm["beta"], 1e6)
        self.assertGreaterEqual(arm["beta"], 1e-6)

        set_setting(self.conn, "proactivity.bandit.cold_start", "0")
        high = proactivity.add_candidate(
            self.conn,
            "task",
            "Very urgent",
            {},
            relevance=9.0,
            urgency=9.0,
            actionability=9.0,
            novelty=9.0,
            now=NOON,
        )
        self.assertGreaterEqual(high["score"], 0.0)
        self.assertLessEqual(high["score"], 1.0)
        self.assertEqual(high["score"], 1.0)
        low = proactivity.add_candidate(
            self.conn,
            "task",
            "Not urgent",
            {},
            relevance=-5.0,
            urgency=-5.0,
            actionability=-5.0,
            novelty=-5.0,
            now=NOON,
        )
        self.assertEqual(low["score"], 0.0)

    def test_weights_versions_rollback_and_audit(self):
        weights_v2 = {
            "relevance": 0.4,
            "urgency": 0.3,
            "actionability": 0.2,
            "novelty": 0.1,
        }
        updated = proactivity.update_weights(self.conn, weights_v2)
        self.assertEqual(updated["version"], 2)
        self.assertEqual(proactivity.active_weights(self.conn)["version"], 2)
        self.assertEqual(self._audit_count("proactivity.weights_updated"), 1)
        stored = self.conn.execute(
            "SELECT weights_json FROM proactivity_weights WHERE version = 2"
        ).fetchone()["weights_json"]
        rolled = proactivity.rollback_weights(self.conn, 1)
        self.assertEqual(rolled["version"], 1)
        original = self.conn.execute(
            "SELECT weights_json FROM proactivity_weights WHERE version = 1"
        ).fetchone()["weights_json"]
        self.assertEqual(rolled["weights_json"], original)
        self.assertTrue(rolled["active"])
        self.assertEqual(proactivity.active_weights(self.conn)["version"], 1)
        self.assertEqual(self._audit_count("proactivity.weights_rolled_back"), 1)
        self.assertNotEqual(original, stored)

        with self.assertRaises(NotFoundError):
            proactivity.rollback_weights(self.conn, 99)
        with self.assertRaises(ValidationError):
            proactivity.rollback_weights(self.conn, -1)
        with self.assertRaises(ValidationError):
            proactivity.rollback_weights(self.conn, 1)
        with self.assertRaises(ValidationError):
            proactivity.update_weights(self.conn, weights_v2, version=1)
        self.assertEqual(self._audit_count("proactivity.weights_rolled_back"), 1)

    def test_bandit_contributions_scale_when_raw_score_exceeds_one(self):
        proactivity.update_weights(
            self.conn,
            {
                "relevance": 2.0,
                "urgency": 0.0,
                "actionability": 0.0,
                "novelty": 0.0,
            },
        )
        set_setting(self.conn, "proactivity.bandit.cold_start", "0")
        candidate = proactivity.add_candidate(
            self.conn,
            "task",
            "Overweighted",
            {},
            relevance=1.0,
            urgency=0.0,
            actionability=0.0,
            novelty=0.0,
            now=NOON,
        )
        self.assertEqual(candidate["score"], 1.0)
        explained = proactivity.explain(self.conn, candidate["id"])
        self.assertEqual(explained["formula"], "bandit")
        self.assertEqual(explained["score"], 1.0)
        self.assertLessEqual(
            abs(explained["score"] - sum(explained["contributions"].values())),
            1e-3,
        )
        self.assertAlmostEqual(
            sum(explained["contributions"].values()), 1.0, delta=1e-3
        )
        self.assertGreaterEqual(explained["score"], 0.0)
        self.assertLessEqual(explained["score"], 1.0)

    def test_negative_raw_bandit_contributions_are_clamped(self):
        set_setting(self.conn, "proactivity.bandit.cold_start", "0")
        candidate = proactivity.add_candidate(
            self.conn,
            "task",
            "Negative features",
            {},
            relevance=-5.0,
            urgency=-5.0,
            actionability=-5.0,
            novelty=-5.0,
            now=NOON,
        )
        self.assertEqual(candidate["score"], 0.0)
        explained = proactivity.explain(self.conn, candidate["id"])
        self.assertEqual(explained["formula"], "bandit")
        self.assertEqual(explained["score"], 0.0)
        self.assertLessEqual(
            abs(explained["score"] - sum(explained["contributions"].values())),
            1e-3,
        )
        self.assertLessEqual(
            abs(explained["score"] - explained["feature_sum"]), 1e-3
        )

    def test_cold_start_and_safety_kind_clamp_out_of_range_features(self):
        set_setting(self.conn, "proactivity.bandit.cold_start", "50")
        cold_high = proactivity.add_candidate(
            self.conn,
            "task",
            "Cold high",
            {},
            relevance=9.0,
            urgency=9.0,
            actionability=9.0,
            novelty=9.0,
            now=NOON,
        )
        cold_low = proactivity.add_candidate(
            self.conn,
            "task",
            "Cold low",
            {},
            relevance=-5.0,
            urgency=-5.0,
            actionability=-5.0,
            novelty=-5.0,
            now=NOON,
        )
        for candidate, expected in ((cold_high, 1.0), (cold_low, 0.0)):
            self.assertEqual(candidate["score"], expected)
            explained = proactivity.explain(self.conn, candidate["id"])
            self.assertEqual(explained["formula"], "cold-start")
            self.assertEqual(explained["score"], expected)
            self.assertLessEqual(
                abs(explained["score"] - sum(explained["contributions"].values())),
                1e-3,
            )
            self.assertLessEqual(
                abs(explained["score"] - explained["feature_sum"]), 1e-3
            )

        set_setting(self.conn, "proactivity.bandit.cold_start", "0")
        for title, value, expected in (
            ("Safety high", 9.0, 1.0),
            ("Safety low", -5.0, 0.0),
        ):
            candidate = proactivity.add_candidate(
                self.conn,
                "approval",
                title,
                {},
                relevance=value,
                urgency=value,
                actionability=value,
                novelty=value,
                now=NOON,
            )
            self.assertEqual(candidate["score"], expected)
            explained = proactivity.explain(self.conn, candidate["id"])
            self.assertEqual(explained["formula"], "cold-start")
            self.assertEqual(explained["fallback_reason"], "safety-kind")
            self.assertEqual(explained["score"], expected)
            self.assertLessEqual(
                abs(explained["score"] - sum(explained["contributions"].values())),
                1e-3,
            )
            self.assertLessEqual(
                abs(explained["score"] - explained["feature_sum"]), 1e-3
            )

    def test_safety_kind_never_explores_or_pulls_an_arm(self):
        self.conn.execute(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, created_at, updated_at)"
            " VALUES('run-1', 'x', 'note.write', '{}', 'pending_approval', 'write', 'allow', ?, ?)",
            (NOON.isoformat(), NOON.isoformat()),
        )
        self.conn.commit()
        set_setting(self.conn, "proactivity.bandit.cold_start", "0")
        candidates = proactivity.generate_candidates(self.conn, now=NOON)
        approval = [item for item in candidates if item["kind"] == "approval"]
        self.assertEqual(len(approval), 1)
        explained = proactivity.explain(self.conn, approval[0]["id"])
        self.assertEqual(explained["formula"], "cold-start")
        self.assertEqual(explained["fallback_reason"], "safety-kind")
        self.assertIsNone(explained["sampled_value"])
        self.assertEqual(explained["arm_id"], "approval|afternoon|desktop")
        row = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?",
            ("approval|afternoon|desktop",),
        ).fetchone()
        self.assertIsNone(row)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) AS n FROM proactivity_arms").fetchone()["n"], 0
        )

    def test_corrupt_arm_resets_and_explains_reason(self):
        _, candidate = self._signal_candidate()
        arm_id = "signal:note|afternoon|desktop"
        self.conn.execute(
            "UPDATE proactivity_arms SET alpha = 'oops' WHERE arm_id = ?", (arm_id,)
        )
        self.conn.commit()
        proactivity.add_candidate(
            self.conn, "signal:note", "Second", {}, now=NOON
        )
        arm = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?", (arm_id,)
        ).fetchone()
        self.assertAlmostEqual(arm["alpha"], 1.0)
        self.assertAlmostEqual(arm["beta"], 1.0)
        self.assertEqual(arm["pulls"], 0)
        self.assertEqual(self._audit_count("proactivity.arm_reset"), 1)

        self.conn.execute(
            "UPDATE proactivity_arms SET pulls = -3 WHERE arm_id = ?", (arm_id,)
        )
        self.conn.commit()
        explained = proactivity.explain(self.conn, candidate["id"])
        self.assertEqual(explained["reset_reason"], "negative pulls")
        self.assertEqual(explained["arm"]["reset_reason"], "negative pulls")
        self.assertEqual(self._audit_count("proactivity.arm_reset"), 2)
        arm = self.conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?", (arm_id,)
        ).fetchone()
        self.assertEqual(arm["pulls"], 0)
        self.assertAlmostEqual(arm["alpha"], 1.0)

    def test_hard_constraints_win_with_high_reward_arm(self):
        _, first = self._signal_candidate("High one")
        arm_id = "signal:note|afternoon|desktop"
        self.conn.execute(
            "UPDATE proactivity_arms SET alpha = 50.0, beta = 1.0, pulls = 60 WHERE arm_id = ?",
            (arm_id,),
        )
        self.conn.commit()

        night = proactivity.proactive(self.conn, now=NIGHT, deliver=True)
        self.assertTrue(night["deferred"])
        self.assertEqual(night["deferred_reason"], "quiet")
        self.assertEqual(night["selected"], [])
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NIGHT)["sent"], 0
        )

        self.conn.execute(
            "UPDATE budgets SET sent = 0, max_sent = 0 WHERE date = ?",
            (NOON.date().isoformat(),),
        )
        self.conn.commit()
        full = proactivity.proactive(self.conn, now=NOON, deliver=True)
        self.assertTrue(full["deferred"])
        self.assertEqual(full["deferred_reason"], "budget-full")
        self.assertEqual(full["selected"], [])
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NOON)["sent"], 0
        )

        self.conn.execute(
            "INSERT INTO tasks(id, title, status, due, created_at, updated_at) VALUES('t1', 'Ship it', 'open', ?, ?, ?)",
            (NOON.date().isoformat(), NOON.isoformat(), NOON.isoformat()),
        )
        self.conn.commit()
        self.conn.execute(
            "UPDATE budgets SET sent = 0, max_sent = 3 WHERE date = ?",
            (NOON.date().isoformat(),),
        )
        self.conn.commit()
        set_setting(self.conn, "proactivity.min_score", "0.5")
        _, second = self._signal_candidate("High two")
        proactivity.feedback(self.conn, first["id"], "mute")
        # A new signal candidate of the muted kind must not be delivered; the
        # safe task candidate wins as the fallback.
        _, third = self._signal_candidate("High three")
        self.conn.execute("UPDATE candidates SET status = 'new' WHERE id = ?", (second["id"],))
        self.conn.execute("UPDATE candidates SET status = 'new' WHERE id = ?", (third["id"],))
        self.conn.commit()
        delivered = proactivity.proactive(self.conn, now=NOON, deliver=True)
        self.assertFalse(delivered["deferred"])
        self.assertTrue(delivered["selected"])
        self.assertTrue(all(item["kind"] != "signal:note" for item in delivered["selected"]))
        self.assertTrue(any(item["kind"] == "task" for item in delivered["selected"]))
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NOON)["sent"], 1
        )

    def test_muted_kind_defers_with_reason(self):
        _, first = self._signal_candidate("Mute one")
        proactivity.feedback(self.conn, first["id"], "mute")
        _, second = self._signal_candidate("Mute two")
        result = proactivity.proactive(self.conn, now=NOON, deliver=True)
        self.assertTrue(result["deferred"])
        self.assertEqual(result["deferred_reason"], "muted")
        self.assertEqual(result["selected"], [])
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NOON)["sent"], 0
        )

    def test_cli_weights_explain_and_errors(self):
        home = self.home / "bandit-home"
        code, out, err = _run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        code, out, err = _run_cli(
            [
                "--home", str(home), "--json", "signal", "add",
                "--source", "demo", "--kind", "note",
                "--payload", '{"title":"Review launch"}',
            ]
        )
        self.assertEqual(code, 0, err)
        code, out, err = _run_cli(["--home", str(home), "--json", "proactive"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["candidates"])
        candidate_id = [
            item for item in result["candidates"] if item["kind"] == "signal:note"
        ][0]["id"]
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "proactive", "explain", candidate_id]
        )
        self.assertEqual(code, 0, err)
        explained = json.loads(out)
        self.assertEqual(explained["formula"], "cold-start")
        self.assertEqual(explained["weights_version"], 1)
        self.assertIsNone(explained["sampled_value"])
        self.assertAlmostEqual(
            sum(explained["contributions"].values()), explained["score"], delta=1e-3
        )
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "proactive", "weights"]
        )
        self.assertEqual(code, 0, err)
        active = json.loads(out)
        self.assertEqual(active["version"], 1)
        self.assertTrue(active["active"])
        self.assertEqual(
            set(active["weights"]), {"relevance", "urgency", "actionability", "novelty"}
        )
        self.assertIn("created_at", active)

        conn = connect(home / "daythread.db")
        try:
            proactivity.update_weights(
                conn,
                {
                    "relevance": 0.4,
                    "urgency": 0.3,
                    "actionability": 0.2,
                    "novelty": 0.1,
                },
            )
            v1_json = conn.execute(
                "SELECT weights_json FROM proactivity_weights WHERE version = 1"
            ).fetchone()["weights_json"]
        finally:
            conn.close()
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "proactive", "weights", "--rollback", "1"]
        )
        self.assertEqual(code, 0, err)
        rolled = json.loads(out)
        self.assertEqual(rolled["version"], 1)
        self.assertEqual(rolled["weights_json"], v1_json)
        conn = connect(home / "daythread.db")
        try:
            actions = [
                row["action"]
                for row in conn.execute(
                    "SELECT action FROM audit WHERE action LIKE 'proactivity.weights_%'"
                ).fetchall()
            ]
        finally:
            conn.close()
        self.assertIn("proactivity.weights_updated", actions)
        self.assertIn("proactivity.weights_rolled_back", actions)

        code, out, err = _run_cli(
            ["--home", str(home), "proactive", "weights", "--rollback", "99"]
        )
        self.assertNotEqual(code, 0)
        code, out, err = _run_cli(
            ["--home", str(home), "proactive", "explain", "0" * 32]
        )
        self.assertNotEqual(code, 0)


class SignalPipelineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def _count(self):
        return self.conn.execute("SELECT COUNT(*) AS n FROM signals").fetchone()["n"]

    def test_envelope_validation_and_migration(self):
        envelope = proactivity.ingest_signal(
            self.conn,
            "demo",
            "note",
            {"title": "Review launch"},
            dedupe_key="event-1",
            subject="Maya",
            object="Deck",
            urgency=0.7,
            links={"source": "calendar"},
            now=NOON,
        )
        for key in (
            "id", "source", "kind", "ts", "subject", "object", "urgency",
            "taint", "dedupe_key", "payload", "links", "status", "error", "attempts",
        ):
            self.assertIn(key, envelope)
        self.assertEqual(envelope["status"], "pending")
        self.assertEqual(envelope["attempts"], 0)
        self.assertEqual(envelope["urgency"], 0.7)
        self.assertEqual(envelope["subject"], "Maya")
        self.assertEqual(envelope["links"]["source"], "calendar")
        self.assertRegex(envelope["id"], r"^[0-9a-f]{32}$")

        before = self._count()
        bad_calls = [
            lambda: proactivity.ingest_signal(self.conn, "demo", "note", ["x"], now=NOON),
            lambda: proactivity.ingest_signal(self.conn, "demo", "note", {"x": {1, 2}}, now=NOON),
            lambda: proactivity.ingest_signal(self.conn, "", "note", {}, now=NOON),
            lambda: proactivity.ingest_signal(self.conn, "demo", "  ", {}, now=NOON),
            lambda: proactivity.ingest_signal(
                self.conn, "demo", "note", {"title": "x"}, dedupe_key="k" * 129, now=NOON
            ),
            lambda: proactivity.ingest_signal(
                self.conn, "demo", "note", {"title": "x"}, urgency=1.5, now=NOON
            ),
            lambda: proactivity.ingest_signal(
                self.conn, "demo", "note", {"title": "x"}, urgency=-0.1, now=NOON
            ),
            lambda: proactivity.ingest_signal(
                self.conn, "demo", "note", {"title": "x"}, urgency="high", now=NOON
            ),
            lambda: proactivity.ingest_signal(
                self.conn, "demo", "note", {"title": "x"}, urgency=True, now=NOON
            ),
        ]
        for call in bad_calls:
            with self.assertRaises(ValidationError):
                call()
        self.assertEqual(self._count(), before)
        set_setting(self.conn, "proactivity.signal_max_payload_bytes", "10")
        with self.assertRaises(ValidationError):
            proactivity.ingest_signal(
                self.conn, "demo", "note", {"title": "x" * 100}, now=NOON
            )
        self.assertEqual(self._count(), before)
        set_setting(self.conn, "proactivity.signal_max_payload_bytes", "65536")

        path = self.home / "legacy-signals.sqlite"
        legacy_conn = connect(path)
        try:
            legacy = [m for m in migrations.MIGRATIONS if m.version <= 53]
            self.assertEqual(migrations.migrate(legacy_conn, target=53, migrations=legacy), 53)
            legacy_conn.execute(
                "INSERT INTO signals(id, source, kind, payload, ts, taint, dedupe_key, processed)"
                " VALUES('sig-processed', 'demo', 'note', '{}', ?, 'trusted', 'a', 1)",
                (NOON.isoformat(),),
            )
            legacy_conn.execute(
                "INSERT INTO signals(id, source, kind, payload, ts, taint, dedupe_key, processed)"
                " VALUES('sig-pending', 'demo', 'note', '{}', ?, 'trusted', 'b', 0)",
                (NOON.isoformat(),),
            )
            legacy_conn.commit()
            self.assertEqual(migrations.migrate(legacy_conn), migrations.LATEST_VERSION)
            columns = {
                row["name"]
                for row in legacy_conn.execute("PRAGMA table_info(signals)").fetchall()
            }
            for name in (
                "subject", "object", "urgency", "links_json", "status", "error",
                "attempts", "claimed_at",
            ):
                self.assertIn(name, columns)
            rows = {
                row["id"]: row
                for row in legacy_conn.execute("SELECT * FROM signals").fetchall()
            }
            self.assertEqual(rows["sig-processed"]["status"], "processed")
            self.assertEqual(rows["sig-pending"]["status"], "pending")
            indexes = {
                row["name"]
                for row in legacy_conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'signals'"
                ).fetchall()
            }
            for name in ("idx_signals_status_ts", "idx_signals_dedupe", "idx_signals_processed"):
                self.assertIn(name, indexes)
        finally:
            legacy_conn.close()

    def test_dedupe_window_and_duplicate_counter(self):
        first = proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "One"}, dedupe_key="opaque-key", now=NOON
        )
        near = proactivity.ingest_signal(
            self.conn,
            "demo",
            "note",
            {"title": "One"},
            dedupe_key="opaque-key",
            now=NOON + timedelta(hours=23, minutes=59),
        )
        self.assertEqual(near["id"], first["id"])
        self.assertEqual(self._count(), 1)
        self.assertEqual(proactivity.list_signals(self.conn)[0]["dedupe_key"], "opaque-key")
        after = proactivity.ingest_signal(
            self.conn,
            "demo",
            "note",
            {"title": "One"},
            dedupe_key="opaque-key",
            now=NOON + timedelta(hours=24, minutes=1),
        )
        self.assertNotEqual(after["id"], first["id"])
        self.assertEqual(self._count(), 2)
        self.assertEqual(proactivity.obs.snapshot(self.conn)["signals.duplicates"], 1)

        secret = "AKIAIOSFODNN7EXAMPLE"
        proactivity.ingest_signal(
            self.conn,
            "demo",
            "note",
            {"title": "secret", "token": secret},
            dedupe_key="caller-key",
            now=NOON,
        )
        stored = self.conn.execute(
            "SELECT dedupe_key FROM signals WHERE ts = ? AND dedupe_key = 'caller-key'",
            (NOON.isoformat(),),
        ).fetchone()
        self.assertIsNotNone(stored)
        self.assertNotIn(secret, stored["dedupe_key"])

    def test_entity_link_taint_and_entity_error_dlq(self):
        entity = entities.create_entity(self.conn, "person", "Maya Chen")
        entities.add_alias(
            self.conn, entity["id"], "maya@example.com", confidence=0.9
        )
        entities_before = self.conn.execute(
            "SELECT COUNT(*) AS n FROM entities"
        ).fetchone()["n"]
        signal = proactivity.ingest_signal(
            self.conn,
            "demo",
            "note",
            {"title": "Maya deck"},
            dedupe_key="maya",
            subject="maya@example.com",
            object="Unknown Person",
            now=NOON,
        )
        candidates = proactivity.generate_candidates(self.conn, now=NOON)
        self.assertTrue(
            any(
                item["kind"] == "signal:note" and item["title"] == "Maya deck"
                for item in candidates
            )
        )
        processed = proactivity.get_signal(self.conn, signal["id"])
        self.assertEqual(processed["status"], "processed")
        self.assertEqual(processed["processed"], 1)
        self.assertEqual(processed["attempts"], 1)
        subject = processed["links"]["subject"]
        self.assertFalse(subject["unresolved"])
        self.assertEqual(subject["entity_id"], entity["id"])
        self.assertEqual(subject["type"], "person")
        self.assertAlmostEqual(subject["confidence"], 0.9)
        obj = processed["links"]["object"]
        self.assertTrue(obj["unresolved"])
        self.assertEqual(obj["value"], "Unknown Person")
        self.assertEqual(obj["raw"], "Unknown Person")
        self.assertGreaterEqual(obj["confidence"], 0.0)
        self.assertLessEqual(obj["confidence"], 1.0)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) AS n FROM entities").fetchone()["n"],
            entities_before,
        )

        untrusted = proactivity.ingest_signal(
            self.conn,
            "webhook",
            "note",
            {"title": "Untrusted event"},
            dedupe_key="untrusted",
            taint="untrusted",
            now=NOON,
        )
        untrusted_candidates = proactivity.generate_candidates(self.conn, now=NOON)
        untrusted_candidate = [
            item for item in untrusted_candidates
            if item["kind"] == "signal:note" and item["title"] == "Untrusted event"
        ][0]
        self.assertEqual(untrusted_candidate["taint"], "untrusted")
        stored = self.conn.execute(
            "SELECT taint FROM candidates WHERE id = ?", (untrusted_candidate["id"],)
        ).fetchone()
        self.assertEqual(stored["taint"], "untrusted")
        self.assertEqual(
            proactivity.get_signal(self.conn, untrusted["id"])["status"], "processed"
        )

        broken = proactivity.ingest_signal(
            self.conn,
            "demo",
            "note",
            {"title": "Broken link"},
            dedupe_key="broken",
            subject="maya@example.com",
            now=NOON + timedelta(minutes=1),
        )
        with mock.patch(
            "daythread.proactivity.entities.resolve_alias",
            side_effect=ValueError("alias broken"),
        ):
            proactivity.generate_candidates(self.conn, now=NOON + timedelta(minutes=1))
        failed = proactivity.get_signal(self.conn, broken["id"])
        self.assertEqual(failed["status"], "dlq")
        self.assertEqual(failed["error"], "entity-link-failed")
        self.assertEqual(failed["attempts"], 1)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) AS n FROM entities").fetchone()["n"],
            entities_before,
        )

    def test_backpressure_dlq_resume_and_retry(self):
        set_setting(self.conn, "proactivity.signal_queue_max", "2")
        first = proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "Queued one"}, dedupe_key="q1", now=NOON
        )
        second = proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "Queued two"}, dedupe_key="q2", now=NOON
        )
        with self.assertRaises(PolicyDeniedError) as caught:
            proactivity.ingest_signal(
                self.conn, "demo", "note", {"title": "Overflow"}, dedupe_key="q3", now=NOON
            )
        self.assertIn("signal queue is full", str(caught.exception))
        with self.assertRaises(proactivity.SignalQueueFullError):
            proactivity.ensure_signal_capacity(self.conn, 1)
        self.assertTrue(
            issubclass(proactivity.SignalQueueFullError, PolicyDeniedError)
        )
        pending = [
            row["id"]
            for row in self.conn.execute(
                "SELECT id FROM signals WHERE status = 'pending' ORDER BY ts, id"
            ).fetchall()
        ]
        self.assertEqual(set(pending), {first["id"], second["id"]})
        self.assertEqual(len(proactivity.list_signals(self.conn)), 2)
        set_setting(self.conn, "proactivity.signal_queue_max", "1000")

        malformed = proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "Corrupt me"}, dedupe_key="bad", now=NOON
        )
        self.conn.execute("UPDATE signals SET payload = 'not-json' WHERE id = ?", (malformed["id"],))
        self.conn.commit()
        proactivity.generate_candidates(self.conn, now=NOON)
        failed = proactivity.get_signal(self.conn, malformed["id"])
        self.assertEqual(failed["status"], "dlq")
        self.assertEqual(failed["error"], "bad-payload")
        self.assertGreaterEqual(failed["attempts"], 1)
        self.assertGreaterEqual(proactivity.obs.snapshot(self.conn)["signals.dlq"], 1)

        resume = proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "Resume me"}, dedupe_key="resume", now=NOON
        )
        proactivity.generate_candidates(self.conn, now=NOON)
        def count():
            return self.conn.execute(
                "SELECT COUNT(*) AS n FROM candidates WHERE title = 'Resume me'"
            ).fetchone()["n"]

        self.assertEqual(count(), 1)
        self.assertEqual(proactivity.get_signal(self.conn, resume["id"])["status"], "processed")
        stale = (NOON - timedelta(seconds=600)).isoformat()
        self.conn.execute(
            "UPDATE signals SET status = 'processing', processed = 0, claimed_at = ?, attempts = 1 WHERE id = ?",
            (stale, resume["id"]),
        )
        self.conn.commit()
        proactivity.generate_candidates(self.conn, now=NOON)
        resumed = proactivity.get_signal(self.conn, resume["id"])
        self.assertEqual(resumed["status"], "processed")
        self.assertEqual(resumed["attempts"], 2)
        self.assertEqual(count(), 1)

        maxed = proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "Maxed"}, dedupe_key="max", now=NOON
        )
        self.conn.execute(
            "UPDATE signals SET status = 'processing', processed = 0, claimed_at = ?, attempts = 3 WHERE id = ?",
            (stale, maxed["id"]),
        )
        self.conn.commit()
        proactivity.generate_candidates(self.conn, now=NOON)
        self.assertEqual(proactivity.get_signal(self.conn, maxed["id"])["status"], "dlq")

        retry_sig = proactivity.ingest_signal(
            self.conn,
            "demo",
            "note",
            {"title": "Retry event"},
            dedupe_key="retry",
            subject="maya@example.com",
            now=NOON + timedelta(minutes=5),
        )
        with mock.patch(
            "daythread.proactivity.entities.resolve_alias",
            side_effect=ValueError("alias broken"),
        ):
            proactivity.generate_candidates(self.conn, now=NOON + timedelta(minutes=5))
        dead = proactivity.get_signal(self.conn, retry_sig["id"])
        self.assertEqual(dead["status"], "dlq")
        self.assertEqual(dead["error"], "entity-link-failed")
        retried = proactivity.retry_signal(self.conn, retry_sig["id"])
        self.assertEqual(retried["status"], "processed")
        self.assertEqual(retried["processed"], 1)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) AS n FROM audit WHERE action = 'signal.replayed' AND target = ?",
                (retry_sig["id"],),
            ).fetchone()["n"],
            1,
        )
        self.assertGreaterEqual(proactivity.obs.snapshot(self.conn)["signals.replayed"], 1)
        with self.assertRaises(NotFoundError):
            proactivity.retry_signal(self.conn, retry_sig["id"])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) AS n FROM audit WHERE action = 'signal.replayed' AND target = ?",
                (retry_sig["id"],),
            ).fetchone()["n"],
            1,
        )
        with self.assertRaises(NotFoundError):
            proactivity.retry_signal(self.conn, "0" * 32)
        pending_sig = proactivity.ingest_signal(
            self.conn, "demo", "note", {"title": "Still pending"}, dedupe_key="p", now=NOON
        )
        with self.assertRaises(NotFoundError):
            proactivity.retry_signal(self.conn, pending_sig["id"])

    def test_cli_signal_list_show_retry(self):
        home = self.home / "signal-home"
        code, out, err = _run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        secret = "AKIAIOSFODNN7EXAMPLE"
        payload = json.dumps({"title": "Secret event", "token": secret})
        code, out, err = _run_cli(
            [
                "--home", str(home), "--json", "signal", "add",
                "--source", "demo", "--kind", "note", "--payload", payload,
            ]
        )
        self.assertEqual(code, 0, err)
        signal_id = json.loads(out)["id"]
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "signal", "show", signal_id]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(secret, out)
        self.assertIn("[REDACTED", out)
        shown = json.loads(out)
        self.assertEqual(shown["id"], signal_id)
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "signal", "list", "--status", "pending"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn(signal_id, [item["id"] for item in json.loads(out)])
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "signal", "list", "--unprocessed"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn(signal_id, [item["id"] for item in json.loads(out)])
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "signal", "list", "--status", "dlq"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])
        code, out, err = _run_cli(
            ["--home", str(home), "signal", "show", "0" * 32]
        )
        self.assertNotEqual(code, 0)

        retry_sig = json.loads(
            _run_cli(
                [
                    "--home", str(home), "--json", "signal", "add",
                    "--source", "demo", "--kind", "note",
                    "--payload", '{"title":"Retry me"}',
                ]
            )[1]
        )["id"]
        conn = sqlite3.connect(str(home / "daythread.db"))
        try:
            conn.execute(
                "UPDATE signals SET status = 'dlq', error = 'bad-payload' WHERE id = ?",
                (retry_sig,),
            )
            conn.commit()
        finally:
            conn.close()
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "signal", "list", "--status", "dlq"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn(retry_sig, [item["id"] for item in json.loads(out)])
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "signal", "retry", retry_sig]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "processed")
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "signal", "retry", retry_sig]
        )
        self.assertNotEqual(code, 0)
        code, out, err = _run_cli(
            ["--home", str(home), "signal", "retry", "0" * 32]
        )
        self.assertNotEqual(code, 0)

    def test_cli_signal_queue_full_uses_policy_exit_code(self):
        home = self.home / "queue-full-home"
        code, out, err = _run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        conn = connect(home / "daythread.db")
        try:
            set_setting(conn, "proactivity.signal_queue_max", "0")
        finally:
            conn.close()
        code, out, err = _run_cli(
            [
                "--home", str(home), "--json", "signal", "add",
                "--source", "demo", "--kind", "note",
                "--payload", '{"title":"Overflow"}',
            ]
        )
        self.assertEqual(code, 5, err)
        self.assertIn("policy_denied", err)


class ProactivityBudgetV2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def test_channel_budget_allows_two_and_refuses_third(self):
        set_setting(self.conn, "proactivity.max_per_day.desktop", "2")
        proactivity.record_interrupt(self.conn, NOON, channel="desktop")
        proactivity.record_interrupt(self.conn, NOON, channel="desktop")
        with self.assertRaises(ValidationError) as ctx:
            proactivity.record_interrupt(self.conn, NOON, channel="desktop")
        message = str(ctx.exception)
        self.assertIn("budget exhausted", message)
        self.assertIn("desktop", message)
        budget = proactivity.ensure_budget(self.conn, NOON, channel="desktop")
        self.assertEqual(budget["sent"], 2)
        self.assertEqual(budget["max_sent"], 2)
        self.assertEqual(budget["channel"], "desktop")

    def test_channel_counters_are_independent(self):
        set_setting(self.conn, "proactivity.max_per_day.desktop", "0")
        with self.assertRaises(ValidationError):
            proactivity.record_interrupt(self.conn, NOON, channel="desktop")
        set_setting(self.conn, "proactivity.max_per_day.email", "1")
        self.assertTrue(proactivity.can_interrupt(self.conn, NOON, channel="im"))
        proactivity.record_interrupt(self.conn, NOON, channel="email")
        self.assertFalse(proactivity.can_interrupt(self.conn, NOON, channel="email"))
        with self.assertRaises(ValidationError):
            proactivity.record_interrupt(self.conn, NOON, channel="email")
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NOON, channel="email")["sent"], 1
        )
        self.assertTrue(proactivity.can_interrupt(self.conn, NOON, channel="im"))
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NOON, channel="desktop")["sent"], 0
        )
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NOON, channel="im")["sent"], 0
        )
        self.assertEqual(
            proactivity.ensure_budget(self.conn, NOON, channel="im")["max_sent"], 3
        )

    def test_channel_falls_back_to_global_budget(self):
        set_setting(self.conn, "proactivity.max_per_day", "2")
        self.assertTrue(proactivity.can_interrupt(self.conn, NOON, channel="email"))
        budget = proactivity.ensure_budget(self.conn, NOON, channel="email")
        self.assertEqual(budget["channel"], "email")
        self.assertEqual(budget["max_sent"], 2)
        self.conn.execute("DELETE FROM budgets WHERE channel = 'email'")
        self.conn.commit()
        set_setting(self.conn, "proactivity.max_per_day.email", "1")
        proactivity.record_interrupt(self.conn, NOON, channel="email")
        self.assertFalse(proactivity.can_interrupt(self.conn, NOON, channel="email"))
        with self.assertRaises(ValidationError):
            proactivity.record_interrupt(self.conn, NOON, channel="email")

    def test_invalid_channel_budget_value_names_key(self):
        for raw in ("two", "-1"):
            set_setting(self.conn, "proactivity.max_per_day.desktop", raw)
            with self.assertRaises(ValidationError) as ctx:
                proactivity.ensure_budget(self.conn, NOON, channel="desktop")
            message = str(ctx.exception)
            self.assertIn("proactivity.max_per_day.desktop", message)
            self.assertIn(raw, message)

    def test_unknown_channel_is_rejected(self):
        for call in (
            lambda: proactivity.ensure_budget(self.conn, NOON, channel="slack"),
            lambda: proactivity.record_interrupt(self.conn, NOON, channel="slack"),
            lambda: proactivity.can_interrupt(self.conn, NOON, channel="slack"),
            lambda: proactivity.proactive(self.conn, now=NOON, channel="slack"),
        ):
            with self.assertRaises(ValidationError) as ctx:
                call()
            message = str(ctx.exception)
            self.assertIn("slack", message)
            for channel in ("desktop", "email", "im"):
                self.assertIn(channel, message)

    def test_channel_counter_survives_reconnect(self):
        set_setting(self.conn, "proactivity.max_per_day.desktop", "2")
        proactivity.record_interrupt(self.conn, NOON, channel="desktop")
        proactivity.record_interrupt(self.conn, NOON, channel="desktop")
        self.conn.close()
        self.conn = connect(self.db_path)
        budget = proactivity.ensure_budget(self.conn, NOON, channel="desktop")
        self.assertEqual(budget["sent"], 2)
        self.assertFalse(proactivity.can_interrupt(self.conn, NOON, channel="desktop"))

    def test_budget_channel_migration_preserves_legacy_row(self):
        legacy = connect(Path(self.tmp.name) / "legacy.sqlite")
        try:
            migrations.migrate(legacy, target=55, snapshot=False)
            legacy.execute(
                "INSERT INTO budgets(date, sent, max_sent) VALUES(?, ?, ?)",
                (NOON.date().isoformat(), 2, 3),
            )
            legacy.commit()
            self.assertEqual(
                migrations.migrate(legacy, snapshot=False), migrations.LATEST_VERSION
            )
            row = legacy.execute(
                "SELECT * FROM budgets WHERE date = ?", (NOON.date().isoformat(),)
            ).fetchone()
            self.assertEqual(row["channel"], "desktop")
            self.assertEqual(row["sent"], 2)
            self.assertEqual(row["max_sent"], 3)
            budget = proactivity.ensure_budget(legacy, NOON, channel="desktop")
            self.assertEqual(budget["sent"], 2)
            other = proactivity.ensure_budget(legacy, NOON, channel="email")
            self.assertEqual(other["sent"], 0)
        finally:
            legacy.close()

    def test_cli_proactive_accepts_channel_and_keeps_default(self):
        home = self.home / "budget-cli-home"
        code, out, err = _run_cli(["--home", str(home), "init"])
        self.assertEqual(code, 0, err)
        code, out, err = _run_cli(
            ["--home", str(home), "config", "set", "proactivity.max_per_day.email", "1"]
        )
        self.assertEqual(code, 0, err)
        code, out, err = _run_cli(
            [
                "--home", str(home), "--json", "signal", "add",
                "--source", "demo", "--kind", "note",
                "--payload", '{"title":"Budget channel"}',
            ]
        )
        self.assertEqual(code, 0, err)
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "proactive", "--channel", "email", "--deliver"]
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["budget"]["channel"], "email")
        self.assertEqual(result["budget"]["max_sent"], 1)
        code, out, err = _run_cli(
            ["--home", str(home), "--json", "proactive", "--deliver"]
        )
        self.assertEqual(code, 0, err)
        default = json.loads(out)
        self.assertEqual(default["budget"]["channel"], "desktop")
        self.assertEqual(default["budget"]["max_sent"], 3)
        code, out, err = _run_cli(
            ["--home", str(home), "proactive", "--channel", "im"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("im", out.splitlines()[0])
        self.assertIn("budget:", out.splitlines()[0])


class DigestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        try:
            self.conn.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def _fresh(self, name):
        conn = connect(self.home / (name + ".sqlite"))
        init_db(conn)
        self.addCleanup(conn.close)
        return conn

    def _add(self, conn, cid, score):
        _candidate(
            conn, cid, "note", "Candidate " + cid[0], "new", NOON.isoformat(), score=score
        )

    def _digests(self, conn=None):
        conn = conn or self.conn
        return [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM notifications WHERE kind = 'proactive_digest' ORDER BY ts"
            ).fetchall()
        ]

    def _assert_deferred_no_digest(self, conn, cid, result, reason):
        self.assertTrue(result["deferred"])
        self.assertEqual(result["deferred_reason"], reason)
        self.assertIsNone(result["digest_id"])
        self.assertEqual(self._digests(conn), [])
        self.assertEqual(
            conn.execute(
                "SELECT status FROM candidates WHERE id = ?", (cid,)
            ).fetchone()["status"],
            "new",
        )

    def test_three_candidates_one_digest_lists_exactly_three_ids(self):
        ids = [ch * 32 for ch in "abc"]
        for cid, score in zip(ids, (0.9, 0.8, 0.7)):
            self._add(self.conn, cid, score)
        self.conn.commit()
        result = proactivity.proactive(self.conn, now=NOON, deliver=True)
        rows = self._digests()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["kind"], "proactive_digest")
        self.assertEqual(row["status"], "queued")
        self.assertIsNone(row["delivered_at"])
        self.assertEqual(row["ts"], NOON.isoformat())
        self.assertEqual(row["title"], "Proactive digest (3)")
        self.assertEqual(row["body"].splitlines(), ids)
        self.assertEqual(result["digest_id"], row["id"])
        self.assertEqual([item["id"] for item in result["selected"]], ids)
        self.assertEqual(result["budget"]["sent"], 3)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM briefings WHERE kind = 'proactive'"
            ).fetchone()[0],
            1,
        )
        statuses = {
            item["id"]: item["status"]
            for item in self.conn.execute("SELECT id, status FROM candidates")
        }
        self.assertEqual({statuses[cid] for cid in ids}, {"delivered"})

    def test_digest_is_single_notification(self):
        ids = [ch * 32 for ch in "abc"]
        for cid, score in zip(ids, (0.9, 0.8, 0.7)):
            self._add(self.conn, cid, score)
        self.conn.commit()
        proactivity.proactive(self.conn, now=NOON, deliver=True)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0], 1
        )
        self.assertEqual(len(self._digests()), 1)

    def test_single_candidate_digest(self):
        cid = "a" * 32
        self._add(self.conn, cid, 0.9)
        self.conn.commit()
        result = proactivity.proactive(self.conn, now=NOON, deliver=True)
        rows = self._digests()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Proactive digest (1)")
        self.assertEqual(rows[0]["body"], cid)
        self.assertEqual(result["digest_id"], rows[0]["id"])
        self.assertEqual(
            self.conn.execute(
                "SELECT status FROM candidates WHERE id = ?", (cid,)
            ).fetchone()[0],
            "delivered",
        )

    def test_second_window_digest_lists_only_new_ids(self):
        set_setting(self.conn, "proactivity.max_per_day", "5")
        ids = [ch * 32 for ch in "abc"]
        for cid, score in zip(ids, (0.9, 0.8, 0.7)):
            self._add(self.conn, cid, score)
        self.conn.commit()
        first = proactivity.proactive(self.conn, now=NOON, deliver=True)
        first_row = self.conn.execute(
            "SELECT * FROM notifications WHERE id = ?", (first["digest_id"],)
        ).fetchone()
        self.assertEqual(first_row["body"].splitlines(), ids)
        new_id = "d" * 32
        self._add(self.conn, new_id, 0.6)
        self.conn.commit()
        second = proactivity.proactive(
            self.conn, now=NOON + timedelta(hours=1), deliver=True
        )
        self.assertEqual([item["id"] for item in second["selected"]], [new_id])
        second_row = self.conn.execute(
            "SELECT * FROM notifications WHERE id = ?", (second["digest_id"],)
        ).fetchone()
        self.assertEqual(second_row["title"], "Proactive digest (1)")
        self.assertEqual(second_row["body"].splitlines(), [new_id])
        for cid in ids:
            self.assertNotIn(cid, second_row["body"])
        self.assertEqual(len(self._digests()), 2)
        statuses = {
            item["id"]: item["status"]
            for item in self.conn.execute(
                "SELECT id, status FROM candidates WHERE id IN (?, ?, ?, ?)",
                (*ids, new_id),
            )
        }
        self.assertEqual({statuses[cid] for cid in ids}, {"delivered"})
        self.assertEqual(statuses[new_id], "delivered")

    def test_deferred_and_empty_delivery_create_no_digest(self):
        conn = self._fresh("quiet")
        cid = "a" * 32
        self._add(conn, cid, 0.9)
        conn.commit()
        result = proactivity.proactive(conn, now=NIGHT, deliver=True)
        self._assert_deferred_no_digest(conn, cid, result, "quiet")

        conn = self._fresh("frozen")
        cid = "b" * 32
        self._add(conn, cid, 0.9)
        conn.commit()
        controls.freeze(conn, "proactivity", "digest test")
        conn.commit()
        result = proactivity.proactive(conn, now=NOON, deliver=True)
        self._assert_deferred_no_digest(conn, cid, result, "frozen")

        conn = self._fresh("budget")
        cid = "c" * 32
        self._add(conn, cid, 0.9)
        set_setting(conn, "proactivity.max_per_day", "1")
        proactivity.record_interrupt(conn, NOON, channel="desktop")
        conn.commit()
        result = proactivity.proactive(conn, now=NOON, deliver=True)
        self._assert_deferred_no_digest(conn, cid, result, "budget-full")

        conn = self._fresh("muted")
        muted = "d" * 32
        self._add(conn, muted, 0.9)
        conn.commit()
        proactivity.feedback(conn, muted, "mute")
        cid = "e" * 32
        self._add(conn, cid, 0.8)
        conn.commit()
        result = proactivity.proactive(conn, now=NOON, deliver=True)
        self._assert_deferred_no_digest(conn, cid, result, "muted")

        conn = self._fresh("empty")
        result = proactivity.proactive(conn, now=NOON, deliver=True)
        self.assertFalse(result["deferred"])
        self.assertEqual(result["selected"], [])
        self.assertIsNone(result["digest_id"])
        self.assertEqual(self._digests(conn), [])

    def test_digest_delivered_once_by_notifications_flush(self):
        ids = [ch * 32 for ch in "abc"]
        for cid, score in zip(ids, (0.9, 0.8, 0.7)):
            self._add(self.conn, cid, score)
        self.conn.commit()
        result = proactivity.proactive(self.conn, now=NOON, deliver=True)
        digest_id = result["digest_id"]
        code, out, err = _run_cli(
            ["--home", str(self.home), "notifications", "--json"]
        )
        self.assertEqual(code, 0, err)
        listed = [item for item in json.loads(out) if item["id"] == digest_id]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["kind"], "proactive_digest")
        self.assertEqual(listed[0]["title"], "Proactive digest (3)")
        self.assertEqual(listed[0]["body"].splitlines(), ids)

        count_path = self.home / "count.txt"
        title_path = self.home / "title.txt"
        body_path = self.home / "body.txt"
        runs_path = self.home / "runs.txt"
        script = self.home / "notify.sh"
        script.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$#\" > '{}'\n"
            "printf '%s' \"$1\" > '{}'\n"
            "printf '%s' \"$2\" > '{}'\n"
            "printf x >> '{}'\n"
            "exit 0\n".format(count_path, title_path, body_path, runs_path),
            encoding="utf-8",
        )
        script.chmod(0o755)
        command = [
            "--home", str(self.home), "notifications", "flush",
            "--adapter", "command", "--command", str(script),
            "--preview", "--json",
        ]
        code, out, err = _run_cli(command)
        self.assertEqual(code, 0, err)
        flushed = json.loads(out)
        self.assertEqual(
            (flushed["attempted"], flushed["delivered"], flushed["failed"]),
            (1, 1, 0),
        )
        self.assertEqual(count_path.read_text(encoding="utf-8").strip(), "2")
        self.assertEqual(title_path.read_text(encoding="utf-8"), "Proactive digest (3)")
        self.assertEqual(body_path.read_text(encoding="utf-8").split(), ids)
        self.assertEqual(runs_path.read_text(encoding="utf-8"), "x")
        row = self.conn.execute(
            "SELECT status, delivered_at FROM notifications WHERE id = ?",
            (digest_id,),
        ).fetchone()
        self.assertEqual(row["status"], "delivered")
        self.assertIsNotNone(row["delivered_at"])

        code, out, err = _run_cli(command)
        self.assertEqual(code, 0, err)
        again = json.loads(out)
        self.assertEqual((again["attempted"], again["delivered"]), (0, 0))
        self.assertEqual(runs_path.read_text(encoding="utf-8"), "x")


class QuietTravelCliTest(unittest.TestCase):
    """#716: manage quiet windows and travel periods through helpers and CLI."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.home = Path(self.tmp.name) / "cli-home"
        code, _, err = _run_cli(["--home", str(self.home), "init"])
        self.assertEqual(code, 0, err)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _cli(self, argv, as_json=True):
        prefix = ["--home", str(self.home)] + (["--json"] if as_json else [])
        return _run_cli(prefix + argv)

    def _rows(self, table, path=None):
        conn = connect(path or (self.home / "daythread.db"))
        try:
            return conn.execute(
                "SELECT COUNT(*) AS n FROM {}".format(table)
            ).fetchone()["n"]
        finally:
            conn.close()

    def _assert_validation_error(self, argv, needle):
        code, _, err = self._cli(argv)
        self.assertNotEqual(code, 0, err)
        self.assertNotIn("Traceback", err)
        docs = []
        for line in err.splitlines():
            try:
                docs.append(json.loads(line))
            except ValueError:
                pass
        docs = [d for d in docs if isinstance(d, dict) and d.get("code")]
        self.assertTrue(docs, err)
        self.assertEqual(docs[0]["code"], "validation_error")
        self.assertIn(needle, docs[0]["detail"])

    def test_remove_quiet_window_and_missing_raises(self):
        first = proactivity.add_quiet_window(
            self.conn, "2026-12-20T09:00", "2026-12-20T11:00",
            "America/New_York", "deep work",
        )
        second = proactivity.add_quiet_window(
            self.conn, "2026-12-21T09:00", "2026-12-21T10:00", "UTC", "write"
        )
        removed = proactivity.remove_quiet_window(self.conn, first["id"])
        self.assertEqual(removed, first)
        self.assertEqual(
            (removed["start_utc"], removed["end_utc"]),
            ("2026-12-20T14:00:00Z", "2026-12-20T16:00:00Z"),
        )
        self.assertEqual(
            [r["id"] for r in proactivity.list_quiet_windows(self.conn)],
            [second["id"]],
        )
        with self.assertRaises(ValidationError) as ctx:
            proactivity.remove_quiet_window(self.conn, first["id"])
        self.assertIn(first["id"], str(ctx.exception))
        for bad in ("", None, "missing-id"):
            with self.assertRaises(ValidationError) as ctx:
                proactivity.remove_quiet_window(self.conn, bad)
            self.assertIn(repr(bad), str(ctx.exception))
        self.assertEqual(
            [r["id"] for r in proactivity.list_quiet_windows(self.conn)],
            [second["id"]],
        )
        self.assertEqual(self._rows("quiet_windows", self.db_path), 1)

    def test_remove_travel_period_and_missing_raises(self):
        first = proactivity.add_travel_period(
            self.conn, "2026-12-21", "2026-12-24", "Asia/Tokyo"
        )
        second = proactivity.add_travel_period(
            self.conn, "2026-12-28", "2026-12-30", "UTC"
        )
        removed = proactivity.remove_travel_period(self.conn, first["id"])
        self.assertEqual(removed, first)
        self.assertEqual(
            [r["id"] for r in proactivity.list_travel_periods(self.conn)],
            [second["id"]],
        )
        with self.assertRaises(ValidationError) as ctx:
            proactivity.remove_travel_period(self.conn, first["id"])
        self.assertIn(first["id"], str(ctx.exception))
        for bad in ("", None, "missing-id"):
            with self.assertRaises(ValidationError) as ctx:
                proactivity.remove_travel_period(self.conn, bad)
            self.assertIn(repr(bad), str(ctx.exception))
        self.assertEqual(
            [r["id"] for r in proactivity.list_travel_periods(self.conn)],
            [second["id"]],
        )
        self.assertEqual(self._rows("travel_periods", self.db_path), 1)

    def test_cli_quiet_add_list_remove_json_roundtrip(self):
        code, out, err = self._cli([
            "proactive", "quiet", "add",
            "--local-start", "2026-12-20T09:00",
            "--local-end", "2026-12-20T11:00",
            "--timezone", "America/New_York", "--reason", "deep work",
        ])
        self.assertEqual(code, 0, err)
        created = json.loads(out)
        self.assertEqual(
            set(created), {"id", "start_utc", "end_utc", "timezone", "reason"}
        )
        self.assertTrue(created["id"])
        self.assertEqual(
            (created["start_utc"], created["end_utc"]),
            ("2026-12-20T14:00:00Z", "2026-12-20T16:00:00Z"),
        )
        self.assertEqual(created["timezone"], "America/New_York")
        self.assertEqual(created["reason"], "deep work")
        code, out, err = self._cli(["proactive", "quiet", "list"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [created])
        code, out, err = self._cli(
            ["proactive", "quiet", "remove", "--id", created["id"]]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), created)
        code, out, err = self._cli(["proactive", "quiet", "list"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])
        # Human add/list/remove print the id plus start/end/timezone/reason.
        code, out, err = self._cli([
            "proactive", "quiet", "add",
            "--local-start", "2026-12-22T08:00",
            "--local-end", "2026-12-22T09:00",
            "--timezone", "UTC", "--reason", "focus",
        ], as_json=False)
        self.assertEqual(code, 0, err)
        item_id = out.split()[0]
        for needle in ("2026-12-22T08:00:00Z", "2026-12-22T09:00:00Z", "UTC", "focus"):
            self.assertIn(needle, out)
        code, out, err = self._cli(
            ["proactive", "quiet", "list"], as_json=False
        )
        self.assertEqual(code, 0, err)
        self.assertIn(item_id, out)
        self.assertIn("focus", out)
        code, out, err = self._cli(
            ["proactive", "quiet", "remove", "--id", item_id], as_json=False
        )
        self.assertEqual(code, 0, err)
        self.assertIn(item_id, out)

    def test_cli_travel_add_list_remove_json_roundtrip(self):
        code, out, err = self._cli([
            "proactive", "travel", "add",
            "--start-date", "2026-12-21", "--end-date", "2026-12-24",
            "--timezone", "Asia/Tokyo",
        ])
        self.assertEqual(code, 0, err)
        created = json.loads(out)
        self.assertEqual(set(created), {"id", "start_date", "end_date", "timezone"})
        self.assertTrue(created["id"])
        self.assertEqual(
            (created["start_date"], created["end_date"], created["timezone"]),
            ("2026-12-21", "2026-12-24", "Asia/Tokyo"),
        )
        code, out, err = self._cli(["proactive", "travel", "list"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [created])
        code, out, err = self._cli(
            ["proactive", "travel", "remove", "--id", created["id"]]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), created)
        code, out, err = self._cli(["proactive", "travel", "list"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])
        # Human add/list/remove print the id plus dates and timezone.
        code, out, err = self._cli([
            "proactive", "travel", "add",
            "--start-date", "2026-12-26", "--end-date", "2026-12-27",
            "--timezone", "UTC",
        ], as_json=False)
        self.assertEqual(code, 0, err)
        item_id = out.split()[0]
        for needle in ("2026-12-26", "2026-12-27", "UTC"):
            self.assertIn(needle, out)
        code, out, err = self._cli(["proactive", "travel", "list"], as_json=False)
        self.assertEqual(code, 0, err)
        self.assertIn(item_id, out)
        code, out, err = self._cli(
            ["proactive", "travel", "remove", "--id", item_id], as_json=False
        )
        self.assertEqual(code, 0, err)
        self.assertIn(item_id, out)

    def test_cli_quiet_invalid_fields_name_flag_and_write_no_row(self):
        add = ["proactive", "quiet", "add"]
        base = ["--local-start", "2026-12-20T09:00", "--local-end", "2026-12-20T11:00"]
        cases = [
            (add + base, "--reason"),
            (add + ["--local-end", "2026-12-20T11:00", "--reason", "x"], "--local-start"),
            (add + ["--local-start", "2026-12-20T09:00", "--reason", "x"], "--local-end"),
            (["proactive", "quiet", "remove"], "--id"),
            (["proactive", "quiet", "bogus"], "bogus"),
            (["proactive", "quiet"], "subcommand"),
            (add + base + ["--timezone", "Mars/Olympus", "--reason", "x"], "Mars/Olympus"),
            (add + ["--local-start", "not-a-date", "--local-end", "2026-12-20T11:00",
                    "--reason", "x"], "not-a-date"),
            (add + ["--local-start", "2026-12-20T11:00", "--local-end",
                    "2026-12-20T09:00", "--reason", "x"], "local_end"),
            (add + base + ["--reason", ""], "--reason"),
            (add + base + ["--reason", "   "], "--reason"),
        ]
        for argv, needle in cases:
            self._assert_validation_error(argv, needle)
        self.assertEqual(self._rows("quiet_windows"), 0)

    def test_cli_travel_invalid_dates_write_no_row(self):
        add = ["proactive", "travel", "add"]
        cases = [
            (add + ["--end-date", "2026-12-24"], "--start-date"),
            (add + ["--start-date", "2026-12-21"], "--end-date"),
            (["proactive", "travel", "remove"], "--id"),
            (["proactive", "travel", "bogus"], "bogus"),
            (["proactive", "travel"], "subcommand"),
            (add + ["--start-date", "2026-12-21", "--end-date", "2026-12-24",
                    "--timezone", "Mars/Olympus"], "Mars/Olympus"),
            (add + ["--start-date", "2026-12-24", "--end-date", "2026-12-21",
                    "--timezone", "UTC"], "end_date"),
            (add + ["--start-date", "2026-13-01", "--end-date", "2026-12-24",
                    "--timezone", "UTC"], "2026-13-01"),
        ]
        for argv, needle in cases:
            self._assert_validation_error(argv, needle)
        self.assertEqual(self._rows("travel_periods"), 0)

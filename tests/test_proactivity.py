import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import memory, proactivity
from daythread.db import connect, init_db, set_setting
from daythread.errors import PolicyDeniedError, ValidationError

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

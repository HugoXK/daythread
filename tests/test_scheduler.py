import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import scheduler, webhook
from daythread.crypto import HAVE_CRYPTO
from daythread.db import connect, init_db

MORNING = datetime(2026, 11, 26, 8, 0, tzinfo=timezone.utc)
EVENING = datetime(2026, 11, 26, 20, 0, tzinfo=timezone.utc)
NIGHT = datetime(2026, 11, 26, 3, 0, tzinfo=timezone.utc)
AFTERNOON = datetime(2026, 11, 26, 14, 0, tzinfo=timezone.utc)


class SchedulerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, due, created_at, updated_at) VALUES('t1', 'Ship it', 'open', ?, ?, ?)",
            (MORNING.date().isoformat(), MORNING.isoformat(), MORNING.isoformat()),
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_morning_tick_delivers_and_is_idempotent(self):
        result = scheduler.tick(self.conn, self.home, "morning", now=MORNING)
        self.assertFalse(result["already_ran"])
        self.assertIn(result["status"], ("delivered", "queued"))
        notifications = scheduler.list_notifications(self.conn)
        self.assertEqual(len(notifications), 2)
        by_kind = {item["kind"]: item for item in notifications}
        morning = by_kind["morning"]
        self.assertIn("proactive_digest", by_kind)
        if morning["status"] == "delivered":
            self.assertTrue((self.home / "outbox" / "notifications.jsonl").exists())

        again = scheduler.tick(self.conn, self.home, "morning", now=MORNING)
        self.assertTrue(again["already_ran"])
        self.assertEqual(len(scheduler.list_notifications(self.conn)), 2)

    def test_night_tick_is_queued(self):
        result = scheduler.tick(self.conn, self.home, "morning", now=NIGHT)
        self.assertFalse(result["already_ran"])
        notification = scheduler.list_notifications(self.conn)[0]
        self.assertEqual(notification["status"], "queued")
        self.assertFalse((self.home / "outbox" / "notifications.jsonl").exists())

    def test_evening_tick(self):
        result = scheduler.tick(self.conn, self.home, "evening", now=EVENING)
        self.assertEqual(result["job"], "evening")
        kinds = {item["kind"] for item in scheduler.list_notifications(self.conn)}
        self.assertEqual(kinds, {"evening", "proactive_digest"})

    def test_maintenance(self):
        result = scheduler.tick(self.conn, self.home, "maintenance", now=NIGHT)
        self.assertEqual(result["status"], "ok")
        self.assertIn("decayed_facts", result["detail"])
        self.assertEqual(result["detail"]["webhook_expiry_warnings"], 0)

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography is not installed")
    def test_maintenance_warns_on_expiring_webhooks(self):
        soon = (NIGHT + timedelta(days=3)).isoformat()
        later = (NIGHT + timedelta(days=90)).isoformat()
        webhook.create_subscription(self.conn, self.home, "soon", expires_at=soon)
        webhook.create_subscription(self.conn, self.home, "later", expires_at=later)
        result = scheduler.tick(self.conn, self.home, "maintenance", now=NIGHT)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["detail"]["webhook_expiry_warnings"], 1)
        notifications = scheduler.list_notifications(self.conn)
        self.assertEqual(len(notifications), 1)
        self.assertEqual(notifications[0]["kind"], "webhook_expiry")
        self.assertIn("soon", notifications[0]["title"])
        self.assertEqual(
            notifications[0]["status"], "queued"
        )
        actions = {
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit").fetchall()
        }
        self.assertIn("webhook.expiry.warned", actions)

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography is not installed")
    def test_maintenance_expiry_window_uses_tick_anchor(self):
        anchor = datetime(2027, 1, 1, 3, 0, tzinfo=timezone.utc)
        expires = datetime(2027, 1, 10, 3, 0, tzinfo=timezone.utc)
        webhook.create_subscription(self.conn, self.home, "anchor", expires_at=expires.isoformat())
        result = scheduler.tick(self.conn, self.home, "maintenance", now=anchor)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["detail"]["webhook_expiry_warnings"], 1)
        notifications = scheduler.list_notifications(self.conn)
        self.assertEqual(len(notifications), 1)
        self.assertIn("anchor", notifications[0]["title"])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography is not installed")
    def test_maintenance_skips_paused_expiring_webhooks(self):
        soon = (NIGHT + timedelta(days=3)).isoformat()
        webhook.create_subscription(self.conn, self.home, "active-soon", expires_at=soon)
        webhook.create_subscription(self.conn, self.home, "paused-soon", expires_at=soon)
        webhook.set_subscription_status(self.conn, "paused-soon", "paused")
        result = scheduler.tick(self.conn, self.home, "maintenance", now=NIGHT)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["detail"]["webhook_expiry_warnings"], 1)
        notifications = scheduler.list_notifications(self.conn)
        self.assertEqual(len(notifications), 1)
        self.assertIn("active-soon", notifications[0]["title"])
        self.assertNotIn("paused-soon", notifications[0]["title"])
        targets = [
            row["target"]
            for row in self.conn.execute(
                "SELECT target FROM audit WHERE action = 'webhook.expiry.warned'"
            ).fetchall()
        ]
        self.assertEqual(targets, ["active-soon"])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography is not installed")
    def test_maintenance_queues_one_webhook_expiry_per_source(self):
        soon = (NIGHT + timedelta(days=3)).isoformat()
        webhook.create_subscription(self.conn, self.home, "soon", expires_at=soon)
        first = scheduler.tick(self.conn, self.home, "maintenance", now=NIGHT)
        second = scheduler.tick(
            self.conn, self.home, "maintenance", now=NIGHT + timedelta(days=1)
        )
        self.assertEqual(first["detail"]["webhook_expiry_warnings"], 1)
        self.assertEqual(second["detail"]["webhook_expiry_warnings"], 1)
        queued = self.conn.execute(
            "SELECT kind FROM notifications WHERE kind = 'webhook_expiry' AND status = 'queued'"
        ).fetchall()
        self.assertEqual([row["kind"] for row in queued], ["webhook_expiry"])

    def test_run_due_windows(self):
        due = scheduler.run_due(self.conn, self.home, now=MORNING)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0]["job"], "morning")
        self.assertEqual(scheduler.run_due(self.conn, self.home, now=AFTERNOON), [])
        night = scheduler.run_due(self.conn, self.home, now=NIGHT)
        self.assertEqual(night[0]["job"], "maintenance")


if __name__ == "__main__":
    unittest.main()

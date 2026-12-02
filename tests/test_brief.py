import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import brief, memory, runtime
from daythread.db import connect, init_db
from daythread.errors import ValidationError


class BriefTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_morning_brief_includes_local_state(self):
        runtime.propose(
            self.conn,
            self.home,
            "calendar.add",
            {"title": "Design review", "start": self.now.isoformat()},
        )
        runtime.propose(
            self.conn,
            self.home,
            "task.create",
            {"title": "Send investor update", "due": self.now.date().isoformat()},
        )
        memory.add_fact(
            self.conn, "self", "hugo", "commitment", "send the deck by Friday"
        )
        data = brief.morning_brief(self.conn, now=self.now)
        titles = [event["title"] for event in data["calendar"]]
        self.assertIn("Design review", titles)
        self.assertEqual(len(data["tasks"]), 1)
        self.assertEqual(len(data["commitments"]), 1)

        text = brief.render(data)
        self.assertIn("Morning brief", text)
        self.assertIn("Design review", text)
        self.assertIn("Send investor update", text)

    def test_evening_brief_uses_tomorrow(self):
        tomorrow = self.now + timedelta(days=1)
        runtime.propose(
            self.conn,
            self.home,
            "calendar.add",
            {"title": "Flight to Shanghai", "start": tomorrow.isoformat()},
        )
        data = brief.evening_brief(self.conn, now=self.now)
        titles = [event["title"] for event in data["calendar"]]
        self.assertIn("Flight to Shanghai", titles)
        self.assertIn("Evening brief", brief.render(data))


class BriefV2Test(unittest.TestCase):
    """#101: structured sections, citations, framing and degradation."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.now = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _seed(self):
        start = self.now.replace(hour=9)
        runtime.propose(
            self.conn,
            self.home,
            "calendar.add",
            {"title": "Design review", "start": start.isoformat()},
        )
        runtime.propose(
            self.conn,
            self.home,
            "task.create",
            {"title": "Send investor update", "due": self.now.date().isoformat()},
        )
        runtime.propose(
            self.conn,
            self.home,
            "task.create",
            {"title": "Book the offsite", "due": self.now.date().isoformat()},
        )
        fact = memory.add_fact(
            self.conn,
            "self",
            "hugo",
            "commitment",
            "send the deck by Friday",
            source="calendar",
        )
        return fact

    def test_sections_and_citations(self):
        fact = self._seed()
        record = brief.compose(self.conn, "morning", now=self.now, notify=False)
        for key in brief.SECTION_KEYS:
            self.assertIn(key, record["sections"])
        cited = {item["id"] for item in record["citations"]}
        items = (
            record["sections"]["schedule"]
            + record["sections"]["tasks"]
            + record["sections"]["needs_attention"]
        )
        self.assertTrue(items)
        for item in items:
            self.assertTrue(item["evidence_id"])
            self.assertIn(item["evidence_id"], cited)
        self.assertIn("[c:", record["text"])
        self.assertIn("Design review", record["text"])
        self.assertTrue(
            any(citation.get("fact_id") == fact["id"] for citation in record["citations"])
        )
        row = self.conn.execute(
            "SELECT * FROM briefs WHERE id = ?", (record["id"],)
        ).fetchone()
        self.assertIsNotNone(row)
        persisted = json.loads(row["sections_json"])
        self.assertEqual(persisted["tasks"], record["sections"]["tasks"])
        self.assertEqual(json.loads(row["citations_json"]), record["citations"])

    def test_length_budget_and_validation(self):
        self._seed()
        for index in range(6):
            self.conn.execute(
                "INSERT INTO tasks(id, title, status, due, created_at, updated_at) "
                "VALUES(?, ?, 'open', ?, ?, ?)",
                (
                    "extra{}".format(index),
                    "Extra task {}".format(index),
                    self.now.date().isoformat(),
                    self.now.isoformat(),
                    self.now.isoformat(),
                ),
            )
        self.conn.commit()
        short = brief.compose(
            self.conn, "morning", length="short", now=self.now, notify=False
        )
        self.conn.execute("DELETE FROM briefs")
        self.conn.commit()
        long = brief.compose(
            self.conn, "morning", length="long", now=self.now, notify=False
        )
        self.assertLessEqual(len(short["sections"]["tasks"]), 3)
        self.assertGreaterEqual(
            len(long["sections"]["schedule"]) + len(long["sections"]["tasks"]),
            len(short["sections"]["schedule"]) + len(short["sections"]["tasks"]),
        )
        self.assertLess(len(short["text"]), len(long["text"]))
        self.assertEqual(short["length"], "short")
        self.assertEqual(long["length"], "long")
        with self.assertRaises(ValidationError):
            brief.compose(self.conn, "weekly", now=self.now)
        with self.assertRaises(ValidationError):
            brief.compose(self.conn, "morning", length="huge", now=self.now)

    def test_sensitive_fact_is_not_cited_or_rendered(self):
        self._seed()
        secret = memory.add_fact(
            self.conn,
            "self",
            "hugo",
            "commitment",
            "private medical appointment on Friday",
            sensitivity="secret",
        )
        record = brief.compose(self.conn, "morning", now=self.now, notify=False)
        self.assertNotIn("medical", record["text"].lower())
        self.assertNotIn("medical", json.dumps(record["sections"]).lower())
        self.assertTrue(
            all(citation.get("fact_id") != secret["id"] for citation in record["citations"])
        )

    def test_model_cannot_invent_fact(self):
        self._seed()
        record = brief.compose(
            self.conn,
            "morning",
            now=self.now,
            synthesize=lambda prompt: "Buy a yacht today.",
            notify=False,
        )
        self.assertNotIn("yacht", record["text"].lower())
        self.assertNotIn("yacht", json.dumps(record["sections"]).lower())
        self.assertIn("Send investor update", record["text"])
        self.assertTrue(record["degraded"])
        self.assertTrue(record["fallback_reason"])

    def test_degraded_fallback_on_timeout(self):
        self._seed()

        def timeout(prompt):
            raise TimeoutError("model call timed out")

        record = brief.compose(
            self.conn,
            "morning",
            now=self.now,
            home=self.home,
            synthesize=timeout,
            notify=True,
            delivered=True,
        )
        self.assertEqual(record["degraded"], 1)
        self.assertIn("timeout", record["fallback_reason"])
        self.assertIn("Send investor update", record["text"])
        self.assertEqual(record["status"], "delivered")
        notifications = self.conn.execute(
            "SELECT * FROM notifications WHERE kind = 'morning'"
        ).fetchall()
        self.assertEqual(len(notifications), 1)
        self.assertIn("Send investor update", notifications[0]["body"])

    def test_idempotent_daily_delivery(self):
        self._seed()
        first = brief.compose(
            self.conn, "morning", now=self.now, home=self.home, notify=True, delivered=True
        )
        second = brief.compose(
            self.conn, "morning", now=self.now, home=self.home, notify=True, delivered=True
        )
        self.assertEqual(first["id"], second["id"])
        self.assertTrue(second["replayed"])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM briefs").fetchone()[0], 1
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE kind = 'morning'"
            ).fetchone()[0],
            1,
        )
        outbox = self.home / "outbox" / "notifications.jsonl"
        self.assertTrue(outbox.exists())
        self.assertEqual(len(outbox.read_text().splitlines()), 1)

    def test_delivery_failure_is_queued_for_retry(self):
        self._seed()
        (self.home / "outbox").write_text("not a directory")
        record = brief.compose(
            self.conn, "morning", now=self.now, home=self.home, notify=True, delivered=True
        )
        self.assertEqual(record["status"], "undelivered")
        self.assertIsNone(record["delivered_at"])
        notification = self.conn.execute(
            "SELECT * FROM notifications WHERE kind = 'morning'"
        ).fetchone()
        self.assertEqual(notification["status"], "queued")


    def test_replay_keeps_framing(self):
        self._seed()
        first = brief.compose(
            self.conn,
            "morning",
            now=self.now,
            synthesize=lambda prompt: "Design review",
        )
        self.assertIn("Design review", first["text"])
        replay = brief.compose(self.conn, "morning", now=self.now)
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["framing"], first["framing"])
        self.assertIn("Design review", replay["text"])

    def test_concurrent_first_compose_replays_instead_of_raising(self):
        self._seed()
        barrier = threading.Barrier(2)
        results = []
        errors = []

        def run():
            conn = connect(self.home / "db.sqlite")
            try:
                results.append(
                    brief.compose(
                        conn,
                        "morning",
                        now=self.now,
                        synthesize=lambda prompt: (barrier.wait(), "")[1],
                    )
                )
            except Exception as exc:  # pragma: no cover - the assertion reports it
                errors.append(exc)
            finally:
                conn.close()

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertEqual(sum(1 for item in results if item.get("replayed")), 1)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM briefs").fetchone()[0], 1
        )

    def test_failed_delivery_retries_after_outbox_recovers(self):
        self._seed()
        outbox = self.home / "outbox"
        outbox.write_text("not a directory")
        first = brief.compose(
            self.conn, "morning", now=self.now, home=self.home, notify=True, delivered=True
        )
        self.assertEqual(first["status"], "undelivered")
        outbox.unlink()
        second = brief.compose(
            self.conn, "morning", now=self.now, home=self.home, notify=True, delivered=True
        )
        self.assertEqual(second["status"], "delivered")
        self.assertTrue(second["replayed"])
        self.assertEqual(
            len((outbox / "notifications.jsonl").read_text().splitlines()), 1
        )


    def test_generation_is_observable_and_audited(self):
        self._seed()
        record = brief.compose(self.conn, "morning", now=self.now)
        metrics = {
            row["name"]: row["value"]
            for row in self.conn.execute("SELECT name, value FROM metrics").fetchall()
        }
        self.assertEqual(metrics["brief.generated"], 1.0)
        self.assertEqual(metrics["brief.generated.morning"], 1.0)
        self.assertGreaterEqual(metrics["brief.latency_ms"], 0.0)
        self.assertEqual(metrics["brief.citations"], len(record["citations"]))
        audit = self.conn.execute(
            "SELECT * FROM audit WHERE action = 'brief.generated'"
        ).fetchone()
        self.assertEqual(audit["target"], record["id"])
        event = self.conn.execute(
            "SELECT * FROM events WHERE type = 'brief.generated'"
        ).fetchone()
        payload = json.loads(event["payload"])
        self.assertEqual(payload["context_hash"], record["context_hash"])
        self.assertTrue(payload["citations"])



if __name__ == "__main__":
    unittest.main()

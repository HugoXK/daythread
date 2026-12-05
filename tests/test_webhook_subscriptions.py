import json
import sqlite3
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import crypto, webhook
from daythread.db import connect, get_setting, init_db, set_setting
from daythread.errors import ValidationError
from daythread.server import ApiServer


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class WebhookSubscriptionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_create_and_get(self):
        subscription = webhook.create_subscription(
            self.conn,
            self.home,
            "demo",
            provider="feishu",
            events=["calendar.updated", "task.created"],
            expires_at="2099-01-01T00:00:00+00:00",
        )
        self.assertEqual(subscription["source"], "demo")
        self.assertEqual(subscription["provider"], "feishu")
        self.assertEqual(subscription["status"], "active")
        self.assertTrue(subscription["secret"])
        self.assertEqual(subscription["events"], ["calendar.updated", "task.created"])

        stored = webhook.get_subscription(self.conn, "demo")
        self.assertNotIn("secret", stored)
        self.assertEqual(stored["events"], ["calendar.updated", "task.created"])
        self.assertEqual(
            webhook.get_secret(self.conn, self.home, "demo"), subscription["secret"]
        )
        self.assertEqual(get_setting(self.conn, "webhook.demo.mode"), "feishu")

    def test_create_with_explicit_secret(self):
        subscription = webhook.create_subscription(
            self.conn, self.home, "explicit", secret="my-secret"
        )
        self.assertEqual(subscription["secret"], "my-secret")

    def test_create_rejects_invalid_input(self):
        with self.assertRaises(ValidationError):
            webhook.create_subscription(self.conn, self.home, "bad source!")
        with self.assertRaises(ValidationError):
            webhook.create_subscription(self.conn, self.home, "slack", provider="slack")
        with self.assertRaises(ValidationError):
            webhook.create_subscription(
                self.conn, self.home, "dated", expires_at="not-a-date"
            )
        webhook.create_subscription(self.conn, self.home, "dup")
        with self.assertRaises(ValidationError):
            webhook.create_subscription(self.conn, self.home, "dup")

    def test_list_pause_resume_and_expiry_filter(self):
        webhook.create_subscription(self.conn, self.home, "a")
        webhook.create_subscription(self.conn, self.home, "b")
        soon = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
        webhook.create_subscription(self.conn, self.home, "c", expires_at=soon)

        self.assertEqual(len(webhook.list_subscriptions(self.conn)), 3)
        webhook.set_subscription_status(self.conn, "b", "paused")
        self.assertEqual(
            len(webhook.list_subscriptions(self.conn, include_inactive=False)), 2
        )
        self.assertEqual(
            len(webhook.list_subscriptions(self.conn, expiring_days=7)), 1
        )
        self.assertEqual(
            len(webhook.list_subscriptions(self.conn, expiring_days=1)), 0
        )
        resumed = webhook.set_subscription_status(self.conn, "b", "active")
        self.assertEqual(resumed["status"], "active")

    def test_rotate_and_delete(self):
        created = webhook.create_subscription(self.conn, self.home, "rot")
        rotated = webhook.rotate_secret(self.conn, self.home, "rot")
        self.assertNotEqual(created["secret"], rotated["secret"])
        self.assertEqual(
            webhook.get_secret(self.conn, self.home, "rot"), rotated["secret"]
        )

        result = webhook.delete_subscription(self.conn, self.home, "rot")
        self.assertTrue(result["deleted"])
        with self.assertRaises(KeyError):
            webhook.get_subscription(self.conn, "rot")
        with self.assertRaises(KeyError):
            webhook.get_secret(self.conn, self.home, "rot")
        self.assertEqual(webhook.list_subscriptions(self.conn), [])

    def test_delete_clears_mode_setting(self):
        webhook.create_subscription(self.conn, self.home, "legacy", provider="feishu")
        self.assertEqual(get_setting(self.conn, "webhook.legacy.mode"), "feishu")
        webhook.delete_subscription(self.conn, self.home, "legacy")
        self.assertIsNone(get_setting(self.conn, "webhook.legacy.mode"))

    def test_delete_then_generic_secret_accepts_generic_delivery(self):
        webhook.create_subscription(self.conn, self.home, "legacy", provider="feishu")
        webhook.delete_subscription(self.conn, self.home, "legacy")
        webhook.set_secret(self.conn, self.home, "legacy", "shared-secret")

        body = json.dumps({"id": "evt-generic", "title": "Deploy finished"}).encode("utf-8")
        signed = webhook.sign("shared-secret", body)
        server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            request = urllib.request.Request(
                "http://127.0.0.1:{}/v1/webhooks/legacy".format(server.port),
                data=body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    webhook.TIMESTAMP_HEADER: signed["timestamp"],
                    webhook.SIGNATURE_HEADER: signed["signature"],
                },
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                self.assertEqual(response.status, 202)
                self.assertIn("signal_id", json.loads(response.read()))
        finally:
            server.stop()

    def test_create_rejects_reserved_source_prefix(self):
        for source in ("subscriptions", "subscriptions-live", "Subscriptions"):
            with self.assertRaises(ValidationError):
                webhook.create_subscription(self.conn, self.home, source)

    def test_ingest_updates_last_used(self):
        webhook.create_subscription(self.conn, self.home, "live")
        webhook.ingest(self.conn, "live", {"id": "evt-1"}, dedupe_key="evt-1")
        stored = webhook.get_subscription(self.conn, "live")
        self.assertIsNotNone(stored["last_used_at"])

    def test_audit_trail(self):
        webhook.create_subscription(self.conn, self.home, "audit")
        webhook.set_subscription_status(self.conn, "audit", "paused")
        webhook.set_subscription_status(self.conn, "audit", "active")
        webhook.rotate_secret(self.conn, self.home, "audit")
        webhook.delete_subscription(self.conn, self.home, "audit")
        actions = {
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit").fetchall()
        }
        self.assertIn("webhook.subscribed", actions)
        self.assertIn("webhook.paused", actions)
        self.assertIn("webhook.resumed", actions)
        self.assertIn("webhook.secret.rotated", actions)
        self.assertIn("webhook.unsubscribed", actions)


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class WebhookSubscriptionServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def _request(self, method, path, payload=None, auth=True):
        headers = {}
        if auth:
            headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            try:
                return exc.code, json.loads(body)
            except ValueError:
                return exc.code, {}

    def test_subscription_crud_over_api(self):
        status, created = self._request(
            "POST",
            "/v1/webhooks/subscriptions",
            {"source": "ci", "provider": "microsoft", "events": ["deploy"]},
        )
        self.assertEqual(status, 201)
        self.assertTrue(created["secret"])
        original_secret = created["secret"]

        status, listing = self._request("GET", "/v1/webhooks/subscriptions")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 1)
        self.assertNotIn("secret", listing[0])

        status, shown = self._request("GET", "/v1/webhooks/subscriptions/ci")
        self.assertEqual(status, 200)
        self.assertEqual(shown["source"], "ci")

        status, rotated = self._request(
            "POST", "/v1/webhooks/subscriptions/ci/rotate"
        )
        self.assertEqual(status, 200)
        self.assertNotEqual(rotated["secret"], original_secret)

        self.assertEqual(
            self._request("POST", "/v1/webhooks/subscriptions/ci/pause")[1]["status"],
            "paused",
        )
        body = json.dumps({"clientState": rotated["secret"]}).encode("utf-8")
        request = urllib.request.Request(
            "http://127.0.0.1:{}/v1/webhooks/ci".format(self.server.port),
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        self.assertEqual(status, 403)

        self.assertEqual(
            self._request("POST", "/v1/webhooks/subscriptions/ci/resume")[1]["status"],
            "active",
        )
        status, ingest = self._request(
            "POST", "/v1/webhooks/ci", {"clientState": rotated["secret"], "id": "evt-9"}
        )
        self.assertEqual(status, 202)
        self.assertFalse(ingest["duplicate"])

        status, deleted = self._request(
            "DELETE", "/v1/webhooks/subscriptions/ci"
        )
        self.assertEqual(status, 200)
        self.assertTrue(deleted["deleted"])
        status, _ = self._request("GET", "/v1/webhooks/subscriptions/ci")
        self.assertEqual(status, 404)

    def test_management_path_match_is_exact(self):
        # A row written before the reserved-prefix check shipped must still
        # receive deliveries: only /v1/webhooks/subscriptions and its children
        # belong to the management API.
        conn = connect(self.db_path)
        try:
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO webhook_subscriptions"
                "(id, source, provider, events, status, created_at, updated_at)"
                " VALUES(?, ?, ?, ?, 'active', ?, ?)",
                ("sub-legacy", "subscriptions-live", "microsoft", "[]", now, now),
            )
            webhook.set_secret(conn, self.home, "subscriptions-live", "s3cret")
            set_setting(conn, "webhook.subscriptions-live.mode", "microsoft")
            conn.commit()
        finally:
            conn.close()
        status, ingest = self._request(
            "POST",
            "/v1/webhooks/subscriptions-live",
            {"clientState": "s3cret", "id": "evt-exact-1"},
            auth=False,
        )
        self.assertEqual(status, 202)
        self.assertFalse(ingest["duplicate"])

    def test_management_requires_auth(self):
        status, _ = self._request(
            "POST", "/v1/webhooks/subscriptions", {"source": "nope"}, auth=False
        )
        self.assertEqual(status, 401)


class DeleteSubscriptionAtomicityTest(unittest.TestCase):
    """#231: a failed secret delete must leave the row, mode and secret usable."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _audit_actions(self):
        return {
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit").fetchall()
        }

    def test_failure_between_the_deletes_leaves_the_row(self):
        created = webhook.create_subscription(
            self.conn, self.home, "demo", provider="feishu"
        )
        self.conn.execute(
            "CREATE TRIGGER keep_secret BEFORE DELETE ON secrets "
            "BEGIN SELECT RAISE(ABORT,'vault locked'); END;"
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            webhook.delete_subscription(self.conn, self.home, "demo")
        stored = webhook.get_subscription(self.conn, "demo")
        self.assertEqual(stored["source"], "demo")
        self.assertEqual(get_setting(self.conn, "webhook.demo.mode"), "feishu")
        self.assertEqual(
            webhook.get_secret(self.conn, self.home, "demo"), created["secret"]
        )
        self.assertNotIn("webhook.unsubscribed", self._audit_actions())

    def test_failure_after_the_secret_delete_restores_the_secret(self):
        created = webhook.create_subscription(
            self.conn, self.home, "rowfail", provider="feishu"
        )
        self.conn.execute(
            "CREATE TRIGGER keep_row BEFORE DELETE ON webhook_subscriptions "
            "BEGIN SELECT RAISE(ABORT,'row locked'); END;"
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            webhook.delete_subscription(self.conn, self.home, "rowfail")
        self.assertEqual(
            webhook.get_subscription(self.conn, "rowfail")["source"], "rowfail"
        )
        self.assertEqual(get_setting(self.conn, "webhook.rowfail.mode"), "feishu")
        self.assertEqual(
            webhook.get_secret(self.conn, self.home, "rowfail"), created["secret"]
        )
        self.assertNotIn("webhook.unsubscribed", self._audit_actions())

    def test_successful_removal_clears_all_three_and_audits_once(self):
        webhook.create_subscription(self.conn, self.home, "gone", provider="feishu")
        result = webhook.delete_subscription(self.conn, self.home, "gone")
        self.assertTrue(result["deleted"])
        with self.assertRaises(KeyError):
            webhook.get_subscription(self.conn, "gone")
        self.assertIsNone(get_setting(self.conn, "webhook.gone.mode"))
        with self.assertRaises(KeyError):
            webhook.get_secret(self.conn, self.home, "gone")
        self.assertEqual(
            sum(
                1
                for row in self.conn.execute("SELECT action FROM audit").fetchall()
                if row["action"] == "webhook.unsubscribed"
            ),
            1,
        )

    def test_double_removal_is_idempotent(self):
        webhook.create_subscription(self.conn, self.home, "twice")
        self.assertTrue(
            webhook.delete_subscription(self.conn, self.home, "twice")["deleted"]
        )
        second = webhook.delete_subscription(self.conn, self.home, "twice")
        self.assertFalse(second["deleted"])
        self.assertEqual(webhook.list_subscriptions(self.conn, include_inactive=True), [])


if __name__ == "__main__":
    unittest.main()

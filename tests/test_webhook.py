import hashlib
import json
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import controls, crypto, proactivity, scheduler, webhook
from daythread.db import connect, init_db, set_setting
from daythread.server import ApiServer


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class WebhookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        webhook.set_secret(self.conn, self.home, "demo", "shared-secret")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_sign_and_verify(self):
        body = b'{"id":"evt-1"}'
        signed = webhook.sign("shared-secret", body)
        self.assertTrue(
            webhook.verify(
                "shared-secret", body, signed["timestamp"], signed["signature"]
            )
        )
        self.assertFalse(
            webhook.verify(
                "shared-secret", body + b"x", signed["timestamp"], signed["signature"]
            )
        )
        old = webhook.sign("shared-secret", body, timestamp=int(time.time()) - 3600)
        self.assertFalse(
            webhook.verify(
                "shared-secret", body, old["timestamp"], old["signature"], max_age=300
            )
        )

    def test_provider_modes(self):
        body = b'{"clientState":"shared-secret"}'
        self.assertTrue(
            webhook.verify_request(
                "shared-secret", body, {}, mode="microsoft"
            )
        )
        self.assertFalse(
            webhook.verify_request(
                "shared-secret", b'{"clientState":"wrong"}', {}, mode="microsoft"
            )
        )
        self.assertTrue(
            webhook.verify_request(
                "token", b"{}", {"X-Goog-Channel-Token": "token"}, mode="google"
            )
        )
        timestamp = str(int(time.time()))
        nonce = "abc"
        signature = __import__("hashlib").sha256(
            (timestamp + nonce + "shared-secret").encode("utf-8") + b"{}"
        ).hexdigest()
        self.assertTrue(
            webhook.verify_request(
                "shared-secret",
                b"{}",
                {
                    "X-Lark-Request-Timestamp": timestamp,
                    "X-Lark-Request-Nonce": nonce,
                    "X-Lark-Signature": signature,
                },
                mode="feishu",
            )
        )

    def test_ingest_dedupe(self):
        first = webhook.ingest(self.conn, "demo", {"id": "evt-1"}, dedupe_key="evt-1")
        second = webhook.ingest(self.conn, "demo", {"id": "evt-1"}, dedupe_key="evt-1")
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(len(webhook.list_events(self.conn)), 1)

    def _post(self, path, body, headers):
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=body,
            method="POST",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, {}

    def _post_signed(self, payload):
        body = json.dumps(payload).encode("utf-8")
        signed = webhook.sign("shared-secret", body)
        headers = {
            "Content-Type": "application/json",
            webhook.TIMESTAMP_HEADER: signed["timestamp"],
            webhook.SIGNATURE_HEADER: signed["signature"],
        }
        return self._post("/v1/webhooks/demo", body, headers)

    def test_server_microsoft_mode(self):
        set_setting(self.conn, "webhook.demo.mode", "microsoft")
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            body = json.dumps(
                {
                    "clientState": "shared-secret",
                    "value": [{"id": "ms1", "title": "Deploy finished"}],
                }
            ).encode("utf-8")
            status, payload = self._post(
                "/v1/webhooks/demo",
                body,
                {"Content-Type": "application/json"},
            )
            self.assertEqual(status, 202)
            self.assertTrue(payload["signal_id"])
            self.assertEqual(
                self._post(
                    "/v1/webhooks/demo",
                    b'{"clientState":"wrong"}',
                    {"Content-Type": "application/json"},
                )[0],
                401,
            )
        finally:
            self.server.stop()

    def test_ingest_queue_full_maps_to_429(self):
        set_setting(self.conn, "proactivity.signal_queue_max", "0")
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            body = json.dumps({"id": "evt-q", "title": "Deploy finished"}).encode("utf-8")
            signed = webhook.sign("shared-secret", body)
            headers = {
                "Content-Type": "application/json",
                webhook.TIMESTAMP_HEADER: signed["timestamp"],
                webhook.SIGNATURE_HEADER: signed["signature"],
            }
            status, _ = self._post("/v1/webhooks/demo", body, headers)
            self.assertEqual(status, 429)
            self.assertEqual(len(proactivity.list_signals(self.conn)), 0)
            self.assertEqual(
                self.conn.execute(
                    "SELECT COUNT(*) AS n FROM webhook_events"
                ).fetchone()["n"],
                0,
            )

            set_setting(self.conn, "proactivity.signal_queue_max", "1000")
            status, payload = self._post("/v1/webhooks/demo", body, headers)
            self.assertEqual(status, 202)
            self.assertFalse(payload["duplicate"])
            self.assertIsNotNone(payload["signal_id"])
            self.assertEqual(len(proactivity.list_signals(self.conn)), 1)
        finally:
            self.server.stop()

    def test_ingest_multi_value_capacity_is_all_or_nothing(self):
        set_setting(self.conn, "proactivity.signal_queue_max", "1")
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            body = json.dumps(
                {
                    "id": "evt-multi",
                    "value": [
                        {"id": "ms-a", "title": "First"},
                        {"id": "ms-b", "title": "Second"},
                    ],
                }
            ).encode("utf-8")
            signed = webhook.sign("shared-secret", body)
            headers = {
                "Content-Type": "application/json",
                webhook.TIMESTAMP_HEADER: signed["timestamp"],
                webhook.SIGNATURE_HEADER: signed["signature"],
            }
            status, _ = self._post("/v1/webhooks/demo", body, headers)
            self.assertEqual(status, 429)
            self.assertEqual(
                self.conn.execute(
                    "SELECT COUNT(*) AS n FROM webhook_events"
                ).fetchone()["n"],
                0,
            )
            self.assertEqual(len(proactivity.list_signals(self.conn)), 0)

            set_setting(self.conn, "proactivity.signal_queue_max", "1000")
            status, payload = self._post("/v1/webhooks/demo", body, headers)
            self.assertEqual(status, 202)
            self.assertFalse(payload["duplicate"])
            self.assertIsNotNone(payload["signal_id"])
            self.assertEqual(len(payload["signal_ids"]), 2)
            self.assertEqual(len(proactivity.list_signals(self.conn)), 2)
        finally:
            self.server.stop()

    def test_ingest_multi_value_invalid_item_is_all_or_nothing(self):
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            bad = {
                "id": "evt-bad",
                "value": [
                    {"id": "ok", "title": "good"},
                    {"id": "bad", "title": "x" * 70000},
                ],
            }
            status, _ = self._post_signed(bad)
            self.assertEqual(status, 400)
            self.assertEqual(
                self.conn.execute(
                    "SELECT COUNT(*) AS n FROM webhook_events"
                ).fetchone()["n"],
                0,
            )
            self.assertEqual(len(proactivity.list_signals(self.conn)), 0)
            rows = webhook.list_dlq(self.conn)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["reason"], "invalid_event_id")

            fixed = {
                "id": "evt-bad",
                "value": [
                    {"id": "ok", "title": "good"},
                    {"id": "bad", "title": "fine"},
                ],
            }
            status, payload = self._post_signed(fixed)
            self.assertEqual(status, 202)
            self.assertFalse(payload["duplicate"])
            self.assertEqual(len(payload["signal_ids"]), 2)
            self.assertEqual(len(proactivity.list_signals(self.conn)), 2)
        finally:
            self.server.stop()

    def test_ingest_freeze_returns_403_policy_denied_and_dlq_row(self):
        controls.freeze(self.conn, "external", "incident drill")
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            status, payload = self._post_signed(
                {"id": "evt-frozen", "title": "Deploy finished"}
            )
            self.assertEqual(status, 403)
            self.assertEqual(payload.get("code"), "policy_denied")
            self.assertFalse(payload.get("retryable", True))
            self.assertEqual(len(proactivity.list_signals(self.conn)), 0)
            self.assertEqual(
                self.conn.execute(
                    "SELECT COUNT(*) AS n FROM webhook_events"
                ).fetchone()["n"],
                0,
            )
            rows = webhook.list_dlq(self.conn)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["reason"], "policy_denied")
            self.assertEqual(rows[0]["event_id"], "evt-frozen")
            self.assertEqual(rows[0]["status"], "failed")
        finally:
            self.server.stop()

    def test_ingest_safe_mode_returns_403_policy_denied_and_dlq_row(self):
        controls.enter_safe_mode(self.conn)
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            status, payload = self._post_signed(
                {"id": "evt-safe", "title": "Deploy finished"}
            )
            self.assertEqual(status, 403)
            self.assertEqual(payload.get("code"), "policy_denied")
            self.assertFalse(payload.get("retryable", True))
            self.assertEqual(len(proactivity.list_signals(self.conn)), 0)
            rows = webhook.list_dlq(self.conn)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["reason"], "policy_denied")
            self.assertEqual(rows[0]["event_id"], "evt-safe")
        finally:
            self.server.stop()

    def test_server_webhook(self):
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            body = json.dumps({"id": "evt-1", "title": "Deploy finished"}).encode("utf-8")
            signed = webhook.sign("shared-secret", body)
            headers = {
                "Content-Type": "application/json",
                webhook.TIMESTAMP_HEADER: signed["timestamp"],
                webhook.SIGNATURE_HEADER: signed["signature"],
            }
            status, payload = self._post("/v1/webhooks/demo", body, headers)
            self.assertEqual(status, 202)
            self.assertFalse(payload["duplicate"])

            status, payload = self._post("/v1/webhooks/demo", body, headers)
            self.assertEqual(status, 202)
            self.assertTrue(payload["duplicate"])

            bad = dict(headers)
            bad[webhook.SIGNATURE_HEADER] = "sha256=deadbeef"
            self.assertEqual(self._post("/v1/webhooks/demo", body, bad)[0], 401)
            self.assertEqual(self._post("/v1/webhooks/missing", body, headers)[0], 401)

            old = webhook.sign("shared-secret", body, timestamp=int(time.time()) - 3600)
            stale = {
                "Content-Type": "application/json",
                webhook.TIMESTAMP_HEADER: old["timestamp"],
                webhook.SIGNATURE_HEADER: old["signature"],
            }
            self.assertEqual(self._post("/v1/webhooks/demo", body, stale)[0], 401)
        finally:
            self.server.stop()


class WebhookTaintTest(unittest.TestCase):
    """Webhook content is external input: it must land untrusted.

    This class deliberately does not require the cryptography extra, because
    the taint contract must be covered on every CI matrix entry.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _taint(self, signal_id):
        row = self.conn.execute(
            "SELECT taint FROM signals WHERE id = ?", (signal_id,)
        ).fetchone()
        self.assertIsNotNone(row)
        return row["taint"]

    def test_ingest_marks_signals_untrusted(self):
        single = webhook.ingest(
            self.conn,
            "demo",
            {"id": "evt-1", "title": "Deploy finished"},
            dedupe_key="evt-1",
        )
        self.assertFalse(single["duplicate"])
        self.assertEqual(self._taint(single["signal_id"]), "untrusted")

        batch = webhook.ingest(
            self.conn,
            "demo",
            {"value": [{"id": "ms-1"}, {"id": "ms-2"}]},
            dedupe_key="evt-2",
        )
        self.assertEqual(len(batch["signal_ids"]), 2)
        for signal_id in batch["signal_ids"]:
            self.assertEqual(self._taint(signal_id), "untrusted")

    def test_internal_signal_default_stays_trusted(self):
        # Scope guard: only the webhook entry changes; internal signals keep
        # the trusted default until taint propagation is designed separately.
        signal = proactivity.ingest_signal(
            self.conn, "internal", "note", {"title": "local"}
        )
        self.assertEqual(signal["taint"], "trusted")


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class WebhookV2Test(unittest.TestCase):
    """#90: redacted DLQ, idempotent replay, renewal state, provider matrix."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        webhook.set_secret(self.conn, self.home, "demo", "shared-secret")
        self.server = None

    def tearDown(self):
        if self.server is not None:
            self.server.stop()
        self.conn.close()
        self.tmp.cleanup()

    def _start(self):
        if self.server is None:
            self.server = ApiServer(self.home, self.db_path, port=0).start()
            self.token = self.server.token

    def _request(self, method, path, payload=None, raw=None, auth=True, headers=None):
        values = dict(headers or {})
        if auth:
            values["Authorization"] = "Bearer {}".format(self.token)
        data = raw
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            values["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=values,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def _json(self, method, path, payload=None, auth=True):
        status, body = self._request(method, path, payload=payload, auth=auth)
        try:
            return status, json.loads(body)
        except ValueError:
            return status, {}

    def test_dlq_on_failed_verification(self):
        self._start()
        body = json.dumps(
            {
                "id": "evt-secret",
                "token": "ghp_{}".format("a" * 36),
                "email": "alice@example.com",
            }
        ).encode("utf-8")
        status, _ = self._request(
            "POST",
            "/v1/webhooks/demo",
            raw=body,
            auth=False,
            headers={
                "Content-Type": "application/json",
                webhook.TIMESTAMP_HEADER: str(int(time.time())),
                webhook.SIGNATURE_HEADER: "sha256=deadbeef",
            },
        )
        self.assertEqual(status, 401)

        status, listing = self._json("GET", "/v1/webhooks/dlq")
        self.assertEqual(status, 200)
        self.assertEqual(len(listing), 1)
        entry = listing[0]
        self.assertEqual(entry["reason"], "invalid_signature")
        self.assertEqual(entry["provider"], "generic")
        self.assertEqual(len(entry["payload_hash"]), 64)
        self.assertEqual(len(entry["signature_hash"]), 64)
        self.assertEqual(entry["signature_verified"], 0)
        self.assertIsNotNone(entry["verify_timestamp"])
        self.assertEqual(entry["event_id"], "evt-secret")
        rendered = json.dumps(entry["payload"])
        self.assertIn("[REDACTED:", rendered)
        self.assertNotIn("ghp_", rendered)
        self.assertNotIn("alice@example.com", rendered)
        self.assertIn(
            "webhook.dlq",
            {
                row["action"]
                for row in self.conn.execute("SELECT action FROM audit").fetchall()
            },
        )

    def _record_failure(
        self,
        body,
        *,
        reason="processing_error",
        signature=None,
        signature_verified=True,
        event_id=None,
        provider="generic",
    ):
        signed = webhook.sign("shared-secret", body)
        return webhook.record_failure(
            self.conn,
            "demo",
            body,
            reason,
            event_id,
            provider=provider,
            signature=signed["signature"] if signature is None else signature,
            signature_verified=signature_verified,
            timestamp=signed["timestamp"],
        ), signed

    def test_replay_refuses_redacted_payload_without_material(self):
        body = json.dumps(
            {
                "id": "evt-token",
                "token": "ghp_{}".format("c" * 36),
                "email": "alice@example.com",
            }
        ).encode("utf-8")
        entry, _ = self._record_failure(body)

        # The diagnostic copy is redacted, so it must never be dispatched.
        rendered = json.dumps(entry["payload"])
        self.assertIn("[REDACTED:", rendered)
        self.assertNotIn("ghp_", rendered)

        refused = webhook.replay_dlq(
            self.conn, entry["id"], home=self.home
        )["results"][0]
        self.assertFalse(refused["applied"])
        self.assertEqual(refused["refused"], "payload_not_retained")
        self.assertEqual(webhook.list_events(self.conn), [])
        stored = webhook.get_dlq(self.conn, entry["id"])
        self.assertEqual(stored["status"], "failed")
        self.assertEqual(stored["attempts"], 0)
        actions = {
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit").fetchall()
        }
        self.assertIn("webhook.replay_refused", actions)

    def test_replay_with_material_dispatches_original_bytes_idempotently(self):
        body = json.dumps(
            {
                "id": "evt-replay",
                "title": "Deploy",
                "token": "ghp_{}".format("d" * 36),
            }
        ).encode("utf-8")
        entry, signed = self._record_failure(body)

        first = webhook.replay_dlq(
            self.conn,
            entry["id"],
            home=self.home,
            body=body,
            signature=signed["signature"],
        )["results"][0]
        self.assertTrue(first["applied"])
        self.assertFalse(first["duplicate"])
        events = webhook.list_events(self.conn)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["payload"], json.loads(body))
        self.assertEqual(events[0]["payload"]["token"], "ghp_{}".format("d" * 36))
        self.assertNotIn("REDACTED", json.dumps(events[0]["payload"]))

        second = webhook.replay_dlq(
            self.conn,
            entry["id"],
            home=self.home,
            body=body,
            signature=signed["signature"],
        )["results"][0]
        self.assertFalse(second["applied"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(len(webhook.list_events(self.conn)), 1)

        tampered = body.replace(b"Deploy", b"Delete")
        mismatched = webhook.replay_dlq(
            self.conn,
            entry["id"],
            home=self.home,
            body=tampered,
            signature=signed["signature"],
        )["results"][0]
        self.assertFalse(mismatched["applied"])
        self.assertEqual(mismatched["refused"], "body_hash_mismatch")

        forged = webhook.replay_dlq(
            self.conn,
            entry["id"],
            home=self.home,
            body=body,
            signature="sha256=deadbeef",
        )["results"][0]
        self.assertFalse(forged["applied"])
        self.assertEqual(forged["refused"], "invalid_signature")
        self.assertEqual(len(webhook.list_events(self.conn)), 1)

        attempts = [
            row
            for row in self.conn.execute(
                "SELECT detail FROM audit WHERE action = 'webhook.replayed'"
            ).fetchall()
        ]
        self.assertEqual(len(attempts), 2)
        stored = webhook.get_dlq(self.conn, entry["id"])
        self.assertEqual(stored["status"], "replayed")
        self.assertEqual(stored["attempts"], 2)

    def test_unverified_replay_cannot_poison_a_verified_dedupe_key(self):
        body = json.dumps({"id": "evt-victim", "title": "Poison"}).encode("utf-8")
        entry, signed = self._record_failure(
            body, reason="invalid_signature", signature_verified=False
        )
        self.assertEqual(entry["event_id"], "evt-victim")

        replayed = webhook.replay_dlq(
            self.conn,
            entry["id"],
            home=self.home,
            body=body,
            signature=signed["signature"],
        )["results"][0]
        self.assertTrue(replayed["applied"])
        # The row was never verified, so the server-generated id is the key.
        self.assertEqual(replayed["dedupe_key"], entry["id"])
        stored_event = self.conn.execute(
            "SELECT dedupe_key FROM webhook_events ORDER BY rowid LIMIT 1"
        ).fetchone()
        self.assertEqual(stored_event["dedupe_key"], entry["id"])

        legitimate = webhook.ingest(
            self.conn, "demo", {"id": "evt-victim"}, dedupe_key="evt-victim"
        )
        self.assertFalse(legitimate["duplicate"])

        # The original invalid signature can never be replayed either.
        bad_body = json.dumps({"id": "evt-bad", "title": "Bad"}).encode("utf-8")
        bad, _ = self._record_failure(
            bad_body,
            reason="invalid_signature",
            signature="sha256=deadbeef",
            signature_verified=False,
        )
        refused = webhook.replay_dlq(
            self.conn,
            bad["id"],
            home=self.home,
            body=bad_body,
            signature="sha256=deadbeef",
        )["results"][0]
        self.assertFalse(refused["applied"])
        self.assertEqual(refused["refused"], "invalid_signature")

    def test_all_failed_refuses_rows_without_material(self):
        first_body = json.dumps({"id": "evt-all-1", "title": "One"}).encode("utf-8")
        second_body = json.dumps({"id": "evt-all-2", "title": "Two"}).encode("utf-8")
        first, first_sig = self._record_failure(first_body)
        second, _ = self._record_failure(second_body)

        refused = webhook.replay_dlq(
            self.conn, all_failed=True, home=self.home
        )["results"]
        self.assertEqual({item["id"] for item in refused}, {first["id"], second["id"]})
        self.assertTrue(all(item["refused"] == "payload_not_retained" for item in refused))
        self.assertTrue(all(not item["applied"] for item in refused))
        self.assertEqual(webhook.list_events(self.conn), [])

        partial = webhook.replay_dlq(
            self.conn,
            all_failed=True,
            home=self.home,
            body=first_body,
            signature=first_sig["signature"],
        )["results"]
        by_id = {item["id"]: item for item in partial}
        self.assertTrue(by_id[first["id"]]["applied"])
        self.assertEqual(by_id[second["id"]]["refused"], "body_hash_mismatch")
        self.assertFalse(by_id[second["id"]]["applied"])
        self.assertEqual(webhook.get_dlq(self.conn, second["id"])["status"], "failed")

    def test_renew_state_and_reminder(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expires = (now + timedelta(days=1)).isoformat()
        webhook.create_subscription(
            self.conn,
            self.home,
            "renew",
            provider="google",
            expires_at=expires,
            renew_mode="auto",
        )
        stored = webhook.get_subscription(self.conn, "renew")
        self.assertEqual(stored["renew_state"], "renew_required")
        self.assertTrue(stored["renew_required"])

        first = scheduler.tick(self.conn, self.home, "maintenance", now=now)
        second = scheduler.tick(
            self.conn, self.home, "maintenance", now=now + timedelta(days=1)
        )
        self.assertEqual(first["detail"]["webhook_expiry_warnings"], 1)
        self.assertEqual(second["detail"]["webhook_expiry_warnings"], 1)
        queued = self.conn.execute(
            "SELECT kind FROM notifications WHERE kind = 'webhook_expiry'"
        ).fetchall()
        self.assertEqual([row["kind"] for row in queued], ["webhook_expiry"])
        stored = webhook.get_subscription(self.conn, "renew")
        self.assertIn("provider-side renewal", stored["renew_error"])

        later = webhook.create_subscription(
            self.conn,
            self.home,
            "local",
            expires_at=expires,
            renew_mode="auto",
        )
        self.assertEqual(later["renew_mode"], "auto")
        renewed = webhook.renew_subscription(
            self.conn, self.home, "local", days=30, now=now
        )
        self.assertGreater(
            datetime.fromisoformat(renewed["expires_at"]),
            datetime.fromisoformat(expires),
        )
        self.assertIsNotNone(renewed["last_renew_at"])

    def test_provider_matrix(self):
        matrix = webhook.provider_matrix()
        self.assertEqual(
            set(matrix),
            {"generic", "microsoft", "google", "feishu"},
        )
        for provider, checks in matrix.items():
            self.assertIn("dedupe", checks, provider)
            first = webhook.ingest(
                self.conn, "demo", {"id": "m-" + provider}, dedupe_key="m-" + provider
            )
            second = webhook.ingest(
                self.conn, "demo", {"id": "m-" + provider}, dedupe_key="m-" + provider
            )
            self.assertFalse(first["duplicate"])
            self.assertTrue(second["duplicate"])

        body = b'{"id":"evt-1"}'
        signed = webhook.sign("shared-secret", body)
        self.assertTrue(
            webhook.verify_request(
                "shared-secret", body, {
                    webhook.TIMESTAMP_HEADER: signed["timestamp"],
                    webhook.SIGNATURE_HEADER: signed["signature"],
                },
            )
        )
        self.assertFalse(
            webhook.verify_request(
                "shared-secret", body, {
                    webhook.TIMESTAMP_HEADER: signed["timestamp"],
                    webhook.SIGNATURE_HEADER: "sha256=deadbeef",
                },
            )
        )
        stale = webhook.sign("shared-secret", body, timestamp=int(time.time()) - 3600)
        self.assertFalse(
            webhook.verify_request(
                "shared-secret", body, {
                    webhook.TIMESTAMP_HEADER: stale["timestamp"],
                    webhook.SIGNATURE_HEADER: stale["signature"],
                },
            )
        )

        microsoft = b'{"clientState":"shared-secret"}'
        self.assertTrue(
            webhook.verify_request("shared-secret", microsoft, {}, mode="microsoft")
        )
        self.assertFalse(
            webhook.verify_request(
                "shared-secret", b'{"clientState":"wrong"}', {}, mode="microsoft"
            )
        )
        self.assertTrue(
            webhook.verify_request(
                "token", b"{}", {"X-Goog-Channel-Token": "token"}, mode="google"
            )
        )
        self.assertFalse(
            webhook.verify_request(
                "token", b"{}", {"X-Goog-Channel-Token": "wrong"}, mode="google"
            )
        )
        timestamp = str(int(time.time()))
        nonce = "abc"
        signature = __import__("hashlib").sha256(
            (timestamp + nonce + "shared-secret").encode("utf-8") + b"{}"
        ).hexdigest()
        feishu = {
            "X-Lark-Request-Timestamp": timestamp,
            "X-Lark-Request-Nonce": nonce,
            "X-Lark-Signature": signature,
        }
        self.assertTrue(
            webhook.verify_request("shared-secret", b"{}", feishu, mode="feishu")
        )
        old_feishu = dict(feishu)
        old_feishu["X-Lark-Request-Timestamp"] = str(int(time.time()) - 3600)
        self.assertFalse(
            webhook.verify_request("shared-secret", b"{}", old_feishu, mode="feishu")
        )

        first = webhook.ingest(self.conn, "demo", {"id": "evt-m"}, dedupe_key="evt-m")
        self.assertFalse(first["duplicate"])

        self._start()
        set_setting(self.conn, "webhook.demo.mode", "microsoft")
        status, text = self._request(
            "POST",
            "/v1/webhooks/demo?validationToken=challenge",
            raw=b"{}",
            auth=False,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(text, b"challenge")

    def test_dlq_write_failure_returns_5xx(self):
        self.conn.execute(
            "CREATE TRIGGER keep_dlq BEFORE INSERT ON webhook_dlq "
            "BEGIN SELECT RAISE(ABORT,'queue locked'); END;"
        )
        self.conn.commit()
        self._start()
        body = b'{"id":"evt-full"}'
        status, _ = self._request(
            "POST",
            "/v1/webhooks/demo",
            raw=body,
            auth=False,
            headers={
                "Content-Type": "application/json",
                webhook.TIMESTAMP_HEADER: str(int(time.time())),
                webhook.SIGNATURE_HEADER: "sha256=deadbeef",
            },
        )
        self.assertEqual(status, 500)

    def test_replay_failure_keeps_entry_and_increments_attempts(self):
        dlq_id = "a" * 32
        body = b"[]"
        signed = webhook.sign("shared-secret", body)
        self.conn.execute(
            """
            INSERT INTO webhook_dlq(
                id, source, provider, event_id, reason, payload_hash, payload_json,
                signature_hash, signature_verified, verify_timestamp,
                attempts, status, created_at, last_attempt_at
            ) VALUES(
                ?, 'demo', 'generic', 'evt-bad', 'invalid_json', ?, '[]',
                ?, 1, ?, 0, 'failed', ?, NULL
            )
            """,
            (
                dlq_id,
                hashlib.sha256(body).hexdigest(),
                hashlib.sha256(signed["signature"].encode("utf-8")).hexdigest(),
                signed["timestamp"],
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self.conn.commit()
        result = webhook.replay_dlq(
            self.conn,
            dlq_id,
            home=self.home,
            body=body,
            signature=signed["signature"],
        )["results"][0]
        self.assertIn("error", result)
        self.assertFalse(result["applied"])
        stored = webhook.get_dlq(self.conn, dlq_id)
        self.assertEqual(stored["status"], "failed")
        self.assertEqual(stored["attempts"], 1)
        actions = {
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit").fetchall()
        }
        self.assertIn("webhook.replay_failed", actions)


if __name__ == "__main__":
    unittest.main()

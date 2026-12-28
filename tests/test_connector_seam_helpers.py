"""Shared provider helpers on the adapter seam (#83, slice D, stack 1/3).

Every network adapter that follows verifies the same signed delivery, probes
health the same way, requires JSON objects from the provider and reads a
continuation cursor.  Those four helpers now live on the seam instead of being
copied per provider, and ``github.notifications`` delegates to them unchanged.
These tests pin the helper contracts and prove the GitHub adapter's webhook and
health behaviour is what it was before the delegation.
"""

import json
import unittest
from datetime import datetime, timezone
from urllib.parse import quote

from daythread import connector_adapter, connector_conformance, connectors
from daythread.errors import DaythreadError, ProviderError

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
SECRET = "webhook-secret"
BODY = json.dumps(
    {"event": "notification", "delivery_id": "delivery-1"}, sort_keys=True
).encode("utf-8")


def _ctx(connector_id, http=None, secret=SECRET):
    return connector_adapter.ConnectorContext(
        connector_id=connector_id,
        http=http if http is not None else (lambda *args, **kwargs: {}),
        clock=lambda: NOW,
        webhook_secret=secret,
    )


def _signed(body=BODY, timestamp=None):
    stamp = int(NOW.timestamp()) if timestamp is None else int(timestamp)
    return (
        {
            connector_adapter.TIMESTAMP_HEADER: str(stamp),
            connector_adapter.SIGNATURE_HEADER: (
                connector_conformance.connector_adapter_signature(SECRET, body, stamp)
            ),
        },
        body,
    )


class SharedSeamHelperTest(unittest.TestCase):
    def test_signed_delivery_reports_the_calling_connector(self):
        headers, body = _signed()
        event = connector_adapter._verify_signed_delivery(
            "example.provider", _ctx("example.provider"), headers, body
        )
        self.assertEqual(event["connector"], "example.provider")
        self.assertEqual(event["event"], "notification")
        self.assertEqual(event["delivery_id"], "delivery-1")
        self.assertTrue(event["verified"])
        self.assertEqual(
            event["payload"], {"event": "notification", "delivery_id": "delivery-1"}
        )
        # A tampered body emits no event at all.
        with self.assertRaises(connector_adapter.InvalidWebhookSignature):
            connector_adapter._verify_signed_delivery(
                "example.provider",
                _ctx("example.provider"),
                headers,
                body + b" ",
            )

    def test_signed_delivery_refuses_every_unusable_delivery(self):
        ctx = _ctx("example.provider")
        stale = int(NOW.timestamp()) - connector_adapter.WEBHOOK_MAX_AGE - 1
        cases = (
            (
                "no secret",
                _ctx("example.provider", secret=None),
                _signed()[0],
                BODY,
                "invalid_signature",
            ),
            ("body is not bytes", ctx, _signed()[0], "not-bytes", "validation_error"),
            ("headers missing", ctx, {}, BODY, "invalid_signature"),
            (
                "non-ascii timestamp",
                ctx,
                {
                    connector_adapter.TIMESTAMP_HEADER: "\u0661\u0662\u0663",
                    connector_adapter.SIGNATURE_HEADER: "sha256=deadbeef",
                },
                BODY,
                "invalid_signature",
            ),
            (
                "non-ascii signature",
                ctx,
                {
                    connector_adapter.TIMESTAMP_HEADER: str(int(NOW.timestamp())),
                    connector_adapter.SIGNATURE_HEADER: "sha256=\u00e9",
                },
                BODY,
                "invalid_signature",
            ),
            ("stale timestamp", ctx, _signed(timestamp=stale)[0], BODY, "invalid_signature"),
            ("payload is not json", ctx, *_signed(b"not json"), "validation_error"),
            ("payload is not an object", ctx, *_signed(b"[1, 2]"), "validation_error"),
        )
        for name, context, headers, body, code in cases:
            with self.subTest(case=name):
                with self.assertRaises(DaythreadError) as caught:
                    connector_adapter._verify_signed_delivery(
                        "example.provider", context, headers, body
                    )
                self.assertEqual(caught.exception.code, code)

    def test_json_object_maps_a_malformed_payload(self):
        payload = {"items": []}
        self.assertIs(connector_adapter._json_object(payload, "example feed"), payload)
        for malformed in (None, [], "items", 3, True):
            with self.subTest(payload=malformed):
                with self.assertRaises(ProviderError) as caught:
                    connector_adapter._json_object(malformed, "example feed")
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertIn("example feed", str(caught.exception))

    def test_continuation_maps_a_malformed_cursor(self):
        self.assertIsNone(connector_adapter._continuation({}, "next", "example"))
        self.assertIsNone(
            connector_adapter._continuation({"next": None}, "next", "example")
        )
        self.assertEqual(
            connector_adapter._continuation({"next": "page-2"}, "next", "example"),
            "page-2",
        )
        for malformed in (12345, {"page": "2"}, [], "", "   ", True):
            with self.subTest(token=malformed):
                with self.assertRaises(ProviderError) as caught:
                    connector_adapter._continuation(
                        {"next": malformed}, "next", "example"
                    )
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertIn("example", str(caught.exception))

    def test_probe_health_reports_a_structured_status(self):
        def failing(url, **kwargs):
            raise ProviderError("upstream unavailable")

        calls = []

        def healthy(url, **kwargs):
            calls.append((url, kwargs))
            return {}

        unhealthy = connector_adapter._probe_health(
            "example.provider", _ctx("example.provider", http=failing), "https://x/1"
        )
        self.assertFalse(unhealthy["ok"])
        self.assertEqual(unhealthy["connector"], "example.provider")
        self.assertEqual(unhealthy["status"], "unhealthy")
        self.assertEqual(unhealthy["checked_at"], NOW.isoformat())
        self.assertEqual(unhealthy["error"]["code"], "provider_error")
        self.assertTrue(unhealthy["error"]["retryable"])
        self.assertNotIn(SECRET, json.dumps(unhealthy))

        status = connector_adapter._probe_health(
            "example.provider",
            _ctx("example.provider", http=healthy),
            "https://x/1",
            extra_headers={"X-Test": "1"},
        )
        self.assertTrue(status["ok"])
        self.assertEqual(status["status"], "healthy")
        self.assertEqual(status["checked_at"], NOW.isoformat())
        self.assertNotIn("error", status)
        self.assertEqual(calls, [("https://x/1", {"extra_headers": {"X-Test": "1"}})])

    def test_host_quote_param_keeps_urllib_semantics(self):
        for value in ("page 2", "a/b", "tok+en=", "\u00e9", 42):
            with self.subTest(value=value):
                self.assertEqual(
                    connectors._quote_param(value), quote(str(value), safe="/")
                )
                self.assertEqual(
                    connectors._quote_param(value, safe=""), quote(str(value), safe="")
                )

    # --- the delegation must not change github.notifications ---------------

    def test_github_webhook_is_unchanged(self):
        adapter = connector_adapter.get_adapter("github.notifications")
        headers, body = _signed()
        event = adapter.verify_webhook(
            _ctx("github.notifications"), headers, body
        )
        self.assertEqual(event["connector"], "github.notifications")
        self.assertEqual(event["delivery_id"], "delivery-1")
        self.assertTrue(event["verified"])
        with self.assertRaises(connector_adapter.InvalidWebhookSignature):
            adapter.verify_webhook(_ctx("github.notifications"), headers, body + b" ")

    def test_github_health_is_unchanged(self):
        adapter = connector_adapter.get_adapter("github.notifications")
        calls = []

        def healthy(url, **kwargs):
            calls.append((url, kwargs))
            return {}

        status = adapter.health(_ctx("github.notifications", http=healthy))
        self.assertTrue(status["ok"])
        self.assertEqual(status["connector"], "github.notifications")
        self.assertEqual(status["status"], "healthy")
        self.assertEqual(status["checked_at"], NOW.isoformat())
        self.assertEqual(
            calls,
            [
                (
                    connectors.GITHUB_API + "/notifications?all=false&per_page=1",
                    {"extra_headers": connectors.GITHUB_HEADERS},
                )
            ],
        )

        def failing(url, **kwargs):
            raise ProviderError("upstream unavailable")

        unhealthy = adapter.health(_ctx("github.notifications", http=failing))
        self.assertFalse(unhealthy["ok"])
        self.assertEqual(unhealthy["status"], "unhealthy")
        self.assertEqual(unhealthy["error"]["code"], "provider_error")


if __name__ == "__main__":
    unittest.main()

"""microsoft.mail on the adapter seam (#83, slice D).

The Microsoft 365 mail built-in kept its provider logic in ``connectors.py``
with no adapter, so ``dt connector test microsoft.mail`` could not run and the
``list_messages`` action its manifest already declared still had no handler.
These tests pin registration, manifest and action parity, byte-identical
requests, items, delta link and caller clock against the legacy pass, honest
pass flags instead of silent truncation, the read action the manifest promised,
host dispatch through the adapter and through the legacy seam, and the harness
cases.
"""

import io
import json
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import connector_adapter, connector_conformance, connectors
from daythread.db import connect, init_db
from daythread.errors import ProviderError, ValidationError

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
TOKEN = {"access_token": "test-token"}
CONNECTOR_ID = "microsoft.mail"
DELTA_PAGE = "https://graph.microsoft.com/v1.0/me/messages/delta?$skiptoken=page-{}"
NEXT_LINK = DELTA_PAGE.format(2)
NETWORK_CASES = [
    "manifest",
    "actions",
    "action_unknown",
    "input_validation",
    "sync_pagination",
    "cursor_malformed",
    "provider_error",
    "quota",
    "health",
    "webhook_valid",
    "webhook_tampered",
    "webhook_non_ascii_signature",
    "webhook_non_ascii_timestamp",
]


class RecordingOpener:
    """Records every request and answers from a provider-shaped handler."""

    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def __call__(self, request):
        url = request.full_url
        method = request.get_method()
        data = request.data
        body = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else None
        self.requests.append({"url": url, "method": method, "body": body})
        payload = self.handler(url, method, len(self.requests))
        if isinstance(payload, BaseException):
            raise payload
        if isinstance(payload, (bytes, bytearray)):
            return bytes(payload)
        return json.dumps(payload).encode("utf-8")


def _graph_message(message_id):
    return {
        "id": message_id,
        "subject": "Subject {}".format(message_id),
        "bodyPreview": "Preview {}".format(message_id),
        "receivedDateTime": "2026-12-08T09:00:00Z",
        "from": {"emailAddress": {"address": "{}@example.com".format(message_id)}},
    }


def _mail_pages(url, method, call):
    if "skiptoken=page-2" in url:
        return {"value": [_graph_message("msg-3")]}
    return {
        "value": [_graph_message("msg-1"), _graph_message("msg-2")],
        "@odata.nextLink": NEXT_LINK,
    }


def _endless_pages(url, method, call):
    """Every page advertises a next link, so the walk hits the page cap."""
    return {
        "value": [_graph_message("msg-{}".format(call))],
        "@odata.nextLink": DELTA_PAGE.format(call + 1),
    }


def _ctx(opener, *, conn=None, home=None, moment=NOW):
    return connectors._adapter_context(
        CONNECTOR_ID, moment, dict(TOKEN), opener, conn=conn, home=home
    )


class MicrosoftMailAdapterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.conn.execute(
            "INSERT INTO connectors(id, version, status, scopes, connected_at)"
            " VALUES(?, '1.0.0', 'connected', '[]', '2026-01-01')",
            (CONNECTOR_ID,),
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _adapter(self):
        adapter = connector_adapter.get_adapter(CONNECTOR_ID)
        self.assertIsNotNone(
            adapter, "no adapter registered for {}".format(CONNECTOR_ID)
        )
        return adapter

    def _store_item(self, kind, external_id):
        self.conn.execute(
            "INSERT INTO connector_items(id, connector, kind, external_id, payload, ts)"
            " VALUES(?, ?, ?, ?, ?, ?)",
            (
                "row-{}".format(external_id),
                CONNECTOR_ID,
                kind,
                external_id,
                json.dumps({"title": "Stored"}),
                "2026-12-08T00:00:00+00:00",
            ),
        )
        self.conn.commit()

    # --- registration, manifest and action parity --------------------------

    def test_adapter_is_registered(self):
        self.assertIn(CONNECTOR_ID, connector_adapter.adapter_ids())
        adapter = self._adapter()
        self.assertIsInstance(adapter, connector_adapter.ConnectorAdapter)
        self.assertEqual(adapter.connector_id, CONNECTOR_ID)

    def test_manifest_is_the_registry_manifest(self):
        manifest = self._adapter().manifest()
        self.assertEqual(manifest, connectors.manifest(CONNECTOR_ID))
        manifest["actions"].append({"name": "mutated", "risk": "read"})
        self.assertNotIn(
            "mutated",
            [item.get("name") for item in connectors.manifest(CONNECTOR_ID)["actions"]],
        )

    def test_every_declared_action_has_an_adapter_and_a_host_handler(self):
        adapter = self._adapter()
        declared = [str(item.get("name")) for item in adapter.manifest()["actions"]]
        self.assertEqual(sorted(adapter.action_names()), sorted(declared))
        spec = connectors.get_connector(CONNECTOR_ID)
        self.assertEqual(sorted(spec.action_handlers), sorted(declared))

    def test_conformance_cases_pass(self):
        report = connector_conformance.run(CONNECTOR_ID)
        self.assertTrue(
            report["ok"],
            "{}: {}".format(CONNECTOR_ID, connector_conformance.failed_cases(report)),
        )
        self.assertEqual([case["name"] for case in report["cases"]], NETWORK_CASES)

    # --- legacy parity: requests, items and the delta cursor ---------------

    def test_pass_matches_the_legacy_function(self):
        legacy_opener = RecordingOpener(_mail_pages)
        legacy = connectors._sync_microsoft_mail(NOW, dict(TOKEN), opener=legacy_opener)
        adapter_opener = RecordingOpener(_mail_pages)
        result = self._adapter().sync(_ctx(adapter_opener), {})
        self.assertIsInstance(result, connector_adapter.SyncResult)
        self.assertEqual(list(result), legacy)
        self.assertEqual(adapter_opener.requests, legacy_opener.requests)
        self.assertEqual(len(result), 3)
        self.assertEqual(result.cursor, {})
        self.assertTrue(result.complete)
        self.assertFalse(result.capped)
        self.assertEqual(result.pages, 2)
        self.assertIsNone(result.next_cursor)

    def test_pass_keeps_the_caller_clock_for_a_message_without_a_received_date(self):
        # The legacy pass stamps such a message with the caller's moment, offset
        # included; ctx.now() would normalise it to UTC and change the item.
        moment = datetime(2026, 12, 8, 20, 0, tzinfo=timezone(timedelta(hours=8)))

        def handler(url, method, call):
            message = _graph_message("msg-1")
            message.pop("receivedDateTime")
            return {"value": [message]}

        legacy_opener = RecordingOpener(handler)
        legacy = connectors._sync_microsoft_mail(
            moment, dict(TOKEN), opener=legacy_opener
        )
        result = self._adapter().sync(
            _ctx(RecordingOpener(handler), moment=moment), {}
        )
        self.assertEqual(list(result), legacy)
        self.assertEqual(result[0]["payload"]["ts"], "2026-12-08T20:00:00+08:00")

    def test_the_delta_link_is_kept_in_the_returned_cursor(self):
        def handler(url, method, call):
            return {
                "value": [_graph_message("msg-1")],
                "@odata.deltaLink": "https://graph.microsoft.com/delta-1",
            }

        legacy_state = {}
        legacy = connectors._sync_microsoft_mail(
            NOW, dict(TOKEN), opener=RecordingOpener(handler), state=legacy_state
        )
        result = self._adapter().sync(_ctx(RecordingOpener(handler)), {})
        self.assertEqual(list(result), legacy)
        self.assertEqual(result.cursor, legacy_state)
        self.assertEqual(
            result.cursor["mail_delta"], "https://graph.microsoft.com/delta-1"
        )

    def test_a_stored_delta_link_is_the_first_request(self):
        opener = RecordingOpener(lambda url, method, call: {"value": []})
        self._adapter().sync(
            _ctx(opener), {"mail_delta": "https://graph.microsoft.com/delta-1"}
        )
        self.assertEqual(opener.requests[0]["url"], "https://graph.microsoft.com/delta-1")

    def test_an_expired_delta_link_resyncs_from_the_initial_url(self):
        def handler(url, method, call):
            if url.endswith("delta-expired"):
                return urllib.error.HTTPError(
                    url, 410, "Gone", {}, io.BytesIO(b'{"error":"resync"}')
                )
            return {"value": [_graph_message("msg-1")]}

        adapter = self._adapter()
        opener = RecordingOpener(handler)
        result = adapter.sync(
            _ctx(opener), {"mail_delta": "https://graph.microsoft.com/delta-expired"}
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(len(opener.requests), 2)
        self.assertEqual(opener.requests[1]["url"], adapter.LIST_URL)
        self.assertNotIn("mail_delta", result.cursor)

    def test_a_failing_resync_is_not_retried_forever(self):
        def handler(url, method, call):
            return urllib.error.HTTPError(
                url, 410, "Gone", {}, io.BytesIO(b'{"error":"resync"}')
            )

        opener = RecordingOpener(handler)
        with self.assertRaises(ProviderError) as caught:
            self._adapter().sync(
                _ctx(opener), {"mail_delta": "https://graph.microsoft.com/delta-1"}
            )
        self.assertEqual(caught.exception.code, "provider_error")
        self.assertEqual(len(opener.requests), 2)

    # --- actions -----------------------------------------------------------

    def test_actions_match_the_legacy_handlers(self):
        args = {"to": "maya@example.com", "subject": "Deck", "body": "Hi"}
        for name, handler, url in (
            (
                "create_draft",
                connectors._action_microsoft_mail_draft,
                "https://graph.microsoft.com/v1.0/me/messages",
            ),
            (
                "send",
                connectors._action_microsoft_mail_send,
                "https://graph.microsoft.com/v1.0/me/sendMail",
            ),
        ):
            with self.subTest(action=name):
                legacy_opener = RecordingOpener(
                    lambda url, method, call: {"id": "draft-1"}
                )
                legacy = handler(None, None, dict(TOKEN), dict(args), legacy_opener)
                adapter_opener = RecordingOpener(
                    lambda url, method, call: {"id": "draft-1"}
                )
                result = self._adapter().action(_ctx(adapter_opener), name, dict(args))
                self.assertEqual(result, legacy)
                self.assertEqual(adapter_opener.requests, legacy_opener.requests)
                self.assertEqual(adapter_opener.requests[0]["url"], url)
                self.assertEqual(adapter_opener.requests[0]["method"], "POST")

    def test_action_validation_matches_the_legacy_handlers(self):
        for name, handler in (
            ("create_draft", connectors._action_microsoft_mail_draft),
            ("send", connectors._action_microsoft_mail_send),
        ):
            with self.subTest(action=name):
                legacy_opener = RecordingOpener(lambda url, method, call: {})
                with self.assertRaises(ValidationError) as legacy_error:
                    handler(None, None, dict(TOKEN), {}, legacy_opener)
                adapter_opener = RecordingOpener(lambda url, method, call: {})
                with self.assertRaises(ValidationError) as adapter_error:
                    self._adapter().action(_ctx(adapter_opener), name, {})
                self.assertEqual(
                    str(adapter_error.exception), str(legacy_error.exception)
                )
                self.assertEqual(adapter_opener.requests, [])
                self.assertEqual(legacy_opener.requests, [])

    def test_unknown_action_and_non_object_arguments_are_refused(self):
        adapter = self._adapter()
        opener = RecordingOpener(lambda url, method, call: {})
        ctx = _ctx(opener)
        with self.assertRaises(ValidationError) as unknown:
            adapter.action(ctx, "conformance_unknown_action", {})
        self.assertIn("unknown action", str(unknown.exception))
        self.assertEqual(opener.requests, [])
        with self.assertRaises(ValidationError):
            adapter.action(ctx, adapter.action_names()[0], "not-an-object")
        self.assertEqual(opener.requests, [])

    # --- honest pass flags and malformed provider answers ------------------

    def test_malformed_continuation_is_a_provider_error(self):
        for token in (12345, {"next": "page-2"}, "", "   "):
            with self.subTest(token=token):
                body = {"value": [_graph_message("msg-1")], "@odata.nextLink": token}
                opener = RecordingOpener(lambda url, method, call, body=body: body)
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(len(opener.requests), 1)

    def test_a_malformed_page_is_a_provider_error(self):
        for payload in ({"value": None}, {"value": "msg-1"}):
            with self.subTest(payload=payload):
                opener = RecordingOpener(
                    lambda url, method, call, payload=payload: payload
                )
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(len(opener.requests), 1)

    def test_a_malformed_sender_is_a_provider_error(self):
        opener = RecordingOpener(
            lambda url, method, call: {
                "value": [{"id": "msg-1", "from": "cfo@example.com"}]
            }
        )
        with self.assertRaises(ProviderError) as caught:
            self._adapter().sync(_ctx(opener), {})
        self.assertEqual(caught.exception.code, "provider_error")
        self.assertEqual(len(opener.requests), 1)

    def test_page_cap_is_declared_instead_of_truncating(self):
        opener = RecordingOpener(_endless_pages)
        result = self._adapter().sync(_ctx(opener), {})
        self.assertEqual(result.pages, connectors.MAX_PAGES)
        self.assertEqual(len(opener.requests), connectors.MAX_PAGES)
        self.assertFalse(result.complete)
        self.assertTrue(result.capped)
        self.assertEqual(result.cap_reason, "pages")
        self.assertEqual(result.cap_limit, connectors.MAX_PAGES)
        self.assertEqual(
            result.next_cursor, DELTA_PAGE.format(connectors.MAX_PAGES + 1)
        )

    # --- host dispatch ----------------------------------------------------

    def test_read_action_answers_from_the_stored_mirror(self):
        self._store_item("message", "msg-stored")
        opener = RecordingOpener(lambda url, method, call: {})
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.call_action(
                self.conn, self.home, CONNECTOR_ID, "list_messages", {}, opener=opener
            )
        self.assertEqual(result["result"]["count"], 1)
        self.assertEqual(result["result"]["items"][0]["external_id"], "msg-stored")
        self.assertEqual(opener.requests, [])

    def test_read_action_answers_without_an_adapter(self):
        self._store_item("message", "msg-stored")
        opener = RecordingOpener(lambda url, method, call: {})
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {CONNECTOR_ID: None}
        ), mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.call_action(
                self.conn, self.home, CONNECTOR_ID, "list_messages", {}, opener=opener
            )
        self.assertEqual(result["result"]["count"], 1)
        self.assertEqual(opener.requests, [])

    def test_host_sync_dispatches_through_the_adapter(self):
        opener = RecordingOpener(_mail_pages)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
        self.assertEqual(result["items"], 3)
        self.assertEqual(result["inserted"], 3)
        self.assertEqual(len(opener.requests), 2)
        self.assertFalse(result["cap_hit"])
        self.assertIsNone(result["cap_reason"])
        self.assertIsNone(result["cap_limit"])

    def test_host_sync_reports_the_declared_page_cap(self):
        opener = RecordingOpener(_endless_pages)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
        self.assertEqual(result["items"], connectors.MAX_PAGES)
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "pages")
        self.assertEqual(result["cap_limit"], connectors.MAX_PAGES)
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("{}-page cap".format(connectors.MAX_PAGES), notice)
        self.assertIn("raising connector.max_items cannot reach", notice)

    def test_host_sync_still_uses_the_legacy_seam_without_an_adapter(self):
        opener = RecordingOpener(_mail_pages)
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {CONNECTOR_ID: None}
        ), mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
        self.assertEqual(result["items"], 3)
        self.assertEqual(len(opener.requests), 2)

    # --- webhook and health ------------------------------------------------

    def test_webhook_envelope_is_shared_and_refuses_tampering(self):
        body = json.dumps(
            {"event": "notification", "delivery_id": "delivery-1"}, sort_keys=True
        ).encode("utf-8")
        timestamp = int(NOW.timestamp())
        signature = connector_conformance.connector_adapter_signature(
            "webhook-secret", body, timestamp
        )
        headers = {
            connector_adapter.TIMESTAMP_HEADER: str(timestamp),
            connector_adapter.SIGNATURE_HEADER: signature,
        }
        adapter = self._adapter()
        ctx = connector_adapter.ConnectorContext(
            connector_id=CONNECTOR_ID,
            http=lambda *args, **kwargs: {},
            clock=lambda: NOW,
            webhook_secret="webhook-secret",
        )
        event = adapter.verify_webhook(ctx, headers, body)
        self.assertEqual(event["connector"], CONNECTOR_ID)
        self.assertTrue(event["verified"])
        self.assertEqual(event["delivery_id"], "delivery-1")
        with self.assertRaises(connector_adapter.InvalidWebhookSignature):
            adapter.verify_webhook(ctx, headers, body + b" ")

    def test_health_reports_a_structured_failure_and_a_healthy_probe(self):
        def failing(url, method, call):
            return urllib.error.HTTPError(
                url,
                503,
                "Service Unavailable",
                {},
                io.BytesIO(b'{"message":"upstream unavailable"}'),
            )

        adapter = self._adapter()
        status = adapter.health(_ctx(RecordingOpener(failing)))
        self.assertFalse(status["ok"])
        self.assertEqual(status["connector"], CONNECTOR_ID)
        self.assertEqual(status["status"], "unhealthy")
        self.assertEqual(status["checked_at"], NOW.isoformat())
        self.assertEqual(status["error"]["code"], "provider_error")
        self.assertNotIn(TOKEN["access_token"], json.dumps(status))
        healthy = adapter.health(
            _ctx(RecordingOpener(lambda url, method, call: {"value": []}))
        )
        self.assertTrue(healthy["ok"])
        self.assertEqual(healthy["status"], "healthy")


if __name__ == "__main__":
    unittest.main()

"""google.gmail on the adapter seam (#83, slice D, stack 2/3).

The Gmail built-in kept its provider logic in ``connectors.py`` with no adapter,
so ``dt connector test google.gmail`` could not run at all and the
``list_messages`` action its manifest already declared still had no handler.
These tests pin registration, manifest and action parity, byte-identical requests
and items against the legacy pass (including a non-UTC caller clock), honest pass
flags instead of silent truncation, the read action the manifest promised, host
dispatch through the adapter and through the legacy seam, and the harness cases.
"""

import ast
import io
import json
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import (
    connector_adapter,
    connector_conformance,
    connector_schema,
    connectors,
)
from daythread.db import connect, init_db
from daythread.errors import ProviderError, ValidationError

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
TOKEN = {"access_token": "test-token"}
CONNECTOR_ID = "google.gmail"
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


def _message_detail(message_id):
    return {
        "id": message_id,
        "snippet": "Snippet for {}".format(message_id),
        "internalDate": "1795000000000",
        "payload": {
            "headers": [
                {"name": "From", "value": "{}@example.com".format(message_id)},
                {"name": "Subject", "value": "Subject {}".format(message_id)},
            ]
        },
    }


def _message_id_from(url):
    return url.split("/messages/", 1)[1].split("?", 1)[0]


def _gmail_pages(url, method, call):
    if "/messages/" in url:
        return _message_detail(_message_id_from(url))
    if "pageToken=" in url:
        return {"messages": [{"id": "msg-3"}]}
    return {
        "messages": [{"id": "msg-1"}, {"id": "msg-2"}],
        "nextPageToken": "page-2",
    }


def _ctx(opener, *, conn=None, home=None, moment=NOW):
    return connectors._adapter_context(
        CONNECTOR_ID, moment, dict(TOKEN), opener, conn=conn, home=home
    )


class GoogleGmailAdapterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.conn.execute(
            "INSERT INTO connectors(id, version, status, scopes, connected_at)"
            " VALUES(?, '1.1.0', 'connected', '[]', '2026-01-01')",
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
        adapter = self._adapter()
        manifest = adapter.manifest()
        registry = connectors.manifest(CONNECTOR_ID)
        self.assertEqual(manifest, registry)
        _, digest = connector_schema.validate(manifest)
        _, registry_digest = connector_schema.validate(registry)
        self.assertEqual(digest, registry_digest)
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
            "{}: {}".format(
                CONNECTOR_ID, connector_conformance.failed_cases(report)
            ),
        )
        self.assertEqual([case["name"] for case in report["cases"]], NETWORK_CASES)

    def test_provider_fixture_is_registered(self):
        fixture = connector_conformance.get_fixture(CONNECTOR_ID)
        self.assertIsNotNone(fixture)
        self.assertEqual(fixture.cursor, connector_conformance.PAGE_CURSOR)
        # One list request plus one detail request per message.
        self.assertEqual(fixture.short_calls, 3)

    # --- legacy parity: requests and items --------------------------------

    def test_pass_matches_the_legacy_function(self):
        legacy_opener = RecordingOpener(_gmail_pages)
        legacy = connectors._sync_google_gmail(
            NOW, dict(TOKEN), opener=legacy_opener
        )
        adapter_opener = RecordingOpener(_gmail_pages)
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

    def test_pass_keeps_the_caller_clock_for_a_message_without_an_internal_date(self):
        # The legacy pass stamps such a message with the caller's moment, offset
        # included; ctx.now() would normalise it to UTC and change the item.
        moment = datetime(2026, 12, 8, 20, 0, tzinfo=timezone(timedelta(hours=8)))

        def handler(url, method, call):
            if "/messages/" in url:
                detail = _message_detail(_message_id_from(url))
                detail.pop("internalDate")
                return detail
            return {"messages": [{"id": "msg-1"}]}

        legacy_opener = RecordingOpener(handler)
        legacy = connectors._sync_google_gmail(
            moment, dict(TOKEN), opener=legacy_opener
        )
        adapter_opener = RecordingOpener(handler)
        result = self._adapter().sync(
            _ctx(adapter_opener, moment=moment), {}
        )
        self.assertEqual(list(result), legacy)
        self.assertEqual(result[0]["payload"]["ts"], "2026-12-08T20:00:00+08:00")

    def test_actions_match_the_legacy_handlers(self):
        args = {"to": "maya@example.com", "subject": "Deck", "body": "Hi"}
        for name, handler, url in (
            (
                "create_draft",
                connectors._action_google_gmail_draft,
                "https://gmail.googleapis.com/gmail/v1/users/me/drafts",
            ),
            (
                "send",
                connectors._action_google_gmail_send,
                "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            ),
        ):
            with self.subTest(action=name):
                legacy_opener = RecordingOpener(
                    lambda url, method, call: {"id": "draft-1"}
                )
                legacy = handler(
                    None, None, dict(TOKEN), dict(args), legacy_opener
                )
                adapter_opener = RecordingOpener(
                    lambda url, method, call: {"id": "draft-1"}
                )
                result = self._adapter().action(
                    _ctx(adapter_opener), name, dict(args)
                )
                self.assertEqual(result, legacy)
                self.assertEqual(adapter_opener.requests, legacy_opener.requests)
                self.assertEqual(adapter_opener.requests[0]["url"], url)
                self.assertEqual(adapter_opener.requests[0]["method"], "POST")

    def test_action_validation_matches_the_legacy_handlers(self):
        for name, handler in (
            ("create_draft", connectors._action_google_gmail_draft),
            ("send", connectors._action_google_gmail_send),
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
                body = {"messages": [{"id": "msg-1"}], "nextPageToken": token}
                opener = RecordingOpener(
                    lambda url, method, call, body=body: body
                )
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(len(opener.requests), 1)

    def test_a_malformed_feed_field_is_a_provider_error(self):
        for payload in ({"messages": None}, {"messages": "msg-1"}):
            with self.subTest(payload=payload):
                opener = RecordingOpener(
                    lambda url, method, call, payload=payload: payload
                )
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(len(opener.requests), 1)

    def test_a_malformed_header_list_is_a_provider_error(self):
        def handler(url, method, call):
            if "/messages/" in url:
                return {"id": "msg-1", "payload": {"headers": None}}
            return {"messages": [{"id": "msg-1"}]}

        opener = RecordingOpener(handler)
        with self.assertRaises(ProviderError) as caught:
            self._adapter().sync(_ctx(opener), {})
        self.assertEqual(caught.exception.code, "provider_error")
        self.assertEqual(len(opener.requests), 2)

    def test_page_cap_is_declared_instead_of_truncating(self):
        def handler(url, method, call):
            if "/messages/" in url:
                return _message_detail(_message_id_from(url))
            return {
                "messages": [{"id": "msg-{}".format(call)}],
                "nextPageToken": "page-{}".format(call + 1),
            }

        opener = RecordingOpener(handler)
        result = self._adapter().sync(_ctx(opener), {})
        self.assertEqual(result.pages, connectors.MAX_PAGES)
        self.assertFalse(result.complete)
        self.assertTrue(result.capped)
        self.assertEqual(result.cap_reason, "pages")
        self.assertEqual(result.cap_limit, connectors.MAX_PAGES)
        self.assertEqual(
            result.next_cursor, "page-{}".format(connectors.MAX_PAGES + 1)
        )

    def test_detail_cap_is_declared(self):
        def handler(url, method, call):
            if "/messages/" in url:
                return _message_detail(_message_id_from(url))
            return {"messages": [{"id": "msg-{}".format(index)} for index in range(12)]}

        opener = RecordingOpener(handler)
        result = self._adapter().sync(_ctx(opener), {})
        self.assertEqual(len(result), 10)
        self.assertEqual(len(opener.requests), 11)
        self.assertFalse(result.complete)
        self.assertTrue(result.capped)
        self.assertEqual(result.cap_reason, "messages")
        self.assertEqual(result.cap_limit, 10)

    # --- host dispatch ----------------------------------------------------

    def test_read_action_answers_from_the_stored_mirror(self):
        self._store_item("message", "msg-stored")
        opener = RecordingOpener(lambda url, method, call: {})
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.call_action(
                self.conn,
                self.home,
                CONNECTOR_ID,
                "list_messages",
                {},
                opener=opener,
            )
        self.assertEqual(result["result"]["count"], 1)
        self.assertEqual(result["result"]["items"][0]["external_id"], "msg-stored")
        self.assertEqual(opener.requests, [])

    def test_read_action_answers_without_an_adapter(self):
        self._store_item("message", "msg-stored")
        opener = RecordingOpener(lambda url, method, call: {})
        with mock.patch.dict(connector_adapter._ADAPTERS, {CONNECTOR_ID: None}):
            with mock.patch.object(
                connectors, "_get_token", return_value=dict(TOKEN)
            ):
                result = connectors.call_action(
                    self.conn,
                    self.home,
                    CONNECTOR_ID,
                    "list_messages",
                    {},
                    opener=opener,
                )
        self.assertEqual(result["result"]["count"], 1)
        self.assertEqual(opener.requests, [])

    def test_host_sync_dispatches_through_the_adapter(self):
        opener = RecordingOpener(_gmail_pages)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn,
                CONNECTOR_ID,
                now=NOW,
                home=self.home,
                opener=opener,
            )
        self.assertEqual(result["items"], 3)
        self.assertEqual(result["inserted"], 3)
        self.assertEqual(len(opener.requests), 5)
        self.assertFalse(result["cap_hit"])
        self.assertIsNone(result["cap_reason"])
        self.assertIsNone(result["cap_limit"])

    def test_host_sync_reports_the_declared_page_cap(self):
        def handler(url, method, call):
            if "/messages/" in url:
                return _message_detail(_message_id_from(url))
            return {
                "messages": [{"id": "msg-{}".format(call)}],
                "nextPageToken": "page-{}".format(call + 1),
            }

        opener = RecordingOpener(handler)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn,
                CONNECTOR_ID,
                now=NOW,
                home=self.home,
                opener=opener,
            )
        self.assertEqual(result["items"], connectors.MAX_PAGES)
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "pages")
        self.assertEqual(result["cap_limit"], connectors.MAX_PAGES)
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("{}-page cap".format(connectors.MAX_PAGES), notice)
        self.assertNotIn("GITHUB_MAX_PAGES", notice)
        self.assertIn("raising connector.max_items cannot reach", notice)

    def test_host_sync_reports_the_declared_message_budget(self):
        def handler(url, method, call):
            if "/messages/" in url:
                return _message_detail(_message_id_from(url))
            return {
                "messages": [
                    {"id": "msg-{}".format(index)} for index in range(12)
                ]
            }

        opener = RecordingOpener(handler)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn,
                CONNECTOR_ID,
                now=NOW,
                home=self.home,
                opener=opener,
            )
        self.assertEqual(result["items"], 10)
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "messages")
        self.assertEqual(result["cap_limit"], 10)
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("10-message detail budget", notice)
        self.assertIn("stays unindexed", notice)

    def test_host_sync_still_uses_the_legacy_seam_without_an_adapter(self):
        opener = RecordingOpener(_gmail_pages)
        with mock.patch.dict(connector_adapter._ADAPTERS, {CONNECTOR_ID: None}):
            with mock.patch.object(
                connectors, "_get_token", return_value=dict(TOKEN)
            ):
                result = connectors.sync(
                    self.conn,
                    CONNECTOR_ID,
                    now=NOW,
                    home=self.home,
                    opener=opener,
                )
        self.assertEqual(result["items"], 3)
        self.assertEqual(len(opener.requests), 5)

    # --- webhook, health and the adapter module contract -------------------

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
            _ctx(RecordingOpener(lambda url, method, call: {"messages": []}))
        )
        self.assertTrue(healthy["ok"])
        self.assertEqual(healthy["status"], "healthy")

    def test_adapter_module_never_imports_a_transport(self):
        source = Path(connector_adapter.__file__).read_text(encoding="utf-8")
        imported = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("urllib", imported)
        self.assertNotIn("socket", imported)
        self.assertNotIn("http", imported)


if __name__ == "__main__":
    unittest.main()

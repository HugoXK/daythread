"""microsoft.mail on the adapter seam (#83, slice D).

The Microsoft 365 mail built-in kept its provider logic in ``connectors.py``
with no adapter, so ``dt connector test microsoft.mail`` could not run and the
``list_messages`` action its manifest already declared still had no handler.
These tests pin registration, manifest and action parity, byte-identical
requests, items, delta link and caller clock against the legacy pass, honest
pass flags instead of silent truncation, the read action the manifest promised,
host dispatch through the adapter and through the legacy seam, the harness
cases, and the rule that a provider link is only ever followed on
``https://graph.microsoft.com``.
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
# A provider link is followed with the connector bearer token attached, so only
# an https://graph.microsoft.com URL may ever be dereferenced.
FOREIGN_LINKS = (
    "https://attacker.example/next",
    "https://graph.microsoft.com.evil.example/next",
    "http://graph.microsoft.com/v1.0/me/messages/delta",
    "https://user:pw@graph.microsoft.com/v1.0/next",
    "https://graph.microsoft.com:443/v1.0/next",
    "https://graph.microsoft.com",
    "not a url",
)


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

    # --- registration, manifest and the harness ----------------------------

    def test_manifest_is_the_registry_manifest(self):
        manifest = self._adapter().manifest()
        self.assertEqual(manifest, connectors.manifest(CONNECTOR_ID))
        manifest["actions"].append({"name": "mutated", "risk": "read"})
        self.assertNotIn(
            "mutated",
            [item.get("name") for item in connectors.manifest(CONNECTOR_ID)["actions"]],
        )

    def test_conformance_cases_pass(self):
        report = connector_conformance.run(CONNECTOR_ID)
        self.assertTrue(
            report["ok"],
            "{}: {}".format(CONNECTOR_ID, connector_conformance.failed_cases(report)),
        )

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

    def test_a_stored_cursor_must_be_a_graph_url(self):
        for stored in FOREIGN_LINKS:
            with self.subTest(stored=stored):
                opener = RecordingOpener(lambda url, method, call: {"value": []})
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {"mail_delta": stored})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(opener.requests, [])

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
                # The refusal path is parity too: neither seam sends a request.
                empty_legacy = RecordingOpener(lambda url, method, call: {})
                with self.assertRaises(ValidationError) as legacy_error:
                    handler(None, None, dict(TOKEN), {}, empty_legacy)
                empty_adapter = RecordingOpener(lambda url, method, call: {})
                with self.assertRaises(ValidationError) as adapter_error:
                    self._adapter().action(_ctx(empty_adapter), name, {})
                self.assertEqual(
                    str(adapter_error.exception), str(legacy_error.exception)
                )
                self.assertEqual(empty_adapter.requests, [])
                self.assertEqual(empty_legacy.requests, [])

    # --- honest pass flags and malformed provider answers ------------------

    def test_a_malformed_provider_answer_is_a_provider_error(self):
        bodies = [
            {"value": [_graph_message("msg-1")], "@odata.nextLink": token}
            for token in (12345, {"next": "page-2"}, "", "   ") + FOREIGN_LINKS
        ]
        bodies += [
            {"value": None},
            {"value": "msg-1"},
            {"value": [{"id": "msg-1", "from": "cfo@example.com"}]},
        ]
        for body in bodies:
            with self.subTest(body=body):
                opener = RecordingOpener(lambda url, method, call, body=body: body)
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                # A foreign continuation must never become a second request.
                self.assertEqual(len(opener.requests), 1)

    def test_a_delta_link_must_be_a_graph_url(self):
        for delta in (12345, "", "   ") + FOREIGN_LINKS:
            with self.subTest(delta=delta):
                body = {"value": [_graph_message("msg-1")], "@odata.deltaLink": delta}
                opener = RecordingOpener(lambda url, method, call, body=body: body)
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(len(opener.requests), 1)

    def test_the_legacy_fallback_refuses_a_foreign_link_too(self):
        for field in ("@odata.nextLink", "@odata.deltaLink"):
            for token in FOREIGN_LINKS:
                with self.subTest(field=field, token=token):
                    opener = RecordingOpener(
                        lambda url, method, call, field=field, token=token: {
                            "value": [_graph_message("msg-1")],
                            field: token,
                        }
                    )
                    with self.assertRaises(ProviderError) as caught:
                        connectors._sync_microsoft_mail(
                            NOW, dict(TOKEN), opener=opener
                        )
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
        for adapter in (connector_adapter.get_adapter(CONNECTOR_ID), None):
            with self.subTest(adapter=bool(adapter)):
                opener = RecordingOpener(lambda url, method, call: {})
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {CONNECTOR_ID: adapter}
                ), mock.patch.object(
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
                self.assertEqual(
                    result["result"]["items"][0]["external_id"], "msg-stored"
                )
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

    # --- health -----------------------------------------------------------

    def test_health_reports_a_structured_failure_without_the_token(self):
        def failing(url, method, call):
            return urllib.error.HTTPError(
                url, 503, "Service Unavailable", {}, io.BytesIO(b'{"message":"down"}')
            )

        status = self._adapter().health(_ctx(RecordingOpener(failing)))
        self.assertFalse(status["ok"])
        self.assertEqual(status["connector"], CONNECTOR_ID)
        self.assertEqual(status["error"]["code"], "provider_error")
        self.assertNotIn(TOKEN["access_token"], json.dumps(status))


if __name__ == "__main__":
    unittest.main()

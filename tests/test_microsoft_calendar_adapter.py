"""microsoft.calendar on the adapter seam (#83, slice D).

The built-in kept its provider logic in ``connectors.py`` with no adapter, so
``dt connector test microsoft.calendar`` could not run and the ``list_events``
action its manifest declared had no handler. These tests pin the post-#835
delta contract against the legacy pass - requests, changes, stored
``calendar_delta`` / ``calendar_page`` keys and caller clock - plus the
``connector.max_items`` window, host dispatch through ``_apply_calendar_delta``,
and the rule that a provider link is only ever followed on the delta endpoint.
"""

import io
import json
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import connector_adapter, connector_conformance, connectors
from daythread.db import connect, init_db
from daythread.errors import ProviderError, ValidationError

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
TOKEN = {"access_token": "test-token"}
CONNECTOR_ID = "microsoft.calendar"
ENDPOINT = "https://graph.microsoft.com/v1.0/me/calendarView/delta"
NEXT_LINK = ENDPOINT + "?$skiptoken=page-2"
# A provider link is followed with the connector bearer token attached, so only
# the calendarView delta endpoint may ever be dereferenced.
FOREIGN_LINKS = (
    "https://attacker.example/next",
    "https://graph.microsoft.com.evil.example/next",
    "http://graph.microsoft.com/v1.0/me/calendarView/delta?x=1",
    "https://user:pw@graph.microsoft.com/v1.0/me/calendarView/delta?x=1",
    "https://graph.microsoft.com:443/v1.0/me/calendarView/delta?x=1",
    "https://graph.microsoft.com/v1.0/me/messages/delta?x=1",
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
        self.requests.append(
            {
                "url": url,
                "method": method,
                "body": body,
                "prefer": request.get_header("Prefer"),
            }
        )
        payload = self.handler(url, method, len(self.requests))
        if isinstance(payload, BaseException):
            raise payload
        if isinstance(payload, (bytes, bytearray)):
            return bytes(payload)
        return json.dumps(payload).encode("utf-8")


def _graph_event(event_id):
    return {
        "id": event_id,
        "subject": "Subject {}".format(event_id),
        "start": {"dateTime": "2026-12-08T09:00:00Z"},
        "end": {"dateTime": "2026-12-08T10:00:00Z"},
    }


def _calendar_pages(url, method, call):
    if "skiptoken=page-2" in url:
        return {"value": [_graph_event("evt-3")]}
    return {
        "value": [_graph_event("evt-1"), _graph_event("evt-2")],
        "@odata.nextLink": NEXT_LINK,
    }


def _endless_pages(url, method, call):
    """Every page advertises a next link, so the walk hits the page constant."""
    return {
        "value": [_graph_event("evt-{}".format(call))],
        "@odata.nextLink": ENDPOINT + "?$skiptoken=page-{}".format(call + 1),
    }


def _ctx(opener, *, conn=None, home=None, moment=NOW, max_items=100):
    return connectors._adapter_context(
        CONNECTOR_ID,
        moment,
        dict(TOKEN),
        opener,
        conn=conn,
        home=home,
        max_items=max_items,
    )


class MicrosoftCalendarAdapterTest(unittest.TestCase):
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

    # --- legacy parity: requests, changes and the delta cursor -------------

    def test_pass_matches_the_legacy_function(self):
        legacy_state = {}
        legacy_opener = RecordingOpener(_calendar_pages)
        legacy = connectors._sync_microsoft_calendar(
            NOW, dict(TOKEN), opener=legacy_opener, state=legacy_state
        )
        adapter_opener = RecordingOpener(_calendar_pages)
        result = self._adapter().sync(_ctx(adapter_opener), {})
        self.assertIsInstance(result, connector_adapter.SyncResult)
        self.assertEqual(list(result), legacy)
        self.assertEqual(adapter_opener.requests, legacy_opener.requests)
        self.assertEqual(result.cursor, legacy_state)
        self.assertEqual(len(result), 3)
        self.assertTrue(result.complete)
        self.assertFalse(result.capped)
        self.assertEqual(result.pages, 2)
        self.assertIsNone(result.next_cursor)

    def test_the_window_narrows_the_requested_page_size(self):
        opener = RecordingOpener(lambda url, method, call: {"value": []})
        self._adapter().sync(_ctx(opener), {})
        self.assertEqual(
            opener.requests[0]["prefer"],
            'outlook.timezone="UTC", odata.maxpagesize=25',
        )
        narrow = RecordingOpener(lambda url, method, call: {"value": []})
        self._adapter().sync(_ctx(narrow, max_items=10), {})
        self.assertEqual(
            narrow.requests[0]["prefer"],
            'outlook.timezone="UTC", odata.maxpagesize=10',
        )

    def test_a_cancellation_is_a_removal_and_a_move_is_an_update(self):
        def handler(url, method, call):
            moved = dict(_graph_event("evt-2"), subject="Moved")
            return {
                "value": [
                    dict(_graph_event("evt-1"), **{"@removed": {"reason": "deleted"}}),
                    moved,
                    dict(_graph_event("evt-3"), isCancelled=True),
                ]
            }

        legacy = connectors._sync_microsoft_calendar(
            NOW, dict(TOKEN), opener=RecordingOpener(handler)
        )
        result = self._adapter().sync(_ctx(RecordingOpener(handler)), {})
        self.assertEqual(list(result), legacy)
        self.assertEqual(result[0], {"external_id": "evt-1", "removed": True})
        self.assertEqual(result[1]["payload"]["title"], "Moved")
        self.assertEqual(result[2], {"external_id": "evt-3", "removed": True})

    def test_the_delta_link_is_kept_in_the_returned_cursor(self):
        def handler(url, method, call):
            return {
                "value": [_graph_event("evt-1")],
                "@odata.deltaLink": ENDPOINT + "?$deltatoken=delta-1",
            }

        legacy_state = {}
        legacy = connectors._sync_microsoft_calendar(
            NOW, dict(TOKEN), opener=RecordingOpener(handler), state=legacy_state
        )
        result = self._adapter().sync(_ctx(RecordingOpener(handler)), {})
        self.assertEqual(list(result), legacy)
        self.assertEqual(result.cursor, legacy_state)
        self.assertEqual(
            result.cursor["calendar_delta"], ENDPOINT + "?$deltatoken=delta-1"
        )

    def test_an_expired_delta_link_resyncs_from_the_initial_url(self):
        def handler(url, method, call):
            if "deltatoken=expired" in url:
                return urllib.error.HTTPError(
                    url, 410, "Gone", {}, io.BytesIO(b'{"error":"resync"}')
                )
            return {"value": [_graph_event("evt-1")]}

        opener = RecordingOpener(handler)
        result = self._adapter().sync(
            _ctx(opener), {"calendar_delta": ENDPOINT + "?$deltatoken=expired"}
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(len(opener.requests), 2)
        self.assertIn("startDateTime=", opener.requests[1]["url"])
        self.assertNotIn("calendar_delta", result.cursor)

    def test_a_failing_resync_is_not_retried_forever(self):
        def handler(url, method, call):
            return urllib.error.HTTPError(
                url, 410, "Gone", {}, io.BytesIO(b'{"error":"resync"}')
            )

        opener = RecordingOpener(handler)
        with self.assertRaises(ProviderError) as caught:
            self._adapter().sync(
                _ctx(opener), {"calendar_delta": ENDPOINT + "?$deltatoken=delta-1"}
            )
        self.assertEqual(caught.exception.code, "provider_error")
        self.assertEqual(len(opener.requests), 2)

    # --- the connector.max_items window ------------------------------------

    def test_a_page_wider_than_the_window_is_refused(self):
        opener = RecordingOpener(_calendar_pages)
        with self.assertRaises(ValidationError):
            self._adapter().sync(_ctx(opener, max_items=1), {})
        self.assertEqual(len(opener.requests), 1)

    def test_the_window_stops_the_walk_and_stores_the_page(self):
        opener = RecordingOpener(_calendar_pages)
        result = self._adapter().sync(_ctx(opener, max_items=2), {})
        self.assertEqual(len(result), 2)
        self.assertFalse(result.complete)
        self.assertTrue(result.capped)
        self.assertEqual(result.cap_reason, "page")
        self.assertEqual(result.cap_limit, 2)
        self.assertEqual(result.cursor["calendar_page"], NEXT_LINK)
        self.assertEqual(result.next_cursor, NEXT_LINK)
        self.assertEqual(len(opener.requests), 1)

    def test_a_page_walk_stops_at_the_page_constant(self):
        opener = RecordingOpener(_endless_pages)
        result = self._adapter().sync(_ctx(opener), {})
        self.assertEqual(result.pages, connectors.MAX_PAGES)
        self.assertEqual(len(opener.requests), connectors.MAX_PAGES)
        self.assertTrue(result.capped)
        self.assertIn("calendar_page", result.cursor)

    # --- provider links and malformed answers ------------------------------

    def test_a_stored_cursor_off_the_delta_endpoint_is_refused(self):
        for stored in FOREIGN_LINKS:
            with self.subTest(stored=stored):
                opener = RecordingOpener(lambda url, method, call: {"value": []})
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {"calendar_delta": stored})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(opener.requests, [])

    def test_a_malformed_provider_answer_is_a_provider_error(self):
        bodies = [
            {"value": [_graph_event("evt-1")], "@odata.nextLink": token}
            for token in (12345, {"next": "page-2"}, "", "   ") + FOREIGN_LINKS
        ]
        bodies += [
            {"value": [_graph_event("evt-1")], "@odata.deltaLink": link}
            for link in FOREIGN_LINKS
        ]
        bodies += [
            {"value": None},
            {"value": "evt-1"},
            {"value": [{"subject": "no id"}]},
            {"value": [{"id": "evt-1", "start": "2026-12-08T09:00:00Z"}]},
            {"value": [{"id": "evt-1", "start": {}, "end": {}}]},
            {"value": [{"id": "evt-1", "@removed": "yes"}]},
        ]
        for body in bodies:
            with self.subTest(body=body):
                opener = RecordingOpener(lambda url, method, call, body=body: body)
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                # A refused link must never become a second request.
                self.assertEqual(len(opener.requests), 1)

    # --- actions -----------------------------------------------------------

    def test_actions_match_the_legacy_handlers(self):
        cases = (
            (
                "create_event",
                connectors._action_microsoft_calendar_create,
                {"title": "Board", "start": "2026-12-09T09:00:00Z"},
                "https://graph.microsoft.com/v1.0/me/events",
                "POST",
            ),
            (
                "move_event",
                connectors._action_microsoft_calendar_move,
                {"event_id": "evt 1", "start": "2026-12-09T09:00:00Z"},
                "https://graph.microsoft.com/v1.0/me/events/evt%201",
                "PATCH",
            ),
        )
        for name, handler, args, url, method in cases:
            with self.subTest(action=name):
                legacy_opener = RecordingOpener(
                    lambda url, method, call: {"id": "evt-1"}
                )
                legacy = handler(None, None, dict(TOKEN), dict(args), legacy_opener)
                adapter_opener = RecordingOpener(
                    lambda url, method, call: {"id": "evt-1"}
                )
                result = self._adapter().action(_ctx(adapter_opener), name, dict(args))
                self.assertEqual(result, legacy)
                self.assertEqual(adapter_opener.requests, legacy_opener.requests)
                self.assertEqual(adapter_opener.requests[0]["url"], url)
                self.assertEqual(adapter_opener.requests[0]["method"], method)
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

    # --- host dispatch ----------------------------------------------------

    def test_read_action_answers_from_the_stored_mirror(self):
        self._store_item("calendar", "evt-stored")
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
                        "list_events",
                        {},
                        opener=opener,
                    )
                self.assertEqual(result["result"]["count"], 1)
                self.assertEqual(
                    result["result"]["items"][0]["external_id"], "evt-stored"
                )
                self.assertEqual(opener.requests, [])

    def test_host_sync_commits_the_delta_with_both_views(self):
        opener = RecordingOpener(_calendar_pages)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
        self.assertEqual(result["items"], 3)
        self.assertEqual(result["inserted"], 3)
        self.assertFalse(result["cap_hit"])
        rows = self.conn.execute(
            "SELECT external_id FROM calendar_events WHERE connector = ?"
            " ORDER BY external_id",
            (CONNECTOR_ID,),
        ).fetchall()
        self.assertEqual([row["external_id"] for row in rows], ["evt-1", "evt-2", "evt-3"])

    def test_host_sync_removes_a_cancelled_event(self):
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            connectors.sync(
                self.conn,
                CONNECTOR_ID,
                now=NOW,
                home=self.home,
                opener=RecordingOpener(_calendar_pages),
            )

            def cancelled(url, method, call):
                return {"value": [dict(_graph_event("evt-2"), isCancelled=True)]}

            result = connectors.sync(
                self.conn,
                CONNECTOR_ID,
                now=NOW,
                home=self.home,
                opener=RecordingOpener(cancelled),
            )
        self.assertEqual(result["removed"], 1)
        rows = self.conn.execute(
            "SELECT external_id FROM calendar_events WHERE connector = ?",
            (CONNECTOR_ID,),
        ).fetchall()
        self.assertEqual(sorted(row["external_id"] for row in rows), ["evt-1", "evt-3"])

    def test_host_sync_still_uses_the_legacy_seam_without_an_adapter(self):
        opener = RecordingOpener(_calendar_pages)
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {CONNECTOR_ID: None}
        ), mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
        self.assertEqual(result["items"], 3)
        self.assertEqual(len(opener.requests), 2)

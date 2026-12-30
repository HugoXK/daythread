"""google.calendar on the adapter seam (#83, slice D).

The Google Calendar built-in kept its provider logic in ``connectors.py`` with
no adapter, so ``dt connector test google.calendar`` could not run and the
``list_events`` action its manifest declared had no handler. These tests pin the
post-#835 delta contract against the legacy pass - requests, changes, stored
``sync_token`` / ``calendar_page`` keys and caller clock - plus the
``connector.max_items`` window, host dispatch through ``_apply_calendar_delta``,
per-request quota, and the rule that a continuation is only ever followed on the
primary-events endpoint.
"""

import io
import json
import os
import socket
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import (
    cli,
    connector_adapter,
    connector_conformance,
    connector_governor,
    connector_schema,
    connectors,
)
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import EgressDenied, ProviderError, ValidationError

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
TOKEN = {"access_token": "test-token"}
CONNECTOR_ID = "google.calendar"
ENDPOINT = "https://www.googleapis.com/calendar/v3/calendars/primary/events"
# A stored page is dereferenced with the connector bearer token attached, so
# only the primary-events endpoint may ever be followed.
FOREIGN_PAGES = (
    "https://attacker.example/next",
    "https://www.googleapis.com.evil.example/calendar/v3/calendars/primary/events?x=1",
    "http://www.googleapis.com/calendar/v3/calendars/primary/events?x=1",
    "https://user:pw@www.googleapis.com/calendar/v3/calendars/primary/events?x=1",
    "https://www.googleapis.com:443/calendar/v3/calendars/primary/events?x=1",
    "https://www.googleapis.com/calendar/v3/calendars/other/events?x=1",
    ENDPOINT,
    "not a url",
)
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


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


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
                "headers": dict(request.header_items()),
            }
        )
        payload = self.handler(url, method, len(self.requests))
        if isinstance(payload, BaseException):
            raise payload
        if isinstance(payload, (bytes, bytearray)):
            return bytes(payload)
        return json.dumps(payload).encode("utf-8")


def _event(event_id):
    return {
        "id": event_id,
        "summary": "Summary {}".format(event_id),
        "start": {"dateTime": "2026-12-08T09:00:00Z"},
        "end": {"dateTime": "2026-12-08T10:00:00Z"},
    }


def _calendar_pages(url, method, call):
    if "pageToken=page-2" in url:
        return {"items": [_event("evt-3")], "nextSyncToken": "sync-1"}
    return {
        "items": [_event("evt-1"), _event("evt-2")],
        "nextPageToken": "page-2",
    }


def _endless_pages(url, method, call):
    """Every page advertises a next token, so the walk hits the page constant."""
    return {
        "items": [_event("evt-{}".format(call))],
        "nextPageToken": "page-{}".format(call + 1),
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


class GoogleCalendarAdapterTest(unittest.TestCase):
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

    # --- registration, manifest and the harness ----------------------------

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
            "{}: {}".format(CONNECTOR_ID, connector_conformance.failed_cases(report)),
        )
        self.assertEqual([case["name"] for case in report["cases"]], NETWORK_CASES)

    def test_provider_fixture_is_registered(self):
        fixture = connector_conformance.get_fixture(CONNECTOR_ID)
        self.assertIsNotNone(fixture)
        self.assertEqual(fixture.cursor, connector_conformance.PAGE_CURSOR)
        # One page request plus the page that carries the sync token.
        self.assertEqual(fixture.short_calls, 2)

    def test_dt_connector_test_exits_zero_without_a_socket_or_a_home(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with mock.patch.dict(os.environ, {"HOME": tmp.name}), mock.patch.object(
            socket, "socket", side_effect=AssertionError("socket opened")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("socket opened")
        ):
            code, out, err = run_cli(["connector", "test", CONNECTOR_ID, "--json"])
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertTrue(report["ok"])
            self.assertEqual(report["id"], CONNECTOR_ID)
            self.assertEqual(
                report["digest"],
                connector_schema.digest(connectors.manifest(CONNECTOR_ID)),
            )
            self.assertEqual(
                [case["name"] for case in report["cases"]], NETWORK_CASES
            )
            self.assertTrue(all(case["ok"] for case in report["cases"]))
            self.assertNotIn(connector_conformance.STUB_TOKEN, out)
            code, out, err = run_cli(["connector", "test", CONNECTOR_ID])
            self.assertEqual(code, 0, err)
            self.assertIn("ok    sync_pagination", out)
            self.assertIn("ok connector.v1 (13 cases, digest ", out)
        # The command must not create a home.
        self.assertEqual(list(Path(tmp.name).iterdir()), [])

    # --- legacy parity: requests, changes and the delta cursor -------------

    def test_pass_matches_the_legacy_function(self):
        legacy_state = {}
        legacy_opener = RecordingOpener(_calendar_pages)
        legacy = connectors._sync_google_calendar(
            NOW, dict(TOKEN), opener=legacy_opener, state=legacy_state
        )
        adapter_opener = RecordingOpener(_calendar_pages)
        result = self._adapter().sync(_ctx(adapter_opener), {})
        self.assertIsInstance(result, connector_adapter.SyncResult)
        self.assertEqual(list(result), legacy)
        self.assertEqual(canonical(list(result)), canonical(list(legacy)))
        self.assertEqual(adapter_opener.requests, legacy_opener.requests)
        self.assertEqual(result.cursor, legacy_state)
        self.assertEqual(result.cursor, {"sync_token": "sync-1"})
        self.assertEqual(len(result), 3)
        self.assertTrue(result.complete)
        self.assertFalse(result.capped)
        self.assertEqual(result.capped, legacy.capped)
        self.assertEqual(result.pages, 2)
        self.assertIsNone(result.next_cursor)

    def test_pass_keeps_the_caller_clock_for_a_non_utc_now(self):
        # The initial window is the caller's moment, offset included;
        # ctx.now() would normalise it to UTC and change the request.
        moment = datetime(2026, 12, 8, 20, 0, tzinfo=timezone(timedelta(hours=8)))
        legacy_opener = RecordingOpener(_calendar_pages)
        legacy = connectors._sync_google_calendar(
            moment, dict(TOKEN), opener=legacy_opener
        )
        adapter_opener = RecordingOpener(_calendar_pages)
        result = self._adapter().sync(_ctx(adapter_opener, moment=moment), {})
        self.assertEqual(list(result), legacy)
        self.assertEqual(adapter_opener.requests, legacy_opener.requests)
        self.assertIn(
            "timeMin=2026-12-07T20%3A00%3A00%2B08%3A00",
            adapter_opener.requests[0]["url"],
        )
        self.assertIn("timeMin=2026-12-07T20%3A00%3A00%2B08%3A00", adapter_opener.requests[1]["url"])

    def test_the_window_narrows_the_requested_page_size(self):
        opener = RecordingOpener(lambda url, method, call: {"items": []})
        self._adapter().sync(_ctx(opener), {})
        self.assertIn("maxResults=25", opener.requests[0]["url"])
        narrow = RecordingOpener(lambda url, method, call: {"items": []})
        self._adapter().sync(_ctx(narrow, max_items=10), {})
        self.assertIn("maxResults=10", narrow.requests[0]["url"])

    def test_a_non_positive_window_is_refused_before_a_request(self):
        opener = RecordingOpener(lambda url, method, call: {"items": []})
        with self.assertRaises(ValidationError):
            self._adapter().sync(_ctx(opener, max_items=0), {})
        self.assertEqual(opener.requests, [])

    def test_a_cancellation_is_a_removal_and_a_move_is_an_update(self):
        def handler(url, method, call):
            moved = dict(_event("evt-2"), summary="Moved")
            return {
                "items": [
                    {"id": "evt-1", "status": "cancelled"},
                    moved,
                    dict(_event("evt-3"), status="cancelled"),
                ]
            }

        legacy = connectors._sync_google_calendar(
            NOW, dict(TOKEN), opener=RecordingOpener(handler)
        )
        result = self._adapter().sync(_ctx(RecordingOpener(handler)), {})
        self.assertEqual(list(result), legacy)
        self.assertEqual(result[0], {"external_id": "evt-1", "removed": True})
        self.assertEqual(result[1]["payload"]["title"], "Moved")
        self.assertEqual(result[2], {"external_id": "evt-3", "removed": True})

    def test_the_sync_token_is_kept_in_the_returned_cursor(self):
        def handler(url, method, call):
            return {"items": [_event("evt-1")], "nextSyncToken": "sync-1"}

        legacy_state = {}
        legacy = connectors._sync_google_calendar(
            NOW, dict(TOKEN), opener=RecordingOpener(handler), state=legacy_state
        )
        result = self._adapter().sync(_ctx(RecordingOpener(handler)), {})
        self.assertEqual(list(result), legacy)
        self.assertEqual(result.cursor, legacy_state)
        self.assertEqual(result.cursor["sync_token"], "sync-1")

    def test_a_page_token_is_rebuilt_on_the_initial_url(self):
        def handler(url, method, call):
            if "pageToken=" in url:
                return {"items": [_event("evt-2")], "nextSyncToken": "sync-2"}
            return {"items": [_event("evt-1")], "nextPageToken": "a+b/c"}

        legacy_state = {"sync_token": "tok 1"}
        legacy_opener = RecordingOpener(handler)
        legacy = connectors._sync_google_calendar(
            NOW, dict(TOKEN), opener=legacy_opener, state=dict(legacy_state)
        )
        adapter_opener = RecordingOpener(handler)
        result = self._adapter().sync(_ctx(adapter_opener), dict(legacy_state))
        self.assertEqual(list(result), legacy)
        self.assertEqual(adapter_opener.requests, legacy_opener.requests)
        self.assertIn("syncToken=tok%201", adapter_opener.requests[0]["url"])
        self.assertIn("&pageToken=a%2Bb%2Fc", adapter_opener.requests[1]["url"])
        self.assertIn("syncToken=tok%201", adapter_opener.requests[1]["url"])
        self.assertNotIn("timeMin", adapter_opener.requests[1]["url"])
        self.assertEqual(result.cursor, {"sync_token": "sync-2"})

    def test_an_expired_sync_token_resyncs_from_the_initial_url(self):
        def handler(url, method, call):
            if "syncToken=expired" in url:
                return urllib.error.HTTPError(
                    url, 410, "Gone", {}, io.BytesIO(b'{"error":"resync"}')
                )
            return {"items": [_event("evt-1")], "nextSyncToken": "fresh"}

        opener = RecordingOpener(handler)
        result = self._adapter().sync(_ctx(opener), {"sync_token": "expired"})
        self.assertEqual(len(result), 1)
        self.assertEqual(len(opener.requests), 2)
        self.assertIn("timeMin=", opener.requests[1]["url"])
        self.assertNotIn("syncToken", opener.requests[1]["url"])
        self.assertEqual(result.cursor, {"sync_token": "fresh"})

    def test_an_expired_stored_page_resyncs_from_the_initial_url(self):
        def handler(url, method, call):
            if "pageToken=expired" in url:
                return urllib.error.HTTPError(
                    url, 410, "Gone", {}, io.BytesIO(b'{"error":"resync"}')
                )
            return {"items": [_event("evt-1")]}

        opener = RecordingOpener(handler)
        result = self._adapter().sync(
            _ctx(opener), {"sync_token": "tok-1", "calendar_page": ENDPOINT + "?pageToken=expired"}
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(len(opener.requests), 2)
        self.assertNotIn("pageToken", opener.requests[1]["url"])
        self.assertNotIn("syncToken", opener.requests[1]["url"])
        self.assertEqual(result.cursor, {})

    def test_a_failing_resync_is_not_retried_forever(self):
        def handler(url, method, call):
            return urllib.error.HTTPError(
                url, 410, "Gone", {}, io.BytesIO(b'{"error":"resync"}')
            )

        opener = RecordingOpener(handler)
        with self.assertRaises(ProviderError) as caught:
            self._adapter().sync(_ctx(opener), {"sync_token": "expired"})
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
        # The stored page is the URL that produced the token, with the token
        # rebuilt on it: the initial window parameters stay on every page.
        rebuilt = opener.requests[0]["url"] + "&pageToken=page-2"
        self.assertEqual(result.cursor["calendar_page"], rebuilt)
        self.assertEqual(result.next_cursor, rebuilt)
        self.assertNotIn("sync_token", result.cursor)
        self.assertEqual(len(opener.requests), 1)

    def test_a_page_walk_stops_at_the_page_constant(self):
        opener = RecordingOpener(_endless_pages)
        result = self._adapter().sync(_ctx(opener), {})
        self.assertEqual(result.pages, connectors.MAX_PAGES)
        self.assertEqual(len(opener.requests), connectors.MAX_PAGES)
        self.assertTrue(result.capped)
        self.assertIn("calendar_page", result.cursor)

    # --- provider links and malformed answers ------------------------------

    def test_a_stored_page_off_the_endpoint_is_refused(self):
        for stored in FOREIGN_PAGES + (12345, ["page"]):
            with self.subTest(stored=stored):
                opener = RecordingOpener(lambda url, method, call: {"items": []})
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {"calendar_page": stored})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(opener.requests, [])

    def test_a_stored_sync_token_that_is_not_a_string_is_refused(self):
        for stored in (12345, ["tok"], {"token": "tok"}):
            with self.subTest(stored=stored):
                opener = RecordingOpener(lambda url, method, call: {"items": []})
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {"sync_token": stored})
                self.assertEqual(caught.exception.code, "provider_error")
                self.assertEqual(opener.requests, [])

    def test_a_malformed_provider_answer_is_a_provider_error(self):
        bodies = [
            {"items": [_event("evt-1")], "nextPageToken": token}
            for token in (12345, {"next": "page-2"}, "", "   ")
        ]
        bodies += [
            {"items": [_event("evt-1")], "nextSyncToken": token}
            for token in (12345, {"sync": "sync-1"}, "   ")
        ]
        bodies += [
            {"items": None},
            {"items": "evt-1"},
            {"items": [{"summary": "no id"}]},
            {"items": [{"id": "evt-1", "start": "2026-12-08T09:00:00Z"}]},
            {"items": [{"id": "evt-1", "start": {}, "end": {}}]},
            [{"id": "evt-1"}],
        ]
        for body in bodies:
            with self.subTest(body=body):
                opener = RecordingOpener(lambda url, method, call, body=body: body)
                with self.assertRaises(ProviderError) as caught:
                    self._adapter().sync(_ctx(opener), {})
                self.assertEqual(caught.exception.code, "provider_error")
                # A refused answer must never become a second request.
                self.assertEqual(len(opener.requests), 1)

    def test_a_provider_failure_is_mapped_without_the_credential(self):
        def failing(url, method, call):
            return urllib.error.HTTPError(
                url,
                503,
                "Service Unavailable",
                {},
                io.BytesIO(b'{"message":"upstream unavailable"}'),
            )

        opener = RecordingOpener(failing)
        with self.assertRaises(ProviderError) as caught:
            self._adapter().sync(_ctx(opener), {})
        self.assertEqual(caught.exception.code, "provider_error")
        self.assertTrue(caught.exception.retryable)
        self.assertNotIn(TOKEN["access_token"], str(caught.exception))
        self.assertNotIn(
            TOKEN["access_token"], json.dumps(caught.exception.problem())
        )
        self.assertEqual(len(opener.requests), connectors.HTTP_RETRIES)

    # --- actions -----------------------------------------------------------

    def test_actions_match_the_legacy_handlers(self):
        cases = (
            (
                "create_event",
                connectors._action_google_calendar_create,
                {"title": "Board", "start": "2026-12-09T09:00:00Z"},
                ENDPOINT,
                "POST",
            ),
            (
                "move_event",
                connectors._action_google_calendar_move,
                {"event_id": "evt 1", "start": "2026-12-09T09:00:00Z"},
                ENDPOINT + "/evt%201",
                "PATCH",
            ),
            (
                "delete_event",
                connectors._action_google_calendar_delete,
                {"event_id": "evt 1"},
                ENDPOINT + "/evt%201",
                "DELETE",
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

    def test_unknown_action_and_non_object_arguments_are_refused(self):
        adapter = self._adapter()
        opener = RecordingOpener(lambda url, method, call: {})
        ctx = _ctx(opener)
        with self.assertRaises(ValidationError) as unknown:
            adapter.action(ctx, "conformance_unknown_action", {})
        self.assertEqual(unknown.exception.code, "validation_error")
        self.assertIn("unknown action", str(unknown.exception))
        self.assertEqual(opener.requests, [])
        with self.assertRaises(ValidationError):
            adapter.action(ctx, "list_events", "not-an-object")
        self.assertEqual(opener.requests, [])

    def test_read_action_requires_storage_instead_of_dereferencing_none(self):
        opener = RecordingOpener(lambda url, method, call: {})
        with self.assertRaises(ValidationError) as caught:
            self._adapter().action(_ctx(opener), "list_events", {})
        self.assertEqual(caught.exception.code, "validation_error")
        self.assertEqual(opener.requests, [])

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

    def test_host_create_action_dispatches_through_the_adapter_with_undo(self):
        opener = RecordingOpener(lambda url, method, call: {"id": "evt-new"})
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.call_action(
                self.conn,
                self.home,
                CONNECTOR_ID,
                "create_event",
                {"title": "Board", "start": "2026-12-09T09:00:00Z"},
                opener=opener,
            )
        self.assertEqual(result["result"], {"id": "evt-new"})
        self.assertEqual(result["undo"]["action"], "delete_event")
        self.assertEqual(result["undo"]["target"], {"event_id": "evt-new"})
        self.assertEqual(len(opener.requests), 1)
        self.assertEqual(opener.requests[0]["url"], ENDPOINT)
        self.assertEqual(opener.requests[0]["method"], "POST")
        self.assertEqual(
            json.loads(opener.requests[0]["body"]),
            {
                "summary": "Board",
                "start": {"dateTime": "2026-12-09T09:00:00Z"},
                "end": {"dateTime": "2026-12-09T09:00:00Z"},
            },
        )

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
        self.assertEqual(
            [row["external_id"] for row in rows], ["evt-1", "evt-2", "evt-3"]
        )
        self.assertEqual(
            connectors.get_state(self.conn, CONNECTOR_ID), {"sync_token": "sync-1"}
        )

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
                return {"items": [{"id": "evt-2", "status": "cancelled"}]}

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
        self.assertEqual(
            sorted(row["external_id"] for row in rows), ["evt-1", "evt-3"]
        )

    def test_host_sync_resumes_a_capped_pass_from_the_stored_page(self):
        set_setting(self.conn, "connector.max_items", "2")
        opener = RecordingOpener(_calendar_pages)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            first = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
            state = connectors.get_state(self.conn, CONNECTOR_ID)
            second = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
        self.assertTrue(first["cap_hit"] and first["cap_resumes"])
        self.assertNotIn("sync_token", state)
        self.assertIn("calendar_page", state)
        self.assertEqual(second["items"], 1)
        self.assertIn("pageToken=page-2", opener.requests[1]["url"])
        self.assertEqual(
            connectors.get_state(self.conn, CONNECTOR_ID), {"sync_token": "sync-1"}
        )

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
        self.assertEqual(
            connectors.get_state(self.conn, CONNECTOR_ID), {"sync_token": "sync-1"}
        )

    def test_host_sync_and_action_dispatch_through_a_swapped_stub_adapter(self):
        class StubAdapter(connector_adapter.ConnectorAdapter):
            connector_id = CONNECTOR_ID

            def __init__(self):
                self.synced = []
                self.actions = []

            def manifest(self):
                return connectors.manifest(CONNECTOR_ID)

            def action_names(self):
                return ["list_events", "create_event", "move_event", "delete_event"]

            def sync(self, ctx, cursor):
                self.synced.append((ctx.connector_id, dict(cursor)))
                return connector_adapter.SyncResult(
                    [
                        {
                            "kind": "calendar",
                            "external_id": "stub-1",
                            "payload": {
                                "title": "Stub",
                                "start": "2026-12-08T09:00:00Z",
                                "end": "2026-12-08T10:00:00Z",
                            },
                        }
                    ],
                    complete=True,
                    cursor={"stub_cursor": "kept"},
                )

            def action(self, ctx, name, args):
                self.actions.append(name)
                return {"stub": True}

        stub = StubAdapter()
        opener = RecordingOpener(lambda url, method, call: {"items": []})
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {CONNECTOR_ID: stub}
        ), mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            result = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
            action = connectors.call_action(
                self.conn, self.home, CONNECTOR_ID, "list_events", {}, opener=opener
            )
        self.assertEqual(stub.synced, [(CONNECTOR_ID, {})])
        self.assertEqual(result["items"], 1)
        self.assertEqual(
            connectors.get_state(self.conn, CONNECTOR_ID), {"stub_cursor": "kept"}
        )
        self.assertEqual(stub.actions, ["list_events"])
        self.assertEqual(action["result"], {"stub": True})
        # The stub replaced both seams, so the provider was never asked.
        self.assertEqual(opener.requests, [])

    def test_host_refuses_an_unknown_action_before_the_adapter(self):
        class RecordingAdapter(connector_adapter.GoogleCalendarAdapter):
            def __init__(self):
                self.calls = []

            def action(self, ctx, name, args):
                self.calls.append(name)
                return super().action(ctx, name, args)

        recorder = RecordingAdapter()
        opener = RecordingOpener(lambda url, method, call: {})
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {CONNECTOR_ID: recorder}
        ), mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            with self.assertRaises(ValidationError) as caught:
                connectors.call_action(
                    self.conn,
                    self.home,
                    CONNECTOR_ID,
                    "ghost_action",
                    {},
                    opener=opener,
                )
        self.assertEqual(caught.exception.code, "validation_error")
        self.assertIn("unknown action", str(caught.exception))
        self.assertEqual(recorder.calls, [])
        self.assertEqual(opener.requests, [])

    # --- quota -------------------------------------------------------------

    def test_quota_is_charged_per_request_and_refused_before_http(self):
        connector_governor.ConnectorGovernor(self.conn).set_limits(
            CONNECTOR_ID,
            connector_governor.SYNC_ACTION,
            rpm=2,
            daily=100,
            burst=2,
        )
        opener = RecordingOpener(_calendar_pages)
        with mock.patch.object(connectors, "_get_token", return_value=dict(TOKEN)):
            first = connectors.sync(
                self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
            )
            calls = len(opener.requests)
            with self.assertRaises(EgressDenied) as caught:
                connectors.sync(
                    self.conn, CONNECTOR_ID, now=NOW, home=self.home, opener=opener
                )
        # A two-request pass inside one governed sync is not refused halfway.
        self.assertEqual(first["items"], 3)
        self.assertEqual(calls, 2)
        self.assertEqual(caught.exception.code, "egress_denied")
        self.assertEqual(len(opener.requests), 2)
        self.assertNotIn(TOKEN["access_token"], json.dumps(caught.exception.problem()))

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
        healthy_opener = RecordingOpener(lambda url, method, call: {"items": []})
        healthy = adapter.health(_ctx(healthy_opener))
        self.assertTrue(healthy["ok"])
        self.assertEqual(healthy["status"], "healthy")
        self.assertTrue(healthy_opener.requests[0]["url"].startswith(ENDPOINT + "?"))


if __name__ == "__main__":
    unittest.main()

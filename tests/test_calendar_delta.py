import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from daythread import connectors, crypto, oauth
from daythread.db import connect, init_db, set_setting

GOOGLE = "google.calendar"
GRAPH = "microsoft.calendar"
NOW = datetime(2026, 11, 26, tzinfo=timezone.utc)
EVENT = {"id": "same", "summary": "Planning", "start": {"date": "2026-11-27"}}
MOVED = dict(EVENT, summary="Review", start={"date": "2026-11-28"})


@unittest.skipUnless(crypto.HAVE_CRYPTO, "requires encrypted token store")
class CalendarDeltaTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.db = connect(self.home / "db.sqlite")
        self.addCleanup(self.db.close)
        init_db(self.db)
        self.urls = []
        for provider in (GOOGLE, GRAPH):
            self.db.execute(
                "INSERT INTO connectors(id, version, status, scopes, connected_at)"
                " VALUES(?, '1.0.0', 'connected', '[]', '2026-01-01')", (provider,)
            )
            self.db.commit()
            oauth.TokenStore(self.db, self.home).save(
                provider, {"access_token": "fixture", "expires_at": "2099-01-01T00:00:00+00:00"}
            )

    def sync(self, *pages, provider=GOOGLE):
        queue = iter(pages)

        def respond(request):
            self.urls.append(request.full_url)
            page = next(queue)
            if isinstance(page, Exception):
                raise page
            return json.dumps(page).encode()

        return connectors.sync(self.db, provider, now=NOW, home=self.home, opener=respond)

    def test_move_replay_cancel_and_restore(self):
        self.sync({"items": [EVENT, dict(EVENT, id="other")]})
        self.sync({"value": [dict(EVENT, subject="Board")]}, provider=GRAPH)
        query = "SELECT title,start,created_at FROM calendar_events WHERE connector=? AND external_id='same'"
        created = self.db.execute(query, (GOOGLE,)).fetchone()["created_at"]
        self.assertEqual(self.sync({"items": [MOVED]})["updated"], 1)
        self.assertEqual(self.sync({"items": [MOVED]})["updated"], 0)
        self.assertEqual(tuple(self.db.execute(query, (GOOGLE,)).fetchone()), ("Review", "2026-11-28", created))
        cancel = {"items": [{"id": "same", "status": "cancelled"}]}
        self.assertEqual(self.sync(cancel)["removed"], 1)
        self.assertEqual(self.sync(cancel)["removed"], 0)
        self.assertIsNone(self.db.execute(query, (GOOGLE,)).fetchone())
        self.assertEqual(self.db.execute(query, (GRAPH,)).fetchone()["title"], "Board")
        for table in ("calendar_events", "connector_items"):
            self.assertEqual(self.db.execute("SELECT count(*) FROM " + table).fetchone()[0], 2)
        self.assertEqual(self.sync({"items": [EVENT]})["inserted"], 1)

    def test_graph_pages_and_both_removal_shapes(self):
        base = "https://graph.microsoft.com/v1.0/me/calendarView/delta?"
        self.sync({"value": [EVENT], "@odata.nextLink": base + "page=2"},
                  {"value": [dict(EVENT, id="b")], "@odata.deltaLink": base + "delta=3"}, provider=GRAPH)
        result = self.sync({"value": [{"id": "same", "@removed": {}}, {"id": "b", "isCancelled": True}]},
                           provider=GRAPH)
        self.assertEqual(self.urls[1:], [base + "page=2", base + "delta=3"])
        self.assertEqual(result["removed"], 2)

    def test_bad_marker_cannot_delete_event(self):
        self.sync({"value": [EVENT]}, provider=GRAPH)
        with self.assertRaises(connectors.ProviderError):
            self.sync({"value": [{"id": "same", "@removed": None}]}, provider=GRAPH)
        self.assertEqual(self.db.execute("SELECT count(*) FROM calendar_events").fetchone()[0], 1)

    def test_late_response_cannot_overwrite_newer_sync(self):
        def late_response(request):
            self.sync({"items": [MOVED], "nextSyncToken": "winner"})
            return json.dumps({"items": [EVENT], "nextSyncToken": "stale"}).encode()

        with self.assertRaisesRegex(connectors.ValidationError, "state changed"):
            connectors.sync(self.db, GOOGLE, now=NOW, home=self.home, opener=late_response)
        self.assertEqual(connectors.get_state(self.db, GOOGLE), {"sync_token": "winner"})
        self.assertEqual(self.db.execute("SELECT title FROM calendar_events").fetchone()[0], "Review")

    def test_continuation_cannot_redirect_bearer(self):
        with self.assertRaises(connectors.ProviderError):
            self.sync({"value": [EVENT], "@odata.nextLink": "https://example.org/"}, provider=GRAPH)
        self.assertEqual(len(self.urls), 1)
        self.assertFalse(connectors.get_state(self.db, GRAPH))

    def test_cap_resumes_before_advancing_watermark_and_restarts_on_expiry(self):
        set_setting(self.db, "connector.max_items", "1")
        first = self.sync({"items": [EVENT], "nextPageToken": "a+b/"})
        self.assertTrue(first["cap_hit"] and first["cap_resumes"])
        self.assertNotIn("sync_token", connectors.get_state(self.db, GOOGLE))
        self.sync({"items": [MOVED], "nextSyncToken": "new+"})
        self.assertEqual(parse_qs(urlsplit(self.urls[-1]).query)["pageToken"], ["a+b/"])
        self.sync(HTTPError(self.urls[-1], 410, "expired", {}, None), {"items": [], "nextSyncToken": "fresh"})
        self.assertEqual(parse_qs(urlsplit(self.urls[-2]).query)["syncToken"], ["new+"])
        self.assertNotIn("syncToken", self.urls[-1])
        self.assertEqual(connectors.get_state(self.db, GOOGLE), {"sync_token": "fresh"})

    def test_invalid_data_and_sql_failure_preserve_both_views_and_cursor(self):
        self.sync({"items": [EVENT], "nextSyncToken": "old"})
        with self.assertRaises(connectors.ProviderError):
            self.sync({"items": [MOVED, {"id": "bad"}], "nextSyncToken": "invalid"})
        self.db.execute("CREATE TRIGGER fail BEFORE UPDATE ON calendar_events BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.sync({"items": [MOVED], "nextSyncToken": "new"})
        self.assertEqual(connectors.get_state(self.db, GOOGLE), {"sync_token": "old"})
        self.assertEqual(self.db.execute("SELECT title FROM calendar_events").fetchone()[0], "Planning")
        self.assertEqual(json.loads(self.db.execute("SELECT payload FROM connector_items").fetchone()[0])["title"],
                         "Planning")

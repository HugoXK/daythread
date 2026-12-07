import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import connectors
from daythread.db import connect, init_db
from daythread.errors import ProviderError


class FakeGitHubEndpoint:
    """Answer the GitHub notifications endpoint the sync reads."""

    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return json.dumps(
            [
                {
                    "id": "77",
                    "unread": True,
                    "reason": "review_requested",
                    "updated_at": "2026-12-07T09:30:00Z",
                    "subject": {
                        "title": "Add the GitHub connector",
                        "type": "PullRequest",
                        "url": "https://api.github.com/repos/HugoXK/daythread/pulls/415",
                    },
                    "repository": {
                        "full_name": "HugoXK/daythread",
                        "html_url": "https://github.com/HugoXK/daythread",
                    },
                }
            ]
        ).encode("utf-8")


class ScriptedGitHubEndpoint:
    """Answer successive syncs with the payloads it is given, in order."""

    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        payload = self.payloads.pop(0) if self.payloads else []
        return json.dumps(payload).encode("utf-8")


def github_thread(thread_id, title="Add the GitHub connector", unread=True,
                  updated="2026-12-07T09:30:00Z"):
    return {
        "id": str(thread_id),
        "unread": unread,
        "reason": "review_requested",
        "updated_at": updated,
        "subject": {
            "title": title,
            "type": "PullRequest",
            "url": "https://api.github.com/repos/HugoXK/daythread/pulls/415",
        },
        "repository": {
            "full_name": "HugoXK/daythread",
            "html_url": "https://github.com/HugoXK/daythread",
        },
    }


class ConnectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_list_and_connect(self):
        items = connectors.list_connectors(self.conn)
        ids = {item["id"] for item in items}
        self.assertTrue(
            {
                "mock.gcal",
                "mock.gmail",
                "google.calendar",
                "google.gmail",
                "github.notifications",
                "microsoft.calendar",
                "microsoft.mail",
            }
            <= ids
        )
        self.assertTrue(all(item["status"] == "available" for item in items))
        connected = connectors.connect(self.conn, "mock.gmail")
        self.assertEqual(connected["status"], "connected")

    def test_sync_is_idempotent(self):
        connectors.connect(self.conn, "mock.gmail")
        first = connectors.sync(self.conn, "mock.gmail")
        second = connectors.sync(self.conn, "mock.gmail")
        self.assertEqual(first["inserted"], 2)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(len(connectors.list_items(self.conn, "mock.gmail")), 2)
        self.assertEqual(len(connectors.list_messages(self.conn)), 2)

    def test_calendar_sync(self):
        connectors.connect(self.conn, "mock.gcal")
        result = connectors.sync(self.conn, "mock.gcal")
        self.assertEqual(result["inserted"], 2)
        rows = self.conn.execute("SELECT * FROM calendar_events").fetchall()
        self.assertEqual(len(rows), 2)

    def test_sync_failure_is_recorded_and_cleared(self):
        connectors.connect(self.conn, "mock.gcal")
        spec = connectors.REGISTRY["mock.gcal"]
        original = spec.sync

        def fail(*_args, **_kwargs):
            raise ProviderError("provider is down")

        spec.sync = fail
        try:
            with self.assertRaises(ProviderError):
                connectors.sync(self.conn, "mock.gcal")
        finally:
            spec.sync = original
        row = self.conn.execute(
            "SELECT error FROM connectors WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertIn("provider is down", row["error"])
        failed = next(
            item
            for item in connectors.list_connectors(self.conn)
            if item["id"] == "mock.gcal"
        )
        self.assertIn("provider is down", failed["error"])

        connectors.sync(self.conn, "mock.gcal")
        row = self.conn.execute(
            "SELECT error FROM connectors WHERE id = 'mock.gcal'"
        ).fetchone()
        self.assertIsNone(row["error"])

    def test_sync_requires_connection(self):
        with self.assertRaises(ValueError):
            connectors.sync(self.conn, "mock.gmail")

    def test_disconnect(self):
        connectors.connect(self.conn, "mock.gmail")
        connectors.disconnect(self.conn, "mock.gmail")
        with self.assertRaises(ValueError):
            connectors.sync(self.conn, "mock.gmail")

    def test_unknown(self):
        with self.assertRaises(KeyError):
            connectors.connect(self.conn, "nope")

    def test_github_manifest_is_read_only(self):
        spec = connectors.get_connector("github.notifications")
        self.assertEqual(spec.auth, "oauth2")
        self.assertEqual(spec.oauth_provider, "github")
        self.assertEqual(spec.scopes, ["notifications"])
        self.assertEqual([item["risk"] for item in spec.actions], ["read"])
        self.assertEqual(set(spec.action_handlers), {"list_notifications"})
        self.assertTrue(spec.reconcile)

    def test_github_sync_maps_notifications(self):
        opener = FakeGitHubEndpoint()
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        items = connectors._sync_github_notifications(
            now, {"access_token": "secret"}, opener
        )
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["kind"], "message")
        self.assertEqual(item["external_id"], "notification:77")
        self.assertEqual(item["payload"]["sender"], "HugoXK/daythread")
        self.assertEqual(item["payload"]["subject"], "Add the GitHub connector")
        self.assertEqual(item["payload"]["snippet"], "review_requested · PullRequest")
        self.assertEqual(
            item["payload"]["body"],
            "https://github.com/HugoXK/daythread/pull/415",
        )
        self.assertTrue(item["payload"]["unread"])
        request = opener.requests[0]
        self.assertEqual(request.get_header("X-github-api-version"), "2022-11-28")
        self.assertIn("/notifications?all=false&per_page=50", request.full_url)
        self.assertNotIn("secret", request.full_url)

    def test_github_sync_persists_messages(self):
        self._connect_github()
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            result = connectors.sync(
                self.conn, "github.notifications", opener=FakeGitHubEndpoint()
            )
        self.assertEqual(result["items"], 1)
        self.assertEqual(result["inserted"], 1)
        message = self.conn.execute("SELECT * FROM messages").fetchone()
        self.assertEqual(message["subject"], "Add the GitHub connector")
        self.assertEqual(message["taint"], "untrusted")
        self.assertEqual(
            message["body"], "https://github.com/HugoXK/daythread/pull/415"
        )

    def _connect_github(self):
        self.conn.execute(
            """
            INSERT INTO connectors(
                id, version, status, scopes, connected_at, last_sync, token_ref, error
            ) VALUES('github.notifications', '1.0.0', 'connected', '[]',
                     '2026-12-07T00:00:00+00:00', NULL, NULL, NULL)
            """
        )
        self.conn.commit()

    def _github_sync(self, payloads):
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            return connectors.sync(
                self.conn,
                "github.notifications",
                opener=ScriptedGitHubEndpoint(payloads),
            )

    def test_github_sync_refreshes_a_changed_thread(self):
        self._connect_github()
        first = self._github_sync([[github_thread("77", title="Old title")]])
        second = self._github_sync(
            [[github_thread("77", title="New title", updated="2026-12-07T10:00:00Z")]]
        )
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(second["updated"], 1)
        items = connectors.list_items(self.conn, "github.notifications")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["payload"]["subject"], "New title")
        self.assertEqual(items[0]["payload"]["ts"], "2026-12-07T10:00:00Z")
        message = self.conn.execute("SELECT * FROM messages").fetchone()
        self.assertEqual(message["subject"], "New title")
        self.assertEqual(message["ts"], "2026-12-07T10:00:00Z")

    def test_github_sync_removes_a_thread_that_became_read(self):
        self._connect_github()
        self._github_sync([[github_thread("77")]])
        result = self._github_sync([[]])
        self.assertEqual(result["removed"], 1)
        self.assertEqual(connectors.list_items(self.conn, "github.notifications"), [])
        self.assertEqual(len(connectors.list_messages(self.conn)), 0)

    def test_github_full_page_keeps_rows_it_did_not_list(self):
        self._connect_github()
        self._github_sync([[github_thread("77")]])
        full_page = [github_thread(str(100 + index)) for index in range(50)]
        result = self._github_sync([full_page])
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["removed"], 0)
        external_ids = {
            item["external_id"]
            for item in connectors.list_items(self.conn, "github.notifications")
        }
        self.assertIn("notification:77", external_ids)
        self.assertEqual(len(external_ids), 51)

    def test_github_sync_skips_read_threads(self):
        items = connectors._sync_github_notifications(
            datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            {"access_token": "secret"},
            ScriptedGitHubEndpoint([[github_thread("77", unread=False)]]),
        )
        self.assertEqual(items, [])
        self.assertTrue(items.complete)

    def test_github_list_notifications_action_reads_the_mirror(self):
        self._connect_github()
        self._github_sync([[github_thread("77")]])
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": "secret"}
        ):
            result = connectors.call_action(
                self.conn,
                None,
                "github.notifications",
                "list_notifications",
                {},
            )
        self.assertEqual(result["result"]["count"], 1)
        self.assertEqual(
            result["result"]["items"][0]["external_id"], "notification:77"
        )

    def test_granted_scopes_accepts_github_comma_form(self):
        granted = connectors._granted_scopes("notifications, read:user")
        self.assertEqual(granted, ["notifications", "read:user"])
        self.assertTrue(connectors.oauth_scopes_ok(["notifications"], granted))
        self.assertFalse(connectors.oauth_scopes_ok(["repo"], granted))


if __name__ == "__main__":
    unittest.main()

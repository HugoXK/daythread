import json
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

from daythread import connectors, crypto, oauth
from daythread.db import connect, init_db, set_setting
from daythread.errors import ProviderError

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)


def _event(event_id, summary="Event"):
    return {
        "event_id": event_id,
        "summary": summary,
        "start_time": "1795000000",
        "end_time": "1795003600",
    }


def _task(guid, summary="Task", status=None, completed_at=None):
    task = {
        "guid": guid,
        "summary": summary,
        "completed_at": completed_at,
        "due": {"timestamp": "1795000000"},
    }
    if status:
        task["status"] = status
    return task


class FeishuOpener:
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        url = request.full_url
        if url.endswith("/calendars/primary"):
            return json.dumps({"data": {"calendar": {"calendar_id": "cal-1"}}}).encode("utf-8")
        if "/calendar/v4/calendars/" in url and "/events" in url:
            if request.get_method() == "POST":
                return json.dumps(
                    {"data": {"event": {"event_id": "new-event"}}}
                ).encode("utf-8")
            return json.dumps(
                {
                    "data": {
                        "items": [
                            {
                                "event_id": "e1",
                                "summary": "Team sync",
                                "start_time": "1795000000",
                                "end_time": "1795003600",
                            }
                        ]
                    }
                }
            ).encode("utf-8")
        if "/task/v2/tasks" in url:
            if request.get_method() == "POST":
                return json.dumps({"data": {"task": {"guid": "new-task"}}}).encode("utf-8")
            return json.dumps(
                {
                    "data": {
                        "items": [
                            {
                                "guid": "t1",
                                "summary": "Ship it",
                                "completed_at": None,
                                "due": {"timestamp": "1795000000"},
                            }
                        ]
                    }
                }
            ).encode("utf-8")
        return json.dumps({}).encode("utf-8")


class PaginatedFeishuOpener:
    def __init__(self, calendar_pages=None, task_pages=None, changelog=None):
        self.requests = []
        self.calendar_pages = list(calendar_pages or [])
        self.task_pages = list(task_pages or [])
        self.changelog = changelog
        self.changelog_calls = 0
        self.raise_410_on_changelog = False

    def __call__(self, request):
        self.requests.append(request)
        url = request.full_url
        if url.endswith("/calendars/primary"):
            return json.dumps({"data": {"calendar": {"calendar_id": "cal-1"}}}).encode("utf-8")
        if "/events/changelog" in url:
            self.changelog_calls += 1
            if self.raise_410_on_changelog:
                raise urllib.error.HTTPError(url, 410, "Gone", None, None)
            return json.dumps(self.changelog or {"data": {}}).encode("utf-8")
        if "/calendar/v4/calendars/" in url and "/events" in url:
            index = 1 if "page_token=p2" in url else 0
            page = self.calendar_pages[index]
            return json.dumps(page).encode("utf-8")
        if "/task/v2/tasks" in url:
            index = 1 if "page_token=tp2" in url else 0
            page = self.task_pages[index]
            return json.dumps(page).encode("utf-8")
        return json.dumps({}).encode("utf-8")


class FeishuConnectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_calendar_sync(self):
        opener = FeishuOpener()
        items = connectors._feishu_calendar_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, opener
        )
        self.assertEqual(items[0]["payload"]["title"], "Team sync")
        self.assertEqual(items[0]["external_id"], "e1")

    def test_task_sync(self):
        opener = FeishuOpener()
        items = connectors._feishu_task_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, opener
        )
        self.assertEqual(items[0]["kind"], "task")
        self.assertEqual(items[0]["payload"]["title"], "Ship it")
        self.assertEqual(items[0]["payload"]["status"], "open")

    def test_calendar_sync_follows_page_tokens(self):
        opener = PaginatedFeishuOpener(
            calendar_pages=[
                {"data": {"items": [_event("e1")], "has_more": True, "page_token": "p2"}},
                {"data": {"items": [_event("e2")], "has_more": False}},
            ]
        )
        items = connectors._feishu_calendar_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, opener
        )
        external_ids = {item["external_id"] for item in items}
        self.assertEqual(external_ids, {"e1", "e2"})
        self.assertTrue(any("page_token=p2" in r.full_url for r in opener.requests))

    def test_task_sync_follows_page_tokens(self):
        opener = PaginatedFeishuOpener(
            task_pages=[
                {"data": {"items": [_task("t1")], "has_more": True, "page_token": "tp2"}},
                {"data": {"items": [_task("t2")], "has_more": False}},
            ]
        )
        items = connectors._feishu_task_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, opener
        )
        self.assertEqual(len(items), 2)
        self.assertTrue(any("page_token=tp2" in r.full_url for r in opener.requests))

    def test_task_sync_dedupes_same_guid_across_pages(self):
        opener = PaginatedFeishuOpener(
            task_pages=[
                {"data": {"items": [_task("t1")], "has_more": True, "page_token": "tp2"}},
                {
                    "data": {
                        "items": [_task("t1", summary="dup"), _task("t2")],
                        "has_more": False,
                    }
                },
            ]
        )
        items = connectors._feishu_task_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, opener
        )
        self.assertEqual([item["external_id"] for item in items], ["t1", "t2"])

    def test_task_sync_bounds_repeated_page_token(self):
        repeated = {
            "data": {"items": [_task("t1")], "has_more": True, "page_token": "tp2"}
        }
        opener = PaginatedFeishuOpener(task_pages=[repeated, repeated])
        items = connectors._feishu_task_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, opener
        )
        # A server that repeats the same cursor must not loop forever: the page
        # cap bounds the request count and id dedupe collapses the repeats.
        self.assertEqual(len(opener.requests), connectors.MAX_PAGES)
        self.assertEqual([item["external_id"] for item in items], ["t1"])

    def test_task_sync_error_redacts_page_token(self):
        class LeakyOpener:
            def __init__(self):
                self.calls = 0

            def __call__(self, request):
                self.calls += 1
                if self.calls == 1:
                    return json.dumps(
                        {
                            "data": {
                                "items": [_task("t1")],
                                "has_more": True,
                                "page_token": "tp2",
                            }
                        }
                    ).encode("utf-8")
                raise urllib.error.URLError("boom " + request.full_url)

        with self.assertRaises(ProviderError) as raised:
            connectors._feishu_task_sync("https://open.feishu.cn")(
                NOW, {"access_token": "secret-token"}, LeakyOpener()
            )
        message = str(raised.exception)
        self.assertNotIn("tp2", message)
        self.assertNotIn("secret-token", message)
        self.assertIn("<redacted>", message)

    def test_task_status_mapping(self):
        opener = PaginatedFeishuOpener(
            task_pages=[
                {
                    "data": {
                        "items": [
                            _task("t1", status="done"),
                            _task("t2", status="todo"),
                            _task("t3", completed_at="1795000000000"),
                        ],
                        "has_more": False,
                    }
                }
            ]
        )
        items = connectors._feishu_task_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, opener
        )
        statuses = {item["external_id"]: item["payload"]["status"] for item in items}
        self.assertEqual(statuses, {"t1": "done", "t2": "open", "t3": "done"})

    def test_calendar_sync_bootstraps_cursor(self):
        opener = PaginatedFeishuOpener(
            calendar_pages=[
                {"data": {"items": [_event("e1")], "has_more": False}},
            ],
            changelog={
                "data": {
                    "items": [
                        {
                            "event_id": "e2",
                            "status": "created",
                            "event": _event("e2", "New change"),
                        },
                        {"event_id": "e3", "status": "deleted", "event": _event("e3")},
                    ],
                    "sync_token": "tok-1",
                    "has_more": False,
                }
            },
        )
        sync = connectors._feishu_calendar_sync("https://open.feishu.cn")
        state = {}
        items = sync(NOW, {"access_token": "x"}, opener, state)
        external_ids = {item["external_id"] for item in items}
        self.assertEqual(external_ids, {"e1", "e2"})
        self.assertEqual(state.get("calendar_sync_token"), "tok-1")
        self.assertEqual(opener.changelog_calls, 1)

        incremental = sync(NOW, {"access_token": "x"}, opener, state)
        self.assertEqual(opener.changelog_calls, 2)
        self.assertEqual(
            {item["external_id"] for item in incremental},
            {"e2"},
        )
        changelog_requests = [
            request
            for request in opener.requests
            if "/events/changelog" in request.full_url
        ]
        self.assertEqual(len(changelog_requests), 2)
        self.assertIn("sync_token=tok-1", changelog_requests[-1].full_url)
        listing_requests = [
            request
            for request in opener.requests
            if "/events?" in request.full_url and "/changelog" not in request.full_url
        ]
        self.assertEqual(len(listing_requests), 1)

    def test_calendar_sync_recovers_from_expired_cursor(self):
        opener = PaginatedFeishuOpener(
            calendar_pages=[
                {"data": {"items": [_event("e1")], "has_more": False}},
            ],
        )
        opener.raise_410_on_changelog = True
        sync = connectors._feishu_calendar_sync("https://open.feishu.cn")
        state = {"calendar_sync_token": "stale-token"}
        items = sync(NOW, {"access_token": "x"}, opener, state)
        self.assertEqual({item["external_id"] for item in items}, {"e1"})
        self.assertNotIn("calendar_sync_token", state)

    def test_changelog_cursor_expired_detection(self):
        expired = ProviderError("connector HTTP 410")
        self.assertTrue(connectors._feishu_cursor_expired(expired))
        self.assertTrue(
            connectors._feishu_cursor_expired(ProviderError("invalid sync token"))
        )
        self.assertFalse(
            connectors._feishu_cursor_expired(ProviderError("connector HTTP 500"))
        )

    def test_calendar_create_action(self):
        opener = FeishuOpener()
        result = connectors._feishu_calendar_create("https://open.feishu.cn")(
            None,
            None,
            {"access_token": "x"},
            {"title": "Review", "start": "2026-11-26T10:00:00Z"},
            opener,
        )
        self.assertEqual(result["data"]["event"]["event_id"], "new-event")
        request = opener.requests[-1]
        self.assertEqual(request.get_method(), "POST")
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(body["summary"], "Review")
        self.assertIn("timestamp", body["start_time"])

    def test_task_create_action(self):
        opener = FeishuOpener()
        result = connectors._feishu_task_create("https://open.feishu.cn")(
            None,
            None,
            {"access_token": "x"},
            {"title": "Write docs", "due": "2026-11-27T10:00:00Z"},
            opener,
        )
        self.assertEqual(result["data"]["task"]["guid"], "new-task")

    def test_oauth_config(self):
        set_setting(self.conn, "oauth.feishu.client_id", "cli_x")
        config = oauth.get_oauth_config(self.conn, "feishu", ["calendar:calendar"], self.home)
        self.assertIn("accounts.feishu.cn", config.auth_url)
        self.assertIn("open.feishu.cn", config.token_url)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_inserts_local_tasks(self):
        self.conn.execute(
            "INSERT INTO connectors(id, version, status, scopes, connected_at) VALUES('feishu.tasks', '1.0.0', 'connected', '[]', '2026-01-01')"
        )
        self.conn.commit()
        oauth.TokenStore(self.conn, self.home).save(
            "feishu.tasks",
            {
                "access_token": "x",
                "refresh_token": "r",
                "expires_at": "2099-01-01T00:00:00+00:00",
                "scope": "task:task:read task:task:write",
            },
        )
        opener = FeishuOpener()
        result = connectors.sync(
            self.conn, "feishu.tasks", now=NOW, home=self.home, opener=opener
        )
        self.assertEqual(result["inserted"], 1)
        row = self.conn.execute("SELECT * FROM tasks").fetchone()
        self.assertEqual(row["title"], "Ship it")

    def test_registry_contains_feishu_and_lark(self):
        ids = {item["id"] for item in connectors.list_connectors(self.conn)}
        self.assertIn("feishu.calendar", ids)
        self.assertIn("feishu.tasks", ids)
        self.assertIn("lark.calendar", ids)
        self.assertIn("lark.tasks", ids)


if __name__ == "__main__":
    unittest.main()

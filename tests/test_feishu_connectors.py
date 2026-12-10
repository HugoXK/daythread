import inspect
import io
import json
import sqlite3
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

from daythread import connectors, crypto, maintenance, oauth
from daythread.db import canonical, connect, init_db, set_setting
from daythread.errors import ProviderError, ValidationError

NOW = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)


def _event(event_id, summary="Event"):
    return {
        "event_id": event_id,
        "summary": summary,
        "start_time": "1795000000",
        "end_time": "1795003600",
    }


def _task(guid, summary="Task", status=None, completed_at=None, **stamps):
    task = {
        "guid": guid,
        "summary": summary,
        "completed_at": completed_at,
        "due": {"timestamp": "1795000000"},
    }
    if status:
        task["status"] = status
    task.update(stamps)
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


class TaskFeed:
    """A Feishu task listing that can fail on a page and echo the token back."""

    def __init__(self, pages, error=None, error_page=0, fail_once=False):
        self.pages = list(pages)
        self.requests = []
        self.error = error
        self.error_page = error_page
        self.fail_once = fail_once
        self._failed = False

    def __call__(self, request):
        self.requests.append(request)
        url = request.full_url
        index = 0
        if "page_token=" in url:
            token = url.split("page_token=")[1].split("&")[0]
            index = int("".join(ch for ch in token if ch.isdigit()) or 0)
        if self.error is not None and index >= self.error_page:
            if not self.fail_once or not self._failed:
                self._failed = True
                status, body = self.error
                raise urllib.error.HTTPError(
                    url, status, "provider error", {},
                    io.BytesIO(json.dumps(body).encode("utf-8")),
                )
        page = self.pages[min(index, len(self.pages) - 1)]
        return json.dumps(page).encode("utf-8")


def _paged_task_feed(pages, per_page=1, start=1795000000):
    """A task feed in the provider's newest-first order.

    Page 0 holds the newest tasks and the last page the oldest, which is how the
    Feishu task list pages. Building the fixture the other way round let a capped
    sync look correct while it stepped over rows it had never stored, so this is
    the order the acceptance tests have to use.
    """
    total = pages * per_page
    built = []
    for page in range(pages):
        offset = total - (page + 1) * per_page
        items = [
            _task(
                "t{}".format(offset + index),
                updated_at=str(start + offset + index),
            )
            for index in range(per_page)
        ]
        last = page == pages - 1
        data = {"items": items, "has_more": not last}
        if not last:
            data["page_token"] = str(page + 1)
        built.append({"data": data})
    return TaskFeed(built)


def _tie_task_feed(total, per_page=100, stamp="1795003600", prefix="g"):
    """A feed whose tasks all share one ``updated_at`` and split across pages.

    Request order (page by page) is deliberately unrelated to the listing order
    the connector sorts by: ``(milliseconds, guid)`` orders ``g10`` before
    ``g2``, so a cut made on the sorted list lands on a different page than the
    rows it leaves behind.
    """
    built = []
    page = 0
    remaining = total
    while remaining > 0:
        size = min(per_page, remaining)
        items = [
            _task(
                "{}{}".format(prefix, page * per_page + index),
                updated_at=stamp,
            )
            for index in range(size)
        ]
        remaining -= size
        last = remaining <= 0
        data = {"items": items, "has_more": not last}
        if not last:
            data["page_token"] = str(page + 1)
        built.append({"data": data})
        page += 1
    return TaskFeed(built)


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

    def _task_connector(self, opener):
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

        def run():
            return connectors.sync(
                self.conn, "feishu.tasks", now=NOW, home=self.home, opener=opener
            )

        return run

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_writes_durable_cursor(self):
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [
                            _task("t1", updated_at="1795000000"),
                            _task("t2", updated_at="1795003600"),
                        ],
                        "has_more": False,
                    }
                }
            ]
        )
        run = self._task_connector(feed)
        run()
        state = connectors.get_state(self.conn, "feishu.tasks")
        self.assertEqual(state["task_sync_token"], "1795003600|t2")
        connectors.save_state(self.conn, "feishu.tasks", state)
        self.assertEqual(
            connectors.get_state(self.conn, "feishu.tasks")["task_sync_token"],
            "1795003600|t2",
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_skips_unchanged_and_emits_new(self):
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [
                            _task("t1", updated_at="1795000000"),
                            _task("t2", updated_at="1795003600"),
                        ],
                        "has_more": False,
                    }
                }
            ]
        )
        run = self._task_connector(feed)
        self.assertEqual(run()["items"], 2)
        second = run()
        self.assertEqual(second["items"], 0)
        self.assertEqual(second["inserted"], 0)
        feed.pages = [
            {
                "data": {
                    "items": [
                        _task("t1", updated_at="1795000000"),
                        _task("t2", updated_at="1795003600"),
                        _task("t3", updated_at="1795007200"),
                    ],
                    "has_more": False,
                }
            }
        ]
        self.assertEqual(run()["items"], 1)
        stored = [
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks ORDER BY external_id")
        ]
        self.assertEqual(stored, ["t1", "t2", "t3"])

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_cursor_never_skips_truncated_items(self):
        set_setting(self.conn, "connector.max_items", "1")
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [
                            _task("t1", updated_at="1795003600"),
                            _task("t2", updated_at="1795000000"),
                        ],
                        "has_more": False,
                    }
                }
            ]
        )
        run = self._task_connector(feed)
        self.assertEqual(run()["items"], 1)
        state = connectors.get_state(self.conn, "feishu.tasks")
        # The watermark is the newest row stored, not the last one read: t2 is
        # still below it and the floor is what keeps it reachable. A watermark
        # at t2's stamp would step over every row cut off in the same pass.
        self.assertEqual(state["task_sync_token"], "1795003600|t1")
        self.assertEqual(state[connectors.TASK_FLOOR_KEY], "1795003600|t1")
        self.assertEqual(run()["items"], 1)
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        self.assertEqual(stored, {"t1", "t2"})
        state = connectors.get_state(self.conn, "feishu.tasks")
        self.assertEqual(state["task_sync_token"], "1795003600|t1")
        self.assertNotIn(connectors.TASK_FLOOR_KEY, state)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_cursor_never_skips_same_stamp_truncation(self):
        # Two tasks that share the newest stamp are one watermark value to a
        # timestamp-only cursor, so a cut between them dropped the second one
        # permanently. The guid tiebreak has to keep progress inside the group.
        for stamps in (
            ("1795003600", "1795003600"),          # same epoch second
            ("1795003600123", "1795003600999"),    # same second, different ms
        ):
            self.tearDown()
            self.setUp()
            set_setting(self.conn, "connector.max_items", "1")
            feed = TaskFeed(
                [
                    {
                        "data": {
                            "items": [
                                _task("t1", updated_at=stamps[0]),
                                _task("t2", updated_at=stamps[1]),
                            ],
                            "has_more": False,
                        }
                    }
                ]
            )
            run = self._task_connector(feed)
            self.assertEqual(run()["items"], 1)
            self.assertEqual(run()["items"], 1)
            stored = {
                row["external_id"]
                for row in self.conn.execute("SELECT external_id FROM tasks")
            }
            self.assertEqual(stored, {"t1", "t2"})
            self.assertEqual(run()["items"], 0)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_cursor_same_stamp_group_larger_than_limit(self):
        # Strictly-below comparison without the guid tiebreak re-reads the same
        # first page forever once the group is bigger than the limit.
        set_setting(self.conn, "connector.max_items", "2")
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [
                            _task("t1", updated_at="1795003600"),
                            _task("t2", updated_at="1795003600"),
                            _task("t3", updated_at="1795003600"),
                        ],
                        "has_more": False,
                    }
                }
            ]
        )
        run = self._task_connector(feed)
        self.assertEqual(run()["items"], 2)
        self.assertEqual(run()["items"], 1)
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        self.assertEqual(stored, {"t1", "t2", "t3"})
        self.assertEqual(run()["items"], 0)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_cap_hit_still_makes_progress(self):
        # More pages than MAX_PAGES is a clean stop at a page boundary, not a
        # broken page: the sync stores what it read and remembers the page it
        # stopped on, so the next sync continues into the tail instead of
        # re-reading pages one to MAX_PAGES and never reaching the last task.
        set_setting(self.conn, "connector.max_items", "2")
        self.assertGreater(connectors.MAX_PAGES, 1)
        pages = connectors.MAX_PAGES + 1
        feed = _paged_task_feed(pages)
        run = self._task_connector(feed)
        results = [run() for _ in range(3)]
        inserted = [result["inserted"] for result in results]
        # Six one-task pages, two tasks per sync: every sync before the end
        # makes progress and the whole feed lands, tail included.
        self.assertEqual(inserted, [2, 2, 2])
        self.assertTrue(results[0]["cap_hit"])
        self.assertFalse(results[-1]["cap_hit"])
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        self.assertEqual(
            stored, {"t{}".format(index) for index in range(pages)}
        )
        # Page 6 had to be requested for the tail to land: the resume token is
        # what makes it reachable.
        self.assertTrue(
            any("page_token={}".format(pages - 1) in request.full_url
                for request in feed.requests)
        )
        self.assertLessEqual(
            len(feed.requests), connectors.MAX_PAGES + pages
        )
        # Drained: the resume page is cleared and a further sync is a no-op.
        state = connectors.get_state(self.conn, "feishu.tasks")
        self.assertNotIn(connectors.TASK_PAGE_KEY, state)
        self.assertEqual(
            state["task_sync_token"],
            "{}|t{}".format(1795000000 + pages - 1, pages - 1),
        )
        self.assertEqual(run()["inserted"], 0)
        # A provider-broken page is not a cap hit: it writes no watermark and
        # leaves the resume point alone.
        before = connectors.get_state(self.conn, "feishu.tasks")
        broken_feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [_task("t1", updated_at="1795009000")],
                        "has_more": True,
                        "page_token": "1",
                    }
                },
                {"data": ["not", "a", "mapping"]},
            ]
        )
        broken = connectors.sync(
            self.conn, "feishu.tasks", now=NOW, home=self.home, opener=broken_feed
        )
        self.assertFalse(broken["cap_hit"])
        self.assertEqual(connectors.get_state(self.conn, "feishu.tasks"), before)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_cap_stop_keeps_the_oldest_page(self):
        # The seat-1 repro: 30 tasks over six newest-first pages, max_items=7,
        # so the page cap stops the first sync after five pages with 23 rows
        # waiting. The old shape stored the oldest rows, advanced its watermark
        # on the cap and reported the last sync as a success with inserted=0
        # while t0..t4 were still missing.
        set_setting(self.conn, "connector.max_items", "7")
        feed = _paged_task_feed(6, per_page=5)
        run = self._task_connector(feed)
        result = None
        for _ in range(10):
            result = run()
            stored = self.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
            if stored == 30:
                break
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        self.assertEqual(
            stored, {"t{}".format(index) for index in range(30)}
        )
        # The sync that finished the feed had nothing left to promise.
        self.assertFalse(result["cap_hit"])
        state = connectors.get_state(self.conn, "feishu.tasks")
        self.assertNotIn(connectors.TASK_PAGE_KEY, state)
        self.assertNotIn(connectors.TASK_FLOOR_KEY, state)
        self.assertEqual(state["task_sync_token"], "1795000029|t29")

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_tie_feed_loses_nothing_across_page_boundaries(self):
        # 251 tasks share one updated_at and split over three pages, while the
        # listing sorts them by guid. The cut at max_items therefore falls on a
        # page unrelated to the rows left behind; resuming from that page used
        # to skip an earlier page, move the watermark past the rows it never
        # read, and drop them for good (250/251 at 5f041b8c).
        feed = _tie_task_feed(251, per_page=100)
        run = self._task_connector(feed)
        for _ in range(8):
            run()
            stored = self.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
            if stored == 251:
                break
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        expected = {"g{}".format(index) for index in range(251)}
        self.assertEqual(expected - stored, set())
        self.assertEqual(stored, expected)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_same_second_new_task_with_a_lower_guid_is_ingested(self):
        # The watermark ends as "<second>|b". A task created in that same second
        # with guid "a" sorts below "b" in (milliseconds, guid), and the provider
        # does not order a same-second group by guid at all. The old filter
        # compared the guid half too, so "a" was skipped on every steady-state
        # pass and stayed missing until it was edited in a later second. Only
        # rows strictly older than the watermark second may be skipped.
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [_task("b", updated_at="1795003600")],
                        "has_more": False,
                    }
                }
            ]
        )
        run = self._task_connector(feed)
        first = run()
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(
            connectors.get_state(self.conn, "feishu.tasks")["task_sync_token"],
            "1795003600|b",
        )
        # "a" is a new task in the watermark's second and sorts below "b".
        feed.pages[0]["data"]["items"] = [
            _task("b", updated_at="1795003600"),
            _task("a", updated_at="1795003600"),
        ]
        for _ in range(3):
            result = run()
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        self.assertEqual(stored, {"a", "b"})
        self.assertEqual(result["inserted"], 0)
        # An older row is still stale and stays out.
        feed.pages[0]["data"]["items"] = [
            _task("b", updated_at="1795003600"),
            _task("z", updated_at="1795003599"),
        ]
        result = run()
        self.assertEqual(result["inserted"], 0)
        self.assertEqual(
            {
                row["external_id"]
                for row in self.conn.execute("SELECT external_id FROM tasks")
            },
            {"a", "b"},
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_one_stamp_feed_past_the_page_cap_completes(self):
        # 600 tasks, one updated_at, six pages, max_items=1000: the cap stops the
        # first sync after five pages. The resume page has to bring the sixth
        # page in, and the whole feed has to land.
        set_setting(self.conn, "connector.max_items", "1000")
        feed = _tie_task_feed(600, per_page=100)
        run = self._task_connector(feed)
        run()
        run()
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        expected = {"g{}".format(index) for index in range(600)}
        self.assertEqual(expected - stored, set())
        self.assertEqual(stored, expected)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_missing_next_token_is_not_a_clean_cap_stop(self):
        # A page that says has_more but carries no page_token is broken, not a
        # boundary: the unread pages sit below any watermark taken here, so no
        # resume page and no cursor may be written, and the next sync retries
        # page one instead of jumping past the tail.
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [_task("t1", updated_at="1795005000")],
                        "has_more": True,
                    }
                },
                {
                    "data": {
                        "items": [_task("t0", updated_at="1795000000")],
                        "has_more": False,
                    }
                },
            ]
        )
        run = self._task_connector(feed)
        result = run()
        self.assertFalse(result["cap_hit"])
        self.assertEqual(len(feed.requests), 1)
        state = connectors.get_state(self.conn, "feishu.tasks")
        self.assertNotIn(connectors.TASK_CURSOR_KEY, state)
        self.assertNotIn(connectors.TASK_PAGE_KEY, state)
        run()
        self.assertEqual(len(feed.requests), 2)
        self.assertNotIn("page_token=", feed.requests[1].full_url)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_cut_inside_a_page_resumes_from_that_page(self):
        # Five tasks on one page with max_items=2: the cut falls inside the
        # page, so the next sync has to re-read it. The strictly-greater filter
        # drops the two rows already stored and the rest still lands.
        set_setting(self.conn, "connector.max_items", "2")
        feed = _paged_task_feed(1, per_page=5)
        run = self._task_connector(feed)
        inserted = [run()["inserted"] for _ in range(4)]
        self.assertEqual(inserted[:3], [2, 2, 1])
        self.assertEqual(inserted[3], 0)
        stored = [
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks ORDER BY external_id")
        ]
        self.assertEqual(stored, ["t0", "t1", "t2", "t3", "t4"])
        self.assertNotIn(
            connectors.TASK_PAGE_KEY, connectors.get_state(self.conn, "feishu.tasks")
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_expired_resume_page_restarts_without_losing_rows(self):
        # The page token remembered from a capped sync can expire. The connector
        # drops it (and the watermark) and lists from page one again, and the
        # tail still converges instead of sticking on the expired token.
        set_setting(self.conn, "connector.max_items", "2")
        pages = connectors.MAX_PAGES + 1
        first = self._task_connector(_paged_task_feed(pages))
        first()
        state = connectors.get_state(self.conn, "feishu.tasks")
        self.assertEqual(state.get(connectors.TASK_PAGE_KEY), "2")
        expiring = _paged_task_feed(pages)
        expiring.error = (400, {"code": 99991400, "msg": "invalid page_token"})
        expiring.error_page = 2
        expiring.fail_once = True
        for _ in range(pages):
            connectors.sync(
                self.conn, "feishu.tasks", now=NOW, home=self.home, opener=expiring
            )
        stored = {
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks")
        }
        self.assertEqual(
            stored, {"t{}".format(index) for index in range(pages)}
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_incomplete_listing_keeps_cursor(self):
        # Page 2 is malformed, so the pages after it were never read. Advancing
        # the watermark here would put their tasks below it for good.
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [_task("t1", updated_at="1795003600")],
                        "has_more": True,
                        "page_token": "p1",
                    }
                },
                {"data": ["not", "a", "mapping"]},
            ]
        )
        run = self._task_connector(feed)
        connectors.save_state(
            self.conn, "feishu.tasks", {"task_sync_token": "1795000000"}
        )
        result = run()
        self.assertEqual(result["items"], 1)
        self.assertEqual(result["inserted"], 1)
        self.assertEqual(
            connectors.get_state(self.conn, "feishu.tasks")["task_sync_token"],
            "1795000000",
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_failed_insert_keeps_cursor(self):
        # cursor and rows commit together: an insert that fails must leave the
        # previous watermark in place, or the task below it is lost.
        self.conn.execute(
            """
            CREATE TRIGGER fail_t2 BEFORE INSERT ON tasks
            WHEN NEW.external_id = 't2'
            BEGIN SELECT RAISE(ABORT, 'boom'); END
            """
        )
        self.conn.commit()
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [
                            _task("t1", updated_at="1795000000"),
                            _task("t2", updated_at="1795003600"),
                        ],
                        "has_more": False,
                    }
                }
            ]
        )
        run = self._task_connector(feed)
        with self.assertRaises(sqlite3.DatabaseError):
            run()
        self.conn.rollback()
        self.assertNotIn(
            "task_sync_token", connectors.get_state(self.conn, "feishu.tasks")
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) AS n FROM tasks").fetchone()["n"], 0
        )

    def test_feishu_cursor_expired_detects_invalid_page_token(self):
        expired = ProviderError(
            "connector HTTP 400: invalid page_token (code 99991400)"
        )
        expired.provider_status = 400
        self.assertTrue(connectors._feishu_cursor_expired(expired))
        self.assertTrue(connectors._feishu_cursor_expired(ProviderError("connector HTTP 410")))
        self.assertTrue(
            connectors._feishu_cursor_expired(ProviderError("invalid sync token"))
        )
        server = ProviderError("connector HTTP 500: invalid page_token")
        server.provider_status = 500
        self.assertFalse(connectors._feishu_cursor_expired(server))
        self.assertFalse(
            connectors._feishu_cursor_expired(ProviderError("connector request failed: boom"))
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_restarts_on_invalid_page_token(self):
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [_task("t1", updated_at="1795003600")],
                        "has_more": True,
                        "page_token": "p1",
                    }
                },
                {
                    "data": {
                        "items": [_task("t2", updated_at="1795007200")],
                        "has_more": False,
                    }
                },
            ],
            error=(400, {"code": 99991400, "msg": "invalid page_token"}),
            error_page=1,
            fail_once=True,
        )
        run = self._task_connector(feed)
        connectors.save_state(self.conn, "feishu.tasks", {"task_sync_token": "1795000000"})
        result = run()
        self.assertEqual(result["inserted"], 2)
        stored = [
            row["external_id"]
            for row in self.conn.execute("SELECT external_id FROM tasks ORDER BY external_id")
        ]
        self.assertEqual(stored, ["t1", "t2"])
        self.assertEqual(
            connectors.get_state(self.conn, "feishu.tasks")["task_sync_token"],
            "1795007200|t2",
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_task_sync_failure_keeps_previous_cursor(self):
        run = self._task_connector(TaskFeed([{"data": {"items": [], "has_more": False}}]))
        run()
        connectors.save_state(self.conn, "feishu.tasks", {"task_sync_token": "1795000000"})
        failing = TaskFeed(
            [{"data": {"items": [], "has_more": False}}],
            error=(500, {"msg": "provider down"}),
        )
        with self.assertRaises(ProviderError) as raised:
            connectors.sync(
                self.conn, "feishu.tasks", now=NOW, home=self.home, opener=failing
            )
        self.assertEqual(raised.exception.provider_status, 500)
        self.assertEqual(
            connectors.get_state(self.conn, "feishu.tasks")["task_sync_token"],
            "1795000000",
        )

    def test_provider_error_redacts_page_token(self):
        url = (
            "https://open.feishu.cn/open-apis/task/v2/tasks"
            "?page_size=100&page_token=tp2-secret"
        )

        def opener(request):
            raise urllib.error.HTTPError(
                request.full_url,
                400,
                "Bad Request",
                {},
                io.BytesIO(
                    json.dumps(
                        {"code": 99991400, "msg": "invalid page_token: tp2-secret"}
                    ).encode("utf-8")
                ),
            )

        with self.assertRaises(ProviderError) as raised:
            connectors._http_json(url, {"access_token": "secret-token"}, opener)
        message = str(raised.exception)
        self.assertIn("invalid page_token", message)
        self.assertNotIn("tp2-secret", message)
        self.assertNotIn("secret-token", message)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_connector_reset_clears_task_cursor(self):
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [_task("t1", updated_at="1795003600")],
                        "has_more": False,
                    }
                }
            ]
        )
        run = self._task_connector(feed)
        run()
        self.assertIn(
            "task_sync_token", connectors.get_state(self.conn, "feishu.tasks")
        )
        connectors.clear_state(self.conn, "feishu.tasks")
        self.assertNotIn(
            "task_sync_token", connectors.get_state(self.conn, "feishu.tasks")
        )
        self.assertEqual(run()["items"], 1)

    def test_task_cursor_ignores_bad_state_and_rejects_oversize(self):
        feed = TaskFeed(
            [
                {
                    "data": {
                        "items": [_task("t1", updated_at="1795003600")],
                        "has_more": False,
                    }
                }
            ]
        )
        items = connectors._feishu_task_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, feed, {"task_sync_token": 1795000000}
        )
        self.assertEqual([item["external_id"] for item in items], ["t1"])
        with self.assertRaises(ValidationError):
            connectors._store_task_cursor({}, "1" * 129)

    def test_task_sync_stops_on_malformed_page(self):
        feed = TaskFeed([{"data": ["not", "a", "mapping"]}])
        items = connectors._feishu_task_sync("https://open.feishu.cn")(
            NOW, {"access_token": "x"}, feed
        )
        self.assertEqual(items, [])

    def test_registry_contains_feishu_and_lark(self):
        ids = {item["id"] for item in connectors.list_connectors(self.conn)}
        self.assertIn("feishu.calendar", ids)
        self.assertIn("feishu.tasks", ids)
        self.assertIn("lark.calendar", ids)
        self.assertIn("lark.tasks", ids)


OLD_TS = "2000-01-01T00:00:00+00:00"
# More rows than the oldest supported SQLite can bind in one statement (999):
# a bulk import that shares one provider second pins this many rows at once.
BULK_PINNED = 1200


class TaskResumePageTest(unittest.TestCase):
    """#297: the resume helper takes only the two values it actually reads."""

    def _listing(self, items, complete=True, capped=False, next_token="", page_order=None, resume_from=""):
        listing = connectors._TaskListing(
            items, complete, capped, next_token, page_order
        )
        listing.resume_from = resume_from
        return listing

    def test_signature_reads_only_listing_and_limit(self):
        parameters = list(inspect.signature(connectors._task_resume_page).parameters)
        self.assertEqual(parameters, ["listing", "limit"])

    def test_pending_rows_resume_on_the_page_that_holds_them(self):
        items = [
            {"kind": "task", "external_id": "t1", "payload": {}, "_feishu_task_page": "p1"},
            {"kind": "task", "external_id": "t2", "payload": {}, "_feishu_task_page": "p2"},
        ]
        listing = self._listing(items, complete=False, page_order=["p1", "p2"])
        self.assertEqual(connectors._task_resume_page(listing, 1), "p2")

    def test_capped_listing_with_nothing_pending_resumes_at_next_token(self):
        items = [{"kind": "task", "external_id": "t1", "payload": {}, "_feishu_task_page": "p1"}]
        listing = self._listing(
            items, complete=False, capped=True, next_token="tp2", page_order=["p1"]
        )
        self.assertEqual(connectors._task_resume_page(listing, 5), "tp2")

    def test_complete_listing_with_nothing_pending_clears_the_page(self):
        items = [{"kind": "task", "external_id": "t1", "payload": {}, "_feishu_task_page": "p1"}]
        listing = self._listing(items, complete=True, page_order=["p1"])
        self.assertIsNone(connectors._task_resume_page(listing, 5))

    def test_broken_page_keeps_the_page_it_started_from(self):
        listing = self._listing(
            [], complete=False, capped=False, resume_from="p3"
        )
        self.assertEqual(connectors._task_resume_page(listing, 5), "p3")


class TaskListingShapeTest(unittest.TestCase):
    """#298: the listing carries no attribute that nothing reads."""

    def test_listing_has_no_cursor_attribute(self):
        listing = connectors._TaskListing([], True)
        self.assertFalse(hasattr(listing, "cursor"))

    def test_listing_still_carries_what_the_walk_reads(self):
        listing = connectors._TaskListing([], True, True, "tp2", ["p1"])
        listing.resume_from = "p1"
        self.assertTrue(listing.complete)
        self.assertTrue(listing.capped)
        self.assertEqual(listing.next_token, "tp2")
        self.assertEqual(listing.page_order, ["p1"])
        self.assertEqual(listing.resume_from, "p1")
        self.assertFalse(hasattr(listing, "floor"))


class TaskRetentionTest(unittest.TestCase):
    """#295: retention must not prune the rows a watermark still compares against."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _watermark(self, text="1795003600", guid="g2"):
        value = "{}{}{}".format(text, connectors.TASK_CURSOR_SEP, guid)
        self.conn.execute(
            "INSERT OR REPLACE INTO connector_state(connector, key, value, updated_at) VALUES('feishu.tasks', ?, ?, ?)",
            (connectors.TASK_CURSOR_KEY, value, "2026-01-01T00:00:00+00:00"),
        )
        self.conn.commit()

    def _row(self, external_id="g1", payload=None, ts=OLD_TS, kind="task"):
        payload = payload if payload is not None else {
            "title": "T",
            "status": "open",
            "due": None,
            "provider_ts": "1795003600",
        }
        raw = payload if isinstance(payload, str) else canonical(payload)
        self.conn.execute(
            "INSERT INTO connector_items(id, connector, kind, external_id, payload, ts) VALUES(?,?,?,?,?,?)",
            ("ci-" + external_id, "feishu.tasks", kind, external_id, raw, ts),
        )
        self.conn.commit()

    def _count(self):
        return self.conn.execute("SELECT COUNT(*) FROM connector_items").fetchone()[0]

    def test_prune_keeps_the_rows_the_watermark_still_compares(self):
        self._watermark()
        self._row()
        removed = maintenance.prune(self.conn, older_than_days=1)
        self.assertEqual(self._count(), 1)
        # `prune` returns only the tables it changed, so a pinned row that was
        # kept is an absent key rather than a zero.
        self.assertEqual(removed.get("connector_items", 0), 0)

    def test_prune_still_drops_task_rows_without_a_watermark(self):
        self._row()
        removed = maintenance.prune(self.conn, older_than_days=1)
        self.assertEqual(self._count(), 0)
        self.assertEqual(removed.get("connector_items"), 1)

    def test_prune_drops_rows_whose_second_the_watermark_moved_past(self):
        self._watermark(text="1795007200")
        self._row()
        removed = maintenance.prune(self.conn, older_than_days=1)
        self.assertEqual(self._count(), 0)
        self.assertEqual(removed.get("connector_items"), 1)

    def test_prune_drops_rows_with_unreadable_state_or_payload(self):
        self._watermark(text="not-a-time")
        self._row(payload="{not json")
        removed = maintenance.prune(self.conn, older_than_days=1)
        self.assertEqual(self._count(), 0)
        self.assertEqual(removed.get("connector_items"), 1)

    def test_prune_keeps_non_task_rows_prunable(self):
        self._watermark()
        self._row(kind="calendar")
        removed = maintenance.prune(self.conn, older_than_days=1)
        self.assertEqual(self._count(), 0)
        self.assertEqual(removed.get("connector_items"), 1)

    def test_a_pinned_row_is_still_recognised_as_stored(self):
        self._watermark()
        self._row()
        maintenance.prune(self.conn, older_than_days=1)
        listing = connectors._TaskListing(
            [
                {
                    "kind": "task",
                    "external_id": "g1",
                    "payload": {},
                    "_feishu_task_ts": (1795003600000, "1795003600", "g1"),
                }
            ],
            True,
        )
        filtered = connectors._drop_stored_task_rows(
            self.conn, "feishu.tasks", listing, (1795003600000, "g2"), None
        )
        self.assertEqual(list(filtered), [])

    def test_prune_pins_a_bulk_import_sharing_one_second(self):
        # A bulk import shares one provider second, so the pinned set can be
        # larger than SQLite's bound-variable limit; the pinned ids must all
        # survive and the rows outside the set must still be pruned.
        self._watermark()
        rows = [
            (
                "ci-g{}".format(index),
                "feishu.tasks",
                "task",
                "g{}".format(index),
                canonical(
                    {
                        "title": "T",
                        "status": "open",
                        "due": None,
                        "provider_ts": "1795003600",
                    }
                ),
                OLD_TS,
            )
            for index in range(BULK_PINNED)
        ]
        rows.append(
            (
                "ci-gone",
                "feishu.tasks",
                "task",
                "gone",
                canonical(
                    {
                        "title": "T",
                        "status": "open",
                        "due": None,
                        "provider_ts": "1795000000",
                    }
                ),
                OLD_TS,
            )
        )
        self.conn.executemany(
            "INSERT INTO connector_items(id, connector, kind, external_id, payload, ts) "
            "VALUES(?,?,?,?,?,?)",
            rows,
        )
        self.conn.commit()
        removed = maintenance.prune(self.conn, older_than_days=1)
        self.assertEqual(self._count(), BULK_PINNED)
        self.assertEqual(removed.get("connector_items"), 1)


if __name__ == "__main__":
    unittest.main()

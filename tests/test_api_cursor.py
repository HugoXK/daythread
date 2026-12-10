"""Cursor pagination on /v1/facts, /v1/runs and /v1/notifications (#106)."""

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from daythread import scheduler
from daythread.db import connect, init_db
from daythread.server import ApiServer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class CursorPaginationApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token
        self.opener = urllib.request.build_opener(_NoRedirect)

    def tearDown(self):
        self.conn.close()
        self.server.stop()
        self.tmp.cleanup()

    def request(self, method, path, payload=None):
        headers = {"Authorization": "Bearer {}".format(self.token)}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data, method=method, headers=headers,
        )
        try:
            with self.opener.open(request, timeout=5) as response:
                return response.status, json.loads(response.read()), dict(response.headers)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}, dict(exc.headers)

    def add_fact(self, predicate="note", value="tea", subject="self"):
        status, fact, _ = self.request(
            "POST", "/v1/facts",
            {"subject_type": "self", "subject_id": subject,
             "predicate": predicate, "value": value},
        )
        self.assertEqual(status, 201, fact)
        return fact

    def add_run(self, intent):
        status, run, _ = self.request(
            "POST", "/v1/runs",
            {"intent": intent,
             "steps": [{"id": "s1", "tool": "note.write",
                        "args": {"path": "note.md", "content": intent}}]},
        )
        self.assertEqual(status, 201, run)
        return run

    def walk(self, path, limit):
        separator = "&" if "?" in path else "?"
        status, body, headers = self.request(
            "GET", "{}{}limit={}".format(path, separator, limit)
        )
        self.assertEqual(status, 200, body)
        items = list(body)
        cursor = headers["X-Next-Cursor"]
        while cursor:
            status, page, _ = self.request(
                "GET", "{}{}limit={}&cursor={}".format(path, separator, limit, cursor)
            )
            self.assertEqual(status, 200, page)
            items.extend(page["items"])
            cursor = page["next_cursor"]
        return items

    def test_fact_walk_is_exactly_the_unpaged_read_in_the_same_order(self):
        for index in range(7):
            self.add_fact(value="v{}".format(index))
        status, unpaged, _ = self.request("GET", "/v1/facts")
        self.assertEqual(status, 200)
        walked = self.walk("/v1/facts", 2)
        self.assertEqual([item["id"] for item in walked],
                         [item["id"] for item in unpaged])

    def test_insert_and_delete_mid_walk_repeat_nothing_and_skip_no_survivor(self):
        facts = [self.add_fact(value="v{}".format(index)) for index in range(6)]
        status, first, headers = self.request("GET", "/v1/facts?limit=2")
        self.assertEqual(status, 200)
        deleted = first[0]["id"]
        self.conn.execute(
            "UPDATE facts SET deleted_at = ? WHERE id = ?",
            (datetime.now(timezone.utc).replace(microsecond=0).isoformat(), deleted),
        )
        self.conn.commit()
        inserted = self.add_fact(value="new")
        seen = [item["id"] for item in first]
        cursor = headers["X-Next-Cursor"]
        while cursor:
            status, page, _ = self.request(
                "GET", "/v1/facts?limit=2&cursor={}".format(cursor)
            )
            self.assertEqual(status, 200, page)
            seen.extend(item["id"] for item in page["items"])
            cursor = page["next_cursor"]
        self.assertEqual(len(seen), len(set(seen)))
        self.assertTrue(({fact["id"] for fact in facts} - {deleted})
                        .issubset(set(seen)))
        self.assertEqual(seen.count(deleted), 1)
        self.assertNotIn(inserted["id"], seen[:2])

    def test_last_page_is_null_and_offset_keeps_the_array_shape(self):
        for index in range(5):
            self.add_fact(value="v{}".format(index))
        cursor = self.request("GET", "/v1/facts?limit=4")[2]["X-Next-Cursor"]
        status, page, _ = self.request(
            "GET", "/v1/facts?limit=4&cursor={}".format(cursor)
        )
        self.assertEqual(status, 200)
        self.assertIsNone(page["next_cursor"])
        status, offset_page, headers = self.request(
            "GET", "/v1/facts?limit=2&offset=2"
        )
        self.assertEqual(status, 200)
        self.assertIsInstance(offset_page, list)
        self.assertEqual(len(offset_page), 2)
        self.assertIn("X-Next-Cursor", headers)

    def test_a_cursor_is_bound_to_its_filter_set(self):
        for index in range(2):
            self.add_fact(value="a{}".format(index), subject="a")
            self.add_fact(value="b{}".format(index), subject="b")
        cursor = self.request("GET", "/v1/facts?subject=a&limit=1")[2]["X-Next-Cursor"]
        status, body, _ = self.request(
            "GET", "/v1/facts?subject=b&limit=1&cursor={}".format(cursor)
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "invalid_cursor")
        status, body, _ = self.request(
            "GET", "/v1/runs?limit=1&cursor={}".format(cursor)
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "invalid_cursor")

    def test_tampered_and_truncated_cursors_are_refused_without_echo(self):
        for index in range(3):
            self.add_fact(value="v{}".format(index))
        cursor = self.request("GET", "/v1/facts?limit=1")[2]["X-Next-Cursor"]
        tampered = cursor[:-2] + ("aa" if cursor[-2:] != "aa" else "bb")
        for value in (tampered, cursor[: len(cursor) // 2], "not-a-cursor"):
            status, body, _ = self.request(
                "GET", "/v1/facts?limit=1&cursor={}".format(value)
            )
            self.assertEqual(status, 400, value)
            self.assertEqual(body["code"], "invalid_cursor")
            self.assertIn("resync", body["remediation"].lower())
            self.assertNotIn(value, json.dumps(body))
            self.assertNotIn(cursor, json.dumps(body))

    def test_a_foreign_home_cursor_is_refused(self):
        other_home = Path(self.tmp.name) / "other"
        other_home.mkdir()
        other_db = other_home / "db.sqlite"
        conn = connect(other_db)
        init_db(conn)
        other = ApiServer(other_home, other_db, port=0).start()
        try:
            opener = urllib.request.build_opener(_NoRedirect)
            headers = {"Authorization": "Bearer {}".format(other.token),
                       "Content-Type": "application/json"}
            for value in ("x", "y"):
                request = urllib.request.Request(
                    "http://127.0.0.1:{}/v1/facts".format(other.port),
                    data=json.dumps({"subject_type": "self", "subject_id": "self",
                                     "predicate": "note", "value": value}).encode(),
                    method="POST", headers=headers,
                )
                with opener.open(request, timeout=5):
                    pass
            request = urllib.request.Request(
                "http://127.0.0.1:{}/v1/facts".format(other.port),
                method="GET", headers=headers,
            )
            with opener.open(request, timeout=5) as response:
                other_cursor = response.headers["X-Next-Cursor"]
        finally:
            other.stop()
            conn.close()
        status, body, _ = self.request(
            "GET", "/v1/facts?limit=1&cursor={}".format(other_cursor)
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "invalid_cursor")

    def test_cursor_and_offset_are_mutually_exclusive(self):
        self.add_fact()
        status, body, _ = self.request("GET", "/v1/facts?cursor=x&offset=2")
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")

    def test_search_walk_matches_the_unpaged_ranking(self):
        for index in range(6):
            self.add_fact(predicate="note", value="tea {}".format(index),
                          subject="p{}".format(index))
        status, unpaged, _ = self.request("GET", "/v1/facts?q=tea&limit=50")
        self.assertEqual(status, 200)
        walked = [item["id"] for item in self.walk("/v1/facts?q=tea", 2)]
        self.assertEqual(len(walked), len(set(walked)))
        self.assertEqual(set(walked), {item["id"] for item in unpaged})

    def test_the_two_fact_views_refuse_each_others_cursors(self):
        for index in range(4):
            self.add_fact(predicate="note", value="tea {}".format(index),
                          subject="p{}".format(index))
        plain = self.request("GET", "/v1/facts?limit=1")[2]["X-Next-Cursor"]
        ranked = self.request("GET", "/v1/facts?q=tea&limit=1")[2]["X-Next-Cursor"]
        self.assertIsNotNone(plain)
        self.assertIsNotNone(ranked)
        # A list cursor replayed on the ranked view must be the documented 400,
        # never an IndexError from the four-element sort key.
        status, body, _ = self.request(
            "GET", "/v1/facts?q=tea&limit=1&cursor={}".format(plain)
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(body["code"], "invalid_cursor")
        status, body, _ = self.request(
            "GET", "/v1/facts?limit=1&cursor={}".format(ranked)
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(body["code"], "invalid_cursor")

    def test_a_cursor_does_not_bind_only_the_endpoint_but_also_q(self):
        for index in range(3):
            self.add_fact(predicate="note", value="tea {}".format(index),
                          subject="p{}".format(index))
        cursor = self.request("GET", "/v1/facts?q=tea&limit=1")[2]["X-Next-Cursor"]
        self.assertIsNotNone(cursor)
        status, body, _ = self.request(
            "GET", "/v1/facts?q=coffee&limit=1&cursor={}".format(cursor)
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(body["code"], "invalid_cursor")

    def test_a_ranked_walk_does_not_repeat_a_row_when_the_top_score_moves(self):
        for index in range(6):
            self.add_fact(predicate="note", value="tea {}".format(index),
                          subject="p{}".format(index))
        status, page, headers = self.request("GET", "/v1/facts?q=tea&limit=2")
        self.assertEqual(status, 200, page)
        seen = [item["id"] for item in page]
        cursor = headers["X-Next-Cursor"]
        self.assertIsNotNone(cursor)
        # Adding a stronger match changes ``best`` (the denominator of the rrf
        # component) while the walk is open; the cursor must still resume
        # exactly, not re-serve or skip rows.
        self.add_fact(predicate="note", value="tea tea", subject="fresh")
        while cursor:
            status, page, headers = self.request(
                "GET", "/v1/facts?q=tea&limit=2&cursor={}".format(cursor)
            )
            self.assertEqual(status, 200, page)
            items = page["items"] if isinstance(page, dict) else page
            seen.extend(item["id"] for item in items)
            cursor = page["next_cursor"] if isinstance(page, dict) else headers.get(
                "X-Next-Cursor"
            )
        self.assertEqual(len(seen), len(set(seen)), "ranked walk repeated a row")
        self.assertGreaterEqual(len(seen), 6)

    def test_run_and_notification_walks_are_keyset(self):
        for index in range(4):
            self.add_run("run {}".format(index))
            scheduler._notify(
                self.conn, self.home, "info", "title {}".format(index),
                "body", False, datetime.now(timezone.utc),
            )
        self.conn.commit()
        for path in ("/v1/runs", "/v1/notifications"):
            status, unpaged, _ = self.request("GET", path)
            self.assertEqual(status, 200)
            self.assertEqual([item["id"] for item in self.walk(path, 2)],
                             [item["id"] for item in unpaged])

    def test_a_cursor_does_not_contain_the_row_id_and_openapi_lists_it(self):
        facts = [self.add_fact(value="v{}".format(index)) for index in range(2)]
        cursor = self.request("GET", "/v1/facts?limit=1")[2]["X-Next-Cursor"]
        for fact in facts:
            self.assertNotIn(fact["id"], cursor)
        status, document, _ = self.request("GET", "/v1/openapi.json")
        self.assertEqual(status, 200)
        for path in ("/v1/facts", "/v1/runs", "/v1/notifications"):
            operation = document["paths"][path]["get"]
            self.assertIn("cursor", {item["name"] for item in operation["parameters"]})
            self.assertIn("400", operation["responses"])


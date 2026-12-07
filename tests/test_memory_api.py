"""HTTP and UI contracts for memory lifecycle and conflict workflows."""

import json
import re
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from daythread import obs
from daythread.db import connect, init_db
from daythread.server import ApiServer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class MemoryApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token
        self.opener = urllib.request.build_opener(_NoRedirect)

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def request(self, method, path, payload=None, auth=True, headers=None):
        headers = dict(headers or {})
        if auth:
            headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read()), dict(response.headers)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}, dict(exc.headers)

    def etag(self, fact_id):
        status, _, headers = self.request("GET", "/v1/facts/{}".format(fact_id))
        self.assertEqual(status, 200)
        return next(value for key, value in headers.items() if key.lower() == "etag")

    def add(self, predicate="role", value="founder", **extra):
        payload = {
            "subject_type": "person",
            "subject_id": "maya",
            "predicate": predicate,
            "value": value,
        }
        payload.update(extra)
        status, body, _ = self.request("POST", "/v1/facts", payload)
        self.assertEqual(status, 201, body)
        return body

    def get(self, path):
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                return response.status, dict(response.headers), response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def post_form(self, path, fields):
        data = urllib.parse.urlencode(fields).encode("utf-8")
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=5) as response:
                return response.status, dict(response.headers), response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def csrf(self, path):
        status, _, body = self.get(path)
        self.assertEqual(status, 200)
        match = re.search(r'name="csrf" value="([^"]+)"', body)
        self.assertIsNotNone(match)
        return match.group(1)

    # lifecycle
    def test_add_accepts_lifecycle_fields(self):
        fact = self.add(importance=0.9, pinned=True, decay_exempt=True)
        self.assertEqual(fact["importance"], 0.9)
        self.assertTrue(fact["pinned"])
        self.assertTrue(fact["decay_exempt"])
        status, body, _ = self.request(
            "POST",
            "/v1/facts",
            {
                "subject_type": "person",
                "subject_id": "maya",
                "predicate": "role",
                "value": "founder",
                "importance": 2,
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")
        for field, value in (
            ("pinned", "yes"),
            ("decay_exempt", 1),
            ("importance", True),
            ("confidence", False),
            ("valid_from", "someday"),
            ("importance", None),
            ("confidence", None),
            ("tags", "not-a-list"),
            ("metadata", ["not", "an", "object"]),
            ("subject_id", 5),
            ("predicate", None),
            ("subject_type", 1),
        ):
            status, body, _ = self.request(
                "POST",
                "/v1/facts",
                {
                    "subject_type": "person",
                    "subject_id": "maya",
                    "predicate": "role",
                    "value": "founder",
                    field: value,
                },
            )
            self.assertEqual(status, 400)
            self.assertEqual(body["code"], "validation_error")

    def test_score_endpoint_is_deterministic_and_content_free(self):
        fact = self.add()
        status, first, _ = self.request(
            "GET", "/v1/facts/{}/score?half_life=10".format(fact["id"])
        )
        self.assertEqual(status, 200)
        status, second, _ = self.request(
            "GET", "/v1/facts/{}/score?half_life=10".format(fact["id"])
        )
        self.assertEqual(status, 200)
        self.assertEqual(first, second)
        self.assertEqual(first["fact_id"], fact["id"])
        self.assertEqual(first["half_life_days"], 10)
        self.assertNotIn("founder", json.dumps(first))
        self.assertIn("memory.score_explain_ms", obs.snapshot(self._conn()))
        status, body, _ = self.request("GET", "/v1/facts/nope/score")
        self.assertEqual(status, 404)
        self.assertEqual(body["code"], "not_found")

    def test_pin_archive_restore_and_importance_endpoints(self):
        fact = self.add()
        etag = self.etag(fact["id"])
        status, pinned, headers = self.request(
            "POST", "/v1/facts/{}/pin".format(fact["id"]),
            headers={"If-Match": etag},
        )
        self.assertEqual(status, 200)
        self.assertTrue(pinned["pinned"])
        etag = headers["ETag"]
        status, body, headers = self.request(
            "POST", "/v1/facts/{}/archive".format(fact["id"]),
            {"reason": "old"}, headers={"If-Match": etag},
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["archived_at"])
        etag = headers["ETag"]
        status, listed, _ = self.request("GET", "/v1/facts")
        self.assertEqual(listed, [])
        status, listed, _ = self.request("GET", "/v1/facts?include_archived=1")
        self.assertEqual(len(listed), 1)
        status, body, headers = self.request(
            "POST", "/v1/facts/{}/importance".format(fact["id"]),
            {"importance": 0.9}, headers={"If-Match": etag},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["importance"], 0.9)
        etag = headers["ETag"]
        status, body, _ = self.request(
            "POST",
            "/v1/facts/{}/importance".format(fact["id"]),
            {"importance": True},
            headers={"If-Match": etag},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")
        status, body, _ = self.request(
            "POST", "/v1/facts/{}/restore".format(fact["id"]),
            headers={"If-Match": etag},
        )
        self.assertEqual(status, 200)
        self.assertIsNone(body["archived_at"])
        self.assertEqual(len(self.request("GET", "/v1/facts")[1]), 1)

    def test_lifecycle_validation_and_auth(self):
        fact = self.add()
        etag = self.etag(fact["id"])
        cases = [
            ("/v1/facts/{}/importance".format(fact["id"]), {"importance": 2}, {"If-Match": etag}),
            ("/v1/facts/{}/importance".format(fact["id"]), {"importance": "x"}, {"If-Match": etag}),
            ("/v1/facts/{}/archive".format("missing"), {"reason": "x"}, None),
            ("/v1/facts/{}/pin".format("missing"), None, None),
        ]
        for path, payload, headers in cases:
            status, body, _ = self.request("POST", path, payload, headers=headers)
            self.assertIn(status, (400, 404))
            self.assertIn(body["code"], ("validation_error", "not_found"))
        status, body, _ = self.request("GET", "/v1/facts", auth=False)
        self.assertEqual(status, 401)
        self.assertEqual(body["code"], "unauthorized")

    # conflicts
    def test_conflict_cluster_get_and_resolve(self):
        first = self.add(predicate="timezone", value="Asia/Shanghai")
        second = self.add(predicate="timezone", value="Europe/Berlin")
        status, clusters, _ = self.request("GET", "/v1/conflicts")
        self.assertEqual(status, 200)
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["status"], "open")
        self.assertEqual(cluster["member_ids"], sorted([first["id"], second["id"]]))
        self.assertTrue(cluster["diff"])
        self.assertTrue(all(item["advisory"] for item in cluster["suggestions"]))
        status, detail, _ = self.request("GET", "/v1/conflicts/{}".format(cluster["id"]))
        self.assertEqual(status, 200)
        self.assertEqual(detail["id"], cluster["id"])
        status, resolved, _ = self.request(
            "POST",
            "/v1/conflicts/{}/resolve".format(cluster["id"]),
            {"mode": "keep", "fact_id": first["id"], "reason": "test"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["resolution"]["fact_id"], first["id"])
        status, body, _ = self.request(
            "POST",
            "/v1/conflicts/{}/resolve".format(cluster["id"]),
            {"mode": "keep", "fact_id": first["id"]},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")
        status, body, _ = self.request("GET", "/v1/conflicts/missing")
        self.assertEqual(status, 404)

    def test_conflict_resolve_validation(self):
        # add_fact defaults valid_from to the insertion time, so two inserts that
        # straddle a second boundary would make mode=time_range valid and turn this
        # validation test into a timing race.  Pin both members to the same instant.
        first = self.add(
            predicate="timezone",
            value="Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        self.add(
            predicate="timezone",
            value="Europe/Berlin",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        cluster = self.request("GET", "/v1/conflicts")[1][0]
        for payload in (
            {"mode": "unknown"},
            {"mode": "merge", "value": ""},
            {"mode": "keep", "fact_id": "missing"},
            {"mode": "time_range"},
            {"mode": "keep", "fact_id": first["id"], "include_sensitive": "false"},
        ):
            status, body, _ = self.request(
                "POST", "/v1/conflicts/{}/resolve".format(cluster["id"]), payload
            )
            self.assertEqual(status, 400, payload)
            self.assertEqual(body["code"], "validation_error")
        self.assertEqual(len(self.request("GET", "/v1/conflicts")[1]), 1)
        self.assertIn(first["id"], self.request("GET", "/v1/conflicts")[1][0]["member_ids"])

    def test_conflicts_are_hidden_until_explicitly_included(self):
        self.add(
            predicate="condition",
            value="asthma",
            sensitivity="health",
        )
        status, clusters, _ = self.request("GET", "/v1/conflicts")
        self.assertEqual(status, 200)
        self.assertEqual(clusters, [])

    # UI
    def test_ui_facts_page_and_actions(self):
        fact = self.add()
        status, headers, body = self.get("/ui/facts")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertIn("founder", body)
        csrf = self.csrf("/ui/facts")
        status, headers, _ = self.post_form(
            "/ui/facts/{}".format(fact["id"]),
            {"csrf": csrf, "action": "archive"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/facts")
        row = self._conn().execute("SELECT archived_at FROM facts WHERE id = ?", (fact["id"],)).fetchone()
        self.assertIsNotNone(row["archived_at"])
        status, _, body = self.get("/ui/facts")
        self.assertIn("Restore", body)
        status, _, _ = self.post_form(
            "/ui/facts/{}".format(fact["id"]),
            {"csrf": csrf, "action": "restore"},
        )
        self.assertEqual(status, 303)
        status, _, _ = self.post_form(
            "/ui/facts/{}".format(fact["id"]),
            {"csrf": csrf, "action": "importance", "importance": "0.8"},
        )
        self.assertEqual(status, 303)
        row = self._conn().execute("SELECT importance FROM facts WHERE id = ?", (fact["id"],)).fetchone()
        self.assertEqual(row["importance"], 0.8)

    def test_ui_facts_rejects_bad_csrf_and_unknown_fact(self):
        fact = self.add()
        status, _, _ = self.post_form(
            "/ui/facts/{}".format(fact["id"]),
            {"csrf": "bogus", "action": "archive"},
        )
        self.assertEqual(status, 403)
        self.assertIsNone(
            self._conn().execute("SELECT archived_at FROM facts WHERE id = ?", (fact["id"],)).fetchone()["archived_at"]
        )
        csrf = self.csrf("/ui/facts")
        status, _, _ = self.post_form(
            "/ui/facts/missing", {"csrf": csrf, "action": "pin"}
        )
        self.assertEqual(status, 404)
        status, _, _ = self.post_form(
            "/ui/facts/{}".format(fact["id"]),
            {"csrf": csrf, "action": "explode"},
        )
        self.assertEqual(status, 400)

    def test_ui_conflicts_lists_and_resolves(self):
        first = self.add(predicate="timezone", value="Asia/Shanghai")
        self.add(predicate="timezone", value="Europe/Berlin")
        status, _, body = self.get("/ui/conflicts")
        self.assertEqual(status, 200)
        self.assertIn("Asia/Shanghai", body)
        self.assertIn("Advisory only", body)
        csrf = self.csrf("/ui/conflicts")
        cluster = self.request("GET", "/v1/conflicts")[1][0]
        status, headers, _ = self.post_form(
            "/ui/conflicts/{}".format(cluster["id"]),
            {"csrf": csrf, "mode": "keep", "fact_id": first["id"]},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/conflicts")
        status, _, body = self.get("/ui/conflicts")
        self.assertIn("No open conflicts", body)
        status, _, body = self.get("/ui/conflicts?status=resolved")
        self.assertEqual(status, 200)
        self.assertIn("Asia/Shanghai", body)
        self.assertIn("resolved", body)
        status, _, body = self.get("/ui/conflicts?status=open")
        self.assertIn("No open conflicts", body)
        status, _, body = self.get("/ui/conflicts?subject=someone-else")
        self.assertIn("No open conflicts", body)

    def test_ui_conflict_rows_show_taint(self):
        self.add(
            "timezone", "Asia/Shanghai", metadata={"taint": "untrusted"}
        )
        self.add("timezone", "Europe/Berlin")
        status, _, body = self.get("/ui/conflicts")
        self.assertEqual(status, 200)
        self.assertIn("<th>taint</th>", body)
        self.assertIn("untrusted", body)
        self.assertIn("trusted", body)

    def test_ui_sensitive_cluster_needs_an_explicit_opt_in(self):
        first = self.add("condition", "asthma", sensitivity="health")
        self.add("condition", "none")
        status, _, body = self.get("/ui/conflicts")
        self.assertEqual(status, 200)
        self.assertNotIn("asthma", body)
        self.assertIn("Sensitive variants are hidden", body)
        self.assertNotIn("Keep ", body)
        status, _, body = self.get("/ui/conflicts?include_sensitive=1")
        self.assertEqual(status, 200)
        self.assertIn("asthma", body)
        self.assertIn("because you opted in", body)
        csrf = self.csrf("/ui/conflicts?include_sensitive=1")
        cluster = self.request(
            "GET", "/v1/conflicts?include_sensitive=1"
        )[1][0]
        status, _, _ = self.post_form(
            "/ui/conflicts/{}".format(cluster["id"]),
            {
                "csrf": csrf,
                "mode": "keep",
                "fact_id": first["id"],
                "include_sensitive": "1",
            },
        )
        self.assertEqual(status, 303)
        resolved = self.request(
            "GET", "/v1/conflicts?include_sensitive=1&include_resolved=1"
        )[1]
        self.assertEqual(resolved[0]["status"], "resolved")

    def test_ui_can_split_a_dated_cluster_by_time_range(self):
        first = self.add(
            predicate="timezone",
            value="Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        second = self.add(
            predicate="timezone",
            value="Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        status, _, body = self.get("/ui/conflicts")
        self.assertEqual(status, 200)
        self.assertIn("Split by time range", body)
        csrf = self.csrf("/ui/conflicts")
        cluster = self.request("GET", "/v1/conflicts")[1][0]
        status, headers, _ = self.post_form(
            "/ui/conflicts/{}".format(cluster["id"]),
            {"csrf": csrf, "mode": "time_range"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/conflicts")
        status, _, body = self.get("/ui/conflicts")
        self.assertIn("No open conflicts", body)
        self.assertEqual(
            self.request("GET", "/v1/facts/{}".format(first["id"]))[1]["valid_to"],
            second["valid_from"],
        )

    def test_sensitive_resolution_value_is_redacted_without_opt_in(self):
        self.add("condition", "asthma", sensitivity="health")
        self.add("condition", "none", sensitivity="health")
        status, clusters, _ = self.request("GET", "/v1/conflicts?include_sensitive=1")
        self.assertEqual(status, 200)
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        status, _, _ = self.request("GET", "/v1/conflicts/{}".format(cluster["id"]))
        self.assertEqual(status, 404)
        status, resolved, _ = self.request(
            "POST",
            "/v1/conflicts/{}/resolve".format(cluster["id"]),
            {
                "mode": "merge",
                "value": "asthma controlled",
                "reason": "private clinical note",
                "include_sensitive": True,
            },
        )
        self.assertEqual(status, 200, resolved)
        status, listed, _ = self.request("GET", "/v1/conflicts?include_resolved=1")
        self.assertEqual(status, 200)
        rendered = json.dumps(listed)
        self.assertNotIn("asthma controlled", rendered)
        self.assertNotIn("private clinical note", rendered)
        status, listed, _ = self.request(
            "GET", "/v1/conflicts?include_resolved=1&include_sensitive=1"
        )
        self.assertEqual(status, 200)
        self.assertIn("asthma controlled", json.dumps(listed))

    def _conn(self):
        return connect(self.db_path)


if __name__ == "__main__":
    unittest.main()

"""Conditional fact writes: ETag validators and If-Match preconditions."""

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from daythread.db import connect, init_db
from daythread.server import ApiServer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ConditionalFactApiTest(unittest.TestCase):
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

    def request(self, method, path, payload=None, headers=None):
        request_headers = dict(headers or {})
        request_headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=request_headers,
        )
        try:
            with self.opener.open(request, timeout=5) as response:
                return response.status, json.loads(response.read()), dict(response.headers)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}, dict(exc.headers)

    def add(self):
        status, fact, _ = self.request(
            "POST",
            "/v1/facts",
            {
                "subject_type": "person",
                "subject_id": "maya",
                "predicate": "role",
                "value": "founder",
            },
        )
        self.assertEqual(status, 201, fact)
        return fact

    def etag(self, fact_id):
        status, fact, headers = self.request("GET", "/v1/facts/{}".format(fact_id))
        self.assertEqual(status, 200, fact)
        return next(value for key, value in headers.items() if key.lower() == "etag")

    def test_get_returns_a_strong_quoted_validator(self):
        fact = self.add()
        etag = self.etag(fact["id"])
        self.assertTrue(etag.startswith('"') and etag.endswith('"'))
        self.assertEqual(len(etag.strip('"')), 64)
        self.assertEqual(etag, self.etag(fact["id"]), "validator must be stable")

    def test_missing_if_match_is_428_and_writes_nothing(self):
        fact = self.add()
        status, body, _ = self.request(
            "POST", "/v1/facts/{}/pin".format(fact["id"])
        )
        self.assertEqual(status, 428)
        self.assertEqual(body["code"], "precondition_required")
        status, unchanged, _ = self.request("GET", "/v1/facts/{}".format(fact["id"]))
        self.assertEqual(status, 200)
        self.assertFalse(unchanged["pinned"])

    def test_stale_if_match_is_412_and_keeps_the_newer_state(self):
        fact = self.add()
        first = self.etag(fact["id"])
        status, _, headers = self.request(
            "POST", "/v1/facts/{}/pin".format(fact["id"]),
            headers={"If-Match": first},
        )
        self.assertEqual(status, 200)
        self.assertNotEqual(headers["ETag"], first)
        status, body, _ = self.request(
            "POST", "/v1/facts/{}/archive".format(fact["id"]),
            {"reason": "stale client"},
            headers={"If-Match": first},
        )
        self.assertEqual(status, 412)
        self.assertEqual(body["code"], "precondition_failed")
        status, current, _ = self.request("GET", "/v1/facts/{}".format(fact["id"]))
        self.assertEqual(status, 200)
        self.assertTrue(current["pinned"])
        self.assertIsNone(current["archived_at"])

    def test_matching_tag_changes_state_and_returns_the_next_tag(self):
        fact = self.add()
        etag = self.etag(fact["id"])
        status, body, headers = self.request(
            "POST", "/v1/facts/{}/importance".format(fact["id"]),
            {"importance": 0.9},
            headers={"If-Match": etag},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["importance"], 0.9)
        self.assertNotEqual(headers["ETag"], etag)

    def test_wildcard_tag_matches_any_current_state(self):
        fact = self.add()
        status, body, _ = self.request(
            "POST", "/v1/facts/{}/pin".format(fact["id"]),
            headers={"If-Match": "*"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["pinned"])

    def test_delete_requires_the_current_tag(self):
        fact = self.add()
        stale = self.etag(fact["id"])
        self.request(
            "POST", "/v1/facts/{}/pin".format(fact["id"]),
            headers={"If-Match": stale},
        )
        status, body, _ = self.request(
            "DELETE", "/v1/facts/{}".format(fact["id"]),
            headers={"If-Match": stale},
        )
        self.assertEqual(status, 412)
        self.assertEqual(body["code"], "precondition_failed")
        status, _ = self.request("DELETE", "/v1/facts/{}".format(fact["id"]))[:2]
        self.assertEqual(status, 428)
        status, body, headers = self.request(
            "DELETE", "/v1/facts/{}".format(fact["id"]),
            headers={"If-Match": self.etag(fact["id"])},
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["deleted_at"])
        self.assertNotEqual(headers["ETag"], stale)

    def test_unknown_fact_is_404_before_the_precondition(self):
        status, body, _ = self.request(
            "POST", "/v1/facts/missing/pin", headers={"If-Match": '"x"'}
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["code"], "not_found")

    def test_openapi_documents_the_precondition(self):
        status, document, _ = self.request("GET", "/v1/openapi.json")
        self.assertEqual(status, 200)
        path = document["paths"]["/v1/facts/{id}/pin"]["post"]
        self.assertEqual(path["parameters"][0]["name"], "If-Match")
        self.assertTrue(path["parameters"][0]["required"])
        self.assertIn("412", path["responses"])
        self.assertIn("428", path["responses"])


if __name__ == "__main__":
    unittest.main()

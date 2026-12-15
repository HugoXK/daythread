"""`POST /v1/dlp/scan`: the DLP preflight on the local API (#54)."""

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from daythread import server as server_module
from daythread.db import connect, init_db
from daythread.server import ApiServer

GITHUB_TOKEN = "ghp_" + "b" * 36
EMAIL = "bob@example.com"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DlpScanApiTest(unittest.TestCase):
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

    def request(self, method, path, payload=None, token=True):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data, method=method, headers=headers,
        )
        try:
            with self.opener.open(request, timeout=30) as response:
                raw = response.read()
                return response.status, json.loads(raw), raw
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, json.loads(raw) if raw else {}, raw

    def test_a_planted_secret_is_reported_without_the_match_coming_back(self):
        text = "send it with {}".format(GITHUB_TOKEN)
        status, body, raw = self.request("POST", "/v1/dlp/scan", {"text": text})
        self.assertEqual(status, 200, body)
        self.assertGreaterEqual(body["count"], 1)
        kinds = [finding["kind"] for finding in body["findings"]]
        self.assertIn("github_token", kinds)
        finding = body["findings"][kinds.index("github_token")]
        # The span is exact, so a caller can redact locally...
        self.assertEqual(text[finding["span"][0]:finding["span"][1]], GITHUB_TOKEN)
        self.assertEqual(finding["severity"], "secret")
        self.assertEqual(len(finding["sha256"]), 16)
        # ...and the answer itself carries no match text, in any form.
        self.assertNotIn(GITHUB_TOKEN, raw.decode("utf-8"))
        self.assertNotIn(GITHUB_TOKEN, json.dumps(body))
        for key in ("value", "match", "text", "snippet", "redacted", "preview"):
            self.assertNotIn(key, finding)

    def test_pii_is_reported_under_its_own_severity(self):
        status, body, raw = self.request(
            "POST", "/v1/dlp/scan", {"text": "write to {}".format(EMAIL)}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual([finding["kind"] for finding in body["findings"]], ["email"])
        self.assertEqual(body["findings"][0]["severity"], "pii")
        self.assertNotIn(EMAIL, raw.decode("utf-8"))

    def test_clean_text_is_an_empty_and_successful_scan(self):
        status, body, _ = self.request(
            "POST", "/v1/dlp/scan", {"text": "the meeting moved to Thursday"}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body, {"count": 0, "findings": []})

    def test_an_already_redacted_payload_scans_clean(self):
        status, body, _ = self.request(
            "POST", "/v1/dlp/scan", {"text": "token [REDACTED:github_token]"}
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["count"], 0)

    def test_a_missing_or_non_string_text_is_a_validation_error(self):
        for payload in ({}, {"text": 5}, {"text": None}, {"text": ["a"]}):
            status, body, _ = self.request("POST", "/v1/dlp/scan", payload)
            self.assertEqual(status, 400, (payload, body))
            self.assertEqual(body["code"], "validation_error")
            self.assertIn("text", body["detail"])

    def test_a_policy_key_is_refused_instead_of_silently_ignored(self):
        status, body, _ = self.request(
            "POST", "/v1/dlp/scan", {"text": GITHUB_TOKEN, "mode": "block"}
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(body["code"], "validation_error")
        self.assertIn("mode", body["detail"])
        self.assertNotIn(GITHUB_TOKEN, json.dumps(body))

    def test_text_over_the_cap_is_refused_instead_of_truncated(self):
        limit = server_module.DLP_TEXT_LIMIT
        self.assertGreater(limit, 0)
        status, body, _ = self.request(
            "POST", "/v1/dlp/scan", {"text": "a" * (limit + 1)}
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(body["code"], "validation_error")
        self.assertIn(str(limit), body["detail"])
        # The cap itself is still accepted.
        status, body, _ = self.request("POST", "/v1/dlp/scan", {"text": "a" * limit})
        self.assertEqual(status, 200, body)

    def test_the_endpoint_needs_the_bearer_token(self):
        status, body, _ = self.request(
            "POST", "/v1/dlp/scan", {"text": GITHUB_TOKEN}, token=False
        )
        self.assertEqual(status, 401, body)
        self.assertEqual(body["code"], "unauthorized")
        self.assertNotIn(GITHUB_TOKEN, json.dumps(body))

    def test_openapi_documents_the_route_and_its_cap(self):
        status, document = self.request("GET", "/v1/openapi.json")[:2]
        self.assertEqual(status, 200)
        operation = document["paths"]["/v1/dlp/scan"]["post"]
        self.assertIn("DLP", operation["summary"])
        schema = operation["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(schema["required"], ["text"])
        self.assertEqual(
            schema["properties"]["text"]["maxLength"], server_module.DLP_TEXT_LIMIT
        )
        self.assertIn("401", operation["responses"])
        self.assertIn("400", operation["responses"])
        self.assertIn("default", operation["responses"])
        answer = operation["responses"]["200"]["content"]["application/json"]["schema"]
        self.assertIn("DlpScan", json.dumps(answer))
        self.assertIn("DlpScan", document["components"]["schemas"])


if __name__ == "__main__":
    unittest.main()

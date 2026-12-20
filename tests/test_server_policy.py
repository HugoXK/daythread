import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from daythread import policy_store, server
from daythread.db import connect, init_db
from daythread.server import ApiServer

MAIL = {"id": "mail.external", "decision": "ask", "priority": 10,
        "match": {"capability": "mail.*", "recipient_domain": "!corp.example"},
        "reason": "external mail asks"}
WRITE = {"id": "webhook.write", "decision": "deny",
         "match": {"principal": "webhook", "risk": "write"},
         "reason": "webhook writes are denied"}
DOC_1 = {"version": 1, "rules": [MAIL, WRITE]}
DOC_2 = {"version": 1, "rules": [dict(WRITE, match={"principal": "webhook"})]}
MARKERS = ("mail.external", "webhook.write", "mail.*", "!corp.example",
           "webhook writes are denied")


class ServerPolicyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()
        policy_store.clear_cache()

    def request(self, method, path, auth=True, token=None):
        headers = {"Authorization": "Bearer " + (token or self.token)} if auth else {}
        req = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as res:
                return res.status, json.loads(res.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}

    def counts(self, conn, names):
        return {
            name: conn.execute("SELECT COUNT(*) FROM {}".format(name)).fetchone()[0]
            for name in names
        }

    def test_get_policy_returns_active_document_version_digest_and_rule_count(self):
        conn = connect(self.db_path)
        try:
            policy_store.activate(conn, DOC_1, created_by="test")
            policy_store.activate(conn, DOC_2, created_by="test")
            status, body = self.request("GET", "/v1/policy")
            self.assertEqual(status, 200)
            self.assertEqual(set(body), {"version", "digest", "rule_count", "document"})
            self.assertEqual(body["version"], 2)
            self.assertEqual(body["digest"], policy_store.document_digest(DOC_2))
            self.assertRegex(body["digest"], r"^[0-9a-f]{64}$")
            self.assertEqual(body["document"], DOC_2)
            self.assertEqual(body["rule_count"], len(policy_store.load_version(conn, 2)[1]))
            policy_store.rollback(conn, version=1, created_by="test")
            status, body = self.request("GET", "/v1/policy")
            self.assertEqual(status, 200)
            self.assertEqual(body["version"], 1)
            self.assertEqual(body["document"], DOC_1)
            self.assertEqual(body["digest"], policy_store.document_digest(DOC_1))
            self.assertEqual(body["rule_count"], len(policy_store.load_version(conn, 1)[1]))
        finally:
            conn.close()

    def test_get_policy_requires_the_bearer_token(self):
        conn = connect(self.db_path)
        try:
            policy_store.activate(conn, DOC_1, created_by="test")
        finally:
            conn.close()
        for kwargs in ({"auth": False}, {"token": "wrong-token"}):
            status, body = self.request("GET", "/v1/policy", **kwargs)
            self.assertEqual(status, 401)
            self.assertEqual(body["code"], "unauthorized")
            text = json.dumps(body)
            for marker in ("document",) + MARKERS:
                self.assertNotIn(marker, text)
        status, body = self.request("GET", "/v1/policy")
        self.assertEqual(status, 200)
        self.assertEqual(body["version"], 1)
        self.assertEqual(body["document"], DOC_1)

    def test_get_policy_legacy_404_and_tampered_409(self):
        conn = connect(self.db_path)
        try:
            status, body = self.request("GET", "/v1/policy")
            self.assertEqual(status, 404)
            self.assertEqual(body["code"], "not_found")
            self.assertIn("legacy", body["detail"].lower())
            self.assertNotIn("document", body)
            policy_store.activate(conn, DOC_1, created_by="test")
            before = self.counts(conn, ("events", "audit"))
            conn.execute(
                "UPDATE policy_versions SET document_json = ? WHERE version = 1",
                ('{"version": 1, "rules": []}',),
            )
            conn.commit()
            status, body = self.request("GET", "/v1/policy")
            self.assertEqual(status, 409)
            self.assertEqual(body["code"], "conflict")
            self.assertIn("1", body["detail"])
            self.assertNotIn("document", body)
            text = json.dumps(body)
            for marker in MARKERS:
                self.assertNotIn(marker, text)
            self.assertEqual(policy_store.active_version(conn), 1)
            self.assertEqual(before, self.counts(conn, ("events", "audit")))
        finally:
            conn.close()

    def test_get_policy_is_read_only_and_openapi_documents_it(self):
        names = ("policy_versions", "policy_rules", "settings", "audit")
        conn = connect(self.db_path)
        try:
            policy_store.activate(conn, DOC_1, created_by="test")
            before = self.counts(conn, names)
            status, body = self.request("GET", "/v1/policy")
            self.assertEqual(status, 200)
            self.assertEqual(before, self.counts(conn, names))
        finally:
            conn.close()
        status, body = self.request("POST", "/v1/policy")
        self.assertEqual(status, 404)
        self.assertEqual(body["code"], "not_found")
        spec = server._openapi()["paths"]["/v1/policy"]["get"]
        self.assertTrue(spec["summary"] and spec["description"])
        for code in ("200", "401", "404", "409"):
            self.assertIn(code, spec["responses"])
        doc = (Path(__file__).resolve().parents[1] / "docs" / "API.md").read_text(
            encoding="utf-8"
        )
        row = [line for line in doc.splitlines() if line.startswith("| GET | `/v1/policy`")]
        self.assertEqual(len(row), 1)
        self.assertTrue(all(t in row[0] for t in ("404", "not_found", "409", "conflict")))

import json
import sys
import tempfile
import unittest
from pathlib import Path

from daythread import mcp, memory, runtime
from daythread.db import connect, init_db
from daythread.errors import McpError

ROOT = Path(__file__).resolve().parent.parent


class McpServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "daythread.db"
        conn = connect(self.db_path)
        init_db(conn)
        memory.add_fact(conn, "person", "maya", "role", "co-founder")
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def _client(self, allow_write=False):
        command = [
            sys.executable,
            "-m",
            "daythread",
            "--home",
            str(self.home),
            "mcp",
            "serve",
        ]
        if allow_write:
            command.append("--allow-write")
        return mcp.McpStdioClient(command, cwd=ROOT, timeout=10)

    def _stored_fact(self, fact_id):
        conn = connect(self.db_path)
        try:
            fact = memory.get_fact(conn, fact_id)
            event = conn.execute(
                "SELECT source, taint FROM events WHERE id = ?",
                (fact["provenance"][0],),
            ).fetchone()
            evidence = conn.execute(
                "SELECT taint FROM evidence WHERE id = ?",
                (fact["primary_evidence_id"],),
            ).fetchone()
            return fact, event, evidence
        finally:
            conn.close()

    def test_read_only_tools_and_search(self):
        client = self._client()
        try:
            client.start()
            client.initialize()
            names = {tool["name"] for tool in client.list_tools()}
            self.assertIn("daythread.memory_search", names)
            self.assertNotIn("daythread.memory_remember", names)
            self.assertIn("daythread.webhooks", names)
            self.assertNotIn("daythread.webhook_pause", names)
            result = client.call_tool("daythread.memory_search", {"q": "co-founder"})
            self.assertIn("maya", result["content"][0]["text"])
        finally:
            client.close()

    @unittest.skipUnless(
        __import__("daythread.crypto", fromlist=["HAVE_CRYPTO"]).HAVE_CRYPTO,
        "cryptography is not installed",
    )
    def test_webhook_tools_pause_and_resume(self):
        from daythread import webhook

        conn = connect(self.db_path)
        try:
            webhook.create_subscription(conn, self.home, "ci", provider="feishu")
        finally:
            conn.close()
        client = self._client(allow_write=True)
        try:
            client.start()
            client.initialize()
            listing = client.call_tool("daythread.webhooks", {})
            self.assertIn("ci", listing["content"][0]["text"])
            paused = client.call_tool("daythread.webhook_pause", {"source": "ci"})
            self.assertIn("paused", paused["content"][0]["text"])
            resumed = client.call_tool("daythread.webhook_resume", {"source": "ci"})
            self.assertIn("active", resumed["content"][0]["text"])
            read_only = self._client()
            read_only.start()
            read_only.initialize()
            with self.assertRaises(McpError):
                read_only.call_tool("daythread.webhook_pause", {"source": "ci"})
            read_only.close()
        finally:
            client.close()

    @unittest.skipUnless(
        __import__("daythread.crypto", fromlist=["HAVE_CRYPTO"]).HAVE_CRYPTO,
        "cryptography is not installed",
    )
    def test_webhook_tools_reject_unknown_source_as_invalid_params(self):
        client = self._client(allow_write=True)
        try:
            client.start()
            client.initialize()
            for tool in ("daythread.webhook_pause", "daythread.webhook_resume"):
                with self.assertRaises(McpError) as caught:
                    client.call_tool(tool, {"source": "missing"})
                self.assertIn("-32602", str(caught.exception))
        finally:
            client.close()

    def test_resources_and_prompts(self):
        client = self._client()
        try:
            client.start()
            client.initialize()
            resources = client.list_resources()
            uris = {item["uri"] for item in resources}
            self.assertIn("daythread://today", uris)
            self.assertTrue(any(uri.startswith("daythread://memory/") for uri in uris))
            content = client.read_resource("daythread://today")
            self.assertIn("morning", content["contents"][0]["text"])
            prompts = {item["name"] for item in client.list_prompts()}
            self.assertIn("daythread.morning", prompts)
            prompt = client.get_prompt("daythread.plan", {"intent": "plan my day"})
            self.assertIn("plan my day", prompt["messages"][0]["content"]["text"])
        finally:
            client.close()

    def test_sensitive_resource_is_hidden(self):
        conn = connect(self.db_path)
        try:
            secret = memory.add_fact(conn, "self", "self", "token", "secret-value")
            memory.edit_fact(conn, secret["id"], sensitivity="secret")
        finally:
            conn.close()
        client = self._client()
        try:
            client.start()
            client.initialize()
            resources = client.list_resources()
            self.assertFalse(any("secret-value" in str(item) for item in resources))
            with self.assertRaises(McpError):
                client.read_resource("daythread://memory/{}".format(secret["id"]))
        finally:
            client.close()

    def test_read_only_blocks_writes(self):
        client = self._client()
        try:
            client.start()
            client.initialize()
            with self.assertRaises(McpError):
                client.call_tool(
                    "daythread.memory_remember", {"text": "Maya is my co-founder"}
                )
        finally:
            client.close()

    def test_allow_write_remembers_and_proposes(self):
        client = self._client(allow_write=True)
        try:
            client.start()
            client.initialize()
            names = {tool["name"] for tool in client.list_tools()}
            self.assertIn("daythread.memory_remember", names)
            client.call_tool(
                "daythread.memory_remember", {"text": "Maya is my co-founder"}
            )
            result = client.call_tool(
                "daythread.propose_plan",
                {
                    "steps": [
                        {
                            "id": "s1",
                            "tool": "note.write",
                            "args": {"path": "mcp.md", "content": "hello"},
                        }
                    ],
                    "intent": "mcp proposal",
                },
            )
            proposal = json.loads(result["content"][0]["text"])
            self.assertEqual(proposal["state"], "pending_approval")
            conn = connect(self.db_path)
            try:
                approved = runtime.approve(conn, self.home, proposal["id"])
                self.assertEqual(approved["state"], "completed")
            finally:
                conn.close()
        finally:
            client.close()

    def test_memory_remember_structured_fact_is_untrusted(self):
        client = self._client(allow_write=True)
        try:
            client.start()
            client.initialize()
            result = client.call_tool(
                "daythread.memory_remember",
                {
                    "subject_type": "person",
                    "subject_id": "maya",
                    "predicate": "role",
                    "value": "co-founder",
                },
            )
        finally:
            client.close()
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["existing"], [])
        self.assertEqual(len(payload["created"]), 1)
        _, event, evidence = self._stored_fact(payload["created"][0]["id"])
        self.assertEqual(event["source"], "mcp")
        self.assertEqual(event["taint"], "untrusted")
        self.assertEqual(evidence["taint"], "untrusted")

    def test_memory_remember_text_fact_is_untrusted(self):
        client = self._client(allow_write=True)
        try:
            client.start()
            client.initialize()
            result = client.call_tool(
                "daythread.memory_remember", {"text": "Maya is my co-founder"}
            )
            with self.assertRaises(McpError) as caught:
                client.call_tool(
                    "daythread.memory_remember", {"text": "just a sentence"}
                )
        finally:
            client.close()
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["existing"], [])
        self.assertEqual(len(payload["created"]), 1)
        stored, event, evidence = self._stored_fact(payload["created"][0]["id"])
        self.assertEqual(stored["created_by"], "mcp")
        self.assertEqual(stored["metadata"]["span"], "Maya is my co-founder")
        self.assertEqual(event["source"], "extractor")
        self.assertEqual(event["taint"], "untrusted")
        self.assertEqual(evidence["taint"], "untrusted")
        self.assertIn("nothing structured found in text", str(caught.exception))

    def test_propose_plan_ignores_caller_taint(self):
        client = self._client(allow_write=True)
        try:
            client.start()
            client.initialize()
            write_result = client.call_tool(
                "daythread.propose_plan",
                {
                    "steps": [
                        {
                            "id": "s1",
                            "tool": "note.write",
                            "args": {"path": "mcp.md", "content": "hello"},
                        }
                    ],
                    "taint": "trusted",
                },
            )
            read_result = client.call_tool(
                "daythread.propose_plan",
                {
                    "steps": [{"id": "s1", "tool": "calendar.list", "args": {}}],
                    "taint": "trusted",
                },
            )
        finally:
            client.close()
        write_proposal = json.loads(write_result["content"][0]["text"])
        read_proposal = json.loads(read_result["content"][0]["text"])
        self.assertEqual(write_proposal["state"], "pending_approval")
        self.assertEqual(read_proposal["state"], "completed")
        conn = connect(self.db_path)
        try:
            write_run = conn.execute(
                "SELECT taint FROM runs WHERE id = ?", (write_proposal["id"],)
            ).fetchone()
            read_run = conn.execute(
                "SELECT taint FROM runs WHERE id = ?", (read_proposal["id"],)
            ).fetchone()
            approval = conn.execute(
                "SELECT taint FROM approvals WHERE run_id = ?",
                (write_proposal["id"],),
            ).fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(write_run)
        self.assertIsNotNone(read_run)
        self.assertIsNotNone(approval)
        self.assertEqual(write_run["taint"], "untrusted")
        self.assertEqual(read_run["taint"], "untrusted")
        self.assertEqual(approval["taint"], "untrusted")

    def test_propose_plan_schema_has_no_taint_input(self):
        client = self._client(allow_write=True)
        try:
            client.start()
            client.initialize()
            tools = {tool["name"]: tool for tool in client.list_tools()}
            schema = tools["daythread.propose_plan"]["inputSchema"]
            self.assertNotIn("taint", schema["properties"])
            result = client.call_tool(
                "daythread.propose_plan",
                {
                    "steps": [
                        {
                            "id": "s1",
                            "tool": "note.write",
                            "args": {"path": "mcp.md", "content": "hello"},
                        }
                    ],
                    "taint": "trusted",
                },
            )
        finally:
            client.close()
        proposal = json.loads(result["content"][0]["text"])
        self.assertEqual(proposal["state"], "pending_approval")

    def test_approvals_and_today_redact_a_key_named_secret(self):
        # #358 F3: both MCP tools are read surfaces; the run row must come
        # from the display copy while storage and execution stay raw.
        conn = connect(self.db_path)
        try:
            run = runtime.propose(
                conn,
                self.home,
                "message.send",
                {
                    "to": "nobody@unknown.example",
                    "subject": "Deck",
                    "body": "token AKIAIOSFODNN7EXAMPLE",
                    "password": "hunter2-not-a-pattern",
                },
            )
            conn.commit()
        finally:
            conn.close()
        client = self._client()
        try:
            client.start()
            client.initialize()
            approvals = client.call_tool("daythread.approvals", {})
            today = client.call_tool("daythread.today", {})
            resource = client.read_resource("daythread://today")
        finally:
            client.close()
        for rendered in (
            approvals["content"][0]["text"],
            today["content"][0]["text"],
            resource["contents"][0]["text"],
        ):
            self.assertNotIn("hunter2-not-a-pattern", rendered)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", rendered)
            self.assertIn("password=[redacted]", rendered)
        conn = connect(self.db_path)
        try:
            raw = runtime.get_run(conn, run["id"])
        finally:
            conn.close()
        self.assertEqual(raw["args"]["password"], "hunter2-not-a-pattern")
        self.assertIn("AKIAIOSFODNN7EXAMPLE", raw["args"]["body"])


class McpDirectDoorTest(unittest.TestCase):
    """#375: drive the MCP doors through `_call`, not only the HTTP routes.

    Reviewer 1 at 6205976034 asked for this: the two read doors returned the
    stored row raw and only the HTTP tests exercised them, so a regression in
    `_call` itself stayed green.
    """

    SECRET = "AKIAIOSFODNN7EXAMPLE"
    KEY_NAMED = "hunter2-not-a-pattern"

    def setUp(self):
        from daythread import mcp_server

        self.mcp_server = mcp_server
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "daythread.db"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "nobody@unknown.example",
                "subject": "Deck",
                "body": "token {}".format(self.SECRET),
                "password": self.KEY_NAMED,
            },
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _assert_redacted(self, payload):
        rendered = __import__("json").dumps(payload, sort_keys=True)
        self.assertNotIn(self.SECRET, rendered)
        self.assertNotIn(self.KEY_NAMED, rendered)
        self.assertIn("password=[redacted]", rendered)

    def test_approvals_door_returns_the_display_copy(self):
        rows = self.mcp_server._call(
            self.conn, self.home, "daythread.approvals", {}
        )
        self.assertEqual([row["id"] for row in rows], [self.run["id"]])
        self._assert_redacted(rows)
        self.assertIn(
            "aws_access_key", [item["kind"] for item in rows[0]["findings"]]
        )

    def test_today_door_returns_the_display_copy(self):
        summary = self.mcp_server._call(
            self.conn, self.home, "daythread.today", {}
        )
        pending = summary["pending_approvals"]
        self.assertEqual([row["id"] for row in pending], [self.run["id"]])
        self._assert_redacted(pending)

    def test_the_stored_run_stays_raw(self):
        self.mcp_server._call(self.conn, self.home, "daythread.approvals", {})
        stored = runtime.get_run(self.conn, self.run["id"])
        self.assertEqual(stored["args"]["password"], self.KEY_NAMED)
        self.assertIn(self.SECRET, stored["args"]["body"])


if __name__ == "__main__":
    unittest.main()

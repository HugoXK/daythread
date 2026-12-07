"""Workspace pages: tasks, inbox, memory, commitments, connections, trust.

Each test drives the real HTTP server and the SQLite store behind it.  The
pages only point at the owning module, so these assertions pin both the
rendered affordance and the effect of submitting it.
"""

import re
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from daythread import commitments, connectors, controls, memory, runtime, tasks
from daythread.db import connect, init_db
from daythread.server import ApiServer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.opener = urllib.request.build_opener(_NoRedirect)

    def tearDown(self):
        self.server.stop()
        self.conn.close()
        self.tmp.cleanup()

    def get(self, path, headers=None):
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        request = urllib.request.Request(url, headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, dict(response.headers), response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def post(self, path, fields):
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
        _, _, body = self.get(path)
        match = re.search(r'name="csrf" value="([^"]+)"', body)
        self.assertIsNotNone(match, path)
        return match.group(1)

    def connector(self, connector_id):
        return next(
            item
            for item in connectors.list_connectors(self.conn)
            if item["id"] == connector_id
        )


class TasksPageTest(WorkspaceTest):
    def test_create_complete_and_reopen_over_http(self):
        csrf = self.csrf("/ui/tasks")
        status, headers, _ = self.post(
            "/ui/tasks",
            {"csrf": csrf, "title": "Write the quarterly note", "due": "2020-01-02"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/tasks")
        row = self.conn.execute("SELECT * FROM tasks").fetchone()
        self.assertEqual(row["title"], "Write the quarterly note")
        self.assertEqual(row["due"], "2020-01-02")

        _, _, body = self.get("/ui/tasks")
        self.assertIn('data-task="{}"'.format(row["id"]), body)
        self.assertIn("Write the quarterly note", body)
        self.assertIn("Overdue", body)

        status, _, _ = self.post(
            "/ui/tasks/{}".format(row["id"]),
            {"csrf": csrf, "action": "complete", "next": "/ui/tasks"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(
            self.conn.execute("SELECT status FROM tasks WHERE id = ?", (row["id"],)).fetchone()["status"],
            "done",
        )
        status, _, _ = self.post(
            "/ui/tasks/{}".format(row["id"]),
            {"csrf": csrf, "action": "reopen", "next": "/ui/tasks"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(
            self.conn.execute("SELECT status FROM tasks WHERE id = ?", (row["id"],)).fetchone()["status"],
            "open",
        )

    def test_edit_title_and_due(self):
        task = tasks.create_task(self.conn, "Old title", due="2026-12-10")
        csrf = self.csrf("/ui/tasks")
        status, headers, _ = self.post(
            "/ui/tasks/{}".format(task["id"]),
            {
                "csrf": csrf,
                "action": "edit",
                "title": "  New title  ",
                "due": "2026-12-20",
            },
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/tasks")
        updated = tasks.get_task(self.conn, task["id"])
        self.assertEqual(updated["title"], "New title")
        self.assertEqual(updated["due"], "2026-12-20")
        _, _, body = self.get("/ui/tasks")
        self.assertIn('value="New title"', body)
        self.assertIn('value="2026-12-20"', body)
        self.assertIn('name="action" value="edit"', body)

    def test_rejects_bad_input_and_open_redirects(self):
        csrf = self.csrf("/ui/tasks")
        self.assertEqual(
            self.post("/ui/tasks", {"csrf": csrf, "title": "   "})[0], 400
        )
        self.assertEqual(
            self.post("/ui/tasks", {"csrf": "bogus", "title": "nope"})[0], 403
        )
        self.assertEqual(
            self.post(
                "/ui/tasks",
                {"csrf": csrf, "title": "kept", "next": "https://evil.example/x"},
            )[1].get("Location"),
            "/ui",
        )
        self.assertEqual(
            self.post(
                "/ui/tasks/does-not-exist",
                {"csrf": csrf, "action": "complete"},
            )[0],
            404,
        )
        self.assertEqual(
            self.post(
                "/ui/tasks/does-not-exist",
                {"csrf": csrf, "action": "explode"},
            )[0],
            400,
        )


class InboxPageTest(WorkspaceTest):
    def test_filtered_empty_state_names_the_filter(self):
        _, _, body = self.get("/ui/inbox?kind=conflict")
        self.assertIn("No conflict right now.", body)
        self.assertIn("Show all 0 open items", body)
        self.assertIn("showing conflict", body)

    def test_collects_each_kind_and_filters(self):
        overdue = tasks.create_task(
            self.conn, "Overdue from the fixture", due="2020-01-01"
        )
        runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send deck",
        )
        self.conn.commit()
        commitments.propose(
            self.conn,
            "Send the deck",
            counterparty="maya",
            due_at="2099-01-01",
        )

        _, _, body = self.get("/ui/inbox")
        self.assertIn('data-task="{}"'.format(overdue["id"]), body)
        self.assertIn('data-approval="', body)
        self.assertIn('data-commitment="', body)
        self.assertIn("1 task", body)

        _, _, tasks_only = self.get("/ui/inbox?kind=task")
        self.assertIn('data-task="{}"'.format(overdue["id"]), tasks_only)
        self.assertNotIn('data-approval="', tasks_only)
        self.assertNotIn('data-commitment="', tasks_only)

        csrf = self.csrf("/ui/inbox")
        status, _, _ = self.post(
            "/ui/tasks/{}".format(overdue["id"]),
            {"csrf": csrf, "action": "complete", "next": "/ui/inbox"},
        )
        self.assertEqual(status, 303)
        _, _, body = self.get("/ui/inbox")
        self.assertNotIn('data-task="{}"'.format(overdue["id"]), body)


class MemoryPageTest(WorkspaceTest):
    def test_groups_search_and_actions(self):
        first = memory.add_fact(self.conn, "person", "maya", "role", "founder")
        second = memory.add_fact(
            self.conn, "project", "daythread", "stage", "baseline"
        )
        _, _, body = self.get("/ui/facts")
        self.assertIn("person · maya", body)
        self.assertIn("project · daythread", body)
        self.assertIn('data-fact="{}"'.format(first["id"]), body)
        self.assertIn("founder", body)

        _, _, body = self.get("/ui/facts?q=founder")
        self.assertIn("maya", body)
        self.assertNotIn('data-fact="{}"'.format(second["id"]), body)

        csrf = self.csrf("/ui/facts")
        status, headers, _ = self.post(
            "/ui/facts/{}".format(first["id"]),
            {"csrf": csrf, "action": "archive", "next": "/ui/facts?q=founder"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/facts?q=founder")
        _, _, body = self.get("/ui/facts")
        self.assertIn("Restore", body)


class CommitmentsPageTest(WorkspaceTest):
    def test_confirm_snooze_complete_and_drop(self):
        item = commitments.propose(
            self.conn, "Send the deck", counterparty="maya", due_at="2099-01-01"
        )
        csrf = self.csrf("/ui/commitments")
        status, headers, _ = self.post(
            "/ui/commitments/{}".format(item["id"]),
            {"csrf": csrf, "action": "confirm", "due": "2099-01-02"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/commitments")
        self.assertEqual(
            self.conn.execute(
                "SELECT status FROM commitments WHERE id = ?", (item["id"],)
            ).fetchone()["status"],
            "active",
        )
        self.post(
            "/ui/commitments/{}".format(item["id"]),
            {"csrf": csrf, "action": "snooze", "until": "2099-01-03"},
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT status FROM commitments WHERE id = ?", (item["id"],)
            ).fetchone()["status"],
            "snoozed",
        )
        self.post(
            "/ui/commitments/{}".format(item["id"]),
            {"csrf": csrf, "action": "complete"},
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT status FROM commitments WHERE id = ?", (item["id"],)
            ).fetchone()["status"],
            "done",
        )

        second = commitments.propose(self.conn, "Drop me", due_at="2099-02-01")
        self.post(
            "/ui/commitments/{}".format(second["id"]),
            {"csrf": csrf, "action": "drop"},
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT status FROM commitments WHERE id = ?", (second["id"],)
            ).fetchone()["status"],
            "dropped",
        )
        self.assertEqual(
            self.post(
                "/ui/commitments/missing", {"csrf": csrf, "action": "confirm"}
            )[0],
            404,
        )

"""Real HTTP and durable run transitions for the operator Inbox."""

from daythread import human, runtime, ui_answers
from daythread.db import set_setting
from daythread.errors import ValidationError
from tests.test_ui_workspace import WorkspaceTest


class QuestionsTest(WorkspaceTest):
    def question(self, **overrides):
        args = {
            "prompt": "Which draft <script>?",
            "schema": {
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "minimum": 1},
                    "go": {"type": "boolean"},
                    "note": {"type": "string"},
                    "route": {"enum": ["mail", "chat"]},
                },
                "required": ["count", "go", "route"],
            },
        }
        args.update(overrides)
        run = runtime.propose_plan(self.conn, self.home, [
            {"id": "s1", "tool": "human.input", "args": args},
            {"id": "s2", "tool": "task.list", "args": {}, "depends_on": ["s1"]},
        ])
        self.assertEqual(run["state"], "waiting")
        self.run_id = run["id"]
        self.task_id = human.task_id_for(run["id"], "s1")
        self.path = "/ui/questions/" + self.task_id
        return self.path

    def test_inbox_to_resume_and_receipt(self):
        path = self.question()
        self.assertIn(path, self.get("/ui/inbox?kind=human_task")[2])
        self.assertIn(path, self.get("/ui/runs/" + self.run_id)[2])
        page = self.get(path)[2]
        self.assertIn("Which draft &lt;script&gt;", page)
        self.assertIn('type="number"', page)
        self.assertIn(">chat</option>", page)
        fields = {"csrf": self.csrf(path), "field0": "2", "field1": "1", "field2": "private note",
                  "field3": "0", "actor": "admin", "run_id": "other"}
        status, headers, _ = self.post(path, fields)
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], path)
        self.assertEqual(human.get(self.conn, self.task_id)["response"],
                         {"go": False, "count": 2, "note": "private note", "route": "mail"})
        self.assertEqual(runtime.get_run(self.conn, self.run_id)["state"], "completed")
        receipt = self.get(path)[2]
        self.assertIn("Answer saved.", receipt)
        self.assertIn("completed", receipt)
        self.assertNotIn("private note", receipt)
        self.assertNotIn(path, self.get("/ui/inbox")[2])
        self.assertEqual(self.post(path, fields)[0], 409)

    def test_invalid_values_preserve_draft_and_do_not_resume(self):
        path = self.question()
        fields = {"csrf": self.csrf(path), "field0": "0", "field1": "0",
                  "field2": "</textarea><img>", "field3": "1"}
        status, _, page = self.post(path, fields)
        self.assertEqual(status, 400)
        self.assertIn("below the minimum", page)
        self.assertIn("&lt;/textarea&gt;&lt;img&gt;", page)
        self.assertEqual(self.post(path, dict(fields, field1="-1"))[0], 400)
        self.assertEqual(self.post(path, dict(fields, csrf="bad"))[0], 403)
        self.assertEqual(human.get(self.conn, self.task_id)["status"], "pending")
        self.assertEqual(runtime.get_run(self.conn, self.run_id)["state"], "waiting")

    def test_freeform_does_not_wake_other_runs(self):
        first = self.question(schema={})
        run_id = self.run_id
        other = self.question(schema={})
        fields = {"csrf": self.csrf(first), "response": '{"list":[1,true]}'}
        self.assertEqual(self.post(first, dict(fields, response="[]"))[0], 400)
        self.assertEqual(self.post(first, fields)[0], 303)
        self.assertEqual(runtime.get_run(self.conn, run_id)["state"], "completed")
        self.assertEqual(runtime.get_run(self.conn, self.run_id)["state"], "waiting")
        self.assertIn(other, self.get("/ui/inbox")[2])

    def test_other_assignee_and_disabled_ui(self):
        csrf = self.csrf("/ui/tasks")
        path = self.question(assignee="device:laptop", schema={})
        self.assertNotIn("Save answer and resume", self.get(path)[2])
        fields = {"csrf": csrf, "response": "{}", "actor": "device:laptop"}
        self.assertEqual(self.post(path, fields)[0], 403)
        self.assertEqual(self.get(path + "/extra")[0], 404)
        self.assertEqual(human.get(self.conn, self.task_id)["status"], "pending")

        set_setting(self.conn, "api.ui_enabled", "0")
        self.assertEqual(self.get(path)[0], 404)
        self.assertEqual(self.post(path, fields)[0], 404)

    def test_expiry_is_enforced_at_submit(self):
        path = self.question(schema={})
        csrf = self.csrf(path)
        self.conn.execute("UPDATE human_tasks SET expires_at='2020-01-01T00:00:00+00:00'")
        self.conn.commit()
        self.assertEqual(self.post(path, {"csrf": csrf, "response": "{}"})[0], 409)
        self.assertIn("Question expired.", self.get(path)[2])

    def test_nested_types_and_nonfinite_values(self):
        schema = {"properties": {"items": {"type": "array"}, "note": {"type": "string"}}}
        self.assertEqual(ui_answers.parse(schema, {"field0": ["[true, 2]"]}), {"items": [True, 2]})
        for value in ("[NaN]", "[1e9999]", "[Infinity]", "["):
            with self.assertRaises(ValidationError):
                ui_answers.parse(schema, {"field0": [value]})

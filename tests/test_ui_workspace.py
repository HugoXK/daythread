"""Workspace pages: tasks, inbox, memory, commitments, connections, trust.

Each test drives the real HTTP server and the SQLite store behind it.  The
pages only point at the owning module, so these assertions pin both the
rendered affordance and the effect of submitting it.
"""

import html
import json
import os
import re
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path
from unittest import mock

from daythread import commitments, connectors, controls, memory, models, runtime, tasks
from daythread.db import connect, init_db, set_setting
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

    def post(self, path, fields, headers=None):
        data = urllib.parse.urlencode(fields).encode("utf-8")
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            headers=headers or {},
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


class OperatorAccessTest(WorkspaceTest):
    def test_allowlisted_host_alone_does_not_open_ui(self):
        set_setting(self.conn, "api.allowed_hosts", "127.0.0.1,operator.example")
        self.conn.commit()
        csrf = self.csrf("/ui/tasks")
        for headers in ({"Host": "operator.example"}, {"Forwarded": "proto=https"},
                        {"X-Forwarded-For": "127.0.0.1"}, {"X-Real-IP": "127.0.0.1"}):
            for path in ("/ui", "/ui/tasks", "/ui-sw.js", "/ui/offline"):
                self.assertEqual(self.get(path, headers)[0], 401)
            self.assertEqual(self.post("/ui/tasks", {"csrf": csrf, "title": "blocked"},
                                       headers)[0], 401)
        self.assertEqual(tasks.list_tasks(self.conn), [])
        self.assertEqual(self.get("/v1/health", {"Host": "operator.example"})[0], 200)

    def test_proxy_requires_key_and_csrf_and_never_embeds_token(self):
        self.server.stop()
        key = os.urandom(32).hex()
        with mock.patch.dict(os.environ, DAYTHREAD_UI_PROXY_KEY=key):
            self.server = ApiServer(self.home, self.db_path, port=0, ui_embed_token=True).start()
        self.assertEqual(self.get("/ui")[0], 401)
        self.assertEqual(self.get("/ui", {"X-Daythread-Proxy-Key": "wrong"})[0], 401)
        headers = {"X-Daythread-Proxy-Key": key, "X-Forwarded-Proto": "https"}
        status, _, page = self.get("/ui", headers)
        self.assertEqual(status, 200)
        self.assertNotIn(key, page)
        self.assertNotIn(self.server.token, page)
        fields = {"title": "authorized"}
        self.assertEqual(self.post("/ui/tasks", fields, headers)[0], 403)
        fields["csrf"] = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        self.assertEqual(self.post("/ui/tasks", fields, headers)[0], 303)
        self.assertEqual(tasks.list_tasks(self.conn)[0]["title"], "authorized")
        self.assertEqual(self.get("/v1/tasks", headers)[0], 401)


class ModelSetupTest(WorkspaceTest):
    path = "/ui/ask/setup"

    def form(self):
        status, _, page = self.get(self.path)
        self.assertEqual(status, 200)
        return {
            "csrf": self.csrf(self.path),
            "revision": re.search(r'name="revision" value="([^"]+)"', page).group(1),
            "kind": "ollama", "action": "discover",
        }

    def test_discover_save_ask_and_reset(self):
        from tests.test_models import _CapabilityServer

        with _CapabilityServer() as provider:
            set_setting(self.conn, "model.local.base_url", provider.url)
            provider.httpd.models += ['<img src="x">']
            fields = self.form()
            status, _, page = self.post(self.path, fields)
            self.assertEqual(status, 200)
            self.assertIn("llama3.2:1b", page)
            self.assertNotIn('<img src="x">', page)
            self.assertEqual(provider.httpd.chat_bodies, [])
            self.assertEqual(models.ModelGateway(self.conn).config()["provider"], "local.echo")
            save = dict(fields, action="save", model="llama3.2:1b")
            status, headers, _ = self.post(self.path, save)
            self.assertEqual((status, headers["Location"]), (303, "/ui/ask"))
            self.assertEqual(self.post(self.path, save)[0], 409)
            page = self.get("/ui/ask")[2]
            self.assertIn("local.ollama", page)
            ticket = re.search(r'name="ticket" value="([^"]+)"', page).group(1)
            self.assertEqual(self.post("/ui/ask", {"csrf": fields["csrf"], "ticket": ticket,
                                                  "prompt": "你好"})[0], 200)
            self.assertEqual(provider.httpd.chat_bodies[0]["model"], "llama3.2:1b")
            self.assertEqual(self.conn.execute("SELECT model FROM model_usage").fetchone()[0], "llama3.2:1b")
            self.assertEqual(self.post(self.path, dict(self.form(), action="save", kind="echo"))[0], 303)
            self.assertEqual(models.ModelGateway(self.conn).config()["provider"], "local.echo")
            self.assertEqual(self.conn.execute(
                "SELECT count(*) FROM events WHERE type='model.setup.changed'"
            ).fetchone()[0], 2)

    def test_empty_missing_forged_and_changed_during_discovery(self):
        from tests.test_models import _CapabilityServer

        with _CapabilityServer() as provider:
            set_setting(self.conn, "model.local.base_url", provider.url)
            fields = self.form()
            provider.httpd.models = []
            self.assertIn("No models available", self.post(self.path, fields)[2])
            save = dict(fields, action="save", model="missing")
            self.assertEqual(self.post(self.path, save)[0], 409)
            self.assertEqual(self.post(self.path, dict(fields, kind="openai.compatible"))[0], 400)
            self.assertEqual(self.post(self.path, dict(fields, base_url="http://example.org"))[0], 400)

            def change():
                other = connect(self.db_path)
                try:
                    set_setting(other, "model.local.model", "different")
                finally:
                    other.close()
                return ["missing"]

            with mock.patch.object(models.LocalOllamaProvider, "list_local_models", side_effect=change):
                self.assertEqual(self.post(self.path, save)[0], 409)
            state = models.ModelGateway(self.conn).setup_state()
            self.assertEqual((state["provider"], state["model"]), ("local.echo", "different"))

    def test_access_controls_and_no_network_on_get(self):
        with mock.patch.object(models.LocalOllamaProvider, "list_local_models") as discover:
            fields = self.form()
            self.assertEqual(self.post(self.path, dict(fields, csrf="invalid"))[0], 403)
            for key, value in (("model.routes", '{"routes":[]}'), ("model.fallback", "local.echo"),
                               ("model.provider", "openai.compatible"),
                               ("model.local.base_url", "http://example.com")):
                set_setting(self.conn, key, value)
                self.assertEqual(self.post(self.path, fields)[0], 403)
                set_setting(self.conn, key, models.DEFAULTS[key])
            controls.freeze(self.conn, "all", "maintenance")
            self.assertEqual(self.post(self.path, fields)[0], 403)
            set_setting(self.conn, "api.ui_enabled", "0")
            self.assertEqual(self.get(self.path)[0], 404)
            self.assertEqual(self.post(self.path, fields)[0], 404)
            discover.assert_not_called()

    def test_audit_failure_rolls_back_setup(self):
        gateway = models.ModelGateway(self.conn)
        state = gateway.setup_state()
        with mock.patch.object(models.LocalOllamaProvider, "list_local_models", return_value=["sample"]), \
                mock.patch.object(models.ledger, "append_event", side_effect=RuntimeError("audit failed")):
            with self.assertRaises(RuntimeError):
                gateway.save_local_setup("ollama", "sample", state["revision"])
        self.assertEqual(gateway.setup_state(), state)

    def test_discovery_failure_is_sanitized_and_rate_limited(self):
        set_setting(self.conn, "api.rate_limit_per_minute", "1")
        fields = self.form()
        with mock.patch.object(models.LocalOllamaProvider, "list_local_models",
                               side_effect=models.ProviderError("secret-detail")) as discover:
            status, _, page = self.post(self.path, fields)
            self.assertEqual(status, 502)
            self.assertNotIn("secret-detail", page)
            self.assertEqual(self.post(self.path, fields)[0], 429)
            discover.assert_called_once()


class AskPageTest(WorkspaceTest):
    def fields(self):
        status, headers, page = self.get("/ui/ask")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        return {
            name: re.search(r'name="{}" value="([^"]+)"'.format(name), page).group(1)
            for name in ("csrf", "ticket")
        }

    def continuation(self, page):
        return {
            name: html.unescape(re.search(r'name="{}" value="([^"]*)"'.format(name), page).group(1))
            for name in ("csrf", "ticket", "history")
        }

    def test_tab_isolation_clear_and_replay(self):
        with mock.patch("daythread.models.ModelGateway.chat") as chat:
            chat.return_value = models.ModelResponse("回答一", "test", "fixture")
            path = "/ui/ask"
            first = self.fields()
            other = self.fields()
            status, _, page = self.post(path, {**first, "prompt": "中文\n<&>"})
            self.assertEqual(status, 200)
            turn = self.continuation(page)
            self.post(path, {**other, "prompt": "another tab"})
            self.assertEqual(chat.call_args.args[0], [{"role": "user", "content": "another tab"}])
            status, _, page = self.post(path, {**turn, "prompt": "第二问"})
            self.assertEqual(status, 200)
            self.assertEqual(chat.call_args.args[0], [
                {"role": "user", "content": "中文\n<&>"},
                {"role": "assistant", "content": "回答一"},
                {"role": "user", "content": "第二问"},
            ])
            current = self.continuation(page)
            self.assertNotIn('name="prompt" required autocomplete="off" maxlength="8000">第二问', page)
            status, headers, _ = self.post(path, {**current, "action": "clear"})
            self.assertEqual((status, headers.get("Location")), (303, path))
            self.assertEqual(self.post(path, {**current, "prompt": "replay"})[0], 409)
            self.assertEqual(chat.call_count, 3)
            self.post(path, {**self.fields(), "prompt": "fresh"})
            self.assertEqual(chat.call_args.args[0], [{"role": "user", "content": "fresh"}])

    def test_replaced_context_and_route_never_reach_provider(self):
        path = "/ui/ask"
        old = self.fields()
        other = self.fields()
        _, _, page = self.post(path, {**old, "prompt": "previous"})
        fields = self.continuation(page)
        with mock.patch("daythread.models.ModelGateway.chat") as chat:
            self.assertEqual(self.post(path, {**other, "history": fields["history"], "prompt": "x"})[0], 409)
            set_setting(self.conn, "model.fallback", "openai.compatible")
            self.conn.commit()
            status, _, page = self.post(path, {**fields, "prompt": "x", "remote": "yes"})
            self.assertEqual(status, 409)
            self.assertNotIn("previous", page)
            chat.assert_not_called()

    def test_remote_consent_per_turn_and_recovery(self):
        from daythread.errors import ProviderError

        set_setting(self.conn, "model.fallback", "openai.compatible")
        self.conn.commit()
        path = "/ui/ask"
        with mock.patch("daythread.models.ModelGateway.chat") as chat:
            chat.return_value = models.ModelResponse("answer", "fixture", "demo")
            _, _, page = self.post(path, {**self.fields(), "prompt": "first", "remote": "yes"})
            fields = self.continuation(page)
            status, _, page = self.post(path, {**fields, "prompt": "second"})
            self.assertEqual(status, 400)
            self.assertEqual(chat.call_count, 1)
            chat.side_effect = ProviderError("private upstream failure")
            status, _, page = self.post(path, {**self.continuation(page), "prompt": "second", "remote": "yes"})
            self.assertEqual(status, 502)
            self.assertNotIn("private upstream failure", page)
            retry = self.continuation(page)
            self.assertEqual(retry["history"], fields["history"])
            chat.side_effect = None
            self.post(path, {**retry, "prompt": "second", "remote": "yes"})
            self.assertEqual([m["content"] for m in chat.call_args.args[0]], ["first", "answer", "second"])

    def test_context_trims_only_complete_turns(self):
        set_setting(self.conn, "model.max_input_chars", "16")
        self.conn.commit()
        path = "/ui/ask"
        with mock.patch("daythread.models.ModelGateway.chat") as chat:
            chat.return_value = models.ModelResponse("abc", "test", "demo")
            fields = self.fields()
            for message in ("one", "two", "three"):
                status, _, page = self.post(path, {**fields, "prompt": message})
                self.assertEqual(status, 200)
                fields = self.continuation(page)
            self.assertEqual([m["content"] for m in chat.call_args.args[0]], ["two", "abc", "three"])
            self.assertIn("Older exchanges", page)
            chat.return_value = models.ModelResponse("z" * 30, "test", "demo")
            _, _, page = self.post(path, {**fields, "prompt": "new"})
            self.assertEqual(self.continuation(page)["history"], "")
            self.assertIn("too long to keep", page)

    def test_answer_is_an_editable_draft_only(self):
        with mock.patch("daythread.models.ModelGateway.chat") as chat:
            chat.return_value = models.ModelResponse("A\n</textarea><script>bad()</script>", "fixture", "demo")
            fields = self.fields()
            _, _, page = self.post("/ui/ask", {**fields, "prompt": "plan"})
        self.assertNotIn("<script>bad()", page)
        self.assertIn("Make a task plan", page)
        self.assertEqual(runtime.list_runs(self.conn), [])
        submission = re.search(r'name="submission" value="([^"]+)"', page).group(1)
        status, headers, _ = self.post("/ui/task-plans", {
            "csrf": fields["csrf"], "submission": submission, "titles": "Review draft\nSend for approval",
        })
        self.assertEqual(status, 303)
        run, = runtime.list_runs(self.conn)
        self.assertIn(run["id"], headers["Location"])
        self.assertEqual(run["state"], "pending_approval")
        self.assertEqual(run["taint"], "untrusted")
        self.assertEqual(tasks.list_tasks(self.conn), [])

    def test_echo_is_labeled_escaped_and_not_replayed(self):
        fields = {**self.fields(), "prompt": "测试</textarea><script>bad()</script>"}
        status, _, page = self.post("/ui/ask", fields)
        self.assertEqual(status, 200)
        self.assertIn("Echo test result", page)
        self.assertIn("echo: 测试&lt;/textarea&gt;", page)
        self.assertNotIn("<script>bad()", page)
        self.assertEqual(self.post("/ui/ask", fields)[0], 409)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM model_usage").fetchone()[0], 1)

    def test_loopback_provider_gets_only_explicit_text(self):
        from tests.test_models import _CapabilityServer

        memory.add_fact(self.conn, "self", "self", "private", "not for the model")
        with _CapabilityServer() as provider:
            for key, value in (("model.provider", "local.ollama"),
                               ("model.local.base_url", provider.url),
                               ("model.local.model", "llama3.2:1b")):
                set_setting(self.conn, key, value)
            self.conn.commit()
            fields = {**self.fields(), "prompt": "请总结这段话"}
            self.assertEqual(provider.httpd.chat_bodies, [])
            status, _, page = self.post("/ui/ask", fields)
            self.assertEqual(status, 200)
            self.assertIn("hi there", page)
            self.assertIn("5 input tokens", page)
            body, = provider.httpd.chat_bodies
            self.assertEqual(body["messages"], [{"role": "user", "content": fields["prompt"]}])
            self.assertNotIn("tools", body)

    def test_route_change_and_remote_fallback_require_new_consent(self):
        old = self.fields()
        set_setting(self.conn, "model.fallback", "openai.compatible")
        self.conn.commit()
        with mock.patch("daythread.models.ModelGateway.chat") as chat:
            self.assertEqual(self.post("/ui/ask", {**old, "prompt": "hello", "remote": "yes"})[0], 409)
            self.assertEqual(self.post("/ui/ask", {**self.fields(), "prompt": "hello"})[0], 400)
            chat.assert_not_called()

    def test_external_freeze_allows_local_but_blocks_remote_fallback(self):
        controls.freeze(self.conn, "external", "maintenance")
        path = "/ui/ask"
        self.assertEqual(self.post(path, {**self.fields(), "prompt": "local"})[0], 200)
        set_setting(self.conn, "model.fallback", "openai.compatible")
        self.conn.commit()
        with mock.patch("daythread.models.ModelGateway.chat") as chat:
            fields = {**self.fields(), "prompt": "hold", "remote": "yes"}
            self.assertEqual(self.post(path, fields)[0], 403)
            chat.assert_not_called()

    def test_guards_and_retry(self):
        path = "/ui/ask"
        self.assertEqual(self.post(path, {})[0], 403)
        self.assertEqual(self.post(path, {**self.fields(), "prompt": " "})[0], 400)
        controls.freeze(self.conn, "all", "maintenance")
        self.assertEqual(self.post(path, {**self.fields(), "prompt": "hold"})[0], 403)
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.get(path)[0], 404)
        self.assertEqual(self.post(path, {})[0], 404)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM model_usage").fetchone()[0], 0)

    def test_token_and_request_budgets(self):
        set_setting(self.conn, "model.daily_token_budget", "1")
        set_setting(self.conn, "api.rate_limit_per_minute", "2")
        self.conn.commit()
        with mock.patch("daythread.server.time.time", return_value=1800000000):
            for expected in ("Echo test result", "Daily token budget", "Request limit"):
                fields = {**self.fields(), "prompt": "Hello world"}
                status, _, page = self.post("/ui/ask", fields)
                self.assertIn(expected, page)
                self.assertEqual(status, 200 if expected == "Echo test result" else 429)

    def test_provider_error_does_not_leak_response(self):
        from daythread.errors import ProviderError

        with mock.patch("daythread.models.ModelGateway.chat", side_effect=ProviderError("private-upstream-error")):
            status, _, page = self.post("/ui/ask", {**self.fields(), "prompt": "retry me"})
        self.assertEqual(status, 502)
        self.assertNotIn("private-upstream-error", page)
        self.assertIn("retry me", page)
        self.assertIn('role="alert"', page)


class CalendarPageTest(WorkspaceTest):
    path = "/ui/calendar"

    def fields(self):
        page = self.get(self.path)[2]
        return {
            "csrf": self.csrf(self.path),
            "submission": re.search(r'name="submission" value="([0-9a-f]+)"', page).group(1),
            "title": "项目评审 <午后>",
            "day": date.today().isoformat(),
            "start": "13:00",
            "end": "14:30",
        }

    def proposal(self, fields):
        status, headers, body = self.post(self.path, fields)
        self.assertEqual(status, 303, body[-300:])
        return headers["Location"].split("#review-")[1]

    def decide(self, run_id, decision="approve"):
        return self.post("/ui/approvals/" + run_id,
                         {"csrf": self.csrf(self.path), "decision": decision})

    def event(self):
        return self.conn.execute("SELECT * FROM calendar_events").fetchone()

    def saved(self):
        fields = self.fields()
        self.assertEqual(self.decide(self.proposal(fields))[0], 303)
        page = self.get(self.path)[2]
        self.assertIn("Review changes", page)
        self.assertIn("Review cancellation", page)
        for name in ("submission", "id", "expected"):
            fields[name] = re.search(r'name="{}" value="([^"]+)"'.format(name), page).group(1)
        return dict(fields, action="move", title="新标题", day="2034-07-13")

    def test_edit_cancel_undo_and_preserve_identity(self):
        fields = self.saved()
        original = dict(self.event())
        run_id = self.proposal(fields)
        self.assertEqual(self.proposal(fields), run_id)
        self.assertEqual(dict(self.event()), original)
        self.assertEqual(self.decide(run_id)[0], 303)
        updated = dict(self.event())
        self.assertEqual(updated["id"], original["id"])
        self.assertEqual(updated["title"], "新标题")
        self.assertIn("2034-07-13", updated["start"])
        self.assertNotIn("新标题", self.get(self.path)[2])
        page = self.get(self.path + "?day=2034-07-13")[2]
        self.assertIn("新标题", page)
        fields.update(action="cancel", expected=re.search(r'name="expected" value="([^"]+)"', page).group(1))
        cancel_id = self.proposal(fields)
        self.assertEqual(self.proposal(fields), cancel_id)
        self.assertEqual(dict(self.event()), updated)
        self.assertEqual(self.decide(cancel_id)[0], 303)
        self.assertIsNone(self.event())
        runtime.undo_run(self.conn, self.home, cancel_id)
        self.assertEqual(dict(self.event()), updated)
        runtime.undo_run(self.conn, self.home, run_id)
        self.assertEqual(dict(self.event()), original)

    def test_conflicts_ignore_self_adjacent_times_and_rejected_proposals(self):
        fields = self.saved()
        fields.update(day=date.today().isoformat(), start="13:15")
        edit = self.proposal(fields)
        self.assertNotIn("Schedule conflict", self.get("/ui/approvals")[2])
        self.decide(edit, "reject")
        adjacent = self.proposal(dict(self.fields(), start="14:30", end="15:00"))
        self.assertNotIn("Schedule conflict", self.get("/ui/approvals")[2])
        self.decide(adjacent, "reject")
        overlap = self.proposal(dict(self.fields(), start="14:29", end="15:00"))
        self.assertIn("Schedule conflict", self.get("/ui/approvals")[2])
        self.decide(overlap, "reject")
        self.assertNotIn("Schedule conflict", self.get("/ui/approvals")[2])

    def test_pending_cancel_cannot_delete_later_edit(self):
        fields = self.saved()
        cancel = dict(fields, action="cancel")
        run_id = self.proposal(cancel)
        self.decide(self.proposal(fields))
        self.assertEqual(self.post(self.path, cancel)[0], 400)
        self.decide(run_id)
        self.assertNotEqual(runtime.get_run(self.conn, run_id)["state"], "completed")
        self.assertEqual(self.event()["title"], fields["title"])
        with self.assertRaises(ValueError):
            runtime.undo_run(self.conn, self.home, self.event()["source_run"])
        self.assertIsNotNone(self.event())

    def test_reject_cancel_and_block_imported_or_forged_action(self):
        fields = self.saved()
        cancel = dict(fields, action="cancel")
        self.decide(self.proposal(cancel), "reject")
        self.assertIsNotNone(self.event())
        for change in ({"expected": ""}, {"action": "connector.call"}, {"action": "add"}):
            self.assertEqual(self.post(self.path, {**fields, **change})[0], 400)
        self.conn.execute("UPDATE calendar_events SET connector='mock.gcal', external_id='x'")
        self.conn.commit()
        page = self.get(self.path)[2]
        self.assertIn("Imported · read only", page)
        self.assertNotIn("Review cancellation", page)
        self.assertEqual(self.post(self.path, cancel)[0], 400)
        self.assertIsNotNone(self.event())

    def test_review_approve_and_find_on_both_pages(self):
        fields = self.fields()
        status, headers, _ = self.post(self.path, fields)
        self.assertEqual(status, 303)
        self.assertEqual(self.post(self.path, fields)[1]["Location"], headers["Location"])
        run, = runtime.list_runs(self.conn)
        self.assertEqual(run["state"], "pending_approval")
        self.assertEqual(headers["Location"], "/ui/approvals#review-" + run["id"])
        self.assertIn("calendar.add", self.get("/ui/approvals")[2])
        self.assertIsNone(self.conn.execute("SELECT id FROM calendar_events").fetchone())
        status = self.post("/ui/approvals/" + run["id"],
                           {"csrf": fields["csrf"], "decision": "approve"})[0]
        self.assertEqual(status, 303)
        self.assertEqual(self.post(self.path, fields)[1]["Location"], "/ui/runs/" + run["id"])
        row, = self.conn.execute("SELECT * FROM calendar_events").fetchall()
        self.assertEqual(row["source_run"], run["id"])
        self.assertEqual(row["title"], fields["title"])
        for path in (self.path, "/ui"):
            page = self.get(path)[2]
            self.assertIn("项目评审 &lt;午后&gt;", page)
            self.assertIn("13:00", page)
            self.assertIn("1 h 30 min", page)
        self.assertNotIn("项目评审", self.get(self.path + "?day=2088-02-29")[2])

    def test_invalid_values_and_ui_guards(self):
        fields = self.fields()
        self.assertEqual(self.get(self.path + "?day=2025-02-29")[0], 400)
        for name, value in (("submission", "bad"), ("title", " "), ("title", "x" * 121),
                            ("day", "2026-02-30"), ("start", "25:00"), ("end", "13:00"),
                            ("end", "12:59"), ("start", "11:30Z")):
            self.assertEqual(self.post(self.path, {**fields, name: value})[0], 400, name)
        self.assertEqual(self.post(self.path, {**fields, "csrf": "wrong"})[0], 403)
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.get(self.path)[0], 404)
        self.assertEqual(self.post(self.path, fields)[0], 404)
        self.assertFalse(runtime.list_runs(self.conn))

    def test_rejected_event_never_appears(self):
        fields = self.fields()
        self.assertEqual(self.post(self.path, fields)[0], 303)
        run, = runtime.list_runs(self.conn)
        self.assertEqual(self.post("/ui/approvals/" + run["id"],
                                   {"csrf": fields["csrf"], "decision": "reject"})[0], 303)
        self.assertEqual(self.post(self.path, fields)[0], 303)
        self.assertIsNone(self.conn.execute("SELECT id FROM calendar_events").fetchone())

    @unittest.skipUnless(hasattr(time, "tzset"), "requires local time zone switching")
    def test_skipped_and_repeated_hours_cannot_be_silently_shifted(self):
        fields = self.fields()
        try:
            with mock.patch.dict(os.environ, TZ="America/New_York"):
                time.tzset()
                for day, start in (("2030-03-10", "02:30"), ("2030-11-03", "01:30")):
                    result = self.post(self.path, {**fields, "day": day, "start": start, "end": "03:30"})
                    self.assertEqual(result[0], 400)
                    self.assertIn("clock change", result[2])
        finally:
            time.tzset()
        self.assertFalse(runtime.list_runs(self.conn))


class TasksPageTest(WorkspaceTest):
    def test_task_from_today_returns_to_the_agenda(self):
        status, headers, _ = self.post(
            "/ui/tasks",
            {"csrf": self.csrf("/ui"), "title": "Book a room", "next": "/ui"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui")
        self.assertIn("Book a room", self.get("/ui")[2])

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
    def test_edit_text_fact_and_refuse_stale_form(self):
        fact = memory.add_fact(self.conn, "self", "self", "城市", "杭州", taint="untrusted")
        path = "/ui/facts/" + fact["id"]
        page = self.get(path)[2]
        revision = re.search(r'name="revision" value="([0-9a-f]+)"', page).group(1)
        fields = {"csrf": self.csrf(path), "action": "edit", "revision": revision,
                  "predicate": "所在地", "value": "上海 </textarea><script>bad()</script>"}
        self.assertEqual(self.post(path, {**fields, "csrf": "bad"})[0], 403)
        self.assertEqual(self.post(path, {**fields, "value": " "})[0], 400)
        status, headers, _ = self.post(path, fields)
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], path)
        self.assertEqual(self.post(path, {**fields, "value": "北京"})[0], 409)
        updated = memory.get_fact(self.conn, fact["id"])
        self.assertEqual(updated["object"], fields["value"])
        self.assertEqual(updated["predicate"], fields["predicate"])
        self.assertEqual(updated["metadata"]["taint"], "untrusted")
        self.assertEqual(len(memory.history(self.conn, fact["id"])), 2)
        self.assertNotIn("<script>bad()", self.get(path)[2])
        self.assertIn("上海", self.get("/ui/facts?q=" + urllib.parse.quote("上海"))[2])

    def test_inactive_restricted_and_structured_facts_cannot_be_edited(self):
        csrf = self.csrf("/ui/facts")
        for state in ("secret", "health", "archived", "deleted", "structured"):
            fact = memory.add_fact(
                self.conn, "self", "self", state,
                {"key": "text"} if state == "structured" else "private",
                sensitivity=state if state in ("secret", "health") else "normal",
            )
            if state == "archived":
                memory.archive_fact(self.conn, fact["id"])
            if state == "deleted":
                memory.delete_fact(self.conn, fact["id"])
            path = "/ui/facts/" + fact["id"]
            self.assertNotIn('name="revision"', self.get(path)[2])
            status = self.post(path, {"csrf": csrf, "action": "edit", "revision": "0" * 64,
                                      "value": "new", "predicate": "location"})[0]
            self.assertEqual(status, 409)
            self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], fact["object"])

    def test_edit_rolls_back_when_history_fails(self):
        fact = memory.add_fact(self.conn, "self", "self", "city", "Lisbon")
        path = "/ui/facts/" + fact["id"]
        revision = re.search(r'name="revision" value="([^"]+)"', self.get(path)[2]).group(1)
        before = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        with mock.patch.object(memory, "_append_history", side_effect=ValueError("history")):
            status = self.post(path, {"csrf": self.csrf(path), "action": "edit",
                                     "revision": revision, "predicate": "city", "value": "Porto"})[0]
        self.assertEqual(status, 409)
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], "Lisbon")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], before)

    def test_save_fact_and_open_search_results(self):
        path = "/ui/facts"
        fields = {"csrf": self.csrf(path), "subject_type": "person",
                  "subject_id": "小王", "predicate": "city", "value": "上海 <office>"}
        status, headers, _ = self.post(path, fields)
        self.assertEqual(status, 303)
        fact = memory.list_facts(self.conn)[0]
        self.assertEqual(fact["object"], fields["value"])
        self.assertEqual(headers["Location"], path + "/" + fact["id"])
        self.assertIn("上海 &lt;office&gt;", self.get(headers["Location"])[2])
        task = tasks.create_task(self.conn, "买票")
        runtime.propose(self.conn, self.home, "message.send",
                        {"to": "maya@example.com", "subject": "Deck", "body": "hi"})
        self.conn.commit()
        run = runtime.list_runs(self.conn)[0]
        body = self.get("/ui")[2]
        data = json.loads(re.search(r'id="dt-data"[^>]*>(.*?)</script>', body).group(1))
        links = {item["href"] for item in data["palette"]}
        for href in (headers["Location"], "/ui/runs/" + run["id"],
                     "/ui/tasks#task-" + task["id"], "/ui/connections#connector-local.git"):
            self.assertIn(href, links)
            route, _, anchor = href.partition("#")
            status, _, page = self.get(route)
            self.assertEqual(status, 200)
            if anchor:
                self.assertIn('id="' + anchor + '"', page)

    def test_invalid_fact_does_not_write(self):
        path = "/ui/facts"
        fields = {"csrf": self.csrf(path), "subject_type": "self", "subject_id": "self",
                  "predicate": "city", "value": "上海"}
        for key, value, status in (("csrf", "bad", 403), ("value", " ", 400),
                                   ("predicate", "x" * 121, 400), ("subject_type", "?", 400)):
            self.assertEqual(self.post(path, {**fields, key: value})[0], status)
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.post(path, fields)[0], 404)
        self.assertEqual(memory.list_facts(self.conn), [])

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


class ProposalTest(WorkspaceTest):
    def test_propose_commitment_before_confirming(self):
        path = "/ui/commitments"
        csrf = self.csrf(path)
        fields = {"csrf": csrf, "description": "准备发布", "direction": "inbound",
                  "counterparty": "小王", "due": "2099-03-01"}
        for key, value in (("due", "2099-02-30"), ("direction", "unknown"),
                           ("description", " "), ("due", "2001-01-01")):
            self.assertEqual(self.post(path, {**fields, key: value})[0], 400)
        self.assertEqual(commitments.list_commitments(self.conn), [])
        self.assertEqual(self.post(path, fields)[0], 303)
        item, = commitments.list_commitments(self.conn)
        self.assertEqual(item["status"], "proposed")
        self.assertEqual(item["direction"], "inbound")
        self.assertIn("准备发布", self.get(path)[2])
        self.assertEqual(self.post(path + "/" + item["id"],
                                   {"csrf": csrf, "action": "confirm"})[0], 303)
        self.assertEqual(commitments.list_commitments(self.conn)[0]["status"], "active")

    def test_plan_approval_and_replay(self):
        form = self.get("/ui/tasks")[2]
        key = re.search(r'name="submission" value="([a-f0-9]+)"', form).group(1)
        path = "/ui/task-plans"
        fields = {"csrf": self.csrf("/ui/tasks"), "submission": key,
                  "titles": "写测试\r\n\n检查结果", "tool": "message.send"}
        for titles in (" ", "a\n" * 11, "z" * 121):
            self.assertEqual(self.post(path, {**fields, "titles": titles})[0], 400)
        self.assertEqual(self.post(path, fields)[0], 303)
        status, headers, _ = self.post(path, fields)
        self.assertEqual(status, 303)
        run, = runtime.list_runs(self.conn)
        self.assertEqual(run["state"], "pending_approval")
        self.assertEqual(headers["Location"], "/ui/approvals#review-" + run["id"])
        self.assertEqual(tasks.list_tasks(self.conn), [])
        self.assertIn('id="review-' + run["id"] + '"', self.get("/ui/approvals")[2])
        self.assertEqual(self.post("/ui/approvals/" + run["id"],
                                   {"csrf": fields["csrf"], "decision": "approve"})[0], 303)
        self.assertEqual(self.post(path, fields)[1]["Location"], "/ui/runs/" + run["id"])
        rows = tasks.list_tasks(self.conn)
        self.assertCountEqual([t["title"] for t in rows], ["写测试", "检查结果"])
        self.assertTrue(all(t["source_run"] == run["id"] for t in rows))

    def test_rejected_plan_never_creates_tasks(self):
        csrf = self.csrf("/ui/tasks")
        fields = {"csrf": csrf, "submission": "a" * 32, "titles": "One\nTwo"}
        self.assertEqual(self.post("/ui/task-plans", fields)[0], 303)
        run, = runtime.list_runs(self.conn)
        self.assertEqual(self.post("/ui/approvals/" + run["id"],
                                   {"csrf": csrf, "decision": "reject"})[0], 303)
        self.assertEqual(self.post("/ui/task-plans", fields)[0], 303)
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "rejected")
        self.assertEqual(tasks.list_tasks(self.conn), [])

    def test_proposal_guards(self):
        paths = ("/ui/task-plans", "/ui/commitments")
        for path in paths:
            self.assertEqual(self.post(path, {})[0], 403)
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        for path in paths:
            self.assertEqual(self.post(path, {})[0], 404)
        self.assertEqual(runtime.list_runs(self.conn), [])
        self.assertEqual(commitments.list_commitments(self.conn), [])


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


class ConnectionsPageTest(WorkspaceTest):
    def test_connect_sync_and_policy_errors(self):
        _, _, body = self.get("/ui/connections")
        self.assertIn('data-connector="mock.gcal"', body)
        self.assertIn("Connect", body)
        csrf = self.csrf("/ui/connections")

        status, headers, _ = self.post(
            "/ui/connectors/mock.gcal", {"csrf": csrf, "action": "connect"}
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/connections")
        self.assertEqual(self.connector("mock.gcal")["status"], "connected")

        self.assertEqual(
            self.post("/ui/connectors/mock.gcal", {"csrf": csrf, "action": "sync"})[0],
            303,
        )
        self.assertEqual(
            self.post("/ui/connectors/mock.gmail", {"csrf": csrf, "action": "sync"})[0],
            400,
        )
        self.assertEqual(
            self.post("/ui/connectors/missing", {"csrf": csrf, "action": "connect"})[0],
            404,
        )
        self.assertEqual(
            self.post("/ui/connectors/mock.gmail", {"csrf": "bogus", "action": "connect"})[0],
            403,
        )

        controls.enter_safe_mode(self.conn)
        self.assertEqual(
            self.post("/ui/connectors/mock.gmail", {"csrf": csrf, "action": "connect"})[0],
            403,
        )
        self.assertEqual(self.connector("mock.gmail")["status"], "available")

    def test_oauth_page_explains_the_missing_client_id(self):
        _, _, body = self.get("/ui/connections")
        self.assertIn("dt config set oauth.google.client_id", body)
        self.assertNotIn("Authorize in browser", body)

    def test_local_connector_card_offers_a_working_connect_path(self):
        _, _, body = self.get("/ui/connections")
        self.assertIn('data-connector="local.rss"', body)
        self.assertIn("dt config set connector.local.rss.path", body)
        self.assertIn("Connect local file", body)
        self.assertNotIn("oauth.local.client_id", body)

    def test_local_files_card_says_folder_and_uses_its_own_path(self):
        _, _, body = self.get("/ui/connections")
        self.assertIn('data-connector="local.files"', body)
        self.assertIn("dt config set connector.local.files.path", body)
        self.assertIn("Connect local folder", body)

    def test_local_maildir_card_says_folder_and_uses_its_own_path(self):
        _, _, body = self.get("/ui/connections")
        self.assertIn('data-connector="local.maildir"', body)
        self.assertIn("dt config set connector.local.maildir.path", body)
        self.assertIn("Connect local folder", body)

    def test_local_weather_card_uses_its_own_path(self):
        _, _, body = self.get("/ui/connections")
        self.assertIn('data-connector="local.weather"', body)
        self.assertIn("dt config set connector.local.weather.path", body)
        self.assertIn("cached forecast JSON file", body)
    def test_local_git_card_says_folder_and_uses_its_own_path(self):
        _, _, body = self.get("/ui/connections")
        self.assertIn('data-connector="local.git"', body)
        self.assertIn("dt config set connector.local.git.path", body)
        self.assertIn("Connect local folder", body)

    def test_local_connector_connects_from_the_page(self):
        feed = self.home / "feed.xml"
        feed.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<rss version="2.0"><channel><title>t</title>'
            "<item><title>entry</title></item></channel></rss>",
            encoding="utf-8",
        )
        set_setting(self.conn, "connector.local.rss.path", str(feed))
        csrf = self.csrf("/ui/connections")
        status, headers, _ = self.post(
            "/ui/connectors/local.rss", {"csrf": csrf, "action": "connect"}
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/connections")
        self.assertEqual(self.connector("local.rss")["status"], "connected")

    def test_local_connector_connect_reports_a_missing_path(self):
        csrf = self.csrf("/ui/connections")
        status, _, body = self.post(
            "/ui/connectors/local.rss", {"csrf": csrf, "action": "connect"}
        )
        self.assertEqual(status, 400)
        self.assertIn("connector.local.rss.path", body)

    def test_authorize_redirects_to_the_provider(self):
        csrf = self.csrf("/ui/connections")
        seen = {}

        def fake(worker, home, connector_id, open_browser=False, on_url=None, **kw):
            seen["connector"] = connector_id
            seen["open_browser"] = open_browser
            on_url("https://accounts.example.test/consent?state=abc")

        with mock.patch("daythread.server.oauth.authorize", side_effect=fake):
            status, headers, _ = self.post(
                "/ui/connectors/google.calendar",
                {"csrf": csrf, "action": "authorize"},
            )
        self.assertEqual(status, 303)
        self.assertEqual(
            headers.get("Location"),
            "https://accounts.example.test/consent?state=abc",
        )
        self.assertEqual(seen, {"connector": "google.calendar", "open_browser": False})

    def test_authorize_rejects_non_oauth_and_unconfigured_providers(self):
        csrf = self.csrf("/ui/connections")
        self.assertEqual(
            self.post(
                "/ui/connectors/mock.gcal",
                {"csrf": csrf, "action": "authorize"},
            )[0],
            400,
        )
        status, _, body = self.post(
            "/ui/connectors/google.calendar",
            {"csrf": csrf, "action": "authorize"},
        )
        self.assertEqual(status, 400)
        self.assertIn("oauth.google.client_id", body)


class ConnectionsSyncTest(WorkspaceTest):
    def test_change_counts_survive_sync_redirect(self):
        csrf = self.csrf("/ui/connections")
        self.post("/ui/connectors/mock.gcal", {"csrf": csrf, "action": "connect"})
        with mock.patch.object(connectors, "sync", return_value={"items": 3, "updated": 2, "removed": 1}):
            _, headers, _ = self.post("/ui/connectors/mock.gcal", {"csrf": csrf, "action": "sync"})
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        _, _, page = self.get("/ui/connections", {"Cookie": cookie})
        self.assertIn("2 updated, 1 removed", page)

    def test_sync_flash_is_one_shot_and_reports_counts(self):
        csrf = self.csrf("/ui/connections")
        self.post("/ui/connectors/mock.gcal", {"csrf": csrf, "action": "connect"})
        status, headers, _ = self.post(
            "/ui/connectors/mock.gcal", {"csrf": csrf, "action": "sync"}
        )
        self.assertEqual(status, 303)
        cookie = headers.get("Set-Cookie") or ""
        self.assertTrue(
            cookie.startswith("dt_ui_connector=sync:mock.gcal:"), cookie
        )
        value = cookie.split(";", 1)[0]
        status, page_headers, page = self.get(
            "/ui/connections", {"Cookie": value}
        )
        self.assertEqual(status, 200)
        self.assertIn("data-sync-notice", page)
        self.assertIn("Synced", page)
        self.assertIn("Mock Google Calendar", page)
        self.assertIn("<dt>Stored</dt>", page)
        self.assertIn("Last 2 synced items", page)
        self.assertIn("Weekly sync", page)
        self.assertIn("Max-Age=0", page_headers.get("Set-Cookie") or "")
        _, _, again = self.get("/ui/connections")
        self.assertNotIn("data-sync-notice", again)

    def test_a_window_cut_flash_names_the_bound_instead_of_a_next_sync(self):
        notes = self.home / "notes"
        notes.mkdir()
        for index in range(150):
            (notes / "n{:03d}.md".format(index)).write_text(
                "# note {}\n\nbody {}".format(index, index), encoding="utf-8"
            )
        set_setting(self.conn, "connector.local.files.path", str(notes))
        csrf = self.csrf("/ui/connections")
        self.post("/ui/connectors/local.files", {"csrf": csrf, "action": "connect"})
        status, headers, _ = self.post(
            "/ui/connectors/local.files", {"csrf": csrf, "action": "sync"}
        )
        self.assertEqual(status, 303)
        value = (headers.get("Set-Cookie") or "").split(";", 1)[0]
        status, _, page = self.get("/ui/connections", {"Cookie": value})
        self.assertEqual(status, 200)
        self.assertIn("data-sync-notice", page)
        self.assertIn("connector.max_items", page)
        self.assertNotIn("next sync", page)
        self.assertNotIn("drain", page)

    def test_disconnect_clears_the_connection(self):
        csrf = self.csrf("/ui/connections")
        self.post("/ui/connectors/mock.gcal", {"csrf": csrf, "action": "connect"})
        status, headers, _ = self.post(
            "/ui/connectors/mock.gcal",
            {"csrf": csrf, "action": "disconnect"},
        )
        self.assertEqual(status, 303)
        self.assertTrue(
            (headers.get("Set-Cookie") or "").startswith(
                "dt_ui_connector=off:mock.gcal"
            )
        )
        self.assertEqual(self.connector("mock.gcal")["status"], "disconnected")
        _, _, body = self.get("/ui/connections")
        self.assertIn('data-connector="mock.gcal"', body)
        self.assertIn("Connect demo", body)
        self.assertIn("disconnected", body)


class TrustPageTest(WorkspaceTest):
    def test_freeze_safe_mode_and_backup(self):
        _, _, body = self.get("/ui/trust")
        self.assertIn("data-trust", body)
        self.assertIn("data-backups", body)
        csrf = self.csrf("/ui/trust")

        status, _, _ = self.post(
            "/ui/trust",
            {"csrf": csrf, "action": "freeze", "scope": "external", "reason": "testing"},
        )
        self.assertEqual(status, 303)
        state = controls.status(self.conn)
        self.assertEqual([item["scope"] for item in state["freezes"]], ["external"])
        _, _, body = self.get("/ui/trust")
        self.assertIn("testing", body)

        self.assertEqual(
            self.post(
                "/ui/trust",
                {"csrf": csrf, "action": "unfreeze", "scope": "external"},
            )[0],
            303,
        )
        self.assertEqual(controls.status(self.conn)["freezes"], [])

        self.assertEqual(
            self.post("/ui/trust", {"csrf": csrf, "action": "safe_on"})[0], 303
        )
        self.assertTrue(controls.status(self.conn)["safe_mode"])
        self.assertEqual(
            self.post("/ui/trust", {"csrf": csrf, "action": "safe_off"})[0], 400
        )
        self.assertTrue(controls.status(self.conn)["safe_mode"])
        self.assertEqual(
            self.post(
                "/ui/trust",
                {"csrf": csrf, "action": "safe_off", "confirm": "1"},
            )[0],
            303,
        )
        self.assertFalse(controls.status(self.conn)["safe_mode"])

        self.assertEqual(
            self.post("/ui/trust", {"csrf": csrf, "action": "backup"})[0], 303
        )
        backups = list((self.home / "backups").glob("*.json"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(
            self.post("/ui/trust", {"csrf": csrf, "action": "explode"})[0], 400
        )
        self.assertEqual(
            self.post("/ui/trust", {"csrf": "bogus", "action": "safe_on"})[0], 403
        )


if __name__ == "__main__":
    unittest.main()

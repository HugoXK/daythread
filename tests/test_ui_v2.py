"""U1a-1: Today-first shell, command palette, keyboard approvals, CSP/CSRF."""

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
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import inbox, ledger, memory, runtime, scheduler, tasks, ui, webhook
from daythread.db import canonical, connect, init_db, set_setting
from daythread.server import ApiServer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UiV2Test(unittest.TestCase):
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

    def get(self, path):
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                return response.status, dict(response.headers), response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def post(self, path, fields):
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        data = urllib.parse.urlencode(fields).encode("utf-8")
        request = urllib.request.Request(url, data=data, method="POST")
        try:
            with self.opener.open(request, timeout=5) as response:
                return response.status, dict(response.headers), response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def pending(self, intent="send deck"):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent=intent,
        )
        self.conn.commit()
        return run

    def csrf(self):
        _, _, body = self.get("/ui/approvals")
        match = re.search(r'name="csrf" value="([^"]+)"', body)
        self.assertIsNotNone(match)
        return match.group(1)

    def state(self, run_id):
        row = self.conn.execute("SELECT state FROM runs WHERE id = ?", (run_id,)).fetchone()
        return row["state"]

    def fact(self, subject_id, payload):
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object, confidence, "
            "provenance, created_by, updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                "fact-" + subject_id,
                "person",
                subject_id,
                "commitment",
                json.dumps(payload),
                0.9,
                "test",
                "test",
                now,
            ),
        )
        self.conn.commit()


class TodayHome(UiV2Test):
    def test_sections_and_health(self):
        self.fact("maya", "send the deck")
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, created_at, updated_at) VALUES(?,?,?,?,?)",
            ("t1", "review the deck", "open", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        )
        self.conn.commit()
        self.pending()
        status, _, body = self.get("/ui")
        self.assertEqual(status, 200)
        self.assertIn("Today", body)
        self.assertIn('data-brief', body)
        self.assertIn('data-action', body)
        self.assertIn('data-approval', body)
        self.assertIn("send the deck", body)
        self.assertIn('health: <span class="health">ok · 1 runs · 1 pending</span>', body)

    def test_proactivity_and_commitment_pages(self):
        status, _, report = self.get("/ui/proactivity")
        self.assertEqual(status, 200)
        self.assertIn("data-proactivity-report", report)
        self.assertIn("checksum", report)
        status, _, commitments = self.get("/ui/commitments")
        self.assertEqual(status, 200)
        self.assertIn("data-commitments", commitments)

    def test_empty_db_health_unknown(self):
        _, _, body = self.get("/ui")
        self.assertIn('health: <span class="health">unknown</span>', body)
        self.assertIn("Nothing scheduled.", body)

    def test_pending_approvals_section_links_to_approvals(self):
        self.pending(intent="send the deck")
        _, _, body = self.get("/ui")
        self.assertIn('href="/ui/approvals"', body)
        self.assertIn("send the deck", body)


class TodayHero(UiV2Test):
    def _task(self, task_id="t1", title="review the deck", status="open"):
        self.conn.execute(
            "INSERT INTO tasks(id, title, status, created_at, updated_at) VALUES(?,?,?,?,?)",
            (task_id, title, status, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        )
        self.conn.commit()

    def test_hero_counts_have_stable_anchors(self):
        self.fact("maya", "send the deck")
        self._task()
        self.pending()
        _, _, body = self.get("/ui")
        self.assertEqual(body.count('class="hero-stat"'), 4)
        self.assertIn(
            '<a class="hero-stat" href="#schedule"><strong>0</strong>'
            "<span>events</span></a>",
            body,
        )
        self.assertIn(
            '<a class="hero-stat" href="#queue"><strong>1</strong>'
            "<span>needs you</span></a>",
            body,
        )
        self.assertIn(
            '<a class="hero-stat" href="#tasks"><strong>1</strong>'
            "<span>open task</span></a>",
            body,
        )
        self.assertIn(
            '<a class="hero-stat" href="/ui/runs"><strong>1</strong>'
            "<span>recent run</span></a>",
            body,
        )

    def test_empty_states_name_the_missing_source(self):
        _, _, body = self.get("/ui")
        self.assertIn("Nothing learned yet.", body)
        self.assertIn("No runs yet.", body)
        self.assertIn("No connected sources yet.", body)
        self.assertNotIn("No sources yet.", body)

    def test_agenda_uses_the_local_day_and_links_to_the_row(self):
        now = datetime.now().astimezone()
        for index, delta in enumerate((0, 1)):
            start = (now + timedelta(days=delta)).replace(hour=0, minute=10)
            self.conn.execute(
                "INSERT INTO calendar_events(id, title, start, created_at) VALUES(?,?,?,?)",
                (str(index), "Event " + str(index), start.isoformat(), now.isoformat()),
            )
        self.conn.commit()
        page = ui.today_page(self.conn, "csrf", "nonce")
        self.assertIn('href="#event-0"', page)
        self.assertIn('id="event-0"', page)
        self.assertIn("Event 0", page)
        agenda = page.split('<ul class="agenda">', 1)[1].split("</ul>", 1)[0]
        self.assertIn("Event 0", agenda)
        self.assertNotIn("Event 1", agenda)

    def test_inline_capture_and_due_today_summary(self):
        self._task()
        self.conn.execute("UPDATE tasks SET due = ?", (datetime.now().date().isoformat(),))
        self.conn.commit()
        page = ui.today_page(self.conn, "csrf", "nonce")
        self.assertIn("1 task due today", page)
        self.assertNotIn("1 overdue task", page)
        form = page.split('id="capture"', 1)[1].split("</form>", 1)[0]
        self.assertIn('name="next" value="/ui"', form)
        self.assertIn('name="csrf" value="csrf"', form)

    def test_empty_day_has_a_direct_task_action(self):
        _, _, body = self.get("/ui")
        self.assertIn('data-action href="/ui/tasks#new-task"', body)
        self.assertNotIn("Plan the week", body)
        self.assertIn('id="find-day" aria-haspopup="dialog"', body)
        self.assertIn('aria-controls="palette-results"', body)

    def test_agent_title_carries_the_full_intent(self):
        intent = "send the quarterly deck to every regional lead"
        run = self.pending(intent=intent)
        _, _, body = self.get("/ui")
        self.assertIn(
            'class="agent-title" href="/ui/runs/{}" title="{}"'.format(
                run["id"], intent
            ),
            body,
        )


class Palette(UiV2Test):
    def test_fuzzy_match_runs_facts_connectors(self):
        items = ui.palette_items(
            runs=[{"id": "r1", "tool": "message.send", "state": "pending_approval"}],
            facts=[
                {
                    "id": "f1",
                    "subject_id": "maya",
                    "predicate": "commitment",
                    "object": "send the deck",
                }
            ],
            connectors=[{"id": "gmail", "name": "Gmail", "status": "available"}],
        )
        self.assertEqual(ui.fuzzy_match("gmail", items)[0]["kind"], "connector")
        self.assertEqual(ui.fuzzy_match("commitment", items)[0]["kind"], "fact")
        self.assertEqual(ui.fuzzy_match("message.send", items)[0]["kind"], "run")
        self.assertEqual(ui.fuzzy_match("msgsnd", items)[0]["kind"], "run")
        self.assertEqual(ui.fuzzy_match("zzzz", items), [])

    def test_theme_toggle_offers_light_and_dark(self):
        _, _, body = self.get("/ui")
        self.assertIn('class="theme-switch" role="group" aria-label="Theme"', body)
        for option in ("auto", "light", "dark"):
            self.assertIn('data-theme-option="{}"'.format(option), body)
        self.assertIn('aria-pressed="true"', body)
        self.assertIn("daythread-theme", body)
        self.assertIn("(prefers-color-scheme: dark)", body)
        self.assertNotIn("onclick=", body)
        # Both palettes ship in the same stylesheet; dark is a token swap.
        self.assertIn("html[data-theme=dark]", ui._CSS)
        self.assertIn("--bg:#f6f7f3", ui._CSS)
        self.assertIn("--bg:#101c1e", ui._CSS)
        self.assertIn("--on-accent:", ui._CSS)

    def test_page_embeds_palette_data_and_cmdk(self):
        self.fact("maya", "send the deck")
        _, _, body = self.get("/ui")
        self.assertIn('id="palette"', body)
        self.assertIn("metaKey", body)
        self.assertIn("'k'", body)
        self.assertIn('"kind": "fact"', body)
        self.assertIn('"kind": "connector"', body)


class KeyboardApproval(UiV2Test):
    def test_jk_ar_and_diff_preview_no_mouse(self):
        run = self.pending()
        status, _, body = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertIn('data-run="{}"'.format(run["id"]), body)
        for key in ("'j'", "'k'", "'a'", "'r'"):
            self.assertIn("key === " + key, body)
        self.assertIn('data-diff', body)
        # #374 decided the recipient stays visible: an approver must know
        # where the message goes, and email/phone are visible PII by design.
        self.assertIn("+ message.send body=hi, subject=Deck, to=maya@example.com", body)
        self.assertIn('<form method="post" action="/ui/approvals/{}"'.format(run["id"]), body)
        source = Path(ui.__file__).read_text(encoding="utf-8")
        for marker in ("onclick=", "onmousedown=", "onmouseover=", ".click("):
            self.assertEqual(source.count(marker), 0)

    def test_approve_by_post_changes_state(self):
        run = self.pending()
        status, headers, _ = self.post(
            "/ui/approvals/{}".format(run["id"]),
            {"csrf": self.csrf(), "decision": "approve"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/ui/approvals")
        self.assertEqual(self.state(run["id"]), "completed")

    def test_reject_by_post_changes_state(self):
        run = self.pending()
        status, _, _ = self.post(
            "/ui/approvals/{}".format(run["id"]),
            {"csrf": self.csrf(), "decision": "reject"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(self.state(run["id"]), "rejected")

    def test_get_on_approval_endpoint_is_405(self):
        run = self.pending()
        status, headers, _ = self.get("/ui/approvals/{}".format(run["id"]))
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "POST")


class Security(UiV2Test):
    def test_csp_nonce_and_no_unsafe_inline(self):
        _, headers, body = self.get("/ui")
        policy = headers.get("Content-Security-Policy", "")
        match = re.search(r"'nonce-([A-Za-z0-9_-]+)'", policy)
        self.assertIsNotNone(match)
        self.assertIn('nonce="{}"'.format(match.group(1)), body)
        self.assertNotIn("unsafe-inline", policy)
        self.assertIn("frame-ancestors 'none'", policy)

    def test_csrf_required_on_approve(self):
        run = self.pending()
        status, _, _ = self.post(
            "/ui/approvals/{}".format(run["id"]), {"decision": "approve"}
        )
        self.assertEqual(status, 403)
        status, _, _ = self.post(
            "/ui/approvals/{}".format(run["id"]), {"csrf": "bogus", "decision": "approve"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.state(run["id"]), "pending_approval")

    def test_token_never_embedded_and_nonce_per_response(self):
        _, headers_a, body_a = self.get("/ui")
        _, headers_b, body_b = self.get("/ui")
        _, _, approvals = self.get("/ui/approvals")
        self.assertNotEqual(self.server.token, "")
        self.assertNotIn(self.server.token, body_a)
        self.assertNotIn(self.server.token, body_b)
        self.assertNotIn(self.server.token, approvals)
        nonce_a = re.search(r"'nonce-([A-Za-z0-9_-]+)'", headers_a.get("Content-Security-Policy", ""))
        nonce_b = re.search(r"'nonce-([A-Za-z0-9_-]+)'", headers_b.get("Content-Security-Policy", ""))
        self.assertIsNotNone(nonce_a)
        self.assertIsNotNone(nonce_b)
        self.assertNotEqual(nonce_a.group(1), nonce_b.group(1))

    def test_ui_disabled_closes_pages_and_writes(self):
        run = self.pending()
        csrf = self.csrf()
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.get("/ui")[0], 404)
        self.assertEqual(self.get("/ui/approvals")[0], 404)
        status, _, _ = self.post(
            "/ui/approvals/{}".format(run["id"]), {"csrf": csrf, "decision": "approve"}
        )
        self.assertEqual(status, 404)
        self.assertEqual(self.state(run["id"]), "pending_approval")

    def test_xss_corpus_escaped(self):
        for index, payload in enumerate(ui.XSS_PAYLOADS):
            runtime.propose(
                self.conn,
                self.home,
                "message.send",
                {"to": "a@example.com", "body": payload},
                intent=payload,
            )
        self.conn.commit()
        _, _, today = self.get("/ui")
        _, _, approvals = self.get("/ui/approvals")
        # JSON payload + app script + the theme boot script.
        self.assertEqual(today.count("<script"), 3)
        self.assertEqual(approvals.count("<script"), 3)
        self.fact("xss", "<script>alert(1)</script>")
        _, _, today = self.get("/ui")
        self.assertIn("\\u003c", today)
        self.assertNotIn("onclick=", today)
        self.assertNotIn("onclick=", approvals)
        for payload in ui.XSS_PAYLOADS:
            escaped = html.escape(payload, quote=True)
            self.assertIn(escaped, approvals)
            if "<" in payload:
                self.assertNotIn(payload, approvals)
                self.assertNotIn(payload, today)


class ApprovalRedaction(UiV2Test):
    """#358 F3: the approvals page renders the plan, so it is redacted."""

    def test_approvals_page_redacts_a_secret_in_the_body(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "nobody@unknown.example",
                "subject": "Deck",
                "body": "token {}".format(secret),
            },
        )
        self.conn.commit()
        status, _, body = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertIn('data-run="{}"'.format(run["id"]), body)
        self.assertNotIn(secret, body)
        self.assertIn("[REDACTED:aws_access_key]", body)
        # The recipient stays visible: the approver must know where it goes.
        self.assertIn("to=nobody@unknown.example", body)
        # #375: the page also says which rule hid a value, so the approver
        # knows the preview was masked without seeing the match text.
        self.assertIn("data-dlp-findings", body)
        self.assertIn("aws_access_key", body)

    def test_approvals_page_redacts_a_secret_in_a_mapping_key(self):
        # Reviewer 1 at 869eba5d: the page shares `display_run`, and only the
        # values were redacted, so a crafted key rendered beside the finding.
        secret = "AKIAIOSFODNN7EXAMPLE"
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "nobody@unknown.example",
                "subject": "Deck",
                "body": {secret: "v"},
            },
        )
        self.conn.commit()
        status, _, body = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertIn('data-run="{}"'.format(run["id"]), body)
        self.assertNotIn(secret, body)
        self.assertIn("[REDACTED:aws_access_key]", body)
        self.assertIn("data-dlp-findings", body)
        self.assertIn("aws_access_key", body)

    def test_approvals_page_fails_closed_when_a_mapping_key_cannot_be_scanned(self):
        # Reviewer 1 at 830d87a7, measured on this page: `data-diff` printed an
        # unscannable key verbatim right beside `data-dlp-findings`. The page
        # shares `display_run`, so the key branch must fail closed here too.
        secret = "AKIAIOSFODNN7EXAMPLE"
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "nobody@unknown.example",
                "subject": "Deck",
                "body": {secret: "v"},
            },
        )
        self.conn.commit()
        real_scan = runtime.dlp.scan

        def flaky(text):
            if text == secret:
                raise RuntimeError("boom")
            return real_scan(text)

        with mock.patch("daythread.runtime.dlp.scan", side_effect=flaky):
            status, _, body = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertIn('data-run="{}"'.format(run["id"]), body)
        self.assertNotIn(secret, body)
        self.assertIn("[REDACTED]", body)
        # The page still names the rule that fired, and says the preview is
        # incomplete rather than presenting it as a clean view.
        self.assertIn("data-dlp-findings", body)
        self.assertIn("aws_access_key", body)
        self.assertIn("preview redacted after a redactor error", body)

    def test_approvals_page_redacts_a_key_named_secret_in_the_intent(self):
        # Reviewer 1 at 280591f: the page took runs from `runtime.get_run`
        # and rendered the stored auto intent, which only had DLP applied.
        credential = "hunter2-not-a-pattern"
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "nobody@unknown.example",
                "subject": "Deck",
                "password": credential,
            },
        )
        self.conn.commit()
        status, _, body = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertIn('data-run="{}"'.format(run["id"]), body)
        self.assertNotIn(credential, body)
        self.assertIn("password=[redacted]", body)


class ApprovalPreviewMarkers(UiV2Test):
    """#375: the DLP marker appears only when a value was actually hidden."""

    SECRET = "AKIAIOSFODNN7EXAMPLE"

    def test_a_clean_preview_carries_no_dlp_marker(self):
        runtime.propose_plan(
            self.conn,
            self.home,
            [
                {
                    "id": "s1",
                    "tool": "note.write",
                    "args": {"path": "note.md", "content": "hello"},
                }
            ],
            force_approval=True,
        )
        self.conn.commit()
        status, _, body = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertIn("+ note.write content=hello, path=note.md", body)
        self.assertNotIn("[REDACTED:", body)
        self.assertNotIn("data-dlp-findings", body)

    def test_a_redactor_failure_still_hides_the_secret(self):
        runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "nobody@unknown.example",
                "subject": "Deck",
                "body": "token {}".format(self.SECRET),
            },
        )
        self.conn.commit()
        with mock.patch(
            "daythread.runtime.dlp.scan", side_effect=RuntimeError("boom")
        ):
            status, _, body = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertNotIn(self.SECRET, body)
        self.assertIn("data-dlp-findings", body)
        self.assertIn("preview redacted after a redactor error", body)


class RunsLedger(UiV2Test):
    def completed_note(self, content="three directions"):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "launch.md", "content": content},
            intent="capture",
        )
        self.conn.commit()
        return run

    def anchor_run(self, run, key="device"):
        """Recreate the checkpoint under a device key and export an anchor."""
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (run["id"],)
        )
        self.conn.commit()
        ledger.checkpoint_run(self.conn, run["id"], key=key, final=True)
        self.conn.commit()
        ledger.write_anchor(
            ledger.anchor_path(self.home),
            self.conn,
            key=key,
            run_ids=[run["id"]],
        )

    def rehash_forgery(self, run):
        """Rewrite seq 0 and rehash the whole chain so it is self-consistent."""
        steps = ledger.get_steps(self.conn, run["id"])
        prev = ""
        for step in steps:
            payload = step["payload"]
            if int(step["seq"]) == 0:
                payload = {"pwned": True}
            step["payload"] = payload
            step["prev_hash"] = prev
            digest = ledger.recomputed_hash(step)
            self.conn.execute(
                "UPDATE run_steps SET payload = ?, prev_hash = ?, hash = ? "
                "WHERE run_id = ? AND seq = ?",
                (canonical(payload), prev, digest, run["id"], step["seq"]),
            )
            prev = digest
        self.conn.commit()

    def test_runs_list_links_to_detail_and_filters_by_state(self):
        completed = self.completed_note()
        pending = self.pending(intent="send the deck")
        status, _, body = self.get("/ui/runs")
        self.assertEqual(status, 200)
        self.assertIn('href="/ui/runs"', body)
        self.assertIn('data-runs', body)
        self.assertIn('data-run-row="{}"'.format(completed["id"]), body)
        self.assertIn('href="/ui/runs/{}"'.format(completed["id"]), body)
        self.assertIn("pending_approval", body)
        self.assertIn("data-run-window", body)
        self.assertIn("Showing 2 of 2 runs", body)
        self.assertIn("runs_page", ui.__all__)
        self.assertIn("run_detail_page", ui.__all__)
        status, _, filtered = self.get("/ui/runs?state=pending_approval")
        self.assertEqual(status, 200)
        self.assertIn("Showing 1 of 1 pending_approval runs", filtered)
        self.assertIn('data-run-row="{}"'.format(pending["id"]), filtered)
        self.assertNotIn('data-run-row="{}"'.format(completed["id"]), filtered)

    def test_detail_recomputes_ledger_and_redacts_credentials(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {
                "path": "launch.md",
                "content": "three directions",
                "token": "s3cr3t-value",
            },
            intent="capture",
        )
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="unanchored"', body)
        self.assertIn("unanchored · no anchor", body)
        self.assertNotIn("verified · anchored", body)
        self.assertIn('data-step="0"', body)
        self.assertIn("prev_hash", body)
        self.assertNotIn("s3cr3t-value", body)
        self.assertIn("[redacted]", body)

    def test_signed_anchor_is_reported_as_verified(self):
        run = self.completed_note()
        self.anchor_run(run)
        with mock.patch.dict(os.environ, {ledger.LEDGER_KEY_ENV: "device"}):
            status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="verified"', body)
        self.assertIn("verified · anchored", body)
        self.assertIn("data-checkpoint", body)
        self.assertIn("data-proof-link", body)

    def test_anchor_without_a_key_is_unanchored_not_verified(self):
        run = self.completed_note()
        self.anchor_run(run)
        with mock.patch.dict(os.environ, {ledger.LEDGER_KEY_ENV: ""}):
            status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="unanchored"', body)
        self.assertIn("unanchored · no key", body)
        self.assertNotIn("verified · anchored", body)

    def test_a_tampered_anchor_file_is_tampered(self):
        run = self.completed_note()
        self.anchor_run(run)
        path = ledger.anchor_path(self.home)
        anchor = ledger.load_anchor(path)
        anchor["hmac"] = "hmac-sha256:" + "0" * 64
        path.write_text(json.dumps(anchor), encoding="utf-8")
        with mock.patch.dict(os.environ, {ledger.LEDGER_KEY_ENV: "device"}):
            status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="tampered"', body)
        self.assertIn("tampered · bad anchor", body)
        self.assertNotIn('data-ledger-status="verified"', body)

    def test_rehashing_a_forgery_cannot_look_verified(self):
        run = self.completed_note()
        self.anchor_run(run)
        self.rehash_forgery(run)
        with mock.patch.dict(os.environ, {ledger.LEDGER_KEY_ENV: "device"}):
            status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="tampered"', body)
        self.assertNotIn('data-ledger-status="verified"', body)
        self.assertNotIn("verified · anchored", body)
        self.assertIn("checkpoint does not match current steps", body)

    def test_rehashed_forgery_without_checkpoints_stays_unanchored(self):
        run = self.completed_note()
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (run["id"],)
        )
        self.conn.commit()
        self.rehash_forgery(run)
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="unanchored"', body)
        self.assertIn("unanchored · no anchor", body)
        self.assertNotIn('data-ledger-status="verified"', body)
        self.assertNotIn("verified · anchored", body)

    def test_anchor_mismatch_is_tampered(self):
        run = self.completed_note()
        self.anchor_run(run)
        path = ledger.anchor_path(self.home)
        anchor = ledger.load_anchor(path)
        for entry in anchor["checkpoints"]:
            entry["run_id"] = "f" * 32
        body = {
            "format": anchor.get("format"),
            "updated_at": anchor.get("updated_at"),
            "checkpoints": anchor.get("checkpoints"),
        }
        resolved = ledger.resolve_ledger_key("device")
        anchor["hmac"] = ledger._sign(resolved, canonical(body))
        path.write_text(json.dumps(anchor), encoding="utf-8")
        with mock.patch.dict(os.environ, {ledger.LEDGER_KEY_ENV: "device"}):
            status, _, page = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="tampered"', page)
        self.assertIn("tampered · anchor mismatch", page)
        self.assertNotIn('data-ledger-status="verified"', page)

    def test_detail_builder_without_a_home_does_not_crash(self):
        run = self.completed_note()
        document = ui.run_detail_page(self.conn, "test-nonce", run["id"])
        self.assertIn('data-ledger-status="unanchored"', document)
        self.assertIn("unanchored · no anchor", document)
        self.assertIn("data-checkpoint", document)

    def test_failed_run_shows_its_reason(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "../escape.md", "content": "nope"},
        )
        self.conn.commit()
        self.assertEqual(run["state"], "failed")
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn("data-run-error", body)
        self.assertIn(html.escape(run["error"]), body)

    def test_detail_redacts_a_dlp_pattern_and_names_the_rule(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {
                "to": "nobody@unknown.example",
                "subject": "Deck",
                "body": "token {}".format(secret),
            },
        )
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        self.assertIn("[REDACTED:aws_access_key]", body)
        self.assertIn("data-dlp-findings", body)

    def test_tampered_ledger_is_visible(self):
        run = self.completed_note()
        self.conn.execute(
            "UPDATE run_steps SET hash = ? WHERE run_id = ? AND seq = 0",
            ("0" * 64, run["id"]),
        )
        self.conn.commit()
        _, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertIn('data-ledger-status="tampered"', body)
        self.assertIn("data-first-bad", body)
        self.assertIn("ledger tampered", body)

    def test_tamper_with_an_unreadable_freeze_store_renders_not_500(self):
        run = self.completed_note()
        self.conn.execute(
            "UPDATE run_steps SET hash = ? WHERE run_id = ? AND seq = 0",
            ("0" * 64, run["id"]),
        )
        self.conn.execute("ALTER TABLE freezes RENAME TO freezes_gone")
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="tampered"', body)
        self.assertIn("auto-freeze state is unreadable", body)

    def test_unknown_run_and_read_only_route_fail_closed(self):
        self.assertEqual(self.get("/ui/runs/" + "0" * 32)[0], 404)
        self.assertEqual(self.get("/ui/runs/not-a-run")[0], 404)
        run = self.completed_note()
        status, headers, _ = self.post("/ui/runs", {})
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "GET")
        status, headers, _ = self.post("/ui/runs/{}".format(run["id"]), {})
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("Allow"), "GET")
        status, _, _ = self.post("/ui/runs/{}/undo".format(run["id"]), {})
        self.assertEqual(status, 404)
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.get("/ui/runs")[0], 404)
        self.assertEqual(self.get("/ui/runs/{}".format(run["id"]))[0], 404)


class SystemHealth(UiV2Test):
    def test_empty_db_is_unknown_and_fails_closed(self):
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertIn('data-system-health="unknown"', body)
        for marker in (
            "data-scheduler-panel",
            "data-webhook-panel",
            "data-breaker-panel",
            "data-connector-health-panel",
        ):
            self.assertIn(marker, body)
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.get("/ui/system")[0], 404)

    def test_a_scheduler_tick_turns_health_ok(self):
        scheduler.tick(
            self.conn,
            self.home,
            "morning",
            now=datetime(2026, 1, 2, 9, 0, tzinfo=timezone.utc),
        )
        _, _, body = self.get("/ui/system")
        self.assertIn('data-system-health="ok"', body)

    def test_a_failed_connector_flips_health_to_attention(self):
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT OR REPLACE INTO connectors"
            "(id, version, status, scopes, connected_at, last_sync, token_ref, error) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (
                "local.rss",
                "1.0.0",
                "connected",
                "[]",
                now,
                now,
                None,
                "feed <script>alert(1)</script> failed",
            ),
        )
        self.conn.commit()
        _, _, body = self.get("/ui/system")
        self.assertIn('data-system-health="attention"', body)
        self.assertIn("1 connector last sync failed", body)
        self.assertIn('data-connector-health="local.rss"', body)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)

    def test_expiring_subscription_is_counted(self):
        expires = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        webhook.create_subscription(
            self.conn, self.home, "ops", expires_at=expires
        )
        self.conn.commit()
        _, _, body = self.get("/ui/system")
        self.assertIn('data-webhook="ops"', body)
        self.assertIn("1 webhook subscription needs renewal", body)
        self.assertIn('data-system-health="attention"', body)

    def test_a_paused_subscription_is_not_a_renewal(self):
        expires = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        webhook.create_subscription(
            self.conn, self.home, "paused-ops", expires_at=expires
        )
        webhook.set_subscription_status(self.conn, "paused-ops", "paused")
        _, _, body = self.get("/ui/system")
        self.assertIn('data-webhook="paused-ops"', body)
        self.assertNotIn("needs renewal", body)
        self.assertNotIn("expire within", body)
        self.assertIn('data-system-health="ok"', body)

    def test_scheduler_badge_does_not_look_like_an_error_payload(self):
        # #124 reads every "error": "<word>" literal under daythread/ as an
        # emitted error code. The scheduler badge maps status values to tones,
        # so it must not build that mapping from a code-shaped literal.
        source = Path(ui.__file__).read_text(encoding="utf-8")
        self.assertNotRegex(source, r'"error":\s*"[a-z0-9_]+"')

    def test_an_open_breaker_is_listed(self):
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT INTO circuit_breakers"
            "(key, state, failures, opened_at, next_probe_at, updated_at) "
            "VALUES(?,?,?,?,?,?)",
            ("message.send", "open", 3, now, now, now),
        )
        self.conn.commit()
        _, _, body = self.get("/ui/system")
        self.assertIn('data-breaker="message.send"', body)
        self.assertIn("3 failures", body)
        self.assertIn('data-system-health="attention"', body)


class SyncStatus(UiV2Test):
    def _snapshot(self):
        tables = ["settings", "meta"]
        tables.extend(
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name LIKE 'sync_%' ORDER BY name"
            )
        )
        return {
            table: [tuple(row) for row in self.conn.execute("SELECT * FROM {}".format(table))]
            for table in tables
        }

    def test_panel_on_empty_db_is_in_sync(self):
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertIn("data-sync-status-panel", body)
        self.assertIn('data-sync-convergence="in-sync"', body)
        self.assertIn('data-sync-pending="0"', body)
        for table in ("entities", "facts", "tasks", "commitments", "blobs"):
            self.assertIn('data-sync-table="{}"'.format(table), body)
        self.assertIn("data-sync-local-device", body)
        self.assertIn("No peer device recorded yet.", body)
        self.assertIn('data-sync-applied="0"', body)
        self.assertIn('data-sync-conflicts="0"', body)
        self.assertIn('data-sync-erased="0"', body)
        self.assertIn('href="/ui/conflicts"', body)

    def test_panel_shows_tables_devices_and_counts(self):
        set_setting(self.conn, "device.id", "dev-local")
        self.conn.execute(
            "UPDATE sync_state SET last_version = 3 WHERE entity_table = 'facts'"
        )
        self.conn.execute(
            "UPDATE sync_state SET last_version = 2 WHERE entity_table = 'tasks'"
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO sync_cursors(peer_device, entity_table, last_version) "
            "VALUES('dev-local', 'facts', 1)"
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO sync_cursors(peer_device, entity_table, last_version) "
            "VALUES('dev-local', 'tasks', 0)"
        )
        seen = "2026-01-02T03:04:05+00:00"
        self.conn.execute(
            "INSERT INTO sync_devices(device_id, last_seen, last_ack_version) "
            "VALUES('peer-a', ?, 2)",
            (seen,),
        )
        self.conn.execute(
            "INSERT INTO sync_devices(device_id, last_seen, last_ack_version) "
            "VALUES('peer-b', NULL, 0)"
        )
        self.conn.execute(
            "INSERT INTO sync_applied(op_id, device_id, applied_at) "
            "VALUES('op-1', 'peer-a', ?)",
            (seen,),
        )
        self.conn.execute(
            "INSERT INTO sync_conflicts(id, entity_table, entity_id, op_id, created_at) "
            "VALUES('conflict-1', 'facts', 'fact-1', 'op-2', ?)",
            (seen,),
        )
        self.conn.execute(
            "INSERT INTO sync_erased(entity_table, entity_id, erased_at, "
            "erase_version, tombstone_hash, reason) "
            "VALUES('facts', 'fact-2', ?, 4, 'hash', 'user')",
            (seen,),
        )
        self.conn.commit()

        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertIn('data-sync-convergence="pending"', body)
        self.assertIn('data-sync-pending="4"', body)
        facts_row = re.search(
            r'<li class="health-row" data-sync-table="facts">.*?</li>', body, re.S
        )
        self.assertIsNotNone(facts_row)
        self.assertIn("version 3", facts_row.group(0))
        self.assertIn("push cursor 1", facts_row.group(0))
        self.assertIn("2 pending", facts_row.group(0))
        tasks_row = re.search(
            r'<li class="health-row" data-sync-table="tasks">.*?</li>', body, re.S
        )
        self.assertIsNotNone(tasks_row)
        self.assertIn("version 2", tasks_row.group(0))
        self.assertIn("push cursor 0", tasks_row.group(0))
        self.assertIn("2 pending", tasks_row.group(0))
        self.assertIn('data-sync-device="peer-a"', body)
        self.assertIn("last seen {}".format(ui._health_time(seen)), body)
        self.assertIn("ack v2", body)
        self.assertIn('data-sync-device="peer-b"', body)
        self.assertIn("ack v0", body)
        self.assertIn('data-sync-applied="1"', body)
        self.assertIn('data-sync-conflicts="1"', body)
        self.assertIn('data-sync-erased="1"', body)

    def test_get_is_read_only_and_never_creates_device_id(self):
        before = self._snapshot()
        status, _, _ = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertEqual(before, self._snapshot())

        self.conn.execute("DELETE FROM settings WHERE key = 'device.id'")
        self.conn.commit()
        before = self._snapshot()
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertIn('data-sync-convergence="not-registered"', body)
        self.assertIn("not registered yet", body)
        self.assertNotIn("data-sync-local-device", body)
        after = self._snapshot()
        self.assertEqual(before, after)
        self.assertIsNone(
            self.conn.execute(
                "SELECT value FROM settings WHERE key = 'device.id'"
            ).fetchone()
        )

    def test_device_ids_are_escaped(self):
        hostile = "<script>alert(1)</script>"
        self.conn.execute(
            "INSERT INTO sync_devices(device_id, last_seen, last_ack_version) "
            "VALUES(?, '2026-01-02T03:04:05+00:00', 1)",
            (hostile,),
        )
        self.conn.commit()
        status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertNotIn(hostile, body)
        self.assertIn(html.escape(hostile), body)
        self.assertNotIn(" style=", body)
        self.assertNotIn("<img", body)
        self.assertNotRegex(body, r'(?:src|href)="https?://')

    def test_unreadable_sync_state_degrades(self):
        with mock.patch(
            "daythread.ui._sync_status_section", side_effect=RuntimeError("boom")
        ):
            status, _, body = self.get("/ui/system")
        self.assertEqual(status, 200)
        self.assertIn("data-sync-status-panel", body)
        self.assertIn("Sync state is unreadable.", body)
        self.assertIn("data-connector-health-panel", body)
        self.assertIn("data-scheduler-panel", body)


class FactWhy(UiV2Test):
    def add_fact(self, **kwargs):
        fact = memory.add_fact(
            self.conn, "person", "maya", "timezone", "Asia/Shanghai", **kwargs
        )
        self.conn.commit()
        return fact

    def test_detail_lists_evidence_and_extraction(self):
        fact = self.add_fact()
        status, _, body = self.get("/ui/facts/{}".format(fact["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-fact-detail="{}"'.format(fact["id"]), body)
        self.assertIn("Asia/Shanghai", body)
        self.assertIn("data-evidence-panel", body)
        self.assertIn('data-evidence="{}"'.format(fact["primary_evidence_id"]), body)
        self.assertIn("relation asserted", body)
        self.assertIn("data-extraction-panel", body)
        self.assertIn(
            'data-event="{}"'.format(fact["provenance"][0]), body
        )
        self.assertIn('href="/ui/facts"', body)

    def test_memory_rows_link_to_their_why_page(self):
        fact = self.add_fact()
        status, _, body = self.get("/ui/facts")
        self.assertEqual(status, 200)
        self.assertIn(
            '<a class="memory-line" href="/ui/facts/{}"'.format(fact["id"]),
            body,
        )

    def test_evidence_snippet_is_escaped(self):
        fact = self.add_fact()
        payload = "<img src=x onerror=alert(1)>"
        self.conn.execute(
            "UPDATE evidence SET snippet = ? WHERE id = ?",
            (payload, fact["primary_evidence_id"]),
        )
        self.conn.commit()
        status, _, body = self.get("/ui/facts/{}".format(fact["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(payload, body)
        self.assertIn(html.escape(payload), body)

    def test_restricted_fact_hides_value_and_snippet(self):
        secret = "sk-live-SECRET"
        fact = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "api_key",
            secret,
            sensitivity="secret",
        )
        self.conn.commit()
        self.conn.execute(
            "UPDATE evidence SET snippet = ? WHERE id = ?",
            (secret, fact["primary_evidence_id"]),
        )
        self.conn.commit()
        status, _, body = self.get("/ui/facts/{}".format(fact["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(secret, body)
        self.assertIn("[restricted: sensitivity=secret]", body)
        self.assertIn('data-sensitivity="secret"', body)

    def test_unknown_or_malformed_fact_ids_are_404(self):
        self.assertEqual(self.get("/ui/facts/" + "0" * 32)[0], 404)
        self.assertEqual(self.get("/ui/facts/not-a-fact")[0], 404)
        self.assertEqual(self.get("/ui/facts/a/b")[0], 404)

    def test_detail_fails_closed_when_ui_is_disabled(self):
        fact = self.add_fact()
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.get("/ui/facts/{}".format(fact["id"]))[0], 404)
        self.assertEqual(self.get("/ui/facts")[0], 404)


class LocalDayTest(unittest.TestCase):
    """The local calendar day rules for due values and all-day agenda rows."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self._tz = os.environ.get("TZ")

    def tearDown(self):
        if self._tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = self._tz
        time.tzset()
        self.conn.close()
        self.tmp.cleanup()

    @staticmethod
    def set_tz(name):
        os.environ["TZ"] = name
        time.tzset()

    def test_near_midnight_utc_due_uses_the_local_day(self):
        self.set_tz("Asia/Shanghai")
        due = "2026-12-15T23:30:00+00:00"
        today = date(2026, 12, 15)
        self.assertEqual(tasks.due_date(due), date(2026, 12, 16))
        self.assertEqual(ui._task_when(due, today), "Dec 16")
        self.assertEqual(ui._task_bucket({"due": due}, today), "upcoming")
        self.assertEqual(inbox._due_day(due), date(2026, 12, 16))
        self.assertEqual(ui._task_when("2026-12-15", today), "Today")
        self.assertEqual(ui._task_bucket({"due": "2026-12-15"}, today), "today")
        tasks.create_task(self.conn, title="late", due=due)
        counts = tasks.summary(self.conn, today=today)
        self.assertEqual(counts["today"], 0)
        self.assertEqual(counts["upcoming"], 1)
        self.assertEqual(counts["overdue"], 0)

    def test_all_day_agenda_keeps_the_written_day_west_of_utc(self):
        self.set_tz("America/New_York")
        now = datetime.now().astimezone()
        today = now.date()
        tomorrow = today + timedelta(days=1)
        rows = [
            (
                "g",
                "GOOGLE-ALLDAY-TODAY",
                today.isoformat(),
                tomorrow.isoformat(),
            ),
            (
                "i",
                "ICS-ALLDAY-TODAY",
                today.isoformat() + "T00:00:00+00:00",
                tomorrow.isoformat() + "T00:00:00+00:00",
            ),
            (
                "t",
                "TOMORROW-DATE-ONLY",
                tomorrow.isoformat(),
                (tomorrow + timedelta(days=1)).isoformat(),
            ),
            (
                "m",
                "LOCAL-EARLY-TODAY",
                now.replace(hour=0, minute=10, second=0, microsecond=0)
                .astimezone(timezone.utc)
                .isoformat(),
                None,
            ),
            (
                "u",
                "TIMED-MIDNIGHT-UTC-TODAY-LOCAL",
                tomorrow.isoformat() + "T00:00:00+00:00",
                tomorrow.isoformat() + "T01:00:00+00:00",
            ),
        ]
        for identifier, title, start, end in rows:
            self.conn.execute(
                "INSERT INTO calendar_events(id, title, start, end, created_at)"
                " VALUES(?,?,?,?,?)",
                (identifier, title, start, end, now.isoformat()),
            )
        self.conn.commit()
        rows = {row["title"]: row for row in ui.today_view(self.conn)["agenda"]}
        self.assertIn("GOOGLE-ALLDAY-TODAY", rows)
        self.assertIn("ICS-ALLDAY-TODAY", rows)
        self.assertIn("LOCAL-EARLY-TODAY", rows)
        self.assertIn("TIMED-MIDNIGHT-UTC-TODAY-LOCAL", rows)
        self.assertNotIn("TOMORROW-DATE-ONLY", rows)
        self.assertEqual(rows["GOOGLE-ALLDAY-TODAY"]["when"], "All day")
        self.assertEqual(rows["ICS-ALLDAY-TODAY"]["when"], "All day")
        self.assertEqual(rows["TIMED-MIDNIGHT-UTC-TODAY-LOCAL"]["when"], "19:00")

    def test_today_page_renders_both_all_day_shapes(self):
        self.set_tz("America/New_York")
        now = datetime.now().astimezone()
        today = now.date()
        tomorrow = today + timedelta(days=1)
        rows = [
            (
                "g",
                "GOOGLE-ALLDAY-TODAY",
                today.isoformat(),
                tomorrow.isoformat(),
            ),
            (
                "i",
                "ICS-ALLDAY-TODAY",
                today.isoformat() + "T00:00:00+00:00",
                tomorrow.isoformat() + "T00:00:00+00:00",
            ),
        ]
        for identifier, title, start, end in rows:
            self.conn.execute(
                "INSERT INTO calendar_events(id, title, start, end, created_at)"
                " VALUES(?,?,?,?,?)",
                (identifier, title, start, end, now.isoformat()),
            )
        self.conn.commit()
        page = ui.today_page(self.conn, "csrf", "nonce")
        self.assertIn("GOOGLE-ALLDAY-TODAY", page)
        self.assertIn("ICS-ALLDAY-TODAY", page)
        self.assertNotIn('href="#event-0"', page)
        self.assertNotIn('href="#event-1"', page)
        self.assertIn("All-day events today", page)
        self.assertNotIn("No upcoming events", page)
        self.assertNotIn("Your schedule is clear for the rest of today.", page)


class ConnectorMarks(UiV2Test):
    TRIPLES = (
        ("local.weather", "weather", "Weather"),
        ("local.files", "files", "Files"),
        ("local.ics", "ics", "Calendar file"),
        ("local.maildir", "maildir", "Maildir"),
        ("local.git", "git", "Git"),
        ("local.rss", "rss", "RSS / Atom"),
    )

    def test_six_local_marks_are_wired_distinct_and_labelled(self):
        marks = {}
        for connector_id, provider, label in self.TRIPLES:
            self.assertEqual(ui._CONNECTOR_PROVIDER.get(connector_id), provider)
            self.assertEqual(ui._PROVIDER_LABEL.get(provider), label)
            self.assertIn("provider-{}".format(provider), ui._connector_mark(connector_id))
            mark = ui._CONNECTOR_MARKS.get(provider)
            self.assertIsInstance(mark, str)
            self.assertIn('aria-hidden="true"', mark)
            self.assertIn('focusable="false"', mark)
            self.assertNotIn("<img", mark)
            self.assertNotIn(" style=", mark)
            marks[provider] = mark
        self.assertEqual(len(set(marks.values())), 6)
        for mark in marks.values():
            self.assertNotEqual(mark, ui._CONNECTOR_MARKS["local"])
        status, _, body = self.get("/ui/connections")
        self.assertEqual(status, 200)
        for connector_id, provider, label in self.TRIPLES:
            card = re.search(
                r'data-connector="{id}".*?'
                r'class="provider-mark provider-{provider}".*?'
                r'<p class="connector-sub">\s*{label} · local\s*</p>'.format(
                    id=re.escape(connector_id),
                    provider=re.escape(provider),
                    label=re.escape(label),
                ),
                body,
                re.DOTALL,
            )
            self.assertIsNotNone(card, "missing card/mark/label for {}".format(connector_id))

    def test_unmapped_connector_keeps_local_fallback(self):
        self.assertEqual(ui._CONNECTOR_PROVIDER.get("local.unknown", "local"), "local")
        mark = ui._connector_mark("local.unknown")
        self.assertIn("provider-local", mark)
        self.assertIn(ui._CONNECTOR_MARKS["local"], mark)
        card = ui._connector_card(
            {
                "id": "local.unknown",
                "name": "Unknown",
                "auth": "local",
                "status": "available",
            },
            "csrf",
            self.conn,
            0,
            [],
        )
        self.assertIn('data-connector="local.unknown"', card)
        self.assertIn('class="provider-mark provider-local"', card)
        self.assertIn("Local · local", card)


if __name__ == "__main__":
    unittest.main()

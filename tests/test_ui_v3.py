"""A05.1 (#409): the run history, run timeline and ledger badge on /ui."""

import json
import os
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

from daythread import ledger, migrations, runtime
from daythread.db import connect, init_db, set_setting
from daythread.server import ApiServer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UiV3Test(unittest.TestCase):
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

    # -- helpers ---------------------------------------------------------
    def get(self, path, host=None, headers=None):
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        sent = dict(headers or {})
        if host:
            sent["Host"] = host
        request = urllib.request.Request(url, headers=sent)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return (
                    response.status,
                    dict(response.headers),
                    response.read().decode("utf-8"),
                )
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def completed(self, content="three directions"):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "launch.md", "content": content},
            intent="capture",
        )
        self.conn.commit()
        return run

    def checkpoint(self, run, key="device"):
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (run["id"],)
        )
        self.conn.commit()
        ledger.checkpoint_run(self.conn, run["id"], key=key, final=True)
        self.conn.commit()
        return ledger.list_checkpoints(self.conn, run["id"])[-1]

    def anchor(self, run_ids, key="device"):
        ledger.write_anchor(
            ledger.anchor_path(self.home), self.conn, key=key, run_ids=run_ids
        )

    def page(self, run_id, key="device"):
        with mock.patch.dict(os.environ, {ledger.LEDGER_KEY_ENV: key}):
            return self.get("/ui/runs/{}".format(run_id))

    # AC 1 -- timeline renders steps, failures, policy, taint
    def test_run_timeline_renders_status_policy_and_taint(self):
        secret = "s3cr3t-value"
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "launch.md", "content": "ok", "token": secret},
        )
        self.conn.commit()
        ledger.append_step(
            self.conn,
            run["id"],
            "step.failed",
            {
                "step_id": "s1",
                "tool": "note.write",
                "attempt": 2,
                "error": "boom",
                "error_type": "ToolError",
                "error_class": "non_retryable",
                "effective_taint": "untrusted",
            },
        )
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn("data-steps", body)
        self.assertIn("data-step-status>failed", body)
        self.assertIn("data-step-tool>note.write", body)
        self.assertIn("data-step-attempt>2", body)
        self.assertIn("data-step-taint>untrusted", body)
        self.assertIn("data-step-error-class>non_retryable", body)
        self.assertRegex(body, r"data-step-policy>[a-z_.]+")
        self.assertNotIn(secret, body)

    # AC 2 -- measured duration, or a dash; never an invented number
    def test_timeline_duration_uses_recorded_seconds_and_dash_otherwise(self):
        run = self.completed()
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertRegex(body, r"data-step-duration>\d+\.\d ms")
        self.assertNotIn("data-step-duration>0 ms", body)
        # A step with no measurement renders the dash, and no duration is
        # invented from started_at/ended_at (those are not on the row at all).
        self.assertIn("data-step-duration>—", body)

    # AC 3 -- badge reflects verify, per run, for every anchor_status
    def test_ledger_badge_statuses(self):
        def assert_badge(body, status, reason, href=False):
            self.assertIn('data-ledger-status="{}"'.format(status), body)
            self.assertIn(reason, body)
            self.assertIn('id="proof"', body)
            if href:
                self.assertIn('href="#proof"', body)
            self.assertNotIn("Traceback", body)

        # 1. anchored: chain ok, checkpoint and matching anchor.
        run = self.completed()
        checkpoint = self.checkpoint(run)
        self.anchor([run["id"]])
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(body, "verified", "verified · anchored")
        self.assertIn(str(checkpoint["id"]), body)
        self.assertIn(str(checkpoint["root_hash"]), body)
        self.assertIn("signature present", body)

        # 2. the same anchor, no key on this host.
        run = self.completed()
        self.checkpoint(run)
        self.anchor([run["id"]])
        code, _, body = self.page(run["id"], key="")
        self.assertEqual(code, 200)
        assert_badge(body, "unanchored", "no key on this host")

        # 3. no anchor file.
        run = self.completed()
        self.checkpoint(run)
        ledger.anchor_path(self.home).unlink()
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(body, "unanchored", "no anchor file")

        # 4. an anchor for another run: no entry for this checkpoint.
        other = self.completed()
        self.checkpoint(other)
        self.anchor([other["id"]])
        run = self.completed()
        self.checkpoint(run)
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(body, "unanchored", "no anchor entry for this checkpoint")

        # 5. no checkpoint rows: no checkpoint covers seq N.
        run = self.completed()
        ledger.anchor_path(self.home).unlink(missing_ok=True)
        # A completed run writes a trailing checkpoint unless its table is
        # absent, so drop the rows to model a ledger below v19's checkpointing.
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (run["id"],)
        )
        self.conn.commit()
        last_seq = self.conn.execute(
            "SELECT MAX(seq) FROM run_steps WHERE run_id = ?", (run["id"],)
        ).fetchone()[0]
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(
            body, "unanchored", "no checkpoint covers seq {}".format(last_seq)
        )

        # 6. anchor HMAC tampered.
        run = self.completed()
        self.checkpoint(run)
        self.anchor([run["id"]])
        path = ledger.anchor_path(self.home)
        anchor = ledger.load_anchor(path)
        anchor["hmac"] = "hmac-sha256:" + "0" * 64
        path.write_text(json.dumps(anchor), encoding="utf-8")
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(
            body, "tampered", "anchor file failed its integrity check", href=True
        )

        # 7. the entry for this checkpoint relabelled to another run id.
        run = self.completed()
        self.checkpoint(run)
        self.conn.execute(
            "UPDATE ledger_checkpoints SET run_id = ? WHERE run_id = ?",
            ("f" * 32, run["id"]),
        )
        self.conn.commit()
        self.anchor(["f" * 32])
        self.conn.execute(
            "UPDATE ledger_checkpoints SET run_id = ? WHERE run_id = ?",
            (run["id"], "f" * 32),
        )
        self.conn.commit()
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(body, "tampered", "anchor entry does not match", href=True)

        # 8. this run's seq moved outside the anchored window.
        run = self.completed()
        checkpoint = self.checkpoint(run)
        seq = int(checkpoint["end_seq"])
        self.conn.execute(
            "UPDATE ledger_checkpoints SET start_seq = ?, end_seq = ? WHERE id = ?",
            (seq + 10, seq + 20, checkpoint["id"]),
        )
        self.conn.commit()
        self.anchor([run["id"]])
        self.conn.execute(
            "UPDATE ledger_checkpoints SET start_seq = ?, end_seq = ? WHERE id = ?",
            (checkpoint["start_seq"], checkpoint["end_seq"], checkpoint["id"]),
        )
        self.conn.commit()
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(body, "tampered", "anchor entry does not match", href=True)
        self.assertIn(
            "window {}–{}, seq {}".format(seq + 10, seq + 20, seq), body
        )

        # 9. broken chain: a stored payload rewritten after checkpointing.
        run = self.completed()
        checkpoint = self.checkpoint(run)
        self.anchor([run["id"]])
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = 0",
            (json.dumps({"pwned": True}), run["id"]),
        )
        self.conn.commit()
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(body, "tampered", "ledger tampered", href=True)
        self.assertIn("data-first-bad", body)
        self.assertIn("seq 0", body)
        self.assertIn(str(checkpoint["id"]), body)

        # 10. anchor file that is not valid JSON.
        run = self.completed()
        self.checkpoint(run)
        ledger.anchor_path(self.home).write_text("{not json", encoding="utf-8")
        code, _, body = self.page(run["id"])
        self.assertEqual(code, 200)
        assert_badge(body, "tampered", "anchor file unreadable", href=False)
        self.assertIn("data-step=", body)


    # AC 4 -- redaction and lock placeholders; the XSS corpus stays inert
    def test_locked_and_redacted_payloads_render_placeholders(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {
                "path": "launch.md",
                "content": "<script>alert(1)</script>",
                "token": "s3cr3t-value",
            },
        )
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
        self.assertNotIn("s3cr3t-value", body)
        self.assertIn("[redacted]", body)

    # AC 5 -- empty and corrupt ledgers render a named page, never a traceback
    def test_empty_and_corrupt_ledger_render_named_problem_page(self):
        status, _, body = self.get("/ui/runs")
        self.assertEqual(status, 200)
        self.assertNotIn("Traceback", body)

        run = self.completed()
        self.conn.execute(
            "UPDATE run_steps SET payload = '{oops' WHERE run_id = ? AND seq = 0",
            (run["id"],),
        )
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 500)
        self.assertIn("code: ledger_corrupt", body)
        self.assertNotIn("data-ledger-status", body)
        self.assertNotIn('id="proof"', body)
        self.assertNotIn("Traceback", body)

        # A store read that raises sqlite3.Error is a named 500, not a traceback.
        missing = self.completed()
        self.conn.execute("ALTER TABLE run_steps RENAME TO run_steps_gone")
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(missing["id"]))
        self.assertEqual(status, 500)
        self.assertIn("code: internal_error", body)

        # A payload that parses but no longer hashes is AC 3's tampered row.
        self.conn.execute("ALTER TABLE run_steps_gone RENAME TO run_steps")
        self.conn.commit()
        run = self.completed()
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = 0",
            (json.dumps({"pwned": True}), run["id"]),
        )
        self.conn.commit()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn('data-ledger-status="tampered"', body)
        self.assertIn("data-steps", body)

    # AC 6 -- keyboard and skip link
    def test_keyboard_reaches_timeline_and_badge(self):
        run = self.completed()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        skip = body.index('<a class="skip" href="#main">')
        self.assertLess(skip, body.index("<nav>"))
        self.assertIn('data-step="0" tabindex="0"', body)
        self.assertIn('href="#proof"', body)
        self.assertNotIn("<script>alert", body)

    # AC 7 -- deep link
    def test_run_deep_link_opens_the_timeline(self):
        run = self.completed()
        status, _, body = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIn("<h1>Run ", body)
        self.assertIn(run["id"], body)
        status, _, body = self.get("/ui/runs/" + "0" * 32)
        self.assertEqual(status, 404)
        self.assertIn("code: not_found", body)
        self.assertNotIn("data-ledger-status", body)

    # AC 8 -- the list page does not verify in bulk
    def test_runs_list_does_not_verify_each_row(self):
        for _ in range(3):
            self.completed()
        with mock.patch(
            "daythread.ledger.verify_run_detailed",
            wraps=ledger.verify_run_detailed,
        ) as counted:
            status, _, _ = self.get("/ui/runs")
            self.assertEqual(status, 200)
            self.assertEqual(counted.call_count, 0)
            run = runtime.list_runs(self.conn, limit=1)[0]
            status, _, _ = self.get("/ui/runs/{}".format(run["id"]))
            self.assertEqual(status, 200)
            self.assertEqual(counted.call_count, 1)

    # AC 9 -- admission is the /ui shell's, not the API bearer
    def test_runs_pages_use_ui_admission_not_bearer(self):
        run = self.completed()
        status, _, _ = self.get("/ui/runs")
        self.assertEqual(status, 200)
        status, _, _ = self.get("/ui/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        # An unlisted Host is refused before any page is rendered.
        status, _, body = self.get("/ui/runs", host="evil.example")
        self.assertIn("invalid_host", body)
        self.assertNotIn("data-runs", body)
        set_setting(self.conn, "api.ui_enabled", "0")
        self.conn.commit()
        self.assertEqual(self.get("/ui/runs")[0], 404)
        self.assertEqual(self.get("/ui/runs/{}".format(run["id"]))[0], 404)

    # AC 11/12 -- no schema change, no write path, docs name the routes
    def test_no_schema_change_and_docs_name_the_routes(self):
        self.assertEqual(migrations.LATEST_VERSION, 44)
        run = self.completed()
        for path in ("/ui/runs", "/ui/runs/{}".format(run["id"])):
            request = urllib.request.Request(
                "http://127.0.0.1:{}{}".format(self.server.port, path),
                data=urllib.parse.urlencode({}).encode(),
                method="POST",
            )
            try:
                urllib.request.urlopen(request, timeout=5)
                self.fail("POST {} was accepted".format(path))
            except urllib.error.HTTPError as exc:
                self.assertEqual(exc.code, 405)
                self.assertEqual(exc.headers.get("Allow"), "GET")
        docs = (Path(__file__).resolve().parent.parent / "docs" / "API.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("`/ui/runs`", docs)
        self.assertIn("`/ui/runs/{id}`", docs)



if __name__ == "__main__":
    unittest.main()

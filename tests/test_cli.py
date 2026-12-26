import io
import json
import os
import shlex
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import crypto
from daythread.cli import main


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_init_add_list_and_brief(self):
        code, out, _ = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, 0)
        self.assertIn("initialized", out)

        code, out, _ = run_cli(
            [
                "--home",
                self.home,
                "fact",
                "add",
                "--type",
                "person",
                "--subject",
                "maya",
                "--predicate",
                "role",
                "--value",
                "co-founder",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("remembered", out)

        code, out, _ = run_cli(["--home", self.home, "fact", "list"])
        self.assertEqual(code, 0)
        self.assertIn("maya", out)

        code, out, _ = run_cli(["--home", self.home, "--json", "brief"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["kind"], "morning")

    def test_brief_v2_flags_and_weekly_report(self):
        code, out, err = run_cli(
            ["--home", self.home, "--json", "brief", "--kind", "evening", "--length", "short"]
        )
        self.assertEqual(code, 0, err)
        brief = json.loads(out)
        self.assertEqual(brief["kind"], "evening")
        self.assertEqual(brief["length"], "short")
        self.assertIn("sections", brief)

        code, out, err = run_cli(
            ["--home", self.home, "proactive", "report", "--week", "current", "--format", "json"]
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertRegex(report["checksum"], r"^[0-9a-f]{64}$")
        self.assertIn("delivered_by_kind", report["counts"])

    def test_commitment_cli_requires_confirmation(self):
        from datetime import datetime, timedelta, timezone

        due = (datetime.now(timezone.utc) + timedelta(days=10)).date().isoformat()
        code, out, err = run_cli(
            [
                "--home",
                self.home,
                "--json",
                "commitment",
                "create",
                "Send the deck",
                "--due",
                due,
            ]
        )
        self.assertEqual(code, 0, err)
        created = json.loads(out)
        self.assertEqual(created["status"], "proposed")

        code, out, err = run_cli(
            ["--home", self.home, "--json", "commitment", "confirm", created["id"]]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "active")

        code, out, err = run_cli(
            [
                "--home",
                self.home,
                "--json",
                "commitment",
                "done",
                created["id"],
                "--evidence",
                "event-1",
                "--source",
                "user",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "done")
        self.assertEqual(json.loads(out)["completed_source"], "user")

    def test_act_approve_ledger_and_export(self):
        code, out, _ = run_cli(
            [
                "--home",
                self.home,
                "act",
                "note.write",
                "--arg",
                "path=launch.md",
                "--arg",
                "content=hello",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("completed", out)

        code, out, _ = run_cli(
            [
                "--home",
                self.home,
                "--json",
                "act",
                "message.send",
                "--arg",
                "to=maya@example.com",
                "--arg",
                "subject=Deck",
            ]
        )
        self.assertEqual(code, 0)
        run = json.loads(out)
        self.assertEqual(run["state"], "pending_approval")
        run_id = run["id"]

        code, out, _ = run_cli(["--home", self.home, "approve", run_id])
        self.assertEqual(code, 0)
        self.assertIn("completed", out)

        code, out, _ = run_cli(["--home", self.home, "ledger", run_id, "--verify"])
        self.assertEqual(code, 0)
        self.assertIn("ledger OK", out)

        code, out, _ = run_cli(
            ["--home", self.home, "--json", "export", "--format", "json"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data["facts"]), 0)
        self.assertEqual(len(data["tasks"]), 0)
        self.assertEqual(len(data["runs"]), 2)

    def test_ledger_verify_exits_non_zero_on_tampered_chain(self):
        code, out, _ = run_cli(
            [
                "--home",
                self.home,
                "act",
                "note.write",
                "--arg",
                "path=launch.md",
                "--arg",
                "content=hello",
            ]
        )
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", self.home, "--json", "runs", "--limit", "1"])
        run_id = json.loads(out)[0]["id"]

        # normal chain: text and --json paths both stay rc=0
        code, out, _ = run_cli(["--home", self.home, "ledger", run_id, "--verify"])
        self.assertEqual(code, 0)
        self.assertIn("ledger OK", out)
        code, out, _ = run_cli(
            ["--home", self.home, "--json", "ledger", run_id, "--verify"]
        )
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["ok"])

        db_path = Path(self.home) / "daythread.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = ("
            "SELECT MIN(seq) FROM run_steps WHERE run_id = ?)",
            ('{"tampered":true}', run_id, run_id),
        )
        conn.commit()
        conn.close()

        code, out, err = run_cli(["--home", self.home, "ledger", run_id, "--verify"])
        self.assertNotEqual(code, 0)
        self.assertIn("TAMPERED", out)
        self.assertIn("hash mismatch", out)
        self.assertIn("error: ledger verification failed:", err)
        self.assertNotIn("Traceback", err)

        code, out, err = run_cli(
            ["--home", self.home, "--json", "ledger", run_id, "--verify"]
        )
        self.assertNotEqual(code, 0)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertTrue(data["errors"])
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)

    def test_ledger_verify_rejects_unknown_run(self):
        """An unknown run id must fail closed on text and --json paths.

        Red at the parent of dd142c83 (the commit that added the existence
        check to ``_ledger``), green from dd142c83 on. Reviewers without a
        clone can reproduce the red half from a tarball snapshot:

            curl -sSL \
                "https://api.github.com/repos/HugoXK/daythread/tarball/3d7ec699af1f8166a205823b54f2ae6dfd560adc" \
                -o /tmp/dt-parent.tgz
            mkdir -p /tmp/dt-parent && tar -xzf /tmp/dt-parent.tgz -C /tmp/dt-parent
            SRC=$(ls -d /tmp/dt-parent/HugoXK-daythread-*)
            cp tests/test_cli.py "$SRC/tests/test_cli.py"
            (cd "$SRC" && python3 -m unittest \
                tests.test_cli.CliTest.test_ledger_verify_rejects_unknown_run)
            # expected: Ran 1 test ... FAILED (failures=1), AssertionError: 0 != 1

        Same command on this branch / current main: Ran 1 test ... OK.

        The --json half also asserts empty stdout: failing closed means no
        document at all, so a regression that still prints {"ok": true, ...}
        while returning rc=1 is caught here instead of passing.
        """
        code, out, err = run_cli(
            ["--home", self.home, "ledger", "deadbeef", "--verify"]
        )
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertIn("error: run not found: deadbeef", err)
        self.assertNotIn("ledger OK", out)
        self.assertNotIn("Traceback", err)

        code, out, err = run_cli(
            ["--home", self.home, "--json", "ledger", "deadbeef", "--verify"]
        )
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertIn("run not found: deadbeef", err)
        self.assertNotIn("ledger OK", out)
        self.assertNotIn("Traceback", err)

    def test_ledger_verify_rejects_short_run_id_prefix(self):
        code, _, _ = run_cli(
            [
                "--home",
                self.home,
                "act",
                "note.write",
                "--arg",
                "path=launch.md",
                "--arg",
                "content=hello",
            ]
        )
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", self.home, "--json", "runs", "--limit", "1"])
        run_id = json.loads(out)[0]["id"]
        code, out, err = run_cli(
            ["--home", self.home, "ledger", run_id[:8], "--verify"]
        )
        self.assertEqual(code, 3)
        self.assertNotIn("ledger OK", out)
        self.assertIn("run not found", err)

    def test_ledger_verify_empty_run_reports_no_steps(self):
        code, _, _ = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, 0)
        conn = sqlite3.connect(str(Path(self.home) / "daythread.db"))
        conn.execute(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, created_at, updated_at)"
            " VALUES('empty-run', 'x', 'note.write', '{}', 'completed', 'write', 'allow', ?, ?)",
            ("2026-11-28T00:00:00+00:00", "2026-11-28T00:00:00+00:00"),
        )
        conn.commit()
        conn.close()

        code, out, err = run_cli(
            ["--home", self.home, "ledger", "empty-run", "--verify"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("no steps for run empty-run", out)
        self.assertNotIn("ledger OK", out)
        self.assertNotIn("ledger empty-run:", out)

        code, out, err = run_cli(["--home", self.home, "ledger", "empty-run"])
        self.assertEqual(code, 0, err)
        self.assertIn("no steps for run empty-run", out)

        code, out, err = run_cli(
            ["--home", self.home, "--json", "ledger", "empty-run", "--verify"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["steps"], [])

    def test_serve_and_ui_reject_symlinked_home_before_side_effects(self):
        real = Path(self.home) / "real-home"
        real.mkdir()
        link = Path(self.home) / "linked home"
        link.symlink_to(real, target_is_directory=True)

        with mock.patch("daythread.cli.ApiServer") as api:
            api.return_value.serve_forever.side_effect = KeyboardInterrupt
            for argv in (
                ["--home", str(link), "serve"],
                ["--home", str(link), "ui", "--no-browser"],
            ):
                code, out, err = run_cli(argv)
                self.assertNotEqual(code, 0)
                self.assertIn("error:", err)
                self.assertIn("symlink", err)
                self.assertIn("rm " + shlex.quote(str(link)), err)
                self.assertNotIn("Traceback", err)
            api.assert_not_called()

        self.assertFalse((real / "daythread.db").exists())
        self.assertFalse((real / "api_token").exists())

    def test_non_server_commands_still_follow_symlinked_home(self):
        real = Path(self.home) / "real-home"
        real.mkdir()
        link = Path(self.home) / "linked home"
        link.symlink_to(real, target_is_directory=True)
        code, out, err = run_cli(["--home", str(link), "fact", "list"])
        self.assertEqual(code, 0, err)

    def test_service_startup_omits_credentials(self):
        for factory, command in (("daythread.cli.ApiServer", ["serve"]),
                                 ("daythread.relay.RelayServer", ["relay", "serve"])):
            with mock.patch(factory) as server, mock.patch.dict(
                os.environ, {"DAYTHREAD_RELAY_TOKEN": "private-test-value"}
            ):
                server.return_value.token = "private-test-value"
                server.return_value.serve_forever.side_effect = KeyboardInterrupt
                code, out, err = run_cli(["--home", self.home, *command])
                self.assertEqual(code, 0, err)
                server.return_value.serve_forever.assert_called_once()
                self.assertNotIn("private-test-value", out + err)

    def test_serve_and_ui_accept_real_home(self):
        real = Path(self.home) / "real-home"
        real.mkdir()
        with mock.patch("daythread.cli.ApiServer") as api:
            api.return_value.serve_forever.side_effect = KeyboardInterrupt
            api.return_value.scheme = "http"
            api.return_value.port = 8765
            for argv in (
                ["--home", str(real), "serve"],
                ["--home", str(real), "ui", "--no-browser"],
            ):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 0, err)
                self.assertNotIn("symlink", err)
        self.assertEqual(api.call_count, 2)

    def test_policy_deny_blocks_external(self):
        code, out, _ = run_cli(
            ["--home", self.home, "policy", "set", "external", "deny"]
        )
        self.assertEqual(code, 0)
        code, out, _ = run_cli(
            [
                "--home",
                self.home,
                "--json",
                "act",
                "message.send",
                "--arg",
                "to=maya@example.com",
            ]
        )
        self.assertEqual(code, 0)
        run = json.loads(out)
        self.assertEqual(run["state"], "denied")

    def test_unknown_tool_is_an_error(self):
        code, _, err = run_cli(["--home", self.home, "act", "nope.tool"])
        self.assertEqual(code, 3)
        self.assertIn("unknown tool", err)


class CliPreviewRedactionTest(unittest.TestCase):
    SECRET = "AKIAIOSFODNN7EXAMPLE"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def pending_secret(self):
        code, out, err = run_cli(
            [
                "--home", self.home,
                "--json",
                "act",
                "message.send",
                "--arg", "to=nobody@unknown.example",
                "--arg", "subject=Deck",
                "--arg", "body=token {}".format(self.SECRET),
            ]
        )
        self.assertEqual(code, 0, err)
        run = json.loads(out)
        self.assertEqual(run["state"], "pending_approval")
        self.assertNotIn(self.SECRET, out)
        self.assertIn("aws_access_key", [item["kind"] for item in run["findings"]])
        return run

    def test_show_and_approve_json_redact_previews(self):
        run = self.pending_secret()
        run_id = run["id"]

        code, out, err = run_cli(
            ["--home", self.home, "--json", "show", run_id]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.SECRET, out)
        shown = json.loads(out)
        self.assertIn("[REDACTED:aws_access_key]", json.dumps(shown["plan"]))
        self.assertIn("aws_access_key", [item["kind"] for item in shown["findings"]])

        db_path = Path(self.home) / "daythread.db"
        conn = sqlite3.connect(str(db_path))
        try:
            plan = conn.execute(
                "SELECT plan FROM runs WHERE id = ?", (run_id,)
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertIn(self.SECRET, plan)

        code, out, err = run_cli(
            ["--home", self.home, "--json", "approve", run_id]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.SECRET, out)
        self.assertEqual(json.loads(out)["state"], "completed")
        sent = (Path(self.home) / "outbox" / "sent.jsonl").read_text(
            encoding="utf-8"
        )
        self.assertIn(self.SECRET, sent)

    def test_clean_json_view_is_not_redacted(self):
        code, out, err = run_cli(
            [
                "--home", self.home,
                "--json",
                "act",
                "note.write",
                "--arg", "path=note.md",
                "--arg", "content=hello",
            ]
        )
        self.assertEqual(code, 0, err)
        run = json.loads(out)
        self.assertNotIn("redacted", run)
        self.assertNotIn("findings", run)
        self.assertEqual(run["plan"]["steps"][0]["args"]["content"], "hello")

    def test_redactor_failure_fails_closed_on_json_show(self):
        run = self.pending_secret()
        with mock.patch(
            "daythread.runtime.dlp.scan", side_effect=RuntimeError("boom")
        ):
            code, out, err = run_cli(
                ["--home", self.home, "--json", "show", run["id"]]
            )
        self.assertEqual(code, 0, err)
        self.assertNotIn(self.SECRET, out)
        shown = json.loads(out)
        # Fail-closed means the field is hidden, not that the run loses its
        # shape: a scan fault makes every key unjudgeable, so each key is
        # masked with its value (#375 B3) and the entry count is kept.
        args = shown["plan"]["steps"][0]["args"]
        self.assertEqual(len(args), 3)
        self.assertEqual(set(args.values()), {"[REDACTED]"})
        self.assertEqual(
            sorted(args), ["[REDACTED]", "[REDACTED]#2", "[REDACTED]#3"]
        )
        self.assertTrue(shown["redacted"])
        self.assertEqual(
            shown["dlp"]["error"],
            "preview redaction failed; a field was hidden",
        )


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class ModelCacheCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        code, _, err = run_cli(["--home", self.home, "init"])
        self.assertEqual(code, 0, err)

    def tearDown(self):
        self.tmp.cleanup()

    def _ask(self, text, sensitivity):
        return run_cli(["--home", self.home, "ask", text, "--sensitivity", sensitivity])

    def _stats(self):
        code, out, err = run_cli(
            ["--home", self.home, "--json", "model", "cache", "stats"]
        )
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def test_stats_and_clear_by_partition(self):
        self._ask("same words", "pii")
        self._ask("same words", "pii")
        stats = self._stats()
        self.assertTrue(stats["enabled"])
        self.assertEqual(stats["partitions"], {"pii": 1})
        code, out, err = run_cli(
            ["--home", self.home, "--json", "model", "cache", "clear",
             "--partition", "pii"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["removed"], 1)
        self.assertEqual(self._stats()["partitions"], {})

    def test_an_unknown_partition_is_refused_on_ask_and_clear(self):
        code, _, err = self._ask("hello", "public")
        self.assertNotEqual(code, 0)
        self.assertIn("public", err)
        code, _, err = run_cli(
            ["--home", self.home, "model", "cache", "clear", "--partition", "public"]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("public", err)


if __name__ == "__main__":
    unittest.main()

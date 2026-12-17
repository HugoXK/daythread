"""Native notification transport: redaction, retry, dead-letter, CLI (#104)."""

import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import notify
from daythread.cli import main
from daythread.db import connect, init_db, utc_now
from daythread.errors import NotFoundError, ValidationError

SECRET = "Investor deck is late; contact maya@example.com"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class NotifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        self.args = self.home / "args.txt"
        self.conn.execute(
            "INSERT INTO notifications(id, ts, kind, title, body, status)"
            " VALUES(?, ?, ?, ?, ?, 'queued')",
            ("n1", utc_now(), "morning", "Morning brief", SECRET),
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def echo_script(self, code=7):
        """An adapter that prints the argv it could not handle."""
        path = self.home / "echo.sh"
        path.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >&2\nexit {}\n".format(code),
            encoding="utf-8",
        )
        path.chmod(0o755)
        return str(path)

    def script(self, code=0, name="notify.sh"):
        path = self.home / name
        path.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit {}\n".format(
                self.args, code
            ),
            encoding="utf-8",
        )
        path.chmod(0o755)
        return str(path)

    def row(self, notification_id="n1"):
        return dict(self.conn.execute(
            "SELECT * FROM notifications WHERE id = ?", (notification_id,)
        ).fetchone())

    def test_schema_carries_delivery_state(self):
        columns = {
            row["name"]: row
            for row in self.conn.execute("PRAGMA table_info(notifications)")
        }
        self.assertIn("attempts", columns)
        self.assertIn("last_error", columns)
        self.assertIn("ack_at", columns)
        self.assertEqual(self.row()["attempts"], 0)
        self.assertIsNone(self.row()["last_error"])

    def test_generic_body_hides_the_brief_by_default(self):
        result = notify.deliver(
            self.conn, "n1", adapter="command", command=self.script()
        )
        self.assertTrue(result["delivered"])
        sent = self.args.read_text(encoding="utf-8").splitlines()
        self.assertEqual(sent[0], "Morning brief")
        self.assertNotIn("maya@example.com", sent[1])
        self.assertIn("morning brief", sent[1])
        row = self.row()
        self.assertEqual(row["status"], "delivered")
        self.assertEqual(row["attempts"], 1)
        self.assertIsNotNone(row["ack_at"])
        self.assertIsNone(row["last_error"])

    def test_preview_is_opt_in(self):
        notify.deliver(
            self.conn, "n1", adapter="command", command=self.script(),
            preview=True,
        )
        self.assertIn("maya@example.com", self.args.read_text(encoding="utf-8"))

    def test_failures_retry_then_dead_letter(self):
        bad = self.script(code=3)
        for expected in ("failed", "failed", "dead_letter"):
            result = notify.deliver(
                self.conn, "n1", adapter="command", command=bad
            )
            self.assertFalse(result["delivered"])
            self.assertEqual(result["status"], expected)
        row = self.row()
        self.assertEqual(row["attempts"], 3)
        self.assertEqual(row["status"], "dead_letter")
        self.assertTrue(row["last_error"])
        exhausted = notify.flush(
            self.conn, adapter="command", command=self.script()
        )
        self.assertEqual(exhausted["attempted"], 0)

    def test_a_live_claim_is_not_delivered_twice(self):
        self.conn.execute(
            "UPDATE notifications SET status = 'sending', attempts = 1,"
            " claimed_at = ? WHERE id = 'n1'",
            (utc_now(),),
        )
        self.conn.commit()
        result = notify.deliver(
            self.conn, "n1", adapter="command", command=self.script()
        )
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(result["attempts"], 1)
        self.assertFalse(self.args.exists())
        self.assertEqual(self.row()["status"], "sending")

    def test_an_expired_claim_is_taken_over(self):
        old = (
            datetime.now(timezone.utc)
            - timedelta(seconds=notify.LEASE_SECONDS + 5)
        ).replace(microsecond=0).isoformat()
        self.conn.execute(
            "UPDATE notifications SET status = 'sending', attempts = 1,"
            " claimed_at = ? WHERE id = 'n1'",
            (old,),
        )
        self.conn.commit()
        result = notify.deliver(
            self.conn, "n1", adapter="command", command=self.script()
        )
        self.assertTrue(result["delivered"])
        self.assertEqual(result["attempts"], 2)

    def test_deliver_passes_utf8_bytes_for_non_ascii_text(self):
        self.conn.execute(
            "UPDATE notifications SET title = ?, body = ? WHERE id = 'n1'",
            ("提醒", "提醒正文"),
        )
        self.conn.commit()
        captured = {}

        def fake_run(argv, **kwargs):
            captured["argv"] = argv
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        with mock.patch.object(notify.subprocess, "run", fake_run):
            result = notify.deliver(
                self.conn, "n1", adapter="command",
                command="/bin/true", preview=True,
            )
        self.assertTrue(result["delivered"])
        argv = captured["argv"]
        self.assertTrue(all(isinstance(part, bytes) for part in argv))
        self.assertEqual(argv[1].decode("utf-8"), "提醒")
        self.assertEqual(argv[2].decode("utf-8"), "提醒正文")

    def test_non_ascii_argv_runs_under_a_c_locale_parent(self):
        root = Path(__file__).resolve().parents[1]
        code = (
            "import sys;"
            "from daythread.notify import _encode_argv;"
            "import subprocess;"
            "p=subprocess.run(_encode_argv(['/bin/echo','\\u63d0\\u9192',"
            "'\\u63d0\\u9192\\u6b63\\u6587']),"
            "capture_output=True);"
            "sys.stdout.buffer.write(str(p.returncode).encode('ascii')+b'\\n');"
            "sys.stdout.buffer.write(p.stdout)"
        )
        env = dict(
            os.environ, PYTHONUTF8="0", LC_ALL="C", PYTHONPATH=str(root)
        )
        proc = subprocess.run(
            [sys.executable, "-c", code], env=env,
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("0", proc.stdout.splitlines()[0])
        self.assertIn("提醒正文", proc.stdout)

    def test_adapter_output_that_is_not_utf8_names_a_decode_failure(self):
        # #474 AC3/AC4: under a C locale the parent cannot decode what the
        # adapter wrote. That is an output problem, not an input one, and it
        # must be a typed failure rather than an exception after the claim.
        adapter = self.home / "raw-bytes.sh"
        adapter.write_bytes(b"#!/bin/sh\nprintf '\\377\\376\\n'\nexit 0\n")
        adapter.chmod(0o755)
        driver = self.home / "driver.py"
        driver.write_text(textwrap.dedent("""
            import json, sys
            from pathlib import Path
            from daythread import notify
            from daythread.db import connect, init_db, utc_now

            home, adapter = Path(sys.argv[1]) / "child", sys.argv[2]
            home.mkdir()
            conn = connect(home / "daythread.db")
            init_db(conn)
            conn.execute(
                "INSERT INTO notifications(id, ts, kind, title, body, status)"
                " VALUES('n1', ?, 'morning', 'Morning brief', 'text', 'queued')",
                (utc_now(),),
            )
            conn.commit()
            out = {"error": None}
            try:
                out["result"] = notify.deliver(
                    conn, "n1", adapter="command", command=adapter
                )
            except Exception as exc:  # noqa: BLE001 - the test reports it
                out["error"] = type(exc).__name__ + ": " + str(exc)
            out["row"] = dict(conn.execute(
                "SELECT status, attempts, last_error FROM notifications"
                " WHERE id = 'n1'"
            ).fetchone())
            print(json.dumps(out))
        """), encoding="utf-8")
        env = dict(
            os.environ, PYTHONUTF8="0", PYTHONCOERCECLOCALE="0", LC_ALL="C",
            PYTHONPATH=str(Path(__file__).resolve().parents[1]),
        )
        proc = subprocess.run(
            [sys.executable, str(driver), str(self.home), str(adapter)],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertIsNone(payload["error"], payload["error"])
        self.assertFalse(payload["result"]["delivered"])
        self.assertEqual(payload["result"]["status"], "failed")
        self.assertEqual(payload["result"]["attempts"], 1)
        self.assertEqual(payload["row"]["status"], "failed")
        self.assertEqual(
            payload["row"]["last_error"], "adapter output could not be decoded"
        )
        self.assertEqual(
            payload["result"]["error"], "adapter output could not be decoded"
        )

    def test_a_failing_echo_does_not_store_the_preview_body(self):
        # A failing --adapter command often prints the argv it could not
        # handle; on --preview that argv is the brief (#456).
        result = notify.deliver(
            self.conn, "n1", adapter="command", command=self.echo_script(),
            preview=True,
        )
        self.assertFalse(result["delivered"])
        row = self.row()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["last_error"], "adapter exited 7")
        for leaked in (SECRET, "maya@example.com", "Morning brief"):
            self.assertNotIn(leaked, row["last_error"])
            self.assertNotIn(leaked, result["error"])

    def test_a_quoted_echo_does_not_store_the_preview_body(self):
        path = self.home / "quote.sh"
        path.write_text(
            "#!/bin/sh\nprintf '%q\\n' \"$@\" >&2\nexit 7\n", encoding="utf-8"
        )
        path.chmod(0o755)
        result = notify.deliver(
            self.conn, "n1", adapter="command", command=str(path), preview=True,
        )
        row = self.row()
        self.assertFalse(result["delivered"])
        self.assertEqual(row["last_error"], "adapter exited 7")
        for leaked in (SECRET, "maya@example.com", "Morning brief"):
            self.assertNotIn(leaked, row["last_error"])

    def test_a_timeout_does_not_store_the_preview_body(self):
        slow = self.home / "slow.sh"
        slow.write_text("#!/bin/sh\nsleep 2\n", encoding="utf-8")
        slow.chmod(0o755)
        result = notify.deliver(
            self.conn, "n1", adapter="command", command=str(slow),
            preview=True, timeout=0.2,
        )
        self.assertFalse(result["delivered"])
        self.assertIn("timed out", self.row()["last_error"])
        self.assertNotIn("maya@example.com", self.row()["last_error"])

    def test_a_skipped_result_echoes_the_preview_request(self):
        notify.deliver(self.conn, "n1", adapter="command", command=self.script())
        result = notify.deliver(
            self.conn, "n1", adapter="command", command=self.script(),
            preview=True,
        )
        self.assertEqual(result["status"], "skipped")
        self.assertTrue(result["preview"])

    def test_refusals_are_typed_and_do_not_touch_the_row(self):
        with self.assertRaises(NotFoundError):
            notify.deliver(self.conn, "missing", adapter="command", command="x")
        with self.assertRaises(ValidationError):
            notify.deliver(self.conn, "n1", adapter="command")
        with self.assertRaises(ValidationError):
            notify.deliver(self.conn, "n1", adapter="nope")
        self.assertEqual(self.row()["status"], "queued")
        self.assertEqual(self.row()["attempts"], 0)

    def test_cli_send_and_failure_exit_codes(self):
        code, out, err = run_cli([
            "--home", str(self.home), "notifications", "send", "n1",
            "--adapter", "command", "--command", self.script(), "--json",
        ])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["delivered"])
        self.assertEqual(self.row()["status"], "delivered")

        self.conn.execute("UPDATE notifications SET status = 'queued' WHERE id = 'n1'")
        self.conn.commit()
        code, out, err = run_cli([
            "--home", str(self.home), "notifications", "send", "n1",
            "--adapter", "command", "--command", self.script(code=4), "--json",
        ])
        self.assertEqual(code, 1, err)
        self.assertFalse(json.loads(out)["delivered"])

    def busctl_bin(self, code=0, stdout="u 1", stderr="", delay=0):
        """A PATH with a fake busctl and no notify-send."""
        bindir = self.home / "bin"
        bindir.mkdir(exist_ok=True)
        body = "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n".format(self.args)
        if delay:
            body += "/bin/sleep {}\n".format(delay)
        if stdout:
            body += "printf '%s' '{}'\n".format(stdout)
        if stderr:
            body += "printf '%s' '{}' >&2\n".format(stderr)
        path = bindir / "busctl"
        path.write_text(body + "exit {}\n".format(code), encoding="utf-8")
        path.chmod(0o755)
        return str(bindir)

    def reset(self, title=None, body=None):
        self.conn.execute(
            "UPDATE notifications SET status='queued', attempts=0, ack_at=NULL,"
            " delivered_at=NULL WHERE id='n1'")
        if title is not None:
            self.conn.execute("UPDATE notifications SET title=?, body=? WHERE id='n1'", (title, body))
        self.conn.commit()

    def test_linux_without_notify_send_falls_back_to_busctl(self):
        bindir = self.busctl_bin()
        with mock.patch.dict(os.environ, {"PATH": bindir}):
            result = notify.deliver(self.conn, "n1", adapter="linux")
            row = self.row()
            self.assertEqual((result["delivered"], result["adapter"], result["attempts"]),
                             (True, "linux-dbus", 1))
            self.assertEqual((row["status"], row["ack_at"] is not None,
                              row["delivered_at"] is not None), ("delivered", True, True))
            self.assertEqual(
                self.args.read_text(encoding="utf-8").splitlines(),
                ["--user", "--", "call", "org.freedesktop.Notifications",
                 "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
                 "Notify", "susssasa{sv}i", "Daythread", "0", "",
                 "Morning brief", "Your morning brief is ready.", "0", "0", "5000"],
            )
            self.reset("T; $(id) 'q'", 'B; $(id) "d"')
            notify.deliver(self.conn, "n1", adapter="linux", preview=True)
            argv = self.args.read_text(encoding="utf-8").splitlines()
            self.assertEqual(argv[11:13], ["T; $(id) 'q'", 'B; $(id) "d"'])
            self.reset()
            code, out, err = run_cli([
                "--home", str(self.home), "notifications", "send", "n1",
                "--adapter", "linux", "--json",
            ])
            self.assertEqual((code, json.loads(out)["adapter"]), (0, "linux-dbus"))

    def test_busctl_error_reply_is_not_recorded_as_delivered(self):
        bindir = self.busctl_bin(code=1, stdout="",
            stderr="Call failed: org.freedesktop.DBus.Error.InvalidArgs: invalid")
        with mock.patch.dict(os.environ, {"PATH": bindir}):
            result = notify.deliver(self.conn, "n1", adapter="linux")
        row = self.row()
        self.assertFalse(result["delivered"])
        self.assertEqual((row["status"], row["attempts"]), ("failed", 1))
        self.assertEqual((row["ack_at"], row["delivered_at"]), (None, None))
        self.assertIn("adapter exited 1: Call failed:", row["last_error"])
        actions = [r["action"] for r in self.conn.execute("SELECT action FROM audit WHERE target='n1'")]
        self.assertIn("notification.failed", actions)
        self.assertNotIn("notification.delivered", actions)
        payloads = [json.loads(r["payload_json"]) for r in self.conn.execute("SELECT payload_json FROM event_log WHERE type='notification'")]
        self.assertTrue(payloads and all(p["status"] == "failed" for p in payloads))
        for bad in ('s "ok"', ""):
            self.reset()
            with mock.patch.dict(os.environ, {"PATH": self.busctl_bin(stdout=bad)}):
                result = notify.deliver(self.conn, "n1", adapter="linux")
            self.assertFalse(result["delivered"])
            self.assertEqual(result["error"], "adapter returned an invalid reply")
            self.assertIsNone(self.row()["ack_at"])

    def test_busctl_timeout_is_not_delivered(self):
        bindir = self.busctl_bin(delay=2)
        for expected in ("failed", "failed", "dead_letter"):
            with mock.patch.dict(os.environ, {"PATH": bindir}):
                result = notify.deliver(self.conn, "n1", adapter="linux", timeout=0.2)
            self.assertFalse(result["delivered"])
            self.assertEqual(result["status"], expected)
            self.assertIsNone(self.row()["ack_at"])
        self.assertEqual(self.row()["last_error"], "adapter timed out after 0.2s")

    def test_auto_prefers_notify_send_then_busctl(self):
        def which(present):
            return lambda name: "/usr/bin/" + name if name in present else None

        with mock.patch.object(notify.shutil, "which", which({"osascript", "notify-send", "busctl"})):
            self.assertEqual(notify.resolve_adapter("auto")[0], "macos")
        with mock.patch.object(notify.shutil, "which", which({"notify-send", "busctl"})):
            name, build = notify.resolve_adapter("auto")
            self.assertEqual(name, "linux")
            self.assertEqual(build("T", "B"), ["notify-send", "T", "B"])
        with mock.patch.object(notify.shutil, "which", which({"notify-send"})):
            self.assertEqual(notify.resolve_adapter("auto")[0], "linux")
        with mock.patch.object(notify.shutil, "which", which({"busctl"})):
            name, build = notify.resolve_adapter("auto")
            self.assertEqual(name, "linux-dbus")
            self.assertEqual(notify.resolve_adapter("linux")[0], "linux-dbus")
            self.assertEqual(build("T", "B")[8:], ["susssasa{sv}i", "Daythread", "0", "", "T", "B", "0", "0", "5000"])

    def test_no_linux_adapter_refuses_before_touching_row(self):
        with mock.patch.object(notify.shutil, "which", return_value=None):
            for requested in ("linux", "auto"):
                with self.assertRaises(ValidationError) as ctx:
                    notify.deliver(self.conn, "n1", adapter=requested)
                for needle in ("notify-send", "busctl", "--adapter command"):
                    self.assertIn(needle, str(ctx.exception))
        self.assertEqual(self.row()["status"], "queued")
        self.assertEqual(self.row()["attempts"], 0)

    def test_busctl_fallback_keeps_redacted_default_body(self):
        bindir = self.busctl_bin()
        with mock.patch.dict(os.environ, {"PATH": bindir}):
            result = notify.deliver(self.conn, "n1", adapter="linux")
            self.assertEqual(result["adapter"], "linux-dbus")
            argv = self.args.read_text(encoding="utf-8").splitlines()
            self.assertEqual(argv[12], "Your morning brief is ready.")
            self.assertNotIn(SECRET, "\n".join(argv))
            self.assertNotIn("maya@example.com", "\n".join(argv))
            self.reset()
            notify.deliver(self.conn, "n1", adapter="linux", preview=True)
            argv = self.args.read_text(encoding="utf-8").splitlines()
            self.assertEqual(argv[12], SECRET)

    def test_busctl_failure_under_preview_stores_no_body(self):
        bindir = self.busctl_bin(code=7, stdout="", stderr="Call failed: " + SECRET)
        with mock.patch.dict(os.environ, {"PATH": bindir}):
            result = notify.deliver(self.conn, "n1", adapter="linux", preview=True)
        self.assertFalse(result["delivered"])
        row = self.row()
        self.assertEqual((row["status"], row["attempts"]), ("failed", 1))
        self.assertEqual(row["last_error"], "adapter exited 7")
        for leaked in (SECRET, "maya@example.com", "Morning brief"):
            self.assertNotIn(leaked, row["last_error"])
            self.assertNotIn(leaked, result["error"])


if __name__ == "__main__":
    unittest.main()

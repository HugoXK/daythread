import contextlib
import hashlib
import io
import json
import signal
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import cli as cli_module
from daythread import obs, runtime, sandbox
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.errors import ValidationError
from daythread.sandbox_profile import DEFAULT_PROFILE

BLOCK_KEYS = {"backend", "profile_sha256", "fs_read", "fs_write", "network_hosts", "limits"}


class _FakePlan:
    """The two things _run_isolated reads from a wrapped plan."""

    def __init__(self, backend):
        self.backend = backend
        self.argv = ("true",)

    def environment(self):
        return {}


class _FakeProc:
    """A Popen stand-in that returns fixed streams and one exit code."""

    def __init__(self, returncode, stdout="", stderr="", timeout_first=False):
        self.returncode = returncode
        self.stdout = io.StringIO(stdout)
        self.stderr = io.StringIO(stderr)
        self.pid = 1
        self.timeout_first = timeout_first
        self.terminated = False

    def wait(self, timeout=None):
        if self.timeout_first:
            self.timeout_first = False
            raise subprocess.TimeoutExpired(cmd=("true",), timeout=timeout)
        return self.returncode

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.terminated = True


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class SandboxAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _send(self):
        run = runtime.propose(self.conn, self.home, "message.send",
                              {"to": "maya@example.com", "subject": "Deck", "body": "hi"})
        self.assertEqual(run["state"], "pending_approval")
        approved = runtime.approve(self.conn, self.home, run["id"])
        return runtime.get_run(self.conn, approved["id"])

    @staticmethod
    def _block(run):
        for step in run["steps"]:
            payload = step.get("payload") or {}
            if isinstance(payload, dict) and "effective_sandbox" in payload:
                return payload["effective_sandbox"]
        return None

    def test_executed_step_records_effective_sandbox(self):
        block = self._block(self._send())
        self.assertIsNotNone(block)
        self.assertEqual(set(block), BLOCK_KEYS)
        self.assertEqual(block["backend"], "none")  # the backend that actually ran
        self.assertEqual(len(block["profile_sha256"]), 64)
        self.assertEqual(block["fs_read"], len(DEFAULT_PROFILE.fs_read))
        self.assertEqual(block["fs_write"], len(DEFAULT_PROFILE.fs_write))
        # Undeclared is recorded as ``None``, not as the count zero: a reader
        # must be able to tell "no declaration" from "declared no egress".
        self.assertIsNone(block["network_hosts"])
        self.assertEqual(block["limits"], {
            key: getattr(DEFAULT_PROFILE, key) for key in
            ("max_memory_mb", "max_cpu_seconds", "max_processes")})
        for key in ("fs_read", "fs_write"):
            self.assertIsInstance(block[key], int)

    def test_fail_closed_refusal_audits_unsupported_and_counts_nothing(self):
        set_setting(self.conn, "sandbox.backend", "bogus")
        step = {"id": "s1", "tool": "message.send", "args": {"to": "x@example.com"}}
        with self.assertRaises(Exception) as caught:
            runtime._run_isolated(self.conn, self.home, "run-audit", step, 5.0)
        self.assertIn("unknown sandbox backend", str(caught.exception))
        rows = self.conn.execute(
            "SELECT target, detail FROM audit WHERE action = 'sandbox.unsupported'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "run-audit:s1")
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["backend"], "bogus")
        self.assertIn("unknown sandbox backend", detail["error"])
        starts = self.conn.execute(
            "SELECT name FROM metrics WHERE name LIKE 'sandbox.starts.%'").fetchall()
        self.assertEqual(starts, [])
        refusal = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'sandbox.denials.unsupported'").fetchone()
        self.assertEqual(refusal["value"], 1.0)

    def test_non_isolated_step_has_no_sandbox_block(self):
        run = runtime.propose(self.conn, self.home, "note.write",
                              {"path": "launch.md", "content": "three directions"})
        self.assertEqual(run["state"], "completed")
        executed = [step for step in runtime.get_run(self.conn, run["id"])["steps"]
                    if step["kind"] in ("executed", "step.succeeded")]
        self.assertTrue(executed)
        for step in executed:
            self.assertNotIn("effective_sandbox", step["payload"])

    def test_run_show_renders_the_sandbox_line(self):
        run = self._send()
        code, out, err = run_cli(["--home", str(self.home), "run", "show", run["id"]])
        self.assertEqual(code, 0, err)
        self.assertIn("sandbox: backend=none", out)
        plan = sandbox.wrap_plan(["true"], self.conn, self.home)
        self.assertIn("profile={}".format(plan.profile_sha256[:12]), out)
        self.assertIn("fs_write={} network_hosts=undeclared".format(
            len(DEFAULT_PROFILE.fs_write)), out)

    def test_profile_hash_is_stable_across_reads(self):
        first = sandbox.wrap_plan(["echo", "hi"], self.conn, self.home)
        expected = hashlib.sha256(json.dumps(
            {"backend": "none", "profile": DEFAULT_PROFILE.to_dict()},
            sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        self.assertEqual(first.profile_sha256, expected)
        second = sandbox.wrap_plan(["echo", "hi"], self.conn, self.home)
        self.assertEqual(second.profile_sha256, expected)
        self.assertEqual(list(first.argv), ["echo", "hi"])
        # The hash a step records is the plan's hash, so two reads cannot
        # produce two histories for one step.
        self.assertEqual(self._block(self._send())["profile_sha256"], expected)

    def test_unknown_backend_refuses_before_a_plan_exists(self):
        set_setting(self.conn, "sandbox.backend", "bogus")
        with self.assertRaises(Exception) as caught:
            sandbox.wrap_plan(["echo"], self.conn, self.home)
        self.assertIn("unknown sandbox backend", str(caught.exception))
        self.assertEqual(self.conn.execute(
            "SELECT name FROM metrics WHERE name LIKE 'sandbox.starts.%'").fetchall(), [])

    def test_wrap_still_returns_the_argv_it_always_did(self):
        self.assertEqual(sandbox.wrap(["echo", "hi"], self.conn, self.home), ["echo", "hi"])

    def _violation_rows(self):
        return self.conn.execute(
            "SELECT id, run_id, step_id, kind, detail, created_at "
            "FROM sandbox_violations ORDER BY id"
        ).fetchall()

    def _violation_audit_rows(self):
        return self.conn.execute(
            "SELECT actor, target, detail FROM audit "
            "WHERE action = 'sandbox.violation' ORDER BY rowid"
        ).fetchall()

    def _denial_metrics(self):
        rows = self.conn.execute(
            "SELECT name, value FROM metrics WHERE name LIKE 'sandbox.denials.%' "
            "ORDER BY name"
        ).fetchall()
        return {row["name"]: row["value"] for row in rows}

    def _invoke_fake(self, *, run_id="run-680", step=None, backend="landlock",
                     returncode=0, stdout="", stderr="", timeout=False,
                     patch_wrap=True):
        step = step or {"id": "s1", "tool": "echo", "args": {}}
        set_setting(self.conn, "sandbox.backend", backend)
        plan = _FakePlan(backend)
        proc = _FakeProc(returncode, stdout=stdout, stderr=stderr,
                         timeout_first=timeout)
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                runtime.subprocess, "Popen", return_value=proc))
            stack.enter_context(mock.patch.object(
                runtime, "_terminate_isolated", lambda p: p.terminate()))
            if patch_wrap:
                stack.enter_context(mock.patch.object(
                    runtime.sandbox, "wrap_plan", return_value=plan))
            try:
                runtime._run_isolated(self.conn, self.home, run_id, step, 5.0)
            except Exception as exc:  # noqa: BLE001 - the test inspects the shape
                return exc, proc
        return None, proc

    def test_landlock_sigsys_records_syscall_violation(self):
        sigsys = getattr(signal, "SIGSYS", None)
        if sigsys is None:
            self.skipTest("SIGSYS is not available on this platform")
        exc, _proc = self._invoke_fake(backend="landlock", returncode=-sigsys)
        self.assertIsInstance(exc, RuntimeError)
        rows = self._violation_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["run_id"], "run-680")
        self.assertEqual(row["step_id"], "s1")
        self.assertEqual(row["kind"], "syscall")
        expected = {"backend": "landlock", "tool": "echo", "signal": "SIGSYS"}
        self.assertEqual(json.loads(row["detail"]), expected)
        self.assertTrue(row["created_at"])
        audits = self._violation_audit_rows()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["actor"], "agent")
        self.assertEqual(audits[0]["target"], "run-680:s1")
        self.assertEqual(json.loads(audits[0]["detail"]), expected)
        self.assertEqual(self._denial_metrics(), {"sandbox.denials.syscall": 1.0})

    def test_windows_launcher_failure_records_launcher_violation(self):
        exc, _proc = self._invoke_fake(
            backend="job-object",
            returncode=125,
            stderr="sandbox_windows: CreateJobObjectW failed (Win32 error 5)\n",
        )
        self.assertIsInstance(exc, RuntimeError)
        rows = self._violation_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["kind"], "launcher")
        expected = {
            "backend": "job-object",
            "tool": "echo",
            "api": "CreateJobObjectW",
            "win32_error": 5,
        }
        self.assertEqual(json.loads(row["detail"]), expected)
        audits = self._violation_audit_rows()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["target"], "run-680:s1")
        self.assertEqual(json.loads(audits[0]["detail"]), expected)
        self.assertEqual(self._denial_metrics(), {"sandbox.denials.launcher": 1.0})

    def test_non_denial_failures_write_no_violation(self):
        cases = (
            ("landlock-nonzero",
             dict(backend="landlock", returncode=1, stderr="boom\n"),
             "isolated tool produced no output: boom"),
            ("job-object-other-exit",
             dict(backend="job-object", returncode=7,
                  stderr="sandbox_windows: CreateProcessW failed (Win32 error 5)\n"),
             "isolated tool produced no output: sandbox_windows: CreateProcessW failed (Win32 error 5)"),
            ("job-object-substring",
             dict(backend="job-object", returncode=125,
                  stderr="warning: sandbox_windows: X failed (Win32 error 5) tail\n"),
             "isolated tool produced no output: warning: sandbox_windows: X failed (Win32 error 5) tail"),
            ("ok-false-json",
             dict(backend="none", returncode=1,
                  stdout='{"ok": false, "error": "tool said no"}\n'),
             "tool said no"),
            ("none-failure",
             dict(backend="none", returncode=1, stderr="boom\n"),
             "isolated tool produced no output: boom"),
        )
        for label, kwargs, message in cases:
            with self.subTest(case=label):
                exc, _proc = self._invoke_fake(**kwargs)
                self.assertIsInstance(exc, RuntimeError)
                self.assertEqual(str(exc), message)
                self.assertEqual(self._violation_rows(), [])
                self.assertEqual(self._violation_audit_rows(), [])
                self.assertEqual(self._denial_metrics(), {})
        with self.subTest(case="sandbox-unsupported"):
            exc, _proc = self._invoke_fake(backend="bogus", patch_wrap=False)
            self.assertIsInstance(exc, ValidationError)
            self.assertIn("unknown sandbox backend", str(exc))
            self.assertEqual(self._violation_rows(), [])
            self.assertEqual(self._violation_audit_rows(), [])
            self.assertEqual(
                self._denial_metrics(), {"sandbox.denials.unsupported": 1.0})

    def test_timeout_is_not_a_syscall_violation(self):
        sigsys = getattr(signal, "SIGSYS", None)
        if sigsys is None:
            self.skipTest("SIGSYS is not available on this platform")
        exc, proc = self._invoke_fake(
            backend="landlock", returncode=-sigsys, timeout=True)
        self.assertIsInstance(exc, runtime._TimerFired)
        self.assertTrue(proc.terminated)
        self.assertEqual(self._violation_rows(), [])
        self.assertEqual(self._violation_audit_rows(), [])
        self.assertNotIn("sandbox.denials.syscall", self._denial_metrics())

    def test_each_attempt_gets_its_own_row_and_cli_lists_action(self):
        sigsys = getattr(signal, "SIGSYS", None)
        if sigsys is None:
            self.skipTest("SIGSYS is not available on this platform")
        first, _ = self._invoke_fake(run_id="run-680-a", backend="landlock",
                                     returncode=-sigsys)
        second, _ = self._invoke_fake(run_id="run-680-b", backend="landlock",
                                      returncode=-sigsys)
        self.assertIsInstance(first, RuntimeError)
        self.assertIsInstance(second, RuntimeError)
        rows = self._violation_rows()
        self.assertEqual([row["run_id"] for row in rows], ["run-680-a", "run-680-b"])
        self.assertEqual([row["step_id"] for row in rows], ["s1", "s1"])
        self.assertLess(rows[0]["id"], rows[1]["id"])
        # The table is queryable by (run_id, step_id).
        one = self.conn.execute(
            "SELECT kind FROM sandbox_violations WHERE run_id = ? AND step_id = ?",
            ("run-680-a", "s1"),
        ).fetchall()
        self.assertEqual([row["kind"] for row in one], ["syscall"])
        # A row with another action must not leak into the filtered listing.
        obs.audit(self.conn, "sandbox.unsupported", actor="agent",
                  target="run-680-x:s9", detail={})
        code, out, err = run_cli(
            ["--home", str(self.home), "audit", "--action", "sandbox.violation"])
        self.assertEqual(code, 0, err)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(out.count("sandbox.violation"), 2)
        self.assertIn("run-680-a:s1", out)
        self.assertIn("run-680-b:s1", out)
        self.assertNotIn("run-680-x:s9", out)
        self.assertNotIn("sandbox.unsupported", out)


class SandboxViolationViewTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _run(self, path="note.md"):
        run = runtime.propose(
            self.conn, self.home, "note.write",
            {"path": path, "content": "three directions"})
        self.assertEqual(run["state"], "completed")
        return run["id"]

    def _seed(self, run_id, step_id, kind, detail, created_at):
        if not isinstance(detail, str):
            detail = json.dumps(detail, sort_keys=True)
        cursor = self.conn.execute(
            "INSERT INTO sandbox_violations "
            "(run_id, step_id, kind, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (run_id, step_id, kind, detail, created_at),
        )
        self.conn.commit()
        return cursor.lastrowid

    def _counts(self):
        return (
            self.conn.execute(
                "SELECT COUNT(*) FROM sandbox_violations").fetchone()[0],
            self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0],
            self.conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0],
            self.conn.execute(
                "SELECT COUNT(*) FROM runs").fetchone()[0],
        )

    def test_run_show_lists_recorded_violations(self):
        run_id = self._run("one.md")
        other_id = self._run("other.md")
        first_id = self._seed(
            run_id, "s1", "syscall",
            {"backend": "landlock", "tool": "echo", "signal": "SIGSYS"},
            "2026-12-19T05:00:00Z")
        second_id = self._seed(
            run_id, "s2", "launcher",
            {"backend": "job-object", "tool": "echo",
             "api": "CreateJobObjectW", "win32_error": 5},
            "2026-12-19T05:00:01Z")
        self._seed(
            other_id, "s9", "syscall",
            {"backend": "landlock", "tool": "echo", "signal": "SIGSYS"},
            "2026-12-19T05:00:02Z")
        before = self._counts()

        code, out, err = run_cli(
            ["--home", str(self.home), "run", "show", run_id])
        self.assertEqual(code, 0, err)
        self.assertIn("  violations: 2", out)
        self.assertIn(
            "    [syscall] step=s1 backend=landlock tool=echo "
            "signal=SIGSYS at=2026-12-19T05:00:00Z", out)
        self.assertIn(
            "    [launcher] step=s2 backend=job-object tool=echo "
            "api=CreateJobObjectW win32_error=5 at=2026-12-19T05:00:01Z", out)
        self.assertLess(out.index("step=s1"), out.index("step=s2"))
        self.assertNotIn("step=s9", out)
        self.assertEqual(out.count("[syscall]"), 1)

        alias_code, alias_out, alias_err = run_cli(
            ["--home", str(self.home), "show", run_id])
        self.assertEqual(alias_code, 0, alias_err)
        self.assertIn("  violations: 2", alias_out)
        self.assertIn("step=s1", alias_out)
        self.assertIn("step=s2", alias_out)
        self.assertNotIn("step=s9", alias_out)

        for argv in (["run", "show"], ["show"]):
            jcode, jout, jerr = run_cli(
                ["--home", str(self.home), "--json"] + argv + [run_id])
            self.assertEqual(jcode, 0, jerr)
            data = json.loads(jout)
            self.assertEqual(data["sandbox_violations"], [
                {
                    "id": first_id,
                    "step_id": "s1",
                    "kind": "syscall",
                    "detail": {"backend": "landlock", "tool": "echo",
                               "signal": "SIGSYS"},
                    "created_at": "2026-12-19T05:00:00Z",
                },
                {
                    "id": second_id,
                    "step_id": "s2",
                    "kind": "launcher",
                    "detail": {"backend": "job-object", "tool": "echo",
                               "api": "CreateJobObjectW", "win32_error": 5},
                    "created_at": "2026-12-19T05:00:01Z",
                },
            ])
        self.assertEqual(self._counts(), before)

    def test_run_show_renders_launcher_violation_detail(self):
        run_id = self._run()
        self._seed(
            run_id, "s1", "launcher",
            {"backend": "job-object", "tool": "echo",
             "api": "CreateJobObjectW", "win32_error": 5},
            "2026-12-19T05:10:00Z")
        code, out, err = run_cli(
            ["--home", str(self.home), "run", "show", run_id])
        self.assertEqual(code, 0, err)
        self.assertIn(
            "    [launcher] step=s1 backend=job-object tool=echo "
            "api=CreateJobObjectW win32_error=5 at=2026-12-19T05:10:00Z", out)
        jcode, jout, jerr = run_cli(
            ["--home", str(self.home), "--json", "show", run_id])
        self.assertEqual(jcode, 0, jerr)
        rows = json.loads(jout)["sandbox_violations"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["detail"], {
            "backend": "job-object", "tool": "echo",
            "api": "CreateJobObjectW", "win32_error": 5})

    def test_run_show_without_violations_output_unchanged(self):
        run_id = self._run()
        code, out, err = run_cli(
            ["--home", str(self.home), "run", "show", run_id])
        self.assertEqual(code, 0, err)
        self.assertNotIn("violations:", out)
        self.assertNotIn("[syscall]", out)
        self.assertNotIn("[launcher]", out)
        jcode, jout, jerr = run_cli(
            ["--home", str(self.home), "--json", "run", "show", run_id])
        self.assertEqual(jcode, 0, jerr)
        data = json.loads(jout)
        self.assertNotIn("sandbox_violations", data)
        expected = runtime.display_run(runtime.get_run(self.conn, run_id))
        self.assertEqual(data, expected)
        acode, aout, aerr = run_cli(
            ["--home", str(self.home), "show", run_id])
        self.assertEqual(acode, 0, aerr)
        self.assertNotIn("violations:", aout)

    def test_run_show_tolerates_pre_violation_schema(self):
        run_id = self._run()
        self.conn.execute("DROP TABLE sandbox_violations")
        self.conn.commit()
        code, out, err = run_cli(
            ["--home", str(self.home), "run", "show", run_id])
        self.assertEqual(code, 0, err)
        self.assertNotIn("violations:", out)
        jcode, jout, jerr = run_cli(
            ["--home", str(self.home), "--json", "show", run_id])
        self.assertEqual(jcode, 0, jerr)
        self.assertNotIn("sandbox_violations", json.loads(jout))
        acode, aout, aerr = run_cli(
            ["--home", str(self.home), "show", run_id])
        self.assertEqual(acode, 0, aerr)

        class _LockedConnection:
            def execute(self, *_args, **_kwargs):
                raise sqlite3.OperationalError("database is locked")

        with self.assertRaises(sqlite3.OperationalError):
            cli_module._load_sandbox_violations(_LockedConnection(), run_id)

    def test_run_show_ignores_unknown_detail_fields(self):
        run_id = self._run()
        self._seed(
            run_id, "s1", "syscall",
            {"backend": "landlock", "tool": "echo", "signal": "SIGSYS",
             "argv": ["cat", "/etc/passwd"], "stderr": "SECRET-STDERR",
             "path": "/home/x/secret.md"},
            "2026-12-19T05:20:00Z")
        self._seed(run_id, "s2", "launcher", {}, "2026-12-19T05:20:01Z")
        self._seed(run_id, "s3", "syscall", "not json",
                   "2026-12-19T05:20:02Z")
        self._seed(run_id, "s4", "launcher", '["x"]',
                   "2026-12-19T05:20:03Z")
        code, out, err = run_cli(
            ["--home", str(self.home), "run", "show", run_id])
        self.assertEqual(code, 0, err)
        self.assertIn("  violations: 4", out)
        self.assertIn(
            "    [syscall] step=s1 backend=landlock tool=echo "
            "signal=SIGSYS at=2026-12-19T05:20:00Z", out)
        self.assertIn("    [launcher] step=s2 at=2026-12-19T05:20:01Z", out)
        self.assertIn("    [syscall] step=s3 at=2026-12-19T05:20:02Z", out)
        self.assertIn("    [launcher] step=s4 at=2026-12-19T05:20:03Z", out)
        for secret in ("SECRET-STDERR", "/etc/passwd", "secret.md", "argv"):
            self.assertNotIn(secret, out)
        jcode, jout, jerr = run_cli(
            ["--home", str(self.home), "--json", "run", "show", run_id])
        self.assertEqual(jcode, 0, jerr)
        rows = json.loads(jout)["sandbox_violations"]
        self.assertEqual([row["detail"] for row in rows], [
            {"backend": "landlock", "tool": "echo", "signal": "SIGSYS"},
            {},
            {},
            {},
        ])
        self.assertEqual([row["step_id"] for row in rows],
                         ["s1", "s2", "s3", "s4"])
        for secret in ("SECRET-STDERR", "/etc/passwd", "secret.md", "argv"):
            self.assertNotIn(secret, jout)


if __name__ == "__main__":
    unittest.main()

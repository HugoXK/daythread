import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import runtime, sandbox
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.sandbox_profile import DEFAULT_PROFILE

BLOCK_KEYS = {"backend", "profile_sha256", "fs_read", "fs_write", "network_hosts", "limits"}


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


if __name__ == "__main__":
    unittest.main()

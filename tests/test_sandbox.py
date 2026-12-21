import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import runtime, sandbox, sandbox_profile
from daythread.db import connect, init_db, set_setting
from daythread.errors import SandboxUnsupported, ValidationError
from daythread.sandbox_profile import DEFAULT_PROFILE

HAS_SANDBOX = platform.system() == "Darwin" and shutil.which("sandbox-exec")
HAS_DOCKER = bool(shutil.which("docker"))
HAS_BWRAP = bool(shutil.which("bwrap"))


def _sandbox_image_available() -> bool:
    if not HAS_DOCKER:
        return False
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", "daythread:latest"],
            capture_output=True,
            timeout=30,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class SandboxTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_default_is_none(self):
        command = ["echo", "hi"]
        self.assertEqual(sandbox.wrap(command, self.conn, self.home), command)

    def test_unknown_backend(self):
        set_setting(self.conn, "sandbox.backend", "bogus")
        with self.assertRaises(Exception):
            sandbox.wrap(["echo"], self.conn, self.home)

    @unittest.skipUnless(HAS_SANDBOX, "sandbox-exec is not available")
    def test_profile_wraps_command(self):
        set_setting(self.conn, "sandbox.backend", "sandbox-exec")
        wrapped = sandbox.wrap(["echo", "hi"], self.conn, self.home, allow_network=False)
        self.assertEqual(wrapped[0], shutil.which("sandbox-exec"))
        self.assertEqual(wrapped[1], "-p")
        self.assertIn("deny network*", wrapped[2])
        self.assertIn(str(self.home.resolve()), wrapped[2])

    def test_bwrap_wrap(self):
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/bwrap"):
            set_setting(self.conn, "sandbox.backend", "bwrap")
            wrapped = sandbox.wrap(["echo", "hi"], self.conn, self.home, allow_network=False)
        self.assertEqual(wrapped[0], "/usr/bin/bwrap")
        self.assertIn("--unshare-net", wrapped)
        self.assertTrue(any(str(self.home.resolve()) in part for part in wrapped))

    def test_bwrap_accepts_env_allow_and_keeps_limit_fs_refusals(self):
        from daythread.sandbox_profile import SandboxProfile

        env_profile = SandboxProfile(env_allow=("DT_TOKEN",))
        limits = SandboxProfile(max_memory_mb=128)
        self.assertIsNone(sandbox.enforceability(env_profile, "bwrap"))
        self.assertIn("max_memory_mb", sandbox.enforceability(limits, "bwrap"))
        set_setting(self.conn, "sandbox.backend", "bwrap")
        with mock.patch("daythread.sandbox.shutil.which",
                        return_value="/usr/bin/bwrap"):
            plan = sandbox.wrap_plan(
                ["echo", "hi"], self.conn, self.home, profile=env_profile)
            self.assertEqual(plan.backend, "bwrap")
            with self.assertRaises(SandboxUnsupported) as caught:
                sandbox.wrap_plan(
                    ["echo", "hi"], self.conn, self.home, profile=limits)
            self.assertIn("max_memory_mb", str(caught.exception))
            narrowed = SandboxProfile(fs_write=("$HOME/out",))
            with self.assertRaises(SandboxUnsupported) as caught:
                sandbox.wrap_plan(
                    ["echo", "hi"], self.conn, self.home, profile=narrowed)
            self.assertIn("fs_write", str(caught.exception))
        set_setting(self.conn, "sandbox.backend", "landlock")
        set_setting(self.conn, "sandbox.fallback", "bwrap")
        with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=0), \
                mock.patch("daythread.sandbox.shutil.which",
                           return_value="/usr/bin/bwrap"):
            fallback = sandbox.wrap_plan(
                ["echo", "hi"], self.conn, self.home, profile=env_profile)
            self.assertEqual(fallback.backend, "bwrap")
            self.assertEqual(fallback.fallback_from, "landlock")
            with self.assertRaises(SandboxUnsupported) as caught:
                sandbox.wrap_plan(
                    ["echo", "hi"], self.conn, self.home, profile=limits)
            self.assertIn("max_memory_mb", str(caught.exception))

    def test_docker_wrap(self):
        if not shutil.which("docker"):
            self.skipTest("docker is not installed")
        set_setting(self.conn, "sandbox.backend", "docker")
        wrapped = sandbox.wrap(["echo", "hi"], self.conn, self.home, allow_network=False)
        self.assertEqual(wrapped[0], shutil.which("docker"))
        self.assertIn("--network", wrapped)
        self.assertEqual(wrapped[wrapped.index("--network") + 1], "none")
        self.assertTrue(any(str(self.home.resolve()) in part for part in wrapped))

    def test_docker_wrap_overrides_entrypoint_and_maps_python(self):
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/docker"):
            set_setting(self.conn, "sandbox.backend", "docker")
            wrapped = sandbox.wrap(
                [sys.executable, "-m", "daythread.tool_runner"],
                self.conn,
                self.home,
                allow_network=False,
            )
        self.assertEqual(wrapped[wrapped.index("--entrypoint") + 1], "")
        self.assertEqual(wrapped[wrapped.index("--network") + 1], "none")
        self.assertTrue(any(item.startswith("PYTHONPATH=") for item in wrapped))
        image_index = wrapped.index("daythread:latest")
        self.assertEqual(wrapped[image_index + 1], "python3")
        self.assertEqual(wrapped[image_index + 2], "-m")

    def test_docker_wrap_withholds_root_and_privilege_escalation(self):
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/docker"):
            set_setting(self.conn, "sandbox.backend", "docker")
            wrapped = sandbox.wrap(["echo", "hi"], self.conn, self.home)
        self.assertEqual(
            wrapped[wrapped.index("--security-opt") + 1], "no-new-privileges"
        )
        if hasattr(os, "getuid"):
            self.assertEqual(
                wrapped[wrapped.index("--user") + 1],
                "{}:{}".format(os.getuid(), os.getgid()),
            )
        self.assertIn("HOME={}".format(self.home.resolve()), wrapped)
        self.assertIn("USER=daythread", wrapped)

    def test_docker_wrap_keeps_non_python_commands(self):
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/docker"):
            set_setting(self.conn, "sandbox.backend", "docker")
            wrapped = sandbox.wrap(["/bin/sh", "-c", "echo hi"], self.conn, self.home)
        image_index = wrapped.index("daythread:latest")
        self.assertEqual(wrapped[image_index + 1], "/bin/sh")
        self.assertEqual(wrapped[image_index + 2], "-c")

    @unittest.skipUnless(HAS_SANDBOX, "sandbox-exec is not available")
    def test_shell_runs_in_sandbox(self):
        set_setting(self.conn, "sandbox.backend", "sandbox-exec")
        run = runtime.propose(self.conn, self.home, "shell.run", {"command": "echo sandboxed"})
        self.assertEqual(run["state"], "pending_approval")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")
        executed = [step for step in run["steps"] if step["kind"] == "executed"][0]
        self.assertIn("sandboxed", executed["payload"]["data"]["stdout"])

    @unittest.skipUnless(HAS_BWRAP, "bwrap is not installed")
    def test_bwrap_shell_runs_in_sandbox(self):
        set_setting(self.conn, "sandbox.backend", "bwrap")
        run = runtime.propose(
            self.conn, self.home, "shell.run", {"command": "echo bwrap-sandboxed"}
        )
        self.assertEqual(run["state"], "pending_approval")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")
        executed = [step for step in run["steps"] if step["kind"] == "executed"][0]
        self.assertIn("bwrap-sandboxed", executed["payload"]["data"]["stdout"])

    @unittest.skipUnless(HAS_BWRAP, "bwrap is not installed")
    def test_bwrap_shell_env_allow_runs_in_sandbox(self):
        from daythread import tools
        from daythread.sandbox_profile import SandboxProfile

        profile = SandboxProfile(env_allow=("DT_TOKEN",))
        real_popen = subprocess.Popen
        bwrap = shutil.which("bwrap")
        captured = []

        def _popen(args, *pargs, **kwargs):
            argv = list(args)
            if argv and argv[0] == bwrap:
                captured.append(dict(kwargs.get("env") or {}))
            return real_popen(args, *pargs, **kwargs)

        set_setting(self.conn, "sandbox.backend", "bwrap")
        with mock.patch.object(tools.TOOLS["shell.run"], "sandbox_profile", profile), \
                mock.patch.dict(os.environ,
                                {"DT_TOKEN": "s3cret-canary",
                                 "DT_CANARY": "must-not-pass"}, clear=False), \
                mock.patch.object(subprocess, "Popen", side_effect=_popen):
            run = runtime.propose(
                self.conn, self.home, "shell.run",
                {"command": "echo bwrap-env-allow-ok"})
            run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")
        executed = [step for step in run["steps"]
                    if step["kind"] == "executed"][0]
        self.assertIn("bwrap-env-allow-ok",
                      executed["payload"]["data"]["stdout"])
        self.assertEqual(len(captured), 1)
        env = captured[0]
        self.assertEqual(env.get("DT_TOKEN"), "s3cret-canary")
        self.assertNotIn("DT_CANARY", env)
        allowed = set(sandbox.BASE_ENV) | {
            "HOME", "TMPDIR", "PYTHONDONTWRITEBYTECODE", "DT_TOKEN"}
        self.assertTrue(set(env) <= allowed)

    @unittest.skipUnless(_sandbox_image_available(), "daythread:latest image is not built")
    def test_docker_shell_runs_in_sandbox(self):
        set_setting(self.conn, "sandbox.backend", "docker")
        run = runtime.propose(
            self.conn, self.home, "shell.run", {"command": "echo docker-sandboxed"}
        )
        self.assertEqual(run["state"], "pending_approval")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")
        executed = [step for step in run["steps"] if step["kind"] == "executed"][0]
        self.assertIn("docker-sandboxed", executed["payload"]["data"]["stdout"])

    @unittest.skipUnless(
        _sandbox_image_available() and hasattr(os, "getuid"),
        "docker or the daythread:latest image is not available",
    )
    def test_docker_runs_as_the_caller_user(self):
        set_setting(self.conn, "sandbox.backend", "docker")
        wrapped = sandbox.wrap(
            ["sh", "-c", "id -u; id -g; echo $HOME; echo $USER"],
            self.conn,
            self.home,
            allow_network=False,
        )
        self.assertEqual(
            wrapped[wrapped.index("--user") + 1],
            "{}:{}".format(os.getuid(), os.getgid()),
        )
        completed = subprocess.run(wrapped, capture_output=True, text=True, timeout=60)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            completed.stdout.strip().splitlines(),
            [
                str(os.getuid()),
                str(os.getgid()),
                str(self.home.resolve()),
                "daythread",
            ],
        )

    @unittest.skipUnless(
        _sandbox_image_available() and hasattr(os, "getuid"),
        "docker or the daythread:latest image is not available",
    )
    def test_docker_home_writes_are_owned_by_the_caller(self):
        set_setting(self.conn, "sandbox.backend", "docker")
        target = self.home.resolve() / "sandbox" / "sandbox-owned.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
        wrapped = sandbox.wrap(
            ["touch", str(target)], self.conn, self.home, allow_network=False
        )
        completed = subprocess.run(wrapped, capture_output=True, text=True, timeout=60)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        stat = target.stat()
        self.assertEqual((stat.st_uid, stat.st_gid), (os.getuid(), os.getgid()))


class SandboxEnforceabilityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _plan(self, profile, allow_network=True):
        set_setting(self.conn, "sandbox.backend", "job-object")
        return sandbox.wrap_plan([sys.executable, "-m", "daythread.tool_runner"],
                                 self.conn, self.home, profile=profile,
                                 allow_network=allow_network)

    def test_job_object_backend_refuses_declared_dimensions_and_is_windows_only(self):
        from daythread.errors import SandboxUnsupported, ValidationError
        from daythread.sandbox_profile import DEFAULT_PROFILE, SandboxProfile

        limits = SandboxProfile(max_memory_mb=128, max_cpu_seconds=2, max_processes=4)
        self.assertIsNone(sandbox.enforceability(DEFAULT_PROFILE, "job-object"))
        self.assertIsNone(sandbox.enforceability(limits, "job-object"))
        for profile, field in ((SandboxProfile(fs_read=("$HOME",)), "fs_read"),
                               (SandboxProfile(fs_write=("$HOME",)), "fs_write"),
                               (SandboxProfile(network_hosts=()), "network_hosts")):
            with self.subTest(field=field):
                self.assertIn(field, sandbox.enforceability(profile, "job-object"))
        with mock.patch("daythread.sandbox.platform.system", return_value="Linux"):
            with self.assertRaises(ValidationError) as caught:
                self._plan(limits)
            self.assertIn("Windows", str(caught.exception))
            with self.assertRaises(SandboxUnsupported) as refused:
                self._plan(SandboxProfile(fs_read=("$HOME",)))
            self.assertIn("fs_read", str(refused.exception))

    def test_enforceability_forwards_allow_network_to_job_object(self):
        from daythread import sandbox_windows
        from daythread.sandbox_profile import DEFAULT_PROFILE, SandboxProfile

        self.assertIsNone(sandbox.enforceability(DEFAULT_PROFILE, "job-object"))
        denied = sandbox.enforceability(
            DEFAULT_PROFILE, "job-object", allow_network=False)
        self.assertIsNotNone(denied)
        self.assertIn("network", denied)
        self.assertIn("allow_network=False", denied)
        limits = SandboxProfile(
            max_memory_mb=128, max_cpu_seconds=2, max_processes=4)
        profiles = [
            DEFAULT_PROFILE,
            limits,
            SandboxProfile(fs_read=("$HOME",)),
            SandboxProfile(fs_write=("$HOME",)),
            SandboxProfile(network_hosts=()),
            SandboxProfile(network_hosts=("example.com",)),
        ]
        for profile in profiles:
            for allow_network in (True, False):
                with self.subTest(profile=str(profile),
                                  allow_network=allow_network):
                    self.assertEqual(
                        sandbox.enforceability(
                            profile, "job-object", allow_network=allow_network),
                        sandbox_windows.refusal(
                            profile, allow_network=allow_network),
                    )

    def test_job_object_accepts_env_allow_in_plan(self):
        from daythread.sandbox_profile import SandboxProfile

        profile = SandboxProfile(env_allow=("DT_TOKEN",))
        self.assertIsNone(sandbox.enforceability(profile, "job-object"))
        with mock.patch("daythread.sandbox.platform.system", return_value="Windows"), \
                mock.patch.dict(os.environ, {"DT_TOKEN": "s3cret",
                                             "DT_CANARY": "no"}, clear=False):
            plan = self._plan(profile)
        self.assertEqual(plan.backend, "job-object")
        env = plan.environment()
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        self.assertNotIn("DT_CANARY", env)
        self.assertEqual(env["HOME"], str(self.home.resolve()))
        self.assertEqual(env["TMPDIR"], str((self.home / "tmp").resolve()))
        allowed = set(sandbox.BASE_ENV) | {
            "HOME", "TMPDIR", "PYTHONDONTWRITEBYTECODE", "DT_TOKEN"}
        self.assertTrue(set(env) <= allowed)


class SandboxFallbackTest(unittest.TestCase):
    STEP = ["echo", "hi"]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "sandbox.backend", "landlock")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _fallback_plan(self, profile=None, *, abi=0):
        set_setting(self.conn, "sandbox.fallback", "bwrap")
        with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=abi), \
                mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/bwrap"):
            return sandbox.wrap_plan(
                list(self.STEP), self.conn, self.home, profile=profile)

    def test_landlock_unavailable_falls_back_to_bwrap_only_when_configured(self):
        with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=0), \
                mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/bwrap"):
            with self.assertRaises(SandboxUnsupported) as caught:
                sandbox.wrap_plan(self.STEP, self.conn, self.home)
            self.assertIn("ABI", str(caught.exception))
            for value in ("none", "off", ""):
                set_setting(self.conn, "sandbox.fallback", value)
                with self.assertRaises(SandboxUnsupported):
                    sandbox.wrap_plan(self.STEP, self.conn, self.home)
            set_setting(self.conn, "sandbox.fallback", "bwrap")
            plan = sandbox.wrap_plan(self.STEP, self.conn, self.home)
        self.assertEqual(plan.backend, "bwrap")
        self.assertEqual(plan.argv[0], "/usr/bin/bwrap")
        self.assertEqual(plan.fallback_from, "landlock")
        self.assertIn("ABI", plan.fallback_reason)
        resolved = sandbox_profile.effective(None)
        expected = hashlib.sha256(json.dumps(
            {"backend": "bwrap", "profile": resolved.to_dict()},
            sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        self.assertEqual(plan.profile_sha256, expected)
        self.assertNotEqual(plan.profile_sha256,
                            sandbox._profile_sha256("landlock", resolved))

    def test_fallback_respects_abi_four_for_declared_no_egress(self):
        profile = sandbox_profile.SandboxProfile(network_hosts=())
        set_setting(self.conn, "sandbox.fallback", "bwrap")
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/bwrap"):
            with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=3):
                plan = sandbox.wrap_plan(self.STEP, self.conn, self.home,
                                         profile=profile, allow_network=True)
            self.assertEqual(plan.backend, "bwrap")
            self.assertIn("--unshare-net", plan.argv)
            self.assertEqual(plan.fallback_from, "landlock")
            with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=4), \
                    mock.patch("daythread.sandbox_linux.confine_argv",
                               return_value=["/usr/bin/landlock-runner"]) as confined:
                kept = sandbox.wrap_plan(self.STEP, self.conn, self.home,
                                         profile=profile, allow_network=True)
            self.assertEqual(kept.backend, "landlock")
            self.assertIsNone(kept.fallback_from)
            self.assertEqual(kept.argv[0], "/usr/bin/landlock-runner")
            confined.assert_called_once()
            set_setting(self.conn, "sandbox.fallback", "")
            with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=3):
                with self.assertRaises(SandboxUnsupported) as caught:
                    sandbox.wrap_plan(self.STEP, self.conn, self.home,
                                      profile=profile, allow_network=True)
            self.assertIn("ABI 4", str(caught.exception))

    def test_fallback_refuses_when_bwrap_cannot_express_the_profile(self):
        set_setting(self.conn, "sandbox.fallback", "bwrap")
        for profile in (
            sandbox_profile.SandboxProfile(fs_write=("$HOME/out",)),
            sandbox_profile.SandboxProfile(max_memory_mb=512),
        ):
            with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=0), \
                    mock.patch("daythread.sandbox.shutil.which",
                               return_value="/usr/bin/bwrap"):
                with self.assertRaises(SandboxUnsupported):
                    sandbox.wrap_plan(self.STEP, self.conn, self.home, profile=profile)
        with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=0), \
                mock.patch("daythread.sandbox.shutil.which", return_value=None):
            with self.assertRaises(ValidationError) as caught:
                sandbox.wrap_plan(self.STEP, self.conn, self.home)
        self.assertEqual(str(caught.exception), "bubblewrap (bwrap) is not installed")

    def test_available_landlock_refusal_does_not_fall_back(self):
        set_setting(self.conn, "sandbox.fallback", "bwrap")
        profile = sandbox_profile.SandboxProfile(fs_write=("$HOME/out",))
        with mock.patch("daythread.sandbox_linux.landlock_abi", return_value=4), \
                mock.patch("daythread.sandbox.shutil.which",
                           return_value="/usr/bin/bwrap") as which:
            with self.assertRaises(SandboxUnsupported) as caught:
                sandbox.wrap_plan(self.STEP, self.conn, self.home, profile=profile)
        self.assertIn("landlock", str(caught.exception))
        which.assert_not_called()

    def test_unknown_fallback_value_is_refused_before_a_plan(self):
        set_setting(self.conn, "sandbox.fallback", "docker")
        for backend_name in ("landlock", "none", "bwrap", "docker"):
            with self.subTest(backend=backend_name):
                set_setting(self.conn, "sandbox.backend", backend_name)
                with mock.patch("daythread.sandbox.shutil.which",
                                side_effect=AssertionError("argv must not be built")) as which:
                    with self.assertRaises(ValidationError) as caught:
                        sandbox.wrap_plan(self.STEP, self.conn, self.home)
                self.assertEqual(str(caught.exception),
                                 "unknown sandbox fallback: docker")
                which.assert_not_called()

    def test_fallback_plan_records_bwrap_hash_and_optional_keys(self):
        plan = self._fallback_plan()
        record = plan.record()
        self.assertEqual(set(record), {
            "backend", "profile_sha256", "fs_read", "fs_write",
            "network_hosts", "limits", "fallback_from", "fallback_reason"})
        self.assertEqual(record["backend"], "bwrap")
        self.assertEqual(record["fallback_from"], "landlock")
        self.assertIn("ABI", record["fallback_reason"])
        self.assertEqual(record["profile_sha256"], plan.profile_sha256)
        plain = sandbox.SandboxPlan(
            backend="none", argv=("echo", "hi"), profile=DEFAULT_PROFILE,
            profile_sha256="0" * 64)
        self.assertEqual(set(plain.record()), {
            "backend", "profile_sha256", "fs_read", "fs_write",
            "network_hosts", "limits"})

    def test_note_fallback_records_audit_and_metric_and_is_a_noop_otherwise(self):
        plan = self._fallback_plan()
        sandbox.note_fallback(self.conn, plan, "run-fb:s1", "shell.run")
        rows = self.conn.execute(
            "SELECT actor, target, detail FROM audit "
            "WHERE action = 'sandbox.fallback'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "agent")
        self.assertEqual(rows[0]["target"], "run-fb:s1")
        self.assertEqual(json.loads(rows[0]["detail"]), {
            "requested": "landlock", "backend": "bwrap",
            "tool": "shell.run", "reason": plan.fallback_reason})
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'sandbox.fallbacks'").fetchone()
        self.assertEqual(metric["value"], 1.0)
        plain = sandbox.SandboxPlan(
            backend="none", argv=("echo", "hi"), profile=DEFAULT_PROFILE,
            profile_sha256="0" * 64)
        sandbox.note_fallback(self.conn, plain, "run-fb:s2", "echo")
        count = self.conn.execute(
            "SELECT COUNT(*) AS n FROM audit "
            "WHERE action = 'sandbox.fallback'").fetchone()["n"]
        self.assertEqual(count, 1)
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'sandbox.fallbacks'").fetchone()
        self.assertEqual(metric["value"], 1.0)

    def test_run_isolated_notes_fallback_before_spawn_and_counts_bwrap(self):
        plan = self._fallback_plan()

        class _Proc:
            returncode = 0
            stdout = io.StringIO(json.dumps({"ok": True, "result": {"summary": "hi"}}))
            stderr = io.StringIO("")

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                pass

            def kill(self):
                pass

        step = {"id": "s1", "tool": "echo", "args": {"text": "hi"}}
        with mock.patch.object(runtime.sandbox, "wrap_plan", return_value=plan), \
                mock.patch.object(runtime.subprocess, "Popen", return_value=_Proc()):
            isolated = runtime._run_isolated(
                self.conn, self.home, "run-fb", step, 5.0)
        self.assertEqual(isolated.record["backend"], "bwrap")
        self.assertEqual(isolated.record["fallback_from"], "landlock")
        rows = self.conn.execute(
            "SELECT target, detail FROM audit "
            "WHERE action = 'sandbox.fallback'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "run-fb:s1")
        self.assertEqual(json.loads(rows[0]["detail"])["tool"], "echo")
        metrics = dict(self.conn.execute(
            "SELECT name, value FROM metrics "
            "WHERE name LIKE 'sandbox.%'").fetchall())
        self.assertEqual(metrics.get("sandbox.fallbacks"), 1.0)
        self.assertEqual(metrics.get("sandbox.starts.bwrap"), 1.0)
        self.assertNotIn("sandbox.starts.landlock", metrics)
        unsupported = self.conn.execute(
            "SELECT COUNT(*) AS n FROM audit "
            "WHERE action = 'sandbox.unsupported'").fetchone()["n"]
        self.assertEqual(unsupported, 0)


if __name__ == "__main__":
    unittest.main()

import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import runtime, sandbox
from daythread.db import connect, init_db, set_setting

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
                               (SandboxProfile(env_allow=("PATH",)), "env_allow"),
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
            SandboxProfile(env_allow=("PATH",)),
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


if __name__ == "__main__":
    unittest.main()

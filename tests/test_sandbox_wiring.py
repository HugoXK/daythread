"""The run path uses the declared profile (#299).

Nothing here needs a Mac or a Docker daemon: the argv the run path would spawn
is asserted directly, and the one test needing a kernel feature (landlock)
skips with a reason rather than mocking it.
"""

import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import List
from unittest import mock

from daythread import runtime, sandbox
from daythread.db import connect, init_db, set_setting
from daythread.errors import SandboxUnsupported, ValidationError
from daythread.sandbox_profile import DEFAULT_PROFILE, SandboxProfile

LINUX = platform.system() == "Linux"
PACKAGE_ROOT = str(Path(__file__).resolve().parent.parent)
# An ABI below 4 cannot deny egress, so the landlock backend refuses to spawn.
try:
    from daythread import sandbox_linux

    ABI = sandbox_linux.landlock_abi() if LINUX else 0
except Exception:  # pragma: no cover - a platform without the module
    ABI = 0

BACKENDS = ("docker", "sandbox-exec", "bwrap", "landlock")
WHICH = {
    "docker": "/usr/bin/docker",
    "sandbox-exec": "/usr/bin/sandbox-exec",
    "bwrap": "/usr/bin/bwrap",
}


class SandboxWiringTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name).resolve()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _plan(self, backend, command=("echo", "hi"), **kwargs):
        set_setting(self.conn, "sandbox.backend", backend)
        with mock.patch("daythread.sandbox.shutil.which",
                        side_effect=lambda name: WHICH.get(name)), \
                mock.patch("daythread.sandbox.platform.system",
                           return_value="Darwin" if backend == "sandbox-exec" else "Linux"):
            return sandbox.wrap_plan(list(command), self.conn, self.home, **kwargs)

    def test_network_true_undeclared_matches_today_argv(self):
        """The network half that breaks if the profile is read naively.

        The one addition is the step temp (``TMPDIR``), which every backend now
        gets; the network flag, mounts and daemon flags are today's.
        """
        docker = list(self._plan("docker").argv)
        expected = [
            "/usr/bin/docker", "run", "--rm",
            "--security-opt", "no-new-privileges", "--network", "bridge",
            "--read-only", "--tmpfs", "/tmp", "--entrypoint", "",
            "-v", "{}:{}".format(self.home, self.home),
            "-v", "{}:{}:ro".format(PACKAGE_ROOT, PACKAGE_ROOT),
            "-w", PACKAGE_ROOT, "-e", "DAYTHREAD_HOME={}".format(self.home),
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONPATH={}".format(PACKAGE_ROOT),
            "-e", "HOME={}".format(self.home), "-e", "USER=daythread",
            "-e", "TMPDIR={}".format(self.home / "tmp"),
            "daythread:latest", "echo", "hi",
        ]
        if hasattr(os, "getuid"):
            expected[3:3] = ["--user", "{}:{}".format(os.getuid(), os.getgid())]
        self.assertEqual(docker, expected)

        bwrap = list(self._plan("bwrap").argv)
        self.assertEqual(
            bwrap,
            ["/usr/bin/bwrap", "--die-with-parent", "--ro-bind", "/", "/",
             "--bind", str(self.home), str(self.home), "--dev", "/dev",
             "--proc", "/proc", "--tmpfs", "/tmp", "echo", "hi"],
        )

        seatbelt = list(self._plan("sandbox-exec").argv)
        policy = seatbelt[2]
        self.assertEqual(seatbelt[1], "-p")
        # Undeclared keeps today's allow-by-default base and its egress; only a
        # declared profile may narrow it, and this slice adds no new base.
        self.assertIn("(allow default)", policy)
        self.assertNotIn("(deny network*)", policy)

    def test_declared_empty_hosts_denies_egress(self):
        declared = SandboxProfile(network_hosts=())
        docker = list(self._plan("docker", profile=declared).argv)
        self.assertEqual(docker[docker.index("--network") + 1], "none")
        bwrap = list(self._plan("bwrap", profile=declared).argv)
        self.assertIn("--unshare-net", bwrap)
        seatbelt = self._plan("sandbox-exec", profile=declared).argv[2]
        self.assertIn("(deny network*)", seatbelt)
        spec = json.loads(self._plan("landlock", profile=declared).argv[4])
        self.assertEqual(spec["ports"], [])

    def test_allow_network_false_beats_declared_hosts(self):
        """A profile never widens the legacy floor, so this must not refuse."""
        hosts = SandboxProfile(network_hosts=("api.example.com",))
        docker = list(self._plan("docker", profile=hosts, allow_network=False).argv)
        self.assertEqual(docker[docker.index("--network") + 1], "none")
        seatbelt = self._plan("sandbox-exec", profile=hosts, allow_network=False).argv[2]
        self.assertIn("(deny network*)", seatbelt)
        spec = json.loads(
            self._plan("landlock", profile=hosts, allow_network=False).argv[4])
        self.assertEqual(spec["ports"], [])

    def test_declared_hosts_fail_closed_on_every_backend(self):
        hosts = SandboxProfile(network_hosts=("api.example.com",))
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                with self.assertRaises(SandboxUnsupported) as caught:
                    self._plan(backend, profile=hosts)
                self.assertIn("host allowlist", str(caught.exception))

    def test_the_run_path_never_spawns_a_refused_profile(self):
        hosts = SandboxProfile(network_hosts=("api.example.com",))
        step = {"id": "s1", "tool": "message.send", "args": {"to": "a@example.com"}}
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                set_setting(self.conn, "sandbox.backend", backend)
                with mock.patch("daythread.sandbox.shutil.which", return_value="/bin/true"), \
                        mock.patch("daythread.runtime.subprocess.Popen") as popen:
                    with self.assertRaises(SandboxUnsupported):
                        runtime._run_isolated(self.conn, self.home, "run-hosts",
                                              step, 5.0, profile=hosts)
                    popen.assert_not_called()
        rows = self.conn.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'sandbox.unsupported'").fetchone()
        self.assertEqual(rows[0], len(BACKENDS))

    def test_unknown_backend_raises_validation_error(self):
        set_setting(self.conn, "sandbox.backend", "bogus")
        with self.assertRaises(ValidationError) as caught:
            sandbox.wrap_plan(["echo"], self.conn, self.home)
        self.assertIn("unknown sandbox backend", str(caught.exception))

    def test_profile_paths_resolve_under_home_or_step_temp(self):
        resolved = sandbox.resolve_paths(
            ("$HOME/notes", "$TMP/scratch", str(self.home / "abs")),
            self.home, self.home / "step", "fs_read")
        self.assertEqual(resolved, (self.home / "notes", self.home / "step" / "scratch",
                                    self.home / "abs"))
        with self.assertRaises(ValidationError) as caught:
            sandbox.resolve_paths(("/etc/passwd",), self.home, self.home / "step", "fs_read")
        self.assertIn("outside $HOME and $TMP", str(caught.exception))

    def test_network_hosts_tristate_json(self):
        self.assertIsNone(SandboxProfile.from_dict({}).network_hosts)
        self.assertIsNone(SandboxProfile.from_dict({"network_hosts": None}).network_hosts)
        self.assertEqual(SandboxProfile.from_dict({"network_hosts": []}).network_hosts, ())
        self.assertEqual(
            SandboxProfile.from_dict({"network_hosts": ["api.example.com"]}).network_hosts,
            ("api.example.com",),
        )
        self.assertIsNone(DEFAULT_PROFILE.network_hosts)
        self.assertIsNone(DEFAULT_PROFILE.to_dict()["network_hosts"])
        with self.assertRaises(ValidationError):
            SandboxProfile.from_dict({"network_hosts": ["*"]})

    def test_env_is_base_names_plus_env_allow_only(self):
        profile = SandboxProfile(env_allow=("DT_TOKEN",))
        with mock.patch.dict(os.environ, {"DT_TOKEN": "s3cret", "DT_CANARY": "no"}, clear=False):
            plan = self._plan("docker", profile=profile)
        env = plan.environment()
        self.assertEqual(env["HOME"], str(self.home))
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        self.assertNotIn("DT_CANARY", env)
        self.assertIn("PATH", env)
        # The legacy backend keeps inheriting the parent environment.
        self.assertIsNone(self._plan("none").env)

    def test_docker_emits_the_declared_limits_and_env_names(self):
        profile = SandboxProfile(max_memory_mb=256, max_processes=16,
                                 env_allow=("DT_TOKEN",))
        docker = list(self._plan("docker", profile=profile).argv)
        self.assertEqual(docker[docker.index("--memory") + 1], "256m")
        self.assertEqual(docker[docker.index("--pids-limit") + 1], "16")
        self.assertIn("DT_TOKEN", docker)
        self.assertFalse([item for item in docker if item.startswith("DT_TOKEN=")])
        self.assertNotIn("--cpus", docker)

    def test_docker_refuses_the_limit_it_cannot_express(self):
        profile = SandboxProfile(max_cpu_seconds=30)
        with self.assertRaises(SandboxUnsupported) as caught:
            self._plan("docker", profile=profile)
        self.assertIn("max_cpu_seconds", str(caught.exception))
        self.assertIn("refused rather than run unenforced", str(caught.exception))
        self.assertEqual(sandbox.enforceability(profile, "docker"),
                         "docker cannot enforce max_cpu_seconds")
        # A CPU cap refuses the run even when the other two limits and the
        # env allow-list are expressible: never a partially enforced step.
        mixed = SandboxProfile(max_memory_mb=256, max_processes=16,
                               max_cpu_seconds=30, env_allow=("DT_TOKEN",))
        with self.assertRaises(SandboxUnsupported):
            self._plan("docker", profile=mixed)

    def test_docker_plan_with_memory_pids_and_env_runs_enforced(self):
        profile = SandboxProfile(max_memory_mb=256, max_processes=16,
                                 env_allow=("DT_TOKEN",))
        with mock.patch.dict(os.environ, {"DT_TOKEN": "s3cret"}, clear=False):
            plan = self._plan("docker", profile=profile)
        self.assertIsNone(sandbox.enforceability(profile, "docker"))
        docker = list(plan.argv)
        self.assertEqual(docker[docker.index("--memory") + 1], "256m")
        self.assertEqual(docker[docker.index("--pids-limit") + 1], "16")
        self.assertEqual([docker[i + 1] for i, item in enumerate(docker)
                          if item == "-e" and docker[i + 1] == "DT_TOKEN"],
                         ["DT_TOKEN"])
        env = plan.environment()
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        # The run path passes its own ``step_temp=``; a bare plan still gets a
        # temp inside the run home, never one inherited from the environment.
        self.assertTrue(env["TMPDIR"].startswith(str(self.home / "tmp")))

    def test_docker_client_keeps_its_daemon_connection(self):
        profile = SandboxProfile(env_allow=("DT_TOKEN",))
        with mock.patch.dict(os.environ, {"DOCKER_HOST": "unix:///run/d.sock",
                                          "DT_TOKEN": "s3cret", "DT_CANARY": "no"}):
            docker = self._plan("docker", profile=profile)
            direct = self._plan("sandbox-exec", profile=profile)
        env = docker.environment()
        self.assertEqual(env["DOCKER_HOST"], "unix:///run/d.sock")
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        self.assertNotIn("DT_CANARY", env)
        # The container env is the argv's -e set; the client keeps only its
        # own daemon connection, so a direct-spawn backend gets neither.
        self.assertIn("DT_TOKEN", docker.argv)
        self.assertNotIn("DOCKER_HOST", direct.environment())

    def test_the_step_temp_is_the_callers_not_the_environments(self):
        with mock.patch.dict(os.environ, {"TMPDIR": "/etc"}, clear=False):
            with self.assertRaises(ValidationError) as caught:
                self._plan("docker", profile=SandboxProfile(fs_write=("/etc/shadow",)))
        self.assertIn("outside $HOME", str(caught.exception))
        step = self.home / "step-temp"
        step.mkdir()
        self.assertEqual(
            self._plan("docker", step_temp=step).environment()["TMPDIR"], str(step))
        default = self._plan("docker")
        self.assertEqual(default.environment()["TMPDIR"], str(self.home / "tmp"))
        self.assertTrue((self.home / "tmp").is_dir())

    def test_a_step_temp_outside_home_or_missing_is_refused(self):
        for bad in (Path("/etc"), self.home / "missing"):
            with self.subTest(temp=str(bad)):
                with self.assertRaises(ValidationError) as caught:
                    self._plan("docker", step_temp=bad)
                self.assertIn("step temp", str(caught.exception))

    def test_a_step_gets_a_private_temp_directory_that_is_removed(self):
        step = {"id": "s1", "tool": "message.send", "args": {"to": "a@example.com"}}
        seen: List[dict] = []

        class _Proc:
            returncode = 0

            def communicate(self, timeout=None):
                return json.dumps({"ok": True, "result": {"summary": "ok"}}), ""

        def _popen(argv, **kwargs):
            seen.append(kwargs.get("env") or {})
            return _Proc()

        set_setting(self.conn, "sandbox.backend", "docker")
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/docker"), \
                mock.patch("daythread.runtime.subprocess.Popen", side_effect=_popen):
            for key in ("run-a", "run-b"):
                self.assertIsNotNone(
                    runtime._run_isolated(self.conn, self.home, key, step, 5.0))
        temps = [env["TMPDIR"] for env in seen]
        self.assertEqual(len(set(temps)), 2)
        for temp in temps:
            self.assertTrue(temp.startswith(str(self.home / "tmp" / "steps")))
            self.assertFalse(Path(temp).exists())

    def test_enforceability_matrix_is_the_refusal_the_plan_gives(self):
        hosts = SandboxProfile(network_hosts=("api.example.com",))
        limits = SandboxProfile(max_memory_mb=64)
        self.assertIsNone(sandbox.enforceability(DEFAULT_PROFILE, "docker"))
        self.assertIn("host allowlist", sandbox.enforceability(hosts, "docker"))
        self.assertIn("max_memory_mb", sandbox.enforceability(limits, "bwrap"))
        self.assertIsNone(sandbox.enforceability(limits, "docker"))
        self.assertIn("unknown sandbox backend",
                      sandbox.enforceability(DEFAULT_PROFILE, "bogus"))
        self.assertIsNone(sandbox.enforceability(hosts, "none"))

    def test_a_file_surface_narrower_than_home_is_refused_by_name(self):
        """A home-wide surface cannot honour a narrower declaration.

        ``sandbox-exec``/``docker``/``bwrap`` hand the child the whole run home
        read-write, so a declared no-write, a subdirectory grant or any read
        root would be widened instead of enforced. The refusal is the same
        string ``enforceability`` prints and the plan raises.
        """
        cases = (
            (SandboxProfile(fs_write=()), "fs_write"),
            (SandboxProfile(fs_write=("$HOME/out",)), "fs_write"),
            (SandboxProfile(fs_read=("$HOME/notes",)), "fs_read"),
        )
        for backend in ("docker", "bwrap", "sandbox-exec"):
            for profile, field in cases:
                with self.subTest(backend=backend, field=field):
                    reason = sandbox.enforceability(profile, backend)
                    self.assertIn(field, reason)
                    self.assertIn("refused rather than run unenforced", reason)
                    with self.assertRaises(SandboxUnsupported) as caught:
                        self._plan(backend, profile=profile)
                    self.assertIn(field, str(caught.exception))
        # The declared default is the legacy surface, and landlock really does
        # enforce a narrowed declaration, so neither is refused.
        self.assertIsNone(sandbox.enforceability(DEFAULT_PROFILE, "docker"))
        self.assertIsNone(
            sandbox.enforceability(SandboxProfile(fs_write=("$HOME/out",)), "landlock"))

    def test_env_allow_cannot_take_over_a_plan_name(self):
        for name in ("DAYTHREAD_HOME", "HOME", "PYTHONPATH", "TMPDIR", "USER"):
            with self.subTest(name=name):
                with self.assertRaises(ValidationError) as caught:
                    SandboxProfile(env_allow=(name,))
                self.assertIn("env_allow", str(caught.exception))
                self.assertIn(name, str(caught.exception))

    def test_docker_gives_the_container_its_step_temp(self):
        step = self.home / "step-temp"
        step.mkdir()
        docker = list(self._plan("docker", step_temp=step).argv)
        values = [docker[i + 1] for i, item in enumerate(docker) if item == "-e"]
        self.assertIn("TMPDIR={}".format(step), values)
        # The step temp lives under the home mount, so the container can write
        # to it without a second mount or the host environment's TMPDIR.
        self.assertTrue(str(step).startswith(str(self.home) + os.sep))

    @unittest.skipUnless(LINUX and ABI >= 1, "landlock ABI 1+ required")
    def test_landlock_backend_is_selectable_and_confines(self):
        set_setting(self.conn, "sandbox.backend", "landlock")
        target = self.home / "confined.txt"
        plan = sandbox.wrap_plan(
            [sys.executable, "-c",
             "import sys\n"
             "open(sys.argv[1], 'w').write('inside')\n"
             "print('ran')\n",
             str(target)],
            self.conn, self.home)
        self.assertEqual(plan.backend, "landlock")
        completed = subprocess.run(
            list(plan.argv), capture_output=True, text=True, timeout=120,
            cwd=PACKAGE_ROOT, env=plan.environment())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("ran", completed.stdout)
        self.assertEqual(target.read_text(), "inside")
        # A read outside the allowlist proves the ruleset reached the child:
        # the same command reads this file fine without confinement.
        probe = [sys.executable, "-c", "print(open('/etc/passwd').read())"]
        denied = subprocess.run(
            list(sandbox.wrap_plan(probe, self.conn, self.home).argv),
            capture_output=True, text=True, timeout=120, cwd=PACKAGE_ROOT,
            env=plan.environment())
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("PermissionError", denied.stderr)

    def test_doctor_reports_the_resolved_backend_and_per_tool_refusals(self):
        import io
        from contextlib import redirect_stdout

        from daythread.cli import main

        set_setting(self.conn, "sandbox.backend", "bwrap")
        out = io.StringIO()
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/bwrap"), \
                redirect_stdout(out):
            main(["--home", str(self.home), "doctor"])
        self.assertIn("sandbox:     bwrap", out.getvalue())
        self.assertIn("sandbox_tools:", out.getvalue())


if __name__ == "__main__":
    unittest.main()

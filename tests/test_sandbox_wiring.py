"""The run path uses the declared profile (#299).

Everything here runs without a Mac or a Docker daemon: the argv the run path
would spawn is asserted directly, and the one test that needs a kernel feature
(the landlock backend) skips with a reason rather than mocking it.
"""

import io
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
            "--security-opt", "no-new-privileges",
            "--network", "bridge",
            "--read-only", "--tmpfs", "/tmp", "--entrypoint", "",
            "-v", "{}:{}".format(self.home, self.home),
            "-v", "{}:{}:ro".format(PACKAGE_ROOT, PACKAGE_ROOT),
            "-w", PACKAGE_ROOT,
            "-e", "DAYTHREAD_HOME={}".format(self.home),
            "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-e", "PYTHONPATH={}".format(PACKAGE_ROOT),
            "-e", "HOME={}".format(self.home),
            "-e", "USER=daythread",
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
        # Today's undeclared command has egress; the rewrite keeps that
        # decision and states it explicitly under the new deny-by-default base.
        self.assertNotIn("(deny network*)", policy)
        self.assertIn("(allow network-outbound)", policy)

    def test_wrap_still_returns_the_plan_argv(self):
        set_setting(self.conn, "sandbox.backend", "bwrap")
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/bwrap"):
            self.assertEqual(
                sandbox.wrap(["echo", "hi"], self.conn, self.home),
                ["/usr/bin/bwrap", "--die-with-parent", "--ro-bind", "/", "/",
                 "--bind", str(self.home), str(self.home), "--dev", "/dev",
                 "--proc", "/proc", "--tmpfs", "/tmp", "echo", "hi"],
            )

    def test_declared_empty_hosts_denies_egress(self):
        declared = SandboxProfile(network_hosts=())
        docker = list(self._plan("docker", profile=declared).argv)
        self.assertEqual(docker[docker.index("--network") + 1], "none")
        bwrap = list(self._plan("bwrap", profile=declared).argv)
        self.assertIn("--unshare-net", bwrap)
        seatbelt = self._plan("sandbox-exec", profile=declared).argv[2]
        self.assertNotIn("(allow network-outbound)", seatbelt)
        spec = json.loads(self._plan("landlock", profile=declared).argv[4])
        self.assertEqual(spec["ports"], [])

    def test_allow_network_false_beats_declared_hosts(self):
        """A profile never widens the legacy floor, so this must not refuse."""
        hosts = SandboxProfile(network_hosts=("api.example.com",))
        docker = list(self._plan("docker", profile=hosts, allow_network=False).argv)
        self.assertEqual(docker[docker.index("--network") + 1], "none")
        seatbelt = self._plan("sandbox-exec", profile=hosts, allow_network=False).argv[2]
        self.assertNotIn("(allow network-outbound)", seatbelt)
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
            plan = self._plan("sandbox-exec", profile=profile)
            docker = self._plan("docker", profile=profile)
        env = plan.environment()
        self.assertEqual(env["HOME"], str(self.home))
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        self.assertNotIn("DT_CANARY", env)
        self.assertIn("PATH", env)
        # Docker gets the value through the plan's child environment and the
        # container only ever sees the name (``-e DT_TOKEN``), never the value.
        self.assertIn("DT_TOKEN", docker.argv)
        self.assertFalse([item for item in docker.argv
                          if item.startswith("DT_TOKEN=")])
        # The legacy backend keeps inheriting the parent environment.
        self.assertIsNone(self._plan("none").env)

    def test_bwrap_env_allow_uses_filtered_plan_environment(self):
        profile = SandboxProfile(env_allow=("DT_TOKEN",))
        set_setting(self.conn, "sandbox.backend", "bwrap")
        with mock.patch("daythread.sandbox.shutil.which",
                        return_value="/usr/bin/bwrap"), \
                mock.patch.dict(os.environ,
                                {"DT_TOKEN": "s3cret",
                                 "DT_CANARY": "must-not-pass",
                                 "PATH": "/usr/bin:/bin"}, clear=False):
            plan = sandbox.wrap_plan(
                ["echo", "hi"], self.conn, self.home, profile=profile)
        self.assertEqual(plan.backend, "bwrap")
        self.assertIsNone(sandbox.enforceability(profile, "bwrap"))
        env = plan.environment()
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(env["HOME"], str(self.home))
        self.assertIn("TMPDIR", env)
        self.assertNotIn("DT_CANARY", env)
        self.assertFalse([item for item in plan.argv
                          if item.startswith("DT_TOKEN=")])
        self.assertNotIn("s3cret", repr(plan.argv))

    def test_bwrap_env_allow_canary_not_in_env_or_argv(self):
        profile = SandboxProfile(env_allow=("DT_TOKEN",))
        self.assertIsNone(sandbox.enforceability(profile, "bwrap"))
        with mock.patch.dict(os.environ,
                             {"DT_TOKEN": "s3cret-canary",
                              "DT_CANARY": "must-not-pass"}, clear=False):
            plan = self._plan("bwrap", profile=profile)
        env = plan.environment()
        self.assertEqual(env["DT_TOKEN"], "s3cret-canary")
        self.assertNotIn("DT_CANARY", env)
        self.assertNotIn("s3cret-canary", repr(plan.argv))
        self.assertNotIn("must-not-pass", repr(plan.argv))
        self.assertFalse([item for item in plan.argv
                          if item.startswith("DT_TOKEN=")])
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DT_TOKEN", None)
            missing = self._plan("bwrap", profile=profile)
        self.assertNotIn("DT_TOKEN", missing.environment())
        self.assertFalse([item for item in missing.argv
                          if item.startswith("DT_TOKEN=")])

    def test_docker_emits_the_declared_limits_and_env_names(self):
        # #299 carries the flags; this slice keeps their `-e` spelling and
        # asserts an undeclared profile still carries none of them.
        profile = SandboxProfile(max_memory_mb=256, max_processes=16,
                                 env_allow=("DT_TOKEN",))
        docker = list(self._plan("docker", profile=profile).argv)
        self.assertEqual(docker[docker.index("--memory") + 1], "256m")
        self.assertEqual(docker[docker.index("--pids-limit") + 1], "16")
        self.assertIn(("-e", "DT_TOKEN"), list(zip(docker, docker[1:])))
        self.assertFalse([item for item in docker if item.startswith("DT_TOKEN=")])
        self.assertNotIn("--cpus", docker)
        # The undeclared profile still carries none of them.
        plain = list(self._plan("docker").argv)
        for flag in ("--memory", "--pids-limit", "--cpus"):
            self.assertNotIn(flag, plain)
        # `-e` exists for the fixed base variables; the allow-listed name is not
        # among the names it passes.
        plain_pairs = list(zip(plain, plain[1:]))
        self.assertNotIn(("-e", "DT_TOKEN"), plain_pairs)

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
                                          "DOCKER_CONFIG": "/run/docker-cfg",
                                          "DOCKER_CERT_PATH": "/run/docker-cert",
                                          "DOCKER_TLS_VERIFY": "1",
                                          "XDG_RUNTIME_DIR": "/run/user/1000",
                                          "DT_TOKEN": "s3cret",
                                          "DT_CANARY": "no"}):
            docker = self._plan("docker", profile=profile)
            direct = self._plan("sandbox-exec", profile=profile)
        env = docker.environment()
        self.assertEqual(env["DOCKER_HOST"], "unix:///run/d.sock")
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        self.assertNotIn("DT_CANARY", env)
        # The container env is the argv's -e set; the client keeps only its
        # own daemon connection, so a direct-spawn backend gets neither.
        self.assertIn("DT_TOKEN", docker.argv)
        self.assertNotIn("DOCKER_HOST", docker.argv)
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

            def __init__(self):
                self.stdout = io.StringIO(
                    json.dumps({"ok": True, "result": {"summary": "ok"}}))
                self.stderr = io.StringIO("")

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0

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
        self.assertIn("max_cpu_seconds", sandbox.enforceability(
            SandboxProfile(max_cpu_seconds=5), "docker"))
        self.assertIsNone(sandbox.enforceability(limits, "docker"))
        self.assertIn("unknown sandbox backend",
                      sandbox.enforceability(DEFAULT_PROFILE, "bogus"))
        self.assertIsNone(sandbox.enforceability(hosts, "none"))

    def test_a_narrowed_write_surface_is_granted_the_db_or_refused_by_name(self):
        """Every backend either hosts the run database or refuses the shape.

        ``_run_isolated`` always passes ``--db <home>/daythread.db`` and the
        child opens it before any tool work. ``sandbox-exec`` grants the
        database and its ``-wal``/``-shm`` siblings by literal; ``docker`` and
        ``landlock`` can only grant a whole directory, which would silently
        widen ``fs_write``, so they refuse the shape before a child exists.
        """
        reads = str(self.home / "notes")
        narrowed = (SandboxProfile(fs_write=()),
                    SandboxProfile(fs_write=("$HOME/out",)))
        for profile in narrowed:
            for backend in ("docker", "landlock"):
                with self.subTest(backend=backend, write=list(profile.fs_write)):
                    reason = sandbox.enforceability(profile, backend)
                    self.assertIn("run database", reason)
                    with self.assertRaises(SandboxUnsupported) as caught:
                        self._plan(backend, profile=profile)
                    self.assertIn("run database", str(caught.exception))
            with self.subTest(backend="sandbox-exec", write=list(profile.fs_write)):
                self.assertIsNone(
                    sandbox.enforceability(profile, "sandbox-exec"))
                policy = self._plan("sandbox-exec", profile=profile).argv[2]
                lines = policy.splitlines()
                for header in ("(allow file-read*", "(allow file-write*"):
                    block = "\n".join(
                        lines[lines.index(header) + 1:lines.index(")", lines.index(header))])
                    self.assertIn(str(self.home / "daythread.db"), block)
                self.assertNotIn(
                    "(subpath {})".format(json.dumps(str(self.home))), policy)
        # A read-only narrowing is not a write narrowing: docker keeps the run
        # home read-write and mounts the declared read root read-only.
        read_only = SandboxProfile(fs_read=("$HOME/notes",))
        for backend in ("docker", "sandbox-exec", "landlock"):
            with self.subTest(backend=backend, field="fs_read"):
                self.assertIsNone(sandbox.enforceability(read_only, backend))
        docker = list(self._plan("docker", profile=read_only).argv)
        self.assertIn("{}:{}:ro".format(reads, reads), docker)
        self.assertIn("{}:{}".format(self.home, self.home), docker)
        policy = self._plan("sandbox-exec", profile=read_only).argv[2]
        self.assertIn("(subpath {})".format(json.dumps(reads)), policy)
        # A run database outside the run home cannot be bind-mounted either.
        with self.subTest(backend="docker", field="run-db-outside-home"):
            with self.assertRaises(SandboxUnsupported) as caught:
                self._plan("docker", run_db=self.home.parent / "elsewhere.db")
            self.assertIn("outside", str(caught.exception))
        # bwrap still refuses any narrowing at all (it binds the whole home).
        for profile in narrowed + (read_only,):
            field = "fs_read" if profile.fs_read else "fs_write"
            with self.subTest(backend="bwrap", field=field):
                reason = sandbox.enforceability(profile, "bwrap")
                self.assertIn(field, reason)
                self.assertIn("refused rather than run unenforced", reason)
                with self.assertRaises(SandboxUnsupported) as caught:
                    self._plan("bwrap", profile=profile)
                self.assertIn(field, str(caught.exception))

    def test_a_read_only_home_still_grants_the_run_database_in_the_plan(self):
        """#341 F1 at the plan level: a read grant is not a write grant.

        `_run_isolated` always hands the child `--db <home>/daythread.db`, so
        the plan's `file-write*` block must keep the database literals even
        when `fs_read` already covers `$HOME`.
        """
        profile = SandboxProfile(fs_read=("$HOME",), fs_write=())
        self.assertIsNone(sandbox.enforceability(profile, "sandbox-exec"))
        lines = self._plan("sandbox-exec", profile=profile).argv[2].splitlines()
        header = lines.index("(allow file-write*")
        block = "\n".join(lines[header + 1:lines.index(")", header)])
        self.assertIn(str(self.home / "daythread.db"), block)
        self.assertNotIn(
            "(subpath {})".format(json.dumps(str(self.home))), block,
            "the read grant must not become a write subpath",
        )

    def test_the_docker_plan_mounts_a_read_only_home_once(self):
        """#341 F2 at the plan level: one mount target per path."""
        profile = SandboxProfile(fs_read=("$HOME",))
        argv = list(self._plan("docker", profile=profile).argv)
        mounts = [argv[i + 1] for i, item in enumerate(argv) if item == "-v"]
        targets = [item.split(":")[1] for item in mounts]
        self.assertEqual(len(targets), len(set(targets)), mounts)
        self.assertIn("{}:{}".format(self.home, self.home), mounts)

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
        # A read outside the allowlist is what proves the ruleset reached the
        # child: the same command reads this file fine without confinement.
        denied = subprocess.run(
            list(sandbox.wrap_plan(
                [sys.executable, "-c", "print(open('/etc/passwd').read())"],
                self.conn, self.home).argv),
            capture_output=True, text=True, timeout=120, cwd=PACKAGE_ROOT,
            env=plan.environment())
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("PermissionError", denied.stderr)

    def test_the_merged_none_plan_and_enforcing_refusals_are_pinned(self):
        """#333 B1/AC6: ``none`` keeps its opt-out but runs the declaration checks."""
        # A legal declaration still plans unwrapped, and planning creates no
        # default temp root: ``none`` derives the same ``$HOME/tmp`` the
        # enforcing backends derive, without the mkdir they perform.
        legal = self._plan("none", profile=SandboxProfile(fs_write=("$TMP/scratch",)))
        self.assertEqual(legal.argv, ("echo", "hi"))
        self.assertIsNone(legal.env)
        self.assertFalse((self.home / "tmp").exists())
        self.assertEqual(
            sandbox.resolve_paths(
                ("$TMP/scratch",), self.home, self.home / "tmp", "fs_write"),
            (self.home / "tmp" / "scratch",))
        # The refusals every enforcing backend performs happen here too, with
        # the same exception type and the same wording.
        for profile, error, message in (
            (SandboxProfile(fs_write=("/etc/shadow",)), ValidationError,
             "sandbox profile: fs_write entry '/etc/shadow' is outside "
             "$HOME and $TMP"),
            (SandboxProfile(fs_read=("/etc/shadow",)), ValidationError,
             "sandbox profile: fs_read entry '/etc/shadow' is outside "
             "$HOME and $TMP"),
            (SandboxProfile(network_hosts=("api.example.com",)), SandboxUnsupported,
             "the none backend cannot express a host allowlist; the run is "
             "refused (declared: api.example.com)"),
        ):
            with self.subTest(backend="none", profile=str(profile)):
                with self.assertRaises(error) as caught:
                    self._plan("none", profile=profile)
                self.assertEqual(str(caught.exception), message)
            with self.subTest(backend="docker", profile=str(profile)):
                with self.assertRaises(error) as caught:
                    self._plan("docker", profile=profile)
                self.assertEqual(
                    str(caught.exception).replace("docker", "none", 1), message,
                    "the none and docker arms must give the same refusal")

    def test_doctor_never_calls_a_disabled_backend_enforceable(self):
        """#333 B2/AC2: the doctor line names the backend, never ``enforceable``."""
        import io
        from contextlib import redirect_stdout

        from daythread import tools as tools_module
        from daythread.cli import main

        class _Spec:
            name = "fake_tool"
            isolated = True
            sandbox_profile = SandboxProfile(fs_write=("$HOME",))

        def _doctor_lines():
            out = io.StringIO()
            with mock.patch.object(tools_module, "TOOLS", {"fake_tool": _Spec()}), \
                    redirect_stdout(out):
                main(["--home", str(self.home), "doctor"])
            return [line for line in out.getvalue().splitlines()
                    if line.startswith("sandbox_tool:")]

        lines = _doctor_lines()
        self.assertEqual(len(lines), 1, "the per-tool loop did not run")
        self.assertNotIn("enforceable", lines[0])
        self.assertIn("backend none: isolation disabled", lines[0])

        set_setting(self.conn, "sandbox.backend", "docker")
        lines = _doctor_lines()
        self.assertTrue(lines[0].endswith(" enforceable"), lines[0])

    def test_every_docker_client_name_is_pinned(self):
        """#333 B4/AC5: each passthrough name carries its value and no other."""
        names = ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CERT_PATH",
                 "DOCKER_TLS_VERIFY", "XDG_RUNTIME_DIR")
        self.assertEqual(set(names), set(sandbox._DOCKER_CLIENT_ENV))
        values = {name: "/run/test-" + name.lower() for name in names}
        with mock.patch.dict(os.environ, values):
            env = self._plan("docker").environment()
        for name in names:
            self.assertEqual(env.get(name), values[name], name)
        clean = {key: value for key, value in os.environ.items() if key not in names}
        with mock.patch.dict(os.environ, clean, clear=True):
            env = self._plan("docker").environment()
        for name in names:
            self.assertNotIn(name, env, name)
        # Only ``env_allow`` puts a client name into the container's ``-e`` set.
        profile = SandboxProfile(env_allow=("DOCKER_CONFIG",))
        with mock.patch.dict(os.environ, {"DOCKER_CONFIG": "/run/cfg",
                                          "DOCKER_HOST": "unix:///run/d.sock"}):
            argv = list(self._plan("docker", profile=profile).argv)
        pairs = list(zip(argv, argv[1:]))
        self.assertIn(("-e", "DOCKER_CONFIG"), pairs)
        self.assertNotIn(("-e", "DOCKER_HOST"), pairs)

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

    def test_doctor_reports_job_object_network_refusal(self):
        import io
        from contextlib import redirect_stdout

        from daythread import tools as tools_module
        from daythread.cli import main

        limits = SandboxProfile(
            max_memory_mb=128, max_cpu_seconds=2, max_processes=4)

        class _Spec:
            isolated = True

            def __init__(self, name, network):
                self.name = name
                self.network = network
                self.sandbox_profile = limits

        specs = {
            "no_network": _Spec("no_network", False),
            "with_network": _Spec("with_network", True),
        }
        set_setting(self.conn, "sandbox.backend", "job-object")
        out = io.StringIO()
        with mock.patch.object(tools_module, "TOOLS", specs), \
                redirect_stdout(out):
            main(["--home", str(self.home), "doctor"])
        lines = {line.split()[1]: line
                 for line in out.getvalue().splitlines()
                 if line.startswith("sandbox_tool:")}
        self.assertIn("refused:", lines["no_network"])
        self.assertIn("allow_network=False", lines["no_network"])
        self.assertNotIn("enforceable", lines["no_network"])
        self.assertTrue(
            lines["with_network"].endswith(" enforceable"), lines["with_network"])


if __name__ == "__main__":
    unittest.main()

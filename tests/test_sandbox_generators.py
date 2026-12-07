"""The seatbelt and Docker generators (#300).

Both generators are pure, so their exact output is asserted here on Linux CI:
no Mac, no Docker daemon, and no test that skips on the platform that runs it.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import sandbox
from daythread.db import connect, init_db, set_setting
from daythread.errors import SandboxUnsupported
from daythread.sandbox_profile import SandboxProfile


def profile_undeclared():
    return SandboxProfile()


def profile_empty_network():
    return SandboxProfile(network_hosts=())


def profile_hosts():
    return SandboxProfile(network_hosts=("api.example.com",))


def profile_paths():
    return SandboxProfile(fs_read=("$HOME/read",), fs_write=("$HOME/write",))


def profile_limits():
    return SandboxProfile(max_memory_mb=256, max_processes=16)


def profile_env():
    return SandboxProfile(env_allow=("DT_TOKEN",))


class GeneratorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name).resolve()
        self.step = self.home / "step"
        self.step.mkdir()
        self.root = Path(sandbox.__file__).resolve().parent.parent

    def tearDown(self):
        self.tmp.cleanup()

    def _policy(self, profile, allow_network=True):
        return sandbox.seatbelt_profile(
            profile, self.home, self.step, allow_network=allow_network)

    def _docker(self, profile, **kwargs):
        return sandbox.docker_args(profile, self.home, self.root, **kwargs)

    @staticmethod
    def _block(policy, header):
        """The lines inside one ``(allow …`` block, so read and write differ."""
        lines, started = [], False
        for line in policy.splitlines():
            stripped = line.strip()
            if stripped == header:
                started = True
            elif started and stripped == ")":
                break
            elif started:
                lines.append(stripped)
        return lines

    @staticmethod
    def _paths(lines):
        return [json.loads(line[len("(subpath "):-1]) for line in lines
                           if line.startswith("(subpath ")]

    @staticmethod
    def _literals(lines):
        return [json.loads(line[len("(literal "):-1]) for line in lines
                           if line.startswith("(literal ")]

    def test_seatbelt_denies_by_default_and_rewrites_to_deny_default(self):
        policy = self._policy(profile_undeclared())
        self.assertTrue(policy.startswith(
            "(version 1)\n(deny default)\n(allow process*)\n"
            "(allow sysctl-read)\n(allow file-read*"))
        self.assertNotIn("(allow default)", policy)
        self.assertNotIn("(deny file-write*)", policy)
        self.assertTrue(policy.endswith("(allow network-outbound)"))

    def test_seatbelt_write_block_is_exact(self):
        policy = self._policy(profile_paths())
        lines = self._block(policy, "(allow file-write*")
        self.assertEqual(lines, [
            "(subpath {})".format(json.dumps(str(self.home / "write"))),
            "(subpath {})".format(json.dumps(str(self.step))),
            '(literal "/dev/null")',
            '(literal "/dev/stdout")',
            '(literal "/dev/stderr")',
        ])

    def test_seatbelt_grants_the_step_temp_the_child_tmpdir_points_at(self):
        """#335: the child's TMPDIR is the step temp, so the profile must allow it."""
        policy = self._policy(profile_paths())
        writes = self._paths(self._block(policy, "(allow file-write*"))
        reads = self._paths(self._block(policy, "(allow file-read*"))
        self.assertIn(str(self.step), writes)
        self.assertIn(str(self.step), reads)
        self.assertEqual(writes.count(str(self.step)), 1)
        # The same path the backend hands the child, not a sibling directory.
        env = dict(sandbox._child_env(profile_paths(), self.home, "sandbox-exec", self.step))
        self.assertEqual(env["TMPDIR"], str(self.step))

    def test_seatbelt_does_not_duplicate_a_declared_root_covering_the_step_temp(self):
        declared = SandboxProfile(fs_write=("$HOME",))
        policy = sandbox.seatbelt_profile(declared, self.home, self.step)
        writes = self._paths(self._block(policy, "(allow file-write*"))
        self.assertEqual(writes, [str(self.home)])
        self.assertNotIn(str(self.step), writes)

    def test_seatbelt_allows_network_outbound_only_when_undeclared(self):
        self.assertIn("(allow network-outbound)",
                      self._policy(profile_undeclared(), allow_network=True))
        self.assertNotIn("(allow network-outbound)",
                         self._policy(profile_empty_network(), allow_network=True))
        with self.assertRaises(SandboxUnsupported) as caught:
            self._policy(profile_hosts())
        self.assertIn("api.example.com", str(caught.exception))

    def test_seatbelt_reads_are_system_allowlist_plus_fs_read(self):
        policy = self._policy(profile_paths())
        reads = self._paths(self._block(policy, "(allow file-read*"))
        self.assertIn("/usr/lib", reads)
        self.assertIn(str(self.root), reads)
        self.assertIn(str(self.home / "read"), reads)
        # A write grant is also readable (see below), and reads stay additive:
        # neither block widens to the whole home for a narrower declaration.
        self.assertIn(str(self.home / "write"), reads)
        self.assertNotIn(str(self.home), reads)
        self.assertNotIn(str(self.home), self._paths(
            self._block(policy, "(allow file-write*")))

    def test_seatbelt_read_block_covers_the_run_database(self):
        """A write grant is readable, so the child can open its own ``--db``.

        ``_run_isolated`` passes ``--db $HOME/daythread.db`` and the child opens
        it before any tool work; ``file-write*`` alone does not grant the read.
        """
        policy = self._policy(SandboxProfile())
        reads = self._paths(self._block(policy, "(allow file-read*"))
        db = self.home / "daythread.db"
        self.assertTrue(
            any(Path(path) == db or Path(path) in db.parents for path in reads),
            "no file-read* subpath covers {}".format(db),
        )
        # ``$TMP`` (the step directory) lives under ``$HOME``, so the folded
        # grant is stated once as the parent and not repeated.
        self.assertEqual(self._block(policy, "(allow file-write*"), [
            "(subpath {})".format(json.dumps(str(self.home))),
            '(literal "/dev/null")',
            '(literal "/dev/stdout")',
            '(literal "/dev/stderr")',
        ])

    def test_seatbelt_grants_the_run_database_under_a_narrowed_profile(self):
        """A narrowed ``fs_write`` still opens the ``--db`` it is handed.

        ``_run_isolated`` always passes ``--db <home>/daythread.db`` and
        ``tool_runner`` writes events, so the database is a harness grant: read
        *and* write for the database and its ``-wal``/``-shm`` siblings.  Without
        it a ``fs_write=()`` or ``$HOME/out`` policy is accepted and the child
        dies at its first SQLite open; the whole home stays unwritable.
        """
        run_db = self.home / "daythread.db"
        sidecars = [run_db] + [Path(str(run_db) + suffix) for suffix in ("-wal", "-shm")]
        for profile in (SandboxProfile(fs_write=()),
                        SandboxProfile(fs_write=("$HOME/out",))):
            with self.subTest(write=list(profile.fs_write)):
                policy = sandbox.seatbelt_profile(
                    profile, self.home, self.step, run_db=run_db)
                for header in ("(allow file-read*", "(allow file-write*"):
                    literals = self._literals(self._block(policy, header))
                    for path in sidecars:
                        self.assertIn(str(path), literals,
                                      "{} does not grant {}".format(header, path))
                reads = self._paths(self._block(policy, "(allow file-read*"))
                self.assertNotIn(str(self.home), reads)
                writes = self._paths(self._block(policy, "(allow file-write*"))
                self.assertNotIn(str(self.home), writes)

    def test_seatbelt_grants_the_run_database_under_a_read_only_home(self):
        """A ``fs_read`` grant does not satisfy the write block (#341 F1).

        ``fs_read=("$HOME",)`` covers every database path for the *read* block.
        Coverage for the write block must be decided from ``fs_write`` alone:
        the read block may use ``reads + writes``, the write block only
        ``writes``.  Otherwise the harness grant is skipped, ``file-write*``
        holds no database literal, the child dies at its first SQLite open under
        ``(deny default)`` -- and ``enforceability()`` still reports the profile
        as enforced, which is what let the shape ship.
        """
        run_db = self.home / "daythread.db"
        sidecars = [run_db] + [Path(str(run_db) + suffix) for suffix in ("-wal", "-shm")]
        for profile in (SandboxProfile(fs_read=("$HOME",), fs_write=()),
                        SandboxProfile(fs_read=("$HOME",), fs_write=("$HOME/out",))):
            with self.subTest(read=list(profile.fs_read), write=list(profile.fs_write)):
                policy = sandbox.seatbelt_profile(
                    profile, self.home, self.step, run_db=run_db)
                literals = self._literals(self._block(policy, "(allow file-write*"))
                for path in sidecars:
                    self.assertIn(
                        str(path), literals,
                        "file-write* does not grant {} for fs_read={} fs_write={}"
                        .format(path, list(profile.fs_read), list(profile.fs_write)),
                    )
                # The read grant must not become a write subpath: a narrowed
                # declaration stays narrowed in the block that is enforced.
                writes = self._paths(self._block(policy, "(allow file-write*"))
                self.assertNotIn(str(self.home), writes)

    def test_seatbelt_refuses_a_symlinked_run_database(self):
        """#423: a symlink at the ``--db`` name must be refused, not followed.

        ``$HOME/daythread.db`` -> ``$HOME/.ssh/authorized_keys`` would otherwise
        resolve to the target and be granted by literal in both blocks, so a
        profile that declares no write root gets a literal write grant on a file
        the sandbox was supposed to keep out of reach.
        """
        secrets = self.home / ".ssh"
        secrets.mkdir()
        target = secrets / "authorized_keys"
        target.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
        (self.home / "daythread.db").symlink_to(target)
        with self.assertRaises(SandboxUnsupported) as caught:
            sandbox.seatbelt_profile(
                SandboxProfile(fs_write=()), self.home, self.step,
                run_db=self.home / "daythread.db")
        message = str(caught.exception)
        self.assertIn("run database", message)
        self.assertIn("symlink", message)

    def test_seatbelt_refuses_a_symlinked_wal_sibling(self):
        """The ``-wal``/``-shm`` names get the same check as the database."""
        run_db = self.home / "daythread.db"
        run_db.write_text("", encoding="utf-8")
        target = self.home / "somewhere-else"
        target.write_text("", encoding="utf-8")
        Path(str(run_db) + "-wal").symlink_to(target)
        with self.assertRaises(SandboxUnsupported) as caught:
            sandbox.seatbelt_profile(
                SandboxProfile(fs_write=()), self.home, self.step, run_db=run_db)
        self.assertIn("symlink", str(caught.exception))

    def test_seatbelt_refuses_a_hardlinked_run_database(self):
        """#430: a hardlink at the ``--db`` name must be refused, not granted.

        A hardlink has no symlink bit to check: ``os.link`` makes
        ``$HOME/daythread.db`` another name for ``$HOME/.ssh/authorized_keys``
        on the same inode, so resolving and then granting it by literal hands
        the profile a write grant on a file it never declared.  ``st_nlink``
        is the only thing that shows it.
        """
        secrets = self.home / ".ssh"
        secrets.mkdir()
        target = secrets / "authorized_keys"
        target.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
        os.link(str(target), str(self.home / "daythread.db"))
        with self.assertRaises(SandboxUnsupported) as caught:
            sandbox.seatbelt_profile(
                SandboxProfile(fs_write=()), self.home, self.step,
                run_db=self.home / "daythread.db")
        message = str(caught.exception)
        self.assertIn("run database", message)
        self.assertIn("hardlink", message)

    def test_seatbelt_refuses_a_hardlinked_wal_sibling(self):
        """#430: the ``-wal`` name gets the same hardlink check as ``--db``.

        The loop, not the single database check, is what has to hold: a
        sibling hardlinked onto a file outside the home resolves to its own
        in-home name, so only ``st_nlink`` shows the inode that would be
        granted.
        """
        run_db = self.home / "daythread.db"
        run_db.write_text("", encoding="utf-8")
        outside = Path(tempfile.mkdtemp(prefix="daythread-hardlink-"))
        self.addCleanup(
            lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        target = outside / "authorized_keys"
        target.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
        os.link(str(target), str(run_db) + "-wal")
        with self.assertRaises(SandboxUnsupported) as caught:
            sandbox.seatbelt_profile(
                SandboxProfile(fs_write=()), self.home, self.step, run_db=run_db)
        message = str(caught.exception)
        self.assertIn("run database", message)
        self.assertIn("hardlink", message)

    def test_seatbelt_refuses_a_hardlinked_shm_sibling(self):
        """#430: the ``-shm`` name is checked in the same loop as ``-wal``."""
        run_db = self.home / "daythread.db"
        run_db.write_text("", encoding="utf-8")
        outside = Path(tempfile.mkdtemp(prefix="daythread-hardlink-"))
        self.addCleanup(
            lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        target = outside / "authorized_keys"
        target.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
        os.link(str(target), str(run_db) + "-shm")
        with self.assertRaises(SandboxUnsupported) as caught:
            sandbox.seatbelt_profile(
                SandboxProfile(fs_write=()), self.home, self.step, run_db=run_db)
        message = str(caught.exception)
        self.assertIn("run database", message)
        self.assertIn("hardlink", message)

    def test_seatbelt_grants_an_ordinary_run_database(self):
        """Control: a single-link database still yields all three literals."""
        run_db = self.home / "daythread.db"
        run_db.write_text("", encoding="utf-8")
        policy = sandbox.seatbelt_profile(
            SandboxProfile(fs_write=()), self.home, self.step, run_db=run_db)
        literals = self._literals(self._block(policy, "(allow file-write*"))
        for path in [run_db] + [
            Path(str(run_db) + suffix) for suffix in ("-wal", "-shm")
        ]:
            self.assertIn(str(path), literals)

    def test_seatbelt_refuses_a_run_database_outside_the_run_home(self):
        """A real file outside the home is refused for the same reason."""
        outside = Path(tempfile.mkdtemp(prefix="daythread-outside-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        target = outside / "daythread.db"
        target.write_text("", encoding="utf-8")
        with self.assertRaises(SandboxUnsupported) as caught:
            sandbox.seatbelt_profile(
                SandboxProfile(fs_write=()), self.home, self.step, run_db=target)
        self.assertIn("outside", str(caught.exception))

    def test_seatbelt_limits_fail_closed(self):
        with self.assertRaises(SandboxUnsupported) as caught:
            self._policy(profile_limits())
        self.assertIn("max_memory_mb", str(caught.exception))

    def test_docker_mounts_follow_the_profile(self):
        args = self._docker(profile_paths())
        self.assertIn("-v", args)
        self.assertIn("{}:{}:ro".format(self.home / "read", self.home / "read"), args)
        self.assertIn("{}:{}".format(self.home / "write", self.home / "write"), args)
        self.assertNotIn(
            "{}:{}:ro".format(self.home / "write", self.home / "write"), args)
        self.assertIn("{}:{}:ro".format(self.root, self.root), args)

    def test_docker_mounts_a_nested_temp_once(self):
        """``$TMP`` inside ``$HOME`` is already covered by the home mount."""
        args = self._docker(SandboxProfile(), step_temp=self.step)
        mounts = [args[i + 1] for i, item in enumerate(args) if item == "-v"]
        self.assertIn("{}:{}".format(self.home, self.home), mounts)
        self.assertNotIn(
            "{}:{}".format(self.step, self.step), mounts,
            "a nested read-write bind repeats the home mount",
        )
        # Declaring only the temp still mounts it: the rule is containment,
        # not "drop $TMP".
        only_temp = self._docker(SandboxProfile(fs_write=("$TMP",)),
                                 step_temp=self.step)
        mounts = [
            only_temp[i + 1] for i, item in enumerate(only_temp) if item == "-v"
        ]
        self.assertIn("{}:{}".format(self.step, self.step), mounts)

    def test_docker_mounts_a_home_read_root_once(self):
        """A read root covered by a write root is not mounted twice (#341 F2).

        ``fs_read=("$HOME",)`` emits ``-v $HOME:$HOME:ro`` and the default write
        surface emits ``-v $HOME:$HOME``.  Docker refuses that pair with
        ``Duplicate mount point`` (rc 125).  The read-write mount already makes
        the tree readable, so the read-only copy is the one that goes.
        """
        args = self._docker(SandboxProfile(fs_read=("$HOME",)))
        mounts = [args[i + 1] for i, item in enumerate(args) if item == "-v"]
        targets = [item.split(":")[1] for item in mounts]
        self.assertEqual(len(targets), len(set(targets)),
                         "duplicate mount target in {}".format(mounts))
        self.assertIn("{}:{}".format(self.home, self.home), mounts)
        self.assertNotIn("{}:{}:ro".format(self.home, self.home), mounts)

    def test_docker_tmpfs_is_only_the_undeclared_argv(self):
        """A declared write surface gets no ``/tmp`` that it did not ask for.

        ``/tmp`` cannot itself be declared: ``resolve_paths`` refuses any path
        outside ``$HOME``/``$TMP``.  So the writable ``/tmp`` tmpfs belongs to
        the undeclared (legacy) argv only; a declared profile gets exactly the
        mounts it named, which is what the landlock and seatbelt backends do.
        """
        self.assertIn("--tmpfs", self._docker(profile_undeclared()))
        # A declared limit or network does not narrow the write surface, so
        # the legacy ``/tmp`` stays; a declared ``fs_write`` replaces it.
        self.assertIn("--tmpfs", self._docker(profile_empty_network()))
        for profile in (
            SandboxProfile(fs_write=()),
            SandboxProfile(fs_write=("$HOME/out",)),
            SandboxProfile(fs_read=("$HOME/read",), fs_write=("$HOME/write",)),
        ):
            args = self._docker(profile)
            self.assertNotIn("--tmpfs", args, args)
            # The read-only root stays: no write surface replaces the tmpfs.
            self.assertIn("--read-only", args)

    def test_docker_network_matrix(self):
        undeclared = self._docker(profile_undeclared())
        self.assertEqual(undeclared[undeclared.index("--network") + 1], "bridge")
        denied = self._docker(profile_undeclared(), allow_network=False)
        self.assertEqual(denied[denied.index("--network") + 1], "none")
        empty = self._docker(profile_empty_network())
        self.assertEqual(empty[empty.index("--network") + 1], "none")
        with self.assertRaises(SandboxUnsupported):
            self._docker(profile_hosts())
        with self.assertRaises(SandboxUnsupported):
            self._docker(profile_undeclared(), docker_network="host")

    def test_docker_never_uses_privileged_socket_or_host_network(self):
        for profile in (profile_undeclared(), profile_empty_network(),
                        profile_paths(), profile_limits(), profile_env()):
            args = self._docker(profile)
            self.assertNotIn("--privileged", args)
            self.assertFalse(any("docker.sock" in item for item in args))
            network = args[args.index("--network") + 1]
            self.assertNotEqual(network, "host")

    def test_docker_limits_map_to_flags(self):
        args = self._docker(profile_limits())
        self.assertEqual(args[args.index("--memory") + 1], "256m")
        self.assertEqual(args[args.index("--pids-limit") + 1], "16")
        with self.assertRaises(SandboxUnsupported) as caught:
            self._docker(SandboxProfile(max_cpu_seconds=30))
        self.assertIn("max_cpu_seconds", str(caught.exception))

    def test_docker_env_is_passthrough_names_only(self):
        args = self._docker(profile_env())
        pairs = list(zip(args, args[1:]))
        self.assertIn(("-e", "DT_TOKEN"), pairs)
        self.assertFalse([item for item in args if item.startswith("DT_TOKEN=")])

    def test_unsupported_field_fails_closed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        conn = connect(home / "wiring.db")
        self.addCleanup(conn.close)
        init_db(conn)
        set_setting(conn, "sandbox.backend", "bwrap")
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/bwrap"):
            for profile, field in ((profile_limits(), "max_memory_mb"),
                                   (profile_env(), "env_allow")):
                with self.assertRaises(SandboxUnsupported) as caught:
                    sandbox.wrap_plan(["echo"], conn, home, profile=profile)
                self.assertIn(field, str(caught.exception))


class GeneratorWiringTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name).resolve()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        self.root = Path(sandbox.__file__).resolve().parent.parent

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_wrap_plan_docker_argv_is_the_generator_plus_the_command(self):
        set_setting(self.conn, "sandbox.backend", "docker")
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/docker"):
            argv = list(sandbox.wrap_plan(["echo", "hi"], self.conn, self.home).argv)
        self.assertEqual(
            argv,
            ["/usr/bin/docker"]
            + sandbox.docker_args(profile_undeclared(), self.home, self.root)
            + ["echo", "hi"],
        )

    def test_wrap_plan_seatbelt_argv_carries_the_generated_policy(self):
        set_setting(self.conn, "sandbox.backend", "sandbox-exec")
        with mock.patch("daythread.sandbox.shutil.which", return_value="/usr/bin/sandbox-exec"), \
                mock.patch("daythread.sandbox.platform.system", return_value="Darwin"):
            argv = list(sandbox.wrap_plan(
                ["echo", "hi"], self.conn, self.home, allow_network=False).argv)
        self.assertEqual(argv[0], "/usr/bin/sandbox-exec")
        self.assertEqual(argv[1], "-p")
        self.assertEqual(argv[3:], ["echo", "hi"])
        self.assertIn("(deny default)", argv[2])
        self.assertNotIn("(allow network-outbound)", argv[2])


if __name__ == "__main__":
    unittest.main()

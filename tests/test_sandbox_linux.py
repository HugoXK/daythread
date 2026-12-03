import json
import os
import platform
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from daythread import sandbox_linux

LINUX = platform.system() == "Linux"
ABI = sandbox_linux.landlock_abi() if LINUX else 0

# A child interpreter needs its own runtime readable before it can run the
# snippet that exercises the profile; real tools declare the same system paths.
_BASE_READS = [
    Path(path)
    for path in (
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/etc/ld.so.cache",
        "/dev/urandom",
    )
    if Path(path).exists()
]
_BASE_READS += [Path(sys.prefix)] if Path(sys.prefix).exists() else []


def _python(code):
    return [sys.executable, "-c", code]


def _run(code, reads, writes, **kwargs):
    return sandbox_linux.run_confined(
        _python(code), fs_read=reads, fs_write=writes, timeout=30, **kwargs
    )


def _family_reads(extra):
    return list(_BASE_READS) + list(extra)


@unittest.skipUnless(LINUX, "Landlock backend is Linux only")
class LandlockAvailabilityTest(unittest.TestCase):
    def test_abi_is_reported_when_the_kernel_has_it(self):
        self.assertGreaterEqual(ABI, 1, "kernel reports no Landlock ABI")

    def test_unsupported_platform_fails_closed(self):
        with mock.patch.object(platform, "system", return_value="Darwin"):
            with self.assertRaises(sandbox_linux.SandboxUnsupported):
                sandbox_linux.confine([], [])


@unittest.skipUnless(LINUX and ABI >= 1, "Landlock ABI 1+ required")
class FilesystemConfinementTest(unittest.TestCase):
    def test_read_inside_declared_path_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp) / "allowed"
            allowed.mkdir()
            (allowed / "ok.txt").write_text("ok")
            code = (
                "print(open({!r}).read())".format(str(allowed / "ok.txt"))
            )
            result = _run(code, _family_reads([allowed]), [])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "ok")
            self.assertGreater(result.setup_ms, 0.0)

    def test_read_outside_declared_path_is_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            allowed = Path(tmp) / "allowed"
            allowed.mkdir()
            outside = Path(tmp) / "secret.txt"
            outside.write_text("secret")
            code = (
                "import errno,sys\n"
                "try:\n"
                "    open({!r}).read()\n"
                "except PermissionError:\n"
                "    sys.exit(0)\n"
                "sys.exit(3)\n".format(str(outside))
            )
            result = _run(code, _family_reads([allowed]), [])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("secret", result.stdout)

    def test_write_is_limited_to_declared_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            writable = Path(tmp) / "writable"
            writable.mkdir()
            code = (
                "import sys\n"
                "try:\n"
                "    open({!r}, 'w').write('x')\n"
                "except PermissionError:\n"
                "    sys.exit(0)\n"
                "sys.exit(3)\n".format(str(Path(tmp) / "evil.txt"))
            )
            result = _run(code, _family_reads([writable]), [writable])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((Path(tmp) / "evil.txt").exists())

    def test_write_path_can_overwrite_and_truncate_an_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            writable = Path(tmp) / "writable"
            writable.mkdir()
            target = writable / "keep.txt"
            target.write_text("original")
            code = (
                "import os\n"
                "path = {!r}\n"
                "with open(path, 'w') as handle:\n"
                "    handle.write('redacted')\n"
                "os.truncate(path, 3)\n"
                "print(open(path).read())\n".format(str(target))
            )
            result = _run(code, _family_reads([writable]), [writable])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "red")
            self.assertEqual(target.read_text(), "red")

    def test_rename_inside_a_declared_path_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            writable = Path(tmp) / "writable"
            writable.mkdir()
            (writable / "old.txt").write_text("moved")
            code = (
                "import os\n"
                "os.rename({!r}, {!r})\n"
                "print(open({!r}).read())\n".format(
                    str(writable / "old.txt"),
                    str(writable / "new.txt"),
                    str(writable / "new.txt"),
                )
            )
            result = _run(code, _family_reads([writable]), [writable])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "moved")
            self.assertFalse((writable / "old.txt").exists())

    def test_rename_across_declared_paths_is_denied(self):
        # Documented residual: the write rule does not grant _FS_REFER, so a
        # move between two declared writable roots is refused even though both
        # sides are inside the profile. Keeping it narrow beats a rename that
        # lands outside the profile.
        with tempfile.TemporaryDirectory() as tmp:
            left = Path(tmp) / "left"
            right = Path(tmp) / "right"
            left.mkdir()
            right.mkdir()
            (left / "keep.txt").write_text("keep")
            code = (
                "import errno,os,sys\n"
                "try:\n"
                "    os.rename({!r}, {!r})\n"
                "except OSError as exc:\n"
                "    sys.exit(0 if exc.errno == errno.EXDEV else 4)\n"
                "sys.exit(3)\n".format(
                    str(left / "keep.txt"), str(right / "keep.txt")
                )
            )
            result = _run(code, _family_reads([left, right]), [left, right])
            # Landlock reports a denied _FS_REFER as EXDEV, so an allowed move
            # (exit 3) or any other errno is a failure of this contract.
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((left / "keep.txt").exists())
            self.assertFalse((right / "keep.txt").exists())

    def test_rename_between_subdirectories_of_one_root_is_denied(self):
        # Rename is directory-relative, not root-relative: without _FS_REFER a
        # move between two directories is refused even when both sit under the
        # same declared fs_write root. The doc sentence promises rename only
        # inside one directory, so pin that here instead of leaving it implied.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            source = root / "sub1"
            target = root / "sub2"
            source.mkdir(parents=True)
            target.mkdir()
            (source / "keep.txt").write_text("keep")
            code = (
                "import errno,os,sys\n"
                "try:\n"
                "    os.rename({!r}, {!r})\n"
                "except OSError as exc:\n"
                "    sys.exit(0 if exc.errno == errno.EXDEV else 4)\n"
                "sys.exit(3)\n".format(
                    str(source / "keep.txt"), str(target / "keep.txt")
                )
            )
            result = _run(code, _family_reads([root]), [root])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((source / "keep.txt").exists())
            self.assertFalse((target / "keep.txt").exists())

    def test_missing_read_path_is_rejected_before_spawn(self):
        marker = Path(tempfile.mkdtemp()) / "spawned"
        code = "open({!r}, 'w').write('x')".format(str(marker))
        with self.assertRaises(ValueError):
            _run(code, [Path("/definitely/not/here")], [])
        self.assertFalse(marker.exists())


@unittest.skipUnless(LINUX and ABI >= 4, "Landlock ABI 4+ for TCP rules")
class NetworkConfinementTest(unittest.TestCase):
    def _listener(self, sock):
        def accept():
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            conn.close()

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        return thread

    def test_connect_is_denied_without_a_declared_port(self):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        self._listener(listener)
        code = (
            "import socket,sys\n"
            "try:\n"
            "    socket.create_connection(('127.0.0.1', {port}), 2)\n"
            "except OSError:\n"
            "    sys.exit(0)\n"
            "sys.exit(3)\n".format(port=port)
        )
        result = _run(code, _family_reads([]), [], network_ports=())
        listener.close()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_declared_port_is_reachable(self):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        self._listener(listener)
        code = (
            "import socket\n"
            "socket.create_connection(('127.0.0.1', {port}), 2).close()\n"
            "print('connected')\n".format(port=port)
        )
        result = _run(code, _family_reads([]), [], network_ports=[port])
        listener.close()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("connected", result.stdout)

    def test_host_allowlist_fails_closed(self):
        marker = Path(tempfile.mkdtemp()) / "spawned"
        code = "open({!r}, 'w').write('x')".format(str(marker))
        with self.assertRaises(sandbox_linux.SandboxUnsupported):
            _run(code, _family_reads([]), [], network_hosts=["example.com"])
        self.assertFalse(marker.exists())


@unittest.skipUnless(LINUX and ABI >= 1, "Landlock ABI 1+ required")
class SeccompTest(unittest.TestCase):
    def test_denied_syscall_kills_the_process(self):
        code = (
            "import ctypes\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "libc.ptrace(0, 0, None, None)\n"
            "print('survived')\n"
        )
        result = _run(code, _family_reads([]), [])
        self.assertEqual(result.returncode, -31, result.stderr)
        self.assertNotIn("survived", result.stdout)

    def test_allowed_syscalls_still_run(self):
        result = _run("print('fine')", _family_reads([]), [])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "fine")


@unittest.skipUnless(LINUX, "Landlock backend is Linux only")
class AbiGateTest(unittest.TestCase):
    """Below ABI 4 a declared no-egress profile cannot be enforced.

    The backend must refuse the spawn instead of running it with an unenforced
    promise; ABI 1-3 hosts are expected to configure the bwrap backend.
    """

    def test_validate_caps_refuses_below_abi_4(self):
        with mock.patch.object(sandbox_linux, "landlock_abi", return_value=3):
            with self.assertRaises(sandbox_linux.SandboxUnsupported) as caught:
                sandbox_linux._validate_caps([], [], (), ())
        self.assertIn("ABI 4", str(caught.exception))
        self.assertIn("bwrap", str(caught.exception))

    def test_run_confined_does_not_spawn_below_abi_4(self):
        marker = Path(tempfile.mkdtemp()) / "spawned"
        code = "open({!r}, 'w').write('x')".format(str(marker))
        with mock.patch.object(sandbox_linux, "landlock_abi", return_value=1):
            with self.assertRaises(sandbox_linux.SandboxUnsupported):
                _run(code, _family_reads([]), [])
        self.assertFalse(marker.exists())

    def test_dimensions_report_the_refusal_below_abi_4(self):
        with mock.patch.object(sandbox_linux, "landlock_abi", return_value=3):
            dims = sandbox_linux.dimensions()
        self.assertEqual(dims["fs"], "enforced")
        self.assertIn("needs ABI 4", dims["network"])
        self.assertIn("refused", dims["spawn"])
        self.assertIn("unsupported", dims["hosts"])


@unittest.skipUnless(LINUX, "Landlock backend is Linux only")
class SeccompDenylistTest(unittest.TestCase):
    """ptrace's siblings must be denied by number on both target arches."""

    # name -> (x86_64 number, aarch64 number), from the kernel syscall tables.
    SIBLINGS = {
        "process_vm_readv": (310, 270),
        "process_vm_writev": (311, 271),
        "pidfd_open": (434, 434),
        "pidfd_getfd": (438, 438),
    }

    def test_siblings_are_named_in_the_deny_list(self):
        for name in self.SIBLINGS:
            self.assertIn(name, sandbox_linux.DENIED_SYSCALLS)

    def test_sibling_numbers_are_pinned_for_both_architectures(self):
        for name, (x86_64, aarch64) in self.SIBLINGS.items():
            self.assertEqual(
                sandbox_linux._SYSCALL_NR["x86_64"][name], x86_64,
                "x86_64 number for {}".format(name),
            )
            self.assertEqual(
                sandbox_linux._SYSCALL_NR["aarch64"][name], aarch64,
                "aarch64 number for {}".format(name),
            )

    def test_every_denied_name_has_a_number_on_every_architecture(self):
        for arch, table in sandbox_linux._SYSCALL_NR.items():
            for name in sandbox_linux.DENIED_SYSCALLS:
                self.assertIn(name, table, "{} missing for {}".format(name, arch))

    def test_emitted_filter_carries_the_sibling_numbers(self):
        built = sandbox_linux._seccomp_filter("x86_64")
        self.assertIsNotNone(built)
        program, _ = built
        numbers = [instruction.k for instruction in program]
        for x86_64, _aarch64 in self.SIBLINGS.values():
            self.assertIn(x86_64, numbers)


@unittest.skipUnless(LINUX and ABI >= 4, "Landlock ABI 4+ required")
class SetupDeadlineTest(unittest.TestCase):
    def test_stalled_setup_helper_is_killed_and_refused(self):
        """A helper that blocks before exec must not outlive setup_timeout."""
        marker = Path(tempfile.mkdtemp()) / "spawned"
        build = sandbox_linux._helper_argv

        def _stalling_helper(argv, spec, report_fd):
            built = build(argv, spec, report_fd)
            # Index 2 is the program passed to ``python -c``: sleep before the
            # profile is applied, i.e. exactly the setup stall this bounds.
            built[2] = "import time\ntime.sleep(5.0)\n" + built[2]
            return built

        code = "open({!r}, 'w').write('x')".format(str(marker))
        started = time.monotonic()
        with mock.patch.object(sandbox_linux, "_helper_argv", _stalling_helper):
            with self.assertRaises(sandbox_linux.SandboxUnsupported) as caught:
                sandbox_linux.run_confined(
                    _python(code),
                    fs_read=_family_reads([]),
                    timeout=30,
                    setup_timeout=0.3,
                )
        elapsed = time.monotonic() - started
        self.assertIn("did not report back", str(caught.exception))
        # The exec never happened, so the child's first action never ran.
        self.assertFalse(marker.exists())
        # The setup deadline, not the 30s run timeout, ended it.
        self.assertLess(elapsed, 4.0)


@unittest.skipUnless(LINUX and ABI >= 4, "Landlock ABI 4+ required")
class SetupFailureTest(unittest.TestCase):
    def test_helper_setup_failure_is_reported_not_blamed_on_the_deadline(self):
        marker = Path(tempfile.mkdtemp()) / "spawned"
        build = sandbox_linux._helper_argv

        def _failing_helper(argv, spec, report_fd):
            built = build(argv, spec, report_fd)
            built[2] = (
                "import sys\n"
                "sys.stderr.write({!r})\n"
                "sys.exit({})\n"
            ).format(
                sandbox_linux._SETUP_FAILED + "deliberate failure\n",
                sandbox_linux._HELPER_EXIT,
            ) + built[2]
            return built

        code = "open({!r}, 'w').write('x')".format(str(marker))
        with mock.patch.object(sandbox_linux, "_helper_argv", _failing_helper):
            with self.assertRaises(sandbox_linux.SandboxUnsupported) as caught:
                sandbox_linux.run_confined(
                    _python(code), fs_read=_family_reads([]), timeout=30
                )
        self.assertIn("deliberate failure", str(caught.exception))
        self.assertNotIn("did not report back", str(caught.exception))
        self.assertFalse(marker.exists())


@unittest.skipUnless(LINUX and ABI >= 4, "Landlock ABI 4+ required")
class RunTimeoutTest(unittest.TestCase):
    def test_timeout_is_distinct_from_unsupported_and_carries_output(self):
        code = (
            "import sys, time\n"
            "sys.stdout.write('started\\n')\n"
            "sys.stdout.flush()\n"
            "time.sleep(10)\n"
        )
        with self.assertRaises(sandbox_linux.SandboxTimeout) as caught:
            sandbox_linux.run_confined(
                _python(code), fs_read=_family_reads([]), timeout=0.5
            )
        error = caught.exception
        self.assertEqual(error.timeout, 0.5)
        self.assertIn("started", error.stdout)
        self.assertNotIsInstance(error, sandbox_linux.SandboxUnsupported)


@unittest.skipUnless(LINUX and ABI >= 4, "Landlock ABI 4+ required")
class RunConfinedProfileTest(unittest.TestCase):
    def test_profile_records_the_kernel_abi(self):
        result = _run("print('ok')", _family_reads([]), [])
        self.assertEqual(result.profile["abi"], ABI)
        self.assertEqual(result.profile["backend"], "landlock")

    def test_duplicate_ports_are_collapsed_preserving_order(self):
        result = _run(
            "print('ok')", _family_reads([]), [],
            network_ports=[443, 443, 80, 443],
        )
        self.assertEqual(result.profile["ports"], [443, 80])

    def test_env_replaces_the_child_environment(self):
        code = (
            "import json, os\n"
            "print(json.dumps(dict(os.environ), sort_keys=True))\n"
        )
        result = sandbox_linux.run_confined(
            _python(code),
            fs_read=_family_reads([]),
            timeout=30,
            env={"DT_SANDBOX_ONLY": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        child_env = json.loads(result.stdout)
        self.assertEqual(child_env.get("DT_SANDBOX_ONLY"), "1")
        self.assertNotIn("HOME", child_env)
        self.assertNotEqual(child_env, dict(os.environ))

    def test_missing_executable_is_reported_as_unsupported(self):
        with self.assertRaises(sandbox_linux.SandboxUnsupported):
            sandbox_linux.run_confined(
                ["/definitely/not/a/binary"], timeout=5,
            )


@unittest.skipUnless(LINUX, "Landlock backend is Linux only")
class DimensionsTest(unittest.TestCase):
    def test_dimensions_match_what_the_kernel_enforces(self):
        dims = sandbox_linux.dimensions()
        self.assertEqual(dims["backend"], "landlock")
        if ABI < 1:
            self.assertEqual(dims["fs"], "unsupported")
            return
        self.assertEqual(dims["fs"], "enforced")
        self.assertEqual(dims["seccomp"], "enforced (deny list)")
        self.assertIn("unsupported", dims["hosts"])
        if ABI >= 4:
            self.assertIn("tcp-connect", dims["network"])
            # The promise is only about connect(); say so where it is printed.
            self.assertIn("bind/listen", dims["network"])
            self.assertIn("UDP", dims["network"])
            self.assertNotIn("spawn", dims)
        else:
            self.assertIn("needs ABI 4", dims["network"])
            self.assertIn("refused", dims["spawn"])


if __name__ == "__main__":
    unittest.main()

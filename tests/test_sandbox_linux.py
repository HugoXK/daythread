import platform
import socket
import sys
import tempfile
import threading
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
class DimensionsTest(unittest.TestCase):
    def test_dimensions_match_what_the_kernel_enforces(self):
        dims = sandbox_linux.dimensions()
        self.assertEqual(dims["backend"], "landlock")
        if ABI < 1:
            self.assertEqual(dims["fs"], "unsupported")
            return
        self.assertEqual(dims["fs"], "enforced")
        self.assertEqual(dims["network"], "ports-only" if ABI >= 4 else "unsupported")
        self.assertIn("unsupported", dims["hosts"])


if __name__ == "__main__":
    unittest.main()

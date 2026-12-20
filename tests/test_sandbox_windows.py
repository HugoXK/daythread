import contextlib
import ctypes
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from daythread import sandbox, sandbox_windows
from daythread.db import connect, init_db, set_setting
from daythread.errors import ValidationError
from daythread.sandbox_profile import SandboxProfile

KILL = sandbox_windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
MEMORY = sandbox_windows.JOB_OBJECT_LIMIT_JOB_MEMORY
CPU = sandbox_windows.JOB_OBJECT_LIMIT_JOB_TIME
PROCESSES = sandbox_windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS


class FakeKernel32:
    """A recording fake for the job launcher's Win32 calls."""

    def __init__(self, fail=(), exit_code=7, std_handles=None):
        self.calls = []
        self.fail = set(fail)
        self.exit_code = exit_code
        self.captured = {}
        self.std_handles = {-10: 10, -11: 11, -12: 12}
        if std_handles:
            self.std_handles.update(std_handles)

    def _result(self, name, ok=1):
        self.calls.append((name,))
        return 0 if name in self.fail else ok

    def CreateJobObjectW(self, attrs, name):
        return self._result("CreateJobObjectW", 100)

    def SetInformationJobObject(self, job, info_class, info, size):
        self.calls.append(("SetInformationJobObject", job, info_class, info, size))
        return 0 if "SetInformationJobObject" in self.fail else 1

    def GetStdHandle(self, which):
        self.calls.append(("GetStdHandle", which))
        if "GetStdHandle" in self.fail:
            return 0
        return self.std_handles.get(which, 0)

    def CreateProcessW(self, app, cmdline, proc_attrs, thread_attrs, inherit,
                       flags, env, cwd, startup, process_info):
        self.calls.append(("CreateProcessW", app, cmdline, flags, env))
        if "CreateProcessW" in self.fail:
            return 0
        self.captured["command_line"] = cmdline.value
        self.captured["flags"] = flags
        self.captured["inherit"] = inherit
        started = ctypes.cast(
            startup, ctypes.POINTER(sandbox_windows.STARTUPINFOW)
        ).contents
        self.captured["startup"] = {
            "dwFlags": started.dwFlags,
            "hStdInput": started.hStdInput,
            "hStdOutput": started.hStdOutput,
            "hStdError": started.hStdError,
        }
        proc = ctypes.cast(
            process_info, ctypes.POINTER(sandbox_windows.PROCESS_INFORMATION)
        ).contents
        proc.hProcess = 200
        proc.hThread = 201
        proc.dwProcessId = 1234
        proc.dwThreadId = 1235
        return 1

    def AssignProcessToJobObject(self, job, process):
        self.calls.append(("AssignProcessToJobObject", job, process))
        return 0 if "AssignProcessToJobObject" in self.fail else 1

    def ResumeThread(self, thread):
        self.calls.append(("ResumeThread", thread))
        return 0xFFFFFFFF if "ResumeThread" in self.fail else 1

    def WaitForSingleObject(self, process, millis):
        self.calls.append(("WaitForSingleObject", process, millis))
        return 0xFFFFFFFF if "WaitForSingleObject" in self.fail else 0

    def GetExitCodeProcess(self, process, out):
        self.calls.append(("GetExitCodeProcess", process, out))
        if "GetExitCodeProcess" in self.fail:
            return 0
        ctypes.cast(out, ctypes.POINTER(ctypes.c_uint32)).contents.value = self.exit_code
        return 1

    def TerminateProcess(self, process, code):
        self.calls.append(("TerminateProcess", process, code))
        return 1

    def CloseHandle(self, handle):
        self.calls.append(("CloseHandle", handle))
        return 1

    def names(self):
        return [call[0] for call in self.calls]


class JobObjectSpecTest(unittest.TestCase):
    def test_limits_map_to_job_object_fields(self):
        profile = SandboxProfile(
            max_memory_mb=128, max_cpu_seconds=2, max_processes=4
        )
        spec = sandbox_windows.job_spec(profile)
        self.assertEqual(spec.flags, KILL | MEMORY | CPU | PROCESSES)
        self.assertEqual(spec.job_memory_limit, 134217728)
        self.assertEqual(spec.per_job_user_time_limit, 20000000)
        self.assertEqual(spec.active_process_limit, 4)
        self.assertEqual(
            sandbox_windows.decode_spec(sandbox_windows.encode_spec(spec)), spec
        )
        bare = sandbox_windows.job_spec(SandboxProfile())
        self.assertEqual(bare.flags, KILL)
        self.assertIsNone(bare.job_memory_limit)
        self.assertIsNone(bare.per_job_user_time_limit)
        self.assertIsNone(bare.active_process_limit)
        memory_only = sandbox_windows.job_spec(SandboxProfile(max_memory_mb=1))
        self.assertEqual(memory_only.flags, KILL | MEMORY)
        self.assertEqual(memory_only.job_memory_limit, 1024 * 1024)
        self.assertIsNone(memory_only.per_job_user_time_limit)
        self.assertIsNone(memory_only.active_process_limit)

    def test_oversized_limit_is_refused_by_name(self):
        empty = {"max_memory_mb": None, "max_cpu_seconds": None, "max_processes": None}
        cases = [
            (SimpleNamespace(**dict(empty, max_processes=0)), "max_processes"),
            (SimpleNamespace(**dict(empty, max_processes=-1)), "max_processes"),
            (SimpleNamespace(**dict(empty, max_cpu_seconds=0)), "max_cpu_seconds"),
            (SandboxProfile(max_processes=1 << 32), "max_processes"),
            (SandboxProfile(max_memory_mb=1 << 50), "max_memory_mb"),
            (SandboxProfile(max_cpu_seconds=1 << 40), "max_cpu_seconds"),
        ]
        for profile, field in cases:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError) as caught:
                    sandbox_windows.job_spec(profile)
                self.assertIn(field, str(caught.exception))

    def test_refusal_matrix_names_the_dimension(self):
        default = SandboxProfile()
        limits = SandboxProfile(
            max_memory_mb=128, max_cpu_seconds=2, max_processes=4
        )
        self.assertIsNone(sandbox_windows.refusal(default))
        self.assertIsNone(sandbox_windows.refusal(limits))
        self.assertIsNone(
            sandbox_windows.refusal(SandboxProfile(fs_write=("$TMP", "$HOME")))
        )
        cases = [
            (SandboxProfile(fs_read=("$HOME",)), "fs_read"),
            (SandboxProfile(fs_write=("$HOME",)), "fs_write"),
            (SandboxProfile(fs_write=("$HOME", "$TMP", "$HOME/out")), "fs_write"),
            (SandboxProfile(network_hosts=()), "network_hosts"),
            (SandboxProfile(network_hosts=("example.com",)), "network_hosts"),
        ]
        for profile, field in cases:
            with self.subTest(field=field):
                reason = sandbox_windows.refusal(profile)
                self.assertIn(field, reason)
                self.assertTrue(reason.startswith("job-object cannot enforce "))
                for allow_network in (True, False):
                    self.assertEqual(
                        sandbox.enforceability(
                            profile, "job-object", allow_network=allow_network),
                        sandbox_windows.refusal(
                            profile, allow_network=allow_network),
                    )
        denied = sandbox_windows.refusal(default, allow_network=False)
        self.assertIn("network", denied)
        for profile in (default, limits):
            for allow_network in (True, False):
                with self.subTest(profile=str(profile),
                                  allow_network=allow_network):
                    self.assertEqual(
                        sandbox.enforceability(
                            profile, "job-object", allow_network=allow_network),
                        sandbox_windows.refusal(
                            profile, allow_network=allow_network),
                    )

    def test_env_allow_is_accepted_by_refusal_matrix(self):
        allowed = SandboxProfile(env_allow=("DT_TOKEN",))
        self.assertIsNone(sandbox_windows.refusal(allowed, allow_network=True))
        self.assertIsNone(sandbox.enforceability(allowed, "job-object"))
        self.assertIsNone(
            sandbox_windows.refusal(SandboxProfile(env_allow=("PATH",))))
        cases = [
            (SandboxProfile(fs_read=("$HOME",)), "fs_read"),
            (SandboxProfile(fs_write=("$HOME",)), "fs_write"),
            (SandboxProfile(network_hosts=()), "network_hosts"),
            (SandboxProfile(network_hosts=("example.com",)), "network_hosts"),
        ]
        for profile, field in cases:
            with self.subTest(field=field):
                reason = sandbox_windows.refusal(profile)
                self.assertIn(field, reason)
                self.assertTrue(reason.startswith("job-object cannot enforce "))
                self.assertEqual(
                    sandbox.enforceability(profile, "job-object"), reason)
        denied = sandbox_windows.refusal(allowed, allow_network=False)
        self.assertIn("network", denied)
        self.assertEqual(
            sandbox.enforceability(
                allowed, "job-object", allow_network=False),
            denied)
        with mock.patch("daythread.sandbox.shutil.which",
                        return_value="/usr/bin/bwrap"):
            wrapped = sandbox._bwrap(
                ["echo", "hi"], Path("."),
                SandboxProfile(env_allow=("PATH",)), True)
        self.assertEqual(wrapped[0], "/usr/bin/bwrap")
        self.assertFalse([item for item in wrapped
                          if item == "PATH" or item.startswith("PATH=")])

    def test_fake_job_api_calls_in_order_and_fails_closed(self):
        spec = sandbox_windows.job_spec(
            SandboxProfile(max_memory_mb=128, max_cpu_seconds=2, max_processes=4)
        )
        fake = FakeKernel32(exit_code=7)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = sandbox_windows.launch(
                ["C:\\Python312\\python.exe", "-c", 'print("hi there")'],
                spec,
                kernel32=fake,
                advapi32=object(),
                get_last_error=lambda: 5,
            )
        self.assertEqual(code, 7)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(fake.names(), [
            "CreateJobObjectW",
            "SetInformationJobObject",
            "GetStdHandle",
            "GetStdHandle",
            "GetStdHandle",
            "CreateProcessW",
            "AssignProcessToJobObject",
            "ResumeThread",
            "WaitForSingleObject",
            "GetExitCodeProcess",
            "CloseHandle",
            "CloseHandle",
            "CloseHandle",
        ])
        self.assertEqual(
            [c for c in fake.calls if c[0] == "GetStdHandle"],
            [("GetStdHandle", -10), ("GetStdHandle", -11), ("GetStdHandle", -12)],
        )
        self.assertTrue(fake.captured["inherit"])
        self.assertEqual(fake.captured["startup"], {
            "dwFlags": sandbox_windows.STARTF_USESTDHANDLES,
            "hStdInput": 10,
            "hStdOutput": 11,
            "hStdError": 12,
        })
        self.assertEqual(fake.names()[-3:], ["CloseHandle"] * 3)
        self.assertEqual(
            {call[1] for call in fake.calls if call[0] == "CloseHandle"},
            {100, 200, 201},
        )
        info_call = [c for c in fake.calls if c[0] == "SetInformationJobObject"][0]
        self.assertEqual(info_call[1:3], (100, 9))
        info = ctypes.cast(
            info_call[3],
            ctypes.POINTER(sandbox_windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION),
        ).contents
        self.assertEqual(info.BasicLimitInformation.LimitFlags, spec.flags)
        self.assertEqual(info.JobMemoryLimit, 134217728)
        self.assertEqual(info.BasicLimitInformation.PerJobUserTimeLimit, 20000000)
        self.assertEqual(info.BasicLimitInformation.ActiveProcessLimit, 4)
        self.assertEqual(fake.captured["flags"], sandbox_windows.CREATE_SUSPENDED)
        self.assertEqual(
            sandbox_windows._command_line(["a b", 'c"d', "e\\", ""]),
            '"a b" "c\\"d" e\\ ""',
        )
        self.assertEqual(
            fake.captured["command_line"],
            'C:\\Python312\\python.exe -c "print(\\"hi there\\")"',
        )
        for which in (-10, -11, -12):
            for bad in (0, -1, ctypes.c_void_p(-1).value):
                with self.subTest(which=which, bad=bad):
                    fake = FakeKernel32(std_handles={which: bad})
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err):
                        code = sandbox_windows.launch(
                            ["python", "-c", "print(1)"],
                            spec,
                            kernel32=fake,
                            advapi32=object(),
                            get_last_error=lambda: 5,
                        )
                    self.assertEqual(code, sandbox_windows._LAUNCH_FAILED)
                    self.assertIn("sandbox_windows: GetStdHandle failed "
                                  "(Win32 error 5)", err.getvalue())
                    self.assertNotIn("CreateProcessW", fake.names())
                    self.assertNotIn("TerminateProcess", fake.names())
                    self.assertIn(("CloseHandle", 100), fake.calls)
                    self.assertEqual(
                        fake.names().count("GetStdHandle"),
                        { -10: 1, -11: 2, -12: 3 }[which],
                    )

    def test_launcher_win32_failure_matrix_fails_closed_and_cleans_up(self):
        spec = sandbox_windows.job_spec(
            SandboxProfile(max_memory_mb=128, max_cpu_seconds=2, max_processes=4)
        )
        all_apis = (
            "CreateJobObjectW",
            "SetInformationJobObject",
            "GetStdHandle",
            "CreateProcessW",
            "AssignProcessToJobObject",
            "ResumeThread",
            "WaitForSingleObject",
            "GetExitCodeProcess",
        )
        post_spawn = (
            "AssignProcessToJobObject",
            "ResumeThread",
            "WaitForSingleObject",
            "GetExitCodeProcess",
        )
        pre_process = ("CreateJobObjectW", "SetInformationJobObject", "GetStdHandle")
        resumed = ("ResumeThread", "WaitForSingleObject", "GetExitCodeProcess")
        for api in all_apis:
            with self.subTest(api=api):
                fake = FakeKernel32(fail={api})
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = sandbox_windows.launch(
                        ["python", "-c", "print(1)"],
                        spec,
                        kernel32=fake,
                        advapi32=object(),
                        get_last_error=lambda: 5,
                    )
                self.assertEqual(code, sandbox_windows._LAUNCH_FAILED)
                self.assertIn(
                    "sandbox_windows: {} failed (Win32 error 5)".format(api),
                    err.getvalue(),
                )
                names = fake.names()
                if api in resumed:
                    self.assertEqual(names.count("ResumeThread"), 1)
                else:
                    self.assertNotIn("ResumeThread", names)
                terminated = [c for c in fake.calls if c[0] == "TerminateProcess"]
                closed = [c[1] for c in fake.calls if c[0] == "CloseHandle"]
                if api in post_spawn:
                    self.assertEqual(terminated, [("TerminateProcess", 200, 1)])
                    self.assertEqual(closed, [201, 200, 100])
                else:
                    self.assertEqual(terminated, [])
                    expected_closed = [] if api == "CreateJobObjectW" else [100]
                    self.assertEqual(closed, expected_closed)
                if api in pre_process:
                    self.assertNotIn("CreateProcessW", names)
                if api in pre_process + ("CreateProcessW",):
                    self.assertNotIn("AssignProcessToJobObject", names)
                if api == "CreateProcessW":
                    self.assertEqual(names.count("CreateProcessW"), 1)
                if api in ("CreateProcessW", "AssignProcessToJobObject"):
                    self.assertNotIn("ResumeThread", names)

    def test_launcher_child_inherits_environment(self):
        spec = sandbox_windows.job_spec(SandboxProfile())
        fake = FakeKernel32(exit_code=0)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = sandbox_windows.launch(
                ["python", "-c", "print(1)"], spec,
                kernel32=fake, advapi32=object(), get_last_error=lambda: 5)
        self.assertEqual(code, 0)
        self.assertEqual(err.getvalue(), "")
        create_calls = [call for call in fake.calls
                        if call[0] == "CreateProcessW"]
        self.assertEqual(len(create_calls), 1)
        self.assertIsNone(create_calls[0][4])
        self.assertTrue(fake.captured["inherit"])


class JobObjectPlanTest(unittest.TestCase):
    def test_wrap_plan_builds_the_job_launcher_on_windows(self):
        profile = SandboxProfile(max_memory_mb=128, max_cpu_seconds=2, max_processes=4)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            conn = connect(home / "db.sqlite")
            init_db(conn)
            set_setting(conn, "sandbox.backend", "job-object")
            with mock.patch("daythread.sandbox.platform.system", return_value="Windows"):
                plan = sandbox.wrap_plan(
                    [sys.executable, "-m", "daythread.tool_runner", "--db", "x"],
                    conn, home, profile=profile, allow_network=True)
            conn.close()
        self.assertEqual(plan.backend, "job-object")
        self.assertEqual(plan.argv[:4], (sys.executable, "-m",
                                         "daythread.sandbox_windows", "--spec"))
        self.assertEqual(sandbox_windows.decode_spec(plan.argv[4]),
                         sandbox_windows.job_spec(profile))
        self.assertEqual(plan.argv[5], "--")
        self.assertEqual(plan.argv[6:], (sys.executable, "-m", "daythread.tool_runner",
                                         "--db", "x"))
        env = plan.environment()
        self.assertEqual(env["HOME"], str(home.resolve()))
        self.assertEqual(env["TMPDIR"], str((home / "tmp").resolve()))

    def test_wrap_plan_filters_env_including_env_allow(self):
        profile = SandboxProfile(env_allow=("DT_TOKEN",))
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            conn = connect(home / "db.sqlite")
            init_db(conn)
            set_setting(conn, "sandbox.backend", "job-object")
            with mock.patch.dict(
                os.environ,
                {"DT_TOKEN": "s3cret", "DT_CANARY": "no"}, clear=False,
            ), mock.patch("daythread.sandbox.platform.system",
                          return_value="Windows"):
                plan = sandbox.wrap_plan(
                    [sys.executable, "-m", "daythread.tool_runner", "--db", "x"],
                    conn, home, profile=profile, allow_network=True)
                direct = dict(sandbox._child_env(
                    profile, home, "job-object", home / "tmp"))
            conn.close()
        self.assertEqual(plan.backend, "job-object")
        env = plan.environment()
        self.assertEqual(env["DT_TOKEN"], "s3cret")
        self.assertNotIn("DT_CANARY", env)
        self.assertEqual(env["HOME"], str(home.resolve()))
        self.assertEqual(env["TMPDIR"], str((home / "tmp").resolve()))
        self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
        allowed = set(sandbox.BASE_ENV) | {
            "HOME", "TMPDIR", "PYTHONDONTWRITEBYTECODE", "DT_TOKEN"}
        self.assertTrue(set(env) <= allowed)
        self.assertEqual(direct["DT_TOKEN"], "s3cret")
        self.assertNotIn("DT_CANARY", direct)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DT_ABSENT", None)
            absent = dict(sandbox._child_env(
                SandboxProfile(env_allow=("DT_ABSENT",)), home,
                "job-object", home / "tmp"))
        self.assertNotIn("DT_ABSENT", absent)


@unittest.skipUnless(
    sys.platform == "win32",
    "native Windows Job Object test (no Windows runner in CI)",
)
class WindowsJobObjectTest(unittest.TestCase):
    def test_process_limit_kills_spawned_tree(self):
        spec = sandbox_windows.job_spec(SandboxProfile(max_processes=1))
        child = (
            "import subprocess, sys\n"
            "try:\n"
            "    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "except OSError:\n"
            "    sys.exit(7)\n"
            "sys.exit(0)\n"
        )
        command = [sys.executable, "-m", "daythread.sandbox_windows",
                   "--spec", sandbox_windows.encode_spec(spec),
                   "--", sys.executable, "-c", child]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(completed.returncode, 7, completed.stderr)


if __name__ == "__main__":
    unittest.main()

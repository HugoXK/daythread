"""Windows Job Object sandbox backend (#64 slice f).

Resource limits only: ``max_memory_mb``, ``max_cpu_seconds``,
``max_processes`` and ``KILL_ON_JOB_CLOSE`` for tree kill.  A Job Object does
not confine the filesystem, network or environment, so any declared dimension
beyond the legacy baseline is refused by name before a spawn.  Win32 loads
lazily, so CI can test the call order and failures with a fake kernel32.
"""

from __future__ import annotations

import base64
import ctypes
import json
import platform
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from . import sandbox_profile
from .errors import ValidationError

BACKEND = "job-object"

JOB_OBJECT_LIMIT_JOB_TIME = 0x4
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x8
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_KNOWN_FLAGS = (JOB_OBJECT_LIMIT_JOB_TIME | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)

JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
CREATE_SUSPENDED = 0x4
STARTF_USESTDHANDLES = 0x100
STD_INPUT_HANDLE = -10
STD_OUTPUT_HANDLE = -11
STD_ERROR_HANDLE = -12
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0
_DWORD_MAX = 0xFFFFFFFF
_I64_MAX = 0x7FFFFFFFFFFFFFFF
_U64_MAX = 0xFFFFFFFFFFFFFFFF
_FAILED_DWORD = 0xFFFFFFFF
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_LAUNCH_FAILED = 125

_DWORD = ctypes.c_uint32


def _field_error(field: str, detail: str) -> ValidationError:
    return ValidationError("job-object {} {}".format(field, detail))


def _bounded(value: Any, field: str, scale: int, maximum: int) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _field_error(field, "must be a positive integer")
    if value * scale > maximum:
        raise _field_error(field, "does not fit the Win32 field")
    return value * scale


@dataclass(frozen=True)
class JobSpec:
    """The limits a job carries.  ``None`` means "no limit, flag clear"."""

    flags: int = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    job_memory_limit: Optional[int] = None
    per_job_user_time_limit: Optional[int] = None
    active_process_limit: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"flags": self.flags, "job_memory_limit": self.job_memory_limit,
                "per_job_user_time_limit": self.per_job_user_time_limit,
                "active_process_limit": self.active_process_limit}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "JobSpec":
        if not isinstance(data, Mapping):
            raise ValidationError("job-object spec must be a JSON object")
        fields = {"flags", "job_memory_limit", "per_job_user_time_limit",
                  "active_process_limit"}
        unknown = sorted(set(data) - fields)
        if unknown:
            raise ValidationError(
                "job-object spec has unknown field(s): {}".format(", ".join(unknown)))
        flags = data.get("flags", JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
        if isinstance(flags, bool) or not isinstance(flags, int) or flags < 0:
            raise _field_error("flags", "must be a non-negative integer")
        if flags & ~_KNOWN_FLAGS or not flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE:
            raise _field_error(
                "flags", "must include KILL_ON_JOB_CLOSE and only documented bits")
        limits = {
            "job_memory_limit": _bounded(data.get("job_memory_limit"),
                                         "job_memory_limit", 1, _U64_MAX),
            "per_job_user_time_limit": _bounded(
                data.get("per_job_user_time_limit"), "per_job_user_time_limit", 1,
                _I64_MAX),
            "active_process_limit": _bounded(
                data.get("active_process_limit"), "active_process_limit", 1,
                _DWORD_MAX),
        }
        for bit, field in ((JOB_OBJECT_LIMIT_JOB_MEMORY, "job_memory_limit"),
                           (JOB_OBJECT_LIMIT_JOB_TIME, "per_job_user_time_limit"),
                           (JOB_OBJECT_LIMIT_ACTIVE_PROCESS, "active_process_limit")):
            if bool(flags & bit) != (limits[field] is not None):
                raise _field_error(field, "does not match its flag in spec")
        return cls(flags=flags, **limits)


def job_spec(profile: sandbox_profile.SandboxProfile) -> JobSpec:
    """Map the profile limits to the Job Object fields and units."""
    flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    memory = _bounded(getattr(profile, "max_memory_mb", None),
                      "max_memory_mb", 1024 * 1024, _U64_MAX)
    if memory is not None:
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY
    cpu = _bounded(getattr(profile, "max_cpu_seconds", None),
                   "max_cpu_seconds", 10_000_000, _I64_MAX)
    if cpu is not None:
        flags |= JOB_OBJECT_LIMIT_JOB_TIME
    processes = _bounded(getattr(profile, "max_processes", None),
                         "max_processes", 1, _DWORD_MAX)
    if processes is not None:
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    return JobSpec(flags=flags, job_memory_limit=memory,
                   per_job_user_time_limit=cpu, active_process_limit=processes)


def refusal(
    profile: sandbox_profile.SandboxProfile, *, allow_network: bool = True
) -> Optional[str]:
    """Why a Job Object cannot honour this profile, or ``None`` when it can."""
    if profile.fs_read:
        return "job-object cannot enforce fs_read"
    if set(profile.fs_write) != set(sandbox_profile.DEFAULT_FS_WRITE):
        return "job-object cannot enforce fs_write"
    if profile.env_allow:
        return "job-object cannot enforce env_allow"
    if profile.network_hosts is not None:
        return "job-object cannot enforce network_hosts"
    if not allow_network:
        return "job-object cannot enforce network (allow_network=False)"
    return None


def encode_spec(spec: JobSpec) -> str:
    raw = json.dumps(spec.to_dict(), sort_keys=True, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_spec(token: str) -> JobSpec:
    try:
        raw = base64.b64decode(token.encode("ascii"), altchars=b"-_", validate=True)
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, TypeError, UnicodeError) as exc:
        raise ValidationError(
            "job-object spec is not valid base64url JSON: {}".format(exc))
    return JobSpec.from_dict(data)


# --- Win32 ABI -------------------------------------------------------------


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", _DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", _DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", _DWORD),
        ("SchedulingClass", _DWORD),
    ]

class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint64)
        for name in ("ReadOperationCount", "WriteOperationCount",
                     "OtherOperationCount", "ReadTransferCount",
                     "WriteTransferCount", "OtherTransferCount")
    ]

class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", _DWORD),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", _DWORD), ("dwY", _DWORD), ("dwXSize", _DWORD),
        ("dwYSize", _DWORD), ("dwXCountChars", _DWORD),
        ("dwYCountChars", _DWORD), ("dwFillAttribute", _DWORD),
        ("dwFlags", _DWORD), ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", _DWORD),
        ("dwThreadId", _DWORD),
    ]

def _load_libraries():
    if platform.system() != "Windows" or not hasattr(ctypes, "WinDLL"):
        raise ValidationError("job-object is only available on Windows")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    k = kernel32
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k.CreateJobObjectW.restype = ctypes.c_void_p
    k.GetStdHandle.argtypes = [ctypes.c_int]
    k.GetStdHandle.restype = ctypes.c_void_p
    k.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                          ctypes.c_void_p, _DWORD]
    k.SetInformationJobObject.restype = ctypes.c_int
    k.CreateProcessW.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_int, _DWORD, ctypes.c_void_p, ctypes.c_wchar_p,
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    k.CreateProcessW.restype = ctypes.c_int
    k.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k.AssignProcessToJobObject.restype = ctypes.c_int
    k.ResumeThread.argtypes = [ctypes.c_void_p]
    k.ResumeThread.restype = _DWORD
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, _DWORD]
    k.WaitForSingleObject.restype = _DWORD
    k.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(_DWORD)]
    k.GetExitCodeProcess.restype = ctypes.c_int
    k.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    k.TerminateProcess.restype = ctypes.c_int
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    k.CloseHandle.restype = ctypes.c_int
    return kernel32, advapi32


def _command_line(argv: Sequence[str]) -> str:
    """Quote one Windows command line (the algorithm ``subprocess`` uses)."""
    parts: List[str] = []
    for arg in argv:
        if not arg:
            parts.append('""')
            continue
        if not any(ch in arg for ch in ' \t\n\v"'):
            parts.append(arg)
            continue
        out: List[str] = ['"']
        backslashes = 0
        for ch in arg:
            if ch == "\\":
                backslashes += 1
            elif ch == '"':
                out.append("\\" * (backslashes * 2 + 1) + '"')
                backslashes = 0
            else:
                out.append("\\" * backslashes + ch)
                backslashes = 0
        out.append("\\" * (backslashes * 2) + '"')
        parts.append("".join(out))
    return " ".join(parts)


def _handle(value: Any) -> int:
    if value is None:
        return 0
    if hasattr(value, "value"):
        value = value.value
    return int(value or 0)


def _u32(value: Any) -> int:
    return int(value) & _DWORD_MAX


def _report(api: str, code: int) -> int:
    sys.stderr.write("sandbox_windows: {} failed (Win32 error {})\n".format(api, code))
    sys.stderr.flush()
    return _LAUNCH_FAILED


def _close(kernel32, *handles: int) -> None:
    for handle in handles:
        if handle:
            kernel32.CloseHandle(handle)


def launch(
    argv: Sequence[str],
    spec: JobSpec,
    *,
    kernel32: Any = None,
    advapi32: Any = None,
    get_last_error: Optional[Callable[[], int]] = None,
) -> int:
    """Run ``argv`` under a Job Object and return the child's exit code.

    Any Win32 failure prints the API name and error number to stderr, kills a
    created child, closes every handle and returns non-zero.  ``ResumeThread``
    runs only after the child was assigned to the job.
    """
    if not argv:
        raise ValidationError("job-object command is empty")
    real = kernel32 is None
    if real:
        kernel32, advapi32 = _load_libraries()
    if get_last_error is None:
        get_last_error = getattr(ctypes, "get_last_error", lambda: 0)
    job = _handle(kernel32.CreateJobObjectW(None, None))
    if not job:
        return _report("CreateJobObjectW", int(get_last_error()))
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    basic = info.BasicLimitInformation
    basic.LimitFlags = spec.flags
    if spec.per_job_user_time_limit is not None:
        basic.PerJobUserTimeLimit = spec.per_job_user_time_limit
    if spec.active_process_limit is not None:
        basic.ActiveProcessLimit = spec.active_process_limit
    if spec.job_memory_limit is not None:
        info.JobMemoryLimit = spec.job_memory_limit
    if not kernel32.SetInformationJobObject(
        job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(info),
        ctypes.sizeof(info),
    ):
        code = int(get_last_error())
        _close(kernel32, job)
        return _report("SetInformationJobObject", code)
    startup = STARTUPINFOW()
    startup.cb = ctypes.sizeof(STARTUPINFOW)
    handles = []
    for which in (STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE):
        handle = _handle(kernel32.GetStdHandle(which))
        if not handle or handle in (-1, _INVALID_HANDLE_VALUE):
            code = int(get_last_error())
            _close(kernel32, job)
            return _report("GetStdHandle", code)
        handles.append(handle)
    startup.dwFlags = STARTF_USESTDHANDLES
    startup.hStdInput, startup.hStdOutput, startup.hStdError = handles
    process_info = PROCESS_INFORMATION()
    buffer = ctypes.create_unicode_buffer(_command_line(argv))
    command_arg = buffer if not real else ctypes.cast(buffer, ctypes.c_wchar_p)
    if not kernel32.CreateProcessW(
        None, command_arg, None, None, True, CREATE_SUSPENDED, None, None,
        ctypes.byref(startup), ctypes.byref(process_info),
    ):
        code = int(get_last_error())
        _close(kernel32, job)
        return _report("CreateProcessW", code)
    process = _handle(process_info.hProcess)
    thread = _handle(process_info.hThread)

    def abort(api: str, code: int) -> int:
        if process:
            kernel32.TerminateProcess(process, 1)
        _close(kernel32, thread, process, job)
        return _report(api, code)

    if not kernel32.AssignProcessToJobObject(job, process):
        return abort("AssignProcessToJobObject", int(get_last_error()))
    if _u32(kernel32.ResumeThread(thread)) == _FAILED_DWORD:
        return abort("ResumeThread", int(get_last_error()))
    if _u32(kernel32.WaitForSingleObject(process, INFINITE)) != WAIT_OBJECT_0:
        return abort("WaitForSingleObject", int(get_last_error()))
    exit_code = _DWORD(0)
    if not kernel32.GetExitCodeProcess(process, ctypes.byref(exit_code)):
        return abort("GetExitCodeProcess", int(get_last_error()))
    _close(kernel32, thread, process, job)
    return int(exit_code.value)


def main(
    argv: Optional[Sequence[str]] = None,
    *,
    kernel32: Any = None,
    advapi32: Any = None,
    get_last_error: Optional[Callable[[], int]] = None,
) -> int:
    """``python -m daythread.sandbox_windows --spec <b64url JSON> -- <cmd>``."""
    args = list(sys.argv[1:] if argv is None else argv)
    usage = "usage: sandbox_windows --spec <base64url JSON> -- <command...>"
    if "--" not in args:
        raise ValidationError(usage)
    split = args.index("--")
    options, command = args[:split], args[split + 1:]
    if len(options) != 2 or options[0] != "--spec":
        raise ValidationError(usage)
    return launch(command, decode_spec(options[1]), kernel32=kernel32,
                  advapi32=advapi32, get_last_error=get_last_error)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValidationError, OSError) as exc:
        sys.stderr.write("sandbox_windows: {}\n".format(exc))
        sys.exit(_LAUNCH_FAILED)

"""Linux Landlock + seccomp confinement backend (#64 slice b).

The slice is deliberately small and fail-closed (ADR-lite D3): a resolved
capability set is applied to a child process before ``execve``; when the kernel
cannot enforce what the manifest declared, setup raises
:class:`SandboxUnsupported` instead of running the process unsandboxed.

Enforcement is split by what the kernel can actually do unprivileged:

* file access — Landlock, ABI 1+;
* TCP egress — Landlock network rules, ABI 4+ (deny every port by default,
  allow the declared ports);
* syscalls — a seccomp-BPF deny list that kills the process on a match.

An allowlist of *hosts* (as opposed to ports) needs a network namespace, which
this backend cannot create without privilege; a manifest that declares hosts
is therefore reported unsupported rather than silently downgraded to a port
filter. Slice ``64e`` wires the backend into the run loop and the ledger.
"""

from __future__ import annotations

import ctypes
import os
import platform
import struct
import subprocess
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

BACKEND = "landlock"

# Landlock syscalls are 444/445/446 on every architecture this project targets.
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446

_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_LANDLOCK_RULE_NET_PORT = 2

_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2

# Landlock filesystem access bits (uapi/linux/landlock.h).
_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13
_FS_TRUNCATE = 1 << 14
_FS_IOCTL_DEV = 1 << 15

_FS_READ = _FS_READ_FILE | _FS_READ_DIR
_FS_WRITE = (
    _FS_WRITE_FILE
    | _FS_REMOVE_DIR
    | _FS_REMOVE_FILE
    | _FS_MAKE_CHAR
    | _FS_MAKE_DIR
    | _FS_MAKE_REG
    | _FS_MAKE_SOCK
    | _FS_MAKE_FIFO
    | _FS_MAKE_BLOCK
    | _FS_MAKE_SYM
)
_FS_ALL_V1 = (1 << 13) - 1  # every bit defined by ABI 1 (execute..make_sym)

_NET_BIND_TCP = 1 << 0
_NET_CONNECT_TCP = 1 << 1

_AUDIT_ARCH = {
    "x86_64": 0xC000003E,
    "AMD64": 0xC000003E,
    "aarch64": 0xC00000B7,
    "arm64": 0xC00000B7,
}

_LIBC = ctypes.CDLL(None, use_errno=True)

PR_SET_NO_NEW_PRIVS = _PR_SET_NO_NEW_PRIVS

# Syscalls killed on sight. Kept to a small, auditable deny list: an allowlist
# would have to cover every syscall Python and the child's own toolchain use,
# and a wrong allowlist breaks real tools in ways the bench cannot see.
DENIED_SYSCALLS: Tuple[str, ...] = (
    "ptrace",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "bpf",
    "userfaultfd",
    "perf_event_open",
    "kexec_load",
    "kexec_file_load",
    "keyctl",
    "add_key",
    "request_key",
    "open_by_handle_at",
    "name_to_handle_at",
    "setns",
    "unshare",
    "init_module",
    "finit_module",
    "delete_module",
    "reboot",
    "swapon",
    "swapoff",
    "acct",
)

# Syscall numbers are literal data, transcribed from the kernel headers:
# x86_64 -> arch/x86/entry/syscalls/syscall_64.tbl, aarch64 -> include/uapi/asm-generic/unistd.h.
# They are pinned per architecture instead of resolved at runtime so the filter
# is the same bytes on every host; the arch gate below rejects a mismatch.
_SYSCALL_NR = {
    # x86_64 numbers; the arch gate in the filter keeps the wrong table from
    # running on aarch64 (slice 64b targets the CI x86_64 job first).
    "x86_64": {
        "ptrace": 101,
        "mount": 165,
        "umount2": 166,
        "pivot_root": 155,
        "chroot": 161,
        "bpf": 321,
        "userfaultfd": 323,
        "perf_event_open": 298,
        "kexec_load": 246,
        "kexec_file_load": 320,
        "keyctl": 250,
        "add_key": 248,
        "request_key": 249,
        "open_by_handle_at": 304,
        "name_to_handle_at": 303,
        "setns": 308,
        "unshare": 272,
        "init_module": 175,
        "finit_module": 313,
        "delete_module": 176,
        "reboot": 169,
        "swapon": 167,
        "swapoff": 168,
        "acct": 163,
    },
    "aarch64": {
        "ptrace": 117,
        "mount": 40,
        "umount2": 39,
        "pivot_root": 41,
        "chroot": 51,
        "bpf": 280,
        "userfaultfd": 282,
        "perf_event_open": 241,
        "kexec_load": 104,
        "kexec_file_load": 294,
        "keyctl": 219,
        "add_key": 217,
        "request_key": 218,
        "open_by_handle_at": 265,
        "name_to_handle_at": 264,
        "setns": 268,
        "unshare": 97,
        "init_module": 105,
        "finit_module": 273,
        "delete_module": 106,
        "reboot": 142,
        "swapon": 224,
        "swapoff": 225,
        "acct": 89,
    },
}


class SandboxUnsupported(RuntimeError):
    """The declared capability cannot be enforced on this kernel."""


class _RulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class _PathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class _NetPortAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    ]


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


def _arch() -> str:
    machine = platform.machine()
    if machine not in _AUDIT_ARCH:
        raise SandboxUnsupported(
            "Landlock backend does not support architecture {!r}".format(machine)
        )
    return machine


def landlock_abi() -> int:
    """Return the Landlock ABI version, or ``0`` when it is unavailable."""
    if platform.system() != "Linux":
        return 0
    version = _LIBC.syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        ctypes.c_void_p(None),
        ctypes.c_size_t(0),
        ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION),
    )
    if version < 0:
        return 0
    return int(version)


def _fs_mask_for_abi(abi: int) -> int:
    mask = _FS_ALL_V1
    if abi >= 2:
        mask |= _FS_REFER
    if abi >= 3:
        mask |= _FS_TRUNCATE
    if abi >= 5:
        mask |= _FS_IOCTL_DEV
    return mask


def _ruleset_size(abi: int) -> int:
    if abi >= 6:
        return ctypes.sizeof(_RulesetAttr)
    if abi >= 4:
        return 16
    return 8


def _check_path(value: Path, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise ValueError("{} must be an absolute path: {!r}".format(label, str(value)))
    resolved = path.resolve()
    if not resolved.exists():
        raise ValueError("{} does not exist: {!r}".format(label, str(resolved)))
    return resolved


def _file_access(path: Path, access: int) -> int:
    """Narrow directory bits for a regular file (Landlock returns EINVAL)."""
    if path.is_dir():
        return access
    allowed = access
    if access & _FS_READ_DIR:
        allowed = (allowed & ~_FS_READ_DIR) | _FS_READ_FILE
    # Directory-only mutations cannot apply to a single file.
    for bit in (
        _FS_REMOVE_DIR,
        _FS_MAKE_CHAR,
        _FS_MAKE_DIR,
        _FS_MAKE_REG,
        _FS_MAKE_SOCK,
        _FS_MAKE_FIFO,
        _FS_MAKE_BLOCK,
        _FS_MAKE_SYM,
        _FS_REFER,
    ):
        allowed &= ~bit
    return allowed


def _add_path_rule(ruleset_fd: int, path: Path, access: int) -> None:
    access = _file_access(path, access)
    parent_fd = os.open(str(path), os.O_PATH | os.O_CLOEXEC)
    try:
        rule = _PathBeneathAttr(access, parent_fd)
        rc = _LIBC.syscall(
            ctypes.c_long(_SYS_LANDLOCK_ADD_RULE),
            ctypes.c_int(ruleset_fd),
            ctypes.c_int(_LANDLOCK_RULE_PATH_BENEATH),
            ctypes.byref(rule),
            ctypes.c_uint32(0),
        )
        if rc != 0:
            raise SandboxUnsupported(
                "landlock_add_rule(path) failed for {}: {}".format(
                    path, os.strerror(ctypes.get_errno())
                )
            )
    finally:
        os.close(parent_fd)


def _add_port_rule(ruleset_fd: int, port: int) -> None:
    rule = _NetPortAttr(_NET_CONNECT_TCP, int(port))
    rc = _LIBC.syscall(
        ctypes.c_long(_SYS_LANDLOCK_ADD_RULE),
        ctypes.c_int(ruleset_fd),
        ctypes.c_int(_LANDLOCK_RULE_NET_PORT),
        ctypes.byref(rule),
        ctypes.c_uint32(0),
    )
    if rc != 0:
        raise SandboxUnsupported(
            "landlock_add_rule(net_port) failed for port {}: {}".format(
                port, os.strerror(ctypes.get_errno())
            )
        )


def _validate_caps(
    fs_read: Iterable[Path],
    fs_write: Iterable[Path],
    network_ports: Iterable[int],
    network_hosts: Iterable[str],
) -> Tuple[List[Path], List[Path], List[int]]:
    if platform.system() != "Linux":
        raise SandboxUnsupported(
            "the landlock backend is Linux only (this is {})".format(platform.system() or "unknown")
        )
    abi = landlock_abi()
    if abi < 1:
        raise SandboxUnsupported("Landlock is not available on this kernel")
    hosts = [str(host) for host in network_hosts]
    if hosts:
        raise SandboxUnsupported(
            "a host allowlist needs a network namespace; declare ports instead "
            "(hosts requested: {})".format(", ".join(sorted(hosts)))
        )
    ports = [int(port) for port in network_ports]
    for port in ports:
        if not 0 < port < 65536:
            raise ValueError("network port out of range: {}".format(port))
    if ports and abi < 4:
        raise SandboxUnsupported(
            "TCP egress rules need Landlock ABI 4 (kernel has {})".format(abi)
        )
    read_paths = [_check_path(path, "fs_read") for path in fs_read]
    write_paths = [_check_path(path, "fs_write") for path in fs_write]
    return read_paths, write_paths, ports


def _seccomp_filter(arch: str) -> Optional[Tuple[ctypes.Array, "_SockFprog"]]:
    table = _SYSCALL_NR.get(arch)
    if table is None:
        return None
    audit_arch = _AUDIT_ARCH[arch]
    ld_abs = 0x20
    jeq = 0x15
    ret = 0x06

    def ins(code: int, jt: int, jf: int, k: int) -> "_SockFilter":
        return _SockFilter(code, jt, jf, k)

    instructions = [
        ins(ld_abs, 0, 0, 4),  # seccomp_data.arch
        ins(jeq, 1, 0, audit_arch),
        ins(ret, 0, 0, 0x80000000),  # SECCOMP_RET_KILL_PROCESS
        ins(ld_abs, 0, 0, 0),  # seccomp_data.nr
    ]
    for name in DENIED_SYSCALLS:
        number = table.get(name)
        if number is None:
            continue
        # jt=0, jf=1: match falls through to KILL, mismatch skips it.
        instructions.append(ins(jeq, 0, 1, number))
        instructions.append(ins(ret, 0, 0, 0x80000000))
    instructions.append(ins(ret, 0, 0, 0x7FFF0000))  # SECCOMP_RET_ALLOW
    array = (_SockFilter * len(instructions))(*instructions)
    program = _SockFprog(len(instructions), array)
    return array, program


def _install_seccomp() -> None:
    arch = _arch()
    built = _seccomp_filter(arch)
    if built is None:
        raise SandboxUnsupported(
            "no seccomp syscall table for architecture {!r}".format(arch)
        )
    array, program = built
    if _LIBC.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(program), 0, 0) != 0:
        raise SandboxUnsupported(
            "seccomp filter install failed: {}".format(os.strerror(ctypes.get_errno()))
        )
    del array  # keep a reference until prctl copies the program


def confine(
    fs_read: Sequence[Path] = (),
    fs_write: Sequence[Path] = (),
    *,
    network_ports: Sequence[int] = (),
    network_hosts: Sequence[str] = (),
    seccomp: bool = True,
) -> Dict[str, object]:
    """Apply the capability set to the current process, in place.

    Must run after ``fork`` and before ``exec``. Returns the effective profile
    (backend, ABI version and the exact rules applied) for the caller to record.
    """
    read_paths, write_paths, ports = _validate_caps(
        fs_read, fs_write, network_ports, network_hosts
    )
    abi = landlock_abi()
    handled_fs = _fs_mask_for_abi(abi)
    handled_net = _NET_CONNECT_TCP if abi >= 4 else 0
    attr = _RulesetAttr(handled_fs, handled_net, 0)
    fd = _LIBC.syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        ctypes.byref(attr),
        ctypes.c_size_t(_ruleset_size(abi)),
        ctypes.c_uint32(0),
    )
    if fd < 0:
        raise SandboxUnsupported(
            "landlock_create_ruleset failed: {}".format(os.strerror(ctypes.get_errno()))
        )
    try:
        for path in read_paths:
            _add_path_rule(int(fd), path, _FS_READ | _FS_EXECUTE)
        for path in write_paths:
            _add_path_rule(int(fd), path, _FS_READ | _FS_WRITE | _FS_EXECUTE)
        for port in ports:
            _add_port_rule(int(fd), port)
        if _LIBC.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise SandboxUnsupported(
                "no_new_privs failed: {}".format(os.strerror(ctypes.get_errno()))
            )
        if _LIBC.syscall(
            ctypes.c_long(_SYS_LANDLOCK_RESTRICT_SELF),
            ctypes.c_int(int(fd)),
            ctypes.c_uint32(0),
        ) != 0:
            raise SandboxUnsupported(
                "landlock_restrict_self failed: {}".format(os.strerror(ctypes.get_errno()))
            )
    finally:
        os.close(int(fd))
    if seccomp:
        _install_seccomp()
    return {
        "backend": BACKEND,
        "abi": abi,
        "read": [str(path) for path in read_paths],
        "write": [str(path) for path in write_paths],
        "ports": list(ports),
        "seccomp": bool(seccomp),
    }


def dimensions() -> Dict[str, str]:
    """Enforced dimensions on this kernel, for ``dt doctor`` and the docs."""
    if platform.system() != "Linux":
        return {"backend": BACKEND, "fs": "unsupported", "network": "unsupported",
                "hosts": "unsupported", "seccomp": "unsupported"}
    abi = landlock_abi()
    if abi < 1:
        return {"backend": BACKEND, "fs": "unsupported", "network": "unsupported",
                "hosts": "unsupported", "seccomp": "unsupported"}
    return {
        "backend": BACKEND,
        "abi": "v{}".format(abi),
        "fs": "enforced",
        "network": "ports-only" if abi >= 4 else "unsupported",
        "hosts": "unsupported (spawn refused)",
        "seccomp": "enforced (deny list)",
    }


class ConfinedRun:
    """Result of :func:`run_confined`; ``setup_ms`` is measured in the child."""

    def __init__(
        self,
        argv: Sequence[str],
        returncode: int,
        stdout: str,
        stderr: str,
        setup_ms: float,
        profile: Dict[str, object],
    ) -> None:
        self.argv = list(argv)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.setup_ms = setup_ms
        self.profile = profile

    def __repr__(self) -> str:
        return "ConfinedRun(returncode={!r}, setup_ms={!r})".format(
            self.returncode, self.setup_ms
        )


def run_confined(
    argv: Sequence[str],
    *,
    fs_read: Sequence[Path] = (),
    fs_write: Sequence[Path] = (),
    network_ports: Sequence[int] = (),
    network_hosts: Sequence[str] = (),
    seccomp: bool = True,
    timeout: Optional[float] = 30.0,
    cwd: Optional[str] = None,
) -> ConfinedRun:
    """Run ``argv`` under the capability set; setup failure means no spawn."""
    # Validate and resolve in the parent so a rejected profile never forks.
    read_paths, write_paths, ports = _validate_caps(
        fs_read, fs_write, network_ports, network_hosts
    )
    profile = {
        "backend": BACKEND,
        "read": [str(path) for path in read_paths],
        "write": [str(path) for path in write_paths],
        "ports": list(ports),
        "seccomp": bool(seccomp),
    }
    read_fd, write_fd = os.pipe()

    def _preexec() -> None:  # pragma: no cover - runs in the forked child
        os.close(read_fd)
        started = time.monotonic()
        confine(
            read_paths,
            write_paths,
            network_ports=ports,
            seccomp=seccomp,
        )
        elapsed = (time.monotonic() - started) * 1000.0
        os.write(write_fd, struct.pack("!d", elapsed))
        os.close(write_fd)

    try:
        process = subprocess.Popen(
            list(argv),
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(write_fd,),
            preexec_fn=_preexec,
        )
    except subprocess.SubprocessError as exc:
        os.close(read_fd)
        os.close(write_fd)
        raise SandboxUnsupported("sandbox setup failed: {}".format(exc)) from exc
    os.close(write_fd)
    try:
        payload = os.read(read_fd, 8)
    finally:
        os.close(read_fd)
    if len(payload) != 8:
        raise SandboxUnsupported("sandbox setup did not report back; refusing the run")
    setup_ms = struct.unpack("!d", payload)[0]
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        raise SandboxUnsupported(
            "sandboxed command timed out after {}s".format(timeout)
        )
    return ConfinedRun(list(argv), process.returncode, stdout, stderr, setup_ms, profile)

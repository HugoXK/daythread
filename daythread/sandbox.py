"""Optional OS-level sandbox for isolated tool subprocesses."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import sandbox_profile
from .db import get_setting
from .errors import ValidationError


def backend(conn) -> str:
    return str(get_setting(conn, "sandbox.backend", "none") or "none")


@dataclass(frozen=True)
class SandboxPlan:
    """The confinement one isolated step resolved to, for the ledger to keep.

    ``argv`` is what ``Popen`` got; ``profile_sha256`` covers backend and
    profile, so no two backends or declarations share a hash.
    """

    backend: str
    argv: Tuple[str, ...]
    profile: sandbox_profile.SandboxProfile
    profile_sha256: str

    def record(self) -> Dict[str, Any]:
        """The ``effective_sandbox`` block: the plan, not a claim of enforcement."""
        return {
            "backend": self.backend,
            "profile_sha256": self.profile_sha256,
            "fs_read": len(self.profile.fs_read),
            "fs_write": len(self.profile.fs_write),
            "network_hosts": len(self.profile.network_hosts),
            "limits": {
                "max_memory_mb": self.profile.max_memory_mb,
                "max_cpu_seconds": self.profile.max_cpu_seconds,
                "max_processes": self.profile.max_processes,
            },
        }


def _profile_sha256(selected: str, profile: sandbox_profile.SandboxProfile) -> str:
    body = json.dumps({"backend": selected, "profile": profile.to_dict()},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def wrap_plan(
    command: List[str],
    conn,
    home: Path,
    *,
    profile: Optional[sandbox_profile.SandboxProfile] = None,
    allow_network: bool = True,
) -> SandboxPlan:
    """Resolve backend and profile into one plan.

    The digest is computed before the argv is built, so a plan that cannot be
    identified is refused before a child can spawn; unknown or unavailable
    backends raise ``ValidationError`` and never fall back unwrapped.
    """
    resolved = sandbox_profile.effective(profile)
    if not isinstance(resolved, sandbox_profile.SandboxProfile):
        raise ValidationError("sandbox profile: expected a SandboxProfile")
    resolved.validate()
    selected = backend(conn)
    name = "none" if selected in ("", "none", "off") else selected
    digest = _profile_sha256(name, resolved)
    if name == "none":
        argv: Tuple[str, ...] = tuple(command)
    elif name == "sandbox-exec":
        argv = tuple(_sandbox_exec(command, Path(home), allow_network))
    elif name == "docker":
        argv = tuple(_docker(command, conn, Path(home), allow_network))
    elif name == "bwrap":
        argv = tuple(_bwrap(command, Path(home), allow_network))
    else:
        raise ValidationError("unknown sandbox backend: {}".format(selected))
    return SandboxPlan(backend=name, argv=argv, profile=resolved, profile_sha256=digest)


def wrap(
    command: List[str],
    conn,
    home: Path,
    allow_network: bool = True,
) -> List[str]:
    """Compatibility entry point: the argv of the resolved plan."""
    return list(wrap_plan(command, conn, home, allow_network=allow_network).argv)


def _sandbox_exec(
    command: List[str],
    home: Path,
    allow_network: bool,
) -> List[str]:
    executable = shutil.which("sandbox-exec")
    if platform.system() != "Darwin" or not executable:
        raise ValidationError("sandbox-exec is only available on macOS")
    home_path = json.dumps(str(Path(home).resolve()))
    lines = [
        "(version 1)",
        "(allow default)",
    ]
    if not allow_network:
        lines.append("(deny network*)")
    lines.extend(
        [
            "(deny file-write*)",
            "(allow file-write*",
            "  (subpath {})".format(home_path),
            '  (subpath "/tmp")',
            '  (subpath "/private/tmp")',
            '  (subpath "/private/var/folders")',
            '  (subpath "/var/folders")',
            '  (literal "/dev/null")',
            ")",
        ]
    )
    return [executable, "-p", "\n".join(lines)] + list(command)


def _docker(
    command: List[str],
    conn,
    home: Path,
    allow_network: bool,
) -> List[str]:
    executable = shutil.which("docker")
    if not executable:
        raise ValidationError("docker is not installed")
    home = Path(home).resolve()
    image = str(get_setting(conn, "sandbox.docker_image", "daythread:latest"))
    container_python = str(
        get_setting(conn, "sandbox.docker_python", "python3") or "python3"
    )
    default_network = "bridge" if allow_network else "none"
    network = str(
        get_setting(conn, "sandbox.docker_network", default_network) or default_network
    )
    package_root = Path(__file__).resolve().parent.parent
    wrapped = list(command)
    if wrapped and wrapped[0] == sys.executable:
        wrapped[0] = container_python
    user_args: List[str] = []
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        user_args = ["--user", "{}:{}".format(os.getuid(), os.getgid())]
    return [
        executable,
        "run",
        "--rm",
    ] + user_args + [
        "--security-opt",
        "no-new-privileges",
        "--network",
        network,
        "--read-only",
        "--tmpfs",
        "/tmp",
        "--entrypoint",
        "",
        "-v",
        "{}:{}".format(home, home),
        "-v",
        "{}:{}:ro".format(package_root, package_root),
        "-w",
        str(package_root),
        "-e",
        "DAYTHREAD_HOME={}".format(home),
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "PYTHONPATH={}".format(package_root),
        "-e",
        "HOME={}".format(home),
        "-e",
        "USER=daythread",
        image,
    ] + wrapped


def _bwrap(
    command: List[str],
    home: Path,
    allow_network: bool,
) -> List[str]:
    executable = shutil.which("bwrap")
    if not executable:
        raise ValidationError("bubblewrap (bwrap) is not installed")
    home = Path(home).resolve()
    wrapped = [
        executable,
        "--die-with-parent",
        "--ro-bind",
        "/",
        "/",
        "--bind",
        str(home),
        str(home),
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
    ]
    if not allow_network:
        wrapped.append("--unshare-net")
    return wrapped + list(command)

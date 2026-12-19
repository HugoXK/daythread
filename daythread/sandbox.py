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
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import obs, sandbox_profile
from .db import get_setting
from .errors import SandboxUnsupported, ValidationError

# Names every isolated child keeps from the parent environment.  Everything
# else stays out unless the profile names it in ``env_allow``: the profile is
# the only way to widen the child's view, and secrets travel by name.
# ``TMPDIR`` is not one of them: the child gets its step's own temp directory.
BASE_ENV: Tuple[str, ...] = ("PATH", "HOME", "LANG")

# The docker *client* needs these to reach a rootless or remote daemon; the
# container's own environment is the argv's ``-e`` set, so keeping them here
# narrows nothing.
_DOCKER_CLIENT_ENV: Tuple[str, ...] = (
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
    "XDG_RUNTIME_DIR",
)

# Read roots an interpreter needs before any declared path can be used.  Only
# the backends that build a read allowlist (seatbelt, landlock) consume these,
# and only for reading; the declared profile adds to them, never subtracts.
_SYSTEM_READ: Tuple[str, ...] = (
    "/usr/lib",
    "/usr/local/lib",
    "/lib",
    "/lib64",
    "/bin",
    "/etc/ld.so.cache",
    "/dev/urandom",
    "/System/Library",
    "/Library/Frameworks",
    "/private/var/db/dyld",
)

_LIMITS: Tuple[str, ...] = ("max_memory_mb", "max_cpu_seconds", "max_processes")

# This backend still hands the child the whole run home read-write and the
# package tree read-only. A declaration that narrows either dimension would be
# widened by that surface, so the run is refused by name instead of pretending
# the declaration was applied (see ``docs/security/SANDBOX.md``: "declared is
# enforced", never "silently wider"). #300 moved ``docker`` (per-profile
# mounts) and ``sandbox-exec`` (deny-default policy over ``fs_read``/
# ``fs_write``) off this surface; ``bwrap`` remains.
_LEGACY_FILE_BACKENDS: Tuple[str, ...] = ("bwrap",)


def backend(conn) -> str:
    return str(get_setting(conn, "sandbox.backend", "none") or "none")


def fallback(conn) -> str:
    """The configured fallback backend, or ``none`` when unset.

    Only ``bwrap`` is accepted; an unknown value is refused before any plan
    exists, even when the selected backend is not ``landlock``.
    """
    value = get_setting(conn, "sandbox.fallback", "")
    if value in ("", "none", "off", None):
        return "none"
    if value == "bwrap":
        return "bwrap"
    raise ValidationError("unknown sandbox fallback: {}".format(value))


def _landlock_fallback_reason(abi: int, mode: str) -> Optional[str]:
    """Why Landlock cannot enforce the resolved network mode, or ``None``.

    ABI < 1 has no Landlock at all; a declared no-egress profile needs ABI 4
    (network rules start there).  A host where Landlock is available is never
    a fallback candidate — the backend's own refusal propagates instead.
    """
    if abi < 1:
        return "landlock ABI {} (<1)".format(abi)
    if mode == "deny" and abi < 4:
        return "landlock ABI {} (<4 for declared no egress)".format(abi)
    return None


@dataclass(frozen=True)
class SandboxPlan:
    """The confinement one isolated step resolved to, for the ledger to keep.

    ``argv`` is what ``Popen`` got; ``profile_sha256`` covers backend and
    profile, so no two backends or declarations share a hash.  ``env`` is the
    environment the child must see, or ``None`` for the ``none`` backend, which
    inherits the parent's as it always did.
    """

    backend: str
    argv: Tuple[str, ...]
    profile: sandbox_profile.SandboxProfile
    profile_sha256: str
    env: Optional[Tuple[Tuple[str, str], ...]] = None
    # Set only when a configured fallback replaced the selected backend; the
    # record below stays the six-key block for every other plan.
    fallback_from: Optional[str] = None
    fallback_reason: Optional[str] = None

    def environment(self) -> Dict[str, str]:
        """The child environment; empty means "inherit the parent's"."""
        return {} if self.env is None else dict(self.env)

    def record(self) -> Dict[str, Any]:
        """The ``effective_sandbox`` block: the plan, not a claim of enforcement."""
        hosts = self.profile.network_hosts
        block: Dict[str, Any] = {
            "backend": self.backend,
            "profile_sha256": self.profile_sha256,
            "fs_read": len(self.profile.fs_read),
            "fs_write": len(self.profile.fs_write),
            # ``None`` is undeclared (the legacy flag decided), ``0`` is a
            # declared no-egress; the two must never collapse into one number.
            "network_hosts": None if hosts is None else len(hosts),
            "limits": {
                "max_memory_mb": self.profile.max_memory_mb,
                "max_cpu_seconds": self.profile.max_cpu_seconds,
                "max_processes": self.profile.max_processes,
            },
        }
        if self.fallback_from is not None:
            block["fallback_from"] = self.fallback_from
            block["fallback_reason"] = self.fallback_reason
        return block


def _profile_sha256(selected: str, profile: sandbox_profile.SandboxProfile) -> str:
    body = json.dumps({"backend": selected, "profile": profile.to_dict()},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def network_mode(profile: sandbox_profile.SandboxProfile, allow_network: bool) -> str:
    """The precedence table as one word.

    ``deny`` — egress refused; ``legacy`` — undeclared, so the tool's
    ``network`` flag decides exactly as before; ``hosts`` — a declared
    allowlist, which no backend here can express and therefore refuses.
    ``allow_network`` can only narrow: a profile never widens it.
    """
    if not allow_network:
        return "deny"
    hosts = profile.network_hosts
    if hosts is None:
        return "legacy"
    return "deny" if not hosts else "hosts"


def declared_limits(profile: sandbox_profile.SandboxProfile) -> List[str]:
    """Limit fields the profile actually declared, in a stable order."""
    return [name for name in _LIMITS if getattr(profile, name) is not None]


def _legacy_file_refusal(
    profile: sandbox_profile.SandboxProfile, name: str
) -> Optional[str]:
    """Why a home-wide file surface cannot honour this declaration.

    ``bwrap`` gives the child the whole run home read-write and the package
    tree read-only (it is the only entry in ``_LEGACY_FILE_BACKENDS``). A
    declaration is narrower than that surface when it adds a read root (the
    child could read everything) or leaves ``$HOME`` out of ``fs_write``
    (``[]`` means "no writes" and any subdirectory is a narrower grant). bwrap
    then enforces the opposite of what was declared, so the run is refused by
    name instead of recording a limit that never applied.
    """
    narrowed: List[str] = []
    if profile.fs_read:
        narrowed.append("fs_read")
    roots = {str(entry).rstrip("/") for entry in profile.fs_write}
    if "$HOME" not in roots:
        narrowed.append("fs_write")
    if not narrowed:
        return None
    return (
        "{} cannot enforce {} narrower than the run home; the run is refused "
        "rather than run unenforced".format(name, ", ".join(narrowed))
    )


def _path_covered(path: Path, roots: List[str]) -> bool:
    """Whether one of ``roots`` already grants ``path`` (equal or ancestor)."""
    target = str(path)
    for root in roots:
        root = str(root).rstrip("/")
        if target == root or target.startswith(root + "/"):
            return True
    return False


def _run_db_refusal(
    profile: sandbox_profile.SandboxProfile, name: str
) -> Optional[str]:
    """Why this backend cannot host the run database under ``fs_write``.

    ``_run_isolated`` always hands the child ``--db <home>/daythread.db`` and
    ``tool_runner`` writes events, so the child needs the database *and* the
    ``-wal``/``-shm`` siblings SQLite creates next to it readable and
    writable.  ``docker`` and ``landlock`` grant whole directories: hosting the
    database there means granting ``$HOME`` itself, which would silently widen
    a narrowed ``fs_write``.  That shape is refused by name before a child
    exists instead of being accepted and failing inside the sandbox.
    """
    roots = {str(entry).rstrip("/") for entry in profile.fs_write}
    if "$HOME" in roots:
        return None
    return (
        "{} cannot host the run database ($HOME/daythread.db and its -wal/-shm "
        "siblings) outside a home-wide fs_write: the backend grants whole "
        "directories, so the run is refused rather than the home widened; "
        "declare $HOME or select sandbox-exec, which grants the database file "
        "by literal".format(name)
    )


def _run_db_literals(run_db: Path, home: Path) -> List[Path]:
    """The database literals for the seatbelt harness, containment-checked (#423).

    ``_run_isolated`` hands the child ``--db <home>/daythread.db`` and
    ``tool_runner`` writes events, so the policy needs a literal grant for that
    file and for the ``-wal``/``-shm`` siblings SQLite creates beside it.
    Resolving those names without a check turns a symlink into a grant on its
    target: ``$HOME/daythread.db`` -> ``$HOME/.ssh/authorized_keys`` would be
    resolved and then granted by literal even for a profile that declares no
    write root at all.  Every one of the three names is therefore refused if it
    is a symlink or resolves outside the run home, before any grant is written.
    A hardlink has no symlink bit to check, so a candidate that exists with
    ``st_nlink > 1`` is refused too (#430): it is a second name for an inode
    that another path reaches, and granting it by literal grants that file.
    """
    home_resolved = Path(os.path.realpath(str(home)))
    literals: List[Path] = []
    for candidate in [Path(run_db)] + [
        Path(str(run_db) + suffix) for suffix in ("-wal", "-shm")
    ]:
        if candidate.is_symlink():
            raise SandboxUnsupported(
                "sandbox-exec grants the run database by literal, and {} is a "
                "symlink; the run is refused rather than granting its target, "
                "so the child could not open --db".format(candidate))
        if candidate.exists():
            links = os.stat(str(candidate)).st_nlink
            if links > 1:
                raise SandboxUnsupported(
                    "sandbox-exec grants the run database by literal, and {} is "
                    "a hardlink ({} names share its inode); the run is refused "
                    "rather than granting every name onto that file, so the "
                    "child could not open --db".format(candidate, links))
        resolved = candidate.resolve()
        if not _path_covered(resolved, [str(home_resolved)]):
            raise SandboxUnsupported(
                "sandbox-exec binds only the run home; the run database {} is "
                "outside it, so the child could not open --db".format(resolved))
        literals.append(resolved)
    return literals


def enforceability(
    profile: sandbox_profile.SandboxProfile,
    backend_name: str,
    *,
    allow_network: bool = True,
) -> Optional[str]:
    """Why a backend would refuse this profile, or ``None`` when it can run it.

    Host-independent: the same answer ``wrap_plan`` gives, without spawning or
    probing.  ``dt doctor`` prints it per declared tool so an unenforceable
    declaration is visible before the step that would fail closed.
    ``allow_network`` mirrors ``wrap_plan``'s argument: the default ``True``
    keeps existing callers unchanged, and ``job-object`` refuses ``False`` the
    same way the spawn path does.
    """
    name = "none" if backend_name in ("", "none", "off") else str(backend_name)
    if name == "none":
        return None
    if name not in ("sandbox-exec", "docker", "bwrap", "landlock", "job-object"):
        return "unknown sandbox backend: {}".format(backend_name)
    if name == "job-object":
        # Host-independent refusal matrix: limits, tree kill and the plan's
        # filtered env; a declared fs/network dimension refuses before a spawn.
        # Whether Windows is actually available is a ``wrap_plan`` concern.
        from . import sandbox_windows

        return sandbox_windows.refusal(profile, allow_network=allow_network)
    hosts = profile.network_hosts
    if hosts:
        return "{} cannot express a host allowlist".format(name)
    limits = declared_limits(profile)
    if name == "sandbox-exec" or name == "landlock":
        unless = limits
    elif name == "docker":
        # #300 turned the refused declarations into real flags
        # (``--memory``/``--pids-limit``, one ``-e`` per allowed name); a
        # CPU-time cap still has no ``--cpus`` equivalent and is refused.
        unless = [item for item in limits if item == "max_cpu_seconds"]
    elif name == "bwrap":
        unless = limits + (["env_allow"] if profile.env_allow else [])
    else:
        unless = limits
    if unless:
        return "{} cannot enforce {}".format(name, ", ".join(unless))
    # ``bwrap`` is the only backend still on the home-wide file surface: #300
    # gave ``docker`` per-profile mounts and ``sandbox-exec`` the deny-default
    # rewrite, so those two enforce a narrower declaration instead of widening
    # it. ``bwrap`` keeps the refusal it had.
    if name in _LEGACY_FILE_BACKENDS:
        return _legacy_file_refusal(profile, name)
    if name in ("docker", "landlock"):
        # The run database lives in ``$HOME``; these backends grant whole
        # directories, so a narrowed ``fs_write`` is refused by name.
        return _run_db_refusal(profile, name)
    return None


def system_read_paths() -> Tuple[str, ...]:
    """Read roots this interpreter needs, existing ones only, resolved."""
    roots: List[str] = []
    for candidate in list(_SYSTEM_READ) + [
        str(Path(__file__).resolve().parent.parent),
        sys.prefix,
        sys.base_prefix,
    ]:
        path = Path(candidate).resolve()
        if path.exists() and str(path) not in roots:
            roots.append(str(path))
    return tuple(roots)


def resolve_paths(
    entries: Sequence[str],
    home: Path,
    step_temp: Path,
    field: str,
) -> Tuple[Path, ...]:
    """Expand ``$HOME``/``$TMP`` and refuse a declaration that leaves both.

    A declared path is a capability grant, so one that points outside the run's
    home and step temp directory is refused by name before a child exists
    rather than silently dropped (dropping it would widen nothing, but it would
    hide that the profile asked for something this install cannot give).
    """
    base = Path(home).resolve()
    temp = Path(step_temp).resolve()
    resolved: List[Path] = []
    for entry in entries:
        path = _resolve_path(entry, base, temp)
        inside = (
            path == base
            or base in path.parents
            or path == temp
            or temp in path.parents
        )
        if not inside:
            raise ValidationError(
                "sandbox profile: {} entry {!r} is outside $HOME and $TMP".format(
                    field, entry
                )
            )
        if path not in resolved:
            resolved.append(path)
    return tuple(resolved)


def _fold_nested(paths: Sequence[Path]) -> List[Path]:
    """Drop a grant already inside another (``$TMP`` under ``$HOME``)."""
    return [path for path in paths
            if not any(other != path and other in path.parents for other in paths)]


def _resolve_path(entry: str, home: Path, temp: Path) -> Path:
    for token, root in (("$HOME", home), ("$TMP", temp)):
        if entry == token:
            return root
        if entry.startswith(token + "/"):
            return (root / entry[len(token) + 1:]).resolve()
    return Path(entry).resolve()


def _child_env(
    profile: sandbox_profile.SandboxProfile,
    home: Path,
    backend_name: str,
    step_temp: Path,
) -> Tuple[Tuple[str, str], ...]:
    values: Dict[str, str] = {}
    for name in BASE_ENV:
        value = os.environ.get(name)
        if value is not None:
            values[name] = value
    values["HOME"] = str(Path(home).resolve())
    # The step's own directory, so ``$TMP`` in a profile names the place the
    # child really writes and no run inherits a stale host ``TMPDIR``.
    values["TMPDIR"] = str(Path(step_temp).resolve())
    values["PYTHONDONTWRITEBYTECODE"] = "1"
    for name in profile.env_allow:
        # ``-e NAME`` (no value) forwards this client environment's value into
        # the container, so an allow-listed name has to be present here for the
        # container to receive it; nothing else in the container inherits it.
        value = os.environ.get(name)
        if value is not None:
            values[name] = value
    if backend_name == "docker":
        # The client process is not the container: it needs its daemon
        # connection, which the container gets none of.
        for name in _DOCKER_CLIENT_ENV:
            value = os.environ.get(name)
            if value is not None:
                values[name] = value
    return tuple(sorted(values.items()))


def _step_temp(
    step_temp: Optional[Path], home: Path, *, create: bool = True
) -> Path:
    """The one temp root a step gets: the caller's directory, never the env.

    Deriving it from ``TMPDIR`` made an environment variable a second grant
    root beside ``$HOME``: ``TMPDIR=/etc`` accepted any ``/etc`` declaration.
    A caller that passes one hands over an existing, writable directory inside
    ``$HOME``; otherwise it is ``$HOME/tmp``, created here unless ``create`` is
    false (the ``none`` backend only resolves declarations, so it must not
    leave a directory behind).
    """
    base = Path(home).resolve()
    if step_temp is None:
        default = base / "tmp"
        if create:
            default.mkdir(parents=True, exist_ok=True)
        return default
    temp = Path(step_temp).resolve()
    if temp != base and base not in temp.parents:
        raise ValidationError(
            "sandbox profile: the step temp {!s} is outside $HOME".format(temp)
        )
    if not temp.is_dir() or not os.access(str(temp), os.W_OK):
        raise ValidationError(
            "sandbox profile: the step temp {!s} is missing or not "
            "writable".format(temp)
        )
    return temp


def wrap_plan(
    command: List[str],
    conn,
    home: Path,
    *,
    profile: Optional[sandbox_profile.SandboxProfile] = None,
    allow_network: bool = True,
    step_temp: Optional[Path] = None,
    run_db: Optional[Path] = None,
) -> SandboxPlan:
    """Resolve backend and profile into one plan.

    The digest is computed before the argv is built, so a plan that cannot be
    identified is refused before a child can spawn; unknown or unavailable
    backends raise ``ValidationError`` and never fall back unwrapped.  A
    declaration the backend cannot express raises ``SandboxUnsupported`` at the
    same point — before any process exists.
    """
    resolved = sandbox_profile.effective(profile)
    if not isinstance(resolved, sandbox_profile.SandboxProfile):
        raise ValidationError("sandbox profile: expected a SandboxProfile")
    resolved.validate()
    home_path = Path(home).resolve()
    selected = backend(conn)
    name = "none" if selected in ("", "none", "off") else selected
    configured_fallback = fallback(conn)
    mode = network_mode(resolved, allow_network)
    if mode == "hosts":
        # No backend here can pin a destination, and bridge/broad egress would
        # widen the declaration instead of enforcing it. ``none`` performs the
        # same refusal: its opt-out is about isolation, not about accepting a
        # declaration nothing can honour.
        raise SandboxUnsupported(
            "the {} backend cannot express a host allowlist; the run is "
            "refused (declared: {})".format(
                name, ", ".join(resolved.network_hosts or ())
            )
        )
    if run_db is None and name != "none":
        # The child is handed ``--db <home>/daythread.db`` by ``_run_isolated``;
        # a plan built without one still covers that file, so the generators
        # cannot accept a write surface that cannot host it.
        run_db = home_path / "daythread.db"
    # The step temp is the caller's directory, and a declared path is a
    # capability grant: one outside home/temp is refused before a child. This
    # is a declaration check, so ``none`` performs it too, against the same
    # roots, while keeping its opt-out: a legal plan is still unwrapped.
    temp_path = _step_temp(step_temp, home_path, create=name != "none")
    resolve_paths(resolved.fs_read, home_path, temp_path, "fs_read")
    resolve_paths(resolved.fs_write, home_path, temp_path, "fs_write")
    fallback_from: Optional[str] = None
    fallback_reason: Optional[str] = None
    if name == "landlock" and configured_fallback == "bwrap":
        from . import sandbox_linux

        reason = _landlock_fallback_reason(sandbox_linux.landlock_abi(), mode)
        if reason is not None:
            # The kernel cannot enforce this profile's Landlock dimension.
            # bwrap must accept the very same profile (``_bwrap`` refuses what
            # it cannot express) and its refusal propagates; never unwrap.
            fallback_from = "landlock"
            fallback_reason = reason
            name = "bwrap"
    digest = _profile_sha256(name, resolved)
    if name == "none":
        argv: Tuple[str, ...] = tuple(command)
        env: Optional[Tuple[Tuple[str, str], ...]] = None
    elif name == "sandbox-exec":
        argv = tuple(_sandbox_exec(
            command, home_path, temp_path, resolved, allow_network, run_db))
        env = _child_env(resolved, home_path, name, temp_path)
    elif name == "docker":
        argv = tuple(_docker(
            command, conn, home_path, temp_path, resolved, allow_network, run_db))
        env = _child_env(resolved, home_path, name, temp_path)
    elif name == "bwrap":
        argv = tuple(_bwrap(command, home_path, resolved, allow_network))
        env = _child_env(resolved, home_path, name, temp_path)
    elif name == "landlock":
        argv = tuple(_landlock(command, home_path, temp_path, resolved, allow_network))
        env = _child_env(resolved, home_path, name, temp_path)
    elif name == "job-object":
        argv = tuple(_job_object(command, resolved, allow_network))
        env = _child_env(resolved, home_path, name, temp_path)
    else:
        raise ValidationError("unknown sandbox backend: {}".format(selected))
    return SandboxPlan(
        backend=name, argv=argv, profile=resolved, profile_sha256=digest, env=env,
        fallback_from=fallback_from, fallback_reason=fallback_reason,
    )


def note_fallback(conn, plan: SandboxPlan, target: str, tool: str) -> None:
    """Record one proven configured fallback as an audit row and a metric.

    A no-op unless ``plan.fallback_from`` is set; called right after
    ``wrap_plan`` succeeds and before the child is spawned.
    """
    requested = getattr(plan, "fallback_from", None)
    if requested is None:
        return
    obs.incr(conn, "sandbox.fallbacks")
    obs.audit(
        conn,
        "sandbox.fallback",
        actor="agent",
        target=target,
        detail=obs.redact({
            "requested": requested,
            "backend": plan.backend,
            "tool": tool,
            "reason": plan.fallback_reason,
        }),
    )


def wrap(
    command: List[str],
    conn,
    home: Path,
    allow_network: bool = True,
    *,
    profile: Optional[sandbox_profile.SandboxProfile] = None,
) -> List[str]:
    """Compatibility entry point: the argv of the resolved plan.

    ``allow_network`` stays the fourth positional argument so existing callers
    keep working; ``profile`` is keyword-only and defaults to the declared
    nothing (``DEFAULT_PROFILE``), exactly as before.
    """
    return list(wrap_plan(
        command, conn, home, profile=profile, allow_network=allow_network).argv)


def seatbelt_profile(
    profile: sandbox_profile.SandboxProfile,
    home: Path,
    step_temp: Path,
    *,
    allow_network: bool = True,
    run_db: Optional[Path] = None,
) -> str:
    """The seatbelt policy text for one profile (pure: no Mac needed).

    ``(deny default)`` is the base and every capability is re-allowed by name,
    so a declared field this backend cannot express fails closed here instead
    of being granted by a broad ``(allow default)``.
    """
    mode = network_mode(profile, allow_network)
    if mode == "hosts":
        raise SandboxUnsupported(
            "sandbox-exec cannot express a host allowlist; the run is refused "
            "(declared: {})".format(", ".join(profile.network_hosts or ()))
        )
    limits = declared_limits(profile)
    if limits:
        raise SandboxUnsupported(
            "sandbox-exec cannot enforce resource limits (declared: {}); the "
            "run is refused rather than run unbounded".format(", ".join(limits))
        )
    reads = list(resolve_paths(profile.fs_read, home, step_temp, "fs_read"))
    writes = _fold_nested(
        list(resolve_paths(profile.fs_write, home, step_temp, "fs_write")))
    # Harness grant: the run database and the ``-wal``/``-shm`` siblings SQLite
    # creates next to it. ``_run_isolated`` always passes ``--db`` and the
    # tool runner writes events, so the child needs read *and* write on these
    # files even when ``fs_write`` names no directory that covers them.  One
    # literal per file, not the home: a narrowed declaration stays narrowed.
    harness: List[str] = []
    # A write grant is readable; a read grant is not writable. Coverage for the
    # write block is therefore decided from ``fs_write`` alone (#341 F1): with
    # ``fs_read=("$HOME",)`` every database path is "already covered" for reads,
    # which used to empty the harness grant and leave ``(allow file-write*)``
    # without a database literal, so the child died at its first SQLite open.
    granted_writes = [str(item) for item in writes]
    if run_db is not None:
        for path in _run_db_literals(run_db, home):
            if not _path_covered(path, granted_writes):
                harness.append(str(path))
    # Harness grant: the step temp directory (#335). ``_child_env`` points the
    # child's ``TMPDIR`` here for every backend, so without this subpath the
    # first ``tempfile`` call is denied while ``enforceability()`` still
    # reports the profile as enforced. A declared write root that already
    # covers the directory wins and is not duplicated; a read-only grant over
    # it does not, because that grant cannot host a write.
    step_root = Path(step_temp).resolve()
    temp_grant = [] if _path_covered(step_root, granted_writes) else [str(step_root)]
    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process*)",
        "(allow sysctl-read)",
        "(allow file-read*",
    ]
    seen: List[str] = []
    # A write grant is readable too: Docker mounts these roots read-write and
    # landlock grants ``_FS_READ``, and the child opens its own ``--db`` here.
    for path in list(system_read_paths()) + [str(item) for item in reads + writes] + temp_grant:
        if path not in seen:
            seen.append(path)
            lines.append("  (subpath {})".format(json.dumps(path)))
    for path in harness:
        lines.append("  (literal {})".format(json.dumps(path)))
    lines.append(")")
    lines.append("(allow file-write*")
    for path in [str(item) for item in writes] + temp_grant:
        lines.append("  (subpath {})".format(json.dumps(path)))
    for path in harness:
        lines.append("  (literal {})".format(json.dumps(path)))
    lines.extend([
        '  (literal "/dev/null")',
        '  (literal "/dev/stdout")',
        '  (literal "/dev/stderr")',
    ])
    lines.append(")")
    if mode == "legacy":
        # Undeclared: the tool's legacy network flag decides, and this is the
        # only branch that re-allows egress under the deny-by-default base.
        lines.append("(allow network-outbound)")
    return "\n".join(lines)


def docker_args(
    profile: sandbox_profile.SandboxProfile,
    home: Path,
    package_root: Path,
    *,
    step_temp: Optional[Path] = None,
    allow_network: bool = True,
    image: str = "daythread:latest",
    docker_network: Optional[str] = None,
) -> List[str]:
    """The ``docker run`` arguments for one profile (pure: no daemon needed)."""
    mode = network_mode(profile, allow_network)
    if mode == "hosts":
        raise SandboxUnsupported(
            "docker cannot express a host allowlist; the run is refused "
            "(declared: {})".format(", ".join(profile.network_hosts or ()))
        )
    if profile.max_cpu_seconds is not None:
        raise SandboxUnsupported(
            "docker cannot enforce max_cpu_seconds; the run is refused rather "
            "than run unenforced"
        )
    home = Path(home).resolve()
    package_root = Path(package_root).resolve()
    # Never the environment: the step temp is the caller's directory, or the
    # same ``$HOME/tmp`` default ``wrap_plan`` uses.
    temp = Path(step_temp).resolve() if step_temp is not None else home / "tmp"
    if mode == "legacy":
        default = "bridge" if allow_network else "none"
        network = str(docker_network or default)
    else:
        network = "none"
    if network == "host":
        raise SandboxUnsupported(
            "sandbox.docker_network=host would share the host network stack; "
            "the run is refused"
        )
    # The declarations are real flags here; a CPU cap was refused above.
    args: List[str] = ["run", "--rm"]
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        args += ["--user", "{}:{}".format(os.getuid(), os.getgid())]
    args += [
        "--security-opt",
        "no-new-privileges",
        "--network",
        network,
        "--read-only",
    ]
    # ``/tmp`` cannot be declared: ``resolve_paths`` refuses any path outside
    # ``$HOME``/``$TMP``.  So the tmpfs is part of the legacy write surface
    # only: an undeclared ``fs_write`` keeps today's writable ``/tmp``, while a
    # declared write surface gets exactly the mounts it named (the same surface
    # the landlock and seatbelt backends enforce) and nothing more.
    if profile.fs_write == sandbox_profile.DEFAULT_FS_WRITE:
        args += ["--tmpfs", "/tmp"]
    args += ["--entrypoint", ""]
    writes = _fold_nested([
        path
        for path in resolve_paths(profile.fs_write, home, temp, "fs_write")
        # ``$HOME`` may itself be ``/tmp``; that mount would shadow the tmpfs.
        if str(path) != "/tmp"
    ])
    write_roots = [str(path) for path in writes]
    for path in resolve_paths(profile.fs_read, home, temp, "fs_read"):
        # ``fs_read=("$HOME",)`` and the default write surface mount the same
        # source at the same target twice; Docker refuses that pair with
        # ``Duplicate mount point`` (rc 125, #341 F2). Equality is what Docker
        # rejects, so equality is what is skipped: a read root merely nested
        # under a write root keeps its read-only mount, which has a distinct
        # target and states the declared intent (#299).
        if str(path) in write_roots:
            continue
        args += ["-v", "{}:{}:ro".format(path, path)]
    for path in writes:
        args += ["-v", "{}:{}".format(path, path)]
    args += [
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
        "-e",
        "TMPDIR={}".format(temp),
    ]
    if profile.max_memory_mb is not None:
        args += ["--memory", "{}m".format(profile.max_memory_mb)]
    if profile.max_processes is not None:
        args += ["--pids-limit", str(profile.max_processes)]
    for name in profile.env_allow:
        # Pass-through by name only (``-e NAME``, never ``NAME=value``): the
        # value never enters the argv or a log.
        args += ["-e", name]
    args.append(image)
    return args


def _job_object(
    command: List[str],
    profile: sandbox_profile.SandboxProfile,
    allow_network: bool,
) -> List[str]:
    """Prefix the command with the Windows Job Object launcher.

    The refusal matrix is host-independent and runs before the availability
    check, so a declared fs/network dimension refuses with
    ``SandboxUnsupported`` everywhere; ``env_allow`` is honoured through the
    plan's filtered child environment (``_child_env``): the runtime starts the
    launcher with ``Popen(env=plan.environment())`` and the launcher's
    ``CreateProcessW`` keeps ``env=None``, so the child inherits that block.
    bwrap still refuses ``env_allow``. A baseline profile off Windows raises
    ``ValidationError`` naming Windows (never falls back to an unconfined run).
    """
    from . import sandbox_windows

    refusal = sandbox_windows.refusal(profile, allow_network=allow_network)
    if refusal:
        raise SandboxUnsupported(refusal)
    if platform.system() != "Windows":
        raise ValidationError("job-object is only available on Windows")
    encoded = sandbox_windows.encode_spec(sandbox_windows.job_spec(profile))
    return [
        sys.executable,
        "-m",
        "daythread.sandbox_windows",
        "--spec",
        encoded,
        "--",
    ] + list(command)


def _sandbox_exec(
    command: List[str],
    home: Path,
    step_temp: Path,
    profile: sandbox_profile.SandboxProfile,
    allow_network: bool,
    run_db: Optional[Path] = None,
) -> List[str]:
    executable = shutil.which("sandbox-exec")
    if platform.system() != "Darwin" or not executable:
        raise ValidationError("sandbox-exec is only available on macOS")
    policy = seatbelt_profile(
        profile, home, step_temp, allow_network=allow_network, run_db=run_db)
    return [executable, "-p", policy] + list(command)


def _docker(
    command: List[str],
    conn,
    home: Path,
    step_temp: Path,
    profile: sandbox_profile.SandboxProfile,
    allow_network: bool,
    run_db: Optional[Path] = None,
) -> List[str]:
    executable = shutil.which("docker")
    if not executable:
        raise ValidationError("docker is not installed")
    refusal = _run_db_refusal(profile, "docker")
    if refusal:
        raise SandboxUnsupported(refusal)
    if run_db is not None and not _path_covered(Path(run_db).resolve(), [str(home)]):
        raise SandboxUnsupported(
            "docker binds only the run home; the run database {} is outside "
            "it, so the child could not open --db".format(Path(run_db).resolve()))
    image = str(get_setting(conn, "sandbox.docker_image", "daythread:latest"))
    container_python = str(
        get_setting(conn, "sandbox.docker_python", "python3") or "python3"
    )
    configured = get_setting(conn, "sandbox.docker_network", None)
    wrapped = list(command)
    if wrapped and wrapped[0] == sys.executable:
        wrapped[0] = container_python
    args = docker_args(
        profile,
        home,
        Path(__file__).resolve().parent.parent,
        step_temp=step_temp,
        allow_network=allow_network,
        image=image,
        docker_network=None if configured is None else str(configured),
    )
    return [executable] + args + wrapped


def _bwrap(
    command: List[str],
    home: Path,
    profile: sandbox_profile.SandboxProfile,
    allow_network: bool,
) -> List[str]:
    executable = shutil.which("bwrap")
    if not executable:
        raise ValidationError("bubblewrap (bwrap) is not installed")
    mode = network_mode(profile, allow_network)
    if mode == "hosts":
        raise SandboxUnsupported(
            "bwrap has no host filter; the run is refused (declared: {})".format(
                ", ".join(profile.network_hosts or ())
            )
        )
    limits = declared_limits(profile)
    if limits or profile.env_allow:
        declared = limits + (["env_allow"] if profile.env_allow else [])
        raise SandboxUnsupported(
            "bwrap cannot express {}; the run is refused rather than silently "
            "unbounded".format(", ".join(declared))
        )
    refusal = _legacy_file_refusal(profile, "bwrap")
    if refusal:
        raise SandboxUnsupported(refusal)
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
    if mode == "deny":
        wrapped.append("--unshare-net")
    return wrapped + list(command)


def _landlock(
    command: List[str],
    home: Path,
    step_temp: Path,
    profile: sandbox_profile.SandboxProfile,
    allow_network: bool,
) -> List[str]:
    from . import sandbox_linux

    refusal = _run_db_refusal(profile, "landlock")
    if refusal:
        raise SandboxUnsupported(refusal)
    mode = network_mode(profile, allow_network)
    if mode == "hosts":
        raise SandboxUnsupported(
            "landlock has no host filter (ports only); the run is refused "
            "(declared: {})".format(", ".join(profile.network_hosts or ()))
        )
    limits = declared_limits(profile)
    if limits:
        raise SandboxUnsupported(
            "landlock cannot enforce resource limits (declared: {}); the run "
            "is refused rather than run unbounded".format(", ".join(limits))
        )
    abi = sandbox_linux.landlock_abi()
    if abi < 1:
        raise SandboxUnsupported(
            "landlock is not available on this kernel (ABI {}); no egress "
            "filter can be applied".format(abi)
        )
    if mode == "deny" and abi < 4:
        raise SandboxUnsupported(
            "the landlock backend needs Landlock ABI 4 to deny egress; this "
            "kernel reports ABI {}".format(abi)
        )
    reads = [Path(path) for path in system_read_paths()]
    reads += list(resolve_paths(profile.fs_read, home, step_temp, "fs_read"))
    writes = list(resolve_paths(profile.fs_write, home, step_temp, "fs_write"))
    for path in reads + writes:
        if not path.exists():
            raise ValidationError(
                "sandbox profile: landlock needs an existing path, {!r} does "
                "not exist".format(str(path))
            )
    return sandbox_linux.confine_argv(
        command,
        fs_read=reads,
        fs_write=writes,
        # ``None`` adds no network ruleset at all, which is what an undeclared
        # profile means; ``()`` is the declared no-egress the kernel enforces.
        network_ports=None if mode == "legacy" else (),
        seccomp=True,
    )

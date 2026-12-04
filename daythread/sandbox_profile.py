"""Declarative sandbox capability profiles for tools (sandbox v2, slice 64a).

A profile is the *declaration* half of the confinement contract: it lists the
filesystem paths, network hosts, environment names and resource limits a tool
is allowed to use.  Backends consume it in 64b-64e; nothing here changes how a
step runs yet, which is why the defaults are conservative rather than free.

Rules encoded here (see ``docs/security/SANDBOX.md``):

- ``network_hosts`` is tri-state: absent or ``null`` is *undeclared* and leaves
  the tool's legacy ``network`` flag in charge, ``[]`` is a declared "no
  egress", and a non-empty list is a declared allowlist (never "any host");
- ``fs_write`` defaults to ``$HOME`` and ``$TMP`` only;
- unknown fields, malformed hosts, relative or escaping paths and non-positive
  limits are refused by name instead of being silently ignored.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from .errors import ValidationError

FIELDS: Tuple[str, ...] = (
    "fs_read",
    "fs_write",
    "network_hosts",
    "env_allow",
    "max_memory_mb",
    "max_cpu_seconds",
    "max_processes",
)

# Path tokens a manifest may use before a backend expands them.  Absolute
# paths are allowed as-is; anything relative is refused because it would be
# resolved against the caller's cwd, not the sandbox root.
PATH_TOKENS: Tuple[str, ...] = ("$HOME", "$TMP")
DEFAULT_FS_WRITE: Tuple[str, ...] = ("$HOME", "$TMP")

# Names the plan itself sets in an isolated child (``daythread.sandbox``).
# ``-e NAME`` forwards the *client* environment's value, so an allow-listed name
# here would override the plan's own value; refuse it as a declaration error
# instead of discovering the override at the spawn.
RESERVED_ENV: Tuple[str, ...] = (
    "DAYTHREAD_HOME",
    "HOME",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONPATH",
    "TMPDIR",
    "USER",
)

_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(r"^(?:{label}\.)*{label}$".format(label=_LABEL))


def _fail(message: str) -> None:
    raise ValidationError("sandbox profile: {}".format(message))


def _unique_pairs(pairs: Any) -> Dict[str, Any]:
    # ``json.loads`` is last-wins on a repeated key, so a manifest that declares
    # ``"network_hosts": []`` once and repeats the key with a host would quietly
    # turn its own deny into an allow.  Refuse the repeat by name instead: the
    # declaration is the whole contract, so it may state each field only once.
    seen: Dict[str, None] = {}
    for key, _value in pairs:
        if key in seen:
            _fail("duplicate key {!r} must be declared once".format(key))
        seen[key] = None
    return dict(pairs)


def _path(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail("{} entries must be non-empty strings".format(field))
    path = value.strip()
    if "\x00" in path or path.startswith("~"):
        _fail("{} entry {!r} must not use '~' or NUL".format(field, path))
    for token in PATH_TOKENS:
        if path == token:
            return path
        if path.startswith(token + "/"):
            rest = path[len(token) + 1:]
            if not rest or ".." in rest.split("/"):
                _fail("{} entry {!r} escapes {} or is empty".format(field, path, token))
            return path
    if not path.startswith("/"):
        _fail(
            "{} entry {!r} must be absolute or start with $HOME/$TMP".format(field, path)
        )
    if ".." in path.split("/"):
        _fail("{} entry {!r} must not contain '..'".format(field, path))
    return path


def _host(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail("{} entries must be non-empty strings".format(field))
    host = value.strip().lower()
    if host == "*":
        _fail("network_hosts must list hosts explicitly; '*' is not allowed")
    if ":" in host or "/" in host or " " in host:
        _fail("network_hosts entry {!r} must not carry a scheme, port or path".format(value))
    if host.startswith("*."):
        suffix = host[2:]
        if not _HOST.match(suffix) or "." not in suffix:
            _fail("network_hosts entry {!r} has a malformed wildcard suffix".format(value))
        return host
    if "*" in host or not _HOST.match(host):
        _fail("network_hosts entry {!r} is not a host or *.suffix wildcard".format(value))
    return host


def _env(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ENV_NAME.match(value):
        _fail("{} entry {!r} is not an environment variable name".format(field, value))
    if value in RESERVED_ENV:
        _fail(
            "{} entry {!r} is set by the sandbox plan itself".format(field, value)
        )
    return value


def _limit(value: Any, field: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        _fail("{} must be a positive integer or null".format(field))
    return value


def _strings(raw: Any, field: str, check) -> Tuple[str, ...]:
    if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
        _fail("{} must be a list of strings".format(field))
    seen: Dict[str, None] = {}
    for item in raw:
        seen[check(item, field)] = None
    return tuple(seen)


def _hosts(raw: Any) -> Optional[Tuple[str, ...]]:
    """``None`` stays undeclared; a list is validated and made a tuple."""
    if raw is None:
        return None
    return _strings(raw, "network_hosts", _host)


@dataclass(frozen=True)
class SandboxProfile:
    """The declared capabilities of one tool.  Frozen: widening needs a new profile."""

    fs_read: Tuple[str, ...] = ()
    fs_write: Tuple[str, ...] = DEFAULT_FS_WRITE
    # Undeclared by default on purpose: a tool that exists today keeps the
    # legacy ``ToolSpec.network`` behaviour instead of silently losing egress.
    network_hosts: Optional[Tuple[str, ...]] = None
    env_allow: Tuple[str, ...] = ()
    max_memory_mb: Optional[int] = None
    max_cpu_seconds: Optional[int] = None
    max_processes: Optional[int] = None

    def __post_init__(self) -> None:
        # Coerce lists (the JSON shape) to tuples so equality and hashing are
        # stable, then validate immediately: a bad declaration must not reach a
        # registry, let alone a run.
        for field in ("fs_read", "fs_write", "network_hosts", "env_allow"):
            raw = getattr(self, field)
            if isinstance(raw, list):
                object.__setattr__(self, field, tuple(raw))
        self.validate()

    def validate(self, tool: str = "<unnamed>") -> "SandboxProfile":
        try:
            for field in ("fs_read", "fs_write"):
                _strings(getattr(self, field), field, _path)
            _hosts(self.network_hosts)
            _strings(self.env_allow, "env_allow", _env)
            _limit(self.max_memory_mb, "max_memory_mb")
            _limit(self.max_cpu_seconds, "max_cpu_seconds")
            _limit(self.max_processes, "max_processes")
        except ValidationError as exc:
            if tool and tool != "<unnamed>":
                raise ValidationError("tool {}: {}".format(tool, exc)) from exc
            raise
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fs_read": list(self.fs_read),
            "fs_write": list(self.fs_write),
            "network_hosts": (
                None if self.network_hosts is None else list(self.network_hosts)
            ),
            "env_allow": list(self.env_allow),
            "max_memory_mb": self.max_memory_mb,
            "max_cpu_seconds": self.max_cpu_seconds,
            "max_processes": self.max_processes,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: Optional[Mapping[str, Any]]) -> "SandboxProfile":
        if data is None:
            data = {}
        if not isinstance(data, Mapping):
            _fail("profile must be a JSON object, got {}".format(type(data).__name__))
        # A mapping may carry any hashable as a key; JSON always gives strings,
        # but ``from_dict`` is public, so refuse a non-string key before the
        # field-name check would trip over it with a bare TypeError.
        for key in data:
            if not isinstance(key, str):
                _fail(
                    "field names must be strings, got {}".format(type(key).__name__)
                )
        unknown = sorted(set(data) - set(FIELDS))
        if unknown:
            _fail("unknown field(s): {}".format(", ".join(unknown)))
        # Missing keys fall back to the dataclass defaults, so a manifest only
        # states what it widens beyond deny-by-default.
        return cls(
            fs_read=_strings(data.get("fs_read", ()), "fs_read", _path),
            fs_write=_strings(data.get("fs_write", DEFAULT_FS_WRITE), "fs_write", _path),
            network_hosts=_hosts(data.get("network_hosts")),
            env_allow=_strings(data.get("env_allow", ()), "env_allow", _env),
            max_memory_mb=_limit(data.get("max_memory_mb"), "max_memory_mb"),
            max_cpu_seconds=_limit(data.get("max_cpu_seconds"), "max_cpu_seconds"),
            max_processes=_limit(data.get("max_processes"), "max_processes"),
        )

    @classmethod
    def from_json(cls, raw: str) -> "SandboxProfile":
        try:
            data = json.loads(raw, object_pairs_hook=_unique_pairs)
        except ValidationError:
            # A refusal raised by the hook is already phrased like the rest of
            # this module; do not rewrap it as a JSON syntax error.
            raise
        except (TypeError, ValueError) as exc:
            _fail("profile is not valid JSON: {}".format(exc))
        return cls.from_dict(data)


DEFAULT_PROFILE = SandboxProfile()


def effective(profile: Optional[SandboxProfile]) -> SandboxProfile:
    """The profile a tool without an explicit declaration runs under."""
    return DEFAULT_PROFILE if profile is None else profile


__all__ = [
    "DEFAULT_FS_WRITE",
    "DEFAULT_PROFILE",
    "FIELDS",
    "PATH_TOKENS",
    "RESERVED_ENV",
    "SandboxProfile",
    "effective",
]

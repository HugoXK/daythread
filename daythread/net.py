"""Network egress policy primitives (validation and address policy).

This module is the first slice of a central egress guard. It is deliberately
**inert**: nothing imports it for real traffic yet, and no call site has been
migrated. The transport core (pinned connections, redirect handling, response
limits) and the call-site migration land in later slices.

The policy is deny-by-default:

* only ``http``/``https``, no URL credentials, bounded URL length;
* plaintext HTTP to public hosts requires ``net.allow_http``;
* private, loopback, link-local (cloud metadata), multicast, unspecified and
  reserved addresses are denied unless the host is allowlisted or
  ``net.allow_private`` is set; link-local/metadata stays blocked even then;
* the whole DNS answer set must pass, so a rebinding answer that mixes public
  and private is denied rather than silently accepting the public address.

Settings (all optional): ``net.allow_hosts``, ``net.allow_private``,
``net.allow_http``, ``net.max_bytes``, ``net.max_header_bytes``,
``net.max_redirects``, ``net.timeout_seconds``. Response-limit settings are
stored here for the transport slice; this slice does not read them.
"""

from __future__ import annotations

import ipaddress
import sqlite3
import urllib.parse
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from .db import get_setting
from .errors import EgressDenied

DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_HEADER_BYTES = 64 * 1024
DEFAULT_MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 30.0
MAX_URL_LENGTH = 8192

_DENIED: Dict[str, int] = {}
_DENIED_TOTAL = 0


@dataclass(frozen=True)
class EgressPolicy:
    allow_hosts: frozenset = frozenset()
    allow_private: bool = False
    allow_http: bool = False
    max_bytes: int = DEFAULT_MAX_BYTES
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    timeout: float = DEFAULT_TIMEOUT

    def permits_private(self, host: str) -> bool:
        if self.allow_private:
            return True
        return any(_host_matches(host, pattern) for pattern in self.allow_hosts)


def _flag(value: Optional[str], default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _int(value: Optional[str], default: int) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _float(value: Optional[str], default: float) -> float:
    try:
        parsed = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _setting(
    conn: sqlite3.Connection, key: str, default: Optional[str] = None
) -> Optional[str]:
    try:
        value = get_setting(conn, key, default)
    except sqlite3.OperationalError:
        # `dt db status` can run before the base schema exists.
        return default
    return default if value is None else value


def policy_from(conn: Optional[sqlite3.Connection]) -> EgressPolicy:
    if conn is None:
        return EgressPolicy()
    raw_hosts = (_setting(conn, "net.allow_hosts", "") or "").strip()
    hosts = frozenset(
        item.strip().lower().rstrip(".") for item in raw_hosts.split(",") if item.strip()
    )
    return EgressPolicy(
        allow_hosts=hosts,
        allow_private=_flag(_setting(conn, "net.allow_private"), False),
        allow_http=_flag(_setting(conn, "net.allow_http"), False),
        max_bytes=_int(_setting(conn, "net.max_bytes"), DEFAULT_MAX_BYTES),
        max_header_bytes=_int(
            _setting(conn, "net.max_header_bytes"), DEFAULT_MAX_HEADER_BYTES
        ),
        max_redirects=_int(_setting(conn, "net.max_redirects"), DEFAULT_MAX_REDIRECTS),
        timeout=_float(_setting(conn, "net.timeout_seconds"), DEFAULT_TIMEOUT),
    )


def default_policy() -> EgressPolicy:
    return EgressPolicy()


def stats() -> Dict[str, int]:
    return {"denied_total": _DENIED_TOTAL, "denied_by_reason": dict(_DENIED)}


def reset_stats() -> None:
    global _DENIED_TOTAL
    _DENIED.clear()
    _DENIED_TOTAL = 0


def _deny(reason: str, message: str, *, host: str = "") -> EgressDenied:
    global _DENIED_TOTAL
    _DENIED_TOTAL += 1
    _DENIED[reason] = _DENIED.get(reason, 0) + 1
    return EgressDenied(message, reason=reason, host=host)


def _redact_url(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    netloc = parts.hostname or ""
    if parts.port:
        netloc = "{}:{}".format(netloc, parts.port)
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _host_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]  # keep the leading dot
        return host.endswith(suffix) and host != suffix.lstrip(".")
    return host == pattern


def _normalize_host(host: str) -> str:
    if not host:
        raise _deny("invalid_url", "URL has no host")
    if any(character.isspace() or ord(character) < 32 for character in host):
        raise _deny("invalid_url", "URL host contains whitespace or control characters")
    try:
        if host.isascii():
            normalized = host.lower()
        else:
            normalized = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise _deny("invalid_url", "URL host is not valid IDNA: {}".format(exc))
    return normalized.rstrip(".")


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path: str
    url: str


def parse_url(url: str, policy: EgressPolicy) -> Target:
    if not isinstance(url, str) or not url:
        raise _deny("invalid_url", "empty URL")
    if len(url) > MAX_URL_LENGTH:
        raise _deny("invalid_url", "URL exceeds {} characters".format(MAX_URL_LENGTH))
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise _deny("invalid_url", "URL is malformed: {}".format(exc))
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise _deny(
            "invalid_scheme",
            "only http and https are allowed, got {!r}".format(scheme),
        )
    if parts.username is not None or parts.password is not None:
        raise _deny("credentials_in_url", "URL must not embed credentials")
    host = _normalize_host(parts.hostname or "")
    if host.startswith("[") or host.endswith("]"):
        host = host.strip("[]")
    try:
        port = parts.port
    except ValueError as exc:
        raise _deny("invalid_url", "URL has an invalid port: {}".format(exc))
    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise _deny("invalid_url", "URL port is out of range")
    if scheme == "http" and not policy.allow_http:
        private_target = policy.permits_private(host)
        if not private_target:
            raise _deny(
                "plaintext_http",
                "plaintext HTTP is disabled for public hosts; use https or "
                "set net.allow_http=1",
                host=host,
            )
    path = parts.path or "/"
    if parts.query:
        path = "{}?{}".format(path, parts.query)
    return Target(scheme=scheme, host=host, port=port, path=path, url=url)


def _address_object(address: str):
    try:
        return ipaddress.ip_address(address)
    except ValueError:
        raise _deny("dns_failed", "resolver returned a non-IP address")


def _always_blocked(address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return (
        address.is_multicast
        or address.is_link_local
        or address.is_unspecified
        or address.is_reserved
    )


def _private_blocked(address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_private or address.is_loopback


def vet_addresses(
    host: str, addresses: Iterable[str], policy: EgressPolicy
) -> Tuple[str, ...]:
    """Return vetted addresses; every answer must pass, not just the first.

    Rejecting the whole answer set (instead of picking the first public result)
    is what makes DNS rebinding noisy rather than useful: an attacker that
    returns one private and one public address gets denied.
    """
    vetted: List[str] = []
    allow_private = policy.permits_private(host)
    for address in addresses:
        parsed = _address_object(address)
        if _always_blocked(parsed):
            if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
                parsed = parsed.ipv4_mapped
            raise _deny(
                "blocked_address",
                "refusing to connect to {} ({})".format(host, parsed),
                host=host,
            )
        if not allow_private and _private_blocked(parsed):
            raise _deny(
                "private_address",
                "refusing to connect to private or loopback address {} for {}; "
                "set net.allow_private=1 or allowlist the host".format(parsed, host),
                host=host,
            )
        vetted.append(str(parsed))
    return tuple(vetted)

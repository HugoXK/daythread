"""Central network egress guard: the policy question and the socket half.

Every outbound HTTP(S) request in Daythread goes through this module. It answers
two questions, not one: *may this request be made?* (below), and *does the socket
carry exactly what policy approved?* — the connection is dialled to the vetted IP
with the original hostname kept for SNI, every hop is re-resolved and re-vetted,
and per-hop limits bound the body, the headers and the redirect chain, with
``status >= 400`` mapped to ``urllib.error.HTTPError``. Policy is deny-by-default:

* only ``http``/``https``, no URL credentials, bounded URL length;
* the hostname is resolved once per hop and **every** returned address must be
  public unless the host is allowlisted or ``net.allow_private`` is set;
* link-local (cloud metadata), multicast, unspecified, and reserved addresses
  are blocked even with ``net.allow_private``;
* rejecting the whole answer set, rather than pinning the first public result,
  is what makes DNS rebinding noisy instead of useful.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import ipaddress
import json
import socket
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from .db import get_setting
from .errors import EgressDenied

DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_HEADER_BYTES = 64 * 1024
DEFAULT_MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 30.0
MAX_URL_LENGTH = 8192
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
SENSITIVE_HEADERS = ("authorization", "cookie", "proxy-authorization")

_DENIED: Dict[str, int] = {}
_DENIED_TOTAL = 0
_ALLOWED_TOTAL = 0

_POLICY: ContextVar[Optional["EgressPolicy"]] = ContextVar("daythread_egress_policy", default=None)

# Carrier-grade NAT space is not a home LAN: it stays blocked even when
# ``net.allow_private=1`` opts in to private addresses for local connectors.
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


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


def _setting(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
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


def current_policy() -> EgressPolicy:
    return _POLICY.get() or EgressPolicy()


def push_bind(conn: sqlite3.Connection) -> Any:
    """Bind the connection's settings as policy for this scope."""
    return _POLICY.set(policy_from(conn))


def pop_bind(token: Any) -> None:
    _POLICY.reset(token)


@contextlib.contextmanager
def bind(conn: sqlite3.Connection) -> Iterator[None]:
    token = push_bind(conn)
    try:
        yield
    finally:
        pop_bind(token)


def stats() -> Dict[str, Any]:
    return {
        "denied_total": _DENIED_TOTAL,
        "allowed_total": _ALLOWED_TOTAL,
        "denied_by_reason": dict(_DENIED),
    }


def reset_stats() -> None:
    global _DENIED_TOTAL, _ALLOWED_TOTAL
    _DENIED.clear()
    _DENIED_TOTAL = 0
    _ALLOWED_TOTAL = 0


def _deny(reason: str, message: str, *, host: str = "") -> EgressDenied:
    global _DENIED_TOTAL
    _DENIED_TOTAL += 1
    _DENIED[reason] = _DENIED.get(reason, 0) + 1
    return EgressDenied(message, reason=reason, host=host)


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
        raise _deny("invalid_scheme", "only http and https are allowed, got {!r}".format(scheme))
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
    if scheme == "http" and not policy.allow_http and not policy.permits_private(host):
        raise _deny(
            "plaintext_http",
            "plaintext HTTP is disabled for public hosts; use https or set net.allow_http=1",
            host=host,
        )
    path = parts.path or "/"
    if parts.query:
        path = "{}?{}".format(path, parts.query)
    return Target(scheme=scheme, host=host, port=port, path=path, url=url)


def _resolve(host: str, port: int) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise _deny("dns_failed", "cannot resolve {}: {}".format(host, exc), host=host)
    addresses: List[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise _deny("dns_failed", "resolver returned no address for {}".format(host), host=host)
    return addresses


def _address_object(address: str):
    try:
        return ipaddress.ip_address(address)
    except ValueError:
        raise _deny("dns_failed", "resolver returned a non-IP address", host=address)


def _always_blocked(address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return (
        address.is_multicast
        or address.is_link_local
        or address.is_unspecified
        or address.is_reserved
        or (address.version == 4 and address in _CGNAT)
    )


def _private_blocked(address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    # is_global, not is_private: CGNAT (100.64/10) is neither private nor reserved.
    return not address.is_global


def vet_addresses(host: str, addresses: Iterable[str], policy: EgressPolicy) -> Tuple[str, ...]:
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
                "refusing to connect to non-public address {} for {}; "
                "set net.allow_private=1 or allowlist the host".format(parsed, host),
                host=host,
            )
        vetted.append(str(parsed))
    return tuple(vetted)


@dataclass
class Response:
    status: int
    headers: Dict[str, str]
    body: bytes
    url: str

    def read(self) -> bytes:
        return self.body

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def close(self) -> None:
        return None


class StreamResponse:
    def __init__(self, connection, response, headers, url, max_bytes, timeout):
        self._connection = connection
        self._response = response
        self.status = response.status
        self.headers = headers
        self.url = url
        self._max_bytes = max_bytes
        self._timeout = timeout
        self._read = 0

    def __iter__(self) -> Iterator[bytes]:
        deadline = time.monotonic() + self._timeout
        while True:
            if time.monotonic() > deadline:
                self.close()
                raise _deny(
                    "timeout",
                    "response exceeded the {}s egress timeout".format(self._timeout),
                )
            line = self._response.readline()
            if not line:
                break
            self._read += len(line)
            if self._read > self._max_bytes:
                self.close()
                raise _deny(
                    "response_too_large",
                    "response exceeded {} bytes".format(self._max_bytes),
                )
            yield line

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._connection.close()

    def __enter__(self) -> "StreamResponse":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self) -> None:  # pragma: no cover - exercised by local servers
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self) -> None:  # pragma: no cover - exercised by local TLS servers
        sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _headers_from(response, policy: EgressPolicy) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    total = 0
    for key, value in response.getheaders():
        total += len(key) + len(value) + 4
        if total > policy.max_header_bytes:
            raise _deny(
                "headers_too_large",
                "response headers exceeded {} bytes".format(policy.max_header_bytes),
            )
        headers[key] = value
    return headers


def _request_parts(request: Any) -> Tuple[str, str, Optional[bytes], Dict[str, str]]:
    if isinstance(request, urllib.request.Request):
        headers = {key: value for key, value in request.header_items()}
        return request.get_method(), request.full_url, request.data, headers
    return "GET", str(request), None, {}


def _origin(target: Target) -> Tuple[str, str, int]:
    return target.scheme, target.host, target.port


def _read_body(response, policy: EgressPolicy, deadline: float) -> bytes:
    length = response.getheader("Content-Length")
    if length is not None:
        try:
            if int(length) > policy.max_bytes:
                raise _deny(
                    "response_too_large",
                    "response Content-Length {} exceeds {} bytes".format(
                        length, policy.max_bytes
                    ),
                )
        except ValueError:
            pass
    chunks: List[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise _deny(
                "timeout", "response exceeded the {}s egress timeout".format(policy.timeout)
            )
        chunk = response.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > policy.max_bytes:
            raise _deny(
                "response_too_large", "response exceeded {} bytes".format(policy.max_bytes)
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _single_hop(method, target, headers, body, policy, *, stream):
    addresses = _resolve(target.host, target.port)
    vetted = vet_addresses(target.host, addresses, policy)
    if target.scheme == "https":
        connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
            target.host, target.port, vetted[0], policy.timeout, ssl.create_default_context()
        )
    else:
        connection = _PinnedHTTPConnection(target.host, target.port, vetted[0], policy.timeout)
    try:
        connection.putrequest(method, target.path, skip_accept_encoding=True)
        connection.putheader("Accept-Encoding", "identity")
        for key, value in headers.items():
            if key.lower() in ("host", "content-length", "accept-encoding"):
                continue
            connection.putheader(key, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
    except EgressDenied:
        connection.close()
        raise
    except (OSError, http.client.HTTPException) as exc:
        connection.close()
        raise _deny(
            "connect_failed", "request to {} failed: {}".format(target.host, exc), host=target.host
        )
    handed_off = False
    try:
        response_headers = _headers_from(response, policy)
        location = response_headers.get("Location") or response_headers.get("location") or ""
        if stream:
            handed = StreamResponse(connection, response, response_headers, target.url,
                                    policy.max_bytes, policy.timeout)
            handed_off = True
            return handed, response_headers, response.status, location
        deadline = time.monotonic() + policy.timeout
        payload = _read_body(response, policy, deadline)
    except EgressDenied:
        raise
    except (OSError, http.client.HTTPException) as exc:
        # The read phase is where a real network fails: a reset or a stalled socket
        # must reach callers as EgressDenied, not as a bare OSError they cannot map.
        raise _deny(
            "read_failed",
            "reading the response from {} failed: {}".format(target.host, exc),
            host=target.host,
        )
    finally:
        # Header parsing and the body read sit inside the close path on purpose: a denial
        # or reset there must not outlive the socket. A streaming response takes ownership.
        if not handed_off:
            response.close()
            connection.close()
    return (Response(response.status, response_headers, payload, target.url),
            response_headers, response.status, location)


def open(request, *, timeout=None, policy=None, stream=False):
    """Fetch a URL or ``urllib.request.Request`` through the egress guard."""
    global _ALLOWED_TOTAL
    active = policy or current_policy()
    if timeout is not None:
        active = replace(active, timeout=timeout)
    method, url, body, headers = _request_parts(request)
    target = parse_url(url, active)
    origin = _origin(target)
    hops = 0
    while True:
        response, response_headers, status, location = _single_hop(
            method, target, headers, body, active, stream=stream
        )
        _ALLOWED_TOTAL += 1
        if status >= 400:
            if isinstance(response, StreamResponse):
                payload = b"".join(iter(response))
                response.close()
            else:
                payload = response.body
            raise urllib.error.HTTPError(
                target.url, status, "HTTP {}".format(status), response_headers, io.BytesIO(payload)
            )
        if status not in REDIRECT_STATUSES or not location:
            return response
        if hops >= active.max_redirects:
            response.close()
            raise _deny("too_many_redirects", "more than {} redirects".format(active.max_redirects))
        response.close()
        hops += 1
        next_url = urllib.parse.urljoin(target.url, location)
        next_target = parse_url(next_url, active)
        if _origin(next_target) != origin:
            headers = {
                k: v for k, v in headers.items() if k.lower() not in SENSITIVE_HEADERS
            }
            origin = _origin(next_target)
        if status == 303 or (status in (301, 302) and method not in ("GET", "HEAD")):
            method, body = "GET", None
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        target = next_target


def fetch(request, *, timeout=None, policy=None) -> Response:
    return open(request, timeout=timeout, policy=policy, stream=False)


def stream(request, *, timeout=None, policy=None) -> StreamResponse:
    return open(request, timeout=timeout, policy=policy, stream=True)

"""Central network egress guard.

Every outbound HTTP(S) request in Daythread goes through this module. It exists
because connectors, model providers, OAuth, relay sync, and future MCP HTTP
transports previously called ``urllib.request.urlopen`` directly: any
user-configurable base URL became a server-side request forgery (SSRF) primitive
and any redirect could move a bearer token to another host.

The guard is deliberately deny-by-default:

* only ``http``/``https``, no URL credentials, bounded URL length;
* the hostname is resolved **once per hop** and every returned address must be
  public unless the host is allowlisted or ``net.allow_private`` is set;
* link-local (cloud metadata), multicast, unspecified, reserved, and loopback
  addresses are blocked even with ``net.allow_private``;
* the connection is pinned to the vetted address while TLS still validates the
  original hostname (SNI + certificate);
* redirects are followed manually, re-validated per hop, with
  ``Authorization``/``Cookie`` stripped on origin change;
* response bytes, header bytes, timeout, and redirect count are capped.

Denials are recorded in ``net.stats()`` and, when a database is bound with
:func:`bind`, written to the audit log as ``net.denied``.

Settings (all optional):

``net.allow_hosts``       comma-separated exact hosts or ``*.suffix`` patterns
``net.allow_private``     ``1`` permits private/loopback targets (still no link-local)
``net.allow_http``        ``1`` permits plaintext HTTP to public hosts
``net.max_bytes``         response body cap, default 8 MiB
``net.max_header_bytes``  response header cap, default 64 KiB
``net.max_redirects``     default 3
``net.timeout_seconds``   default 30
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
import urllib.parse
import urllib.request
from contextvars import ContextVar
from dataclasses import dataclass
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
_AUDITOR: ContextVar[Optional[sqlite3.Connection]] = ContextVar("daythread_egress_auditor", default=None)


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


def _setting(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    try:
        value = get_setting(conn, key, default)
    except sqlite3.OperationalError:
        # `dt db status` can run before the base schema exists.
        return default
    return default if value is None else value


def default_policy() -> EgressPolicy:
    return EgressPolicy()


def current_policy() -> EgressPolicy:
    return _POLICY.get() or default_policy()


def push_bind(conn: sqlite3.Connection) -> Tuple[Any, Any]:
    """Bind policy/audit without indenting the caller's request loop."""
    return (_POLICY.set(policy_from(conn)), _AUDITOR.set(conn))


def pop_bind(tokens: Tuple[Any, Any]) -> None:
    policy_token, audit_token = tokens
    _AUDITOR.reset(audit_token)
    _POLICY.reset(policy_token)


@contextlib.contextmanager
def bind(conn: sqlite3.Connection) -> Iterator[None]:
    """Bind the connection's settings as policy and audit target for this scope."""
    tokens = push_bind(conn)
    try:
        yield
    finally:
        pop_bind(tokens)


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


def _deny(reason: str, message: str, *, host: str = "", url: str = "") -> "EgressDenied":
    global _DENIED_TOTAL
    _DENIED_TOTAL += 1
    _DENIED[reason] = _DENIED.get(reason, 0) + 1
    conn = _AUDITOR.get()
    if conn is not None:
        try:
            from . import obs

            obs.audit(
                conn,
                "net.denied",
                actor="net",
                target=host or url,
                detail={"reason": reason, "url": _redact_url(url)},
            )
        except Exception:  # noqa: BLE001 - audit must never mask the denial
            pass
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
        raise _deny("invalid_url", "URL has no host", url=host)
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
    if scheme == "http" and not policy.allow_http:
        private_target = policy.permits_private(host)
        if not private_target:
            raise _deny(
                "plaintext_http",
                "plaintext HTTP is disabled for public hosts; use https or set net.allow_http=1",
                host=host,
                url=url,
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
    )


def _private_blocked(address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_private or address.is_loopback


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
                "refusing to connect to private or loopback address {} for {}; "
                "set net.allow_private=1 or allowlist the host".format(parsed, host),
                host=host,
            )
        vetted.append(str(parsed))
    return tuple(vetted)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self) -> None:  # pragma: no cover - exercised through local servers
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        ip: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self) -> None:  # pragma: no cover - exercised through local TLS servers
        sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _tls_context() -> ssl.SSLContext:
    return ssl.create_default_context()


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

    def __enter__(self) -> "Response":
        return self

    def __exit__(self, *exc_info) -> None:
        return None


class StreamResponse:
    def __init__(
        self,
        connection: http.client.HTTPConnection,
        response: http.client.HTTPResponse,
        headers: Dict[str, str],
        url: str,
        max_bytes: int,
        timeout: float,
    ) -> None:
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
                    url=self.url,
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
                    url=self.url,
                )
            yield line

    def read(self) -> bytes:
        chunks = list(self)
        return b"".join(chunks)

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._connection.close()

    def __enter__(self) -> "StreamResponse":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


def _headers_from(response: http.client.HTTPResponse, policy: EgressPolicy, url: str) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    total = 0
    for key, value in response.getheaders():
        total += len(key) + len(value) + 4
        if total > policy.max_header_bytes:
            raise _deny(
                "headers_too_large",
                "response headers exceeded {} bytes".format(policy.max_header_bytes),
                url=url,
            )
        headers[key] = value
    return headers


def _request_target(request: Any) -> str:
    if isinstance(request, urllib.request.Request):
        return request.full_url
    if isinstance(request, str):
        return request
    raise TypeError("expected a URL string or urllib.request.Request")


def _request_parts(request: Any) -> Tuple[str, str, Optional[bytes], Dict[str, str]]:
    if isinstance(request, urllib.request.Request):
        method = request.get_method()
        data = request.data
        headers = {key: value for key, value in request.header_items()}
        return method, request.full_url, data, headers
    return "GET", str(request), None, {}


def _origin(target: Target) -> Tuple[str, str, int]:
    default = 443 if target.scheme == "https" else 80
    return target.scheme, target.host, target.port if target.port != default else default


def _strip_sensitive(headers: Dict[str, str]) -> Dict[str, str]:
    return {
        key: value
        for key, value in headers.items()
        if key.lower() not in SENSITIVE_HEADERS
    }


def _read_body(
    response: http.client.HTTPResponse,
    policy: EgressPolicy,
    url: str,
    deadline: float,
) -> bytes:
    length = response.getheader("Content-Length")
    if length is not None:
        try:
            if int(length) > policy.max_bytes:
                raise _deny(
                    "response_too_large",
                    "response Content-Length {} exceeds {} bytes".format(
                        length, policy.max_bytes
                    ),
                    url=url,
                )
        except ValueError:
            pass
    chunks: List[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise _deny(
                "timeout",
                "response exceeded the {}s egress timeout".format(policy.timeout),
                url=url,
            )
        chunk = response.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > policy.max_bytes:
            raise _deny(
                "response_too_large",
                "response exceeded {} bytes".format(policy.max_bytes),
                url=url,
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _single_hop(
    method: str,
    target: Target,
    headers: Dict[str, str],
    body: Optional[bytes],
    policy: EgressPolicy,
    *,
    stream: bool,
) -> Tuple[Any, Dict[str, str], int, str]:
    addresses = _resolve(target.host, target.port)
    vetted = vet_addresses(target.host, addresses, policy)
    pinned = vetted[0]
    if target.scheme == "https":
        connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
            target.host, target.port, pinned, policy.timeout, _tls_context()
        )
    else:
        connection = _PinnedHTTPConnection(target.host, target.port, pinned, policy.timeout)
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
            "connect_failed",
            "request to {} failed: {}".format(target.host, exc),
            host=target.host,
            url=target.url,
        )
    response_headers = _headers_from(response, policy, target.url)
    location = response_headers.get("Location") or response_headers.get("location")
    if stream:
        return (
            StreamResponse(
                connection, response, response_headers, target.url, policy.max_bytes, policy.timeout
            ),
            response_headers,
            response.status,
            location or "",
        )
    deadline = time.monotonic() + policy.timeout
    try:
        payload = _read_body(response, policy, target.url, deadline)
    finally:
        response.close()
        connection.close()
    return (
        Response(response.status, response_headers, payload, target.url),
        response_headers,
        response.status,
        location or "",
    )


def open(
    request: Any,
    *,
    timeout: Optional[float] = None,
    policy: Optional[EgressPolicy] = None,
    stream: bool = False,
) -> Any:
    """Fetch a URL or ``urllib.request.Request`` through the egress guard."""
    global _ALLOWED_TOTAL
    active = policy or current_policy()
    if timeout is not None:
        active = EgressPolicy(
            allow_hosts=active.allow_hosts,
            allow_private=active.allow_private,
            allow_http=active.allow_http,
            max_bytes=active.max_bytes,
            max_header_bytes=active.max_header_bytes,
            max_redirects=active.max_redirects,
            timeout=timeout,
        )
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
                payload = response.read()
                response.close()
            else:
                payload = response.body
            raise urllib.error.HTTPError(
                target.url,
                status,
                "HTTP {}".format(status),
                response_headers,
                io.BytesIO(payload),
            )
        if status not in REDIRECT_STATUSES or not location:
            return response
        if hops >= active.max_redirects:
            _close(response)
            raise _deny(
                "too_many_redirects",
                "more than {} redirects".format(active.max_redirects),
                host=target.host,
                url=url,
            )
        _close(response)
        hops += 1
        next_url = urllib.parse.urljoin(target.url, location)
        next_target = parse_url(next_url, active)
        if _origin(next_target) != origin:
            headers = _strip_sensitive(headers)
            origin = _origin(next_target)
        if status == 303 or (status in (301, 302) and method not in ("GET", "HEAD")):
            method = "GET"
            body = None
            headers = {
                key: value for key, value in headers.items() if key.lower() != "content-type"
            }
        target = next_target
        url = next_url


def _close(response: Any) -> None:
    closer = getattr(response, "close", None)
    if closer is not None:
        closer()


def fetch(
    request: Any,
    *,
    timeout: Optional[float] = None,
    policy: Optional[EgressPolicy] = None,
) -> Response:
    return open(request, timeout=timeout, policy=policy, stream=False)


def stream(
    request: Any,
    *,
    timeout: Optional[float] = None,
    policy: Optional[EgressPolicy] = None,
) -> StreamResponse:
    return open(request, timeout=timeout, policy=policy, stream=True)


def check_url(url: str, policy: Optional[EgressPolicy] = None) -> Dict[str, Any]:
    """Resolve and classify a URL without opening a connection (CLI helper)."""
    active = policy or current_policy()
    target = parse_url(url, active)
    addresses = _resolve(target.host, target.port)
    vetted = vet_addresses(target.host, addresses, active)
    return {
        "ok": True,
        "url": _redact_url(url),
        "scheme": target.scheme,
        "host": target.host,
        "port": target.port,
        "addresses": list(vetted),
        "allowlisted": any(_host_matches(target.host, item) for item in active.allow_hosts),
    }

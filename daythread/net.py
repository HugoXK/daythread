"""Central network egress guard: the policy question and the socket half.

Every outbound HTTP(S) request in Daythread goes through this module. It answers
two questions, not one: *may this request be made?* (below), and *does the socket
carry exactly what policy approved?* — the connection is dialled to the vetted IP
with the original hostname kept for SNI, every hop is re-resolved and re-vetted,
and per-call limits bound the body and the headers across every hop of the
redirect chain, with ``status >= 400`` mapped to ``urllib.error.HTTPError``.
Policy is deny-by-default:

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
# A local model runtime answers on loopback; 1 MiB is far more than a model
# list or one chat completion needs, and it bounds a hostile local listener.
LOOPBACK_MAX_BYTES = 1024 * 1024
DEFAULT_MAX_HEADER_BYTES = 64 * 1024
DEFAULT_MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 30.0
MAX_URL_LENGTH = 8192
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
SENSITIVE_HEADERS = ("authorization", "cookie", "proxy-authorization")

_DENIED: Dict[str, int] = {}
_DENIED_TOTAL = 0
_ALLOWED_TOTAL = 0
_ALLOWED_BYTES_TOTAL = 0

_POLICY: ContextVar[Optional["EgressPolicy"]] = ContextVar("daythread_egress_policy", default=None)
_AUDITOR: ContextVar[Optional[sqlite3.Connection]] = ContextVar("daythread_egress_auditor", default=None)

# Carrier-grade NAT space is not a home LAN: it stays blocked even when
# ``net.allow_private=1`` opts in to private addresses for local connectors.
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class EgressPolicy:
    """Egress limits.

    ``max_bytes`` and ``max_header_bytes`` are budgets for **one call**, shared by
    every hop of its redirect chain: a call with three redirects does not get four
    allowances, so the effective ceiling is ``max_bytes`` (8 MiB by default)
    however many hops it takes. ``max_redirects`` bounds the hop count itself.
    """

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


def push_bind(conn: sqlite3.Connection) -> Tuple[Any, Any]:
    """Bind the connection's settings as policy and audit target for this scope."""
    return (_POLICY.set(policy_from(conn)), _AUDITOR.set(conn))


def pop_bind(tokens: Tuple[Any, Any]) -> None:
    policy_token, audit_token = tokens
    _AUDITOR.reset(audit_token)
    _POLICY.reset(policy_token)


@contextlib.contextmanager
def bind(conn: sqlite3.Connection) -> Iterator[None]:
    tokens = push_bind(conn)
    try:
        yield
    finally:
        pop_bind(tokens)


def stats() -> Dict[str, Any]:
    """Counters: ``allowed_total`` counts allowed **hops**, not calls.

    ``allowed_bytes_total`` is the byte side that the hop counter cannot express;
    both are needed to read ``max_bytes`` as the per-call budget it is.
    """
    return {
        "denied_total": _DENIED_TOTAL,
        "allowed_total": _ALLOWED_TOTAL,
        "allowed_bytes_total": _ALLOWED_BYTES_TOTAL,
        "denied_by_reason": dict(_DENIED),
    }


def reset_stats() -> None:
    global _DENIED_TOTAL, _ALLOWED_TOTAL, _ALLOWED_BYTES_TOTAL
    _DENIED.clear()
    _DENIED_TOTAL = 0
    _ALLOWED_TOTAL = 0
    _ALLOWED_BYTES_TOTAL = 0


def _deny(reason: str, message: str, *, host: str = "", url: str = "") -> EgressDenied:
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
                target=host or _redact_url(url),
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


def _canonical_host_part(text: str) -> str:
    """Lower-case and IDNA-encode a host or a wildcard-pattern body.

    Every host that reaches the guard has already been punycode-encoded by
    :func:`_normalize_host`, so comparing a raw Unicode allowlist entry against
    it can never match. Both sides go through this helper instead.
    """
    text = text.strip().lower().rstrip(".")
    if not text or text.isascii():
        return text
    return text.encode("idna").decode("ascii").lower()


def normalize_allowlist_entry(entry: str) -> str:
    """Canonical form stored for an allowlist entry.

    Non-ASCII entries are punycode-encoded, because that is the form every
    request carries; storing the raw Unicode string accepts an entry that can
    never match. Raises ``UnicodeError`` for an entry that is not valid IDNA.
    """
    entry = entry.strip().lower().rstrip(".")
    if entry.startswith("*."):
        return "*." + _canonical_host_part(entry[2:])
    return _canonical_host_part(entry)


def host_matches(host: str, pattern: str) -> bool:
    """Public form of the allowlist matcher shared by the sink and egress guard."""
    return _host_matches(host, pattern)


def _host_matches(host: str, pattern: str) -> bool:
    try:
        host = _canonical_host_part(host)
        pattern = _canonical_host_part(pattern)
    except UnicodeError:
        return False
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
            url=url,
        )
    path = parts.path or "/"
    if parts.query:
        path = "{}?{}".format(path, parts.query)
    return Target(scheme=scheme, host=host, port=port, path=path, url=url)


def is_loopback_host(host: str) -> bool:
    """True when ``host`` is a loopback *literal* after normalization.

    ``127.0.0.0/8`` and ``::1`` count (``ipaddress.is_loopback``); the names
    ``localhost`` and any IPv4-mapped loopback (``::ffff:127.0.0.1``) count
    too. A hostname that merely resolves to loopback does not: discovery has
    to fail closed on a literal a request can be pinned to.
    """
    try:
        normalized = _normalize_host(host)
    except EgressDenied:
        return False
    normalized = normalized.strip("[]")
    if normalized == "localhost":
        return True
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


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
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        elif address.sixtofour is not None:
            # 6to4 (2002::/16) carries an IPv4 address in bytes 2-5. Decode it
            # the same way as a mapped address so the CGNAT and reserved
            # clauses below judge the embedded target, not an opaque IPv6
            # address that ``ipaddress`` classifies as non-global anyway.
            address = address.sixtofour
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


def _refuse_public_plaintext(target: Target, vetted: Iterable[str],
                             policy: EgressPolicy) -> None:
    """Deny plaintext as soon as any resolved answer is global.

    ``parse_url`` asks ``permits_private(host)`` as a fast path, and a hostname
    has no address class at that point: the allowlist (and ``allow_private``)
    is a destination control, so it must not be able to waive the transport
    control for a host whose answers are public. The verdict therefore needs
    the vetted set and must test every answer: ``_single_hop`` dials the vetted
    tuple in resolver order, so one global answer is enough to put a cleartext
    request on the wire. ``net.allow_http`` stays the only plaintext waiver for
    public answers, while a host with no global answer stays governed by
    ``permits_private`` exactly as before.
    """
    if target.scheme != "http" or policy.allow_http:
        return
    if any(_is_global_address(address) for address in vetted):
        raise _deny(
            "plaintext_http",
            "plaintext HTTP is disabled for public hosts; use https or set net.allow_http=1",
            host=target.host,
            url=target.url,
        )


def _is_global_address(address: str) -> bool:
    parsed = _address_object(address)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return parsed.is_global


def check_url(url: str, policy: Optional[EgressPolicy] = None) -> Dict[str, Any]:
    """Resolve and classify a URL without opening a connection (CLI helper).

    ``allowed`` reports *policy* agreement for this URL: the target is not
    denied by scheme, plaintext or address class. It is not a statement that a
    request would succeed — the name is deliberate, ``ok`` read as "the URL is
    fine".
    """
    active = policy or current_policy()
    target = parse_url(url, active)
    vetted = vet_addresses(target.host, _resolve(target.host, target.port), active)
    _refuse_public_plaintext(target, vetted, active)
    return {
        "allowed": True,
        "url": _redact_url(url),
        "scheme": target.scheme,
        "host": target.host,
        "port": target.port,
        "addresses": list(vetted),
        "allowlisted": any(_host_matches(target.host, item) for item in active.allow_hosts),
    }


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


def _header_values(pairs: Iterable[Tuple[str, str]], name: str) -> List[str]:
    """Every value for ``name`` in arrival order, case-insensitively."""
    wanted = name.lower()
    return [value for key, value in pairs if key.lower() == wanted]


class Headers(dict):
    """Case-insensitive, last-wins mapping that remembers every value.

    ``headers[name]`` is last-wins so existing callers keep working;
    ``header_values(name)`` is the view that does not lose a duplicate.
    """

    def __init__(self, pairs: Iterable[Tuple[str, str]] = ()) -> None:
        super().__init__()
        kept: List[Tuple[str, str]] = []
        for key, value in pairs:
            self[key] = value
            kept.append((key, value))
        self.pairs: Tuple[Tuple[str, str], ...] = tuple(kept)

    def __setitem__(self, key: str, value: str) -> None:
        super().__setitem__(key.lower(), value)

    def __getitem__(self, key: str) -> str:
        return super().__getitem__(key.lower())

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and super().__contains__(key.lower())

    def get(self, key: str, default: Any = None) -> Any:
        return super().get(key.lower(), default)


@dataclass
class Response:
    status: int
    headers: Dict[str, str]
    body: bytes
    url: str
    header_pairs: Tuple[Tuple[str, str], ...] = ()

    def read(self) -> bytes:
        return self.body

    def header_values(self, name: str) -> List[str]:
        return _header_values(self.header_pairs, name)

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def close(self) -> None:
        return None


class StreamResponse:
    def __init__(self, connection, response, headers, url, budget, timeout):
        self._connection = connection
        self._response = response
        self.status = response.status
        self.headers = headers
        self.url = url
        self._budget = budget
        self._header_pairs = tuple(getattr(headers, "pairs", tuple(headers.items())))
        self._timeout = timeout

    def header_values(self, name: str) -> List[str]:
        return _header_values(self._header_pairs, name)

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
            try:
                self._budget.charge_body(len(line))
            except EgressDenied:
                self.close()
                raise
            yield line

    def close(self) -> None:
        # Best-effort cleanup, response first: a close failure must not replace the
        # denial (or complete read) the caller is about to observe.
        _close_quietly(self._response)
        _close_quietly(self._connection)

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


class _CallBudget:
    """Bytes left for one call; redirect hops share it instead of each getting a cap.

    ``max_bytes``/``max_header_bytes`` were enforced per response, which silently
    multiplied the real ceiling by the number of hops. The budget is what makes the
    documented number the enforced one.
    """

    def __init__(self, policy: EgressPolicy) -> None:
        self.max_bytes = policy.max_bytes
        self.max_header_bytes = policy.max_header_bytes
        self.body = policy.max_bytes
        self.headers = policy.max_header_bytes

    def charge_body(self, count: int, url: str = "") -> None:
        global _ALLOWED_BYTES_TOTAL
        self.body -= count
        _ALLOWED_BYTES_TOTAL += count
        if self.body < 0:
            raise _deny(
                "response_too_large",
                "response exceeded the {} byte budget for this call".format(self.max_bytes),
                url=url,
            )

    def charge_headers(self, count: int, url: str = "") -> None:
        self.headers -= count
        if self.headers < 0:
            raise _deny(
                "headers_too_large",
                "response headers exceeded the {} byte budget for this call".format(
                    self.max_header_bytes
                ),
                url=url,
            )


def _headers_from(
    response, policy: EgressPolicy, budget: Optional["_CallBudget"] = None, url: str = ""
) -> "Headers":
    budget = budget if budget is not None else _CallBudget(policy)
    pairs: List[Tuple[str, str]] = []
    for key, value in response.getheaders():
        budget.charge_headers(len(key) + len(value) + 4, url=url)
        pairs.append((key, value))
    return Headers(pairs)


def _request_parts(request: Any) -> Tuple[str, str, Optional[bytes], Dict[str, str]]:
    if isinstance(request, urllib.request.Request):
        headers = {key: value for key, value in request.header_items()}
        return request.get_method(), request.full_url, request.data, headers
    return "GET", str(request), None, {}


def _origin(target: Target) -> Tuple[str, str, int]:
    return target.scheme, target.host, target.port


def _read_body(
    response,
    policy: EgressPolicy,
    budget: "_CallBudget",
    deadline: float,
    *,
    method: str = "GET",
    status: int = 200,
    url: str = "",
) -> bytes:
    declared = response.getheader("Content-Length")
    length: Optional[int] = None
    if declared is not None:
        try:
            length = int(declared)
        except ValueError:
            length = None
    if length is not None and length > budget.body:
        raise _deny(
            "response_too_large",
            "response Content-Length {} exceeds the {} byte budget for this call".format(
                length, budget.max_bytes
            ),
            url=url,
        )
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
        budget.charge_body(len(chunk), url=url)
        total += len(chunk)
        chunks.append(chunk)
    bodiless = method == "HEAD" or status in (204, 304)
    if length is not None and length >= 0 and total < length and not bodiless:
        # Without this the declared length is decoration: a short read is
        # indistinguishable from a complete body. No Content-Length (EOF-delimited
        # or chunked) keeps the tolerant behaviour on purpose.
        raise _deny(
            "incomplete_body",
            "response body incomplete: Content-Length declared {} bytes, received {}".format(
                length, total
            ),
            url=url,
        )
    return b"".join(chunks)


def _connect(target: Target, address: str, policy: EgressPolicy) -> http.client.HTTPConnection:
    if target.scheme == "https":
        return _PinnedHTTPSConnection(
            target.host, target.port, address, policy.timeout, ssl.create_default_context()
        )
    return _PinnedHTTPConnection(target.host, target.port, address, policy.timeout)


def _close_quietly(holder) -> None:
    """Best-effort close: a close failure must not replace an in-flight denial.

    Once a denial (or a successful response) is decided, the socket close is
    cleanup; letting its OSError escape would turn a named policy outcome into
    an unmapped error for the caller.
    """
    try:
        holder.close()
    except (OSError, http.client.HTTPException):
        pass


def _single_hop(method, target, headers, body, policy, *, stream, budget=None):
    budget = budget if budget is not None else _CallBudget(policy)
    addresses = _resolve(target.host, target.port)
    vetted = vet_addresses(target.host, addresses, policy)
    _refuse_public_plaintext(target, vetted, policy)
    # One unreachable address must not fail a reachable host, and the loop walks the
    # vetted tuple rather than the resolver answer: an address that failed vetting is
    # never dialled, whatever the addresses before it do.
    last_error: Optional[BaseException] = None
    connection: Optional[http.client.HTTPConnection] = None
    response = None
    for address in vetted:
        connection = _connect(target, address, policy)
        try:
            connection.putrequest(method, target.path, skip_accept_encoding=True)
            connection.putheader("Accept-Encoding", "identity")
            for key, value in headers.items():
                if key.lower() in ("host", "content-length", "accept-encoding"):
                    continue
                connection.putheader(key, value)
            if body is not None:
                connection.putheader("Content-Length", str(len(body)))
            elif method in ("POST", "PUT", "PATCH"):
                # An empty body still declares itself; servers that require the
                # header answer 411 to a POST without it.
                connection.putheader("Content-Length", "0")
            connection.endheaders(body)
            response = connection.getresponse()
            break
        except EgressDenied:
            _close_quietly(connection)
            raise
        except (OSError, http.client.HTTPException) as exc:
            _close_quietly(connection)
            last_error = exc
            continue
    else:
        raise _deny(
            "connect_failed",
            "request to {} failed on every vetted address: {}".format(target.host, last_error),
            host=target.host,
            url=target.url,
        )
    handed_off = False
    try:
        response_headers = _headers_from(response, policy, budget, target.url)
        location = response_headers.get("Location") or response_headers.get("location") or ""
        if stream:
            handed = StreamResponse(connection, response, response_headers, target.url,
                                    budget, policy.timeout)
            handed_off = True
            return handed, response_headers, response.status, location
        deadline = time.monotonic() + policy.timeout
        payload = _read_body(
            response, policy, budget, deadline, method=method, status=response.status,
            url=target.url,
        )
    except EgressDenied:
        raise
    except (OSError, http.client.HTTPException) as exc:
        # The read phase is where a real network fails: a reset or a stalled socket
        # must reach callers as EgressDenied, not as a bare OSError they cannot map.
        raise _deny(
            "read_failed",
            "reading the response from {} failed: {}".format(target.host, exc),
            host=target.host,
            url=target.url,
        )
    finally:
        # Header parsing and the body read sit inside the close path on purpose: a denial
        # or reset there must not outlive the socket. A streaming response takes ownership.
        if not handed_off:
            _close_quietly(response)
            _close_quietly(connection)
    pairs = tuple(getattr(response_headers, "pairs", tuple(response_headers.items())))
    return (Response(response.status, response_headers, payload, target.url, pairs),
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
    budget = _CallBudget(active)
    hops = 0
    while True:
        response, response_headers, status, location = _single_hop(
            method, target, headers, body, active, stream=stream, budget=budget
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
            raise _deny(
                "too_many_redirects",
                "more than {} redirects".format(active.max_redirects),
                host=target.host,
                url=target.url,
            )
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


def fetch_loopback(request, *, timeout, stream=False, allow_remote=False,
                   allow_hosts: Iterable[str] = ()) -> Any:
    """The one transport for a local model runtime (#317).

    The destination is a loopback literal by default, so nothing on the normal
    egress path is involved: no public host, no DNS, no redirect. The rules:

    * the URL host must be a loopback literal (``is_loopback_host``) unless
      ``allow_remote`` is set *and* the host matches ``allow_hosts`` (the
      caller maps those from ``model.local.allow_remote`` and
      ``net.allow_hosts``; the decision to allow either stays with the model
      layer, which also applies ``model.egress=local_only``);
    * a 3xx is refused rather than followed (``max_redirects = 0``);
    * the body is capped at :data:`LOOPBACK_MAX_BYTES`, not the 8 MiB default;
    * ``timeout`` and a 64 KiB header budget are applied.

    ``request`` is a URL string or ``urllib.request.Request``; the return
    value is :class:`Response` or, with ``stream=True``, :class:`StreamResponse`.
    """
    hosts = frozenset(normalize_allowlist_entry(item) for item in allow_hosts if item)
    method, url, body, headers = _request_parts(request)
    # Parse under ``allow_private``: the loopback/allowlist question is answered
    # below, and parse_url's own private/plaintext waiver must not decide it.
    permissive = EgressPolicy(allow_private=True, max_redirects=0, timeout=timeout)
    target = parse_url(url, permissive)
    if not is_loopback_host(target.host):
        if not allow_remote:
            raise _deny(
                "non_loopback_host",
                "model.local.base_url host {!r} is not loopback; set "
                "model.local.allow_remote=1 and allowlist the host in net.allow_hosts "
                "to permit a remote runtime".format(target.host),
                host=target.host,
                url=url,
            )
        if not any(host_matches(target.host, pattern) for pattern in hosts):
            raise _deny(
                "non_loopback_host",
                "model.local.base_url host {!r} is not loopback and is not listed in "
                "net.allow_hosts; add it there (and keep model.local.allow_remote=1) "
                "or point the runtime at 127.0.0.1".format(target.host),
                host=target.host,
                url=url,
            )
    policy = EgressPolicy(
        allow_hosts=hosts | {target.host},
        allow_private=False,
        allow_http=False,
        max_bytes=LOOPBACK_MAX_BYTES,
        max_redirects=0,
        timeout=timeout,
    )
    forwarded = urllib.request.Request(url, data=body, headers=headers, method=method)
    return open(forwarded, timeout=timeout, policy=policy, stream=stream)

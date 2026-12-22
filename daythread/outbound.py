"""Offline classification of an outbound target (slice b of #54).

Where an external action is going is decided from strings alone: nothing here
resolves DNS, opens a socket, or reads a target's bytes.  The host matching
and IDNA normalisation are the egress guard's own helpers, so `dt outbound
check` and `dt net check` cannot drift apart on suffix or homograph rules.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from .db import get_setting
from .net import EgressDenied, _host_matches, _normalize_host

ALLOW_DOMAINS = "outbound.allow_domains"
ALLOW_RECIPIENTS = "outbound.allow_recipients"
ALLOW_URL_HOSTS = "outbound.allow_url_hosts"
ALLOW_REPOS = "outbound.allow_repos"
DENY_DOMAINS = "outbound.deny_domains"

EXIT_ALLOW = 0
EXIT_ASK = 3
EXIT_DENY = 4

EXIT_CODES = {"allow": EXIT_ALLOW, "ask": EXIT_ASK, "deny": EXIT_DENY}


def _entries(conn: sqlite3.Connection, key: str) -> List[str]:
    try:
        raw = get_setting(conn, key, "") or ""
    except sqlite3.OperationalError:
        # `dt outbound check` can run before the base schema exists.
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _result(decision: str, target: str, reason: str,
            matched: Optional[str] = None) -> Dict[str, Any]:
    return {
        "decision": decision,
        "target": target,
        "reason": reason,
        "matched": matched,
    }


def _domain_decision(host: str, allow: List[str], deny: List[str]) -> Tuple[str, str, Optional[str]]:
    for pattern in deny:
        if _host_matches(host, pattern):
            return "deny", "deny-list", pattern
    for pattern in allow:
        if _host_matches(host, pattern):
            return "allow", "allowlist", pattern
    return "ask", "no allowlist entry", None


def _normalized(host: str, target: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    try:
        return _normalize_host(host), None
    except EgressDenied as exc:
        return None, _result("deny", target, "invalid host: {}".format(exc))


def classify_recipient(conn: sqlite3.Connection, to: str) -> Dict[str, Any]:
    address = to.strip()
    if "@" not in address:
        return _result("deny", address, "not an email address")
    _, domain = address.rsplit("@", 1)
    if not domain:
        return _result("deny", address, "not an email address")
    host, failure = _normalized(domain, address)
    if failure is not None:
        return failure
    for entry in _entries(conn, ALLOW_RECIPIENTS):
        if entry.lower() == address.lower():
            return _result("allow", address, "allowlist", entry)
    decision, reason, matched = _domain_decision(
        host, _entries(conn, ALLOW_DOMAINS), _entries(conn, DENY_DOMAINS)
    )
    return _result(decision, address, reason, matched)


def classify_repo(conn: sqlite3.Connection, repo: str) -> Dict[str, Any]:
    name = repo.strip()
    if name.count("/") != 1 or not all(part for part in name.split("/")):
        return _result("deny", name, "not an owner/name repo")
    for entry in _entries(conn, ALLOW_REPOS):
        if entry.lower() == name.lower():
            return _result("allow", name, "allowlist", entry)
    return _result("ask", name, "no allowlist entry")


def classify_connector(conn: sqlite3.Connection, connector: str) -> Dict[str, Any]:
    name = connector.strip()
    if not name:
        return _result("deny", name, "empty connector id")
    for entry in _entries(conn, ALLOW_DOMAINS):
        if entry.lower() == name.lower():
            return _result("allow", name, "allowlist", entry)
    return _result("ask", name, "no allowlist entry")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def classify_url(conn: sqlite3.Connection, url: str) -> Dict[str, Any]:
    text = url.strip()
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return _result("deny", text, "unparseable URL")
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return _result("deny", text, "unsupported scheme {!r}".format(scheme or None))
    # `https://allowed@evil.com` is judged on the host the request really uses.
    host, failure = _normalized(parts.hostname or "", text)
    if failure is not None:
        return failure
    allow = _entries(conn, ALLOW_URL_HOSTS) + _entries(conn, ALLOW_DOMAINS)
    deny = _entries(conn, DENY_DOMAINS)
    if _is_ip_literal(host) and not any(_host_matches(host, item) for item in allow):
        return _result("ask", text, "IP-literal host is not allowlisted")
    decision, reason, matched = _domain_decision(host, allow, deny)
    return _result(decision, text, reason, matched)


def classify(conn: sqlite3.Connection, kind: str, value: str) -> Dict[str, Any]:
    if kind == "recipient":
        return classify_recipient(conn, value)
    if kind == "url":
        return classify_url(conn, value)
    if kind == "repo":
        return classify_repo(conn, value)
    if kind == "connector":
        return classify_connector(conn, value)
    raise ValueError("unknown outbound target kind {!r}".format(kind))


def _url_from(arguments: Dict[str, Any]) -> Optional[str]:
    for key in ("url", "uri", "target", "endpoint", "href"):
        value = arguments.get(key)
        if isinstance(value, str) and "://" in value:
            return value
    return None


_MCP_TARGET_KEYS = ("url", "uri", "target", "endpoint", "href", "repo")
_MCP_RECIPIENT_KEYS = ("to", "cc", "bcc", "recipient")


def _mcp_recipient(surface: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """The first present recipient key's address, and whether one was present.

    Presence is checked with ``key in`` because ``None`` (and a non-string) is a
    present but unparsable target, not an absent one.  The first present key
    decides: when its value is unusable, the caller asks rather than falling
    through to a later recipient key, url, or repo.
    """
    for key in _MCP_RECIPIENT_KEYS:
        if key not in surface:
            continue
        value = surface.get(key)
        if isinstance(value, str):
            address = value.strip()
            if address and "@" in address:
                return True, address
        return True, None
    return False, None


def _mcp_payload(arguments: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
    """The payload ``tools.mcp_call`` will run, and whether it parsed.

    ``mcp.call`` takes ``{"server", "tool", "arguments"}``; ``arguments`` may be
    a JSON string because the tool parses one.  The classification has to read
    that same payload, or the gate inspects a top-level key nobody sends.  A
    call without ``arguments`` keeps the flat form that fixtures and older
    hand-written calls use.
    """
    nested = arguments.get("arguments")
    if isinstance(nested, dict):
        return nested, True
    if isinstance(nested, str):
        try:
            parsed = json.loads(nested)
        except ValueError:
            return None, False
        return (parsed, True) if isinstance(parsed, dict) else (None, False)
    if nested is None:
        return arguments, True
    return None, False


def declared_target(capability: str, arguments: Dict[str, Any]) -> bool:
    """True when the call names a target, whether or not it parses.

    The gate needs the second half: an absent target is "no target", but a key
    that is present and unparsable is an unknown target and therefore at most
    ``ask``.  Keeping this beside ``extract_target`` makes both read the same
    ``mcp.call`` shape.
    """
    if capability == "message.send":
        return "to" in arguments
    if capability == "connector.call":
        return "connector_id" in arguments or "connector" in arguments
    if capability == "mcp.call":
        nested = arguments.get("arguments")
        if nested is not None and not isinstance(nested, (dict, str)):
            return True
        if isinstance(nested, str):
            try:
                parsed = json.loads(nested)
            except ValueError:
                return True
            if not isinstance(parsed, dict):
                return True
            return (any(key in parsed for key in _MCP_RECIPIENT_KEYS)
                    or any(key in parsed for key in _MCP_TARGET_KEYS))
        surface = nested if isinstance(nested, dict) else arguments
        return (any(key in surface for key in _MCP_RECIPIENT_KEYS)
                or any(key in surface for key in _MCP_TARGET_KEYS))
    return False


def extract_target(capability: str, arguments: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return `{"kind", "value"}` for a capability's declared target, if any."""
    if capability == "message.send":
        recipient = arguments.get("to")
        if isinstance(recipient, str) and recipient:
            return {"kind": "recipient", "value": recipient}
        return None
    if capability == "connector.call":
        connector = arguments.get("connector_id") or arguments.get("connector")
        if isinstance(connector, str) and connector:
            return {"kind": "connector", "value": connector}
        return None
    if capability == "mcp.call":
        surface, parsed = _mcp_payload(arguments)
        if not parsed:
            return None
        recipient_present, recipient = _mcp_recipient(surface)
        if recipient_present:
            if recipient is not None:
                return {"kind": "recipient", "value": recipient}
            return None
        url = _url_from(surface)
        if url is not None:
            return {"kind": "url", "value": url}
        repo = surface.get("repo")
        if isinstance(repo, str) and "/" in repo:
            return {"kind": "repo", "value": repo}
    return None


def check(conn: sqlite3.Connection, *, to: Optional[str] = None,
          url: Optional[str] = None, repo: Optional[str] = None,
          connector: Optional[str] = None) -> Dict[str, Any]:
    given = [(kind, value) for kind, value in
             (("recipient", to), ("url", url), ("repo", repo), ("connector", connector))
             if value is not None]
    if len(given) != 1:
        raise ValueError("give exactly one of --to, --url, --repo, --connector")
    kind, value = given[0]
    return classify(conn, kind, value)

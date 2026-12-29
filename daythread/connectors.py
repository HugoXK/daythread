"""Connector SDK: manifests, mock providers, OAuth providers, and sync."""

# Calendar delta sync applies moves and cancellations atomically via _apply_calendar_delta.

from __future__ import annotations

import base64
import calendar
import codecs
import errno
import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from datetime import time as dtime
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import connector_adapter, connector_governor, controls, net, obs, otel, syncops, taint
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import EgressDenied, ProviderError, ValidationError

HTTP_OPENER: Optional[Callable[[urllib.request.Request], Any]] = None
HTTP_RETRIES = 3
HTTP_RETRY_BASE = 0.1

logger = obs.get_logger("daythread.connectors")


@dataclass(frozen=True)
class _GovernorLease:
    """The governed connector call a provider request belongs to (#88).

    The lease is bound by the two dispatch points (``call_action`` and ``sync``)
    and read by ``_http_json``, which is the only place every provider request
    passes through.  Carrying it in a ``ContextVar`` means a provider request
    spends one slot even inside a paginated sync, without threading a
    connector/action pair through forty call sites.
    """

    conn: sqlite3.Connection
    connector: str
    action: str
    lane: str


_GOVERNOR_LEASE: ContextVar[Optional[_GovernorLease]] = ContextVar(
    "daythread_connector_governor", default=None
)


@contextmanager
def _governed(
    conn: sqlite3.Connection, connector_id: str, action: str, lane: str
):
    """Bind the governor lease for one dispatch; unbound code stays ungoverned."""
    token = _GOVERNOR_LEASE.set(_GovernorLease(conn, connector_id, action, lane))
    try:
        yield
    finally:
        _GOVERNOR_LEASE.reset(token)


@dataclass(frozen=True)
class _OAuthContext:
    conn: sqlite3.Connection
    home: Optional[Any]


_OAUTH_CONTEXT: ContextVar[Optional[_OAuthContext]] = ContextVar(
    "daythread_connector_oauth", default=None
)


@contextmanager
def _oauth_context(conn: sqlite3.Connection, home: Optional[Any]):
    """Bind the home for DPoP proofs without threading it through every sync."""
    token = _OAUTH_CONTEXT.set(_OAuthContext(conn, home))
    try:
        yield
    finally:
        _OAUTH_CONTEXT.reset(token)


def _adapter_context(
    connector_id: str,
    moment: datetime,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]],
    *,
    conn: Optional[sqlite3.Connection] = None,
    home: Optional[Any] = None,
    max_items: int = 100,
) -> connector_adapter.ConnectorContext:
    """Build the host-injected context for one adapter call (#83 slice B).

    The adapter never sees a raw opener or token: ``ctx.http`` closes over
    ``_http_json`` so transport, retries, quota accounting and error mapping
    stay host-owned while the adapter owns the provider request shape.
    """
    def http(
        url: str,
        *,
        method: str = "GET",
        body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        want_headers: bool = False,
    ) -> Any:
        return _http_json(
            url,
            token,
            opener,
            method=method,
            body=body,
            extra_headers=extra_headers,
            want_headers=want_headers,
            home=home,
            conn=conn,
        )

    return connector_adapter.ConnectorContext(
        connector_id=connector_id,
        http=http,
        clock=lambda: moment,
        conn=conn,
        home=home,
        max_items=max_items,
    )


def _quote_param(value: Any, safe: str = "/") -> str:
    """Percent-encode one provider query/path value for the adapter seam.

    An adapter owns the provider request shape but never imports ``urllib``, so
    the encoding helper stays here and keeps ``quote``'s exact semantics: the
    URL an adapter builds is byte-identical to the one the legacy pass built.
    """
    return quote(str(value), safe=safe)


def _graph_url(value: Any) -> str:
    """A provider URL on ``https://graph.microsoft.com``, else ``provider_error``.

    Graph's ``@odata.nextLink`` and ``@odata.deltaLink`` are provider-controlled
    text, and ``_http_json`` attaches the connector bearer token to whatever URL
    it is given. A foreign host, an ``http://`` link, a link carrying userinfo or
    a port, and a value that is not a URL at all are refused instead of
    dereferenced — the rule ``_github_next_url`` already applies to GitHub's
    ``Link`` header.
    """
    text = value.strip() if isinstance(value, str) else ""
    try:
        parsed = urlparse(text)
    except ValueError:
        parsed = None
    if (
        not text
        or parsed is None
        or parsed.scheme != "https"
        or parsed.netloc != "graph.microsoft.com"
        or not parsed.path.startswith("/")
    ):
        raise ProviderError(
            "refusing a provider url that is not an https://graph.microsoft.com link"
        )
    return text


def _spend_governed_slot() -> Optional[Dict[str, Any]]:
    """Spend one slot of the bound lease, if any.

    Fail closed: an unreadable quota table raises ``EgressDenied`` from the
    governor, and that must reach the caller unchanged so a provider request is
    never sent on an unenforced budget.  ``_http_json`` calls this before its
    own ``try``, so it is not rewritten into a ``ProviderError``.
    """
    lease = _GOVERNOR_LEASE.get()
    if lease is None:
        return None
    decision = connector_governor.ConnectorGovernor(lease.conn).require(
        lease.connector, lease.action, lane=lease.lane
    )
    return decision.as_dict()


def _observe_provider_headers(headers: Any) -> None:
    """Persist a provider backoff without ever failing the provider call.

    A 429 that names a ``Retry-After`` is a quota fact the next process needs,
    so it is stored in ``connector_limits``.  Header bookkeeping is best effort:
    a broken header or an unreadable table must not replace the provider error
    the caller is about to see.
    """
    lease = _GOVERNOR_LEASE.get()
    if lease is None or headers is None:
        return
    try:
        pairs = dict(headers.items())
    except (AttributeError, TypeError, ValueError):
        return
    try:
        connector_governor.ConnectorGovernor(lease.conn).observe_headers(
            lease.connector, lease.action, pairs
        )
    except Exception as exc:  # noqa: BLE001 - never mask the provider failure
        logger.warning(
            "connector governor: could not record provider headers for %s/%s: %s",
            lease.connector,
            lease.action,
            exc,
        )
MAX_PAGES = 5


@dataclass
class ConnectorSpec:
    id: str
    name: str
    version: str
    auth: str
    scopes: List[str]
    actions: List[Dict[str, Any]]
    sync: Callable[..., List[Dict[str, Any]]]
    description: str = ""
    oauth_provider: str = ""
    action_handlers: Dict[str, Callable[..., Dict[str, Any]]] = field(default_factory=dict)
    # A state mirror (GitHub notifications) refreshes an item it has seen
    # before and drops the local row when the provider no longer lists it.
    # The default keeps feed-like connectors append-only.
    reconcile: bool = False
    # A local connector points at one file by default; a Maildir or a notes
    # directory points at a directory. ``connect`` validates the shape
    # before seeding the path.
    local_path: str = "file"


def _det_id(seed: str) -> str:
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:32]


def _at(day, hour: int, minute: int = 0) -> str:
    return datetime.combine(day, dtime(hour=hour, minute=minute), tzinfo=timezone.utc).isoformat()


def _sync_gcal(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    today = now.date()
    tomorrow = today + timedelta(days=1)
    return [
        {
            "kind": "calendar",
            "external_id": "mock-gcal-weekly-sync",
            "payload": {
                "title": "Weekly sync",
                "start": _at(today, 10, 0),
                "end": _at(today, 10, 30),
            },
        },
        {
            "kind": "calendar",
            "external_id": "mock-gcal-design-review",
            "payload": {
                "title": "Design review",
                "start": _at(tomorrow, 15, 0),
                "end": _at(tomorrow, 16, 0),
            },
        },
    ]


def _sync_gmail(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    return [
        {
            "kind": "message",
            "external_id": "mock-gmail-deck-feedback",
            "payload": {
                "sender": "maya@example.com",
                "subject": "Deck feedback",
                "snippet": "Looks good. One change before Friday.",
                "body": "Looks good. One change before Friday: tighten the opening slide.",
                "ts": now.isoformat(),
            },
        },
        {
            "kind": "message",
            "external_id": "mock-gmail-investor",
            "payload": {
                "sender": "investor@example.com",
                "subject": "Follow-up",
                "snippet": "Can we move the call?",
                "body": "Can we move Thursday's call to the afternoon?",
                "ts": now.isoformat(),
            },
        },
    ]


class _CalendarDelta(list):
    """Incremental changes, never a complete snapshot of the calendar."""

    capped = False


def _calendar_change(event, google):
    if not isinstance(event, dict) or not isinstance(event.get("id"), str) or not event["id"].strip():
        raise ProviderError("Calendar change has no event id")
    if not google and "@removed" in event and not isinstance(event["@removed"], dict):
        raise ProviderError("Malformed calendar removal marker")
    removed = (event.get("status") == "cancelled" if google else
               "@removed" in event or event.get("isCancelled") is True)
    if removed:
        return {"external_id": event["id"], "removed": True}
    start = event.get("start") or {}
    end = event.get("end") or {}
    if not isinstance(start, dict) or not isinstance(end, dict):
        raise ProviderError("Malformed calendar event time")
    when = start.get("dateTime") or start.get("date")
    if not isinstance(when, str) or not when.strip():
        raise ProviderError("Calendar event has no start time")
    return {
        "kind": "calendar",
        "external_id": event["id"],
        "payload": {
            "title": event.get("summary" if google else "subject") or "(untitled)",
            "start": when,
            "end": end.get("dateTime") or end.get("date"),
        },
    }


def _calendar_pages(now, token, opener, state, limit, *, google):
    if limit < 1:
        raise ValidationError("connector.max_items must be positive for calendar sync")
    state = state if state is not None else {}
    key = "sync_token" if google else "calendar_delta"
    cursor = state.get(key)
    size = min(25, limit)
    start = now - timedelta(days=1)
    if google:
        endpoint = "https://www.googleapis.com/calendar/v3/calendars/primary/events"
        base = endpoint + "?singleEvents=true&showDeleted=true&maxResults={}".format(size)
        if cursor:
            base += "&syncToken=" + quote(cursor, safe="")
        else:
            base += "&timeMin=" + quote(start.isoformat(), safe="")
        headers = {}
    else:
        endpoint = "https://graph.microsoft.com/v1.0/me/calendarView/delta"
        end = now + timedelta(days=7)
        base = cursor or endpoint + "?startDateTime={}&endDateTime={}".format(
            quote(start.strftime("%Y-%m-%dT%H:%M:%SZ")), quote(end.strftime("%Y-%m-%dT%H:%M:%SZ"))
        )
        headers = {"Prefer": 'outlook.timezone="UTC", odata.maxpagesize={}'.format(size)}
    url = state.get("calendar_page") or base
    changes = _CalendarDelta()
    # Keep the exact initial parameters on every page, even across midnight.
    for _ in range(MAX_PAGES):
        if not url.startswith(endpoint + "?"):
            raise ProviderError("Unexpected calendar continuation URL")
        try:
            data = _http_json(url, token, opener, extra_headers=headers)
        except ProviderError as exc:
            if (cursor or state.get("calendar_page")) and getattr(exc, "provider_status", None) == 410:
                for name in (key, "calendar_page"):
                    state.pop(name, None)
                return _calendar_pages(now, token, opener, state, limit, google=google)
            raise
        if not isinstance(data, dict):
            raise ProviderError("Malformed calendar page")
        events = data.get("items", []) if google else data.get("value")
        if not isinstance(events, list):
            raise ProviderError("Malformed calendar page")
        # Never advance past a partial page. A reduced limit can be smaller
        # than a page requested by a previously saved continuation.
        if len(events) > limit:
            raise ValidationError("Calendar page exceeds connector.max_items. Raise the limit to {}.".format(len(events)))
        if len(changes) + len(events) > limit:
            break
        changes.extend(_calendar_change(event, google) for event in events)
        page = data.get("nextPageToken" if google else "@odata.nextLink")
        if not page:
            watermark = data.get("nextSyncToken" if google else "@odata.deltaLink")
            if watermark:
                if not google and not watermark.startswith(endpoint + "?"):
                    raise ProviderError("Unexpected calendar delta URL")
                state[key] = watermark
            state.pop("calendar_page", None)
            return changes
        if google:
            url = url.split("&pageToken=", 1)[0] + "&pageToken=" + quote(page, safe="")
        else:
            url = page
            if not url.startswith(endpoint + "?"):
                raise ProviderError("Unexpected calendar continuation URL")
        if len(changes) >= limit:
            break
    changes.capped = True
    state["calendar_page"] = url
    return changes


def _sync_google_calendar(
    now: datetime,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
    *, limit: int = 100,
) -> List[Dict[str, Any]]:
    return _calendar_pages(now, token, opener, state, limit, google=True)


def _sync_google_gmail(
    now: datetime,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    base = "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10&q=is%3Aunread"
    messages = []
    page_token = None
    for _ in range(MAX_PAGES):
        url = base
        if page_token:
            url += "&pageToken={}".format(quote(page_token))
        listing = _http_json(url, token, opener)
        messages.extend(listing.get("messages", []))
        page_token = listing.get("nextPageToken")
        if not page_token:
            break
    items = []
    for message in messages[:10]:
        message_id = str(message.get("id", ""))
        if not message_id:
            continue
        detail = _http_json(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/{}"
            "?format=metadata&metadataHeaders=From&metadataHeaders=Subject".format(
                quote(message_id)
            ),
            token,
            opener,
        )
        headers = {
            header.get("name", "").lower(): header.get("value", "")
            for header in (detail.get("payload") or {}).get("headers", [])
        }
        timestamp = now.isoformat()
        internal = detail.get("internalDate")
        if internal:
            try:
                timestamp = datetime.fromtimestamp(
                    int(internal) / 1000.0, tz=timezone.utc
                ).isoformat()
            except (TypeError, ValueError, OSError):
                pass
        items.append(
            {
                "kind": "message",
                "external_id": message_id,
                "payload": {
                    "sender": headers.get("from", ""),
                    "subject": headers.get("subject", ""),
                    "snippet": detail.get("snippet", ""),
                    "body": detail.get("snippet", ""),
                    "ts": timestamp,
                },
            }
        )
    return items


TOKEN_QUERY_RE = re.compile(
    r"([?&](?:page_token|sync_token|access_token|refresh_token|code)=)[^&\s]+"
)
TOKEN_VALUE_RE = re.compile(
    r"[?&](?:page_token|sync_token|access_token|refresh_token|code)=([^&\s]+)"
)


def _redact_tokens(message: str, url: str = "") -> str:
    """Remove provider tokens from error text before it reaches logs or users.

    Providers echo the token they rejected back in the error body ("invalid
    page_token: <value>"), where it is not a query parameter any more. The
    request URL is the only place that still knows the value, so any literal
    occurrence of a token sent in ``url`` is scrubbed from the message too.
    """
    redacted = TOKEN_QUERY_RE.sub(r"\1<redacted>", message)
    for value in TOKEN_VALUE_RE.findall(url or ""):
        if value:
            redacted = redacted.replace(value, "<redacted>")
    return redacted


def _provider_error_detail(exc: urllib.error.HTTPError, url: str) -> str:
    """Summarise a provider error body as ``: <msg> (code <n>)``, redacted.

    Feishu answers a bad cursor with ``{"code": ..., "msg": "invalid
    page_token"}``; the plain status code threw that away, so the caller could
    not tell an expired page token from any other 400.
    """
    try:
        raw = exc.read()
    except Exception:  # noqa: BLE001 - an unreadable body is just no detail
        raw = b""
    if isinstance(raw, bytes):
        body = raw.decode("utf-8", "replace")
    else:
        body = str(raw or "")
    code = None
    message = ""
    if body.strip():
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = parsed.get("code")
            message = str(parsed.get("msg") or parsed.get("message") or "")
        if not message:
            message = body.strip()
    message = _redact_tokens(message.strip(), url)[:200]
    if not message and code in (None, ""):
        return ""
    if message and code not in (None, ""):
        return ": {} (code {})".format(message, code)
    if message:
        return ": {}".format(message)
    return " (code {})".format(code)


def _http_json(
    url: str,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    extra_headers: Optional[Dict[str, str]] = None,
    want_headers: bool = False,
    home: Optional[Any] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> Any:
    """Parse a provider JSON body, object or array.

    GitHub list endpoints answer with an array, so the result is deliberately
    unannotated beyond ``Any``: a caller that needs a mapping checks for one
    (``_json_list``) instead of inheriting a cast that is only true for the
    object-shaped endpoints.
    """
    if not token or not token.get("access_token"):
        raise ValidationError("missing access token")
    dpop = token.get("binding_kind") == "dpop"
    if dpop and (home is None or conn is None):
        context = _OAUTH_CONTEXT.get()
        if context is not None:
            home = home or context.home
            conn = conn or context.conn
    if dpop and home is None:
        raise ValidationError("home is required to use a DPoP-bound access token")
    headers = {
        "Accept": "application/json",
        "User-Agent": "daythread",
    }
    if not dpop:
        headers["Authorization"] = "Bearer {}".format(token["access_token"])
    headers.update(extra_headers or {})
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    last_error = None
    for attempt in range(HTTP_RETRIES):
        request_headers = dict(headers)
        if dpop:
            from . import oauth

            request_headers["Authorization"] = "DPoP {}".format(token["access_token"])
            request_headers["DPoP"] = oauth.dpop_proof(
                conn, home, method=method, url=url,
                access_token=token["access_token"],
            )
        request = urllib.request.Request(
            url, data=data, headers=request_headers, method=method
        )
        # One slot per provider request, including a retry: the request that
        # hits the provider is what a provider rate limit counts.  Raises
        # ``EgressDenied`` from outside the ``try`` so a refusal keeps its type.
        _spend_governed_slot()
        try:
            if opener is not None:
                raw = opener(request)
            elif HTTP_OPENER is not None:
                raw = HTTP_OPENER(request)
            else:
                raw = net.fetch(request, timeout=30)
            response_headers: Dict[str, str] = {}
            if hasattr(raw, "headers"):
                try:
                    response_headers = {
                        str(key).lower(): str(value)
                        for key, value in raw.headers.items()
                    }
                except (AttributeError, TypeError):
                    response_headers = {}
            if hasattr(raw, "read"):
                raw = raw.read()
            text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
            payload: Any = {} if not text.strip() else json.loads(text)
            return (payload, response_headers) if want_headers else payload
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code == 429:
                _observe_provider_headers(getattr(exc, "headers", None))
            if exc.code in (429, 500, 502, 503, 504) and attempt < HTTP_RETRIES - 1:
                retry_after = 0
                try:
                    retry_after = float(exc.headers.get("Retry-After", "0") or 0)
                except (AttributeError, TypeError, ValueError):
                    retry_after = 0
                delay = min(max(retry_after, HTTP_RETRY_BASE * (2 ** attempt)), 2.0)
                time.sleep(delay)
                continue
            error = ProviderError(
                "connector HTTP {}{}".format(
                    exc.code, _provider_error_detail(exc, url)
                )
            )
            error.provider_status = exc.code
            raise error
        except Exception as exc:  # noqa: BLE001 - normalized provider error
            raise ProviderError(
                "connector request failed: {}".format(_redact_tokens(str(exc), url))
            )
    raise ProviderError(
        "connector request failed: {}".format(_redact_tokens(str(last_error), url))
    )



def _sync_microsoft_calendar(
    now: datetime,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
    *, limit: int = 100,
) -> List[Dict[str, Any]]:
    return _calendar_pages(now, token, opener, state, limit, google=False)


def _sync_microsoft_mail(
    now: datetime,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    state = state if state is not None else {}
    initial = (
        "https://graph.microsoft.com/v1.0/me/messages/delta?$top=10"
        "&$select=id,from,subject,bodyPreview,receivedDateTime"
    )
    items = []
    stored = state.get("mail_delta")
    next_url = initial if stored is None else _graph_url(stored)
    try:
        for _ in range(MAX_PAGES):
            data = _http_json(next_url, token, opener)
            for message in data.get("value", []):
                if message.get("@removed"):
                    continue
                sender = (
                    ((message.get("from") or {}).get("emailAddress") or {}).get("address", "")
                )
                items.append(
                    {
                        "kind": "message",
                        "external_id": str(message.get("id", "")),
                        "payload": {
                            "sender": sender,
                            "subject": message.get("subject", ""),
                            "snippet": message.get("bodyPreview", ""),
                            "body": message.get("bodyPreview", ""),
                            "ts": message.get("receivedDateTime") or now.isoformat(),
                        },
                    }
                )
            delta = data.get("@odata.deltaLink")
            if delta is not None:
                state["mail_delta"] = _graph_url(delta)
            following = data.get("@odata.nextLink")
            if following is None:
                break
            next_url = _graph_url(following)
    except ProviderError as exc:
        if state.get("mail_delta") and (
            "410" in str(exc) or "resync" in str(exc).lower()
        ):
            state.pop("mail_delta", None)
            return _sync_microsoft_mail(now, token, opener, state)
        raise
    return items


def _raw_email(args: Dict[str, Any]) -> str:
    to = str(args.get("to", "")).strip()
    if not to:
        raise ValidationError("to is required")
    message = EmailMessage()
    message["To"] = to
    message["Subject"] = str(args.get("subject", ""))
    message.set_content(str(args.get("body", "")))
    return base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")



def _iso_from_feishu(value):
    if value is None:
        return None
    try:
        number = float(value)
        if number > 1e12:
            number = number / 1000.0
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return str(value)


def _unix_from_value(value) -> str:
    if value is None:
        return str(int(datetime.now(timezone.utc).timestamp()))
    try:
        return str(int(float(value)))
    except (TypeError, ValueError):
        pass
    try:
        return str(int(datetime.fromisoformat(str(value)).timestamp()))
    except ValueError:
        return str(int(datetime.now(timezone.utc).timestamp()))


def _feishu_primary_calendar(
    base: str,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> str:
    primary = _http_json(
        "{}/open-apis/calendar/v4/calendars/primary".format(base), token, opener
    )
    data = primary.get("data") or {}
    calendar = data.get("calendar") or data
    return str(calendar.get("calendar_id") or data.get("calendar_id") or "primary")


def _feishu_calendar_item(event: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "kind": "calendar",
        "external_id": str(event.get("event_id", "")),
        "payload": {
            "title": event.get("summary") or "(untitled)",
            "start": _iso_from_feishu(event.get("start_time")),
            "end": _iso_from_feishu(event.get("end_time")),
        },
    }


def _feishu_cursor_expired(exc: ProviderError) -> bool:
    """True when the provider says the stored cursor can no longer be used.

    Calendar changelog cursors expire with ``410``/``resync``. Task listings
    have no server-side cursor, but a ``page_token`` minted mid-listing expires
    too: Feishu answers ``400`` with ``msg: invalid page_token``. Both mean
    "throw the cursor away and start over", so both are reported as expired.
    """
    message = str(exc).lower()
    if "invalid page_token" in message and getattr(exc, "provider_status", None) == 400:
        return True
    return (
        "410" in message
        or "resync" in message
        or "invalid sync" in message
        or "expired sync" in message
    )


def _feishu_calendar_changelog(
    base: str,
    calendar_id: str,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]],
    sync_token: str,
    state: Dict[str, str],
) -> List[Dict[str, Any]]:
    items = []
    page_token = ""
    token_value = str(sync_token or "")
    for _ in range(MAX_PAGES):
        url = (
            "{}/open-apis/calendar/v4/calendars/{}/events/changelog"
            "?page_size=50".format(base, quote(str(calendar_id), safe=""))
        )
        if token_value:
            url += "&sync_token={}".format(quote(token_value))
        if page_token:
            url += "&page_token={}".format(quote(page_token))
        payload = _http_json(url, token, opener)
        data = payload.get("data") or {}
        for record in data.get("items") or []:
            if not isinstance(record, dict):
                continue
            if str(record.get("status", "")).lower() == "deleted":
                continue
            event = record.get("event") if isinstance(record.get("event"), dict) else record
            items.append(_feishu_calendar_item(event))
        token_value = str(data.get("sync_token") or token_value)
        if token_value:
            state["calendar_sync_token"] = token_value
        if not data.get("has_more"):
            break
        page_token = str(data.get("page_token") or "")
        if not page_token:
            break
    return items


def _feishu_calendar_full(
    base: str,
    calendar_id: str,
    now: datetime,
    token: Optional[Dict[str, Any]],
    opener: Optional[Callable[[urllib.request.Request], Any]],
    state: Dict[str, str],
) -> List[Dict[str, Any]]:
    start = int((now - timedelta(days=1)).timestamp())
    end = int((now + timedelta(days=7)).timestamp())
    events = []
    page_token = ""
    for _ in range(MAX_PAGES):
        url = (
            "{}/open-apis/calendar/v4/calendars/{}/events"
            "?start_time={}&end_time={}&page_size=50".format(
                base, quote(str(calendar_id), safe=""), start, end
            )
        )
        if page_token:
            url += "&page_token={}".format(quote(page_token))
        payload = _http_json(url, token, opener)
        data = payload.get("data") or {}
        events.extend(data.get("items") or [])
        if not data.get("has_more"):
            break
        page_token = str(data.get("page_token") or "")
        if not page_token:
            break
    result = []
    seen_events = set()
    for event in events:
        item = _feishu_calendar_item(event)
        if item["external_id"] in seen_events:
            continue
        seen_events.add(item["external_id"])
        result.append(item)
    if not state.get("calendar_sync_token"):
        try:
            incremental = _feishu_calendar_changelog(
                base, calendar_id, token, opener, "", state
            )
        except ProviderError:
            incremental = []
        seen = {item["external_id"] for item in result}
        for item in incremental:
            if item["external_id"] not in seen:
                result.append(item)
    return result


def _feishu_calendar_sync(base: str):
    def sync(now, token, opener=None, state=None):
        state = state if state is not None else {}
        calendar_id = _feishu_primary_calendar(base, token, opener)
        sync_token = state.get("calendar_sync_token")
        if sync_token:
            try:
                return _feishu_calendar_changelog(
                    base, calendar_id, token, opener, sync_token, state
                )
            except ProviderError as exc:
                if not _feishu_cursor_expired(exc):
                    raise
                state.pop("calendar_sync_token", None)
        return _feishu_calendar_full(base, calendar_id, now, token, opener, state)

    return sync


TASK_CURSOR_KEY = "task_sync_token"
TASK_CURSOR_MAX = 128
TASK_CURSOR_SEP = "|"
TASK_PAGE_KEY = "task_sync_page"
TASK_PAGE_MAX = 1024
TASK_FLOOR_KEY = "task_sync_floor"
TASK_FLOOR_MAX = 128


def _feishu_task_page(state: Dict[str, str]) -> str:
    """Read the page token the next task listing resumes from ("" = page one)."""
    value = state.get(TASK_PAGE_KEY)
    return value if isinstance(value, str) else ""


def _store_task_page(state: Dict[str, str], token: str) -> None:
    """Persist (or clear) the page token the next listing resumes from.

    Without it the pages past the page cap are never requested again: every sync
    restarts at page one and filters what it already stored, so a feed longer
    than ``MAX_PAGES * page_size`` leaves its tail permanently unread while the
    CLI promises "the rest is listed on the next sync". With it, the next sync
    continues exactly where the cap stopped, and a cut inside a page resumes
    from that page's first row so nothing above the cut is skipped.
    """
    if not token:
        state.pop(TASK_PAGE_KEY, None)
        return
    if not isinstance(token, str):
        raise ValidationError("task_sync_page must be a string")
    if len(token) > TASK_PAGE_MAX:
        raise ValidationError(
            "task_sync_page is longer than {} characters".format(TASK_PAGE_MAX)
        )
    state[TASK_PAGE_KEY] = token


def _feishu_task_floor(state: Dict[str, str]):
    """Read the drain floor as ``(milliseconds, guid)``.

    Pages are read newest-first, so a listing is drained from its newest end:
    the floor is the oldest task already stored by the current drain, and the
    next pass keeps only rows strictly older than it. A ``None`` floor means the
    drain is finished and the watermark is the boundary. A value without the
    guid half reads as ``(milliseconds, "")``, which only makes the walk longer,
    never shorter.
    """
    value = state.get(TASK_FLOOR_KEY)
    if not isinstance(value, str):
        return None
    text, _, guid = value.partition(TASK_CURSOR_SEP)
    parsed = _feishu_timestamp(text)
    if parsed is None:
        return None
    return parsed[0], guid


def _store_task_floor(state: Dict[str, str], stamp) -> None:
    """Persist (or clear) the floor of the current newest-first drain."""
    if stamp is None:
        state.pop(TASK_FLOOR_KEY, None)
        return
    millis, text, guid = stamp
    if not isinstance(text, str) or not text:
        raise ValidationError("task_sync_floor must be a non-empty string")
    value = "{}{}{}".format(text, TASK_CURSOR_SEP, guid) if guid else text
    if len(value) > TASK_FLOOR_MAX:
        raise ValidationError(
            "task_sync_floor is longer than {} characters".format(TASK_FLOOR_MAX)
        )
    state[TASK_FLOOR_KEY] = value


def _feishu_timestamp(value):
    """Parse an epoch-second, epoch-millisecond or ISO-8601 value.

    Returns ``(epoch_milliseconds, text)`` or ``None`` when the value cannot be
    read as a time. Milliseconds are kept on purpose: two tasks updated inside
    the same second must stay distinguishable, or a truncation cut inside that
    second loses one of them permanently. The text is what goes into the
    cursor, so the stored value stays exactly what the provider sent.
    """
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        number = float(text)
    except (TypeError, ValueError):
        number = None
    if number is not None:
        try:
            if number > 1e11:  # already epoch milliseconds
                return int(number), text
            return int(round(number * 1000.0)), text  # epoch seconds
        except (OverflowError, OSError, ValueError):
            return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return int(round(parsed.timestamp() * 1000.0)), text
    except (OverflowError, OSError, ValueError):
        return None


def _feishu_task_cursor(state: Dict[str, str]):
    """Read the persisted task watermark as ``(milliseconds, guid)``.

    The stored value is ``<provider timestamp text>|<guid>``: a timestamp alone
    is not a total order, because two tasks can share it, so the guid breaks the
    tie and a cut inside a same-stamp group can resume instead of re-reading the
    same first page forever. A value without the guid part (state written before
    the tiebreak existed) reads as ``(milliseconds, "")``, which can only make
    the next listing re-emit tasks, never skip one. Anything but a string means
    the watermark is absent.
    """
    value = state.get(TASK_CURSOR_KEY)
    if not isinstance(value, str):
        return None
    text, _, guid = value.partition(TASK_CURSOR_SEP)
    parsed = _feishu_timestamp(text)
    if parsed is None:
        return None
    return parsed[0], guid


def _store_task_cursor(state: Dict[str, str], text: str, guid: str = "") -> None:
    if not isinstance(text, str) or not text:
        raise ValidationError("task_sync_token must be a non-empty string")
    value = "{}{}{}".format(text, TASK_CURSOR_SEP, guid) if guid else text
    if len(value) > TASK_CURSOR_MAX:
        raise ValidationError(
            "task_sync_token is longer than {} characters".format(TASK_CURSOR_MAX)
        )
    state[TASK_CURSOR_KEY] = value


def _feishu_task_list(
    base: str, token, opener, start_token: str = ""
) -> Tuple[List[Dict[str, Any]], bool, bool, str, List[str]]:
    """Page the task list, stopping quietly on a malformed page.

    Returns ``(tasks, complete, capped, next_token, page_order)``. ``page_order``
    lists the token each requested page was fetched with, in request order, so a
    caller can tell which page comes first instead of trusting the token string.
    ``complete`` is True only
    when the provider said there was no next page. ``capped`` is True when the
    page cap stopped the listing with more pages still advertised; that is a
    clean prefix of the feed, not a broken response. Both are False when a page
    was malformed or announced a next page without a token: the caller must not
    move the watermark then, because pages it never read sit below that
    watermark and would never be listed again.

    ``start_token`` resumes a listing where the previous sync's page cap left
    it, so pages past the cap stay reachable instead of being re-read from page
    one forever. ``next_token`` is the token of the page after the last one read
    (empty once the last page was reached or the listing broke), which the
    caller persists to resume there. Every task carries ``_feishu_task_page``,
    the token its page was fetched with, so a cut inside a page resumes from
    that page instead of stepping over the rows it did not store.
    """
    tasks: List[Dict[str, Any]] = []
    page_token = start_token if isinstance(start_token, str) else ""
    complete = False
    capped = False
    next_token = ""
    page_order: List[str] = []
    for _ in range(MAX_PAGES):
        url = "{}/open-apis/task/v2/tasks?page_size=100".format(base)
        if page_token:
            url += "&page_token={}".format(quote(page_token))
        page_start = page_token
        page_order.append(page_start)
        payload = _http_json(url, token, opener)
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            break
        items = data.get("items")
        if items is None:
            items = []
        if not isinstance(items, list):
            break
        for raw in items:
            if isinstance(raw, dict):
                entry = dict(raw)
                entry["_feishu_task_page"] = page_start
                tasks.append(entry)
            else:
                tasks.append(raw)
        if not data.get("has_more"):
            complete = True
            next_token = ""
            break
        following = data.get("page_token")
        if not isinstance(following, str) or not following:
            next_token = ""
            break
        page_token = following
        next_token = following
    else:
        # The loop ran out of pages without the provider saying "no more": a
        # page-boundary stop, not a broken page, and the last token we saw is
        # where the next sync must continue.
        capped = True
    return tasks, complete, capped, next_token, page_order


def _feishu_task_items(
    tasks: List[Any], floor=None
) -> List[Dict[str, Any]]:
    """Turn the provider's newest-first window into connector items.

    The order is the provider's, never a re-sort: a task list can hand out
    hundreds of tasks that share one ``updated_at``, and ``(milliseconds, guid)``
    is then unrelated to the order the pages arrive in. Sorting re-ordered the
    rows, so a cut made on the sorted list landed on a page that held none of the
    rows it left behind, and the drain skipped them for good.

    One boundary selects rows:

    * ``floor`` (a drain in progress): the last row stored by the previous pass,
      as ``(milliseconds, guid)``. Its row is found by guid and everything after
      it in provider order is the drain's work, so a tie group is never cut by
      guid. When the row is not in this window — the drain resumed on a later
      page, or the task is gone — every row is a candidate: re-emitting a stored
      row costs one ignored insert, skipping one loses it for good.

    The steady-state watermark (no floor) is applied by the caller, against the
    rows the connector already stores: see :func:`_drop_stored_task_rows`.
    A guid-only filter here would drop a task created in the watermark's second
    whose guid sorts below the stored row, and the provider does not order a
    same-second group by guid.

    Rows with no readable timestamp cannot be compared, so they are never
    skipped and are returned last.
    """
    stamped: List[Dict[str, Any]] = []
    unstamped: List[Dict[str, Any]] = []
    seen = set()
    for task in tasks:
        if not isinstance(task, dict):
            continue
        external_id = str(task.get("guid") or "")
        if not external_id or external_id in seen:
            continue
        seen.add(external_id)
        stamp = (
            _feishu_timestamp(task.get("updated_at"))
            or _feishu_timestamp(task.get("completed_at"))
            or _feishu_timestamp(task.get("created_at"))
        )
        if stamp is not None:
            stamp = (stamp[0], stamp[1], external_id)
        due = task.get("due") or {}
        due_ts = due.get("timestamp") if isinstance(due, dict) else None
        status = str(task.get("status", "")).lower()
        if status not in ("todo", "done"):
            status = "done" if task.get("completed_at") else "todo"
        payload = {
            "title": task.get("summary") or "(untitled)",
            "status": "done" if status == "done" else "open",
            "due": _iso_from_feishu(due_ts),
        }
        if stamp is not None:
            # The provider timestamp the watermark is taken from belongs to
            # the row: retention pins the rows inside the watermark's own
            # stamp by reading it back (`task_rows_pinned_by_retention`), and
            # the stored payload is the only place it survives the listing.
            payload["provider_ts"] = stamp[1]
        item = {
            "kind": "task",
            "external_id": external_id,
            "payload": payload,
        }
        if stamp is not None:
            item["_feishu_task_ts"] = stamp
        page = task.get("_feishu_task_page")
        if isinstance(page, str):
            item["_feishu_task_page"] = page
        (stamped if stamp is not None else unstamped).append(item)
    ordered = stamped + unstamped
    if floor is None:
        return ordered
    target = floor[-1]
    for index, item in enumerate(ordered):
        if item["external_id"] == target:
            return ordered[index + 1 :]
    # The row the drain stopped on is not in this window: the drain resumed on a
    # later page, or the task was deleted. Everything here then sits after it.
    return ordered


class _TaskListing(list):
    """Sync result that also carries where the newest-first walk stands."""

    def __init__(
        self,
        items: List[Dict[str, Any]],
        complete: bool,
        capped: bool = False,
        next_token: str = "",
        page_order: Optional[List[str]] = None,
    ) -> None:
        super(_TaskListing, self).__init__(items)
        self.complete = complete
        self.capped = capped
        self.next_token = next_token
        self.page_order = list(page_order or [])


def _task_resume_page(listing: "_TaskListing", limit: int) -> str:
    """The page token the next sync should continue from.

    ``listing`` is already the candidate window in provider order, so the rows
    below the cut are exactly ``listing[limit:]``; they are the drain's work and
    the next pass must start on the earliest page that holds one. The page comes
    from ``_feishu_task_page`` on the row, matched against the tokens the listing
    was fetched with, so a pending row on an earlier page is not skipped by
    resuming from a later one.

    * Nothing is pending inside the window and the page cap stopped the listing:
      resume at ``next_token`` so the pages past the cap are actually requested.
    * Nothing is pending and the listing reached its last page: return ``None``
      so the caller clears the page and the floor; the next sync is a fresh pass.
    * A listing that broke on a malformed page keeps the page it started from,
      so the next sync retries that page rather than jumping past it.
    """
    pending = list(listing[limit:])
    if pending:
        pages = set()
        for item in pending:
            token = item.get("_feishu_task_page")
            if isinstance(token, str):
                pages.add(token)
        for token in getattr(listing, "page_order", ()) or ():
            if token in pages:
                return token
        token = pending[0].get("_feishu_task_page")
        return token if isinstance(token, str) else ""
    if listing.capped:
        token = listing.next_token
        return token if isinstance(token, str) else ""
    if listing.complete:
        # Nothing pending and the listing reached its last page: the caller
        # clears the page and the floor (``None`` means "no drain").
        return None
    return getattr(listing, "resume_from", "") or ""


def _feishu_task_sync(base: str):
    def sync(now, token, opener=None, state=None):
        state = state if state is not None else {}
        floor = _feishu_task_floor(state)
        start = _feishu_task_page(state)
        try:
            tasks, complete, capped, next_token, page_order = _feishu_task_list(
                base, token, opener, start
            )
        except ProviderError as exc:
            if not _feishu_cursor_expired(exc):
                raise
            # The page token expired mid-listing: drop the watermark, the floor
            # and the resume page, and list once more from page 1. Dedupe by guid
            # turns the two halves into one union without repeating a task. The
            # recomputed watermark can move backwards, which only re-lists work;
            # it can never move forward past a task that was not stored.
            state.pop(TASK_CURSOR_KEY, None)
            state.pop(TASK_PAGE_KEY, None)
            state.pop(TASK_FLOOR_KEY, None)
            floor = None
            start = ""
            tasks, complete, capped, next_token, page_order = _feishu_task_list(
                base, token, opener, start
            )
        listing = _TaskListing(
            _feishu_task_items(tasks, floor),
            complete,
            capped,
            next_token,
            page_order,
        )
        listing.resume_from = start
        return listing

    return sync


def _feishu_calendar_create(base: str):
    def action(conn, home, token, args, opener=None):
        title = str(args.get("title", "")).strip()
        start = args.get("start")
        if not title or not start:
            raise ValidationError("title and start are required")
        calendar_id = str(args.get("calendar_id", "primary"))
        body = {
            "summary": title,
            "start_time": {
                "timestamp": _unix_from_value(start),
                "timezone": str(args.get("timezone", "UTC")),
            },
            "end_time": {
                "timestamp": _unix_from_value(args.get("end", start)),
                "timezone": str(args.get("timezone", "UTC")),
            },
        }
        return _http_json(
            "{}/open-apis/calendar/v4/calendars/{}/events".format(
                base, quote(calendar_id, safe="")
            ),
            token,
            opener,
            method="POST",
            body=body,
        )

    return action


def _feishu_task_create(base: str):
    def action(conn, home, token, args, opener=None):
        title = str(args.get("title", "")).strip()
        if not title:
            raise ValidationError("title is required")
        body = {"summary": title}
        if args.get("due"):
            body["due"] = {
                "timestamp": _unix_from_value(args["due"]),
                "is_all_day": bool(args.get("all_day", False)),
            }
        return _http_json(
            "{}/open-apis/task/v2/tasks".format(base),
            token,
            opener,
            method="POST",
            body=body,
        )

    return action


def _action_mock_write_note(conn, home, token, args, opener=None):
    path = Path(home) / "notes" / "mock-action.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(args.get("content", "mock action")), encoding="utf-8")
    return {"path": str(path)}


def _action_mock_list_events(conn, home, token, args, opener=None):
    """Answer ``list_events`` from the mirror the last sync stored."""
    return _local_action_via_adapter(
        "mock.gcal", "list_events", conn, home, token, args, opener
    )


def _action_mock_list_messages(conn, home, token, args, opener=None):
    """Answer ``list_messages`` from the mirror the last sync stored."""
    return _local_action_via_adapter(
        "mock.gmail", "list_messages", conn, home, token, args, opener
    )


def _action_google_calendar_create(conn, home, token, args, opener=None):
    title = str(args.get("title", "")).strip()
    start = str(args.get("start", "")).strip()
    if not title or not start:
        raise ValidationError("title and start are required")
    body = {
        "summary": title,
        "start": {"dateTime": start},
        "end": {"dateTime": str(args.get("end", start))},
    }
    return _http_json(
        "https://www.googleapis.com/calendar/v3/calendars/primary/events",
        token,
        opener,
        method="POST",
        body=body,
    )


def _action_google_calendar_move(conn, home, token, args, opener=None):
    event_id = str(args.get("event_id", "")).strip()
    start = str(args.get("start", "")).strip()
    if not event_id or not start:
        raise ValidationError("event_id and start are required")
    body = {
        "start": {"dateTime": start},
        "end": {"dateTime": str(args.get("end", start))},
    }
    return _http_json(
        "https://www.googleapis.com/calendar/v3/calendars/primary/events/{}".format(
            quote(event_id, safe="")
        ),
        token,
        opener,
        method="PATCH",
        body=body,
    )


def _action_google_calendar_delete(conn, home, token, args, opener=None):
    event_id = str(args.get("event_id", "")).strip()
    if not event_id:
        raise ValidationError("event_id is required")
    return _http_json(
        "https://www.googleapis.com/calendar/v3/calendars/primary/events/{}".format(
            quote(event_id, safe="")
        ),
        token,
        opener,
        method="DELETE",
    )


def _action_google_calendar_list_events(conn, home, token, args, opener=None):
    """Return the events the last sync stored; this action is local."""
    items = list_items(conn, "google.calendar", kind="calendar")
    return {"items": items, "count": len(items)}


def _action_google_gmail_draft(conn, home, token, args, opener=None):
    raw = _raw_email(args)
    return _http_json(
        "https://gmail.googleapis.com/gmail/v1/users/me/drafts",
        token,
        opener,
        method="POST",
        body={"message": {"raw": raw}},
    )


def _action_google_gmail_send(conn, home, token, args, opener=None):
    raw = _raw_email(args)
    return _http_json(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        token,
        opener,
        method="POST",
        body={"raw": raw},
    )


def _action_google_gmail_list_messages(conn, home, token, args, opener=None):
    """Return the messages the last sync stored; this action is local."""
    items = list_items(conn, "google.gmail", kind="message")
    return {"items": items, "count": len(items)}


def _action_microsoft_calendar_create(conn, home, token, args, opener=None):
    title = str(args.get("title", "")).strip()
    start = str(args.get("start", "")).strip()
    if not title or not start:
        raise ValidationError("title and start are required")
    body = {
        "subject": title,
        "start": {"dateTime": start, "timeZone": "UTC"},
        "end": {"dateTime": str(args.get("end", start)), "timeZone": "UTC"},
    }
    return _http_json(
        "https://graph.microsoft.com/v1.0/me/events",
        token,
        opener,
        method="POST",
        body=body,
    )


def _action_microsoft_calendar_move(conn, home, token, args, opener=None):
    event_id = str(args.get("event_id", "")).strip()
    start = str(args.get("start", "")).strip()
    if not event_id or not start:
        raise ValidationError("event_id and start are required")
    body = {
        "start": {"dateTime": start, "timeZone": "UTC"},
        "end": {"dateTime": str(args.get("end", start)), "timeZone": "UTC"},
    }
    return _http_json(
        "https://graph.microsoft.com/v1.0/me/events/{}".format(
            quote(event_id, safe="")
        ),
        token,
        opener,
        method="PATCH",
        body=body,
    )


def _action_microsoft_calendar_list_events(conn, home, token, args, opener=None):
    """Return the events the last sync stored; this action is local."""
    items = list_items(conn, "microsoft.calendar", kind="calendar")
    return {"items": items, "count": len(items)}


def _action_microsoft_mail_list_messages(conn, home, token, args, opener=None):
    """Return the messages the last sync stored; this action is local."""
    items = list_items(conn, "microsoft.mail", kind="message")
    return {"items": items, "count": len(items)}


def _action_microsoft_mail_draft(conn, home, token, args, opener=None):
    to = str(args.get("to", "")).strip()
    if not to:
        raise ValidationError("to is required")
    body = {
        "subject": str(args.get("subject", "")),
        "body": {"contentType": "Text", "content": str(args.get("body", ""))},
        "toRecipients": [{"emailAddress": {"address": to}}],
    }
    return _http_json(
        "https://graph.microsoft.com/v1.0/me/messages",
        token,
        opener,
        method="POST",
        body=body,
    )


def _action_microsoft_mail_send(conn, home, token, args, opener=None):
    to = str(args.get("to", "")).strip()
    if not to:
        raise ValidationError("to is required")
    message = {
        "subject": str(args.get("subject", "")),
        "body": {"contentType": "Text", "content": str(args.get("body", ""))},
        "toRecipients": [{"emailAddress": {"address": to}}],
    }
    return _http_json(
        "https://graph.microsoft.com/v1.0/me/sendMail",
        token,
        opener,
        method="POST",
        body={"message": message, "saveToSentItems": True},
    )


GITHUB_API = "https://api.github.com"
GITHUB_PAGE_SIZE = 50
GITHUB_MAX_PAGES = 3
GITHUB_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}


class _GitHubListing(list):
    """Sync result that also says whether the unread pass saw every thread.

    A short page (fewer than ``GITHUB_PAGE_SIZE`` threads) is the whole unread
    queue, and a full page means there may be more. Only a complete pass may
    delete local rows, so the distinction travels with the listing rather than
    being inferred from its length by the caller.
    """

    def __init__(
        self, items: List[Dict[str, Any]], complete: bool, capped: bool,
        pages: int = 1, cap_reason: Optional[str] = None,
        cap_limit: Optional[int] = None,
    ) -> None:
        super(_GitHubListing, self).__init__(items)
        self.complete = complete
        self.capped = capped
        self.pages = pages
        # Only this adapter knows which of its own bounds stopped the walk; the
        # caller would otherwise name the ``connector.max_items`` window.
        self.cap_reason = cap_reason
        self.cap_limit = cap_limit


GITHUB_NEXT_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"')
GITHUB_NEXT_REL_RE = re.compile(r'rel="next"')


def _github_advertises_next(link: str) -> bool:
    """True when the header names a ``rel="next"`` page, followable or not."""
    return bool(GITHUB_NEXT_REL_RE.search(link or ""))


def _github_next_url(link: str) -> Optional[str]:
    """The next page URL when it is an ``api.github.com`` https URL.

    GitHub's ``Link`` header is provider-controlled text; a next page on any
    other host is refused rather than dereferenced, the same rule the adapter
    already applies to a notification's ``subject.url``.
    """
    for match in GITHUB_NEXT_LINK_RE.finditer(link or ""):
        parsed = urlparse(match.group(1))
        if parsed.scheme == "https" and parsed.netloc == "api.github.com":
            return match.group(1)
    return None


def _json_list(payload: Any) -> List[Any]:
    """``payload`` when it is a JSON array, else an empty list.

    ``_http_json`` parses whatever the provider returned. GitHub answers its
    list endpoints with an array, so callers must not assume a mapping.
    """
    return payload if isinstance(payload, list) else []


def _github_repo_name(value: Any) -> str:
    """``/repos/owner/repo`` or ``owner/repo`` -> ``owner/repo``, else ``""``."""
    text = str(value or "").strip().rstrip("/")
    if "/repos/" in text:
        text = text.split("/repos/", 1)[1]
    parts = [part for part in text.split("/") if part]
    return "/".join(parts[-2:]) if len(parts) >= 2 else ""


def _github_web_url(value: Any) -> str:
    """Map an ``api.github.com`` object URL to its human page, else ``""``."""
    prefix = "https://api.github.com/repos/"
    url = str(value or "").strip()
    if not url.startswith(prefix):
        return ""
    path = url[len(prefix):].replace("/pulls/", "/pull/")
    return "https://github.com/" + path


def _sync_github_notifications(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Read the unread GitHub notification queue through the adapter protocol.

    The provider request walk and item mapping live in
    :class:`connector_adapter.GitHubNotificationsAdapter`; this wrapper keeps
    the pre-slice-B call signature so every existing test and caller still
    exercises the exact same path.  See that adapter for the bounded Link
    pagination rules and the ``complete``/``capped`` flags on the result.
    """
    adapter = connector_adapter.get_adapter("github.notifications")
    ctx = _adapter_context("github.notifications", now, token, opener)
    return adapter.sync(ctx, dict(state or {}))


def _action_github_list_notifications(conn, home, token, args, opener=None):
    """Return the notifications the last sync stored; this action is local.

    The declaration used to advertise ``list_notifications`` with no handler,
    so the call failed while the manifest promised it. A read action answers
    from the connector's own mirror: the sync is what talks to GitHub.
    """
    adapter = connector_adapter.get_adapter("github.notifications")
    ctx = _adapter_context(
        "github.notifications",
        datetime.now(timezone.utc),
        token,
        opener,
        conn=conn,
        home=home,
    )
    return adapter.action(ctx, "list_notifications", args)


# Shared by every zero-OAuth local adapter (RSS/Atom, iCalendar): one bound on
# what a user-approved file may cost the sync.
LOCAL_FEED_MAX_BYTES = 8 * 1024 * 1024
ATOM_NS = "{http://www.w3.org/2005/Atom}"
_DTD_TEXT_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")
# UTF-32 BOMs share a prefix with UTF-16, so the longer BOM must be tried first.
_FEED_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def _local_connector_path(conn: sqlite3.Connection, connector_id: str) -> Path:
    """The configured absolute path for a local connector, or a refusal."""
    setting = "connector.{}.path".format(connector_id)
    raw = str(get_setting(conn, setting, "") or "").strip()
    if not raw:
        raise ValidationError(
            "set {} first: dt config set {} /absolute/path".format(setting, setting)
        )
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise ValidationError("{} must be an absolute path: {!r}".format(setting, raw))
    return path


def _require_local_feed_file(path: Path, connector_id: str) -> None:
    """Refuse at connect time what the reader refuses at sync time.

    ``Path.is_file()`` follows a symlink, but ``_read_local_feed`` opens with
    ``O_NOFOLLOW``; checking the link itself keeps the two paths consistent.
    """
    try:
        info = os.lstat(str(path))
    except OSError as exc:
        raise ValidationError(
            "{} is not a readable file ({}): dt config set connector.{}.path "
            "/absolute/path".format(path, exc.strerror or exc, connector_id)
        )
    if stat.S_ISLNK(info.st_mode):
        raise ValidationError(
            "{} is a symlink; point at the real file: dt config set "
            "connector.{}.path /absolute/path".format(path, connector_id)
        )
    if not stat.S_ISREG(info.st_mode):
        raise ValidationError(
            "{} is not a regular file: dt config set connector.{}.path "
            "/absolute/path".format(path, connector_id)
        )


def _require_local_directory(path: Path, connector_id: str, leaf: str) -> None:
    """Refuse at connect time a local connector path that is not a real directory.

    ``leaf`` is the last segment of the path the configuration hint names
    (``maildir``, ``repo``). Which shape that directory must have is the
    adapter's own check, run by the caller.
    """
    try:
        info = os.lstat(str(path))
    except OSError as exc:
        raise ValidationError(
            "{} is not a readable directory ({}): dt config set "
            "connector.{}.path /absolute/{}".format(
                path, exc.strerror or exc, connector_id, leaf
            )
        )
    if stat.S_ISLNK(info.st_mode):
        raise ValidationError(
            "{} is a symlink; point at the real directory: dt config set "
            "connector.{}.path /absolute/{}".format(path, connector_id, leaf)
        )
    if not stat.S_ISDIR(info.st_mode):
        raise ValidationError(
            "{} is not a directory: dt config set connector.{}.path "
            "/absolute/{}".format(path, connector_id, leaf)
        )


def _require_local_maildir(path: Path, connector_id: str) -> None:
    """Refuse at connect time a Maildir that is not a real directory.

    The check is on the path itself, then on ``cur``/``new``: a symlinked root
    is refused even if it resolves to a Maildir, and a symlinked subfolder is
    ignored by the reader.
    """
    _require_local_directory(path, connector_id, "maildir")
    if not any(_maildir_subdir(path / name) for name in ("cur", "new")):
        raise ValidationError(
            "{} is not a Maildir (no cur/ or new/ directory): dt config set "
            "connector.{}.path /absolute/maildir".format(path, connector_id)
        )


def _require_local_git_repo(path: Path, connector_id: str) -> None:
    """Refuse at connect time a path that is not a repository working tree."""
    _require_local_directory(path, connector_id, "repo")
    marker = path / ".git"
    try:
        marker_info = os.lstat(str(marker))
    except OSError:
        raise ValidationError(
            "{} has no .git entry: dt config set connector.{}.path "
            "/absolute/repo".format(path, connector_id)
        )
    if stat.S_ISLNK(marker_info.st_mode):
        raise ValidationError(
            "{}/.git is a symlink; point at a repository with a real .git".format(path)
        )
    if not (stat.S_ISDIR(marker_info.st_mode) or stat.S_ISREG(marker_info.st_mode)):
        raise ValidationError(
            "{}/.git is not a directory or gitfile".format(path)
        )


def _feed_text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _feed_plain(value: Any, limit: int = 280) -> str:
    """A tag-stripped preview; the UI escapes whatever it renders."""
    text = _TAG_RE.sub(" ", str(value or ""))
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _feed_time(value: Any, fallback: datetime) -> str:
    """Normalise an RSS RFC 822 or Atom RFC 3339 timestamp to UTC ISO."""
    text = _feed_text(value)
    if not text:
        return fallback.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return fallback.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _feed_entries(root: ET.Element) -> List[Dict[str, Any]]:
    """Flatten RSS 2.0 items or Atom entries into one shape."""
    entries: List[Dict[str, Any]] = []
    channel = root.find("channel")
    if root.tag == "rss" or channel is not None:
        if channel is None:
            return entries
        sender = _feed_text(channel.findtext("title")) or "Local feed"
        for item in channel.findall("item"):
            link = _feed_text(item.findtext("link"))
            entries.append(
                {
                    "sender": sender,
                    "title": item.findtext("title"),
                    "link": link,
                    "guid": _feed_text(item.findtext("guid")) or link,
                    "summary": item.findtext("description") or "",
                    "published": item.findtext("pubDate"),
                }
            )
        return entries
    if root.tag == ATOM_NS + "feed":
        sender = _feed_text(root.findtext(ATOM_NS + "title")) or "Local feed"
        for entry in root.findall(ATOM_NS + "entry"):
            link = ""
            for candidate in entry.findall(ATOM_NS + "link"):
                if candidate.get("rel", "alternate") == "alternate":
                    link = str(candidate.get("href") or "")
                    break
            entries.append(
                {
                    "sender": sender,
                    "title": entry.findtext(ATOM_NS + "title"),
                    "link": link,
                    "guid": _feed_text(entry.findtext(ATOM_NS + "id")) or link,
                    "summary": entry.findtext(ATOM_NS + "summary")
                    or entry.findtext(ATOM_NS + "content")
                    or "",
                    "published": entry.findtext(ATOM_NS + "published")
                    or entry.findtext(ATOM_NS + "updated"),
                }
            )
        return entries
    raise ProviderError("local feed is neither RSS nor Atom")


def _action_local_rss_list_entries(conn, home, token, args, opener=None):
    items = list_items(conn, "local.rss", kind="message")
    return {"items": items, "count": len(items)}


def _decode_local_feed(data: bytes) -> str:
    """Decode a feed far enough to see a declaration in any common encoding.

    The raw-byte guard this replaces only saw UTF-8/ASCII: a UTF-16 document
    spells ``DOCTYPE`` with interleaved NUL bytes, so the regex missed it and
    the XML parser expanded the entities.  A BOM or the leading NUL pattern
    identifies UTF-16/32 before the text check.
    """
    for bom, encoding in _FEED_BOMS:
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")
    if data[:4] == b"<\x00\x00\x00":
        return data.decode("utf-32-le", errors="replace")
    if data[:4] == b"\x00\x00\x00<":
        return data.decode("utf-32-be", errors="replace")
    if data[:2] == b"<\x00":
        return data.decode("utf-16-le", errors="replace")
    if data[:2] == b"\x00<":
        return data.decode("utf-16-be", errors="replace")
    return data.decode("utf-8", errors="replace")


def _feed_declares_dtd(data: bytes) -> bool:
    """True when the decoded document declares a DTD or an entity."""
    return bool(_DTD_TEXT_RE.search(_decode_local_feed(data)))


def _refuse_dtd_with_expat(data: bytes, path: Path) -> None:
    """Abort at the DOCTYPE before expat can expand any entity.

    The decoded text check above is the primary guard; this handler is the
    second line of defence for an encoding the decode heuristic does not
    recognise.  ``StartDoctypeDeclHandler`` runs before entity substitution,
    so raising there bounds expansion even for a deep entity chain.
    """
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def _reject(*_unused: Any) -> None:
        raise ProviderError(
            "local feed {} declares a DTD or entity; refusing entity expansion".format(
                path
            )
        )

    parser.StartDoctypeDeclHandler = _reject
    parser.EntityDeclHandler = _reject
    try:
        parser.Parse(data, True)
    except ProviderError:
        raise
    except expat.ExpatError:
        # ElementTree below reports malformed input with its own single message.
        pass


def _read_local_feed(
    path: Path, noun: str = "local feed", limit: Optional[int] = None
) -> bytes:
    """Read a regular file under a byte cap without following a symlink.

    ``Path.read_bytes`` reads the whole file before the caller can check its
    size, so a special file is opened non-blocking and refused unless regular.
    ``noun`` only shapes the refusal text for the caller's file kind.
    """
    if limit is None:
        limit = LOCAL_FEED_MAX_BYTES
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        handle = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ProviderError(
                "{} {} is a symlink; point at the real file".format(noun, path)
            )
        raise ProviderError(
            "{} {} cannot be read: {}".format(noun, path, exc.strerror or exc)
        )
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode):
            raise ProviderError("{} {} is not a regular file".format(noun, path))
        if info.st_size > limit:
            raise ProviderError(
                "{} {} is larger than the {} byte limit".format(noun, path, limit)
            )
        chunks = []
        total = 0
        while True:
            chunk = os.read(handle, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ProviderError(
                    "{} {} is larger than the {} byte limit".format(noun, path, limit)
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise ProviderError(
            "{} {} cannot be read: {}".format(noun, path, exc.strerror or exc)
        )
    finally:
        try:
            os.close(handle)
        except OSError:
            pass


def _sync_local_rss(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Read a local RSS 2.0 or Atom file without opening a socket.

    ``connect`` seeds the path into ``connector_state``; a DTD or entity is
    refused before parsing, and the item store makes a repeated entry a no-op.
    """
    raw_path = str((state or {}).get("path") or "").strip()
    if not raw_path:
        raise ValidationError(
            "local.rss has no configured path; set connector.local.rss.path "
            "and run dt connector connect local.rss"
        )
    path = Path(raw_path)
    data = _read_local_feed(path)
    if _feed_declares_dtd(data):
        raise ProviderError(
            "local feed {} declares a DTD or entity; refusing entity expansion".format(
                path
            )
        )
    _refuse_dtd_with_expat(data, path)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ProviderError("local feed {} is not well-formed XML: {}".format(path, exc))
    items: List[Dict[str, Any]] = []
    for entry in _feed_entries(root)[:100]:
        title = _feed_text(entry.get("title")) or "(untitled entry)"
        link = str(entry.get("link") or "")
        stamp = _feed_time(entry.get("published"), now)
        external = _feed_text(entry.get("guid")) or "{}:{}".format(title, stamp)
        items.append(
            {
                "kind": "message",
                "external_id": "entry:{}".format(external),
                "payload": {
                    "sender": entry.get("sender") or "Local feed",
                    "subject": title,
                    "snippet": _feed_plain(entry.get("summary")),
                    "body": link,
                    "ts": stamp,
                },
            }
        )
    return items


class _MaildirListing(list):
    """Sync result that says how many leading items are unread mail.

    ``sync`` slices a listing to ``connector.max_items``. Maildir hands its
    unread messages first and only then the newest read mail, so the slice keeps
    unread mail ahead of read mail. A plain timestamp sort would let a newer read
    message displace an older unread one out of the window, and no later pass
    would bring it back.
    """

    def __init__(self, items: List[Dict[str, Any]], unread_ids) -> None:
        super(_MaildirListing, self).__init__(items)
        self.unread_ids = frozenset(unread_ids)


#: Maildir sync bounds. One pass scans at most 2000 messages, and one message
#: never exceeds 2 MiB; a larger or unreadable file is skipped rather than
#: failing the whole folder. There is deliberately no smaller staging cap: the
#: drop of already-stored rows runs on this full list in ``sync``, so capping it
#: here would hide every message past the cap from every later pass.
MAILDIR_MAX_SCANNED = 2000
MAILDIR_MAX_MESSAGE_BYTES = 2 * 1024 * 1024
MAILDIR_BODY_CHARS = 2000


def _maildir_subdir(folder: Path) -> bool:
    """True for a real ``cur``/``new`` directory, false for a symlink or file."""
    try:
        info = os.lstat(str(folder))
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode)


def _maildir_files(root: Path) -> List[Path]:
    """Regular message files under ``cur`` and ``new``, newest first.

    A symlinked message or a special file is skipped: the reader opens with
    ``O_NOFOLLOW``, so it could never be read anyway, and skipping it keeps a
    planted link from failing (or silencing) the rest of the folder.
    """
    found: List[Tuple[float, Path]] = []
    scanned = 0
    # ``new/`` holds unread mail and is small by construction; scan it before
    # ``cur/`` so a large read folder cannot consume the budget and starve the
    # messages this connector exists to surface. Within a folder, Maildir names
    # begin with a delivery timestamp, so a reverse-name order keeps the newest
    # files before the budget runs out.
    for name in ("new", "cur"):
        folder = root / name
        if not _maildir_subdir(folder):
            continue
        try:
            entries = sorted(
                folder.iterdir(), key=lambda entry: entry.name, reverse=True
            )
        except OSError:
            continue
        for entry in entries:
            if scanned >= MAILDIR_MAX_SCANNED:
                break
            scanned += 1
            try:
                info = os.lstat(str(entry))
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            found.append((info.st_mtime, entry))
        if scanned >= MAILDIR_MAX_SCANNED:
            break
    found.sort(key=lambda pair: (-pair[0], pair[1].name))
    return [path for _, path in found]


def _maildir_body(message: Any) -> str:
    """The first inline text/plain part, whitespace-collapsed and capped."""
    parts = list(message.walk()) if message.is_multipart() else [message]
    for part in parts:
        if part.get_content_type() != "text/plain":
            continue
        if "attachment" in str(part.get("Content-Disposition") or "").lower():
            continue
        try:
            payload = part.get_payload(decode=True)
        except Exception:  # noqa: BLE001 - a bad transfer encoding is one bad part
            continue
        if payload is None:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except LookupError:
            # A bogus charset label is common in bulk mail; replace undecodable
            # bytes rather than aborting the whole folder.
            text = payload.decode("utf-8", errors="replace")
        return re.sub(r"\s+", " ", text).strip()[:MAILDIR_BODY_CHARS]
    return ""


def _maildir_attachments(message: Any) -> List[Dict[str, Any]]:
    """Attachment metadata only; the bytes are counted, never stored."""
    if not message.is_multipart():
        return []
    result: List[Dict[str, Any]] = []
    for part in message.walk():
        filename = part.get_filename()
        if not filename:
            continue
        try:
            size = len(part.get_payload(decode=True) or b"")
        except Exception:  # noqa: BLE001 - metadata survives a bad payload
            size = 0
        result.append(
            {
                "filename": str(filename)[:200],
                "content_type": part.get_content_type(),
                "bytes": size,
            }
        )
    return result


def _maildir_time(message: Any, path: Path) -> str:
    """The Date header in UTC, falling back to the file mtime."""
    value = message.get("Date")
    if value:
        try:
            parsed = parsedate_to_datetime(str(value))
        except (TypeError, ValueError, IndexError, OverflowError):
            parsed = None
        if parsed is not None:
            try:
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return (
                    parsed.astimezone(timezone.utc)
                    .replace(microsecond=0)
                    .isoformat()
                )
            except (OverflowError, OSError, ValueError):
                pass
    try:
        mtime = os.lstat(str(path)).st_mtime
    except OSError:
        mtime = 0.0
    try:
        return (
            datetime.fromtimestamp(mtime, tz=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
        )
    except (OverflowError, OSError, ValueError):
        return datetime(1970, 1, 1, tzinfo=timezone.utc).isoformat()


def _action_local_maildir_list_messages_pass(conn, home, token, args, opener=None):
    items = list_items(conn, "local.maildir", kind="message")
    return {"items": items, "count": len(items)}


def _local_maildir_pass(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Read a Maildir folder without a socket, a send, or an attachment body."""
    raw_path = str((state or {}).get("path") or "").strip()
    if not raw_path:
        raise ValidationError(
            "local.maildir has no configured path; set connector.local.maildir.path "
            "and run dt connector connect local.maildir"
        )
    root = Path(raw_path)
    # ``is_dir()`` follows a symlink, so re-run the connect-time shape check at
    # sync time: replacing the configured folder with a link after connect must
    # not index mail from outside the configured path.
    _require_local_maildir(root, "local.maildir")
    built: List[Tuple[bool, Dict[str, Any]]] = []
    for path in _maildir_files(root):
        try:
            # One unreadable, unparsable, or otherwise broken message is skipped;
            # the rest of the folder still syncs, matching #87's per-item policy.
            data = _read_local_feed(
                path, noun="maildir message", limit=MAILDIR_MAX_MESSAGE_BYTES
            )
            # ``compat32`` keeps headers as raw strings: the modern policy parses
            # a Date header eagerly and an out-of-range year would raise before
            # ``_maildir_time`` can fall back to the file mtime.
            message = BytesParser(policy=policy.compat32).parsebytes(data)
            message_id = str(message.get("Message-ID") or "").strip().strip("<>")
            subject = re.sub(r"\s+", " ", str(message.get("Subject") or "")).strip()
            body = _maildir_body(message)
            payload: Dict[str, Any] = {
                "sender": re.sub(
                    r"\s+", " ", str(message.get("From") or "")
                ).strip()[:320],
                "subject": subject[:200] or "(no subject)",
                "snippet": body[:280],
                "body": body,
                "ts": _maildir_time(message, path),
            }
            attachments = _maildir_attachments(message)
            if attachments:
                payload["attachments"] = attachments
            built.append(
                (
                    path.parent.name == "new",
                    {
                        "kind": "message",
                        "external_id": message_id
                        or "{}/{}".format(path.parent.name, path.name),
                        "payload": payload,
                    },
                )
            )
        except Exception:  # noqa: BLE001 - one bad message must not fail the folder
            continue
    # Unread mail is the reason this connector exists: keep it in the window
    # even when older ``cur/`` mail carries a newer Date header, then fill the
    # remaining slots with the newest read mail.
    unread = sorted(
        (item for is_new, item in built if is_new),
        key=lambda item: (item["payload"]["ts"], item["external_id"]),
        reverse=True,
    )
    read = sorted(
        (item for is_new, item in built if not is_new),
        key=lambda item: (item["payload"]["ts"], item["external_id"]),
        reverse=True,
    )
    # Unread first, newest first inside each group, and no timestamp re-sort:
    # ``sync`` drops the rows this connector already stores and only then slices
    # to ``connector.max_items``, so a folder wider than one slice advances
    # instead of re-reading its first page forever. A plain date sort here would
    # push older unread mail out of that slice for good.
    return _MaildirListing(unread + read, (item["external_id"] for item in unread))
#: Local notes indexing bounds. One pass reads at most 500 documents out of a
#: 5000-file scan, eight directories deep; a text file is capped at 512 KiB and
#: a PDF contributes metadata only. A symlink or special file is skipped.
FILES_MAX_DOCUMENTS = 500
FILES_MAX_SCANNED = 5000
FILES_MAX_DEPTH = 8
FILES_MAX_BYTES = 512 * 1024
FILES_TEXT_SUFFIXES = (".md", ".markdown", ".txt", ".rst", ".org", ".adoc")
FILES_PDF_SUFFIXES = (".pdf",)


class _FilesListing(list):
    """Files result that says whether the walk or the item cap truncated it.

    ``sync`` slices every listing to ``connector.max_items`` before storing it,
    so a mirror cannot infer completeness from the returned length. Only a pass
    that saw the whole directory may delete a row; the flag travels with the
    listing the way the GitHub and Feishu listings do.
    """

    def __init__(
        self,
        items: List[Dict[str, Any]],
        complete: bool,
        capped: bool,
        cap_reason: Optional[str] = None,
    ) -> None:
        super(_FilesListing, self).__init__(items)
        self.complete = complete
        self.capped = capped
        # Which bound stopped the walk: only the adapter can tell the scan
        # budget from the document cap, so the reason travels with the listing.
        self.cap_reason = cap_reason


def _files_walk(root: Path) -> Tuple[List[Path], bool, bool]:
    """Regular note files under ``root``, relative path order, and two flags.

    ``os.walk`` does not follow a symlinked directory; a symlinked file is
    skipped explicitly because the reader opens with ``O_NOFOLLOW``. Hidden
    directories and files are ignored so a repository's ``.git`` is not indexed.
    The second return value is true when the scan budget stopped the walk, and
    the third when a directory could not be listed at all: without ``onerror``
    ``os.walk`` reports an unreadable directory as an empty one, and the caller
    must not treat that as a complete listing.
    """
    found: List[Path] = []
    scanned = 0
    capped = False
    unreadable = False

    def _onerror(_exc: OSError) -> None:
        # Keep walking the siblings that are readable; the flag keeps the pass
        # from deleting the rows it merely failed to see.
        nonlocal unreadable
        unreadable = True

    for current, dirs, names in os.walk(
        str(root), followlinks=False, onerror=_onerror
    ):
        here = Path(current)
        depth = len(here.relative_to(root).parts)
        dirs[:] = sorted(
            name
            for name in dirs
            if not name.startswith(".")
            and not os.path.islink(os.path.join(current, name))
        )
        if depth >= FILES_MAX_DEPTH:
            dirs[:] = []
        for name in sorted(names):
            if scanned >= FILES_MAX_SCANNED:
                # #518: the budget stopped the walk only if this entry (or any
                # later one, or a subdirectory) was left unread. Reaching the
                # bound exactly on the last entry is a complete listing.
                capped = True
                break
            scanned += 1
            if name.startswith("."):
                continue
            path = here / name
            suffix = path.suffix.lower()
            if suffix not in FILES_TEXT_SUFFIXES and suffix not in FILES_PDF_SUFFIXES:
                continue
            try:
                info = os.lstat(str(path))
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            found.append(path)
        if capped:
            break
        if scanned >= FILES_MAX_SCANNED and dirs:
            # Entries remain under a subdirectory that was never descended.
            capped = True
            break
    return found, capped, unreadable


def _files_title(path: Path, text: str) -> str:
    """The first Markdown heading, else the first non-empty line, else the stem."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            heading = stripped.lstrip("#").strip()
            if heading:
                return heading[:200]
            # A bare run of ``#`` is not a title; keep looking, then use the
            # file stem rather than returning the marker itself.
            continue
        return stripped[:200]
    return path.stem[:200] or "(untitled note)"


def _files_time(path: Path) -> str:
    try:
        mtime = os.lstat(str(path)).st_mtime
    except OSError:
        mtime = 0.0
    try:
        return (
            datetime.fromtimestamp(mtime, tz=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
        )
    except (OverflowError, OSError, ValueError):
        return datetime(1970, 1, 1, tzinfo=timezone.utc).isoformat()


def _action_local_files_list_documents_pass(conn, home, token, args, opener=None):
    items = list_items(conn, "local.files", kind="note")
    return {"items": items, "count": len(items)}


def _local_files_pass(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Index Markdown/text notes in a directory; PDFs are metadata only."""
    raw_path = str((state or {}).get("path") or "").strip()
    if not raw_path:
        raise ValidationError(
            "local.files has no configured path; set connector.local.files.path "
            "and run dt connector connect local.files"
        )
    root = Path(raw_path)
    # ``is_dir()`` follows a symlink, so re-run the connect-time shape check at
    # sync time; a root swapped for a link after connect must not index notes
    # from outside the configured directory.
    _require_local_directory(root, "local.files", "notes")
    walked, scan_capped, unreadable = _files_walk(root)
    items: List[Dict[str, Any]] = []
    item_capped = False
    for index, path in enumerate(walked):
        relative = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        try:
            size = os.lstat(str(path)).st_size
        except OSError:
            continue
        payload: Dict[str, Any] = {
            "title": path.stem[:200] or "(untitled note)",
            "path": relative[:400],
            "ts": _files_time(path),
            "bytes": int(size),
        }
        if suffix in FILES_PDF_SUFFIXES:
            payload["media"] = "application/pdf"
            payload["snippet"] = "PDF, {} bytes; content is not extracted".format(size)
            payload["body"] = ""
        else:
            try:
                data = _read_local_feed(path, noun="local file", limit=FILES_MAX_BYTES)
            except ProviderError:
                continue
            text = data.decode("utf-8", errors="replace")
            payload["media"] = "text/plain"
            payload["title"] = _files_title(path, text)
            payload["snippet"] = re.sub(r"\s+", " ", text).strip()[:280]
            payload["body"] = text[:4000]
        items.append(
            {
                "kind": "note",
                "external_id": "file:{}".format(relative),
                "payload": payload,
            }
        )
        if len(items) >= FILES_MAX_DOCUMENTS:
            # Reaching the bound on the last candidate is a complete pass; the
            # flag is about work left behind, not about touching the number.
            item_capped = index + 1 < len(walked)
            break
    capped = scan_capped or item_capped
    reason = None
    if scan_capped:
        reason = "scan_budget"
    elif item_capped:
        reason = "document_cap"
    return _FilesListing(
        items,
        complete=not capped and not unreadable,
        capped=capped,
        cap_reason=reason,
    )


#: Weather cache bounds: a small JSON document, at most 14 forecast days.
WEATHER_MAX_ENTRIES = 14
WEATHER_MAX_BYTES = 256 * 1024


def _weather_number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    # ``json.loads`` accepts NaN/Infinity; storing them would write a payload
    # that a strict JSON reader cannot parse, so a non-finite day is skipped.
    return number if math.isfinite(number) else None


def _action_local_weather_list_forecast(conn, home, token, args, opener=None):
    items = list_items(conn, "local.weather", kind="weather")
    return {"items": items, "count": len(items)}


def _sync_local_weather(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Read a cached forecast JSON file; no network and no location lookup.

    The file shape is::

        {"location": "Hangzhou",
         "forecast": [{"date": "2026-12-08", "high_c": 12.0, "low_c": 4.0,
                       "condition": "Cloudy", "precip_mm": 0.0}]}

    A malformed entry is skipped; a non-object root, a missing location, or a
    non-list forecast refuses the file with a typed provider error.
    """
    raw_path = str((state or {}).get("path") or "").strip()
    if not raw_path:
        raise ValidationError(
            "local.weather has no configured path; set connector.local.weather.path "
            "and run dt connector connect local.weather"
        )
    path = Path(raw_path)
    data = _read_local_feed(path)
    if len(data) > WEATHER_MAX_BYTES:
        raise ProviderError(
            "weather cache {} is larger than the {} byte limit".format(
                path, WEATHER_MAX_BYTES
            )
        )
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProviderError("weather cache {} is not valid JSON: {}".format(path, exc))
    if not isinstance(document, dict):
        raise ProviderError("weather cache {} must be a JSON object".format(path))
    location = str(document.get("location") or "").strip()
    if not location:
        raise ProviderError(
            "weather cache {} has no location string".format(path)
        )
    forecast = document.get("forecast")
    if not isinstance(forecast, list):
        raise ProviderError(
            "weather cache {} has no forecast list".format(path)
        )
    items: List[Dict[str, Any]] = []
    for entry in forecast:
        if not isinstance(entry, dict):
            continue
        date = str(entry.get("date") or "").strip()
        try:
            moment = datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        high = _weather_number(entry.get("high_c"))
        low = _weather_number(entry.get("low_c"))
        if high is None or low is None:
            continue
        condition = re.sub(
            r"\s+", " ", str(entry.get("condition") or "")
        ).strip()[:80]
        payload: Dict[str, Any] = {
            "title": "{} · {}".format(location[:80], condition or date),
            "location": location[:120],
            "date": date,
            "high_c": high,
            "low_c": low,
            "ts": moment.isoformat(),
        }
        if condition:
            payload["condition"] = condition
        precip = _weather_number(entry.get("precip_mm"))
        if precip is not None:
            payload["precip_mm"] = precip
        items.append(
            {
                "kind": "weather",
                "external_id": "forecast:{}:{}".format(location[:120], date),
                "payload": payload,
            }
        )
    # A forecast is a mirror: sort by date, keep today and later, then apply the
    # 14-day bound. The provider's file order must not decide which days a user
    # sees, and a past day is not a forecast.
    items.sort(key=lambda item: item["payload"]["date"])
    today = now.date().isoformat()
    upcoming = [item for item in items if item["payload"]["date"] >= today]
    return upcoming[:WEATHER_MAX_ENTRIES]


ICS_HORIZON_DAYS = 90
ICS_MAX_OCCURRENCES = 200
# A daily series from years ago must reach today without exhausting the loop,
# but the scan keeps a hard ceiling so a hostile file cannot spin.
ICS_MAX_SCANNED = 2000
_ICS_WEEKDAYS = {"MO": 0, "TU": 1, "WE": 2, "TH": 3, "FR": 4, "SA": 5, "SU": 6}
_ICS_ESCAPE_RE = re.compile(r"\\([\\,;nN])")


def _ics_unfold(text: str) -> List[str]:
    """Join RFC 5545 folded lines: a leading space or tab continues the prior."""
    return re.sub(r"\r?\n[ \t]", "", text.replace("\r\n", "\n").replace("\r", "\n")).split("\n")


def _ics_unescape(value: Any) -> str:
    def replace(match: "re.Match[str]") -> str:
        char = match.group(1)
        return "\n" if char in ("n", "N") else char

    return _ICS_ESCAPE_RE.sub(replace, str(value or ""))


def _ics_split(line: str) -> Optional[Tuple[str, Dict[str, str], str]]:
    """Split ``NAME;PARAM=VALUE:VALUE`` at the first unquoted colon."""
    quoted, colon = False, -1
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif char == ":" and not quoted:
            colon = index
            break
    if colon < 0:
        return None
    head, params = line[:colon], {}
    for key, raw in re.findall(r'(?:^|;)([^=;]+)=("[^"]*"|[^;]*)', head):
        params[key.strip().upper()] = raw.strip().strip('"')
    return head.split(";")[0].strip().upper(), params, line[colon + 1:]


def _ics_zone(tzid: str):
    """Resolve a TZID, tolerating vendor prefixes, else fall back to UTC."""
    segments = [item for item in tzid.strip().strip('"').strip("/").split("/") if item]
    for index in range(len(segments)):
        try:
            return ZoneInfo("/".join(segments[index:]))
        except (ZoneInfoNotFoundError, ValueError):
            continue
    return timezone.utc


def _ics_datetime(value: str, params: Dict[str, str], default_tz) -> Tuple[datetime, bool]:
    """Return ``(aware datetime, is_all_day)`` for a DATE or DATE-TIME value."""
    text = value.strip()
    if not text:
        raise ValueError("empty iCalendar date")
    if params.get("VALUE", "").upper() == "DATE" or (len(text) == 8 and text.isdigit()):
        return datetime.strptime(text, "%Y%m%d").replace(tzinfo=default_tz), True
    if text.endswith("Z"):
        return datetime.strptime(text[:-1], "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc), False
    zone = _ics_zone(params["TZID"]) if params.get("TZID") else default_tz
    return datetime.strptime(text, "%Y%m%dT%H%M%S").replace(tzinfo=zone), False


def _ics_rule(value: str) -> Dict[str, str]:
    return {
        key.strip().upper(): raw.strip()
        for key, raw in (part.split("=", 1) for part in str(value or "").split(";") if "=" in part)
    }


def _ics_anchor_months(moment: datetime, months: int) -> Optional[datetime]:
    """Move ``moment`` by whole months, returning ``None`` for a missing day.

    RFC 5545 §3.8.5.3 says an invalid recurrence instance is ignored, not moved.
    Stepping from the original anchor and refusing ``31 February`` keeps a
    monthly rule on the 31st from silently sliding to the 28th, and lets a
    yearly leap-day rule skip the non-leap years.
    """
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    if moment.day > calendar.monthrange(year, month)[1]:
        return None
    return moment.replace(year=year, month=month)


#: Recurrence parts this reader understands. Anything else on a rule whose
#: FREQ it does understand is refused for that event, because expanding on the
#: plain DTSTART cadence would store dates the file never asked for.
_ICS_SUPPORTED_RULE_PARTS = {"FREQ", "INTERVAL", "COUNT", "UNTIL", "BYDAY"}
_ICS_MAX_INTERVAL = 366


def _ics_expand(
    start: datetime, rule: Dict[str, str], now: datetime
) -> Optional[List[datetime]]:
    """Expand 90 days ahead, at most 200 instances (COUNT counts from the start).

    Without COUNT the scan jumps to yesterday so a daily series begun years ago
    still yields today instead of exhausting the scanned-step cap in the past.
    Monthly and yearly rules step from the original anchor and ignore an invalid
    instance (31 February, 29 February in a common year) rather than moving it.
    ``None`` means the rule is valid iCalendar this reader cannot expand
    faithfully (a ``BYMONTHDAY``, an ordinal ``BYDAY``, a ``DAILY`` weekday
    filter, an interval past the ceiling); the caller skips that event rather
    than storing a series on the wrong cadence.
    """
    freq = (rule.get("FREQ") or "").upper()
    if freq not in ("DAILY", "WEEKLY", "MONTHLY", "YEARLY"):
        return [start]
    if set(rule) - _ICS_SUPPORTED_RULE_PARTS:
        return None
    weekdays: List[int] = []
    if rule.get("BYDAY"):
        # Plain weekday tokens are understood for WEEKLY only; an ordinal token
        # (``-1FR``, ``2MO``) or a BYDAY filter on another frequency is not.
        if freq != "WEEKLY":
            return None
        for token in str(rule["BYDAY"]).split(","):
            token = token.strip().upper()
            if not token or any(ch.isdigit() for ch in token):
                return None
            day = _ICS_WEEKDAYS.get(token[-2:])
            if day is None:
                return None
            weekdays.append(day)
        weekdays = sorted(set(weekdays))
    counted = str(rule.get("COUNT") or "").isdigit()
    if rule.get("COUNT") and not counted:
        return None
    limit = min(int(rule["COUNT"]), ICS_MAX_OCCURRENCES) if counted else ICS_MAX_OCCURRENCES
    raw_interval = str(rule.get("INTERVAL") or "")
    if raw_interval and not raw_interval.isdigit():
        return None
    interval = int(raw_interval) if raw_interval else 1
    interval = min(max(1, interval), _ICS_MAX_INTERVAL)
    horizon = now + timedelta(days=ICS_HORIZON_DAYS)
    until = None
    if rule.get("UNTIL"):
        try:
            until, _ = _ics_datetime(rule["UNTIL"], {}, timezone.utc)
        except ValueError:
            return None
    starts: List[datetime] = []
    scanned, floor = 0, now - timedelta(days=1)
    try:
        if freq == "WEEKLY" and weekdays:
            week = start - timedelta(days=start.weekday())
            if not counted and week < floor:
                week += timedelta(
                    weeks=int((floor - week).total_seconds() // (604800 * interval)) * interval
                )
            while scanned < ICS_MAX_SCANNED and len(starts) < limit and week <= horizon:
                for day in weekdays:
                    moment, scanned = week + timedelta(days=day), scanned + 1
                    if moment < start or moment > horizon:
                        continue
                    if until is not None and moment > until:
                        return starts
                    starts.append(moment)
                    if len(starts) >= limit:
                        break
                week += timedelta(weeks=interval)
            return starts
        if freq in ("MONTHLY", "YEARLY"):
            # Step from the original anchor, never from a clamped cursor: a
            # monthly rule on the 31st skips the short months instead of moving
            # every later instance to the 28th.
            step = interval if freq == "MONTHLY" else 12 * interval
            index = 0
            if not counted and start < floor:
                months_between = (
                    (floor.year - start.year) * 12 + floor.month - start.month
                )
                index = max(0, months_between // step)
            while scanned < ICS_MAX_SCANNED and len(starts) < limit:
                moment = _ics_anchor_months(start, index * step)
                index += 1
                scanned += 1
                if moment is None:
                    # An invalid instance (31 February, 29 February in a common
                    # year) is ignored and does not consume COUNT.
                    continue
                if moment > horizon:
                    break
                if moment < start:
                    continue
                if until is not None and moment > until:
                    break
                starts.append(moment)
            return starts
        moment = start
        if not counted and freq in ("DAILY", "WEEKLY") and moment < floor:
            days = interval if freq == "DAILY" else 7 * interval
            moment += timedelta(
                days=days * int((floor - moment).total_seconds() // (days * 86400))
            )
        while scanned < ICS_MAX_SCANNED and len(starts) < limit and moment <= horizon:
            if until is not None and moment > until:
                break
            starts.append(moment)
            scanned += 1
            if freq == "DAILY":
                moment += timedelta(days=interval)
            elif freq == "WEEKLY":
                moment += timedelta(weeks=interval)
    except (OverflowError, ValueError):
        # A syntactically fine number can still leave the datetime range; that is
        # bad file content, not a Daythread bug, so refuse the event typed.
        return None
    return starts


def _ics_events(text: str) -> List[Dict[str, Tuple[Dict[str, str], str]]]:
    """First-value properties per VEVENT; nested components are skipped."""
    events: List[Dict[str, Tuple[Dict[str, str], str]]] = []
    current: Optional[Dict[str, Tuple[Dict[str, str], str]]] = None
    skip = 0
    for line in _ics_unfold(text):
        parsed = _ics_split(line)
        if parsed is None:
            continue
        name, params, value = parsed
        upper = value.strip().upper()
        if name == "BEGIN":
            if upper == "VEVENT" and current is None:
                current, skip = {}, 0
            elif current is not None:
                skip += 1
        elif name == "END":
            if upper == "VEVENT" and current is not None:
                events.append(current)
                current = None
            elif current is not None and skip > 0:
                skip -= 1
        elif current is not None and skip == 0:
            current.setdefault(name, (params, value))
    return events


def _ics_text(event: Dict[str, Tuple[Dict[str, str], str]], name: str) -> str:
    prop = event.get(name)
    return _ics_unescape(prop[1]).strip() if prop else ""


def _action_local_ics_list_events_pass(conn, home, token, args, opener=None):
    items = list_items(conn, "local.ics", kind="calendar")
    return {"items": items, "count": len(items)}


def _local_ics_pass(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Read a local iCalendar file without opening a socket.

    ``connect`` seeds the path into ``connector_state``; the reader refuses a
    symlink, a special file, and a file over the shared byte cap. A malformed
    event is skipped instead of failing the whole calendar.
    """
    raw_path = str((state or {}).get("path") or "").strip()
    if not raw_path:
        raise ValidationError(
            "local.ics has no configured path; set connector.local.ics.path "
            "and run dt connector connect local.ics"
        )
    path = Path(raw_path)
    text = _decode_local_feed(_read_local_feed(path))
    if "BEGIN:VCALENDAR" not in text.upper():
        raise ProviderError("local calendar {} is not an iCalendar file".format(path))
    items: List[Dict[str, Any]] = []
    for event in _ics_events(text):
        start_prop = event.get("DTSTART")
        if start_prop is None:
            continue
        try:
            start, all_day = _ics_datetime(start_prop[1], start_prop[0], timezone.utc)
        except ValueError:
            continue
        end_prop, end = event.get("DTEND"), None
        if end_prop is not None:
            try:
                end, _ = _ics_datetime(end_prop[1], end_prop[0], start.tzinfo or timezone.utc)
            except ValueError:
                pass
        if end is None:
            end = start + (timedelta(days=1) if all_day else timedelta(hours=1))
        duration = end - start
        if duration.total_seconds() < 0:
            duration = timedelta(days=1) if all_day else timedelta(hours=1)
        title = _ics_text(event, "SUMMARY") or "(untitled event)"
        rule = _ics_rule(_ics_text(event, "RRULE")) if event.get("RRULE") else {}
        starts = _ics_expand(start, rule, now) if rule else [start]
        if starts is None:
            continue
        base = _ics_text(event, "UID") or "{}:{}".format(title, start.isoformat())
        for occurrence in starts:
            payload: Dict[str, Any] = {
                "title": title[:200],
                "start": occurrence.isoformat(),
                "end": (occurrence + duration).isoformat(),
            }
            if all_day:
                payload["all_day"] = True
            for key, cap in (("location", 200), ("description", 2000)):
                value = _ics_text(event, key.upper())
                if value:
                    payload[key] = value[:cap]
            items.append({
                "kind": "calendar",
                "external_id": "event:{}@{}".format(base, occurrence.isoformat()),
                "payload": payload,
            })
    return items


def _local_action_via_adapter(
    connector_id: str,
    action: str,
    conn: sqlite3.Connection,
    home: Optional[Any],
    token: Optional[Dict[str, Any]],
    args: Dict[str, Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    """The legacy action seam, now routed through the registered adapter."""
    adapter = connector_adapter.get_adapter(connector_id)
    if adapter is None:
        raise ValidationError(
            "no adapter registered for connector {}".format(connector_id)
        )
    ctx = _adapter_context(
        connector_id,
        datetime.now(timezone.utc),
        token,
        opener,
        conn=conn,
        home=home,
    )
    return adapter.action(ctx, action, args)


def _action_local_maildir_list_messages(conn, home, token, args, opener=None):
    return _local_action_via_adapter(
        "local.maildir", "list_messages", conn, home, token, args, opener
    )


def _action_local_files_list_documents(conn, home, token, args, opener=None):
    return _local_action_via_adapter(
        "local.files", "list_documents", conn, home, token, args, opener
    )


def _action_local_ics_list_events(conn, home, token, args, opener=None):
    return _local_action_via_adapter(
        "local.ics", "list_events", conn, home, token, args, opener
    )


def _sync_local_via_adapter(
    connector_id: str,
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """The legacy module seam, now routed through the registered adapter."""
    adapter = connector_adapter.get_adapter(connector_id)
    if adapter is None:
        raise ValidationError(
            "no adapter registered for connector {}".format(connector_id)
        )
    return adapter.sync(
        _adapter_context(connector_id, now, token, opener),
        dict(state or {}),
    )


def _sync_local_maildir(now, token=None, opener=None, state=None):
    return _sync_local_via_adapter(
        "local.maildir", now, token, opener, state
    )


def _sync_local_files(now, token=None, opener=None, state=None):
    return _sync_local_via_adapter("local.files", now, token, opener, state)


def _sync_local_ics(now, token=None, opener=None, state=None):
    return _sync_local_via_adapter("local.ics", now, token, opener, state)


#: Git read bounds. A pass asks for at most 100 commits and gives the process
#: ten seconds; the output is parsed as four NUL-separated fields per commit.
GIT_MAX_COMMITS = 100
GIT_TIMEOUT_SECONDS = 10.0
GIT_LOG_FORMAT = "%H%x00%an%x00%aI%x00%s"


def _git_environment() -> Dict[str, str]:
    """A minimal environment so a repository's own config cannot redirect git.

    No system or global config, no pager, no prompts, no optional locks and no
    fsmonitor: ``git log`` runs as a fixed argv in this environment and can only
    read the repository it is pointed at.
    """
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
    }


def _action_local_git_list_commits(conn, home, token, args, opener=None):
    items = list_items(conn, "local.git", kind="commit")
    return {"items": items, "count": len(items)}


def _sync_local_git(
    now: datetime,
    token: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    state: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Read recent commits from a local repository; never push or run a hook."""
    raw_path = str((state or {}).get("path") or "").strip()
    if not raw_path:
        raise ValidationError(
            "local.git has no configured path; set connector.local.git.path "
            "and run dt connector connect local.git"
        )
    root = Path(raw_path)
    # ``is_dir()`` follows a symlink; re-run the connect-time shape check so a
    # root (or .git) swapped for a link after connect is refused.
    _require_local_git_repo(root, "local.git")
    git = shutil.which("git")
    if not git:
        raise ProviderError("git is not installed; local.git cannot read the repository")
    command = [
        git,
        "-C",
        str(root),
        "--no-pager",
        "-c",
        "core.pager=cat",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "log.showSignature=false",
        # Pin the output encoding so a repository-local i18n.logOutputEncoding
        # cannot make git emit bytes we do not expect.
        "-c",
        "i18n.logOutputEncoding=UTF-8",
        "-c",
        "i18n.commitEncoding=UTF-8",
        "log",
        "--no-show-signature",
        "--no-decorate",
        "--format={}".format(GIT_LOG_FORMAT),
        "-n",
        str(GIT_MAX_COMMITS),
        "--",
    ]
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=False,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
            stdin=subprocess.DEVNULL,
            env=_git_environment(),
        )
    except subprocess.TimeoutExpired:
        raise ProviderError(
            "git log in {} timed out after {}s".format(root, GIT_TIMEOUT_SECONDS)
        )
    except OSError as exc:
        raise ProviderError("git cannot read {}: {}".format(root, exc))
    stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
    stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
    if proc.returncode != 0:
        detail = (stderr or stdout).strip()[:300]
        raise ProviderError(
            "git log in {} failed ({}): {}".format(root, proc.returncode, detail)
        )
    items: List[Dict[str, Any]] = []
    # Split on LF only: ``splitlines`` also splits a carriage return inside a
    # subject, which would drop the rest of the record.
    for line in stdout.split("\n"):
        fields = line.split("\x00")
        if len(fields) != 4:
            continue
        sha, author, stamp, subject = fields
        sha = sha.strip()
        if not sha:
            continue
        try:
            moment = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except ValueError:
            moment = now
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        items.append(
            {
                "kind": "commit",
                "external_id": sha,
                "payload": {
                    "title": re.sub(r"\s+", " ", subject).strip()[:200] or "(no subject)",
                    "author": re.sub(r"\s+", " ", author).strip()[:120],
                    "sha": sha,
                    "short": sha[:7],
                    "ts": moment.astimezone(timezone.utc).replace(
                        microsecond=0
                    ).isoformat(),
                },
            }
        )
        if len(items) >= GIT_MAX_COMMITS:
            break
    return items

REGISTRY: Dict[str, ConnectorSpec] = {
    "mock.gcal": ConnectorSpec(
        id="mock.gcal",
        name="Mock Google Calendar",
        version="1.0.0",
        auth="mock",
        scopes=["calendar.read"],
        actions=[
            {"name": "list_events", "risk": "read"},
            {"name": "write_note", "risk": "external"},
        ],
        sync=_sync_gcal,
        description="Deterministic local calendar provider for development.",
        action_handlers={
            "list_events": _action_mock_list_events,
            "write_note": _action_mock_write_note,
        },
    ),
    "mock.gmail": ConnectorSpec(
        id="mock.gmail",
        name="Mock Gmail",
        version="1.0.0",
        auth="mock",
        scopes=["mail.read"],
        actions=[{"name": "list_messages", "risk": "read"}],
        sync=_sync_gmail,
        description="Deterministic local mail provider for development.",
        action_handlers={"list_messages": _action_mock_list_messages},
    ),
    "local.rss": ConnectorSpec(
        id="local.rss",
        name="Local RSS / Atom",
        version="1.0.0",
        auth="local",
        scopes=["feed.read"],
        actions=[{"name": "list_entries", "risk": "read"}],
        sync=_sync_local_rss,
        description="Read entries from a local RSS 2.0 or Atom file; no network.",
        action_handlers={"list_entries": _action_local_rss_list_entries},
    ),
    "local.files": ConnectorSpec(
        id="local.files",
        name="Local notes",
        version="1.0.0",
        auth="local",
        scopes=["files.read"],
        actions=[{"name": "list_documents", "risk": "read"}],
        sync=_sync_local_files,
        description="Index Markdown and text files in a local directory; no network.",
        local_path="directory",
        reconcile=True,
        action_handlers={
            "list_documents": _action_local_files_list_documents,
        },
    ),

    "local.maildir": ConnectorSpec(
        id="local.maildir",
        name="Local Maildir",
        version="1.0.0",
        auth="local",
        scopes=["mail.read"],
        actions=[{"name": "list_messages", "risk": "read"}],
        sync=_sync_local_maildir,
        description="Read messages from a local Maildir; no network, no sending.",
        local_path="directory",
        action_handlers={
            "list_messages": _action_local_maildir_list_messages,
        },
    ),

    "local.weather": ConnectorSpec(
        id="local.weather",
        name="Local weather cache",
        version="1.0.0",
        auth="local",
        scopes=["weather.read"],
        actions=[{"name": "list_forecast", "risk": "read"}],
        sync=_sync_local_weather,
        description="Read a cached forecast JSON file; no network, no location lookup.",
        reconcile=True,
        action_handlers={
            "list_forecast": _action_local_weather_list_forecast,
        },
    ),
    "local.ics": ConnectorSpec(
        id="local.ics",
        name="Local iCalendar",
        version="1.0.0",
        auth="local",
        scopes=["calendar.read"],
        actions=[{"name": "list_events", "risk": "read"}],
        sync=_sync_local_ics,
        description="Read a local .ics file, including bounded recurrences; no network.",
        action_handlers={"list_events": _action_local_ics_list_events},
    ),
    "local.git": ConnectorSpec(
        id="local.git",
        name="Local Git history",
        version="1.0.0",
        auth="local",
        scopes=["repo.read"],
        actions=[{"name": "list_commits", "risk": "read"}],
        sync=_sync_local_git,
        description="Read recent commits from a local Git repository; no push, no hooks.",
        local_path="directory",
        action_handlers={"list_commits": _action_local_git_list_commits},
    ),
    "google.calendar": ConnectorSpec(
        id="google.calendar",
        name="Google Calendar",
        version="1.1.0",
        auth="oauth2",
        scopes=["https://www.googleapis.com/auth/calendar"],
        actions=[
            {"name": "list_events", "risk": "read"},
            {
                "name": "create_event",
                "risk": "external",
                "undo": {
                    "action": "delete_event",
                    "argument": "event_id",
                    "result_field": "id",
                    "verify": {"expect": "absent"},
                },
            },
            {"name": "move_event", "risk": "external"},
            {"name": "delete_event", "risk": "external"},
        ],
        sync=_sync_google_calendar,
        description="Read and write primary Google Calendar events.",
        oauth_provider="google",
        action_handlers={
            "list_events": _action_google_calendar_list_events,
            "create_event": _action_google_calendar_create,
            "move_event": _action_google_calendar_move,
            "delete_event": _action_google_calendar_delete,
        },
    ),
    "google.gmail": ConnectorSpec(
        id="google.gmail",
        name="Gmail",
        version="1.1.0",
        auth="oauth2",
        scopes=[
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/gmail.send",
        ],
        actions=[
            {"name": "list_messages", "risk": "read"},
            {"name": "create_draft", "risk": "external"},
            {"name": "send", "risk": "external"},
        ],
        sync=_sync_google_gmail,
        description="Read unread Gmail and create drafts or send mail.",
        oauth_provider="google",
        action_handlers={
            "list_messages": _action_google_gmail_list_messages,
            "create_draft": _action_google_gmail_draft,
            "send": _action_google_gmail_send,
        },
    ),
    "github.notifications": ConnectorSpec(
        id="github.notifications",
        name="GitHub Notifications",
        version="1.0.0",
        auth="oauth2",
        scopes=["notifications"],
        actions=[{"name": "list_notifications", "risk": "read"}],
        sync=_sync_github_notifications,
        description="Read unread GitHub notification threads (read-only).",
        oauth_provider="github",
        action_handlers={"list_notifications": _action_github_list_notifications},
        reconcile=True,
    ),
    "microsoft.calendar": ConnectorSpec(
        id="microsoft.calendar",
        name="Microsoft 365 Calendar",
        version="1.0.0",
        auth="oauth2",
        scopes=["offline_access", "User.Read", "Calendars.ReadWrite"],
        actions=[
            {"name": "list_events", "risk": "read"},
            {"name": "create_event", "risk": "external"},
            {"name": "move_event", "risk": "external"},
        ],
        sync=_sync_microsoft_calendar,
        description="Read and write Microsoft 365 calendar events.",
        oauth_provider="microsoft",
        action_handlers={
            "list_events": _action_microsoft_calendar_list_events,
            "create_event": _action_microsoft_calendar_create,
            "move_event": _action_microsoft_calendar_move,
        },
    ),
    "microsoft.mail": ConnectorSpec(
        id="microsoft.mail",
        name="Microsoft 365 Mail",
        version="1.0.0",
        auth="oauth2",
        scopes=["offline_access", "User.Read", "Mail.ReadWrite", "Mail.Send"],
        actions=[
            {"name": "list_messages", "risk": "read"},
            {"name": "create_draft", "risk": "external"},
            {"name": "send", "risk": "external"},
        ],
        sync=_sync_microsoft_mail,
        description="Read unread Microsoft 365 mail, create drafts, or send.",
        oauth_provider="microsoft",
        action_handlers={
            "list_messages": _action_microsoft_mail_list_messages,
            "create_draft": _action_microsoft_mail_draft,
            "send": _action_microsoft_mail_send,
        },
    ),
    "feishu.calendar": ConnectorSpec(
        id="feishu.calendar",
        name="Feishu Calendar",
        version="1.0.0",
        auth="oauth2",
        scopes=["calendar:calendar"],
        actions=[
            {"name": "list_events", "risk": "read"},
            {"name": "create_event", "risk": "external"},
        ],
        sync=_feishu_calendar_sync("https://open.feishu.cn"),
        description="Read and write Feishu Calendar events.",
        oauth_provider="feishu",
        action_handlers={
            "create_event": _feishu_calendar_create("https://open.feishu.cn")
        },
    ),
    "feishu.tasks": ConnectorSpec(
        id="feishu.tasks",
        name="Feishu Tasks",
        version="1.0.0",
        auth="oauth2",
        scopes=["task:task:read", "task:task:write"],
        actions=[
            {"name": "list_tasks", "risk": "read"},
            {"name": "create_task", "risk": "external"},
        ],
        sync=_feishu_task_sync("https://open.feishu.cn"),
        description="Read and write Feishu Tasks.",
        oauth_provider="feishu",
        action_handlers={
            "create_task": _feishu_task_create("https://open.feishu.cn")
        },
    ),
    "lark.calendar": ConnectorSpec(
        id="lark.calendar",
        name="Lark Calendar",
        version="1.0.0",
        auth="oauth2",
        scopes=["calendar:calendar"],
        actions=[
            {"name": "list_events", "risk": "read"},
            {"name": "create_event", "risk": "external"},
        ],
        sync=_feishu_calendar_sync("https://open.larksuite.com"),
        description="Read and write Lark Calendar events.",
        oauth_provider="lark",
        action_handlers={
            "create_event": _feishu_calendar_create("https://open.larksuite.com")
        },
    ),
    "lark.tasks": ConnectorSpec(
        id="lark.tasks",
        name="Lark Tasks",
        version="1.0.0",
        auth="oauth2",
        scopes=["task:task:read", "task:task:write"],
        actions=[
            {"name": "list_tasks", "risk": "read"},
            {"name": "create_task", "risk": "external"},
        ],
        sync=_feishu_task_sync("https://open.larksuite.com"),
        description="Read and write Lark Tasks.",
        oauth_provider="lark",
        action_handlers={
            "create_task": _feishu_task_create("https://open.larksuite.com")
        },
    ),
}


def _check_action_metadata() -> None:
    """Every action handler must declare risk/undo metadata at registration time.

    A handler without an ``actions`` entry has no risk tier, so it can neither
    be gated nor classified as reversible; fail closed instead of guessing.
    """
    for spec in REGISTRY.values():
        declared = {
            item.get("name") for item in spec.actions if isinstance(item, dict)
        }
        for action in spec.action_handlers:
            if action not in declared:
                raise ValueError(
                    "connector {}.{} has a handler but no actions metadata; "
                    "refusing to start with an undefined risk tier".format(
                        spec.id, action
                    )
                )


_check_action_metadata()


def _validate_undo_declaration(
    spec: ConnectorSpec,
    connector_id: str,
    action: str,
    declaration: Dict[str, Any],
) -> None:
    """Validate an undo declaration before the external write is attempted."""
    undo_action_name = str(declaration.get("action", "")).strip()
    argument = str(declaration.get("argument", "")).strip()
    if not undo_action_name or not argument:
        raise ValidationError(
            "connector {}.{} declares an undo recipe without action/argument".format(
                connector_id, action
            )
        )
    meta = _action_metadata(spec, undo_action_name)
    if not meta:
        raise ValidationError(
            "connector {}.{} declares undo action {} but it has no actions "
            "metadata".format(connector_id, action, undo_action_name)
        )
    if meta.get("risk") == "read":
        raise ValidationError(
            "connector {}.{} declares read action {} as its undo".format(
                connector_id, action, undo_action_name
            )
        )
    if undo_action_name not in spec.action_handlers:
        raise ValidationError(
            "connector {}.{} declares undo action {} but it has no handler".format(
                connector_id, action, undo_action_name
            )
        )


def get_connector(connector_id: str) -> ConnectorSpec:
    try:
        return REGISTRY[connector_id]
    except KeyError:
        raise KeyError(
            "unknown connector: {} (available: {})".format(
                connector_id, ", ".join(sorted(REGISTRY))
            )
        )


def get_state(conn: sqlite3.Connection, connector_id: str) -> Dict[str, str]:
    rows = conn.execute(
        "SELECT key, value FROM connector_state WHERE connector = ?", (connector_id,)
    ).fetchall()
    return {row["key"]: row["value"] for row in rows}


def save_state(conn: sqlite3.Connection, connector_id: str, state: Dict[str, str]) -> None:
    existing = set(get_state(conn, connector_id))
    for key in existing - set(state):
        conn.execute(
            "DELETE FROM connector_state WHERE connector = ? AND key = ?",
            (connector_id, key),
        )
    now = utc_now()
    for key, value in state.items():
        conn.execute(
            """
            INSERT OR REPLACE INTO connector_state(connector, key, value, updated_at)
            VALUES(?, ?, ?, ?)
            """,
            (connector_id, key, str(value), now),
        )
    conn.commit()


def clear_state(conn: sqlite3.Connection, connector_id: str) -> None:
    conn.execute("DELETE FROM connector_state WHERE connector = ?", (connector_id,))
    conn.commit()
    obs.audit(conn, "connector.state.cleared", actor="user", target=connector_id)


def manifest(connector_id: str) -> Dict[str, Any]:
    spec = get_connector(connector_id)
    return {
        "id": spec.id,
        "name": spec.name,
        "version": spec.version,
        "auth": spec.auth,
        "scopes": spec.scopes,
        "actions": spec.actions,
        "description": spec.description,
        "oauth_provider": spec.oauth_provider,
        "local_path": spec.local_path,
    }


def list_connectors(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = {
        row["id"]: dict(row)
        for row in conn.execute("SELECT * FROM connectors").fetchall()
    }
    result = []
    for connector_id, spec in sorted(REGISTRY.items()):
        state = rows.get(connector_id, {})
        result.append(
            {
                **manifest(connector_id),
                "status": state.get("status", "available"),
                "connected_at": state.get("connected_at"),
                "last_sync": state.get("last_sync"),
                "error": state.get("error"),
            }
        )
    return result


def connect(
    conn: sqlite3.Connection,
    connector_id: str,
    token_ref: Optional[str] = None,
) -> Dict[str, Any]:
    # Turning a connector on is an outward-facing act: a model or a tool must
    # not be able to re-enable one while safe mode says local-only (#358).
    controls.refuse_if_safe_mode(conn, "connecting {}".format(connector_id))
    spec = get_connector(connector_id)
    if spec.auth == "oauth2":
        raise ValidationError(
            "OAuth connector {} must be authorized: dt connector auth {}".format(
                connector_id, connector_id
            )
        )
    if spec.auth == "local":
        path = _local_connector_path(conn, connector_id)
        # ``local_path`` on the spec says the target is a folder rather than a
        # file; which folder shape is acceptable is still the adapter's own
        # check, so a connector with its own validator is matched first.
        if connector_id == "local.git":
            _require_local_git_repo(path, connector_id)
        elif connector_id == "local.maildir":
            _require_local_maildir(path, connector_id)
        elif connector_id == "local.files":
            _require_local_directory(path, connector_id, "notes")
        elif spec.local_path == "directory":
            _require_local_directory(path, connector_id, "directory")
        else:
            _require_local_feed_file(path, connector_id)
        # The sync callable cannot read settings, so seed the path into state.
        local_state = get_state(conn, connector_id)
        local_state["path"] = str(path)
        save_state(conn, connector_id, local_state)
    elif spec.auth != "mock" and not token_ref:
        raise ValueError("connector {} requires a token_ref".format(connector_id))
    now = utc_now()
    row = conn.execute("SELECT * FROM connectors WHERE id = ?", (connector_id,)).fetchone()
    connected_at = row["connected_at"] if row and row["connected_at"] else now
    conn.execute(
        """
        INSERT OR REPLACE INTO connectors(id, version, status, scopes, connected_at, last_sync, token_ref, error)
        VALUES(?, ?, 'connected', ?, ?, ?, ?, NULL)
        """,
        (
            connector_id,
            spec.version,
            canonical(spec.scopes),
            connected_at,
            row["last_sync"] if row else None,
            token_ref,
        ),
    )
    conn.commit()
    obs.audit(conn, "connector.connected", actor="user", target=connector_id, detail={"auth": spec.auth})
    return {"id": connector_id, "status": "connected", "scopes": spec.scopes, "connected_at": connected_at}


def disconnect(
    conn: sqlite3.Connection,
    connector_id: str,
    home: Optional[Any] = None,
) -> Dict[str, Any]:
    spec = get_connector(connector_id)
    if spec.auth == "oauth2" and home is not None:
        from .oauth import TokenStore

        TokenStore(conn, home).delete(connector_id)
    conn.execute(
        "UPDATE connectors SET status = 'disconnected', token_ref = NULL WHERE id = ?",
        (connector_id,),
    )
    conn.commit()
    obs.audit(conn, "connector.disconnected", actor="user", target=connector_id)
    return {"id": connector_id, "status": "disconnected"}


def _connector_token_version(conn: sqlite3.Connection, connector_id: str) -> int:
    row = conn.execute(
        "SELECT token_version FROM connectors WHERE id = ?", (connector_id,)
    ).fetchone()
    if row is None or row["token_version"] is None:
        return 1
    return int(row["token_version"])


def _set_connector_token_version(
    conn: sqlite3.Connection, connector_id: str, version: int, refreshed_at: str
) -> None:
    conn.execute(
        "UPDATE connectors SET token_version = ?, last_refresh_at = ? WHERE id = ?",
        (version, refreshed_at, connector_id),
    )
    conn.commit()


def _mark_token_reuse(
    conn: sqlite3.Connection, connector_id: str, presented: int, stored: int
) -> None:
    """Disconnect after a rotated-out token is presented; never retry it."""
    message = "refresh token version {} reused after version {}".format(
        presented, stored
    )
    conn.execute(
        "UPDATE connectors SET status = 'disconnected', token_ref = NULL, "
        "error = ? WHERE id = ?",
        (message, connector_id),
    )
    conn.commit()
    try:
        obs.audit(
            conn,
            "connector.token_reused",
            actor="agent",
            target=connector_id,
            detail={"presented_version": presented, "stored_version": stored},
        )
    except Exception:  # noqa: BLE001 - the disconnect already happened
        logger.warning("could not audit token reuse for %s", connector_id)


def _mark_token_binding_mismatch(
    conn: sqlite3.Connection, connector_id: str, thumbprint: str
) -> None:
    conn.execute(
        "UPDATE connectors SET status = 'disconnected', token_ref = NULL, "
        "error = ? WHERE id = ?",
        ("token binding mismatch", connector_id),
    )
    conn.commit()
    try:
        obs.audit(
            conn,
            "connector.token_binding_mismatch",
            actor="agent",
            target=connector_id,
            detail={
                "connector": connector_id,
                "thumbprint_prefix": thumbprint[:8],
            },
        )
    except Exception:  # noqa: BLE001 - the disconnect already happened
        logger.warning("could not audit token binding mismatch for %s", connector_id)


def _mark_grant_revoked(
    conn: sqlite3.Connection, connector_id: str, reason: str
) -> None:
    """Disconnect after the provider retired the grant, keeping the code."""
    message = "provider revoked the grant ({})".format(reason)
    conn.execute(
        "UPDATE connectors SET status = 'disconnected', token_ref = NULL, "
        "error = ? WHERE id = ?",
        (message, connector_id),
    )
    conn.commit()
    try:
        obs.audit(
            conn,
            "connector.disconnected",
            actor="provider",
            target=connector_id,
            detail={"reason": reason},
        )
    except Exception:  # noqa: BLE001 - the revoke already happened
        logger.warning("could not audit grant revocation for %s", connector_id)


def _get_token(
    conn: sqlite3.Connection,
    spec: ConnectorSpec,
    home: Optional[Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    connector_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if spec.auth != "oauth2":
        return None
    if home is None:
        raise ValidationError("home is required for OAuth connectors")
    from .oauth import (
        GrantRevoked,
        ReauthorizeRequired,
        TokenBindingMismatch,
        TokenReused,
        TokenStore,
        action_scopes,
        connector_lock,
        device_thumbprint,
        enabled_actions,
        ensure_token,
        get_oauth_config,
        is_expired,
        missing_scopes,
        record_audit,
        token_version,
    )

    target = connector_id or spec.id
    # Only the enabled actions' scopes are required. Identity scopes are
    # requested at authorization time but an older grant without them still
    # works, so they are not part of the re-authorization check.
    required = action_scopes(target, enabled_actions(conn, spec))
    store = TokenStore(conn, home)
    with connector_lock(home, target):
        token = store.load(target)
        if not token:
            raise ValidationError(
                "connector {} is not authorized: dt connector auth {}".format(target, target)
            )
        if token.get("binding"):
            current = device_thumbprint(conn, home)
            if current != token.get("binding"):
                store.delete(target)
                _mark_token_binding_mismatch(conn, target, current)
                raise TokenBindingMismatch(target)
        stored = _connector_token_version(conn, target)
        presented = token_version(token, stored)
        if presented < stored:
            # A refresh token from an earlier rotation is being replayed.
            store.delete(target)
            _mark_token_reuse(conn, target, presented, stored)
            raise TokenReused(target, presented, stored)
        granted = token.get("scope") or token.get("scopes")
        if granted:
            missing = missing_scopes(required, _granted_scopes(granted))
            if missing:
                # A refresh must not widen the grant: name the missing scopes
                # and send the user back through consent instead.
                raise ReauthorizeRequired(target, missing)
        if is_expired(token):
            if not token.get("refresh_token"):
                raise ValidationError(
                    "connector {} token has no refresh_token; re-authorize: "
                    "dt connector auth {}".format(target, target)
                )
            config = get_oauth_config(conn, spec.oauth_provider, required, home)
            # The exchange runs inside the lock; the old mapping stays in the
            # vault until the response has parsed. A retired grant is not
            # retried: drop the token, explain why, and name the fix.
            try:
                token = ensure_token(config, token, opener, conn=conn)
            except GrantRevoked as exc:
                store.delete(target)
                _mark_grant_revoked(conn, target, exc.reason)
                raise GrantRevoked(exc.reason, target)
            refreshed_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
            token["last_refresh_at"] = refreshed_at
            # save() owns the version; the row reads it back, so a grant and a
            # refresh cannot leave the two ledgers at different numbers.
            token = store.save(
                target,
                token,
                kind="refresh",
                requested_binding=config.token_binding,
            )
            _set_connector_token_version(
                conn, target, token_version(token), refreshed_at
            )
            record_audit(conn, "refresh", target, token)
        return token


def oauth_scopes_ok(required, granted) -> bool:
    granted_set = set(granted)
    granted_short = {item.rsplit("/", 1)[-1] for item in granted_set}
    for scope in required:
        if scope in granted_set or scope.rsplit("/", 1)[-1] in granted_short:
            continue
        return False
    return True


def _granted_scopes(value: Any) -> List[str]:
    """Normalise the ``scope`` field of a token response to a list.

    Google and Microsoft join scopes with spaces; GitHub joins them with
    commas (``"notifications, read:user"``). Splitting on both separators keeps
    the scope check honest for every provider instead of reading
    ``"notifications,"`` as a scope name.
    """
    if isinstance(value, str):
        return [part for part in re.split(r"[,\s]+", value) if part]
    if isinstance(value, (list, tuple)):
        return [str(part) for part in value if str(part).strip()]
    return []


def revoke(
    conn: sqlite3.Connection,
    home: Optional[Any],
    connector_id: str,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    """Best-effort provider revocation, then always delete the local token."""
    try:
        spec = get_connector(connector_id)
    except KeyError:
        raise ValidationError("unknown connector: {}".format(connector_id))
    row = conn.execute(
        "SELECT status FROM connectors WHERE id = ?", (connector_id,)
    ).fetchone()
    already = row is not None and row["status"] == "disconnected"
    provider_revocation = "local-only"
    if spec.auth == "oauth2" and home is not None:
        from .oauth import TokenStore, get_oauth_config, record_audit, revoke_token

        store = None
        token = None
        try:
            store = TokenStore(conn, home)
        except Exception:  # noqa: BLE001 - an unreadable vault must not block a revoke
            store = None
        if store is not None:
            token = store._load_quiet(connector_id)
        if token:
            try:
                config = get_oauth_config(conn, spec.oauth_provider, spec.scopes, home)
                provider_revocation = revoke_token(spec.oauth_provider, token, config, opener)
            except Exception:  # noqa: BLE001 - the user asked for the token gone
                provider_revocation = "failed"
            record_audit(conn, "revoke", connector_id, token)
        if store is not None:
            store.delete(connector_id)
    if not already:
        conn.execute(
            "UPDATE connectors SET status = 'disconnected', token_ref = NULL, "
            "error = NULL WHERE id = ?",
            (connector_id,),
        )
        conn.commit()
        obs.audit(conn, "connector.revoked", actor="user", target=connector_id,
                  detail={"provider_revocation": provider_revocation})
    return {"id": connector_id, "status": "disconnected",
            "already_disconnected": already,
            "provider_revocation": provider_revocation}


def _action_metadata(spec: ConnectorSpec, action: str) -> Dict[str, Any]:
    for item in spec.actions:
        if isinstance(item, dict) and item.get("name") == action:
            return item
    return {}


def _build_undo_recipe(
    connector_id: str,
    action: str,
    declaration: Dict[str, Any],
    result: Any,
) -> Dict[str, Any]:
    undo_action_name = str(declaration.get("action", "")).strip()
    argument = str(declaration.get("argument", "")).strip()
    if not undo_action_name or not argument:
        raise ValidationError(
            "connector {}.{} declares an undo recipe without action/argument".format(
                connector_id, action
            )
        )
    result_field = str(declaration.get("result_field", "id"))
    target_id = result.get(result_field) if isinstance(result, dict) else None
    if target_id is None or not str(target_id).strip():
        raise ValidationError(
            "connector {}.{} declares an undo recipe but returned no {}; refusing to "
            "record a run without a usable undo target".format(
                connector_id, action, result_field
            )
        )
    verify = declaration.get("verify") or {"expect": "absent"}
    if not isinstance(verify, dict):
        raise ValidationError(
            "connector {}.{} undo verify must be an object".format(connector_id, action)
        )
    return {
        "kind": "connector.delete",
        "connector": connector_id,
        "action": undo_action_name,
        "target": {argument: str(target_id)},
        "verify": verify,
    }


def undo_action(
    conn: sqlite3.Connection,
    home: Optional[Any],
    connector_id: str,
    action: str,
    target: Dict[str, Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    """Run one declared connector undo against a single target id.

    Undo is deliberately narrow: exactly one id, a declared action, never a
    range. A missing remote resource (404/410) counts as already undone.
    """
    if not isinstance(target, dict) or len(target) != 1:
        raise ValidationError("undo target must be exactly one id")
    for key, value in target.items():
        if not str(key).strip() or value is None or not str(value).strip():
            raise ValidationError("undo target must be exactly one non-empty id")
    spec = get_connector(connector_id)
    meta = _action_metadata(spec, action)
    if not meta:
        raise ValidationError(
            "unknown undo action {} for {}".format(action, connector_id)
        )
    if meta.get("risk") == "read":
        raise ValidationError(
            "refusing to undo with read action {} on {}".format(action, connector_id)
        )
    if action not in spec.action_handlers:
        raise ValidationError(
            "connector {}.{} has no handler".format(connector_id, action)
        )
    try:
        return call_action(
            conn, home, connector_id, action, dict(target), opener=opener
        )
    except ProviderError as exc:
        if getattr(exc, "provider_status", None) in (404, 410):
            return {
                "connector": connector_id,
                "action": action,
                "result": {},
                "absent": True,
            }
        raise


def call_action(
    conn: sqlite3.Connection,
    home: Optional[Any],
    connector_id: str,
    action: str,
    arguments: Dict[str, Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    with otel.family_span(
        conn,
        "connector.action",
        {"connector.id": connector_id, "connector.action": action},
    ):
        return _call_action(conn, home, connector_id, action, arguments, opener=opener)


def _call_action(
    conn: sqlite3.Connection,
    home: Optional[Any],
    connector_id: str,
    action: str,
    arguments: Dict[str, Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    controls.refuse_if_safe_mode(conn, "connector {}".format(connector_id))
    controls.refuse_if_frozen(conn, "external", "connector {}".format(connector_id))
    spec = get_connector(connector_id)
    row = conn.execute("SELECT * FROM connectors WHERE id = ?", (connector_id,)).fetchone()
    if row is None or row["status"] != "connected":
        raise ValueError("connector {} is not connected".format(connector_id))
    handler = spec.action_handlers.get(action)
    if handler is None:
        raise ValidationError(
            "unknown action {} for {} (available: {})".format(
                action, connector_id, ", ".join(sorted(spec.action_handlers)) or "none"
            )
        )
    meta = _action_metadata(spec, action)
    if not meta:
        raise ValidationError(
            "connector {}.{} has a handler but no actions metadata; refusing to "
            "execute an action with no risk tier".format(connector_id, action)
        )
    declaration = meta.get("undo") if isinstance(meta.get("undo"), dict) else None
    if declaration:
        _validate_undo_declaration(spec, connector_id, action, declaration)
    if not isinstance(arguments, dict):
        raise ValidationError("arguments must be an object")
    with _governed(
        conn, connector_id, action, connector_governor.INTERACTIVE
    ), _oauth_context(conn, home):
        token = _get_token(conn, spec, home, opener, connector_id)
        adapter = connector_adapter.get_adapter(connector_id)
        if adapter is not None:
            result = adapter.action(
                _adapter_context(
                    connector_id,
                    datetime.now(timezone.utc),
                    token,
                    opener,
                    conn=conn,
                    home=home,
                ),
                action,
                arguments,
            )
        else:
            result = handler(conn, home, token, arguments, opener)
    undo = None
    irreversible = False
    irreversible_reason = ""
    if declaration:
        undo = _build_undo_recipe(connector_id, action, declaration, result)
    elif meta.get("risk") in ("external", "destructive"):
        irreversible = True
        irreversible_reason = "connector {}.{} has no declared undo recipe".format(
            connector_id, action
        )
    obs.incr(conn, "connector.actions")
    obs.audit(
        conn,
        "connector.action",
        actor="agent",
        target=connector_id,
        detail={"action": action, "reversible": undo is not None},
    )
    return {
        "connector": connector_id,
        "action": action,
        "result": result,
        "undo": undo,
        "irreversible": irreversible,
        "irreversible_reason": irreversible_reason,
    }


def _drop_stored_task_rows(
    conn: sqlite3.Connection,
    connector_id: str,
    listing: "_TaskListing",
    cursor,
    floor,
) -> "_TaskListing":
    """Drop the task rows the connector has already stored at or below the watermark.

    ``cursor`` is the persisted ``(milliseconds, guid)`` watermark and ``floor``
    the drain floor read before this pass. A drain is already ordered by the
    provider, so only a steady-state pass is filtered here.

    The guid half of the watermark can only order rows that are already stored:
    the provider hands a same-second group out in an order unrelated to guid, so
    a task created in the watermark's second can sort *below* the row that set
    it. Filtering on guid alone therefore drops such a task on every
    steady-state pass, silently and for good. Applying the comparison against
    the connector's own rows keeps both properties: a stored row in the
    watermark's second is skipped, which is what lets a same-second group larger
    than ``max_items`` make progress instead of re-reading its first page
    forever, while a row in that second that is not stored yet is always kept.
    Rows strictly older than the watermark stay out, as before: they are the
    drain's work, not the steady-state pass's.
    """
    if cursor is None or floor is not None:
        return listing
    candidates = [
        item["external_id"]
        for item in listing
        if item.get("_feishu_task_ts") is not None
    ]
    stored = set()
    for start in range(0, len(candidates), 500):
        chunk = candidates[start : start + 500]
        marks = ",".join("?" for _ in chunk)
        rows = conn.execute(
            """
            SELECT external_id FROM connector_items
            WHERE connector = ? AND kind = 'task' AND external_id IN ({})
            """.format(marks),
            [connector_id] + chunk,
        ).fetchall()
        stored.update(row["external_id"] for row in rows)
    kept = []
    for item in listing:
        stamp = item.get("_feishu_task_ts")
        if stamp is not None:
            # Strictly older than the watermark: the drain's work, not this pass.
            if stamp[0] < cursor[0]:
                continue
            # Inside the watermark's second only the rows already stored are
            # skipped; an unseen row there is a task created after the pass that
            # set the watermark and must be ingested.
            if stamp[0] == cursor[0] and item["external_id"] in stored:
                continue
        kept.append(item)
    if len(kept) == len(listing):
        return listing
    filtered = _TaskListing(
        kept,
        listing.complete,
        listing.capped,
        listing.next_token,
        listing.page_order,
    )
    filtered.resume_from = getattr(listing, "resume_from", "")
    return filtered


def task_rows_pinned_by_retention(
    conn: sqlite3.Connection, cutoff: str
) -> Set[str]:
    """The ``connector_items`` ids retention must keep for a task watermark.

    The steady-state filter (:func:`_drop_stored_task_rows`) decides "already
    stored" for a row inside the watermark's own stamp by looking that row up in
    ``connector_items``. Retention deletes rows by *storage* time and knows
    nothing about that stamp, so a prune that outlives the second makes the next
    pass re-ingest a row it had already stored (#295).

    A row is pinned when the ``provider_ts`` written at store time equals the
    watermark's stamp - exactly the rows the filter consults, and nothing more.
    Rows without that value (written before it existed, or unreadable) are not
    pinned: they prune as before and only cost the ignored re-insert the defect
    was about. A connector with no readable watermark pins nothing.
    """
    pinned: Set[str] = set()
    rows = conn.execute(
        "SELECT connector, value FROM connector_state WHERE key = ?",
        (TASK_CURSOR_KEY,),
    ).fetchall()
    for row in rows:
        watermark = _feishu_task_cursor({TASK_CURSOR_KEY: row["value"]})
        if watermark is None:
            continue
        for item in conn.execute(
            "SELECT id, payload FROM connector_items "
            "WHERE connector = ? AND kind = 'task' AND ts < ?",
            (row["connector"], cutoff),
        ).fetchall():
            try:
                payload = json.loads(item["payload"])
            except (TypeError, ValueError):
                continue
            if not isinstance(payload, dict):
                continue
            parsed = _feishu_timestamp(payload.get("provider_ts"))
            if parsed is not None and parsed[0] == watermark[0]:
                pinned.add(item["id"])
    return pinned


def _record_sync_failure(
    conn: sqlite3.Connection, connector_id: str, exc: BaseException
) -> None:
    """Keep the last sync failure on the connector row for the UI and CLI.

    A provider outage used to be visible only in the request that hit it: the
    Connections page then showed a healthy connector until the next attempt.
    Persisting the redacted message makes "Needs attention" survive the
    redirect and gives Retry sync something to explain. Best effort by design;
    the original exception is what the caller must see.
    """
    message = (_redact_tokens(str(exc).strip(), "") or type(exc).__name__)[:400]
    try:
        conn.execute(
            "UPDATE connectors SET error = ? WHERE id = ?",
            (message, connector_id),
        )
        conn.commit()
        obs.audit(
            conn,
            "connector.sync_failed",
            actor="agent",
            target=connector_id,
            detail={"error": message[:200]},
        )
    except Exception:  # noqa: BLE001 - never mask the provider failure
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass


def _drop_stored_maildir_rows(
    conn: sqlite3.Connection,
    connector_id: str,
    listing: "_MaildirListing",
) -> "_MaildirListing":
    """Drop the maildir rows this connector already stores.

    A Maildir pass is a fixed, newest-first window, so without this filter a
    folder holding more messages than ``connector.max_items`` re-reads its first
    page forever and everything below that page — including unread mail — is
    never stored. Filtering the stored rows hands the next pass the unseen ones,
    and the window advances until the folder is drained. The filter therefore
    has to see the whole window: capping the listing before this point (at 200
    messages, say) leaves everything past the cap unreachable, because every
    later pass re-reads that same capped window.
    """
    ids = [item["external_id"] for item in listing]
    if not ids:
        return listing
    unread_ids = getattr(listing, "unread_ids", frozenset())
    stored: Set[str] = set()
    for start in range(0, len(ids), 500):
        chunk = ids[start : start + 500]
        marks = ",".join("?" for _ in chunk)
        rows = conn.execute(
            """
            SELECT external_id FROM connector_items
            WHERE connector = ? AND kind = 'message' AND external_id IN ({})
            """.format(marks),
            [connector_id] + chunk,
        ).fetchall()
        stored.update(row["external_id"] for row in rows)
    if not stored:
        return listing
    kept = [item for item in listing if item["external_id"] not in stored]
    return _MaildirListing(kept, set(unread_ids) & {item["external_id"] for item in kept})


def sync(
    conn: sqlite3.Connection,
    connector_id: str,
    now: Optional[datetime] = None,
    home: Optional[Any] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    with otel.family_span(conn, "connector.sync", {"connector.id": connector_id}):
        return _sync(conn, connector_id, now=now, home=home, opener=opener)


def _apply_calendar_delta(conn, connector_id, changes, original, state):
    """Commit each bounded batch with both views and the matching watermark."""
    inserted = updated = removed = 0
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        current = conn.execute("SELECT status FROM connectors WHERE id=?", (connector_id,)).fetchone()
        if not current or current["status"] != "connected" or get_state(conn, connector_id) != original:
            raise ValidationError("Calendar sync state changed. Retry the sync.")
        for change in changes:
            external_id = change["external_id"]
            item_id = _det_id("{}:calendar:{}".format(connector_id, external_id))
            event_id = _det_id("{}:{}".format(connector_id, external_id))
            if change.get("removed"):
                item = conn.execute(
                    "DELETE FROM connector_items WHERE connector=? AND kind='calendar' AND external_id=?",
                    (connector_id, external_id),
                )
                event = conn.execute(
                    "DELETE FROM calendar_events WHERE id=? AND connector=? AND external_id=? AND source_run IS NULL",
                    (event_id, connector_id, external_id),
                )
                removed += int(bool(item.rowcount or event.rowcount))
                continue
            payload = change["payload"]
            previous = conn.execute("SELECT payload FROM connector_items WHERE id=?", (item_id,)).fetchone()
            value = canonical(payload)
            stamp = utc_now()
            if previous is None or previous["payload"] != value:
                conn.execute(
                    "INSERT INTO connector_items(id, connector, kind, external_id, payload, ts)"
                    " VALUES(?, ?, 'calendar', ?, ?, ?) ON CONFLICT(id) DO UPDATE SET"
                    " payload=excluded.payload, ts=excluded.ts",
                    (item_id, connector_id, external_id, value, stamp),
                )
                taint.record(conn, "connector_item", item_id, taint.UNTRUSTED, source_event_id=external_id)
                if previous is None:
                    inserted += 1
                else:
                    updated += 1
            conn.execute(
                "INSERT INTO calendar_events(id,title,start,end,created_at,external_id,connector)"
                " VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
                " title=excluded.title, start=excluded.start, end=excluded.end"
                " WHERE calendar_events.connector=excluded.connector"
                " AND calendar_events.external_id=excluded.external_id AND calendar_events.source_run IS NULL",
                (event_id, payload["title"], payload["start"], payload["end"], stamp, external_id, connector_id),
            )
        conn.execute("UPDATE connectors SET last_sync=?, error=NULL WHERE id=?", (utc_now(), connector_id))
        save_state(conn, connector_id, state)
    return _sync_receipt(conn, connector_id, changes, inserted, updated, removed, changes.capped,
                         "page" if changes.capped else None, changes.capped, None)


def _sync(
    conn: sqlite3.Connection,
    connector_id: str,
    now: Optional[datetime] = None,
    home: Optional[Any] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    # The controls gate runs before the lookup: a frozen external scope or safe
    # mode must refuse a sync the same way it refuses connect and call_action,
    # including for an unknown connector id.
    controls.refuse_if_safe_mode(conn, "sync {}".format(connector_id))
    controls.refuse_if_frozen(conn, "external", "connector {}".format(connector_id))
    spec = get_connector(connector_id)
    row = conn.execute("SELECT * FROM connectors WHERE id = ?", (connector_id,)).fetchone()
    if row is None or row["status"] != "connected":
        raise ValueError("connector {} is not connected".format(connector_id))
    moment = now or datetime.now(timezone.utc)
    try:
        token = _get_token(conn, spec, home, opener, connector_id)

        limit = int(get_setting(conn, "connector.max_items", "100") or 100)
        state = get_state(conn, connector_id)
        # The steady-state watermark is applied against the rows this connector
        # already stores, so a task created in the watermark's second but never
        # stored is not mistaken for an already-seen row. Read both before the
        # sync runs, because an expired page token makes the connector rewrite
        # its state.
        task_cursor = _feishu_task_cursor(state)
        task_floor = _feishu_task_floor(state)
        with _governed(
            conn, connector_id, connector_governor.SYNC_ACTION,
            connector_governor.BACKGROUND,
        ), _oauth_context(conn, home):
            adapter = connector_adapter.get_adapter(connector_id)
            if adapter is not None:
                # A calendar delta is committed through _apply_calendar_delta,
                # which compares the stored state with the state read before the
                # pass, so the adapter route captures that original too.
                original = dict(state)
                listing = adapter.sync(
                    _adapter_context(
                        connector_id,
                        moment,
                        token,
                        opener,
                        conn=conn,
                        home=home,
                        max_items=limit,
                    ),
                    dict(state),
                )
                if isinstance(listing, connector_adapter.SyncResult):
                    state = dict(listing.cursor or {})
                if connector_id in ("google.calendar", "microsoft.calendar"):
                    return _apply_calendar_delta(
                        conn, connector_id, listing, original, state
                    )
            elif connector_id in ("google.calendar", "microsoft.calendar"):
                original = dict(state)
                listing = spec.sync(moment, token, opener, state, limit=limit)
                return _apply_calendar_delta(conn, connector_id, listing, original, state)
            else:
                listing = spec.sync(moment, token, opener, state)
    except EgressDenied:
        # A refused budget is not a provider failure: the connector is healthy
        # and the next window will work, so it must not set the error banner or
        # count as an outage.
        raise
    except Exception as exc:  # noqa: BLE001 - recorded, then re-raised unchanged
        _record_sync_failure(conn, connector_id, exc)
        raise
    if connector_id == "feishu.tasks":
        listing = _drop_stored_task_rows(
            conn, connector_id, listing, task_cursor, task_floor
        )
    if connector_id == "local.maildir":
        listing = _drop_stored_maildir_rows(conn, connector_id, listing)
    items = listing[:limit]
    # Tasks are listed newest-first, so ``items`` is the newest slice of the
    # window and ``oldest`` is the floor for the rows still waiting below it.
    complete = bool(getattr(listing, "complete", True))
    capped = bool(getattr(listing, "capped", False))
    newest = None
    oldest = None
    for item in items:
        stamp = item.pop("_feishu_task_ts", None)
        if stamp is None:
            continue
        if newest is None or (stamp[0], stamp[2]) > (newest[0], newest[2]):
            newest = stamp
        # The window is in provider order, so the last stamped row stored is the
        # floor: everything after it in provider order is the drain's work. The
        # minima by ``(milliseconds, guid)`` would not do — with hundreds of
        # tasks sharing one ``updated_at`` the guid order has nothing to do with
        # the page order.
        oldest = stamp
    reconcile = bool(getattr(spec, "reconcile", False))
    stored: Set[str] = set()
    if reconcile:
        stored = {
            row["external_id"]
            for row in conn.execute(
                "SELECT external_id FROM connector_items WHERE connector = ?",
                (connector_id,),
            ).fetchall()
        }
    inserted = 0
    updated = 0
    for item in items:
        kind = item["kind"]
        external_id = item["external_id"]
        payload = item["payload"]
        item_key = _det_id("{}:{}:{}".format(connector_id, kind, external_id))
        if reconcile:
            # A state mirror: a thread that changed upstream must replace the
            # stored payload, not be a silent no-op. ``stored`` is read before
            # the pass, so the insert/update split stays truthful.
            seen = external_id in stored
            conn.execute(
                """
                INSERT INTO connector_items(id, connector, kind, external_id, payload, ts)
                VALUES(?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    payload = excluded.payload,
                    ts = excluded.ts
                """,
                (
                    item_key,
                    connector_id,
                    kind,
                    external_id,
                    canonical(payload),
                    utc_now(),
                ),
            )
            taint.record(
                conn,
                "connector_item",
                item_key,
                taint.UNTRUSTED,
                source_event_id=external_id,
            )
            if seen:
                updated += 1
            else:
                inserted += 1
        else:
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO connector_items(id, connector, kind, external_id, payload, ts)
                VALUES(?, ?, ?, ?, ?, ?)
                """,
                (
                    item_key,
                    connector_id,
                    kind,
                    external_id,
                    canonical(payload),
                    utc_now(),
                ),
            )
            if cursor.rowcount == 0:
                continue
            inserted += 1
            taint.record(
                conn,
                "connector_item",
                item_key,
                taint.UNTRUSTED,
                source_event_id=external_id,
            )
        item_id = _det_id("{}:{}".format(connector_id, external_id))
        if kind == "calendar":
            conn.execute(
                """
                INSERT OR IGNORE INTO calendar_events(id, title, start, end, source_run, created_at, external_id, connector)
                VALUES(?, ?, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    item_id,
                    payload.get("title", ""),
                    payload.get("start"),
                    payload.get("end"),
                    utc_now(),
                    external_id,
                    connector_id,
                ),
            )
        elif kind == "message":
            if reconcile:
                # Refresh the message the brief and inbox read, not just the
                # connector row: a title or snippet edited upstream must not
                # stay frozen at first sight.
                conn.execute(
                    """
                    INSERT INTO messages(id, external_id, thread_id, sender, subject, snippet, body, ts, taint)
                    VALUES(?, ?, NULL, ?, ?, ?, ?, ?, 'untrusted')
                    ON CONFLICT(id) DO UPDATE SET
                        sender = excluded.sender,
                        subject = excluded.subject,
                        snippet = excluded.snippet,
                        body = excluded.body,
                        ts = excluded.ts
                    """,
                    (
                        item_id,
                        external_id,
                        payload.get("sender"),
                        payload.get("subject"),
                        payload.get("snippet"),
                        payload.get("body"),
                        payload.get("ts"),
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO messages(id, external_id, thread_id, sender, subject, snippet, body, ts, taint)
                    VALUES(?, ?, NULL, ?, ?, ?, ?, ?, 'untrusted')
                    """,
                    (
                        item_id,
                        external_id,
                        payload.get("sender"),
                        payload.get("subject"),
                        payload.get("snippet"),
                        payload.get("body"),
                        payload.get("ts"),
                    ),
                )
            taint.record(
                conn,
                "message",
                item_id,
                taint.UNTRUSTED,
                source_event_id=external_id,
            )
        elif kind == "task":
            inserted_task = conn.execute(
                """
                INSERT OR IGNORE INTO tasks(
                    id, title, status, due, source_run, created_at, updated_at,
                    external_id, connector
                ) VALUES(?, ?, ?, ?, NULL, ?, ?, ?, ?)
                """,
                (
                    item_id,
                    payload.get("title", ""),
                    payload.get("status", "open"),
                    payload.get("due"),
                    utc_now(),
                    utc_now(),
                    external_id,
                    connector_id,
                ),
            )
            if inserted_task.rowcount:
                syncops.record_row(conn, "tasks", item_id, "add")
    removed = 0
    # Only a pass that saw the whole provider queue may delete: a full page or
    # a truncated window leaves the rows GitHub did not list this time intact.
    explicit_complete = hasattr(listing, "complete")
    if reconcile and complete and (explicit_complete or len(listing) <= len(items)):
        current = {item["external_id"] for item in listing}
        for external_id in sorted(stored - current):
            existing = conn.execute(
                "SELECT kind FROM connector_items "
                "WHERE connector = ? AND external_id = ?",
                (connector_id, external_id),
            ).fetchone()
            if existing is None:
                continue
            conn.execute(
                "DELETE FROM connector_items "
                "WHERE connector = ? AND external_id = ?",
                (connector_id, external_id),
            )
            if existing["kind"] == "message":
                conn.execute(
                    "DELETE FROM messages WHERE id = ?",
                    (_det_id("{}:{}".format(connector_id, external_id)),),
                )
            removed += 1

    # A task listing that failed its own page walk reports no clean boundary and
    # only advances the watermark on the page-one pass it did complete.
    start = getattr(listing, "resume_from", "")
    # The watermark is the newest stored row, and every row above it was stored
    # by this pass, so moving it forward cannot hide anything: rows below it are
    # the drain's job, and the floor keys are what keep them reachable. A
    # malformed page is different: the pass took no boundary, so neither the
    # floor nor the page token is rewritten (the drain state stays where the
    # last clean pass left it).
    if newest is not None and (complete or (capped and not start)):
        # A page-one pass stores the feed's newest row, so the watermark may move
        # to it; every row above it is stored and the rows below it are reachable
        # through the persisted floor. A drain pass (a non-empty start) never
        # moves the watermark: its rows are older than the one already stored,
        # and a malformed page never moves it either, because the rows it could
        # not read sit below the value it would write.
        stored_cursor = _feishu_task_cursor(state)
        if stored_cursor is None or (newest[0], newest[2]) > stored_cursor:
            _store_task_cursor(state, newest[1], newest[2])
    cap_hit = False
    if isinstance(listing, _TaskListing):
        # Only a row this pass actually stored can become the next floor; a pass
        # that stored nothing keeps the floor the drain came in with.
        floor_next = oldest
        page_token = _task_resume_page(listing, limit)
        left = len(listing) - len(items)
        if not complete and not capped:
            # A malformed page is not a boundary: the pages past it were never
            # read and sit after every row of this window, so neither the floor
            # nor the page token may be rewritten.
            cap_hit = False
        elif page_token is None:
            # The drain reached the oldest page with nothing left waiting: the
            # next sync starts a fresh newest-first pass at page one.
            _store_task_page(state, "")
            _store_task_floor(state, None)
        else:
            # "" is page one, not "no page": the floor says the drain continues,
            # so the next pass asks for that page again and skips the rows it
            # already has with the floor filter.
            _store_task_page(state, page_token)
            if floor_next is not None:
                _store_task_floor(state, floor_next)
        # A page cap is worth reporting only when rows are actually left for the
        # next sync; a pass that stored nothing has no rest to promise.
        cap_hit = bool(inserted) and (
            left > 0 or (capped and page_token is not None)
        )
    elif capped or (reconcile and len(listing) > len(items)):
        # A bound the listing itself declares - an adapter's page cap, its detail
        # budget, a legacy scan budget - hid rows this pass never stored, so the
        # mirror must not look complete whether or not the spec reconciles; the
        # provider window or the engine slice may also hide rows this pass did
        # not store. The engine slice alone is a cap only for a reconciling
        # connector, whose deletions depend on it.
        cap_hit = True
    # Why the pass stopped short, in the vocabulary the consumers render: the
    # engine window (a later sync re-slices the same listing from the top), a
    # provider page that resumes, the scan budget, or the document cap. The
    # adapter declares the bound it hit when it knows; the rest is the window.
    cap_reason: Optional[str] = None
    cap_resumes = False
    cap_limit: Optional[int] = None
    if cap_hit:
        declared = getattr(listing, "cap_reason", None)
        if isinstance(listing, _TaskListing):
            # Feishu tasks persist a page token and a floor, so the next sync
            # continues the drain whether a page or the window cut this one;
            # the page case keeps the wording it always had.
            cap_reason = "page" if capped else "window"
            cap_resumes = True
            cap_limit = limit if cap_reason == "window" else None
        elif declared:
            cap_reason = str(declared)
            # An adapter that declares a reason may also declare its own limit;
            # the constants below are only the fallback for the ones that do not.
            declared_limit = getattr(listing, "cap_limit", None)
            if declared_limit is not None:
                cap_limit = int(declared_limit)
            else:
                cap_limit = {
                    "scan_budget": FILES_MAX_SCANNED,
                    "document_cap": FILES_MAX_DOCUMENTS,
                }.get(cap_reason)
        else:
            cap_reason = "window"
            cap_limit = limit
    # Cursor and rows commit together: a watermark that moved past a row whose
    # insert failed would skip that task forever.
    save_state(conn, connector_id, state)
    conn.execute(
        "UPDATE connectors SET last_sync = ?, error = NULL WHERE id = ?",
        (utc_now(), connector_id),
    )
    conn.commit()
    return _sync_receipt(conn, connector_id, items, inserted, updated, removed,
                         cap_hit, cap_reason, cap_resumes, cap_limit)


def _sync_receipt(conn, connector_id, items, inserted, updated, removed,
                  cap_hit, cap_reason, cap_resumes, cap_limit):
    obs.incr(conn, "connector.items.synced", inserted)
    obs.audit(
        conn,
        "connector.synced",
        actor="agent",
        target=connector_id,
        detail={
            "items": inserted,
            "updated": updated,
            "removed": removed,
            "cap_hit": cap_hit,
            "cap_reason": cap_reason,
            "cap_resumes": cap_resumes,
            "cap_limit": cap_limit,
        },
    )
    return {
        "id": connector_id,
        "items": len(items),
        "inserted": inserted,
        "updated": updated,
        "removed": removed,
        "cap_hit": cap_hit,
        "cap_reason": cap_reason,
        "cap_resumes": cap_resumes,
        "cap_limit": cap_limit,
    }


def cap_notice(result: Dict[str, Any]) -> str:
    """One sentence naming the bound that stopped a sync and its remedy.

    The three consumers (tool summary, ``dt connector sync``, the UI flash) all
    render this, so a window cut can never be described as a page a later sync
    would resume: for ``local.files`` the walk restarts from the top, and the
    only way to index the tail is to raise the window. An adapter that knows its
    own bound (the scan budget, the document cap, the page cap, the message
    detail budget) declares it on the listing, and that bound is the one named
    here.
    """
    reason = str(result.get("cap_reason") or "")
    limit = result.get("cap_limit")
    if reason == "page":
        return "page cap reached, more on the next sync"
    if reason == "scan_budget":
        return (
            "the {}-entry scan budget stopped the walk; narrow the directory so "
            "the rest is indexed".format(limit)
        )
    if reason == "document_cap":
        return (
            "the {}-document cap stopped the pass; split the directory so the "
            "rest is indexed".format(limit)
        )
    if reason == "window" and result.get("cap_resumes"):
        # A listing that persists a resume point drains on its own; raising the
        # window would only make the pass larger, not reach the tail.
        return (
            "the connector.max_items window ({}) cut this pass; the next sync "
            "continues the drain".format(limit)
        )
    if reason == "window":
        return (
            "the connector.max_items window ({}) cut the listing; raise it to "
            "index the rest".format(limit)
        )
    if reason == "pages":
        # A page walk that restarts at page one every sync cannot reach the tail
        # by widening the window; the page constant is the bound that stopped it,
        # whichever provider's walk it is.
        return (
            "the {}-page cap stopped the pass; the next sync starts at page one, "
            "so raising connector.max_items cannot reach the rest".format(limit)
        )
    if reason == "messages":
        # A detail budget spends one metadata read per message, so the ids past
        # it stay unindexed and the next sync starts at the newest unread one.
        return (
            "the {}-message detail budget stopped the pass; the rest of the "
            "inbox stays unindexed and the next sync starts at the newest "
            "unread message, so raising connector.max_items cannot reach the "
            "rest".format(limit)
        )
    if reason == "provider":
        return (
            "the provider advertised a next page this connector may not follow; "
            "the rest of the queue stays unindexed"
        )
    return "the pass was capped"


def list_items(conn: sqlite3.Connection, connector_id: str, kind: Optional[str] = None) -> List[Dict[str, Any]]:
    if kind:
        rows = conn.execute(
            "SELECT * FROM connector_items WHERE connector = ? AND kind = ? ORDER BY ts DESC",
            (connector_id, kind),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM connector_items WHERE connector = ? ORDER BY ts DESC",
            (connector_id,),
        ).fetchall()
    items = []
    for row in rows:
        item = row_to_dict(row)
        item["payload"] = json_load(item["payload"])
        items.append(item)
    return items


def list_messages(conn: sqlite3.Connection, limit: int = 20) -> List[Dict[str, Any]]:
    return [dict(row) for row in conn.execute(
        "SELECT * FROM messages ORDER BY ts DESC LIMIT ?", (limit,)
    ).fetchall()]

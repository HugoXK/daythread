"""Host-facing connector adapter protocol (#83, slice B).

A connector adapter is the in-process seam between one connector's provider
logic and the Daythread host.  The adapter owns *what* to ask the provider and
how to map its answers; the host owns *how* the request travels: transport,
egress policy, quota, tokens and audit.  Adapter code therefore never opens a
socket, never imports ``urllib`` and never reads a credential by itself.

The protocol is synchronous and has five entry points:

``manifest()``
    The connector's schema-v1 manifest dictionary, identical to the one the
    registry publishes (and therefore the same canonical digest).
``sync(ctx, cursor)``
    Fetch one full sync pass with the injected :class:`ConnectorContext` and
    the persisted cursor (an opaque ``dict``).  Returns a :class:`SyncResult`:
    a list of connector items carrying the pass flags and the *final* cursor.
    Provider pagination happens inside the adapter; a provider continuation
    cursor is followed until the provider reports the end, and a malformed
    cursor is a mapped :class:`ProviderError`, never a silent truncation.
``action(ctx, name, args)``
    Run one declared manifest action.  An action the manifest does not declare
    is refused with ``ValidationError`` before anything reaches the provider;
    invalid arguments are refused the same way.
``verify_webhook(ctx, headers, body)``
    Verify a signed delivery with the injected clock and webhook secret.  A
    valid delivery returns the documented event dictionary; a tampered body or
    signature raises :class:`InvalidWebhookSignature` (``invalid_signature``)
    and emits no event.
``health(ctx)``
    Report a structured status dictionary and never crash on a provider
    failure: ``{ok, connector, status, checked_at, error?}``.

``action_names()`` is the adapter's honest declaration of which actions it
implements; the conformance harness compares it two-way against ``manifest()``
so drift in either direction fails closed.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .errors import DaythreadError, InvalidSignature, ProviderError, ValidationError

#: A valid webhook delivery may be at most this many seconds from the clock.
WEBHOOK_MAX_AGE = 300
SIGNATURE_HEADER = "X-Daythread-Signature"
TIMESTAMP_HEADER = "X-Daythread-Timestamp"
WEBHOOK_SIGNATURE_PREFIX = "sha256="


#: A webhook delivery whose signature or freshness does not verify. It maps to
#: the existing ``invalid_signature`` catalog entry (shared with bundle
#: signatures, #84) so a caller can branch on the code, while still being a
#: ``ValidationError`` for the command boundary.
InvalidWebhookSignature = InvalidSignature


@dataclass
class ConnectorContext:
    """Everything the host injects into one adapter call.

    ``http`` is the host-owned transport seam: it accepts a URL plus the same
    keyword arguments as ``connectors._http_json`` (``method``, ``body``,
    ``extra_headers``, ``want_headers``) and returns parsed JSON (or a
    ``(payload, headers)`` pair when ``want_headers`` is true).  It already
    carries the credential, retries, quota accounting and error mapping, so
    the adapter never handles a token or a raw socket.  ``clock`` is callable
    and injected so tests and the conformance harness stay deterministic.
    """

    connector_id: str
    http: Callable[..., Any]
    clock: Callable[[], datetime]
    conn: Any = None
    home: Any = None
    webhook_secret: Optional[str] = None
    #: The host's ``connector.max_items`` window for this pass. A calendar
    #: adapter bounds its own pages with it: the host commits a calendar delta
    #: through ``_apply_calendar_delta`` instead of slicing the listing.
    max_items: int = 100

    def now(self) -> datetime:
        moment = self.clock()
        if moment.tzinfo is None:
            return moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc)


class SyncResult(list):
    """A full sync pass: the items plus what the host needs to persist.

    It is a ``list`` of connector items so the existing host dispatch can keep
    slicing and counting it unchanged.  ``complete``/``capped``/``cap_reason``/
    ``cap_limit`` mirror the flags built-in syncs already return; ``cursor`` is
    the final cursor the host persists for the next sync and ``next_cursor`` is
    the provider continuation cursor the protocol reports (``None`` once the
    provider has no more pages).
    """

    def __init__(
        self,
        items: List[Dict[str, Any]],
        *,
        complete: bool = True,
        capped: bool = False,
        pages: int = 1,
        cap_reason: Optional[str] = None,
        cap_limit: Optional[int] = None,
        cursor: Optional[Dict[str, Any]] = None,
        next_cursor: Optional[str] = None,
    ) -> None:
        super().__init__(items)
        self.complete = complete
        self.capped = capped
        self.pages = pages
        self.cap_reason = cap_reason
        self.cap_limit = cap_limit
        self.cursor = dict(cursor) if isinstance(cursor, dict) else {}
        self.next_cursor = next_cursor


class ConnectorAdapter:
    """Base class for a first-party or third-party connector adapter."""

    connector_id = ""

    def manifest(self) -> Dict[str, Any]:  # pragma: no cover - interface method
        raise NotImplementedError

    def action_names(self) -> List[str]:
        """The actions this adapter implements; defaults to its manifest."""
        manifest = self.manifest()
        actions = manifest.get("actions") if isinstance(manifest, dict) else None
        return [
            str(item.get("name"))
            for item in (actions or [])
            if isinstance(item, dict) and item.get("name")
        ]

    def sync(self, ctx: ConnectorContext, cursor: Dict[str, Any]) -> SyncResult:
        raise NotImplementedError  # pragma: no cover - interface method

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        raise NotImplementedError  # pragma: no cover - interface method

    def verify_webhook(
        self, ctx: ConnectorContext, headers: Any, body: bytes
    ) -> Dict[str, Any]:
        raise NotImplementedError  # pragma: no cover - interface method

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        raise NotImplementedError  # pragma: no cover - interface method


def _header(headers: Any, name: str) -> Optional[str]:
    """Read one header from a mapping or a request-like object, case-insensitively."""
    if headers is None:
        return None
    try:
        value = headers.get(name)
        if value is not None:
            return str(value)
    except AttributeError:
        pass
    lowered = name.lower()
    try:
        for key, value in headers.items():
            if str(key).lower() == lowered:
                return str(value)
    except (AttributeError, TypeError):
        return None
    return None


def _verify_signed_delivery(
    connector_id: str, ctx: ConnectorContext, headers: Any, body: bytes
) -> Dict[str, Any]:
    """Verify the documented generic signed delivery and return its event.

    Every network adapter verifies the same documented envelope — an HMAC over
    ``<timestamp>.<body>`` in ``X-Daythread-Signature`` against the injected
    clock and ``ctx.webhook_secret`` — so the check lives here instead of being
    copied per provider.  Only the ``connector`` field of the returned event
    differs, and a delivery that does not verify emits no event at all.
    """
    secret = ctx.webhook_secret
    if not secret:
        raise InvalidWebhookSignature("webhook secret is not configured")
    if not isinstance(body, (bytes, bytearray)):
        raise ValidationError("webhook body must be bytes")
    raw = bytes(body)
    timestamp = _header(headers, TIMESTAMP_HEADER)
    signature = _header(headers, SIGNATURE_HEADER)
    if not timestamp or not signature:
        raise InvalidWebhookSignature("webhook signature headers are missing")
    # Header values are attacker-controlled. Keep parsing strictly ASCII:
    # int() accepts non-ASCII decimal digits, and compare_digest raises on
    # non-ASCII strings; both must map to invalid_signature, never leak a
    # raw TypeError/UnicodeEncodeError to the caller.
    if not timestamp.isascii() or not timestamp.isdigit():
        raise InvalidWebhookSignature("webhook timestamp is malformed")
    try:
        moment = int(timestamp)
    except (TypeError, ValueError):
        raise InvalidWebhookSignature("webhook timestamp is malformed") from None
    if abs(int(ctx.now().timestamp()) - moment) > WEBHOOK_MAX_AGE:
        raise InvalidWebhookSignature("webhook timestamp is outside the allowed window")
    digest = hmac.new(
        str(secret).encode("utf-8"),
        timestamp.encode("ascii") + b"." + raw,
        hashlib.sha256,
    ).hexdigest()
    expected = (WEBHOOK_SIGNATURE_PREFIX + digest).encode("ascii")
    try:
        actual = signature.encode("utf-8")
    except (AttributeError, TypeError, UnicodeError):
        raise InvalidWebhookSignature("webhook signature does not verify") from None
    if not hmac.compare_digest(actual, expected):
        raise InvalidWebhookSignature("webhook signature does not verify")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValidationError("webhook payload is not valid JSON") from None
    if not isinstance(payload, dict):
        raise ValidationError("webhook payload must be a JSON object")
    event_name = _header(headers, "X-Daythread-Event") or str(
        payload.get("event") or "notification"
    )
    delivery_id = _header(headers, "X-Daythread-Delivery") or payload.get(
        "delivery_id"
    )
    return {
        "connector": connector_id,
        "event": event_name,
        "delivery_id": str(delivery_id) if delivery_id is not None else None,
        "verified": True,
        "payload": payload,
    }


def _probe_health(
    connector_id: str,
    ctx: ConnectorContext,
    url: str,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Probe one provider URL and report a structured status; never raises."""
    checked_at = ctx.now().isoformat()
    try:
        ctx.http(url, extra_headers=extra_headers)
    except DaythreadError as exc:
        return {
            "ok": False,
            "connector": connector_id,
            "status": "unhealthy",
            "checked_at": checked_at,
            "error": {
                "code": exc.code,
                "retryable": bool(exc.retryable),
                "message": str(exc),
            },
        }
    return {
        "ok": True,
        "connector": connector_id,
        "status": "healthy",
        "checked_at": checked_at,
    }


def _json_object(payload: Any, what: str) -> Dict[str, Any]:
    """A provider answer that must be a JSON object, mapped when it is not."""
    if not isinstance(payload, dict):
        raise ProviderError("provider returned a malformed {} payload".format(what))
    return payload


def _continuation(
    payload: Dict[str, Any], field: str, connector_id: str
) -> Optional[str]:
    """The provider continuation token, or ``None`` when the feed ended.

    A field the provider sent that is not a usable string token is a malformed
    cursor: following it would ask for a page the provider never meant, and
    dropping it would look like the end of the feed, so it surfaces as the
    mapped provider error instead of a silent truncation.
    """
    if field not in payload:
        return None
    value = payload[field]
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ProviderError(
            "provider returned a malformed {} continuation for {}".format(
                field, connector_id
            )
        )
    return value


class GitHubNotificationsAdapter(ConnectorAdapter):
    """The ``github.notifications`` built-in routed through the protocol.

    The provider logic and item mapping are the ones the connector shipped
    before slice B; only the transport is now the injected ``ctx.http`` seam
    and the pass returns a :class:`SyncResult`.  All wire parsing stays here,
    so the adapter never imports ``urllib`` and the host keeps tokens, quota
    and error mapping.
    """

    connector_id = "github.notifications"
    ACTIONS = ("list_notifications",)

    def manifest(self) -> Dict[str, Any]:
        return {
            "id": "github.notifications",
            "name": "GitHub Notifications",
            "version": "1.0.0",
            "auth": "oauth2",
            "scopes": ["notifications"],
            "actions": [{"name": "list_notifications", "risk": "read"}],
            "description": "Read unread GitHub notification threads (read-only).",
            "oauth_provider": "github",
            "local_path": "file",
        }

    def action_names(self) -> List[str]:
        return list(self.ACTIONS)

    def sync(
        self, ctx: ConnectorContext, cursor: Dict[str, Any]
    ) -> SyncResult:
        from . import connectors as host

        now = ctx.now()
        threads: List[Any] = []
        pages = 0
        next_url: Optional[str] = (
            host.GITHUB_API
            + "/notifications?all=false&per_page={}".format(host.GITHUB_PAGE_SIZE)
        )
        complete = False
        cap_reason: Optional[str] = None
        cap_limit: Optional[int] = None
        while next_url is not None:
            payload, headers = ctx.http(
                next_url,
                extra_headers=host.GITHUB_HEADERS,
                want_headers=True,
            )
            page = host._json_list(payload)
            threads.extend(page)
            pages += 1
            link = headers.get("link", "")
            candidate = host._github_next_url(link)
            if len(page) < host.GITHUB_PAGE_SIZE:
                complete = True
                break
            if candidate and pages < host.GITHUB_MAX_PAGES:
                next_url = candidate
                continue
            if host._github_advertises_next(link) and not host.GITHUB_NEXT_LINK_RE.search(
                link or ""
            ):
                # The provider claimed a next page without a parseable cursor.
                # Dropping it would look like the end of the feed, so surface
                # the malformed cursor as the mapped provider error instead.
                raise ProviderError(
                    "provider returned a malformed pagination cursor in Link header"
                )
            # A full page that advertises a next page we may not follow (foreign
            # host or page cap) means more threads remain. A full page whose
            # Link header names only prev/first is the provider's last page.
            # Missing header information proves nothing, so the pass stays
            # incomplete.
            complete = bool(headers) and not host._github_advertises_next(link)
            if not complete:
                if candidate:
                    cap_reason, cap_limit = "pages", host.GITHUB_MAX_PAGES
                elif host._github_advertises_next(link):
                    cap_reason = "provider"
            break
        items: List[Dict[str, Any]] = []
        for thread in threads:
            if not isinstance(thread, dict) or thread.get("id") is None:
                continue
            if thread.get("unread") is False:
                continue
            subject = (
                thread.get("subject") if isinstance(thread.get("subject"), dict) else {}
            )
            repository = (
                thread.get("repository")
                if isinstance(thread.get("repository"), dict)
                else {}
            )
            repo = host._github_repo_name(repository.get("full_name"))
            reason = str(thread.get("reason") or "").strip()
            subject_type = str(subject.get("type") or "").strip()
            body = host._github_web_url(subject.get("url")) or str(
                repository.get("html_url") or ""
            )
            items.append(
                {
                    "kind": "message",
                    "external_id": "notification:{}".format(thread.get("id")),
                    "payload": {
                        "sender": repo or "GitHub",
                        "subject": str(subject.get("title") or "").strip()
                        or "GitHub notification",
                        "snippet": " · ".join(
                            part for part in (reason, subject_type) if part
                        )
                        or "notification",
                        "body": body,
                        "ts": thread.get("updated_at") or now.isoformat(),
                        "unread": True,
                        "subject_type": subject_type,
                    },
                }
            )
        return SyncResult(
            items,
            complete=complete,
            capped=not complete,
            pages=pages,
            cap_reason=cap_reason,
            cap_limit=cap_limit,
            cursor={},
            next_cursor=None,
        )

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        if name not in self.ACTIONS:
            raise ValidationError("unknown action {} for {}".format(name, self.connector_id))
        if not isinstance(args, dict):
            raise ValidationError("arguments must be an object")
        if ctx.conn is None:
            raise ValidationError("connector storage is unavailable for {}".format(name))
        items = host.list_items(ctx.conn, self.connector_id, kind="message")
        return {"items": items, "count": len(items)}

    def verify_webhook(
        self, ctx: ConnectorContext, headers: Any, body: bytes
    ) -> Dict[str, Any]:
        return _verify_signed_delivery(self.connector_id, ctx, headers, body)

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        from . import connectors as host

        return _probe_health(
            self.connector_id,
            ctx,
            host.GITHUB_API + "/notifications?all=false&per_page=1",
            extra_headers=host.GITHUB_HEADERS,
        )


class _LocalAdapter(ConnectorAdapter):
    """A local-folder adapter on the same protocol as a network connector.

    Local connectors have no token, no egress and no webhook.  Their provider
    seam is the configured filesystem path from ``ctx.conn``; the path checks
    still run before any reader, and the host still owns storage, taint and
    cursors.  The cursor keeps the configured path so a direct reuse of an
    already-persisted cursor behaves like the pre-adapter implementation.
    """

    ACTIONS: tuple = ()

    def manifest(self) -> Dict[str, Any]:
        from . import connectors as host

        # Return a copy, not the registry object: a mutated declaration in an
        # adapter can never change what the host publishes.
        return copy.deepcopy(host.manifest(self.connector_id))

    def action_names(self) -> List[str]:
        return list(self.ACTIONS)

    def _state(
        self, ctx: ConnectorContext, cursor: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        state = dict(cursor or {})
        raw = str(state.get("path") or "").strip()
        if not raw and ctx.conn is not None:
            raw = str(host._local_connector_path(ctx.conn, self.connector_id))
        if raw:
            if ".." in Path(raw).parts:
                raise ValidationError(
                    "connector {} path must not contain '..': {!r}".format(
                        self.connector_id, raw
                    )
                )
            state["path"] = raw
        return state

    def sync(
        self, ctx: ConnectorContext, cursor: Dict[str, Any]
    ) -> SyncResult:
        state = self._state(ctx, cursor)
        listing = self._run_sync(ctx, state)
        result = SyncResult(
            list(listing),
            complete=bool(getattr(listing, "complete", True)),
            capped=bool(getattr(listing, "capped", False)),
            cap_reason=getattr(listing, "cap_reason", None),
            cap_limit=getattr(listing, "cap_limit", None),
            cursor=state,
        )
        if hasattr(listing, "unread_ids"):
            # Maildir drops rows already stored before this pass; the host's
            # filter reads this attribute from the listing it is handed.
            result.unread_ids = frozenset(listing.unread_ids)
        return result

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        if name not in self.ACTIONS:
            raise ValidationError(
                "unknown action {} for {} (available: {})".format(
                    name, self.connector_id, ", ".join(self.ACTIONS)
                )
            )
        if not isinstance(args, dict):
            raise ValidationError("arguments must be an object")
        if ctx.conn is None:
            raise ValidationError(
                "connector {} action requires a database connection".format(
                    self.connector_id
                )
            )
        return self._run_action(ctx, name, args)

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        from . import connectors as host

        checked_at = ctx.now().isoformat()
        try:
            if ctx.conn is None:
                raise ValidationError(
                    "connector {} health requires a database connection".format(
                        self.connector_id
                    )
                )
            path = host._local_connector_path(ctx.conn, self.connector_id)
            if ".." in Path(str(path)).parts:
                raise ValidationError(
                    "connector {} path must not contain '..': {!r}".format(
                        self.connector_id, str(path)
                    )
                )
            self._check_path(host, path)
        except DaythreadError as exc:
            return {
                "ok": False,
                "connector": self.connector_id,
                "status": "unhealthy",
                "checked_at": checked_at,
                "error": {
                    "code": exc.code,
                    "retryable": bool(exc.retryable),
                    "message": str(exc),
                },
            }
        return {
            "ok": True,
            "connector": self.connector_id,
            "status": "healthy",
            "checked_at": checked_at,
        }

    def _check_path(self, host: Any, path: Path) -> None:
        raise NotImplementedError  # pragma: no cover - subclass contract

    def _run_sync(
        self, ctx: ConnectorContext, state: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        raise NotImplementedError  # pragma: no cover - subclass contract

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        raise NotImplementedError  # pragma: no cover - subclass contract


class LocalIcsAdapter(_LocalAdapter):
    """Read a local iCalendar file; no socket and no OAuth."""

    connector_id = "local.ics"
    ACTIONS = ("list_events",)

    def _check_path(self, host: Any, path: Path) -> None:
        host._require_local_feed_file(path, self.connector_id)

    def _run_sync(
        self, ctx: ConnectorContext, state: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        from . import connectors as host

        return host._local_ics_pass(ctx.now(), state=state)

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        return host._action_local_ics_list_events_pass(
            ctx.conn, ctx.home, None, args, None
        )


class LocalMaildirAdapter(_LocalAdapter):
    """Read a local Maildir without a send or an attachment body."""

    connector_id = "local.maildir"
    ACTIONS = ("list_messages",)

    def _check_path(self, host: Any, path: Path) -> None:
        host._require_local_maildir(path, self.connector_id)

    def _run_sync(
        self, ctx: ConnectorContext, state: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        from . import connectors as host

        return host._local_maildir_pass(ctx.now(), state=state)

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        return host._action_local_maildir_list_messages_pass(
            ctx.conn, ctx.home, None, args, None
        )


class LocalFilesAdapter(_LocalAdapter):
    """Index local Markdown and text notes from a configured directory."""

    connector_id = "local.files"
    ACTIONS = ("list_documents",)

    def _check_path(self, host: Any, path: Path) -> None:
        host._require_local_directory(path, self.connector_id, "notes")

    def _run_sync(
        self, ctx: ConnectorContext, state: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        from . import connectors as host

        return host._local_files_pass(ctx.now(), state=state)

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        return host._action_local_files_list_documents_pass(
            ctx.conn, ctx.home, None, args, None
        )


class LocalRssAdapter(_LocalAdapter):
    """Read entries from a local RSS 2.0 or Atom file; no socket."""

    connector_id = "local.rss"
    ACTIONS = ("list_entries",)

    def _check_path(self, host: Any, path: Path) -> None:
        host._require_local_feed_file(path, self.connector_id)

    def _run_sync(
        self, ctx: ConnectorContext, state: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        from . import connectors as host

        return host._sync_local_rss(ctx.now(), state=state)

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        return host._action_local_rss_list_entries(
            ctx.conn, ctx.home, None, args, None
        )


class LocalWeatherAdapter(_LocalAdapter):
    """Read a local forecast JSON cache; no network or location lookup."""

    connector_id = "local.weather"
    ACTIONS = ("list_forecast",)

    def _check_path(self, host: Any, path: Path) -> None:
        host._require_local_feed_file(path, self.connector_id)

    def _run_sync(
        self, ctx: ConnectorContext, state: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        from . import connectors as host

        return host._sync_local_weather(ctx.now(), state=state)

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        return host._action_local_weather_list_forecast(
            ctx.conn, ctx.home, None, args, None
        )


class LocalGitAdapter(_LocalAdapter):
    """Read recent commits from a local Git repository; never push or hook."""

    connector_id = "local.git"
    ACTIONS = ("list_commits",)

    def _check_path(self, host: Any, path: Path) -> None:
        host._require_local_git_repo(path, self.connector_id)

    def _run_sync(
        self, ctx: ConnectorContext, state: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        from . import connectors as host

        return host._sync_local_git(ctx.now(), state=state)

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        return host._action_local_git_list_commits(
            ctx.conn, ctx.home, None, args, None
        )


class _OfflineMockAdapter(ConnectorAdapter):
    """A deterministic development provider on the same protocol.

    No token, egress, webhook or cursor of its own: the pass is a pure function
    of the injected clock, the cursor is handed back unchanged, and the manifest
    and item mapping stay the registry's.
    """

    ACTIONS: tuple = ()

    def manifest(self) -> Dict[str, Any]:
        from . import connectors as host

        # A copy, not the registry object: a mutated declaration in an adapter
        # can never change what the host publishes.
        return copy.deepcopy(host.manifest(self.connector_id))

    def action_names(self) -> List[str]:
        return list(self.ACTIONS)

    def sync(
        self, ctx: ConnectorContext, cursor: Dict[str, Any]
    ) -> SyncResult:
        state = dict(cursor or {})
        listing = self._run_sync(ctx)
        return SyncResult(
            list(listing),
            complete=True,
            capped=False,
            pages=1,
            cursor=state,
            next_cursor=None,
        )

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        if name not in self.ACTIONS:
            raise ValidationError(
                "unknown action {} for {} (available: {})".format(
                    name, self.connector_id, ", ".join(self.ACTIONS)
                )
            )
        if not isinstance(args, dict):
            raise ValidationError("arguments must be an object")
        return self._run_action(ctx, name, args)

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        # A mock provider cannot fail: there is no transport to probe and no
        # configured path to check, so the honest status is a healthy one.
        return {
            "ok": True,
            "connector": self.connector_id,
            "status": "healthy",
            "checked_at": ctx.now().isoformat(),
        }

    def _run_sync(self, ctx: ConnectorContext) -> List[Dict[str, Any]]:
        raise NotImplementedError  # pragma: no cover - subclass contract

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        raise NotImplementedError  # pragma: no cover - subclass contract


class MockGcalAdapter(_OfflineMockAdapter):
    """The deterministic mock calendar on the protocol; no socket, no token."""

    connector_id = "mock.gcal"
    ACTIONS = ("list_events", "write_note")

    def _run_sync(self, ctx: ConnectorContext) -> List[Dict[str, Any]]:
        from . import connectors as host

        # The injected clock's value, not ctx.now(): parity keeps the offset.
        return host._sync_gcal(ctx.clock())

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        if name == "list_events":
            if ctx.conn is None:
                raise ValidationError(
                    "connector mock.gcal list_events requires a database connection"
                )
            items = host.list_items(ctx.conn, self.connector_id, kind="calendar")
            return {"items": items, "count": len(items)}
        if ctx.home is None:
            raise ValidationError(
                "connector mock.gcal write_note requires a home directory"
            )
        return host._action_mock_write_note(ctx.conn, ctx.home, None, args, None)


class MockGmailAdapter(_OfflineMockAdapter):
    """The deterministic mock mail provider on the protocol; no socket."""

    connector_id = "mock.gmail"
    ACTIONS = ("list_messages",)

    def _run_sync(self, ctx: ConnectorContext) -> List[Dict[str, Any]]:
        from . import connectors as host

        return host._sync_gmail(ctx.clock())

    def _run_action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        if ctx.conn is None:
            raise ValidationError(
                "connector mock.gmail list_messages requires a database connection"
            )
        items = host.list_items(ctx.conn, self.connector_id, kind="message")
        return {"items": items, "count": len(items)}


class GoogleGmailAdapter(ConnectorAdapter):
    """The ``google.gmail`` built-in routed through the protocol.

    The list walk, the per-message metadata read and the item mapping are the
    ones the connector shipped before this slice; the result declares the two
    bounds it can hit — the page cap and the ten-message detail budget — instead
    of reporting a truncated pass as complete, and a continuation the provider
    sent that is not a usable token is a mapped provider error rather than a
    truncated inbox.
    """

    connector_id = "google.gmail"
    ACTIONS = ("list_messages", "create_draft", "send")
    LIST_URL = (
        "https://gmail.googleapis.com/gmail/v1/users/me/messages"
        "?maxResults=10&q=is%3Aunread"
    )
    DETAIL_URL = (
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/{}"
        "?format=metadata&metadataHeaders=From&metadataHeaders=Subject"
    )
    HEALTH_URL = (
        "https://gmail.googleapis.com/gmail/v1/users/me/messages"
        "?maxResults=1&q=is%3Aunread"
    )
    DRAFTS_URL = "https://gmail.googleapis.com/gmail/v1/users/me/drafts"
    SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
    DETAIL_LIMIT = 10

    def manifest(self) -> Dict[str, Any]:
        from . import connectors as host

        # A copy, not the registry object: a mutated declaration in an adapter
        # can never change what the host publishes.
        return copy.deepcopy(host.manifest(self.connector_id))

    def action_names(self) -> List[str]:
        return list(self.ACTIONS)

    def sync(self, ctx: ConnectorContext, cursor: Dict[str, Any]) -> SyncResult:
        from . import connectors as host

        state = dict(cursor or {})
        # The injected clock's value, not ctx.now(): the legacy pass stamps a
        # message that carries no internalDate with the caller's moment.
        now = ctx.clock()
        messages: List[Any] = []
        pages = 0
        page_token: Optional[str] = None
        next_cursor: Optional[str] = None
        while True:
            url = self.LIST_URL
            if page_token:
                url += "&pageToken={}".format(host._quote_param(page_token))
            listing = _json_object(ctx.http(url), "google.gmail message list")
            pages += 1
            # A missing key is an empty inbox; a key the provider sent that is
            # not a list (including an explicit null) is a malformed answer,
            # never an empty page that looks like the end of the feed.
            batch = listing.get("messages", [])
            if not isinstance(batch, list):
                raise ProviderError(
                    "provider returned a malformed google.gmail message list"
                )
            messages.extend(batch)
            page_token = _continuation(listing, "nextPageToken", self.connector_id)
            if page_token is None:
                break
            if pages >= host.MAX_PAGES:
                next_cursor = page_token
                break
        items: List[Dict[str, Any]] = []
        for message in messages[: self.DETAIL_LIMIT]:
            record = _json_object(message, "google.gmail message")
            message_id = str(record.get("id", ""))
            if not message_id:
                continue
            detail = _json_object(
                ctx.http(self.DETAIL_URL.format(host._quote_param(message_id))),
                "google.gmail message detail",
            )
            items.append(self._item(detail, message_id, now))
        page_capped = next_cursor is not None
        detail_capped = len(messages) > self.DETAIL_LIMIT
        capped = page_capped or detail_capped
        return SyncResult(
            items,
            complete=not capped,
            capped=capped,
            pages=pages,
            cap_reason=(
                "pages"
                if page_capped
                else ("messages" if detail_capped else None)
            ),
            cap_limit=(
                host.MAX_PAGES
                if page_capped
                else (self.DETAIL_LIMIT if detail_capped else None)
            ),
            cursor=state,
            next_cursor=next_cursor,
        )

    def _item(
        self, detail: Dict[str, Any], message_id: str, now: datetime
    ) -> Dict[str, Any]:
        payload = _json_object(
            detail.get("payload") or {}, "google.gmail message payload"
        )
        raw_headers = payload.get("headers", [])
        if not isinstance(raw_headers, list):
            raise ProviderError(
                "provider returned malformed google.gmail message headers"
            )
        headers: Dict[str, Any] = {}
        for header in raw_headers:
            record = _json_object(header, "google.gmail message header")
            headers[str(record.get("name") or "").lower()] = record.get("value", "")
        timestamp = now.isoformat()
        internal = detail.get("internalDate")
        if internal:
            try:
                timestamp = datetime.fromtimestamp(
                    int(internal) / 1000.0, tz=timezone.utc
                ).isoformat()
            except (TypeError, ValueError, OSError):
                pass
        return {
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

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        if name not in self.ACTIONS:
            raise ValidationError(
                "unknown action {} for {} (available: {})".format(
                    name, self.connector_id, ", ".join(self.ACTIONS)
                )
            )
        if not isinstance(args, dict):
            raise ValidationError("arguments must be an object")
        if name == "list_messages":
            if ctx.conn is None:
                raise ValidationError(
                    "connector {} list_messages requires a database connection".format(
                        self.connector_id
                    )
                )
            items = host.list_items(ctx.conn, self.connector_id, kind="message")
            return {"items": items, "count": len(items)}
        # The raw RFC 822 message is encoded by the host helper the pre-adapter
        # handler used, so a draft or a send carries byte-identical bytes.
        raw = host._raw_email(args)
        if name == "create_draft":
            return ctx.http(
                self.DRAFTS_URL, method="POST", body={"message": {"raw": raw}}
            )
        return ctx.http(self.SEND_URL, method="POST", body={"raw": raw})

    def verify_webhook(
        self, ctx: ConnectorContext, headers: Any, body: bytes
    ) -> Dict[str, Any]:
        return _verify_signed_delivery(self.connector_id, ctx, headers, body)

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        return _probe_health(self.connector_id, ctx, self.HEALTH_URL)


class MicrosoftMailAdapter(ConnectorAdapter):
    """The ``microsoft.mail`` built-in routed through the protocol.

    The delta walk, the item mapping and the stored delta link are the ones the
    connector shipped before this slice; the pass now declares the page cap it
    can hit instead of reporting a truncated mailbox as complete, and a
    continuation the provider sent that is not a usable link is a mapped
    provider error rather than a page dropped in silence.
    """

    connector_id = "microsoft.mail"
    ACTIONS = ("list_messages", "create_draft", "send")
    LIST_URL = (
        "https://graph.microsoft.com/v1.0/me/messages/delta?$top=10"
        "&$select=id,from,subject,bodyPreview,receivedDateTime"
    )
    HEALTH_URL = (
        "https://graph.microsoft.com/v1.0/me/messages/delta?$top=1&$select=id"
    )
    DRAFTS_URL = "https://graph.microsoft.com/v1.0/me/messages"
    SEND_URL = "https://graph.microsoft.com/v1.0/me/sendMail"
    DELTA_KEY = "mail_delta"

    def manifest(self) -> Dict[str, Any]:
        from . import connectors as host

        # A copy, not the registry object: a mutated declaration in an adapter
        # can never change what the host publishes.
        return copy.deepcopy(host.manifest(self.connector_id))

    def action_names(self) -> List[str]:
        return list(self.ACTIONS)

    def sync(self, ctx: ConnectorContext, cursor: Dict[str, Any]) -> SyncResult:
        state = dict(cursor or {})
        try:
            return self._walk(ctx, state)
        except ProviderError as exc:
            # Graph answers an expired delta link with 410 Gone, and the legacy
            # pass dropped the stored link and walked the initial URL again.
            # One retry only: a provider that keeps answering 410 must surface.
            if state.get(self.DELTA_KEY) and (
                "410" in str(exc) or "resync" in str(exc).lower()
            ):
                state.pop(self.DELTA_KEY, None)
                return self._walk(ctx, state)
            raise

    def _walk(self, ctx: ConnectorContext, state: Dict[str, Any]) -> SyncResult:
        from . import connectors as host

        # The injected clock's value, not ctx.now(): the legacy pass stamps a
        # message that carries no receivedDateTime with the caller's moment.
        now = ctx.clock()
        items: List[Dict[str, Any]] = []
        pages = 0
        next_cursor: Optional[str] = None
        # A stored link is provider-controlled text too: it is validated before
        # it becomes a request, exactly like a link in a fresh answer.
        stored = state.get(self.DELTA_KEY)
        url = self.LIST_URL if stored is None else host._graph_url(stored)
        while True:
            data = _json_object(ctx.http(url), "microsoft.mail delta page")
            pages += 1
            # A missing key is an empty mailbox; a key the provider sent that is
            # not a list (including an explicit null) is a malformed answer,
            # never an empty page that looks like the end of the feed.
            batch = data.get("value", [])
            if not isinstance(batch, list):
                raise ProviderError(
                    "provider returned a malformed microsoft.mail delta page"
                )
            for message in batch:
                record = _json_object(message, "microsoft.mail message")
                if record.get("@removed"):
                    continue
                items.append(self._item(record, now))
            delta = data.get("@odata.deltaLink")
            if delta is not None:
                state[self.DELTA_KEY] = host._graph_url(delta)
            following = _continuation(data, "@odata.nextLink", self.connector_id)
            if following is None:
                break
            # The bearer token travels with this URL, so a link on any host other
            # than graph.microsoft.com is a mapped error, never a request.
            following = host._graph_url(following)
            if pages >= host.MAX_PAGES:
                next_cursor = following
                break
            url = following
        capped = next_cursor is not None
        return SyncResult(
            items,
            complete=not capped,
            capped=capped,
            pages=pages,
            cap_reason="pages" if capped else None,
            cap_limit=host.MAX_PAGES if capped else None,
            cursor=state,
            next_cursor=next_cursor,
        )

    def _item(self, record: Dict[str, Any], now: datetime) -> Dict[str, Any]:
        sender = _json_object(record.get("from") or {}, "microsoft.mail sender")
        address = _json_object(
            sender.get("emailAddress") or {}, "microsoft.mail sender address"
        )
        return {
            "kind": "message",
            "external_id": str(record.get("id", "")),
            "payload": {
                "sender": address.get("address", ""),
                "subject": record.get("subject", ""),
                "snippet": record.get("bodyPreview", ""),
                "body": record.get("bodyPreview", ""),
                "ts": record.get("receivedDateTime") or now.isoformat(),
            },
        }

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        if name not in self.ACTIONS:
            raise ValidationError(
                "unknown action {} for {} (available: {})".format(
                    name, self.connector_id, ", ".join(self.ACTIONS)
                )
            )
        if not isinstance(args, dict):
            raise ValidationError("arguments must be an object")
        if name == "list_messages":
            if ctx.conn is None:
                raise ValidationError(
                    "connector {} list_messages requires a database connection".format(
                        self.connector_id
                    )
                )
            items = host.list_items(ctx.conn, self.connector_id, kind="message")
            return {"items": items, "count": len(items)}
        # The Graph message body is the shape the pre-adapter handler posted, so
        # a draft or a send carries byte-identical bytes.
        to = str(args.get("to", "")).strip()
        if not to:
            raise ValidationError("to is required")
        message = {
            "subject": str(args.get("subject", "")),
            "body": {"contentType": "Text", "content": str(args.get("body", ""))},
            "toRecipients": [{"emailAddress": {"address": to}}],
        }
        if name == "create_draft":
            return ctx.http(self.DRAFTS_URL, method="POST", body=message)
        return ctx.http(
            self.SEND_URL,
            method="POST",
            body={"message": message, "saveToSentItems": True},
        )

    def verify_webhook(
        self, ctx: ConnectorContext, headers: Any, body: bytes
    ) -> Dict[str, Any]:
        return _verify_signed_delivery(self.connector_id, ctx, headers, body)

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        return _probe_health(self.connector_id, ctx, self.HEALTH_URL)


class MicrosoftCalendarAdapter(ConnectorAdapter):
    """The ``microsoft.calendar`` built-in routed through the protocol.

    The delta walk, the ``Prefer`` header, the initial date window, the change
    mapping and the stored ``calendar_delta`` / ``calendar_page`` keys are the
    ones the connector shipped; only the transport is now the injected
    ``ctx.http`` seam. A continuation or delta link that is not on the
    calendarView delta endpoint is a mapped provider error, never a request that
    would carry the connector bearer token to another host.
    """

    connector_id = "microsoft.calendar"
    ACTIONS = ("list_events", "create_event", "move_event")
    ENDPOINT = "https://graph.microsoft.com/v1.0/me/calendarView/delta"
    # The delta endpoint refuses $top and needs a date window, so the probe is
    # the cheap default-calendar read the same Calendars scope already allows.
    HEALTH_URL = "https://graph.microsoft.com/v1.0/me/calendar"
    CREATE_URL = "https://graph.microsoft.com/v1.0/me/events"
    MOVE_URL = "https://graph.microsoft.com/v1.0/me/events/{}"
    DELTA_KEY = "calendar_delta"
    PAGE_KEY = "calendar_page"
    MAX_PAGE_SIZE = 25

    def manifest(self) -> Dict[str, Any]:
        from . import connectors as host

        # A copy, not the registry object: a mutated declaration in an adapter
        # can never change what the host publishes.
        return copy.deepcopy(host.manifest(self.connector_id))

    def action_names(self) -> List[str]:
        return list(self.ACTIONS)

    def sync(self, ctx: ConnectorContext, cursor: Dict[str, Any]) -> SyncResult:
        state = dict(cursor or {})
        try:
            return self._walk(ctx, state)
        except ProviderError as exc:
            # Graph answers an expired delta link or page with 410 Gone, and the
            # legacy pass dropped both stored links and walked the initial URL
            # again. One retry only: a provider that keeps answering 410 must
            # surface.
            if (
                state.get(self.DELTA_KEY) or state.get(self.PAGE_KEY)
            ) and getattr(exc, "provider_status", None) == 410:
                state.pop(self.DELTA_KEY, None)
                state.pop(self.PAGE_KEY, None)
                return self._walk(ctx, state)
            raise

    def _walk(self, ctx: ConnectorContext, state: Dict[str, Any]) -> SyncResult:
        from . import connectors as host

        limit = int(ctx.max_items)
        if limit < 1:
            raise ValidationError(
                "connector.max_items must be positive for calendar sync"
            )
        # The injected clock's value, not ctx.now(): the initial window is the
        # caller's moment, offset included.
        now = ctx.clock()
        base = state.get(self.DELTA_KEY) or "{}?startDateTime={}&endDateTime={}".format(
            self.ENDPOINT,
            host._quote_param((now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")),
            host._quote_param((now + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")),
        )
        headers = {
            "Prefer": 'outlook.timezone="UTC", odata.maxpagesize={}'.format(
                min(self.MAX_PAGE_SIZE, limit)
            )
        }
        url = state.get(self.PAGE_KEY) or base
        changes: List[Dict[str, Any]] = []
        pages = 0
        for _ in range(host.MAX_PAGES):
            # The bearer token travels with this URL, so only the calendarView
            # delta endpoint is ever dereferenced.
            if not isinstance(url, str) or not url.startswith(self.ENDPOINT + "?"):
                raise ProviderError("Unexpected calendar continuation URL")
            data = _json_object(
                ctx.http(url, extra_headers=headers),
                "microsoft.calendar delta page",
            )
            pages += 1
            events = data.get("value")
            if not isinstance(events, list):
                raise ProviderError("Malformed calendar page")
            # Never advance past a partial page: a lowered limit can be smaller
            # than a page a previously saved continuation asked for.
            if len(events) > limit:
                raise ValidationError(
                    "Calendar page exceeds connector.max_items. Raise the limit to {}.".format(
                        len(events)
                    )
                )
            if len(changes) + len(events) > limit:
                break
            changes.extend(self._change(event) for event in events)
            following = _continuation(data, "@odata.nextLink", self.connector_id)
            if following is None:
                watermark = data.get("@odata.deltaLink")
                if watermark:
                    if not isinstance(watermark, str) or not watermark.startswith(
                        self.ENDPOINT + "?"
                    ):
                        raise ProviderError("Unexpected calendar delta URL")
                    state[self.DELTA_KEY] = watermark
                state.pop(self.PAGE_KEY, None)
                return SyncResult(
                    changes, complete=True, capped=False, pages=pages, cursor=state
                )
            url = following
            if not url.startswith(self.ENDPOINT + "?"):
                raise ProviderError("Unexpected calendar continuation URL")
            if len(changes) >= limit:
                break
        state[self.PAGE_KEY] = url
        return SyncResult(
            changes,
            complete=False,
            capped=True,
            pages=pages,
            cap_reason="page",
            cap_limit=limit,
            cursor=state,
            next_cursor=url,
        )

    def _change(self, event: Any) -> Dict[str, Any]:
        """One incremental change: a stored event or a removal marker."""
        record = _json_object(event, "microsoft.calendar event")
        event_id = record.get("id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise ProviderError("Calendar change has no event id")
        if "@removed" in record and not isinstance(record["@removed"], dict):
            raise ProviderError("Malformed calendar removal marker")
        if "@removed" in record or record.get("isCancelled") is True:
            return {"external_id": event_id, "removed": True}
        start = record.get("start") or {}
        end = record.get("end") or {}
        if not isinstance(start, dict) or not isinstance(end, dict):
            raise ProviderError("Malformed calendar event time")
        when = start.get("dateTime") or start.get("date")
        if not isinstance(when, str) or not when.strip():
            raise ProviderError("Calendar event has no start time")
        return {
            "kind": "calendar",
            "external_id": event_id,
            "payload": {
                "title": record.get("subject") or "(untitled)",
                "start": when,
                "end": end.get("dateTime") or end.get("date"),
            },
        }

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        if name not in self.ACTIONS:
            raise ValidationError(
                "unknown action {} for {} (available: {})".format(
                    name, self.connector_id, ", ".join(self.ACTIONS)
                )
            )
        if not isinstance(args, dict):
            raise ValidationError("arguments must be an object")
        if name == "list_events":
            if ctx.conn is None:
                raise ValidationError(
                    "connector {} list_events requires a database connection".format(
                        self.connector_id
                    )
                )
            items = host.list_items(ctx.conn, self.connector_id, kind="calendar")
            return {"items": items, "count": len(items)}
        # The Graph bodies are the shapes the pre-adapter handlers posted, so a
        # create or a move carries byte-identical bytes.
        if name == "create_event":
            title = str(args.get("title", "")).strip()
            start = str(args.get("start", "")).strip()
            if not title or not start:
                raise ValidationError("title and start are required")
            return ctx.http(
                self.CREATE_URL,
                method="POST",
                body={
                    "subject": title,
                    "start": {"dateTime": start, "timeZone": "UTC"},
                    "end": {"dateTime": str(args.get("end", start)), "timeZone": "UTC"},
                },
            )
        event_id = str(args.get("event_id", "")).strip()
        start = str(args.get("start", "")).strip()
        if not event_id or not start:
            raise ValidationError("event_id and start are required")
        return ctx.http(
            self.MOVE_URL.format(host._quote_param(event_id, safe="")),
            method="PATCH",
            body={
                "start": {"dateTime": start, "timeZone": "UTC"},
                "end": {"dateTime": str(args.get("end", start)), "timeZone": "UTC"},
            },
        )

    def verify_webhook(
        self, ctx: ConnectorContext, headers: Any, body: bytes
    ) -> Dict[str, Any]:
        return _verify_signed_delivery(self.connector_id, ctx, headers, body)

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        return _probe_health(self.connector_id, ctx, self.HEALTH_URL)


class GoogleCalendarAdapter(ConnectorAdapter):
    """The ``google.calendar`` built-in routed through the protocol.

    The incremental walk, the ``singleEvents``/``showDeleted`` window, the
    ``sync_token`` / ``calendar_page`` keys and the change mapping are the ones
    the connector shipped (#835); only the transport is now the injected
    ``ctx.http`` seam.  ``ctx.http`` attaches the connector bearer token to
    whatever URL it is given, so only the primary-events endpoint is ever
    dereferenced - a stored page included - and a stored page, a stored sync
    token or a provider continuation that is not usable text is a mapped
    provider error rather than a request to another host or a silently
    truncated calendar.
    """

    connector_id = "google.calendar"
    ACTIONS = ("list_events", "create_event", "move_event", "delete_event")
    ENDPOINT = "https://www.googleapis.com/calendar/v3/calendars/primary/events"
    # A probe only: the same Calendars scope already allows the events read.
    HEALTH_URL = ENDPOINT + "?singleEvents=true&showDeleted=true&maxResults=1"
    DELTA_KEY = "sync_token"
    PAGE_KEY = "calendar_page"
    MAX_PAGE_SIZE = 25

    def manifest(self) -> Dict[str, Any]:
        from . import connectors as host

        # A copy, not the registry object: a mutated declaration in an adapter
        # can never change what the host publishes.
        return copy.deepcopy(host.manifest(self.connector_id))

    def action_names(self) -> List[str]:
        return list(self.ACTIONS)

    def sync(self, ctx: ConnectorContext, cursor: Dict[str, Any]) -> SyncResult:
        state = dict(cursor or {})
        try:
            return self._walk(ctx, state)
        except ProviderError as exc:
            # Google answers an expired sync token or page token with 410 Gone,
            # and the legacy pass dropped both stored values and walked the
            # initial URL again. One retry only: a provider that keeps
            # answering 410 must surface.
            if (
                state.get(self.DELTA_KEY) or state.get(self.PAGE_KEY)
            ) and getattr(exc, "provider_status", None) == 410:
                state.pop(self.DELTA_KEY, None)
                state.pop(self.PAGE_KEY, None)
                return self._walk(ctx, state)
            raise

    def _walk(self, ctx: ConnectorContext, state: Dict[str, Any]) -> SyncResult:
        from . import connectors as host

        limit = int(ctx.max_items)
        if limit < 1:
            raise ValidationError(
                "connector.max_items must be positive for calendar sync"
            )
        # The injected clock's value, not ctx.now(): the initial window is the
        # caller's moment, offset included.
        now = ctx.clock()
        cursor = state.get(self.DELTA_KEY)
        base = "{}?singleEvents=true&showDeleted=true&maxResults={}".format(
            self.ENDPOINT, min(self.MAX_PAGE_SIZE, limit)
        )
        if cursor:
            if not isinstance(cursor, str):
                raise ProviderError("Unexpected calendar sync token")
            base += "&syncToken=" + host._quote_param(cursor, safe="")
        else:
            base += "&timeMin=" + host._quote_param(
                (now - timedelta(days=1)).isoformat(), safe=""
            )
        url = state.get(self.PAGE_KEY) or base
        changes: List[Dict[str, Any]] = []
        pages = 0
        for _ in range(host.MAX_PAGES):
            # The bearer token travels with this URL, so only the primary-events
            # endpoint is ever dereferenced - a stored page included.
            if not isinstance(url, str) or not url.startswith(self.ENDPOINT + "?"):
                raise ProviderError("Unexpected calendar continuation URL")
            data = _json_object(ctx.http(url), "google.calendar events page")
            pages += 1
            # A missing key is an empty calendar; a key the provider sent that
            # is not a list (including an explicit null) is a malformed answer,
            # never an empty page that looks like the end of the feed.
            events = data.get("items", [])
            if not isinstance(events, list):
                raise ProviderError("Malformed calendar page")
            # Never advance past a partial page: a lowered limit can be smaller
            # than a page a previously saved continuation asked for.
            if len(events) > limit:
                raise ValidationError(
                    "Calendar page exceeds connector.max_items. Raise the limit to {}.".format(
                        len(events)
                    )
                )
            if len(changes) + len(events) > limit:
                break
            changes.extend(self._change(event) for event in events)
            following = _continuation(data, "nextPageToken", self.connector_id)
            if following is None:
                watermark = data.get("nextSyncToken")
                if watermark:
                    if not isinstance(watermark, str) or not watermark.strip():
                        raise ProviderError("Unexpected calendar sync token")
                    state[self.DELTA_KEY] = watermark
                state.pop(self.PAGE_KEY, None)
                return SyncResult(
                    changes, complete=True, capped=False, pages=pages, cursor=state
                )
            # Keep the exact initial parameters on every page, even across
            # midnight: the page token is rebuilt on the URL that produced it.
            url = (
                url.split("&pageToken=", 1)[0]
                + "&pageToken="
                + host._quote_param(following, safe="")
            )
            if len(changes) >= limit:
                break
        state[self.PAGE_KEY] = url
        return SyncResult(
            changes,
            complete=False,
            capped=True,
            pages=pages,
            cap_reason="page",
            cap_limit=limit,
            cursor=state,
            next_cursor=url,
        )

    def _change(self, event: Any) -> Dict[str, Any]:
        """One incremental change: a stored event or a cancellation marker."""
        record = _json_object(event, "google.calendar event")
        event_id = record.get("id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise ProviderError("Calendar change has no event id")
        if record.get("status") == "cancelled":
            return {"external_id": event_id, "removed": True}
        start = record.get("start") or {}
        end = record.get("end") or {}
        if not isinstance(start, dict) or not isinstance(end, dict):
            raise ProviderError("Malformed calendar event time")
        when = start.get("dateTime") or start.get("date")
        if not isinstance(when, str) or not when.strip():
            raise ProviderError("Calendar event has no start time")
        return {
            "kind": "calendar",
            "external_id": event_id,
            "payload": {
                "title": record.get("summary") or "(untitled)",
                "start": when,
                "end": end.get("dateTime") or end.get("date"),
            },
        }

    def action(
        self, ctx: ConnectorContext, name: str, args: Dict[str, Any]
    ) -> Dict[str, Any]:
        from . import connectors as host

        if name not in self.ACTIONS:
            raise ValidationError(
                "unknown action {} for {} (available: {})".format(
                    name, self.connector_id, ", ".join(self.ACTIONS)
                )
            )
        if not isinstance(args, dict):
            raise ValidationError("arguments must be an object")
        if name == "list_events":
            if ctx.conn is None:
                raise ValidationError(
                    "connector {} list_events requires a database connection".format(
                        self.connector_id
                    )
                )
            items = host.list_items(ctx.conn, self.connector_id, kind="calendar")
            return {"items": items, "count": len(items)}
        # The Calendar bodies are the shapes the pre-adapter handlers posted, so
        # a create, a move or a delete carries byte-identical bytes.
        if name == "create_event":
            title = str(args.get("title", "")).strip()
            start = str(args.get("start", "")).strip()
            if not title or not start:
                raise ValidationError("title and start are required")
            return ctx.http(
                self.ENDPOINT,
                method="POST",
                body={
                    "summary": title,
                    "start": {"dateTime": start},
                    "end": {"dateTime": str(args.get("end", start))},
                },
            )
        if name == "move_event":
            event_id = str(args.get("event_id", "")).strip()
            start = str(args.get("start", "")).strip()
            if not event_id or not start:
                raise ValidationError("event_id and start are required")
            return ctx.http(
                "{}/{}".format(self.ENDPOINT, host._quote_param(event_id, safe="")),
                method="PATCH",
                body={
                    "start": {"dateTime": start},
                    "end": {"dateTime": str(args.get("end", start))},
                },
            )
        event_id = str(args.get("event_id", "")).strip()
        if not event_id:
            raise ValidationError("event_id is required")
        return ctx.http(
            "{}/{}".format(self.ENDPOINT, host._quote_param(event_id, safe="")),
            method="DELETE",
        )

    def verify_webhook(
        self, ctx: ConnectorContext, headers: Any, body: bytes
    ) -> Dict[str, Any]:
        return _verify_signed_delivery(self.connector_id, ctx, headers, body)

    def health(self, ctx: ConnectorContext) -> Dict[str, Any]:
        return _probe_health(self.connector_id, ctx, self.HEALTH_URL)


_ADAPTERS: Dict[str, ConnectorAdapter] = {}


def register_adapter(adapter: ConnectorAdapter) -> ConnectorAdapter:
    """Register (or replace) the adapter serving ``adapter.connector_id``."""
    if not isinstance(adapter, ConnectorAdapter):
        raise ValidationError("adapter must implement ConnectorAdapter")
    if not isinstance(adapter.connector_id, str) or not adapter.connector_id:
        raise ValidationError("adapter must declare a connector_id")
    _ADAPTERS[adapter.connector_id] = adapter
    return adapter


def get_adapter(connector_id: str) -> Optional[ConnectorAdapter]:
    return _ADAPTERS.get(connector_id)


def adapter_ids() -> List[str]:
    return sorted(_ADAPTERS)


register_adapter(GitHubNotificationsAdapter())
register_adapter(LocalIcsAdapter())
register_adapter(LocalMaildirAdapter())
register_adapter(LocalFilesAdapter())
register_adapter(LocalRssAdapter())
register_adapter(LocalWeatherAdapter())
register_adapter(LocalGitAdapter())
register_adapter(MockGcalAdapter())
register_adapter(MockGmailAdapter())
register_adapter(GoogleGmailAdapter())
register_adapter(MicrosoftMailAdapter())
register_adapter(MicrosoftCalendarAdapter())
register_adapter(GoogleCalendarAdapter())

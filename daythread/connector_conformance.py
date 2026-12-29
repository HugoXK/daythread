"""Offline conformance harness for connector adapters (#83, slice B).

``run(connector_id)`` drives the registered adapter through the protocol
without a network socket and without the user's real home or database: every
HTTP request goes through an internal stub transport, the clock is fixed and
anything that needs storage uses an in-memory SQLite database initialised with
the real schema.  A case that cannot run is reported as failed with its reason
(never skipped), and :func:`run` returns a machine-readable report whose
``ok`` is true only when every case passed.

The harness is also the engine behind ``dt connector test <id> [--json]``.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import urllib.error
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import connector_adapter, connector_governor, connector_schema
from .db import init_db, set_setting
from .errors import DaythreadError, EgressDenied, ProviderError, ValidationError

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
STUB_TOKEN = "conformance-stub-token"
WEBHOOK_SECRET = "conformance-webhook-secret"
UNKNOWN_ACTION = "conformance_unknown_action"
PAGE_CURSOR = "page-2"


def _response(payload: Any, headers: Optional[Dict[str, str]] = None) -> Any:
    """Minimal opener response: ``read()`` plus a header mapping."""
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")

    class _StubResponse:
        def __init__(self) -> None:
            self.headers = dict(headers or {})

        def read(self) -> bytes:
            return data

    return _StubResponse()


class _StubTransport:
    """The injected HTTP stub: records every request and answers via ``handler``."""

    def __init__(self, handler: Callable[[str, int], Any]) -> None:
        self._handler = handler
        self.requests: List[Dict[str, Any]] = []

    def __call__(self, request: Any) -> Any:
        url = getattr(request, "full_url", str(request))
        cursor = _query_value(url, "next_cursor")
        method = str(getattr(request, "get_method", lambda: "GET")() or "GET")
        data = getattr(request, "data", None)
        body = bytes(data).decode("utf-8", "replace") if isinstance(data, (bytes, bytearray)) else None
        self.requests.append({"url": url, "method": method, "body": body, "cursor": cursor})
        return self._handler(url, len(self.requests))


def _query_value(url: str, key: str) -> Optional[str]:
    """Return one query parameter without importing a URL parser into adapters."""
    if "?" not in url:
        return None
    for pair in url.split("?", 1)[1].split("&"):
        name, _, value = pair.partition("=")
        if name == key:
            return value or None
    return None


def _thread(index: int, title: str = "") -> Dict[str, Any]:
    return {
        "id": index,
        "unread": True,
        "reason": "review_requested",
        "updated_at": "2026-12-08T11:00:00Z",
        "subject": {
            "title": title or "Conformance notification {}".format(index),
            "type": "PullRequest",
            "url": "https://api.github.com/repos/HugoXK/daythread/pulls/{}".format(index),
        },
        "repository": {
            "full_name": "HugoXK/daythread",
            "html_url": "https://github.com/HugoXK/daythread",
        },
    }


def _pages_transport() -> _StubTransport:
    first = [_thread(1000 + index) for index in range(50)]
    second = [_thread(2000)]
    link = (
        '<https://api.github.com/notifications?all=false&per_page=50'
        '&next_cursor={}>; rel="next"'.format(PAGE_CURSOR)
    )

    def handler(url: str, _call: int) -> Any:
        if "next_cursor={}".format(PAGE_CURSOR) in url:
            return _response(second, {})
        return _response(first, {"Link": link})

    return _StubTransport(handler)


def _short_transport() -> _StubTransport:
    return _StubTransport(lambda url, _call: _response([_thread(3000)], {}))


def _failing_transport() -> _StubTransport:
    def handler(url: str, call: int) -> Any:
        raise urllib.error.HTTPError(
            url,
            503,
            "Service Unavailable",
            {},
            io.BytesIO(b'{"message":"upstream unavailable"}'),
        )

    return _StubTransport(handler)


def _malformed_cursor_transport() -> _StubTransport:
    first = [_thread(4000 + index) for index in range(50)]

    def handler(url: str, _call: int) -> Any:
        # The provider advertises a next page but its Link cursor is not a
        # parseable URL: dropping it would silently truncate the feed.
        return _response(first, {"Link": 'next; rel="next"'})

    return _StubTransport(handler)


@dataclass(frozen=True)
class NetworkFixture:
    """Provider-shaped stubs for one network adapter, one per wire shape.

    ``pages`` is a two-page walk advertising ``cursor``; ``short`` is one pass
    in ``short_calls`` requests; ``failing`` answers 5xx; ``malformed``
    advertises a continuation the adapter may not follow.
    """

    pages: Callable[[], "_StubTransport"]
    short: Callable[[], "_StubTransport"]
    failing: Callable[[], "_StubTransport"]
    malformed: Callable[[], "_StubTransport"]
    cursor: str = PAGE_CURSOR
    short_calls: int = 1


_FIXTURES: Dict[str, Callable[[], NetworkFixture]] = {}


def register_fixture(
    connector_id: str, factory: Callable[[], NetworkFixture]
) -> None:
    """Register the conformance fixture factory for one connector id."""
    _FIXTURES[connector_id] = factory


def get_fixture(connector_id: str) -> Optional[NetworkFixture]:
    """The fixture for ``connector_id``, or ``None`` when none is registered."""
    factory = _FIXTURES.get(connector_id)
    return factory() if factory is not None else None


def _github_fixture() -> NetworkFixture:
    return NetworkFixture(
        pages=_pages_transport,
        short=_short_transport,
        failing=_failing_transport,
        malformed=_malformed_cursor_transport,
    )


register_fixture("github.notifications", _github_fixture)


def _gmail_detail(message_id: str) -> Dict[str, Any]:
    return {
        "id": message_id,
        "snippet": "Conformance message {}".format(message_id),
        "internalDate": "1795000000000",
        "payload": {
            "headers": [
                {"name": "From", "value": "{}@example.com".format(message_id)},
                {"name": "Subject", "value": "Conformance {}".format(message_id)},
            ]
        },
    }


def _gmail_detail_for(url: str) -> Dict[str, Any]:
    return _gmail_detail(url.split("/messages/", 1)[1].split("?", 1)[0])


def _gmail_pages_transport() -> _StubTransport:
    """Two list pages plus one metadata read per message."""

    def handler(url: str, _call: int) -> Any:
        if "/messages/" in url:
            return _response(_gmail_detail_for(url))
        if "pageToken={}".format(PAGE_CURSOR) in url:
            return _response({"messages": [{"id": "msg-3"}]})
        return _response(
            {
                "messages": [{"id": "msg-1"}, {"id": "msg-2"}],
                "nextPageToken": PAGE_CURSOR,
            }
        )

    return _StubTransport(handler)


def _gmail_short_transport() -> _StubTransport:
    """One complete pass: one list request plus two metadata reads."""

    def handler(url: str, _call: int) -> Any:
        if "/messages/" in url:
            return _response(_gmail_detail_for(url))
        return _response({"messages": [{"id": "msg-1"}, {"id": "msg-2"}]})

    return _StubTransport(handler)


def _gmail_malformed_transport() -> _StubTransport:
    return _StubTransport(
        lambda url, _call: _response(
            {"messages": [{"id": "msg-1"}], "nextPageToken": 12345}
        )
    )


def _gmail_fixture() -> NetworkFixture:
    return NetworkFixture(
        pages=_gmail_pages_transport,
        short=_gmail_short_transport,
        failing=_failing_transport,
        malformed=_gmail_malformed_transport,
        short_calls=3,
    )


register_fixture("google.gmail", _gmail_fixture)


def _graph_mail_message(message_id: str) -> Dict[str, Any]:
    return {
        "id": message_id,
        "subject": "Conformance {}".format(message_id),
        "bodyPreview": "Conformance message {}".format(message_id),
        "receivedDateTime": "2026-12-08T09:00:00Z",
        "from": {"emailAddress": {"address": "{}@example.com".format(message_id)}},
    }


def _graph_mail_pages_transport() -> _StubTransport:
    """Two delta pages, the second reached through an ``@odata.nextLink``."""

    def handler(url: str, _call: int) -> Any:
        if PAGE_CURSOR in url:
            return _response({"value": [_graph_mail_message("msg-3")]})
        return _response(
            {
                "value": [
                    _graph_mail_message("msg-1"),
                    _graph_mail_message("msg-2"),
                ],
                "@odata.nextLink": (
                    "https://graph.microsoft.com/v1.0/me/messages/delta"
                    "?$skiptoken={}".format(PAGE_CURSOR)
                ),
            }
        )

    return _StubTransport(handler)


def _graph_mail_short_transport() -> _StubTransport:
    """One complete pass: Graph carries the whole message in the delta page."""

    return _StubTransport(
        lambda url, _call: _response({"value": [_graph_mail_message("msg-1")]})
    )


def _graph_mail_malformed_transport() -> _StubTransport:
    return _StubTransport(
        lambda url, _call: _response(
            {"value": [_graph_mail_message("msg-1")], "@odata.nextLink": 12345}
        )
    )


def _graph_mail_fixture() -> NetworkFixture:
    return NetworkFixture(
        pages=_graph_mail_pages_transport,
        short=_graph_mail_short_transport,
        failing=_failing_transport,
        malformed=_graph_mail_malformed_transport,
        short_calls=1,
    )


register_fixture("microsoft.mail", _graph_mail_fixture)


def _graph_calendar_event(event_id: str) -> Dict[str, Any]:
    return {
        "id": event_id,
        "subject": "Conformance {}".format(event_id),
        "start": {"dateTime": "2026-12-08T09:00:00Z"},
        "end": {"dateTime": "2026-12-08T10:00:00Z"},
    }


def _graph_calendar_pages_transport() -> _StubTransport:
    def handler(url, call):
        if "skiptoken={}".format(PAGE_CURSOR) in url:
            return _response({"value": [_graph_calendar_event("evt-3")]})
        return _response(
            {
                "value": [
                    _graph_calendar_event("evt-1"),
                    _graph_calendar_event("evt-2"),
                ],
                "@odata.nextLink": (
                    "https://graph.microsoft.com/v1.0/me/calendarView/delta"
                    "?$skiptoken={}".format(PAGE_CURSOR)
                ),
            }
        )

    return _StubTransport(handler)


def _graph_calendar_short_transport() -> _StubTransport:
    return _StubTransport(
        lambda url, _call: _response({"value": [_graph_calendar_event("evt-1")]})
    )


def _graph_calendar_malformed_transport() -> _StubTransport:
    return _StubTransport(
        lambda url, _call: _response(
            {"value": [_graph_calendar_event("evt-1")], "@odata.nextLink": 12345}
        )
    )


def _graph_calendar_fixture() -> NetworkFixture:
    return NetworkFixture(
        pages=_graph_calendar_pages_transport,
        short=_graph_calendar_short_transport,
        failing=_failing_transport,
        malformed=_graph_calendar_malformed_transport,
        short_calls=1,
    )


register_fixture("microsoft.calendar", _graph_calendar_fixture)


def _google_calendar_event(event_id: str) -> Dict[str, Any]:
    return {
        "id": event_id,
        "summary": "Conformance {}".format(event_id),
        "start": {"dateTime": "2026-12-08T09:00:00Z"},
        "end": {"dateTime": "2026-12-08T10:00:00Z"},
    }


def _google_calendar_pages_transport() -> _StubTransport:
    """Two event pages, the second reached through a rebuilt ``pageToken``."""

    def handler(url, _call):
        if "pageToken={}".format(PAGE_CURSOR) in url:
            return _response(
                {
                    "items": [_google_calendar_event("evt-3")],
                    "nextSyncToken": "sync-1",
                }
            )
        return _response(
            {
                "items": [
                    _google_calendar_event("evt-1"),
                    _google_calendar_event("evt-2"),
                ],
                "nextPageToken": PAGE_CURSOR,
            }
        )

    return _StubTransport(handler)


def _google_calendar_short_transport() -> _StubTransport:
    """One complete pass in two requests: the page and the sync-token page.

    The quota case charges per request, so a pass that pages once must spend
    two slots inside one governed sync instead of being refused halfway.
    """
    return _google_calendar_pages_transport()


def _google_calendar_malformed_transport() -> _StubTransport:
    return _StubTransport(
        lambda url, _call: _response(
            {"items": [_google_calendar_event("evt-1")], "nextPageToken": 12345}
        )
    )


def _google_calendar_fixture() -> NetworkFixture:
    return NetworkFixture(
        pages=_google_calendar_pages_transport,
        short=_google_calendar_short_transport,
        failing=_failing_transport,
        malformed=_google_calendar_malformed_transport,
        short_calls=2,
    )


register_fixture("google.calendar", _google_calendar_fixture)


def _context(
    adapter: connector_adapter.ConnectorAdapter,
    transport: _StubTransport,
    *,
    conn: Any = None,
) -> connector_adapter.ConnectorContext:
    from . import connectors as host

    token = {"access_token": STUB_TOKEN}

    def http(
        url: str,
        *,
        method: str = "GET",
        body: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        want_headers: bool = False,
    ) -> Any:
        return host._http_json(
            url,
            token,
            transport,
            method=method,
            body=body,
            extra_headers=extra_headers,
            want_headers=want_headers,
        )

    return connector_adapter.ConnectorContext(
        connector_id=adapter.connector_id,
        http=http,
        clock=lambda: NOW,
        conn=conn,
        webhook_secret=WEBHOOK_SECRET,
    )


def _scratch_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def _webhook_headers(body: bytes, timestamp: int) -> Dict[str, str]:
    signature = connector_adapter_signature(WEBHOOK_SECRET, body, timestamp)
    return {
        connector_adapter.TIMESTAMP_HEADER: str(timestamp),
        connector_adapter.SIGNATURE_HEADER: signature,
        "X-Daythread-Event": "notification",
        "X-Daythread-Delivery": "delivery-1",
    }


def connector_adapter_signature(secret: str, body: bytes, timestamp: int) -> str:
    """The documented generic webhook signature for ``body`` and ``timestamp``."""
    import hashlib
    import hmac

    digest = hmac.new(
        secret.encode("utf-8"),
        str(timestamp).encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    return connector_adapter.WEBHOOK_SIGNATURE_PREFIX + digest


def _manifest_auth(adapter: connector_adapter.ConnectorAdapter) -> str:
    """The provider kind the adapter's manifest declares (``""`` when unreadable)."""
    try:
        manifest = adapter.manifest()
    except Exception:  # noqa: BLE001 - the manifest case reports this failure
        return ""
    if not isinstance(manifest, dict):
        return ""
    return str(manifest.get("auth") or "")


def _is_local_adapter(adapter: connector_adapter.ConnectorAdapter) -> bool:
    """True when the manifest declares the local (filesystem) provider kind."""
    return _manifest_auth(adapter) == "local"


def _is_mock_adapter(adapter: connector_adapter.ConnectorAdapter) -> bool:
    """True when the manifest declares the deterministic mock provider kind."""
    return _manifest_auth(adapter) == "mock"


def _is_offline_adapter(adapter: connector_adapter.ConnectorAdapter) -> bool:
    """True when the adapter has no transport (local path or mock clock)."""
    return _manifest_auth(adapter) in ("local", "mock")


def _local_fixture(connector_id: str, root: Path) -> Optional[Path]:
    """Write the smallest real input for one local connector, under ``root``."""
    if connector_id == "local.ics":
        path = root / "calendar.ics"
        path.write_text(
            "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\n"
            "UID:conformance-local@example.com\n"
            "DTSTART:20261209T100000Z\nDTEND:20261209T110000Z\n"
            "SUMMARY:Conformance local event\nEND:VEVENT\nEND:VCALENDAR\n",
            encoding="utf-8",
        )
        return path
    if connector_id == "local.maildir":
        root = root / "Maildir"
        (root / "cur").mkdir(parents=True)
        (root / "new").mkdir()
        (root / "new" / "1700000000.M1P1.host").write_text(
            "From: Ada <ada@example.com>\n"
            "To: Bob <bob@example.com>\n"
            "Subject: Conformance local note\n"
            "Date: Tue, 08 Dec 2026 10:00:00 +0000\n"
            "Message-ID: <conformance-local@example.com>\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Conformance local body.\n",
            encoding="utf-8",
        )
        return root
    if connector_id == "local.files":
        root.mkdir(parents=True, exist_ok=True)
        (root / "conformance.md").write_text(
            "# Conformance local note\n\nBody.\n", encoding="utf-8"
        )
        return root
    if connector_id == "local.rss":
        path = root / "feed.xml"
        path.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<rss version="2.0"><channel><title>Conformance feed</title>'
            "<item><title>Conformance local entry</title>"
            "<link>https://example.com/conformance/1</link>"
            "<guid>conformance-local-1</guid>"
            "<description>Offline RSS fixture.</description>"
            "<pubDate>Mon, 07 Dec 2026 09:30:00 GMT</pubDate>"
            "</item></channel></rss>\n",
            encoding="utf-8",
        )
        return path
    if connector_id == "local.weather":
        path = root / "forecast.json"
        path.write_text(
            json.dumps({
                "location": "Hangzhou",
                "forecast": [{
                    "date": "2026-12-09", "high_c": 12.0, "low_c": 4.0,
                    "condition": "Cloudy", "precip_mm": 0.0,
                }],
            }),
            encoding="utf-8",
        )
        return path
    if connector_id == "local.git":
        git = shutil.which("git")
        if not git:
            raise ProviderError(
                "git is not installed; local.git conformance fixture cannot run"
            )
        repo = root / "repo"
        repo.mkdir()
        env = dict(
            os.environ,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_TERMINAL_PROMPT="0",
            GIT_AUTHOR_DATE="2026-12-09T09:00:00+00:00",
            GIT_COMMITTER_DATE="2026-12-09T09:00:00+00:00",
        )

        def run_git(*args: str) -> None:
            try:
                subprocess.run(
                    [git, "-C", str(repo), *args],
                    check=True, capture_output=True, text=True, env=env,
                )
            except (OSError, subprocess.CalledProcessError) as exc:
                raise ProviderError(
                    "git conformance fixture failed: {}".format(exc)
                )

        run_git("init", "-q")
        (repo / "conformance.txt").write_text(
            "offline git fixture\n", encoding="utf-8"
        )
        run_git("add", ".")
        run_git(
            "-c", "user.name=Conformance",
            "-c", "user.email=conformance@example.com",
            "commit", "-q", "-m", "Conformance local commit",
        )
        return repo
    return None


def _local_sync_case(
    connector_id: str, adapter: connector_adapter.ConnectorAdapter
) -> Dict[str, Any]:
    """Exercise one complete local pass through an injected stub and clock.

    The fixture lives in a temporary directory, never the user's home.  A
    local adapter that touched its HTTP stub or lost the path cursor fails
    here, exactly as ``dt connector test`` must fail rather than report a
    network-only pass.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = _local_fixture(connector_id, root)
        if path is None:
            return {
                "ok": False,
                "reason": "no local sync fixture for connector {}".format(
                    connector_id
                ),
            }
        conn = _scratch_conn()
        try:
            set_setting(
                conn,
                "connector.{}.path".format(connector_id),
                str(path),
            )
            transport = _short_transport()
            ctx = _context(adapter, transport, conn=conn)
            result = adapter.sync(ctx, {})
            if transport.requests:
                return {
                    "ok": False,
                    "reason": "local sync reached the HTTP stub {} time(s)".format(
                        len(transport.requests)
                    ),
                }
            if not isinstance(result, connector_adapter.SyncResult):
                return {
                    "ok": False,
                    "reason": "local sync did not return a SyncResult",
                }
            if not result:
                return {"ok": False, "reason": "local sync returned no items"}
            if result.cursor != {"path": str(path)}:
                return {
                    "ok": False,
                    "reason": "local sync cursor lost the configured path",
                    "cursor": result.cursor,
                }
            if connector_id == "local.maildir" and not getattr(
                result, "unread_ids", None
            ):
                return {
                    "ok": False,
                    "reason": "maildir sync lost its unread ids",
                }
            return {
                "ok": True,
                "items": len(result),
                "cursor": result.cursor,
                "complete": bool(result.complete),
                "capped": bool(result.capped),
            }
        finally:
            conn.close()


def _case(name: str, ok: bool, **extra: Any) -> Dict[str, Any]:
    document: Dict[str, Any] = {"name": name, "ok": bool(ok)}
    document.update(extra)
    return document


def _run_case(name: str, fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """Run one case; any exception (or ``ok: False``) becomes a named failure."""
    try:
        result = fn()
    except Exception as exc:  # noqa: BLE001 - fail closed and name the case
        return _case(
            name,
            False,
            reason="{}: {}".format(type(exc).__name__, str(exc)),
        )
    if not isinstance(result, dict):
        return _case(name, False, reason="case returned no result")
    if "ok" not in result:
        return _case(name, False, reason="case returned no ok flag")
    report = _case(name, bool(result["ok"]), **{k: v for k, v in result.items() if k != "ok"})
    if not report["ok"] and not report.get("reason"):
        report["reason"] = "case failed"
    return report


def _manifest_case(
    connector_id: str, adapter: connector_adapter.ConnectorAdapter
) -> Dict[str, Any]:
    from . import connectors as host

    manifest = adapter.manifest()
    validated, digest = connector_schema.validate(manifest)
    registry_manifest = host.manifest(connector_id)
    registry_validated, registry_digest = connector_schema.validate(
        registry_manifest
    )
    if digest != registry_digest:
        return {
            "ok": False,
            "reason": (
                "manifest digest {} does not equal registry manifest digest {}"
            ).format(digest, registry_digest),
            "digest": digest,
            "registry_digest": registry_digest,
        }
    if validated != registry_validated:
        return {
            "ok": False,
            "reason": "adapter manifest differs from the registry manifest",
            "digest": digest,
            "registry_digest": registry_digest,
        }
    return {"ok": True, "digest": digest, "registry_digest": registry_digest}


def _actions_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    manifest = adapter.manifest()
    declared = [
        str(item.get("name"))
        for item in manifest.get("actions", [])
        if isinstance(item, dict) and item.get("name")
    ]
    handled = [str(name) for name in adapter.action_names()]
    missing = [name for name in declared if name not in handled]
    extra = [name for name in handled if name not in declared]
    if missing or extra:
        parts = []
        if missing:
            parts.append(
                "manifest action(s) without adapter handler: {}".format(
                    ", ".join(missing)
                )
            )
        if extra:
            parts.append(
                "adapter action(s) not declared in manifest: {}".format(
                    ", ".join(extra)
                )
            )
        return {"ok": False, "reason": "; ".join(parts)}
    transport = _short_transport()
    ctx = _context(adapter, transport, conn=conn)
    probed: List[str] = []
    for name in declared:
        try:
            adapter.action(ctx, name, {})
        except ValidationError as exc:
            if str(exc).lower().startswith("unknown action"):
                return {
                    "ok": False,
                    "reason": "manifest action {} is not handled: {}".format(
                        name, exc
                    ),
                }
            probed.append(name)
        except DaythreadError:
            # A mapped refusal with empty arguments still proves the adapter
            # reached the handler instead of refusing the action as unknown.
            probed.append(name)
        else:
            probed.append(name)
    return {"ok": True, "declared": declared, "probed": probed}


def _unknown_action_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    transport = _short_transport()
    ctx = _context(adapter, transport, conn=conn)
    try:
        adapter.action(ctx, UNKNOWN_ACTION, {})
    except ValidationError as exc:
        if transport.requests:
            return {
                "ok": False,
                "reason": (
                    "unknown action {} reached the HTTP stub {} time(s)"
                ).format(UNKNOWN_ACTION, len(transport.requests)),
                "code": exc.code,
            }
        return {
            "ok": True,
            "code": exc.code,
            "message": str(exc),
            "http_calls": 0,
        }
    return {
        "ok": False,
        "reason": "unknown action {} was not refused".format(UNKNOWN_ACTION),
        "http_calls": len(transport.requests),
    }


def _input_validation_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    manifest = adapter.manifest()
    actions = manifest.get("actions") or []
    name = str(actions[0].get("name")) if actions else "list_notifications"
    transport = _short_transport()
    ctx = _context(adapter, transport, conn=conn)
    try:
        adapter.action(ctx, name, "not-an-object")  # type: ignore[arg-type]
    except ValidationError as exc:
        return {
            "ok": True,
            "action": name,
            "code": exc.code,
            "message": str(exc),
            "http_calls": len(transport.requests),
        }
    return {
        "ok": False,
        "reason": "action {} accepted non-object arguments".format(name),
    }


def _pagination_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
    fixture: NetworkFixture,
) -> Dict[str, Any]:
    transport = fixture.pages()
    ctx = _context(adapter, transport, conn=conn)
    result = adapter.sync(ctx, {})
    requests = list(transport.requests)
    recorded = [
        {
            "cursor": item["cursor"],
            "url": item["url"],
            "method": item.get("method"),
            "body": item.get("body"),
        }
        for item in requests
    ]
    if len(result) < 2:
        return {
            "ok": False,
            "reason": "sync returned {} item(s) from two stub pages".format(
                len(result)
            ),
            "requests": recorded,
            "items": len(result),
        }
    if len(requests) < 2:
        return {
            "ok": False,
            "reason": "sync made {} HTTP request(s) for two stub pages".format(
                len(requests)
            ),
            "requests": recorded,
            "items": len(result),
        }
    # The case proves the walk followed page one's cursor, whatever its shape.
    first, second = requests[0], requests[1]
    first_carries = fixture.cursor in (first.get("url") or "") or fixture.cursor in (
        first.get("body") or ""
    )
    second_carries = fixture.cursor in (second.get("url") or "") or fixture.cursor in (
        second.get("body") or ""
    )
    if not second_carries or first_carries:
        return {
            "ok": False,
            "reason": (
                "the provider continuation {} was not followed: first request "
                "carried it={}, second request carried it={}"
            ).format(fixture.cursor, first_carries, second_carries),
            "requests": recorded,
            "items": len(result),
        }
    if getattr(result, "pages", 1) != 2:
        return {
            "ok": False,
            "reason": "sync reported {} page(s), expected 2".format(
                getattr(result, "pages", 1)
            ),
            "requests": recorded,
            "items": len(result),
        }
    final_cursor = getattr(result, "cursor", None)
    next_cursor = getattr(result, "next_cursor", None)
    if next_cursor is not None:
        return {
            "ok": False,
            "reason": "final sync still reports next_cursor {!r}".format(
                next_cursor
            ),
            "requests": recorded,
            "items": len(result),
        }
    return {
        "ok": True,
        "items": len(result),
        "pages": 2,
        "requests": recorded,
        "cursor": final_cursor if isinstance(final_cursor, dict) else {},
        "next_cursor": next_cursor,
    }


def _malformed_cursor_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
    fixture: NetworkFixture,
) -> Dict[str, Any]:
    transport = fixture.malformed()
    ctx = _context(adapter, transport, conn=conn)
    try:
        result = adapter.sync(ctx, {})
    except DaythreadError as exc:
        return {
            "ok": exc.code == "provider_error",
            "code": exc.code,
            "retryable": bool(exc.retryable),
            "message": str(exc),
            "problem": exc.problem(),
            "http_calls": len(transport.requests),
            "reason": "" if exc.code == "provider_error" else (
                "malformed cursor mapped to {}, expected provider_error".format(
                    exc.code
                )
            ),
        }
    return {
        "ok": False,
        "reason": (
            "a malformed provider cursor was silently dropped ({} item(s))"
        ).format(len(result)),
        "http_calls": len(transport.requests),
    }


def _provider_error_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
    fixture: NetworkFixture,
) -> Dict[str, Any]:
    transport = fixture.failing()
    ctx = _context(adapter, transport, conn=conn)
    try:
        adapter.sync(ctx, {})
    except ProviderError as exc:
        problem_dict = exc.problem()
        problem = json.dumps(problem_dict, ensure_ascii=False)
        if exc.code != "provider_error":
            return {
                "ok": False,
                "reason": "provider failure mapped to {}".format(exc.code),
                "code": exc.code,
            }
        if not exc.retryable:
            return {
                "ok": False,
                "reason": "provider_error is not retryable",
                "code": exc.code,
            }
        if STUB_TOKEN in problem or STUB_TOKEN in str(exc):
            return {
                "ok": False,
                "reason": "provider error leaked the stub credential",
                "code": exc.code,
            }
        if "traceback" in problem.lower():
            return {
                "ok": False,
                "reason": "provider error leaked a raw traceback",
                "code": exc.code,
            }
        return {
            "ok": True,
            "code": exc.code,
            "retryable": bool(exc.retryable),
            "message": str(exc),
            "problem": problem_dict,
            "http_calls": len(transport.requests),
        }
    except Exception as exc:  # noqa: BLE001 - prove the mapped error, fail closed
        return {
            "ok": False,
            "reason": "provider failure raised {}: {}".format(
                type(exc).__name__, exc
            ),
        }
    return {
        "ok": False,
        "reason": "a failing provider stub was not surfaced as provider_error",
    }


def _quota_case(
    adapter: connector_adapter.ConnectorAdapter,
    fixture: NetworkFixture,
) -> Dict[str, Any]:
    from . import connectors as host

    conn = _scratch_conn()
    try:
        calls = max(1, int(fixture.short_calls))
        connector_governor.ConnectorGovernor(conn).set_limits(
            adapter.connector_id,
            connector_governor.SYNC_ACTION,
            rpm=calls,
            daily=100,
            burst=calls,
        )
        transport = fixture.short()
        ctx = _context(adapter, transport, conn=conn)
        with host._governed(
            conn,
            adapter.connector_id,
            connector_governor.SYNC_ACTION,
            connector_governor.BACKGROUND,
        ):
            adapter.sync(ctx, {})
        first_calls = len(transport.requests)
        try:
            with host._governed(
                conn,
                adapter.connector_id,
                connector_governor.SYNC_ACTION,
                connector_governor.BACKGROUND,
            ):
                adapter.sync(ctx, {})
        except EgressDenied as exc:
            if len(transport.requests) != first_calls:
                return {
                    "ok": False,
                    "reason": (
                        "a quota-refused call still reached the HTTP stub "
                        "({} -> {} calls)"
                    ).format(first_calls, len(transport.requests)),
                    "code": exc.code,
                }
            if first_calls != fixture.short_calls:
                return {
                    "ok": False,
                    "reason": "expected {} stub call(s) for one pass, recorded {}".format(
                        fixture.short_calls, first_calls
                    ),
                    "code": exc.code,
                }
            return {
                "ok": True,
                "code": exc.code,
                "reason": exc.reason,
                "retryable": bool(exc.retryable),
                "problem": exc.problem(),
                "http_calls": len(transport.requests),
                "first_sync_calls": first_calls,
            }
        return {
            "ok": False,
            "reason": "second governed call was not refused with egress_denied",
            "http_calls": len(transport.requests),
        }
    finally:
        conn.close()


def _health_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
    fixture: Optional[NetworkFixture] = None,
) -> Dict[str, Any]:
    transport = fixture.failing() if fixture is not None else _failing_transport()
    ctx = _context(adapter, transport, conn=conn)
    result = adapter.health(ctx)
    serialized = json.dumps(result, ensure_ascii=False, default=str)
    if not isinstance(result, dict):
        return {"ok": False, "reason": "health returned a non-object status"}
    if result.get("ok") is not False:
        return {
            "ok": False,
            "reason": "health reported ok={!r} for a failing stub".format(
                result.get("ok")
            ),
            "status": result,
        }
    if result.get("status") not in ("unhealthy", "error", "degraded"):
        return {
            "ok": False,
            "reason": "health reported status {!r} for a failing stub".format(
                result.get("status")
            ),
            "status": result,
        }
    missing = [
        key
        for key in ("ok", "connector", "status", "checked_at", "error")
        if key not in result
    ]
    if missing:
        return {
            "ok": False,
            "reason": "health status is missing field(s): {}".format(
                ", ".join(missing)
            ),
            "status": result,
        }
    if STUB_TOKEN in serialized:
        return {
            "ok": False,
            "reason": "health status leaked the stub credential",
        }
    if "traceback" in serialized.lower():
        return {
            "ok": False,
            "reason": "health status leaked a raw traceback",
        }
    return {"ok": True, "status": result}


def _webhook_valid_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    body = json.dumps(
        {"event": "notification", "delivery_id": "delivery-1", "payload": {"id": 1}},
        sort_keys=True,
    ).encode("utf-8")
    headers = _webhook_headers(body, int(NOW.timestamp()))
    ctx = _context(adapter, _short_transport(), conn=conn)
    event = adapter.verify_webhook(ctx, headers, body)
    if not isinstance(event, dict) or event.get("verified") is not True:
        return {
            "ok": False,
            "reason": "valid webhook signature was not accepted as a verified event",
            "event": event,
        }
    if not event.get("event") or "payload" not in event:
        return {
            "ok": False,
            "reason": "verified event is missing the documented event/payload fields",
            "event": event,
        }
    return {"ok": True, "event": event}


def _webhook_tampered_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    body = json.dumps(
        {"event": "notification", "delivery_id": "delivery-1", "payload": {"id": 1}},
        sort_keys=True,
    ).encode("utf-8")
    timestamp = int(NOW.timestamp())
    headers = _webhook_headers(body, timestamp)
    ctx = _context(adapter, _short_transport(), conn=conn)
    # 1) Body tampered after signing.
    body_problem = None
    signature_problem = None
    try:
        adapter.verify_webhook(ctx, headers, body + b" ")
    except DaythreadError as exc:
        body_code = exc.code
        body_problem = exc.problem()
    else:
        return {
            "ok": False,
            "reason": "a tampered webhook body was accepted and emitted an event",
        }
    # 2) Signature tampered for the original body.
    tampered = dict(headers)
    original = tampered[connector_adapter.SIGNATURE_HEADER]
    tampered[connector_adapter.SIGNATURE_HEADER] = (
        original[:-1] + ("0" if original[-1] != "0" else "1")
    )
    try:
        adapter.verify_webhook(ctx, tampered, body)
    except DaythreadError as exc:
        signature_code = exc.code
        signature_problem = exc.problem()
    else:
        return {
            "ok": False,
            "reason": "a tampered webhook signature was accepted and emitted an event",
        }
    if body_code != "invalid_signature" or signature_code != "invalid_signature":
        return {
            "ok": False,
            "reason": (
                "tampered webhook refusal mapped to body={} signature={}, "
                "expected invalid_signature"
            ).format(body_code, signature_code),
            "body_code": body_code,
            "signature_code": signature_code,
        }
    return {
        "ok": True,
        "code": "invalid_signature",
        "body_code": body_code,
        "signature_code": signature_code,
        "problem": body_problem,
        "signature_problem": signature_problem,
    }


def _webhook_malformed_header_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
    *,
    header: str,
    value: str,
) -> Dict[str, Any]:
    body = json.dumps(
        {"event": "notification", "delivery_id": "delivery-1", "payload": {"id": 1}},
        sort_keys=True,
    ).encode("utf-8")
    headers = _webhook_headers(body, int(NOW.timestamp()))
    headers[header] = value
    ctx = _context(adapter, _short_transport(), conn=conn)
    try:
        event = adapter.verify_webhook(ctx, headers, body)
    except connector_adapter.InvalidWebhookSignature as exc:
        if exc.code != "invalid_signature":
            return {
                "ok": False,
                "reason": "malformed header refused with code {}, expected invalid_signature".format(exc.code),
                "code": exc.code,
            }
        return {"ok": True, "code": exc.code, "problem": exc.problem()}
    except Exception as exc:  # fail closed: an unmapped exception is a failure
        return {
            "ok": False,
            "reason": "malformed header raised raw {} instead of InvalidWebhookSignature".format(
                type(exc).__name__
            ),
        }
    return {
        "ok": False,
        "reason": "malformed webhook header was accepted and emitted an event",
        "event": event,
    }


def _webhook_non_ascii_signature_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    return _webhook_malformed_header_case(
        adapter,
        conn,
        header=connector_adapter.SIGNATURE_HEADER,
        value="sha256=\u00e9",
    )


def _webhook_non_ascii_timestamp_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    return _webhook_malformed_header_case(
        adapter,
        conn,
        header=connector_adapter.TIMESTAMP_HEADER,
        value="\u0661\u0667\u0669\u0666\u0667\u0663\u0661\u0662\u0660\u0660",
    )


def _mock_sync_case(adapter: connector_adapter.ConnectorAdapter) -> Dict[str, Any]:
    """Exercise one deterministic mock pass: no HTTP, no path, cursor kept.

    A mock connector is a pure function of the injected clock, so the pass must
    never reach the stub, must return items and must hand the host back exactly
    the cursor it was given — the host persists what the adapter returns, so a
    pass that invented a cursor would silently drop stored state.
    """
    conn = _scratch_conn()
    try:
        transport = _short_transport()
        ctx = _context(adapter, transport, conn=conn)
        cursor = {"conformance": "kept"}
        result = adapter.sync(ctx, dict(cursor))
        if transport.requests:
            return {
                "ok": False,
                "reason": "mock sync reached the HTTP stub {} time(s)".format(
                    len(transport.requests)
                ),
            }
        if not isinstance(result, connector_adapter.SyncResult):
            return {"ok": False, "reason": "mock sync did not return a SyncResult"}
        if not result:
            return {"ok": False, "reason": "mock sync returned no items"}
        if dict(result.cursor or {}) != cursor:
            return {
                "ok": False,
                "reason": "mock sync changed the cursor it was handed",
                "cursor": result.cursor,
            }
        if not result.complete or result.capped:
            return {
                "ok": False,
                "reason": "mock sync reported complete={} capped={}".format(
                    result.complete, result.capped
                ),
            }
        return {
            "ok": True,
            "items": len(result),
            "cursor": result.cursor,
            "complete": bool(result.complete),
            "capped": bool(result.capped),
        }
    finally:
        conn.close()


def _mock_health_case(
    adapter: connector_adapter.ConnectorAdapter,
    conn: sqlite3.Connection,
) -> Dict[str, Any]:
    """A mock provider cannot fail, so health must be a structured healthy status."""
    transport = _short_transport()
    ctx = _context(adapter, transport, conn=conn)
    result = adapter.health(ctx)
    if not isinstance(result, dict):
        return {"ok": False, "reason": "health returned a non-object status"}
    if transport.requests:
        return {
            "ok": False,
            "reason": "mock health reached the HTTP stub {} time(s)".format(
                len(transport.requests)
            ),
        }
    serialized = json.dumps(result, ensure_ascii=False, default=str)
    if result.get("ok") is not True or result.get("status") != "healthy":
        return {
            "ok": False,
            "reason": "mock health reported ok={!r} status={!r}".format(
                result.get("ok"), result.get("status")
            ),
            "status": result,
        }
    missing = [
        key
        for key in ("ok", "connector", "status", "checked_at")
        if key not in result
    ]
    if missing:
        return {
            "ok": False,
            "reason": "health status is missing field(s): {}".format(
                ", ".join(missing)
            ),
            "status": result,
        }
    if STUB_TOKEN in serialized:
        return {"ok": False, "reason": "health status leaked the stub credential"}
    if "traceback" in serialized.lower():
        return {"ok": False, "reason": "health status leaked a raw traceback"}
    return {"ok": True, "status": result}


def run(
    connector_id: str,
    *,
    adapter: Optional[connector_adapter.ConnectorAdapter] = None,
) -> Dict[str, Any]:
    """Run every conformance case for ``connector_id`` and return the report."""
    selected = adapter if adapter is not None else connector_adapter.get_adapter(connector_id)
    report: Dict[str, Any] = {
        "ok": False,
        "id": connector_id,
        "schema": connector_schema.SCHEMA_VERSION,
        "digest": None,
        "cases": [],
    }
    if selected is None:
        report["cases"].append(
            _case(
                "adapter_load",
                False,
                reason="no adapter registered for connector {}".format(connector_id),
            )
        )
        return report
    local = _is_local_adapter(selected)
    mock = _is_mock_adapter(selected)
    offline = _is_offline_adapter(selected)
    fixture: Optional[NetworkFixture] = None
    if not offline:
        fixture = get_fixture(connector_id)
        if fixture is None:
            # Fail closed: without a provider fixture the transport cases
            # cannot run, and a network adapter must never be reported as a
            # pass on the cases that would have exercised it.
            report["cases"].append(
                _case(
                    "adapter_load",
                    False,
                    reason="no conformance fixture for connector {}".format(
                        connector_id
                    ),
                )
            )
            return report
    conn = _scratch_conn()
    try:
        cases = [
            _run_case(
                "manifest",
                lambda: _manifest_case(connector_id, selected),
            ),
            _run_case(
                "actions",
                lambda: _actions_case(selected, conn),
            ),
            _run_case(
                "action_unknown",
                lambda: _unknown_action_case(selected, conn),
            ),
            _run_case(
                "input_validation",
                lambda: _input_validation_case(selected, conn),
            ),
        ]
        if local:
            # A local connector has no transport pagination, token or webhook
            # protocol.  Run the one case that proves its filesystem seam
            # instead of reporting HTTP-only cases as skipped failures.
            cases.append(
                _run_case(
                    "sync_local",
                    lambda: _local_sync_case(connector_id, selected),
                )
            )
        elif mock:
            # A mock connector has no transport, no configured path and no
            # webhook either: its pass is a pure function of the injected clock.
            cases.append(
                _run_case(
                    "sync_offline",
                    lambda: _mock_sync_case(selected),
                )
            )
        else:
            cases.extend(
                [
                    _run_case(
                        "sync_pagination",
                        lambda: _pagination_case(selected, conn, fixture),
                    ),
                    _run_case(
                        "cursor_malformed",
                        lambda: _malformed_cursor_case(selected, conn, fixture),
                    ),
                    _run_case(
                        "provider_error",
                        lambda: _provider_error_case(selected, conn, fixture),
                    ),
                    _run_case(
                        "quota",
                        lambda: _quota_case(selected, fixture),
                    ),
                ]
            )
        if mock:
            cases.append(
                _run_case(
                    "health",
                    lambda: _mock_health_case(selected, conn),
                )
            )
        else:
            cases.append(
                _run_case(
                    "health",
                    lambda: _health_case(selected, conn, fixture),
                )
            )
        if not offline:
            cases.extend(
                [
                    _run_case(
                        "webhook_valid",
                        lambda: _webhook_valid_case(selected, conn),
                    ),
                    _run_case(
                        "webhook_tampered",
                        lambda: _webhook_tampered_case(selected, conn),
                    ),
                    _run_case(
                        "webhook_non_ascii_signature",
                        lambda: _webhook_non_ascii_signature_case(selected, conn),
                    ),
                    _run_case(
                        "webhook_non_ascii_timestamp",
                        lambda: _webhook_non_ascii_timestamp_case(selected, conn),
                    ),
                ]
            )
    finally:
        conn.close()
    report["cases"] = cases
    manifest_case = next(
        (case for case in cases if case["name"] == "manifest"), None
    )
    if manifest_case and isinstance(manifest_case.get("digest"), str):
        report["digest"] = manifest_case["digest"]
    report["ok"] = all(case["ok"] for case in cases)
    return report


def failed_cases(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [case for case in report.get("cases", []) if not case.get("ok")]

"""Local-only HTTP API with bearer auth, rate limits, and pagination."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import shlex
import socket
import sqlite3
import ssl
import threading
import time
from datetime import date, datetime, timedelta, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, NamedTuple, Optional, Tuple, Union, cast
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

from . import (
    __version__,
    backup,
    brief,
    budgets,
    commitments,
    connectors,
    consent,
    controls,
    dlp,
    events,
    evidence,
    export,
    hosted_oauth,
    human,
    ledger,
    memory,
    migrations,
    models,
    net,
    oauth,
    obs,
    paging,
    policy,
    policy_store,
    proactivity,
    receipt,
    runtime,
    scheduler,
    syncops,
    tasks,
    timers,
    tools,
    ui,
    ui_answers,
    webhook,
)
from .db import connect, get_setting, init_db, is_initialized, transaction, utc_now
from .errors import DaythreadError, PolicyDeniedError, ValidationError, coerce_error, error_for_code

MAX_BODY = 1_048_576
# `POST /v1/dlp/scan` is a preflight, not a bulk import: the cap keeps one
# request from pinning a worker on a pathological document. It is refused with a
# validation error naming the limit rather than truncated, because a scan of the
# first N characters would report "clean" for the part it never read.
DLP_TEXT_LIMIT = 65_536


class _Tagged(NamedTuple):
    """A route result that also carries response headers (``ETag``, ``Allow``)."""

    status: int
    payload: Any
    headers: Dict[str, str]


def _fact_etag(payload: Any) -> str:
    """A strong validator over exactly the representation the client read.

    Facts have no integer version, and some lifecycle writes (pin) change the
    row without touching ``updated_at``; hashing the serialized fact makes every
    visible change produce a new tag and keeps the validator honest.
    """
    return '"{}"'.format(memory.fact_revision(payload))


def _entity_tags(value: str) -> list[str]:
    """Split an ``If-Match`` value into its comma-separated entity-tags.

    RFC 9110 allows a list (``"a", "b"``) and an opaque tag may itself contain
    a comma, so only commas outside the quoted tag are separators.
    """
    tags = []
    current = []
    in_quotes = False
    for char in value:
        if char == '"':
            in_quotes = not in_quotes
            current.append(char)
        elif char == "," and not in_quotes:
            tags.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    tags.append("".join(current).strip())
    return tags


def _if_match_satisfied(supplied: str, current: str) -> bool:
    """Apply RFC 9110's strong comparison to a whole ``If-Match`` field.

    ``*`` matches any current representation. Any member of a list may match,
    but a weak tag (``W/"..."``) never does: ``If-Match`` requires the strong
    comparison function.
    """
    supplied = supplied.strip()
    if supplied == "*":
        return True
    for tag in _entity_tags(supplied):
        if not tag or tag[:2].upper() == "W/":
            continue
        if tag == current:
            return True
    return False


HTML_CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
    "img-src 'self' data:; connect-src 'self'; manifest-src 'self'; "
    "worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
FRAME_CONTENT_SECURITY_POLICY = "frame-ancestors 'none'"
STATIC_CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'"
WORKER_CONTENT_SECURITY_POLICY = "default-src 'none'; connect-src 'self'; frame-ancestors 'none'"


def _html_csp(nonce: str) -> str:
    return HTML_CONTENT_SECURITY_POLICY.format(nonce=nonce)
PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

# The post/redirect/get flash for an approval decision: set on the 303, read
# once by the page it lands on, and cleared by that response (A03-1, #378).
_DECISION_COOKIE = "dt_ui_decision"
_CONNECTOR_COOKIE = "dt_ui_connector"
_CONNECTOR_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
#: The cap reasons the flash cookie may carry, from ``connectors.cap_notice``.
_CAP_REASONS = frozenset(
    {
        "window",
        "page",
        "pages",
        "messages",
        "provider",
        "scan_budget",
        "document_cap",
        "-",
    }
)


def _connector_notice(raw: str) -> Optional[Dict[str, Any]]:
    """Parse the one-shot connector flash set by the POST handler.

    Only the shapes this server writes are accepted; anything else is dropped
    and the cookie cleared, so a crafted cookie cannot inject text into the
    page.
    """
    parts = str(raw or "").split(":")
    if (
        len(parts) in (5, 8, 10)
        and parts[0] == "sync"
        and _CONNECTOR_ID.match(parts[1])
        and parts[2].isdigit()
        and parts[3].isdigit()
        and parts[4] in ("0", "1")
    ):
        notice = {
            "kind": "sync",
            "id": parts[1],
            "inserted": int(parts[2]),
            "items": int(parts[3]),
            "cap_hit": parts[4] == "1",
        }
        if len(parts) >= 8:
            # The reason travels through the redirect: the page must word the
            # cap by the bound that stopped the pass, and only the sync knows it.
            if parts[5] not in ("0", "1") or not parts[6].isdigit():
                return None
            if parts[7] not in _CAP_REASONS:
                return None
            notice["cap_resumes"] = parts[5] == "1"
            notice["cap_limit"] = int(parts[6]) or None
            notice["cap_reason"] = None if parts[7] == "-" else parts[7]
        if len(parts) == 10:
            if not all(re.fullmatch(r"[0-9]{1,10}", n) for n in parts[8:]):
                return None
            notice["updated"], notice["removed"] = map(int, parts[8:])
        return notice
    if len(parts) == 2 and parts[0] in ("granted", "expired", "denied", "changed", "failed", "paused") and _CONNECTOR_ID.fullmatch(parts[1]):
        return {"kind": parts[0], "id": parts[1]}
    if len(parts) == 2 and parts[0] == "off" and _CONNECTOR_ID.match(parts[1]):
        return {"kind": "disconnect", "id": parts[1]}
    return None


def _read_cookie(header: Optional[str], name: str) -> str:
    """One cookie value from a `Cookie:` header, or "" when absent or broken."""
    if not header:
        return ""
    jar = SimpleCookie()
    try:
        jar.load(header)
    except CookieError:
        return ""
    morsel = jar.get(name)
    return morsel.value if morsel is not None else ""


class TokenPermissionError(DaythreadError):
    """Fail-closed token lifecycle error: unsafe path, mode, or write."""

    code = "token_permission"
    status = 500


def _chmod_or_fail(path: Path, mode: int) -> None:
    try:
        os.chmod(str(path), mode)
    except OSError as exc:
        command = "chmod {:o} {}".format(mode, shlex.quote(str(path)))
        raise TokenPermissionError(
            "refusing to start: cannot set permissions {:04o} on {}: {}. "
            "Fix: {}".format(mode, path, exc, command)
        ) from exc


def _write_token_atomically(home: Path, path: Path, token: str) -> None:
    """Write via a private temp file + ``rename``; never truncate the old token.

    A failure anywhere before ``os.replace`` leaves the previous ``api_token``
    intact, so a failed rotation does not destroy the working token.
    """
    tmp = home / ".api_token.{}.tmp".format(secrets.token_hex(8))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: Optional[int] = None
    try:
        fd = os.open(str(tmp), flags, 0o600)
        fchmod = getattr(os, "fchmod", None)
        if fchmod is not None:
            fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            handle.write(token)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp), str(path))
    except OSError as exc:
        if fd is not None:
            os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise TokenPermissionError(
            "refusing to start: cannot write {} safely: {}. "
            "Fix: check permissions on {}; the previous token was kept".format(
                path, exc, shlex.quote(str(home))
            )
        ) from exc
    # The temp file was already opened 0600; os.replace keeps that mode.


def ensure_token(home: Path, rotate: bool = False) -> str:
    """Create/rotate the 0600 ``api_token`` in ``home``, failing closed.

    A symlinked ``home`` itself is refused; symlinks in *ancestor* directories
    are out of scope (they need write access to the parent, a local threat
    outside this function). Rotation writes a private temp file and renames it
    over the token, so a failed rotation keeps the previous token usable.
    """
    home = Path(home)
    if home.is_symlink():
        raise TokenPermissionError(
            "refusing to start: {} is a symlink; pass a real directory so the token "
            "cannot be redirected. Fix: rm {}".format(
                home, shlex.quote(str(home))
            )
        )
    home.mkdir(parents=True, exist_ok=True)
    _chmod_or_fail(home, 0o700)
    path = home / "api_token"
    if path.is_symlink():
        raise TokenPermissionError(
            "refusing to start: {} is a symlink; remove it and let dt serve create a real "
            "0600 token file. Fix: rm {}".format(path, shlex.quote(str(path)))
        )
    if path.exists() and not rotate:
        _chmod_or_fail(path, 0o600)
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    if path.exists():
        _chmod_or_fail(path, 0o600)
    token = secrets.token_urlsafe(32)
    _write_token_atomically(home, path, token)
    return token


class ApiServer:
    def __init__(
        self,
        home: Path,
        db_path: Path,
        host: str = "127.0.0.1",
        port: int = 8765,
        rotate_token: bool = False,
        certfile: Optional[str] = None,
        keyfile: Optional[str] = None,
        ui_embed_token: Optional[bool] = None,
    ) -> None:
        self.home = Path(home)
        self.db_path = Path(db_path)
        self.token = ensure_token(self.home, rotate=rotate_token)
        # Sampled ``api.sse.connected`` audit counter: per server, not per
        # process, so the first stream after a restart is always recorded.
        self.sse_audit: Dict[str, int] = {"count": 0}
        handler = _make_handler(
            self.home,
            self.db_path,
            self.token,
            ui_embed_token=ui_embed_token,
            sse_audit=self.sse_audit,
        )
        self.httpd = ThreadingHTTPServer((host, port), handler)
        self.certfile = certfile
        if certfile and keyfile:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=certfile, keyfile=keyfile)
            self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def scheme(self) -> str:
        return "https" if self.certfile else "http"

    def start(self) -> "ApiServer":
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        # Wake every open stream first: a handler blocked on a client socket
        # would otherwise keep the process from finishing its shutdown.
        events.close_all()
        self.httpd.shutdown()
        self.httpd.server_close()
        if self.thread:
            self.thread.join(timeout=2)

    def serve_forever(self) -> None:
        self.httpd.serve_forever()


def _calendar_day(value: str) -> date:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("Choose a calendar date in YYYY-MM-DD format.")
    day = date.fromisoformat(value)
    if not 1900 <= day.year <= 9998:
        raise ValueError("Choose a year between 1900 and 9998.")
    return day


def _calendar_time(day: date, value: str) -> datetime:
    """Interpret wall time in the same local timezone used by Today."""
    if not re.fullmatch(r"[0-9]{2}:[0-9]{2}", value):
        raise ValueError("Choose a time in HH:MM format.")
    wall = datetime.combine(day, datetime.strptime(value, "%H:%M").time())
    first = wall.replace(fold=0).astimezone()
    second = wall.replace(fold=1).astimezone()
    if first.utcoffset() != second.utcoffset() or first.replace(tzinfo=None) != wall:
        raise ValueError("This time is skipped or repeated by a clock change. Choose another time.")
    return first


def _make_handler(
    home: Path,
    db_path: Path,
    token: str,
    ui_embed_token: Optional[bool] = None,
    sse_audit: Optional[Dict[str, int]] = None,
):
    audit_counts: Dict[str, int] = (
        sse_audit if sse_audit is not None else {"count": 0}
    )
    csrf_secret = secrets.token_hex(32)
    # The page carries its own history. Bind the exact bytes to a one-use
    # ticket so a client cannot splice in system messages or other tabs.
    ask_tickets: Dict[str, Tuple[str, float, bytes]] = {}
    ask_lock = threading.Lock()
    proxy_key = os.environ.get("DAYTHREAD_UI_PROXY_KEY", "")
    if proxy_key:
        if not re.fullmatch("[0-9a-f]{64}", proxy_key):
            raise ValueError("DAYTHREAD_UI_PROXY_KEY requires 64 lowercase hex characters")
        # Remote pages must never receive the API credential.
        ui_embed_token = False

    origin = os.environ.get("DAYTHREAD_UI_ORIGIN", "")
    hosted = None
    if origin:
        if not proxy_key:
            raise ValueError("DAYTHREAD_UI_ORIGIN requires DAYTHREAD_UI_PROXY_KEY")
        origin = hosted_oauth.validate_origin(origin)
        hosted = hosted_oauth.HostedOAuth(home, origin)

    class Handler(BaseHTTPRequestHandler):
        server_version = "daythread/{}".format(__version__)

        def log_message(self, fmt: str, *args: Any) -> None:
            # BaseHTTPRequestHandler includes the complete request target by default.
            if "?" not in getattr(self, "requestline", ""):
                obs.get_logger().debug(fmt % args)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802 - http.server API
            self._handle("POST")

        def do_DELETE(self) -> None:  # noqa: N802 - http.server API
            self._handle("DELETE")

        def _handle(self, method: str) -> None:
            request_id = self.headers.get("X-Request-Id") or uuid4().hex
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = parse_qs(parsed.query)
            conn = connect(db_path)
            net_tokens = net.push_bind(conn)
            try:
                if not is_initialized(conn):
                    init_db(conn)
                else:
                    migrations.migrate(conn)
                if not self._host_allowed(conn):
                    self._problem(error_for_code("invalid_host"), request_id)
                    return
                if path == "/ui" or path.startswith("/ui/") or path == "/ui-sw.js":
                    if not self._ui_access_allowed():
                        self._problem(error_for_code("unauthorized", "Use the authenticated UI proxy"), request_id)
                        return
                if path.startswith(hosted_oauth.PREFIX) and method == "GET":
                    self._hosted_callback(conn, parsed, request_id)
                    return
                if path == "/v1/health":
                    payload = {"ok": True, "version": __version__}
                    try:
                        document = controls.status(conn)
                        document["auto_freeze"] = controls.auto_freeze_status(conn)
                        payload["controls"] = document
                    except Exception:  # noqa: BLE001 - a status line must not fail health
                        payload["controls"] = {
                            "safe_mode": False,
                            "frozen": [],
                            "freezes": [],
                            "flags": {},
                            "auto_freeze": {"armed": [], "last": None},
                        }
                    self._json(200, payload, request_id)
                    return
                if path in ("/ui/manifest.webmanifest", "/ui/icon.svg", "/ui-sw.js",
                            "/ui/offline"):
                    self._handle_ui_pwa(path, method, conn, request_id)
                    return
                if path == "/ui/calendar" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    try:
                        day = _calendar_day(query["day"][0]) if "day" in query else date.today()
                    except ValueError as exc:
                        self._problem_page(error_for_code("validation_error", str(exc)), request_id)
                        return
                    page_nonce = ui.nonce()
                    page = ui.calendar_page(conn, ui.csrf_token(csrf_secret, token), page_nonce, day)
                    self._html(200, page, request_id, page_nonce)
                    return
                if path == "/ui/ask/setup" and method in ("GET", "POST"):
                    self._handle_model_setup(conn, method, request_id)
                    return
                if path == "/ui/ask" and method in ("GET", "POST"):
                    self._handle_ui_ask(conn, method, request_id)
                    return
                if path == "/ui" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.today_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            embed_token=_page_embed_token(conn, ui_embed_token, token),
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path == "/ui/proactivity" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.proactivity_page(
                            conn,
                            page_nonce,
                            embed_token=_page_embed_token(conn, ui_embed_token, token),
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path == "/ui/commitments" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.commitments_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            embed_token=_page_embed_token(conn, ui_embed_token, token),
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path == "/ui/approvals" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    flash = _read_cookie(self.headers.get("Cookie"), _DECISION_COOKIE)
                    decided, _, decided_run = flash.partition(":")
                    if decided not in ("approve", "reject") or not decided_run.isalnum():
                        decided, decided_run = "", ""
                    extra_headers = (
                        {
                            "Set-Cookie": "{}={}; Path=/ui; Max-Age=0; "
                            "HttpOnly; SameSite=Strict".format(_DECISION_COOKIE, "")
                        }
                        if decided
                        else None
                    )
                    self._html(
                        200,
                        ui.approvals_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            embed_token=_page_embed_token(conn, ui_embed_token, token),
                            decided=decided,
                            decided_run=decided_run,
                        ),
                        request_id,
                        page_nonce,
                        extra_headers=extra_headers,
                    )
                    return
                if path.startswith("/ui/approvals/"):
                    self._handle_ui_approval(path, method, conn, request_id)
                    return
                if path == "/ui/runs":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    if method != "GET":
                        self._problem(
                            error_for_code("method_not_allowed"),
                            request_id,
                            extra_headers={"Allow": "GET"},
                        )
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.runs_page(
                            conn,
                            page_nonce,
                            state=(query.get("state", [""])[0] or "")[:40],
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path.startswith("/ui/runs/"):
                    self._handle_ui_run(path, method, conn, request_id)
                    return
                if path == "/ui/conflicts" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.conflicts_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            subject=(query.get("subject", [""])[0] or "")[:120],
                            status=(query.get("status", ["open"])[0] or "open"),
                            include_sensitive=query.get(
                                "include_sensitive", ["0"]
                            )[0]
                            in ("1", "true", "yes"),
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path.startswith("/ui/conflicts/") and method == "POST":
                    self._handle_ui_conflict(path, conn, request_id)
                    return
                if path.startswith("/ui/sync-conflicts/") and method == "POST":
                    self._handle_ui_sync_conflict(path, conn, request_id)
                    return
                if path == "/ui/facts" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.facts_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            q=(query.get("q", [""])[0] or "")[:200],
                            subject=(query.get("subject", [""])[0] or "")[:120],
                            embed_token=_page_embed_token(
                                conn, ui_embed_token, token
                            ),
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path.startswith("/ui/facts/") and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    fact_match = re.match(r"^/ui/facts/([0-9a-f]{32})$", path)
                    if not fact_match:
                        self._problem_page(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    try:
                        fact_html = ui.fact_detail_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            fact_match.group(1),
                            embed_token=_page_embed_token(
                                conn, ui_embed_token, token
                            ),
                        )
                    except KeyError:
                        self._problem_page(error_for_code("not_found"), request_id)
                        return
                    self._html(200, fact_html, request_id, page_nonce)
                    return
                if path == "/ui/facts" and method == "POST":
                    self._handle_ui_fact_create(conn, request_id)
                    return
                if path.startswith("/ui/facts/") and method == "POST":
                    self._handle_ui_fact(path, conn, request_id)
                    return
                if path.startswith("/ui/questions/") and method in ("GET", "POST"):
                    self._handle_ui_question(path, method, conn, request_id)
                    return
                if path == "/ui/inbox" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.inbox_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            embed_token=_page_embed_token(
                                conn, ui_embed_token, token
                            ),
                            kind=(query.get("kind", [""])[0] or "")[:40],
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path == "/ui/tasks" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.tasks_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            embed_token=_page_embed_token(
                                conn, ui_embed_token, token
                            ),
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if method == "POST" and path in ("/ui/task-plans", "/ui/commitments", "/ui/calendar"):
                    self._handle_ui_proposal(path, conn, request_id)
                    return
                if path == "/ui/tasks" and method == "POST":
                    self._handle_ui_task_create(conn, request_id)
                    return
                if path.startswith("/ui/tasks/") and method == "POST":
                    self._handle_ui_task(path, conn, request_id)
                    return
                if path.startswith("/ui/commitments/") and method == "POST":
                    self._handle_ui_commitment(path, conn, request_id)
                    return
                if path == "/ui/connections" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    raw_flash = _read_cookie(
                        self.headers.get("Cookie"), _CONNECTOR_COOKIE
                    )
                    self._html(
                        200,
                        ui.connections_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            embed_token=_page_embed_token(
                                conn, ui_embed_token, token
                            ),
                            notice=_connector_notice(raw_flash),
                            callback_base=(origin + hosted_oauth.PREFIX if hosted else "" if proxy_key else None),
                        ),
                        request_id,
                        page_nonce,
                        extra_headers=(
                            {
                                "Set-Cookie": "{}={}; Path=/ui; Max-Age=0; "
                                "HttpOnly; SameSite=Strict".format(
                                    _CONNECTOR_COOKIE, ""
                                )
                            }
                            if raw_flash
                            else None
                        ),
                    )
                    return
                if path.startswith("/ui/connectors/") and method == "POST":
                    self._handle_ui_connector(path, conn, request_id)
                    return
                if path == "/ui/trust" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.trust_page(
                            conn,
                            ui.csrf_token(csrf_secret, token),
                            page_nonce,
                            embed_token=_page_embed_token(
                                conn, ui_embed_token, token
                            ),
                            home=home,
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if path == "/ui/trust" and method == "POST":
                    self._handle_ui_trust(conn, request_id)
                    return
                if path == "/ui/system" and method == "GET":
                    if not _ui_enabled(conn):
                        self._problem(error_for_code("not_found"), request_id)
                        return
                    page_nonce = ui.nonce()
                    self._html(
                        200,
                        ui.system_page(
                            conn,
                            page_nonce,
                            embed_token=_page_embed_token(
                                conn, ui_embed_token, token
                            ),
                        ),
                        request_id,
                        page_nonce,
                    )
                    return
                if (
                    method == "POST"
                    and path.startswith("/v1/webhooks/")
                    and not _is_subscription_management_path(path)
                ):
                    self._handle_webhook(path, conn, request_id)
                    return
                if not self._authorized():
                    # #407: a rejected bearer check is a durable signal, not a
                    # forgotten 401.  The row carries the surface and the reason
                    # only; the presented token is never part of it.
                    controls.record_auth_failure(conn, "api", "unauthorized")
                    self._problem(error_for_code("unauthorized"), request_id)
                    return
                try:
                    limit = int(get_setting(conn, "api.rate_limit_per_minute", "120") or 120)
                except (TypeError, ValueError):
                    limit = 120
                if not _rate_limit(conn, token, limit):
                    self._problem(
                        error_for_code("rate_limited"),
                        request_id,
                        extra_headers={"Retry-After": "60"},
                    )
                    return
                if method == "GET" and path == "/metrics":
                    self._text(200, _prometheus(conn), request_id)
                    return
                if method == "GET" and path == "/v1/events":
                    self._stream_events(conn, request_id)
                    return
                body = self._read_body() if method == "POST" else {}
                result = self._route(method, path, query, body, conn)
                if isinstance(result, _Tagged):
                    self._json(
                        result.status,
                        result.payload,
                        request_id,
                        extra_headers=result.headers,
                    )
                    return
                status, payload = result
                self._json(status, payload, request_id)
            except DaythreadError as exc:
                self._problem(exc, request_id)
            except (KeyError, ValueError) as exc:
                self._problem(coerce_error(exc), request_id)
            except Exception as exc:  # noqa: BLE001 - never leak tracebacks
                obs.get_logger().exception("api request failed")
                self._problem(coerce_error(exc), request_id)
            finally:
                net.pop_bind(net_tokens)
                conn.close()

        def _require_if_match(
            self, conn: sqlite3.Connection, fact_id: str
        ) -> None:
            """Enforce the fact precondition: 404, then 428 or 412, never a blind write."""
            current = _fact_etag(memory.get_fact(conn, fact_id))
            supplied = (self.headers.get("If-Match") or "").strip()
            if not supplied:
                raise error_for_code(
                    "precondition_required",
                    "send If-Match: the ETag from GET /v1/facts/{}".format(fact_id),
                )
            if not _if_match_satisfied(supplied, current):
                raise error_for_code(
                    "precondition_failed",
                    "fact {} changed since that ETag; GET it again".format(fact_id),
                )

        def _conditional_write(
            self,
            conn: sqlite3.Connection,
            fact_id: str,
            write: Callable[[], Any],
        ) -> Any:
            """Run the precondition and the write under one SQLite write lock.

            ``BEGIN IMMEDIATE`` takes the database's single writer slot before
            the tag is read. A second request carrying the same tag waits for
            this one to commit, re-reads the new row, and gets 412 instead of
            overwriting a value it never saw. That is the difference between a
            check followed by an unrelated UPDATE and a conditional write.
            """
            with ledger.event_append_lock(), transaction(conn):
                conn.execute("BEGIN IMMEDIATE")
                self._require_if_match(conn, fact_id)
                return write()

        def _route(
            self,
            method: str,
            path: str,
            query: Dict[str, list],
            body: Dict[str, Any],
            conn: sqlite3.Connection,
        ) -> Union[Tuple[int, Any], _Tagged]:
            if method == "GET" and path == "/v1/version":
                return 200, {"version": __version__}
            if method == "GET" and path == "/v1/policy":
                version = None
                try:
                    version = policy_store.active_version(conn)
                    if version is None:
                        raise error_for_code(
                            "not_found",
                            "no active policy document exists; legacy risk settings are in effect",
                        )
                    digest, rules = policy_store.load_version(conn, version)
                    document = policy_store.load_document(conn, version)["document"]
                    return 200, {
                        "version": version,
                        "digest": digest,
                        "rule_count": len(rules),
                        "document": document,
                    }
                except policy_store.PolicyVersionError:
                    raise error_for_code(
                        "conflict",
                        "stored policy version {} failed verification".format(version)
                        if version is not None
                        else "the active policy version is unreadable",
                    )
            if method == "GET" and path == "/v1/openapi.json":
                return 200, _openapi()
            if method == "GET" and path == "/v1/export":
                include_sensitive = query.get("include_sensitive", ["0"])[0] in (
                    "1", "true", "yes",
                )
                include_recordings = query.get("include_recordings", ["0"])[0] in (
                    "1", "true", "yes",
                )
                as_of = query.get("as_of", [None])[0] or None
                timeline = query.get("timeline", ["valid"])[0]
                document = export.export_json(
                    conn,
                    include_sensitive=include_sensitive,
                    include_recordings=include_recordings,
                    as_of=as_of,
                    timeline=timeline,
                )
                return 200, document
            if method == "GET" and path == "/v1/today":
                evening = query.get("evening", ["0"])[0] in ("1", "true", "yes")
                kind = "evening" if evening else "morning"
                length = query.get("length", ["standard"])[0]
                data = (
                    brief.evening_brief(conn)
                    if evening
                    else brief.morning_brief(conn)
                )
                record = brief.compose(conn, kind, length=length, data=data, persist=False)
                payload = dict(data)
                payload.update(
                    {
                        "brief": record,
                        "sections": record["sections"],
                        "citations": record["citations"],
                        "degraded": record["degraded"],
                        "fallback_reason": record.get("fallback_reason"),
                    }
                )
                return 200, payload
            if method == "GET" and path == "/v1/facts":
                limit, offset = _paging(query)
                cursor = query.get("cursor", [None])[0] or None
                if cursor and "offset" in query:
                    raise ValueError(
                        "cursor and offset are mutually exclusive; "
                        "drop offset and resync from the first page"
                    )
                q = query.get("q", [""])[0]
                include_sensitive = query.get("include_sensitive", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                include_archived = query.get("include_archived", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                as_of = query.get("as_of", [None])[0] or None
                if as_of is not None:
                    if cursor or q:
                        raise ValueError(
                            "as_of cannot be combined with q or cursor"
                        )
                    include_deleted = query.get("include_deleted", ["0"])[0] in (
                        "1", "true", "yes",
                    )
                    rows = memory.as_of(
                        conn,
                        as_of,
                        timeline=query.get("timeline", ["valid"])[0],
                        include_sensitive=include_sensitive,
                        include_deleted=include_deleted,
                        include_archived=include_archived,
                    )
                    return _paged_result(rows, None, False)
                fact_filters = {
                    "type": query.get("type", [None])[0],
                    "subject": query.get("subject", [None])[0],
                    "q": q or None,
                    "include_sensitive": include_sensitive,
                    "include_archived": include_archived,
                }
                # The two views of /v1/facts page on different keys: the plain
                # list on (updated_at, id), the ranked one on the six-part sort
                # key. The filter digest already separates them by ``q``; the
                # arity check turns a cross-view replay into the documented
                # 400 instead of an IndexError inside the page builder.
                cursor_payload = (
                    paging.decode(
                        home,
                        "facts",
                        fact_filters,
                        cursor,
                        key_arity=4 if q else 2,
                        conn=conn,
                    )
                    if cursor
                    else None
                )
                if q:
                    explain = query.get("explain", ["0"])[0] in ("1", "true", "yes")
                    if explain:
                        if cursor:
                            raise ValueError(
                                "cursor pagination is not available with explain; "
                                "drop explain or resync without a cursor"
                            )
                        return 200, memory.hybrid_search(
                            conn,
                            q,
                            limit=limit,
                            include_sensitive=include_sensitive,
                            include_archived=include_archived,
                            explain=True,
                        )
                    moment = _cursor_moment(cursor_payload) or datetime.now(
                        timezone.utc
                    )
                    data = memory.hybrid_search(
                        conn,
                        q,
                        limit=limit + 1,
                        include_sensitive=include_sensitive,
                        include_archived=include_archived,
                        now=moment,
                        after=(cursor_payload or {}).get("k"),
                    )
                    included = [
                        entry
                        for entry in data["candidates"]
                        if entry["included"] and not entry.get("cursor_before")
                    ]
                    page = data["results"][:limit]
                    next_cursor = None
                    if len(data["results"]) > limit and page:
                        entry = included[len(page) - 1]
                        next_cursor = paging.encode(
                            home,
                            "facts",
                            fact_filters,
                            [
                                entry["score"],
                                entry["confidence"],
                                entry["updated_at"],
                                entry["fact_id"],
                            ],
                            as_of=moment.isoformat(),
                            conn=conn,
                        )
                    return _paged_result(page, next_cursor, cursor is not None)
                before = (cursor_payload or {}).get("k")
                rows = memory.list_facts(
                    conn,
                    subject_type=query.get("type", [None])[0],
                    subject_id=query.get("subject", [None])[0],
                    include_sensitive=include_sensitive,
                    include_archived=include_archived,
                    limit=limit + 1,
                    offset=offset,
                    before=tuple(before) if before else None,
                )
                next_cursor = None
                if len(rows) > limit and limit:
                    last = rows[limit - 1]
                    next_cursor = paging.encode(
                        home, "facts", fact_filters, [last["updated_at"], last["id"]], conn=conn
                    )
                return _paged_result(rows[:limit], next_cursor, cursor is not None)
            if method == "POST" and path == "/v1/facts":
                for flag in ("pinned", "decay_exempt"):
                    if flag in body and not isinstance(body[flag], bool):
                        raise ValueError("{} must be a boolean".format(flag))
                for field in ("subject_type", "subject_id", "predicate"):
                    if field in body and not isinstance(body[field], str):
                        raise ValueError("{} must be a string".format(field))
                if isinstance(body.get("importance"), bool):
                    raise ValueError("importance must be a number between 0 and 1")
                if isinstance(body.get("confidence"), bool):
                    raise ValueError("confidence must be between 0 and 1")
                tags = body.get("tags") or []
                if not isinstance(tags, list) or not all(
                    isinstance(tag, str) for tag in tags
                ):
                    raise ValueError("tags must be a list of strings")
                metadata = body.get("metadata") or {}
                if not isinstance(metadata, dict):
                    raise ValueError("metadata must be an object")
                fact = memory.add_fact(
                    conn,
                    str(body.get("subject_type", "self")),
                    str(body.get("subject_id", "self")),
                    str(body.get("predicate", "")),
                    body.get("value"),
                    confidence=body.get("confidence", 0.8),
                    sensitivity=str(body.get("sensitivity", "normal")),
                    valid_from=body.get("valid_from"),
                    tags=tags,
                    metadata=metadata,
                    importance=body.get("importance", 0.5),
                    pinned=bool(body.get("pinned", False)),
                    decay_exempt=bool(body.get("decay_exempt", False)),
                )
                return 201, fact
            if method == "GET" and path == "/v1/sync/conflicts":
                include_sensitive = query.get("include_sensitive", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                include_resolved = query.get("include_resolved", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                return 200, syncops.list_conflicts(
                    conn,
                    include_resolved=include_resolved,
                    include_sensitive=include_sensitive,
                )
            if method == "GET" and path.startswith("/v1/sync/conflicts/"):
                parts = path.split("/")
                if len(parts) != 5:
                    raise KeyError(path)
                include_sensitive = query.get("include_sensitive", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                return 200, syncops.get_conflict(
                    conn, parts[4], include_sensitive=include_sensitive
                )
            if method == "POST" and path.startswith("/v1/sync/conflicts/"):
                parts = path.split("/")
                if len(parts) != 6 or parts[5] != "resolve":
                    raise KeyError(path)
                mode = str(body.get("mode") or "")
                if not mode:
                    raise ValueError("mode is required")
                include_sensitive = body.get("include_sensitive", False)
                if not isinstance(include_sensitive, bool):
                    raise ValueError("include_sensitive must be a boolean")
                note = body.get("note", "")
                if not isinstance(note, str):
                    raise ValueError("note must be a string")
                expected = body.get("expected_local_version")
                if expected is not None and (
                    isinstance(expected, bool) or not isinstance(expected, int)
                ):
                    raise ValueError(
                        "expected_local_version must be an integer"
                    )
                return 200, syncops.resolve_conflict(
                    conn,
                    parts[4],
                    mode,
                    expected_local_version=expected,
                    note=note,
                    include_sensitive=include_sensitive,
                )
            if method == "GET" and path == "/v1/conflicts":
                include_sensitive = query.get("include_sensitive", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                include_resolved = query.get("include_resolved", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                clusters = memory.list_conflict_clusters(
                    conn,
                    include_sensitive=include_sensitive,
                    include_resolved=include_resolved,
                )
                subject = query.get("subject", [None])[0]
                predicate = query.get("predicate", [None])[0]
                if subject:
                    clusters = [
                        item for item in clusters if item["subject_id"] == subject
                    ]
                if predicate:
                    clusters = [
                        item for item in clusters if item["predicate"] == predicate
                    ]
                return 200, clusters
            if method == "GET" and path.startswith("/v1/conflicts/"):
                parts = path.split("/")
                if len(parts) != 4:
                    raise KeyError(path)
                cluster_id = parts[3]
                include_sensitive = query.get("include_sensitive", ["0"])[0] in (
                    "1",
                    "true",
                    "yes",
                )
                return 200, memory.get_conflict_cluster(
                    conn, cluster_id, include_sensitive=include_sensitive
                )
            if method == "POST" and path.startswith("/v1/conflicts/"):
                parts = path.split("/")
                if len(parts) != 5 or parts[4] != "resolve":
                    raise KeyError(path)
                mode = str(body.get("mode") or "")
                if not mode:
                    raise ValueError("mode is required")
                include_sensitive = body.get("include_sensitive", False)
                if not isinstance(include_sensitive, bool):
                    raise ValueError("include_sensitive must be a boolean")
                return 200, memory.resolve_conflict(
                    conn,
                    parts[3],
                    mode,
                    fact_id=body.get("fact_id"),
                    value=body.get("value"),
                    reason=str(body.get("reason") or ""),
                    include_sensitive=include_sensitive,
                )
            if method == "GET" and path.startswith("/v1/facts/"):
                parts = path.split("/")
                fact_id = parts[3]
                if len(parts) == 5 and parts[4] == "score":
                    half_life = query.get("half_life", [None])[0]
                    return 200, memory.explain_score(
                        conn,
                        fact_id,
                        half_life_days=float(half_life) if half_life else None,
                    )
                if len(parts) != 4:
                    raise KeyError(path)
                fact = memory.get_fact(conn, fact_id)
                return _Tagged(200, fact, {"ETag": _fact_etag(fact)})
            if method == "POST" and path.startswith("/v1/facts/"):
                parts = path.split("/")
                if len(parts) != 5:
                    raise KeyError(path)
                fact_id = parts[3]
                action = parts[4]
                if action in ("pin", "unpin"):
                    fact = self._conditional_write(
                        conn,
                        fact_id,
                        lambda: memory.pin_fact(
                            conn, fact_id, pinned=action == "pin"
                        ),
                    )
                    return _Tagged(200, fact, {"ETag": _fact_etag(fact)})
                if action == "archive":
                    fact = self._conditional_write(
                        conn,
                        fact_id,
                        lambda: memory.archive_fact(
                            conn, fact_id, reason=str(body.get("reason") or "manual")
                        ),
                    )
                    return _Tagged(200, fact, {"ETag": _fact_etag(fact)})
                if action == "restore":
                    fact = self._conditional_write(
                        conn,
                        fact_id,
                        lambda: memory.restore_fact(conn, fact_id),
                    )
                    return _Tagged(200, fact, {"ETag": _fact_etag(fact)})
                if action == "importance":
                    if "importance" not in body:
                        raise ValueError("importance is required")
                    fact = self._conditional_write(
                        conn,
                        fact_id,
                        lambda: memory.set_importance(
                            conn, fact_id, body["importance"]
                        ),
                    )
                    return _Tagged(200, fact, {"ETag": _fact_etag(fact)})
                raise KeyError(path)
            if method == "DELETE" and path.startswith("/v1/facts/"):
                parts = path.split("/")
                if len(parts) != 4:
                    raise KeyError(path)
                fact_id = parts[3]
                fact = self._conditional_write(
                    conn,
                    fact_id,
                    lambda: memory.delete_fact(conn, fact_id),
                )
                return _Tagged(200, fact, {"ETag": _fact_etag(fact)})
            if method == "GET" and path == "/v1/budget":
                run_id = query.get("run", [None])[0]
                wants_day = query.get("day", ["0"])[0] in ("1", "true", "yes")
                if run_id is None and not wants_day:
                    raise ValidationError(
                        "budget needs ?run=<id> or ?day=1"
                    )
                return 200, budgets.state(conn, run_id=run_id)
            if method == "POST" and path == "/v1/budget":
                scope = str(body.get("scope") or "run")
                limits = body.get("limits")
                if not isinstance(limits, dict) or not limits:
                    raise ValidationError("limits must be a non-empty object")
                return 200, {scope: budgets.set_limits(conn, scope, limits)}
            if method == "GET" and path == "/v1/consents":
                include_inactive = query.get("all", ["1"])[0] not in ("0", "false", "no")
                return 200, {
                    "consents": consent.list_consents(
                        conn, include_inactive=include_inactive
                    )
                }
            if method == "POST" and path == "/v1/consents":
                row = consent.grant(
                    conn,
                    principal=str(body.get("principal") or "user"),
                    connector=str(body.get("connector") or "local"),
                    action=str(body.get("action") or ""),
                    resource=str(body.get("resource") or ""),
                    scopes=body.get("scopes"),
                    note=body.get("note"),
                    device_id=body.get("device_id"),
                    expires_in=body.get("expires_in"),
                    expires_at=body.get("expires_at"),
                    allow_wildcard=bool(body.get("allow_wildcard", False)),
                    allow_destructive=bool(body.get("allow_destructive", False)),
                )
                return 201, row
            if method == "DELETE" and path.startswith("/v1/consents/"):
                return 200, consent.revoke(conn, path.split("/")[3])
            if method == "GET" and path == "/v1/runs":
                limit, offset = _paging(query)
                cursor = query.get("cursor", [None])[0] or None
                if cursor and "offset" in query:
                    raise ValueError(
                        "cursor and offset are mutually exclusive; "
                        "drop offset and resync from the first page"
                    )
                stale = query.get("stale", ["0"])[0] in ("1", "true", "yes")
                run_filters = {"stale": stale}
                cursor_payload = (
                    paging.decode(home, "runs", run_filters, cursor, conn=conn)
                    if cursor
                    else None
                )
                before = (cursor_payload or {}).get("k")
                if stale:
                    if cursor or "limit" in query:
                        rows = runtime.stale_runs(
                            conn,
                            limit=limit + 1,
                            after=tuple(before) if before else None,
                        )
                        next_cursor = None
                        if len(rows) > limit and limit:
                            next_cursor = paging.encode(
                                home,
                                "runs",
                                run_filters,
                                [rows[limit - 1]["updated_at"], rows[limit - 1]["id"]],
                                conn=conn,
                            )
                        return _paged_result(
                            [runtime.display_run(item) for item in rows[:limit]],
                            next_cursor,
                            cursor is not None,
                        )
                    return 200, [
                        runtime.display_run(item) for item in runtime.stale_runs(conn)
                    ]
                rows = runtime.list_runs(
                    conn,
                    limit=limit + 1,
                    offset=offset,
                    before=tuple(before) if before else None,
                )
                next_cursor = None
                if len(rows) > limit and limit:
                    last = rows[limit - 1]
                    next_cursor = paging.encode(
                        home, "runs", run_filters, [last["created_at"], last["id"]], conn=conn
                    )
                return _paged_result(
                    [runtime.display_run(item) for item in rows[:limit]],
                    next_cursor,
                    cursor is not None,
                )
            if method == "POST" and path == "/v1/runs":
                run = runtime.propose_plan(
                    conn,
                    home,
                    body.get("steps", []),
                    intent=body.get("intent"),
                    idempotency_key=self.headers.get("Idempotency-Key"),
                    force_approval=bool(body.get("force_approval", False)),
                    taint=str(body.get("taint", "trusted")),
                )
                return 201, runtime.display_run(run)
            if method == "GET" and path.startswith("/v1/runs/"):
                parts = path.split("/")
                run_id = parts[3]
                if len(parts) > 4 and parts[4] == "ledger":
                    from .ledger import get_steps

                    return 200, get_steps(conn, run_id)
                if len(parts) > 4 and parts[4] == "receipt":
                    data = receipt.build_receipt(conn, run_id)
                    self_check = receipt.verify_receipt(data)
                    ledger_check = receipt.verify_against_ledger(conn, run_id)
                    return 200, {
                        "receipt": data,
                        "verified": bool(
                            self_check["ok"] and ledger_check["ok"]
                        ),
                    }
                return 200, runtime.display_run(runtime.get_run(conn, run_id))
            if method == "POST" and path.startswith("/v1/runs/") and len(path.split("/")) == 5:
                parts = path.split("/")
                run_id, action = parts[3], parts[4]
                if action == "approve":
                    fields = body if isinstance(body, dict) else {}
                    standing = fields.get("standing")
                    # A distinct name: ``scope`` already means a budget scope
                    # earlier in this handler, and re-binding it to a str|None
                    # is a mypy error, not a second decision.
                    approval_scope = fields.get("scope")
                    expires_in = fields.get("expires_in")
                    session_id = fields.get("session")
                    note = fields.get("note")
                    for name, value in (
                        ("scope", approval_scope),
                        ("expires_in", expires_in),
                        ("session", session_id),
                        ("note", note),
                    ):
                        if value is not None and not isinstance(value, str):
                            raise ValidationError(
                                "{} must be a string".format(name)
                            )
                    return 200, runtime.display_run(
                        runtime.approve(
                            conn,
                            home,
                            run_id,
                            standing=standing,
                            scope=approval_scope,
                            expires_in=expires_in,
                            session_id=session_id,
                            note=note,
                        )
                    )
                if action == "reject":
                    return 200, runtime.display_run(runtime.reject(conn, run_id))
                if action == "undo":
                    return 200, runtime.display_run(
                        runtime.undo_run(conn, home, run_id)
                    )
                if action == "compensate":
                    # Consent is the JSON literal ``true``, not "truthy":
                    # ``"false"``, ``"true"``, ``0`` and ``[]`` are refusals
                    # (#380).
                    allow_external = isinstance(body, dict) and (
                        body.get("allow_external") is True
                    )
                    allow_recipe = isinstance(body, dict) and (
                        body.get("allow_recipe") is True
                    )
                    return 200, runtime.display_run(
                        runtime.compensate_run(
                            conn,
                            home,
                            run_id,
                            allow_external=allow_external,
                            allow_recipe=allow_recipe,
                        )
                    )
                if action == "resume":
                    return 200, runtime.display_run(
                        runtime.resume_run(conn, home, run_id)
                    )
                if action == "cancel":
                    return 200, runtime.display_run(runtime.cancel_run(conn, run_id))
                if action == "wake":
                    # #60: waking is explicit here, so a run whose timer is not
                    # due yet can still be resumed by the operator who decided
                    # the wait no longer applies.
                    result = timers.wake_run(conn, home, run_id, manual=True)
                    return 200, {
                        "woke": True,
                        "late_by_seconds": result["late_by_seconds"],
                        "run": runtime.display_run(runtime.get_run(conn, run_id)),
                    }
                if action == "recover":
                    recovered = runtime.recover_stale_runs(conn, run_id=run_id)
                    return 200, {
                        "recovered": bool(recovered),
                        "run": runtime.display_run(runtime.get_run(conn, run_id)),
                    }
            if method == "GET" and path == "/v1/human_tasks":
                status = query.get("status", [""])[0] or None
                limit, _offset = _paging(query)
                tasks = [
                    human.describe(task)
                    for task in human.list_tasks(conn, status=status, limit=limit)
                ]
                return 200, {
                    "tasks": tasks,
                    "count": len(tasks),
                    "pending": human.count_pending(conn),
                }
            if method == "GET" and path.startswith("/v1/human_tasks/"):
                parts = path.split("/")
                task = human.get(conn, parts[3])
                if len(parts) > 4 and parts[4] != "answer":
                    raise error_for_code("not_found", "no such human task path")
                return 200, human.describe(task)
            if method == "POST" and path.startswith("/v1/human_tasks/") and path.endswith("/answer"):
                parts = path.split("/")
                response = body.get("response") if isinstance(body, dict) else None
                task = human.answer(conn, parts[3], response, actor="user")
                woken = timers.wake_due(conn, home)
                run = runtime.display_run(runtime.get_run(conn, task["run_id"]))
                return 200, {
                    "task": human.describe(human.get(conn, task["id"])),
                    "run": run,
                    "woken": [
                        {"id": item["id"], "late_by_seconds": item["late_by_seconds"]}
                        for item in woken
                    ],
                }
            if method == "GET" and path == "/v1/candidates":
                limit, offset = _paging(query)
                return 200, proactivity.list_candidates(
                    conn,
                    status=query.get("status", ["new"])[0],
                    limit=limit,
                    offset=offset,
                )
            if method == "POST" and path == "/v1/feedback":
                return 200, proactivity.feedback(
                    conn, str(body.get("target", "")), str(body.get("action", ""))
                )
            if path == "/v1/proactivity/report" and method in ("GET", "POST"):
                source = body if method == "POST" else {}
                if method == "GET":
                    source = {
                        "week": query.get("week", ["current"])[0],
                        "timezone": query.get("timezone", ["UTC"])[0],
                        "deliver": query.get("deliver", ["0"])[0],
                    }
                return 200, proactivity.weekly_report(
                    conn,
                    week=str(source.get("week", "current")),
                    timezone_name=str(source.get("timezone", "UTC")),
                    home=home,
                    deliver=str(source.get("deliver", "0")).lower()
                    in ("1", "true", "yes"),
                )
            if method == "GET" and path == "/v1/proactivity/quiet_windows":
                return 200, proactivity.list_quiet_windows(conn)
            if method == "POST" and path == "/v1/proactivity/quiet_windows":
                quiet_start = _required_body_field(body, "start")
                quiet_end = _required_body_field(body, "end")
                quiet_timezone = _required_body_field(body, "timezone")
                quiet_reason = _required_body_field(body, "reason")
                try:
                    quiet_item = proactivity.add_quiet_window(
                        conn, quiet_start, quiet_end, quiet_timezone, quiet_reason
                    )
                except ValidationError as exc:
                    raise _renamed_validation_error(
                        exc, {"local_start": "start", "local_end": "end"}
                    ) from exc
                return 201, quiet_item
            if method == "GET" and path == "/v1/proactivity/travel_periods":
                return 200, proactivity.list_travel_periods(conn)
            if method == "POST" and path == "/v1/proactivity/travel_periods":
                travel_start = _required_body_field(body, "start_date")
                travel_end = _required_body_field(body, "end_date")
                travel_timezone = _required_body_field(body, "timezone")
                return 201, proactivity.add_travel_period(
                    conn, travel_start, travel_end, travel_timezone
                )
            if method == "GET" and path == "/v1/commitments":
                return 200, commitments.list_commitments(
                    conn, status=query.get("status", [None])[0]
                )
            if method == "POST" and path == "/v1/commitments":
                return 201, commitments.propose(
                    conn,
                    str(body.get("description", "")),
                    counterparty=body.get("counterparty"),
                    direction=str(body.get("direction", "outbound")),
                    due_at=body.get("due_at"),
                    sensitivity=str(body.get("sensitivity", "normal")),
                )
            if (
                method == "POST"
                and path.startswith("/v1/commitments/")
                and len(path.split("/")) == 5
            ):
                parts = path.split("/")
                commitment_id, action = parts[3], parts[4]
                if action == "confirm":
                    return 200, commitments.confirm(
                        conn, commitment_id, due_at=body.get("due_at")
                    )
                if action == "snooze":
                    return 200, commitments.snooze(
                        conn, commitment_id, str(body.get("until", ""))
                    )
                if action == "drop":
                    return 200, commitments.drop(conn, commitment_id)
                if action == "complete":
                    return 200, commitments.complete(
                        conn,
                        commitment_id,
                        str(body.get("evidence", "")),
                        source=str(body.get("source", "user")),
                    )
                if action == "followup":
                    return 201, commitments.propose_followup(
                        conn, home, commitment_id
                    )
            if (
                method == "GET"
                and path.startswith("/v1/commitments/")
                and len(path.split("/")) == 4
            ):
                commitment_id = path.split("/")[3]
                item = next(
                    (
                        candidate
                        for candidate in commitments.list_commitments(conn)
                        if candidate["id"] == commitment_id
                    ),
                    None,
                )
                if item is None:
                    raise KeyError("commitment not found: {}".format(commitment_id))
                return 200, item
            if method == "GET" and path == "/v1/connectors":
                return 200, connectors.list_connectors(conn)
            if method == "POST" and path.startswith("/v1/connectors/") and path.endswith("/sync"):
                connector_id = path.split("/")[3]
                return 200, connectors.sync(conn, connector_id, home=home)
            if (
                method == "POST"
                and path.startswith("/v1/connectors/")
                and "/actions/" in path
            ):
                parts = path.split("/")
                connector_id = parts[3]
                action = parts[5]
                status = next(
                    (
                        item
                        for item in connectors.list_connectors(conn)
                        if item["id"] == connector_id
                    ),
                    None,
                )
                if status is None:
                    raise KeyError("unknown connector: {}".format(connector_id))
                if status["status"] != "connected":
                    raise ValueError(
                        "connector {} is not connected".format(connector_id)
                    )
                arguments = body.get("arguments") or {}
                run = runtime.propose_plan(
                    conn,
                    home,
                    [
                        {
                            "id": "s1",
                            "tool": "connector.call",
                            "args": {
                                "connector": connector_id,
                                "action": action,
                                "arguments": arguments,
                            },
                        }
                    ],
                    intent="connector {} {}".format(connector_id, action),
                    force_approval=True,
                )
                return 201, runtime.display_run(run)
            if method == "GET" and path == "/v1/notifications":
                limit, _offset = _paging(query)
                cursor = query.get("cursor", [None])[0] or None
                if cursor and "offset" in query:
                    raise ValueError(
                        "cursor and offset are mutually exclusive; "
                        "drop offset and resync from the first page"
                    )
                notification_filters: Dict[str, Any] = {}
                cursor_payload = (
                    paging.decode(home, "notifications", notification_filters, cursor, conn=conn)
                    if cursor
                    else None
                )
                before = (cursor_payload or {}).get("k")
                rows = scheduler.list_notifications(
                    conn,
                    limit=limit + 1,
                    before=tuple(before) if before else None,
                )
                next_cursor = None
                if len(rows) > limit and limit:
                    last = rows[limit - 1]
                    next_cursor = paging.encode(
                        home,
                        "notifications",
                        notification_filters,
                        [last["ts"], last["id"]],
                        conn=conn,
                    )
                return _paged_result(rows[:limit], next_cursor, cursor is not None)
            if method == "POST" and path == "/v1/tick":
                result = scheduler.tick(
                    conn,
                    home,
                    job=body.get("job"),
                )
                return 200, result
            if method == "GET" and path == "/v1/models":
                return 200, models.list_models(conn)
            if method == "GET" and path == "/v1/models/route":
                task = (query.get("task") or [""])[0]
                if not task:
                    raise ValidationError(
                        "task is required; must be one of {}".format(
                            ", ".join(models.ROUTE_TASKS)
                        )
                    )
                sensitivity = (query.get("sensitivity") or ["normal"])[0]
                decision = models.ModelGateway(conn, home=home).route(
                    task, sensitivity=sensitivity
                )
                return 200, decision
            if method == "POST" and path == "/v1/dlp/scan":
                return 200, _dlp_scan(body)
            if method == "POST" and path == "/v1/ask":
                response = models.ask(
                    conn,
                    str(body.get("text", "")),
                    task=str(body.get("task", "chat")),
                    use_cache=bool(body.get("use_cache", True)),
                    home=home,
                )
                return 200, response.to_dict()
            if method == "GET" and path == "/v1/metrics":
                return 200, obs.snapshot(conn)
            if path == "/v1/webhooks/subscriptions":
                if method == "GET":
                    expiring = query.get("expiring_days", [None])[0]
                    days = int(expiring) if expiring else None
                    return 200, webhook.list_subscriptions(
                        conn,
                        include_inactive=query.get("all", ["1"])[0]
                        in ("1", "true", "yes"),
                        expiring_days=days,
                    )
                if method == "POST":
                    webhook_source = str(body.get("source", "")).strip()
                    subscription = webhook.create_subscription(
                        conn,
                        home,
                        webhook_source,
                        provider=str(body.get("provider", "generic") or "generic"),
                        secret=str(body.get("secret") or "") or None,
                        events=body.get("events") or [],
                        expires_at=body.get("expires_at"),
                        renew_mode=str(body.get("renew_mode", "manual") or "manual"),
                    )
                    return 201, subscription
            if path.startswith("/v1/webhooks/subscriptions/"):
                parts = path.split("/")
                source_name = parts[4]
                if len(parts) == 5:
                    if method == "GET":
                        return 200, webhook.get_subscription(conn, source_name)
                    if method == "DELETE":
                        return 200, webhook.delete_subscription(conn, home, source_name)
                if len(parts) == 6 and method == "POST":
                    action = parts[5]
                    if action == "rotate":
                        return 200, webhook.rotate_secret(conn, home, source_name)
                    if action == "pause":
                        return 200, webhook.set_subscription_status(
                            conn, source_name, "paused"
                        )
                    if action == "resume":
                        return 200, webhook.set_subscription_status(
                            conn, source_name, "active"
                        )
                    if action == "renew":
                        return 200, webhook.renew_subscription(
                            conn,
                            home,
                            source_name,
                            days=int(body.get("days", 30) or 30),
                        )
            if path == "/v1/webhooks/dlq":
                if method == "GET":
                    status_filter = query.get("status", [None])[0]
                    dlq_limit = int(query.get("limit", ["50"])[0])
                    return 200, webhook.list_dlq(
                        conn, limit=dlq_limit, status=status_filter
                    )
            if path.startswith("/v1/webhooks/dlq/"):
                parts = path.split("/")
                if (
                    len(parts) == 5
                    and parts[4] == "replay"
                    and method == "POST"
                ):
                    replay_body, replay_signature = _replay_material(body)
                    return 200, webhook.replay_dlq(
                        conn,
                        dlq_id=str(body.get("id") or "") or None,
                        all_failed=bool(body.get("all_failed")),
                        home=home,
                        body=replay_body,
                        signature=replay_signature,
                    )
                if (
                    len(parts) == 6
                    and parts[5] == "replay"
                    and method == "POST"
                ):
                    replay_body, replay_signature = _replay_material(body)
                    return 200, webhook.replay_dlq(
                        conn,
                        dlq_id=parts[4],
                        home=home,
                        body=replay_body,
                        signature=replay_signature,
                    )
            raise error_for_code("not_found", path)

        def _ui_access_allowed(self) -> bool:
            # In proxy mode every request must come through the authenticated
            # ingress. Never grant access based on a forwarded client address.
            if proxy_key:
                keys = self.headers.get_all("X-Daythread-Proxy-Key", [])
                return (len(keys) == 1 and keys[0].isascii()
                        and hmac.compare_digest(keys[0], proxy_key))
            hosts = self.headers.get_all("Host", [])
            return (
                len(hosts) == 1
                and _hostname(hosts[0]).lower() in ("127.0.0.1", "localhost", "::1")
                and self.client_address[0] in ("127.0.0.1", "::1")
                and not any(
                    name.lower() in ("forwarded", "x-real-ip", "x-daythread-proxy-key")
                    or name.lower().startswith("x-forwarded-")
                    for name in self.headers
                )
            )

        def _host_allowed(self, conn) -> bool:
            header = self.headers.get("Host", "")
            if not header:
                return False
            host = _hostname(header)
            allowed = get_setting(
                conn, "api.allowed_hosts", "127.0.0.1,localhost,::1"
            ) or "127.0.0.1,localhost,::1"
            values = {item.strip().lower() for item in allowed.split(",") if item.strip()}
            return host.lower() in values

        def _send_security_headers(self, content_security_policy: str) -> None:
            headers = dict(SECURITY_HEADERS)
            headers["Content-Security-Policy"] = content_security_policy
            for name, value in headers.items():
                self.send_header(name, value)
            obs.get_logger().debug(
                "access %s %s security_headers=%s",
                getattr(self, "command", "-"),
                getattr(self, "path", "-").partition("?")[0],
                json.dumps(headers, sort_keys=True),
            )

        def _html(
            self,
            status: int,
            body: str,
            request_id: Optional[str] = None,
            nonce: Optional[str] = None,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            for name, value in (extra_headers or {}).items():
                self.send_header(name, value)
            self._send_security_headers(
                _html_csp(nonce) if nonce else FRAME_CONTENT_SECURITY_POLICY
            )
            if request_id:
                self.send_header("X-Request-Id", request_id)
            self.end_headers()
            self.wfile.write(encoded)

        def _static(
            self,
            content_type: str,
            body: str,
            request_id: str,
            content_security_policy: str = STATIC_CONTENT_SECURITY_POLICY,
        ) -> None:
            """A constant PWA response: no-store, locked-down CSP, no token."""
            encoded = body.encode("utf-8")
            self.send_response(200)
            for name, value in (("Content-Type", content_type),
                                ("Content-Length", str(len(encoded))),
                                ("Cache-Control", "no-store")):
                self.send_header(name, value)
            self._send_security_headers(content_security_policy)
            self.send_header("X-Request-Id", request_id)
            try:
                self.end_headers()
                self.wfile.write(encoded)
            except (BrokenPipeError, ConnectionResetError):
                # Navigation can cancel an icon or manifest fetch mid-response.
                # Never attempt another HTTP response on the closed socket.
                self.close_connection = True

        def _handle_ui_pwa(
            self, path: str, method: str, conn, request_id: str
        ) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            if method != "GET":
                self._problem(error_for_code("method_not_allowed"), request_id,
                              extra_headers={"Allow": "GET"})
                return
            static = {"/ui/manifest.webmanifest": ("application/manifest+json; charset=utf-8",
                                                   ui._PWA_MANIFEST_JSON),
                      "/ui/icon.svg": ("image/svg+xml; charset=utf-8", ui._PWA_ICON),
                      "/ui-sw.js": ("application/javascript; charset=utf-8", ui._UI_SW_JS)}
            if path in static:
                content_security_policy = (
                    WORKER_CONTENT_SECURITY_POLICY
                    if path == "/ui-sw.js"
                    else STATIC_CONTENT_SECURITY_POLICY
                )
                self._static(
                    *static[path],
                    request_id=request_id,
                    content_security_policy=content_security_policy,
                )
                return
            page_nonce = ui.nonce()
            self._html(200, ui.offline_page(page_nonce), request_id, page_nonce)

        def _handle_ui_approval(
            self, path: str, method: str, conn, request_id: str
        ) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            if method != "POST":
                self._problem(
                    error_for_code("method_not_allowed"),
                    request_id,
                    extra_headers={"Allow": "POST"},
                )
                return
            run_id = path[len("/ui/approvals/"):]
            form = self._read_form()
            if not ui.csrf_ok(csrf_secret, token, (form.get("csrf") or [""])[-1]):
                self._problem_page(error_for_code("csrf_failed"), request_id)
                return
            decision = (form.get("decision") or [""])[-1]
            try:
                if decision == "approve":
                    runtime.approve(conn, home, run_id)
                elif decision == "reject":
                    runtime.reject(conn, run_id)
                else:
                    self._problem_page(error_for_code("invalid_decision"), request_id)
                    return
            except KeyError:
                self._problem_page(error_for_code("not_found"), request_id)
                return
            except ValueError as exc:
                self._problem_page(error_for_code("conflict", str(exc)), request_id)
                return
            self.send_response(303)
            self.send_header("Location", "/ui/approvals")
            self.send_header(
                "Set-Cookie",
                "{}={}:{}; Path=/ui; Max-Age=30; HttpOnly; SameSite=Strict".format(
                    _DECISION_COOKIE, decision, run_id
                ),
            )
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            self.end_headers()

        def _handle_ui_run(
            self, path: str, method: str, conn, request_id: str
        ) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            match = re.match(r"^/ui/runs/([0-9a-f]{32})$", path)
            if not match:
                self._problem(error_for_code("not_found"), request_id)
                return
            if method != "GET":
                self._problem(
                    error_for_code("method_not_allowed"),
                    request_id,
                    extra_headers={"Allow": "GET"},
                )
                return
            page_nonce = ui.nonce()
            try:
                document = ui.run_detail_page(
                    conn, page_nonce, match.group(1), home=home
                )
            except KeyError:
                self._problem_page(error_for_code("not_found"), request_id)
                return
            except DaythreadError as exc:
                # A corrupt payload or an unreadable store is a named problem
                # page (#409 AC5), never a traceback and never a skinned trace.
                self._problem_page(exc, request_id)
                return
            except sqlite3.Error as exc:
                self._problem_page(coerce_error(exc), request_id)
                return
            self._html(200, document, request_id, page_nonce)

        def _handle_ui_question(self, path, method, conn, request_id):
            match = re.fullmatch(r"/ui/questions/([0-9a-f]{32})", path)
            if not _ui_enabled(conn) or not match:
                self._problem(error_for_code("not_found"), request_id)
                return
            form = None
            if method == "POST":
                form = self._ui_form(request_id)
                if form is None:
                    return
            error = ""
            try:
                task = human.get(conn, match.group(1))
                run = timers.get_run_row(conn, task["run_id"])
                if form is not None:
                    if task["status"] != human.PENDING or not ui_answers.waiting(task, run):
                        raise error_for_code("conflict", "This question is no longer waiting for an answer.")
                    if task["assignee"] not in ("user", "any"):
                        raise error_for_code("policy_denied", "Only the assigned operator can answer.")
                    try:
                        response = ui_answers.parse(task["schema"], form)
                        answer = human.answer(conn, task["id"], response, actor="user")
                    except ValidationError as exc:
                        error = str(exc)
                    else:
                        if answer["due"]:
                            try:
                                timers.wake_run(conn, home, task["run_id"])
                            except DaythreadError as exc:
                                # A scheduler can claim this due run between commit and wake.
                                if exc.code != "conflict":
                                    raise
                        self._redirect(path, request_id)
                        return
            except DaythreadError as exc:
                self._problem_page(exc, request_id)
                return
            nonce = ui.nonce()
            self._html(
                400 if error else 200,
                ui_answers.page(task, run, ui.csrf_token(csrf_secret, token), nonce, form, error),
                request_id, nonce,
            )

        def _handle_ui_conflict(self, path: str, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            cluster_id = path[len("/ui/conflicts/"):]
            form = self._read_form()
            if not ui.csrf_ok(csrf_secret, token, (form.get("csrf") or [""])[-1]):
                self._problem_page(error_for_code("csrf_failed"), request_id)
                return
            mode = (form.get("mode") or [""])[-1]
            fact_id = (form.get("fact_id") or [""])[-1] or None
            value = (form.get("value") or [""])[-1] or None
            include_sensitive = (form.get("include_sensitive") or [""])[-1] in (
                "1",
                "true",
                "yes",
            )
            try:
                memory.resolve_conflict(
                    conn,
                    cluster_id,
                    mode,
                    fact_id=fact_id,
                    value=value,
                    reason="ui",
                    include_sensitive=include_sensitive,
                )
            except KeyError:
                self._problem_page(error_for_code("not_found"), request_id)
                return
            except ValueError as exc:
                self._problem_page(error_for_code("conflict", str(exc)), request_id)
                return
            self.send_response(303)
            self.send_header("Location", "/ui/conflicts")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            self.end_headers()


        def _handle_ui_sync_conflict(self, path: str, conn, request_id: str) -> None:
            """Resolve one recorded sync divergence from `/ui/conflicts` (#82)."""
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            conflict_id = path[len("/ui/sync-conflicts/"):]
            form = self._read_form()
            if not ui.csrf_ok(csrf_secret, token, (form.get("csrf") or [""])[-1]):
                self._problem_page(error_for_code("csrf_failed"), request_id)
                return
            mode = (form.get("mode") or [""])[-1]
            include_sensitive = (form.get("include_sensitive") or [""])[-1] in (
                "1",
                "true",
                "yes",
            )
            raw_version = (form.get("expected_local_version") or [""])[-1]
            try:
                expected = int(raw_version)
            except ValueError:
                self._problem_page(
                    error_for_code(
                        "validation_error",
                        "expected_local_version must be an integer",
                    ),
                    request_id,
                )
                return
            try:
                syncops.resolve_conflict(
                    conn,
                    conflict_id,
                    mode,
                    expected_local_version=expected,
                    include_sensitive=include_sensitive,
                )
            except DaythreadError as exc:
                self._problem_page(exc, request_id)
                return
            self.send_response(303)
            self.send_header("Location", "/ui/conflicts")
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            self.end_headers()


        def _ui_form(self, request_id: str) -> Optional[Dict[str, list]]:
            """Read and verify a UI form; ``None`` means a response was sent."""
            try:
                form = self._read_form()
            except ValueError as exc:
                self._problem_page(
                    error_for_code("validation_error", str(exc)), request_id
                )
                return None
            if not ui.csrf_ok(
                csrf_secret, token, (form.get("csrf") or [""])[-1]
            ):
                self._problem_page(error_for_code("csrf_failed"), request_id)
                return None
            return form

        def _ui_next(self, value: str) -> str:
            """Only return inside the operator shell; never to another origin."""
            target = str(value or "")
            parsed = urlparse(target)
            if parsed.scheme or parsed.netloc:
                return "/ui"
            if not (parsed.path == "/ui" or parsed.path.startswith("/ui/")):
                return "/ui"
            if "\\" in target or any(ord(ch) < 32 for ch in target):
                return "/ui"
            return target

        def _redirect(
            self,
            location: str,
            request_id: str,
            cookie: Optional[str] = None,
        ) -> None:
            self.send_response(303)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            self.end_headers()

        def _handle_model_setup(self, conn, method: str, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id) if method == "POST" else {}
            if form is None:
                return
            gateway = models.ModelGateway(conn, home=home)
            status, error, options = 200, "", None
            try:
                state = gateway.setup_state()
            except (DaythreadError, ValueError, TypeError):
                self._problem_page(error_for_code("validation_error", "Check server model settings."), request_id)
                return
            kind = state["kind"]
            if method == "POST":
                try:
                    limit = int(get_setting(conn, "api.rate_limit_per_minute", "120") or 120)
                except (TypeError, ValueError):
                    limit = 120
                if not _rate_limit(conn, token, limit):
                    self._problem_page(error_for_code("rate_limited"), request_id)
                    return
                kind = (form.get("kind") or [""])[-1]
                revision = (form.get("revision") or [""])[-1]
                action = (form.get("action") or [""])[-1]
                allowed = {"csrf", "action", "kind", "revision", "model"}
                if set(form) - allowed or any(len(values) != 1 for values in form.values()):
                    status, error = 400, "Invalid setup fields."
                elif state["blocked"]:
                    status, error = 403, state["blocked"]
                elif revision != state["revision"]:
                    status, error = 409, "Model settings changed. Reload setup and check again."
                else:
                    try:
                        if action == "discover" and kind in models.LOCAL_KINDS:
                            options = gateway.setup_options(kind, revision)
                        elif action == "save" and kind in (*models.LOCAL_KINDS, "echo"):
                            gateway.save_local_setup(kind, (form.get("model") or [""])[-1], revision)
                            self._redirect("/ui/ask", request_id)
                            return
                        else:
                            status, error = 400, "Choose a supported local runtime."
                    except ValidationError:
                        status, error = 409, "Model or configuration changed. Check the installed models again."
                    except (DaythreadError, ValueError, OSError):
                        status, error = 502, "Cannot list models. Check that the server can reach the runtime."
            page_nonce = ui.nonce()
            page = ui.model_setup_page(conn, ui.csrf_token(csrf_secret, token), page_nonce,
                                       state, kind, options, error)
            self._html(status, page, request_id, page_nonce)

        def _handle_ui_ask(self, conn, method: str, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id) if method == "POST" else {}
            if form is None:
                return
            issued = None
            if method == "POST":
                with ask_lock:
                    issued = ask_tickets.pop((form.get("ticket") or [""])[-1], None)
                if form.get("action") == ["clear"]:
                    self._redirect("/ui/ask", request_id)
                    return
            gateway = models.ModelGateway(conn, home=home)
            try:
                preview = gateway.chat_preview()
            except (ValueError, DaythreadError, TypeError):
                self._problem_page(error_for_code(
                    "validation_error", "Check model routing and provider settings."
                ), request_id)
                return
            state = controls.status(conn)
            preview["paused"] = (
                bool(state.get("error")) or "all" in state["frozen"]
                or (preview["remote"] and "external" in state["frozen"])
            )
            prompt = (form.get("prompt") or [""])[-1].strip()
            reply = None
            history: list[dict[str, str]] = []
            status, error = 200, ""
            trimmed = False
            if method == "POST":
                encoded = (form.get("history") or [""])[-1]
                valid = (
                    issued is not None and issued[1] > time.monotonic()
                    and issued[0] == preview["revision"]
                    and hmac.compare_digest(issued[2], hashlib.sha256(encoded.encode()).digest())
                )
                if valid and encoded:
                    # Only JSON produced below can pass the ticket check.
                    history = json.loads(encoded)
                if not valid:
                    status, error = 409, "Conversation expired, changed or already submitted. Review before starting again."
                elif not prompt or len(prompt) > preview["limit"]:
                    status, error = 400, "Enter a message within the length limit."
                elif preview["remote"] and form.get("remote") != ["yes"]:
                    status, error = 400, "Confirm the remote destinations before sending."
                elif preview["paused"]:
                    status, error = 403, "Model requests are paused. Review the freeze in Trust."
                else:
                    try:
                        limit = int(get_setting(conn, "api.rate_limit_per_minute", "120") or 120)
                    except (TypeError, ValueError):
                        limit = 120
                    if not _rate_limit(conn, token, limit):
                        status, error = 429, "Request limit reached. Try again in a minute."
                    else:
                        try:
                            messages = history + [{"role": "user", "content": prompt}]
                            while sum(len(m["content"]) for m in messages) > preview["context_limit"]:
                                messages = messages[2:]
                                trimmed = True
                            result = gateway.chat(
                                messages, use_cache=False, expected_revision=preview["revision"],
                            )
                            reply = result.to_dict()
                            history = messages + [{"role": "assistant", "content": result.text}]
                            prompt = ""
                            while (len(history) > 16 or
                                   sum(len(m["content"]) for m in history) >= preview["context_limit"]):
                                history = history[2:]
                                trimmed = True
                            preview["used"] = gateway.usage_today()
                        except DaythreadError as exc:
                            # Provider exception strings can contain headers or echoed input.
                            status = exc.status
                            error = {
                                "budget_exceeded": "Daily token budget reached. Retry after reset.",
                                "validation_error": "Review the model route and message length before retrying.",
                                "egress_denied": "Network policy blocked this provider.",
                            }.get(exc.code, "No answer. Check the provider and model settings before retrying.")
            # ASCII JSON survives HTML form newline normalization.
            encoded = json.dumps(history, separators=(",", ":")) if history else ""
            ticket = secrets.token_hex(24)
            with ask_lock:
                if len(ask_tickets) >= 1024:
                    del ask_tickets[next(iter(ask_tickets))]
                ask_tickets[ticket] = (
                    preview["revision"], time.monotonic() + 900,
                    hashlib.sha256(encoded.encode()).digest(),
                )
            page_nonce = ui.nonce()
            page = ui.ask_page(
                conn, ui.csrf_token(csrf_secret, token), page_nonce, preview, ticket,
                prompt=prompt[:preview["limit"]], reply=reply, error=error,
                history=history, encoded=encoded, trimmed=trimmed,
            )
            self._html(status, page, request_id, page_nonce)

        def _handle_ui_proposal(self, path: str, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id)
            if form is None:
                return

            def field(name: str) -> str:
                return (form.get(name) or [""])[-1].strip()

            try:
                if path == "/ui/commitments":
                    description = field("description")
                    party = field("counterparty")
                    due = field("due")
                    if len(description) > 500 or len(party) > 120:
                        raise ValueError("Description or counterparty is too long")
                    if due and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", due):
                        raise ValueError("Use YYYY-MM-DD for the due date")
                    if due:
                        datetime.strptime(due, "%Y-%m-%d")
                    item = commitments.propose(
                        conn, description, counterparty=party or None,
                        direction=field("direction"), due_at=due or None,
                    )
                    if item["status"] != "proposed":
                        raise ValueError("This commitment already exists. Change its description or date.")
                    self._redirect("/ui/commitments", request_id)
                    return

                key = field("submission")
                if not re.fullmatch("[0-9a-f]{32}", key):
                    raise ValueError("Reload the form and submit again.")
                if path == "/ui/calendar":
                    action = field("action") or "add"
                    if action not in ("add", "move", "cancel") or (action == "add" and field("id")):
                        raise ValueError("Invalid calendar action.")
                    args: Dict[str, Any] = {}
                    if action != "add":
                        row = tools.local_event(conn, field("id"), field("expected"))
                        args.update(id=row["id"], expected=field("expected"), previous_title=row["title"],
                                    previous_start=row["start"], previous_end=row["end"])
                        intent = "{} local event at {}".format(
                            "Cancel" if action == "cancel" else "Update", row["start"],
                        )
                    if action != "cancel":
                        title = " ".join(field("title").split())
                        if not 1 <= len(title) <= 120:
                            raise ValueError("Enter a title of up to 120 characters.")
                        day = _calendar_day(field("day"))
                        start = _calendar_time(day, field("start"))
                        end = _calendar_time(day, field("end"))
                        if end <= start:
                            raise ValueError("Choose an end time later on the same day.")
                        args.update(title=title, start=start.isoformat(), end=end.isoformat())
                        if action == "add":
                            intent = "Add local event on {}".format(day.isoformat())
                        elif all(args[k] == args["previous_" + k] for k in ("title", "start", "end")):
                            raise ValueError("Change the title or time before reviewing.")
                    steps = [{"id": "s1", "tool": "calendar." + action, "args": args}]
                    namespace = "calendar" if action == "add" else "calendar-" + action
                    content = json.dumps(args, sort_keys=True)
                else:
                    titles = [" ".join(line.split()) for line in field("titles").splitlines()
                              if line.strip()]
                    if not 1 <= len(titles) <= 10 or any(len(t) > 120 for t in titles):
                        raise ValueError("Enter 1 to 10 tasks, each up to 120 characters")
                    steps = [
                        {"id": "s{}".format(i), "tool": "task.create", "args": {"title": title}}
                        for i, title in enumerate(titles, 1)
                    ]
                    intent = "Create {} local tasks".format(len(steps))
                    namespace = "tasks"
                    content = "\n".join(titles)
                digest = hashlib.sha256(content.encode()).hexdigest()
                run = runtime.propose_plan(
                    conn, home, steps, intent=intent, force_approval=True, taint="untrusted",
                    idempotency_key="ui-{}:{}:{}".format(namespace, key, digest),
                )
            except ValueError as exc:
                self._problem_page(error_for_code("validation_error", str(exc)), request_id)
                return
            target = "/ui/runs/" + run["id"]
            if run["state"] == "pending_approval":
                target = "/ui/approvals#review-" + run["id"]
            self._redirect(target, request_id)

        def _handle_ui_task_create(self, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id)
            if form is None:
                return
            title = (form.get("title") or [""])[-1]
            due = (form.get("due") or [""])[-1] or None
            try:
                tasks.create_task(conn, title, due=due)
            except (KeyError, ValueError) as exc:
                self._problem_page(coerce_error(exc), request_id)
                return
            self._redirect(
                self._ui_next((form.get("next") or ["/ui/tasks"])[-1]),
                request_id,
            )

        def _handle_ui_task(self, path: str, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            task_id = path[len("/ui/tasks/"):]
            if not re.match(r"^[A-Za-z0-9_-]{1,64}$", task_id):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id)
            if form is None:
                return
            action = (form.get("action") or [""])[-1]
            try:
                if action == "complete":
                    tasks.complete_task(conn, task_id)
                elif action == "reopen":
                    tasks.reopen_task(conn, task_id)
                elif action == "edit":
                    tasks.update_task(
                        conn,
                        task_id,
                        title=(form.get("title") or [""])[-1],
                        due=(form.get("due") or [""])[-1] or None,
                        change_due=True,
                    )
                else:
                    self._problem_page(
                        error_for_code("invalid_decision"), request_id
                    )
                    return
            except KeyError:
                self._problem_page(error_for_code("not_found"), request_id)
                return
            except ValueError as exc:
                self._problem_page(error_for_code("conflict", str(exc)), request_id)
                return
            self._redirect(
                self._ui_next((form.get("next") or ["/ui/tasks"])[-1]),
                request_id,
            )

        def _handle_ui_commitment(self, path: str, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            commitment_id = path[len("/ui/commitments/"):]
            if not re.match(r"^[A-Za-z0-9_-]{1,64}$", commitment_id):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id)
            if form is None:
                return
            action = (form.get("action") or [""])[-1]
            try:
                if action == "confirm":
                    due = (form.get("due") or [""])[-1] or None
                    commitments.confirm(conn, commitment_id, due_at=due)
                elif action == "snooze":
                    until = (form.get("until") or [""])[-1]
                    if not until:
                        until = (
                            datetime.now(timezone.utc) + timedelta(days=1)
                        ).date().isoformat()
                    commitments.snooze(conn, commitment_id, until)
                elif action == "complete":
                    commitments.complete(
                        conn,
                        commitment_id,
                        "ui:{}".format(uuid4().hex),
                        source="user",
                    )
                elif action == "drop":
                    commitments.drop(conn, commitment_id)
                elif action == "followup":
                    commitments.propose_followup(conn, home, commitment_id)
                else:
                    self._problem_page(
                        error_for_code("invalid_decision"), request_id
                    )
                    return
            except KeyError:
                self._problem_page(error_for_code("not_found"), request_id)
                return
            except ValueError as exc:
                self._problem_page(error_for_code("conflict", str(exc)), request_id)
                return
            self._redirect(
                self._ui_next(
                    (form.get("next") or ["/ui/commitments"])[-1]
                ),
                request_id,
            )

        def _ui_return_url(self) -> str:
            """The loopback page the consent window should offer to return to."""
            host, port = cast(ThreadingHTTPServer, self.server).server_address[:2]
            host = str(host)
            if host in ("0.0.0.0", "::", ""):
                host = "127.0.0.1"
            if ":" in host and not host.startswith("["):
                host = "[{}]".format(host)
            scheme = "https" if isinstance(self.request, ssl.SSLSocket) else "http"
            return "{}://{}:{}/ui/connections".format(scheme, host, port)

        def _hosted_origin_matches(self) -> bool:
            hosts = self.headers.get_all("Host", [])
            return (len(hosts) == 1 and "https://" + hosts[0].lower() == origin
                    and self.headers.get_all("X-Forwarded-Proto", []) == ["https"])

        def _hosted_callback(self, conn, parsed, request_id: str) -> None:
            connector_id = parsed.path[len(hosted_oauth.PREFIX):]
            if not hosted or not _ui_enabled(conn) or not _CONNECTOR_ID.fullmatch(connector_id):
                self._problem(error_for_code("not_found"), request_id)
                return
            if not self._hosted_origin_matches():
                self._problem(error_for_code("invalid_host"), request_id)
                return
            browser = _read_cookie(self.headers.get("Cookie"), hosted_oauth.cookie_name(connector_id))
            try:
                result = hosted.finish(conn, connector_id, browser, parse_qs(parsed.query, keep_blank_values=True))
            except PolicyDeniedError:
                result = "paused"
            except Exception:
                # Provider errors can contain the authorization code or token.
                result = "failed"
            if not result:
                self._problem_page(error_for_code(
                    "validation_error", "Invalid or expired authorization. Start again from Connections."
                ), request_id)
                return
            self._redirect(
                "/ui/connections", request_id,
                cookie="{}={}:{}; Path=/ui; Max-Age=30; Secure; HttpOnly; SameSite=Lax".format(
                    _CONNECTOR_COOKIE, result, connector_id,
                ),
            )

        def _start_oauth(self, connector_id: str, db_path: Any, home: Any) -> str:
            """Start the loopback consent flow and return the provider URL.

            ``oauth.authorize`` blocks until the callback arrives, so it runs on
            its own thread and its own connection: the request connection is
            closed as soon as the redirect is written. The first value on the
            queue is either the consent URL or the reason it could not start.
            """
            started: "queue.Queue[Any]" = queue.Queue()

            def run() -> None:
                worker = connect(db_path)
                try:
                    oauth.authorize(
                        worker,
                        home,
                        connector_id,
                        open_browser=False,
                        on_url=started.put,
                        return_url=self._ui_return_url(),
                    )
                except Exception as exc:  # noqa: BLE001 - reported to the request
                    started.put(exc)
                finally:
                    worker.close()

            threading.Thread(
                target=run, name="dt-oauth-{}".format(connector_id), daemon=True
            ).start()
            try:
                first = started.get(timeout=10)
            except queue.Empty:
                raise ValidationError(
                    "authorization did not start; check the OAuth client settings"
                )
            if isinstance(first, Exception):
                raise first
            return str(first)

        def _handle_ui_connector(self, path: str, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            connector_id = path[len("/ui/connectors/"):]
            if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", connector_id):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id)
            if form is None:
                return
            action = (form.get("action") or [""])[-1]
            flash_cookie = None
            try:
                if action == "connect":
                    spec = connectors.get_connector(connector_id)
                    if spec.auth not in ("mock", "local"):
                        raise ValidationError(
                            "authorize {} from the CLI: "
                            "dt connector auth {}".format(
                                connector_id, connector_id
                            )
                        )
                    connectors.connect(conn, connector_id)
                elif action == "authorize":
                    spec = connectors.get_connector(connector_id)
                    if spec.auth != "oauth2":
                        raise ValidationError(
                            "connector {} does not use OAuth; connect it "
                            "instead".format(connector_id)
                        )
                    if proxy_key:
                        if not hosted or not self._hosted_origin_matches():
                            self._problem_page(error_for_code(
                                "validation_error", "Configure DAYTHREAD_UI_ORIGIN and use its HTTPS address."
                            ), request_id)
                            return
                        try:
                            location, cookie, scopes = hosted.start(conn, connector_id)
                        except PolicyDeniedError:
                            self._problem_page(error_for_code("policy_denied", "Check Trust before authorizing."), request_id)
                            return
                        except (DaythreadError, ValueError):
                            self._problem_page(error_for_code(
                                "validation_error", "Check OAuth client settings, vault and provider endpoints."
                            ), request_id)
                            return
                        # A cross-origin 303 after a form POST is blocked by
                        # form-action 'self'. Keep the policy and use an explicit link.
                        page_nonce = ui.nonce()
                        self._html(200, ui.consent_page(page_nonce, connector_id, location, scopes),
                                   request_id, page_nonce, extra_headers={"Set-Cookie": cookie})
                        return
                    self._redirect(
                        self._start_oauth(connector_id, db_path, home),
                        request_id,
                    )
                    return
                elif action == "sync":
                    result = connectors.sync(conn, connector_id, home=home)
                    flash_cookie = (
                        "{}={}:{}:{}:{}:{}:{}:{}:{}:{}:{}; Path=/ui; Max-Age=30; "
                        "HttpOnly; SameSite=Strict".format(
                            _CONNECTOR_COOKIE,
                            "sync",
                            connector_id,
                            int(result.get("inserted") or 0),
                            int(result.get("items") or 0),
                            1 if result.get("cap_hit") else 0,
                            1 if result.get("cap_resumes") else 0,
                            int(result.get("cap_limit") or 0),
                            str(result.get("cap_reason") or "-"),
                            int(result.get("updated") or 0),
                            int(result.get("removed") or 0),
                        )
                    )
                elif action == "disconnect":
                    if hosted and connectors.get_connector(connector_id).auth == "oauth2":
                        with oauth.connector_lock(home, connector_id):
                            hosted.invalidate(connector_id)
                            connectors.disconnect(conn, connector_id, home=home)
                    else:
                        connectors.disconnect(conn, connector_id, home=home)
                    flash_cookie = (
                        "{}={}:{}; Path=/ui; Max-Age=30; "
                        "HttpOnly; SameSite=Strict".format(
                            _CONNECTOR_COOKIE, "off", connector_id
                        )
                    )
                else:
                    self._problem_page(
                        error_for_code("invalid_decision"), request_id
                    )
                    return
            except (KeyError, ValueError) as exc:
                self._problem_page(coerce_error(exc), request_id)
                return
            self._redirect(
                self._ui_next(
                    (form.get("next") or ["/ui/connections"])[-1]
                ),
                request_id,
                cookie=flash_cookie,
            )

        def _handle_ui_trust(self, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id)
            if form is None:
                return
            action = (form.get("action") or [""])[-1]
            scope = (form.get("scope") or ["external"])[-1]
            reason = (form.get("reason") or ["operator action"])[-1]
            try:
                if action == "safe_on":
                    controls.enter_safe_mode(conn)
                elif action == "safe_off":
                    if (form.get("confirm") or [""])[-1] != "1":
                        raise ValidationError(
                            "leaving safe mode needs an explicit confirmation"
                        )
                    controls.leave_safe_mode(conn, confirm=True)
                elif action == "freeze":
                    controls.freeze(conn, scope=scope, reason=reason)
                elif action == "unfreeze":
                    controls.unfreeze(conn, scope=scope)
                elif action == "backup":
                    backup.create_backup(conn, home)
                else:
                    self._problem_page(
                        error_for_code("invalid_decision"), request_id
                    )
                    return
            except (KeyError, ValueError) as exc:
                self._problem_page(coerce_error(exc), request_id)
                return
            self._redirect(
                self._ui_next((form.get("next") or ["/ui/trust"])[-1]),
                request_id,
            )

        def _handle_ui_fact_create(self, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            form = self._ui_form(request_id)
            if form is None:
                return
            fields = {}
            for key, limit in (("subject_type", 32), ("subject_id", 120),
                               ("predicate", 120), ("value", 2000)):
                value = (form.get(key) or [""])[-1].strip()
                if not value or len(value) > limit:
                    self._problem_page(
                        error_for_code("validation_error", "Invalid " + key), request_id
                    )
                    return
                fields[key] = value
            try:
                fact = memory.add_fact(
                    conn, fields["subject_type"], fields["subject_id"],
                    fields["predicate"], fields["value"],
                )
            except ValueError as exc:
                self._problem_page(error_for_code("validation_error", str(exc)), request_id)
                return
            self._redirect("/ui/facts/" + fact["id"], request_id)

        def _handle_ui_fact(self, path: str, conn, request_id: str) -> None:
            if not _ui_enabled(conn):
                self._problem(error_for_code("not_found"), request_id)
                return
            fact_id = path[len("/ui/facts/"):]
            form = self._ui_form(request_id)
            if form is None:
                return
            action = (form.get("action") or [""])[-1]
            try:
                if action == "edit":
                    predicate = (form.get("predicate") or [""])[-1].strip()
                    value = (form.get("value") or [""])[-1].strip()
                    revision = (form.get("revision") or [""])[-1]
                    if not 1 <= len(predicate) <= 120 or not 1 <= len(value) <= 2000:
                        self._problem_page(error_for_code(
                            "validation_error", "Enter a property and a value within the limits."
                        ), request_id)
                        return
                    with ledger.event_append_lock(), transaction(conn):
                        conn.execute("BEGIN IMMEDIATE")
                        fact = memory.get_fact(conn, fact_id)
                        if not ui.editable_text_fact(fact) or revision != memory.fact_revision(fact):
                            raise ValueError("Fact changed or cannot be edited. Reload it before saving.")
                        sources = evidence.for_fact(conn, fact_id)
                        untrusted = any(row.get("taint") == "untrusted" for row in sources)
                        memory.edit_fact(
                            conn, fact_id, predicate=predicate, value=value,
                            taint="untrusted" if untrusted else None,
                        )
                    self._redirect("/ui/facts/" + fact_id, request_id)
                    return
                if action == "pin":
                    memory.pin_fact(conn, fact_id, pinned=True)
                elif action == "unpin":
                    memory.pin_fact(conn, fact_id, pinned=False)
                elif action == "archive":
                    memory.archive_fact(conn, fact_id, reason="ui")
                elif action == "restore":
                    memory.restore_fact(conn, fact_id)
                elif action == "importance":
                    raw = (form.get("importance") or [""])[-1]
                    memory.set_importance(conn, fact_id, float(raw))
                else:
                    self._problem_page(error_for_code("invalid_decision"), request_id)
                    return
            except KeyError:
                self._problem_page(error_for_code("not_found"), request_id)
                return
            except ValueError as exc:
                self._problem_page(error_for_code("conflict", str(exc)), request_id)
                return
            self.send_response(303)
            self.send_header(
                "Location",
                self._ui_next((form.get("next") or ["/ui/facts"])[-1]),
            )
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            self.end_headers()

        def _read_form(self) -> Dict[str, list]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY:
                raise ValueError("request body too large")
            raw = self._read_raw() if length else b""
            try:
                return parse_qs(raw.decode("utf-8"), keep_blank_values=True)
            except UnicodeDecodeError:
                raise ValueError("invalid form body")

        def _text(self, status: int, body: str, request_id: Optional[str] = None) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            self.end_headers()
            self.wfile.write(encoded)

        def _stream_events(self, conn, request_id: Optional[str]) -> None:
            """Serve ``GET /v1/events`` as server-sent events (#105).

            The log is the buffer: the cursor walks ``event_log`` and a
            subscription only wakes this thread, so a slow client cannot grow a
            per-client queue here. A cursor the log cannot serve contiguously
            (trimmed, ahead of the log, or further behind than ``api.sse_max_lag``)
            is answered with ``resync`` instead of a silent gap.
            """
            supplied = self.headers.get("Last-Event-ID")
            if supplied is None:
                supplied = parse_qs(urlparse(self.path).query).get(
                    "last_event_id", [None]
                )[0]
            after: Optional[int] = None
            if supplied is not None:
                try:
                    after = int(str(supplied).strip())
                except (TypeError, ValueError):
                    after = -1  # unparseable: a resync, never a silent gap
            heartbeat = _number_setting(conn, "api.sse_heartbeat_seconds", 15.0, 0.01)
            max_lag = int(_number_setting(conn, "api.sse_max_lag", 512.0, 1.0))
            write_timeout = _number_setting(
                conn, "api.sse_write_timeout_seconds", 10.0, 0.1
            )
            max_clients = int(_number_setting(conn, "api.sse_max_clients", 16.0, 1.0))
            if events.active_clients() >= max_clients:
                # One bearer token, so this is the per-token stream cap: the
                # seventeenth tab is told to come back, not left to exhaust the
                # thread pool that serves every other route.
                self._problem(
                    error_for_code("rate_limited"),
                    request_id,
                    extra_headers={"Retry-After": "5"},
                )
                return
            subscription = events.subscribe()
            started = False
            try:
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.send_header("X-Accel-Buffering", "no")
                self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
                if request_id:
                    self.send_header("X-Request-Id", request_id)
                self.end_headers()
                self.connection.settimeout(write_timeout)
                self._sse_write("retry: 2000\n\n")
                started = True
                events.note("connected")
                audit_counts["count"] += 1
                if audit_counts["count"] % 100 == 1:
                    try:
                        obs.audit(
                            conn,
                            "api.sse.connected",
                            actor="system",
                            detail={"clients": events.active_clients()},
                        )
                    except Exception:  # noqa: BLE001 - audit never breaks a stream
                        obs.get_logger().exception("event stream audit failed")
                latest = events.last_id(conn)
                cursor = latest if after is None else int(after)
                if after is not None:
                    reason = _resync_reason(
                        conn, after, latest, max_lag
                    )
                    if reason:
                        self._sse_frame(
                            "resync", latest, {"latest": latest, "reason": reason}
                        )
                        events.note("resync")
                        cursor = latest
                    else:
                        cursor = self._sse_replay(conn, cursor)
                next_heartbeat = time.monotonic() + heartbeat
                while not subscription.closed:
                    subscription.wait(min(heartbeat, 1.0))
                    if subscription.closed:
                        break
                    newest = events.last_id(conn)
                    if newest - cursor > max_lag:
                        self._sse_frame(
                            "resync", newest, {"latest": newest, "reason": "lag"}
                        )
                        events.note("resync")
                        cursor = newest
                    else:
                        cursor = self._sse_replay(conn, cursor)
                    if time.monotonic() >= next_heartbeat:
                        self._sse_frame(
                            "heartbeat", None, {"ts": utc_now()}
                        )
                        events.note("heartbeats")
                        next_heartbeat = time.monotonic() + heartbeat
            except (BrokenPipeError, ConnectionResetError, socket.timeout, OSError):
                # A client that stopped reading is dropped, not buffered. Its
                # reconnect replays from Last-Event-ID or gets a resync.
                events.note("dropped")
            except Exception:
                if not started:
                    raise
                obs.get_logger().exception("event stream failed")
                events.note("dropped")
            finally:
                events.unsubscribe(subscription)

        def _sse_replay(self, conn, cursor: int) -> int:
            for row in events.replay(conn, cursor):
                self._sse_frame(row["type"], row["id"], row["payload"])
                cursor = int(row["id"])
                events.note("events")
            return cursor

        def _sse_write(self, text: str) -> None:
            self.wfile.write(text.encode("utf-8"))
            self.wfile.flush()

        def _sse_frame(self, name: str, event_id: Optional[int], payload: Any) -> None:
            data = json.dumps(payload, ensure_ascii=False, sort_keys=True)
            header = ""
            if event_id is not None:
                header = "id: {}\n".format(int(event_id))
            self._sse_write(
                "{}event: {}\ndata: {}\n\n".format(header, name, data)
            )

        def _handle_webhook(self, path: str, conn, request_id: str) -> None:
            parts = path.split("/")
            if len(parts) != 4 or not re.match(r"^[A-Za-z0-9_.-]{1,64}$", parts[3]):
                self._problem(error_for_code("invalid_webhook_source"), request_id)
                return
            source = parts[3]
            try:
                secret = webhook.get_secret(conn, home, source)
            except KeyError:
                self._problem(error_for_code("unauthorized"), request_id)
                return
            try:
                subscription = webhook.get_subscription(conn, source)
            except KeyError:
                subscription = None
            if subscription and subscription.get("status") != "active":
                # Catalog default is 409; the delivery wire has always been 403.
                self._problem(
                    error_for_code("webhook_paused", status=403), request_id
                )
                return
            max_age = int(get_setting(conn, "webhook.max_age_seconds", "300") or 300)
            mode = str(
                get_setting(conn, "webhook.{}.mode".format(source), "generic")
                or "generic"
            )
            query = parse_qs(urlparse(self.path).query)
            validation = query.get("validationToken", [None])[0]
            if mode == "microsoft" and validation:
                self._text(200, validation, request_id)
                return
            # Throttle before verification: a forged-signature flood must not
            # turn into unbounded dead-letter writes.
            limit = int(get_setting(conn, "webhook.rate_limit_per_minute", "120") or 120)
            if not _rate_limit(conn, "webhook:{}".format(source), limit):
                self._problem(
                    error_for_code("rate_limited"),
                    request_id,
                    extra_headers={"Retry-After": "60"},
                )
                return
            try:
                raw = self._read_raw()
            except ValueError:
                self._problem(
                    error_for_code("invalid_json", "request body too large"), request_id
                )
                return
            if len(raw) > webhook.MAX_PAYLOAD_BYTES:
                # Oversized bodies are refused before anything is stored.
                self._problem(
                    error_for_code("invalid_json", "request body too large"), request_id
                )
                return
            obs.incr(conn, "webhooks.received")
            verification = webhook.capture_verification(mode, self.headers, raw)

            def reject(
                reason: str,
                error_code: str,
                *,
                verified: bool = False,
                event_id: Optional[str] = None,
                auth_failure: bool = False,
            ) -> None:
                try:
                    webhook.record_failure(
                        conn,
                        source,
                        raw,
                        reason,
                        event_id,
                        provider=mode,
                        signature=verification["signature"],
                        signature_verified=verified,
                        timestamp=verification["timestamp"],
                        nonce=verification["nonce"],
                    )
                    if auth_failure:
                        # #407: the rejected credential is a durable signal,
                        # recorded before the 4xx like the bearer path.  The
                        # deduped row and its per-second counter commit here.
                        controls.record_auth_failure(
                            conn, "webhook:{}".format(source), reason
                        )
                except Exception:
                    # A rejection we cannot durably record must look like a
                    # failure to the provider, or the event is silently lost.
                    self._problem(error_for_code("internal_error"), request_id)
                    return
                self._problem(error_for_code(error_code), request_id)

            if not webhook.verify_request(
                secret, raw, self.headers, mode=mode, max_age=max_age
            ):
                reject("invalid_signature", "invalid_signature", auth_failure=True)
                return
            obs.incr(conn, "webhooks.verified")
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                reject("invalid_json", "invalid_json", verified=True)
                return
            if not isinstance(payload, dict):
                reject("payload_not_object", "payload_must_be_object", verified=True)
                return
            dedupe = (
                payload.get("id")
                or payload.get("event_id")
                or payload.get("dedupe_key")
            )
            if not dedupe and mode == "microsoft":
                values = payload.get("value") or []
                if values and isinstance(values[0], dict):
                    dedupe = values[0].get("id")
            try:
                result = webhook.ingest(
                    conn,
                    source,
                    payload,
                    dedupe_key=str(dedupe) if dedupe else None,
                )
            except ValidationError:
                reject("invalid_event_id", "invalid_json", verified=True)
                return
            except proactivity.SignalQueueFullError:
                # #99 AC4: a full signal queue is transient backpressure, not
                # a malformed event, so it is surfaced as 429 without moving
                # the verified event into the dead-letter queue.
                self._problem(error_for_code("rate_limited"), request_id)
                return
            except PolicyDeniedError:
                # Other policy refusals (freeze, safe mode) are terminal for
                # this delivery: keep the verified event in the dead-letter
                # queue and answer 403 policy_denied rather than 429.
                reject("policy_denied", "policy_denied", verified=True)
                return
            except Exception:
                candidate = str(dedupe) if dedupe else None
                if candidate and not webhook.EVENT_ID_PATTERN.match(candidate):
                    candidate = None
                reject(
                    "processing_error",
                    "internal_error",
                    verified=True,
                    event_id=candidate,
                )
                return
            self._json(202, result, request_id)

        def _read_raw(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY:
                raise ValueError("request body too large")
            return self.rfile.read(length) if length else b""

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return False
            return hmac.compare_digest(header[len("Bearer "):], token)

        def _read_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > MAX_BODY:
                raise ValueError("request body too large")
            raw = self._read_raw() if length else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise ValueError("invalid JSON body")
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def _problem_page(self, exc: DaythreadError, request_id: Optional[str] = None) -> None:
            """HTML failure for the UI: remediation and a copyable trace id, no traceback."""
            page_nonce = ui.nonce()
            document = exc.problem()
            self._html(
                document["status"],
                ui.error_page(document, page_nonce),
                request_id,
                page_nonce,
            )

        def _problem(
            self,
            exc: DaythreadError,
            request_id: Optional[str] = None,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            """RFC 9457 problem+json; the trace id is the error's, not the request id."""
            document = exc.problem()
            self._json(
                document["status"],
                document,
                request_id,
                extra_headers=extra_headers,
                content_type=PROBLEM_CONTENT_TYPE,
            )

        def _json(
            self,
            status: int,
            payload: Any,
            request_id: Optional[str] = None,
            extra_headers: Optional[Dict[str, str]] = None,
            content_type: str = "application/json; charset=utf-8",
        ) -> None:
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers(FRAME_CONTENT_SECURITY_POLICY)
            if request_id:
                self.send_header("X-Request-Id", request_id)
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(encoded)

    return Handler


def _is_subscription_management_path(path: str) -> bool:
    """The management API owns exactly ``subscriptions``/``dlq`` and children.

    A prefix match here routed a legal source such as ``subscriptions-live``
    to the authenticated branch, so a signed delivery to it could never be
    answered.
    """
    if path in ("/v1/webhooks/subscriptions", "/v1/webhooks/dlq"):
        return True
    return path.startswith(
        ("/v1/webhooks/subscriptions/", "/v1/webhooks/dlq/")
    )


def _ui_enabled(conn) -> bool:
    """Single switch for the whole ``/ui`` shell, writes included.

    The mutating route used to check only CSRF, so ``api.ui_enabled=0`` closed
    the two pages while ``POST /ui/approvals/<id>`` still approved a run.
    """
    value = get_setting(conn, "api.ui_enabled", "1") or "1"
    return value in ("1", "true", "yes")


def _ui_embed_token(
    conn: sqlite3.Connection, override: Optional[bool] = None
) -> bool:
    """Whether ``/ui`` may embed the bearer token; off unless explicitly opted in.

    ``api.ui_embed_token`` defaults to ``0`` because loopback is not an
    authorization boundary: any local process can read an unauthenticated
    ``GET /ui``. An unknown value is treated as off (fail closed); the CLI
    ``--embed-token`` flag passes an explicit per-process override.
    """
    if override is not None:
        return override
    value = get_setting(conn, "api.ui_embed_token", "0") or "0"
    return value in ("1", "true", "yes", "on")


def _page_embed_token(
    conn: sqlite3.Connection, override: Optional[bool], token: str
) -> Optional[str]:
    """The token to embed, or ``None`` so the page carries no credential."""
    return token if _ui_embed_token(conn, override) else None


def _hostname(header: str) -> str:
    if header.startswith("["):
        return header.split("]", 1)[0][1:]
    return header.split(":", 1)[0]


def _rate_limit(conn: sqlite3.Connection, token: str, limit: int, window: int = 60) -> bool:
    if limit <= 0:
        return True
    key = hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]
    now = int(time.time())
    start = now - (now % window)
    conn.execute(
        """
        INSERT INTO api_rate(key, window_start, count) VALUES(?, ?, 1)
        ON CONFLICT(key, window_start) DO UPDATE SET count = count + 1
        """,
        (key, start),
    )
    conn.commit()
    count = conn.execute(
        "SELECT count FROM api_rate WHERE key = ? AND window_start = ?", (key, start)
    ).fetchone()["count"]
    if count == 1:
        conn.execute("DELETE FROM api_rate WHERE window_start < ?", (start - 2 * window,))
        conn.commit()
    return int(count) <= limit


def _number_setting(
    conn: sqlite3.Connection, name: str, default: float, minimum: float
) -> float:
    raw = get_setting(conn, name, None)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    return max(minimum, value)


def _resync_reason(
    conn: sqlite3.Connection, after: int, latest: int, max_lag: int
) -> Optional[str]:
    """Why a cursor cannot be replayed, or ``None`` when it can.

    Three distinct gaps, three names a client can branch on: an id this log
    never issued (``future``), an id whose successor rows were trimmed
    (``truncated``), and a cursor too far behind to replay without building the
    backlog the bound exists to prevent (``lag``).
    """
    if after > latest:
        return "future"
    if after < events.first_id(conn) - 1:
        return "truncated"
    if latest - after > max_lag:
        return "lag"
    return None


def _prometheus(conn: sqlite3.Connection) -> str:
    lines = ["# TYPE daythread_metric gauge"]
    for name, value in obs.snapshot(conn).items():
        safe = re.sub(r"[^a-zA-Z0-9_]", "_", name)
        lines.append("daythread_{} {}".format(safe, value))
    # The event stream's counters describe this process, not the database: a
    # client that reconnects after a restart is new, and stale rows would lie.
    sse = events.counters()
    lines.append("# TYPE daythread_api_sse_clients gauge")
    lines.append("daythread_api_sse_clients {}".format(events.active_clients()))
    lines.append("# TYPE daythread_api_sse_queue_depth gauge")
    lines.append(
        "daythread_api_sse_queue_depth {}".format(events.queue_depth())
    )
    lines.append("# TYPE daythread_api_sse_events counter")
    lines.append("daythread_api_sse_events {}".format(int(sse.get("events", 0))))
    lines.append("# TYPE daythread_api_sse_resync counter")
    lines.append("daythread_api_sse_resync {}".format(int(sse.get("resync", 0))))
    lines.append("# TYPE daythread_api_sse_dropped counter")
    lines.append("daythread_api_sse_dropped {}".format(int(sse.get("dropped", 0))))
    lines.append("# TYPE daythread_api_sse_heartbeats counter")
    lines.append(
        "daythread_api_sse_heartbeats {}".format(int(sse.get("heartbeats", 0)))
    )
    lines.append("# TYPE daythread_api_sse_connected counter")
    lines.append(
        "daythread_api_sse_connected {}".format(int(sse.get("connected", 0)))
    )
    egress = net.stats()
    lines.append("# TYPE daythread_net_denied_total counter")
    lines.append("daythread_net_denied_total {}".format(egress["denied_total"]))
    lines.append("daythread_net_allowed_total {}".format(egress["allowed_total"]))
    for reason, count in sorted(egress["denied_by_reason"].items()):
        lines.append(
            'daythread_net_denied_total{{reason="{}"}} {}'.format(reason, count)
        )
    ctl = controls.status(conn)
    lines.append("# TYPE daythread_safe_mode gauge")
    lines.append("daythread_safe_mode {}".format(1 if ctl["safe_mode"] else 0))
    lines.append("# TYPE daythread_frozen_scope gauge")
    for scope in ctl["frozen"]:
        lines.append('daythread_frozen_scope{{scope="{}"}} 1'.format(scope))
    enabled_flags = ctl.get("flags") or {}
    lines.append("# TYPE daythread_flag gauge")
    for name in sorted(controls.FLAG_DEFAULTS):
        lines.append(
            'daythread_flag{{name="{}"}} {}'.format(
                name, 1 if enabled_flags.get(name) else 0
            )
        )
    auto = controls.auto_freeze_status(conn)
    totals = controls.auto_freeze_totals(conn)
    last = auto.get("last") or {}
    lines.append("# TYPE daythread_auto_freeze_total counter")
    for trigger in controls.AUTO_FREEZE_TRIGGERS:
        lines.append(
            'daythread_auto_freeze_total{{trigger="{}"}} {}'.format(
                trigger, totals.get(trigger, 0)
            )
        )
    lines.append("# TYPE daythread_auto_freeze_active gauge")
    for trigger in controls.AUTO_FREEZE_TRIGGERS:
        active = 1 if last.get("trigger") == trigger and last.get("active") else 0
        lines.append(
            'daythread_auto_freeze_active{{trigger="{}"}} {}'.format(trigger, active)
        )
    lines.append("# TYPE daythread_webhook_subscriptions gauge")
    for status in ("active", "paused"):
        count = conn.execute(
            "SELECT COUNT(*) FROM webhook_subscriptions WHERE status = ?", (status,)
        ).fetchone()[0]
        lines.append(
            'daythread_webhook_subscriptions{{status="{}"}} {}'.format(status, count)
        )
    cutoff = (
        datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=1)
    ).isoformat()
    recent = conn.execute(
        "SELECT COUNT(*) FROM webhook_events WHERE ts >= ?", (cutoff,)
    ).fetchone()[0]
    lines.append("# TYPE daythread_webhook_events_24h gauge")
    lines.append("daythread_webhook_events_24h {}".format(recent))
    counters = policy.metrics()
    lines.append("# TYPE daythread_policy_decisions_total counter")
    for decision in ("allow", "ask", "deny"):
        lines.append('daythread_policy_decisions_total{{decision="{}"}} {}'.format(decision, counters["decisions"][decision]))
    lines.append("# TYPE daythread_policy_denials_total counter")
    lines.append("daythread_policy_denials_total {}".format(counters["denials"]))
    lines.append("# TYPE daythread_policy_explain_ms summary")
    lines.append("daythread_policy_explain_ms_count {}".format(counters["explain_count"]))
    lines.append("daythread_policy_explain_ms_sum {:.3f}".format(counters["explain_ms_sum"]))
    try:
        version = policy_store.active_version(conn)
    except policy_store.PolicyVersionError:
        version_text = "NaN"
    else:
        version_text = str(version) if isinstance(version, int) else "0"
    lines.append("# TYPE daythread_policy_version gauge")
    lines.append("daythread_policy_version {}".format(version_text))
    return "\n".join(lines) + "\n"


def _replay_material(payload: Dict[str, Any]) -> Tuple[Optional[bytes], Optional[str]]:
    """Decode the operator-supplied body/signature for a DLQ replay.

    ``body`` is UTF-8 text; ``body_b64`` is the binary-safe form.  Both are
    optional so a request without them is refused by the replay layer with
    ``payload_not_retained`` instead of dispatching the redacted copy.
    """
    raw: Optional[bytes] = None
    encoded = payload.get("body_b64")
    if encoded is not None:
        try:
            raw = base64.b64decode(str(encoded), validate=True)
        except (ValueError, TypeError):
            raise ValidationError("body_b64 is not valid base64")
    elif payload.get("body") is not None:
        raw = str(payload["body"]).encode("utf-8")
    signature = payload.get("signature")
    return raw, str(signature) if signature is not None else None


def _paging(query: Dict[str, list]) -> Tuple[int, int]:
    try:
        limit = int(query.get("limit", ["50"])[0])
        offset = int(query.get("offset", ["0"])[0])
    except (TypeError, ValueError):
        raise ValueError("limit and offset must be integers")
    return max(0, min(limit, 200)), max(0, offset)


def _cursor_moment(payload: Optional[Dict[str, Any]]) -> Optional[datetime]:
    raw = (payload or {}).get("n")
    if not isinstance(raw, str):
        return None
    try:
        moment = datetime.fromisoformat(raw)
    except ValueError:
        raise paging.invalid_cursor()
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _paged_result(
    page: Any, next_cursor: Optional[str], cursor_requested: bool
) -> _Tagged:
    """Cursor requests get ``{items, next_cursor}``; array pages stay a list.

    The first cursor is `X-Next-Cursor` on the array response; ``next_cursor``
    is null on the last page.
    """
    headers = {"X-Next-Cursor": next_cursor} if next_cursor else {}
    if cursor_requested:
        return _Tagged(200, {"items": page, "next_cursor": next_cursor}, headers)
    return _Tagged(200, page, headers)


def _required_body_field(body: Dict[str, Any], field: str) -> str:
    """Return a required non-empty string API field, naming it on failure."""
    value = body.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("{} must be a non-empty string".format(field))
    return value


def _renamed_validation_error(
    exc: ValidationError, names: Dict[str, str]
) -> ValidationError:
    """Re-raise a helper ValidationError with API field names in its detail."""
    message = exc.message
    for internal, api_name in names.items():
        message = message.replace(internal, api_name)
    return ValidationError(message)


def _dlp_scan(body: Dict[str, Any]) -> Dict[str, Any]:
    """Scan request text and answer findings only: kinds, spans and digests.

    The match itself never crosses this boundary. `dlp.scan` already keeps it out
    of the finding dicts, and this function adds nothing back: a caller that wants
    the redacted payload computes it locally from the spans. A detector failure
    propagates as an error (fail closed) instead of answering a clean scan.
    """
    unknown = sorted(set(body) - {"text"})
    if unknown:
        # A caller that sends `mode` here must not walk away believing the scan
        # applied a policy: block/ask/redact live in the runtime gate and the
        # `dlp.mode` setting, so the key is refused, not ignored.
        raise ValidationError(
            "unsupported field(s): {}; the scan body is {{\"text\": \"...\"}}".format(
                ", ".join(unknown)
            )
        )
    text = body.get("text")
    if not isinstance(text, str):
        raise ValidationError("text must be a string")
    if len(text) > DLP_TEXT_LIMIT:
        raise ValidationError(
            "text is {} characters; the DLP scan takes at most {}".format(
                len(text), DLP_TEXT_LIMIT
            )
        )
    return dlp.scan(text)


def _openapi() -> Dict[str, Any]:
    document = {
        "openapi": "3.1.0",
        "info": {"title": "Daythread local API", "version": __version__},
        "servers": [{"url": "http://127.0.0.1:8765"}],
        "components": {
            "securitySchemes": {
                "bearer": {"type": "http", "scheme": "bearer"}
            },
            "schemas": {
                "DlpScan": {
                    "type": "object",
                    "description": (
                        "A DLP preflight answer. Each finding names its kind, its "
                        "severity, the exact half-open character span, and a 16-hex "
                        "SHA-256 of the match; the matched text is never part of "
                        "the answer, so the response is safe to log."
                    ),
                    "required": ["count", "findings"],
                    "properties": {
                        "count": {"type": "integer"},
                        "findings": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": [
                                    "kind",
                                    "severity",
                                    "span",
                                    "sha256",
                                    "detector",
                                ],
                                "additionalProperties": False,
                                "properties": {
                                    "kind": {
                                        "type": "string",
                                        "description": (
                                            "aws_access_key, github_token, "
                                            "private_key, jwt, slack_token, "
                                            "url_credentials, high_entropy_string, "
                                            "phone, email or card_number."
                                        ),
                                    },
                                    "severity": {
                                        "type": "string",
                                        "enum": ["secret", "pii"],
                                    },
                                    "span": {
                                        "type": "array",
                                        "items": {"type": "integer"},
                                        "minItems": 2,
                                        "maxItems": 2,
                                        "description": (
                                            "Half-open [start, end) character "
                                            "offsets into the scanned text."
                                        ),
                                    },
                                    "sha256": {
                                        "type": "string",
                                        "description": (
                                            "First 16 hex characters of the match "
                                            "digest; the match itself is not sent."
                                        ),
                                    },
                                    "detector": {"type": "string"},
                                },
                            },
                        },
                    },
                }
            },
        },
        "security": [{"bearer": []}],
        "paths": {
            "/v1/health": {"get": {"summary": "Health check", "security": []}},
            "/v1/version": {"get": {"summary": "Version"}},
            "/v1/policy": {
                "get": {
                    "summary": "Read the active policy document",
                    "description": (
                        "Returns `{version, digest, rule_count, document}`: the "
                        "active stored policy version, the recomputed SHA-256 "
                        "digest of the stored document, the materialized rule "
                        "count, and the operator-authored document as stored "
                        "(no cache; read-only). Legacy settings-only installs "
                        "answer 404 `not_found`; a stored active version that "
                        "fails its digest or rule cross-check answers 409 "
                        "`conflict` naming the version only."
                    ),
                    "responses": {
                        "200": {"description": "{version, digest, rule_count, document}"},
                        "401": {"description": "Missing or wrong bearer token"},
                        "404": {"description": "No active policy document (legacy settings)"},
                        "409": {"description": "Stored active version failed verification"},
                    },
                }
            },
            "/v1/events": {
                "get": {
                    "summary": "Stream typed events",
                    "description": (
                        "Server-sent events, authenticated with the bearer token "
                        "(never in the URL). Frames carry `id: <n>`, `event: "
                        "run|approval|notification|sync|resync|heartbeat`, and a "
                        "`data` object of ids and scalars only. Reconnect with "
                        "Last-Event-ID to replay; an id the log cannot serve "
                        "answers `resync` with `{latest, reason}` where reason is "
                        "`truncated`, `lag`, or `future`. `heartbeat` frames carry "
                        "no id, so they never move the client's cursor. The "
                        "per-token stream cap (`api.sse_max_clients`, default 16) "
                        "answers 429 with Retry-After instead of queueing the "
                        "client."
                    ),
                    "parameters": [
                        {
                            "name": "Last-Event-ID",
                            "in": "header",
                            "schema": {"type": "integer"},
                            "description": "The id of the last event already seen.",
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "text/event-stream of typed events",
                            "content": {"text/event-stream": {}},
                        },
                        "401": {"description": "Missing or wrong bearer token"},
                        "429": {"description": "Per-token stream limit is in use"},
                    },
                }
            },
            "/v1/today": {"get": {"summary": "Morning or evening brief"}},
            "/v1/export": {
                "get": {
                    "summary": "Export memory and local state",
                    "parameters": [
                        {
                            "name": "as_of",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "ISO-8601 timestamp; returns a redacted snapshot",
                        },
                        {
                            "name": "timeline",
                            "in": "query",
                            "schema": {"type": "string", "enum": ["valid", "recorded"]},
                        },
                    ],
                }
            },
            "/v1/facts": {
                "get": {
                    "summary": "List facts",
                    "parameters": [
                        _limit(),
                        _offset(),
                        _cursor(),
                        {
                            "name": "as_of",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "ISO-8601 timestamp for a bitemporal view",
                        },
                        {
                            "name": "timeline",
                            "in": "query",
                            "schema": {"type": "string", "enum": ["valid", "recorded"]},
                        },
                    ],
                    "responses": {"400": _invalid_cursor_response()},
                },
                "post": {"summary": "Add a fact"},
            },
            "/v1/facts/{id}": {
                "get": {
                    "summary": "Get a fact",
                    "responses": {
                        "200": {
                            "description": "The fact and its current validator",
                            "headers": {"ETag": {"schema": {"type": "string"}}},
                        }
                    },
                },
                "delete": dict(summary="Tombstone a fact", **_fact_write_contract()),
            },
            "/v1/budget": {
                "get": {"summary": "Show the run or day budget envelope"},
                "post": {"summary": "Set run or day budget limits"},
            },
            "/v1/consents": {
                "get": {"summary": "List standing consent"},
                "post": {"summary": "Grant standing consent"},
            },
            "/v1/consents/{id}": {
                "delete": {"summary": "Revoke standing consent"},
            },
            "/v1/facts/{id}/score": {
                "get": {
                    "summary": "Explain a fact's decay score",
                    "parameters": [
                        {
                            "name": "half_life",
                            "in": "query",
                            "schema": {"type": "number"},
                        }
                    ],
                }
            },
            "/v1/facts/{id}/pin": {
                "post": dict(summary="Pin a fact", **_fact_write_contract())
            },
            "/v1/facts/{id}/unpin": {
                "post": dict(summary="Unpin a fact", **_fact_write_contract())
            },
            "/v1/facts/{id}/archive": {
                "post": dict(summary="Archive a fact", **_fact_write_contract())
            },
            "/v1/facts/{id}/restore": {
                "post": dict(summary="Restore an archived fact", **_fact_write_contract())
            },
            "/v1/facts/{id}/importance": {
                "post": dict(summary="Set a fact's importance", **_fact_write_contract())
            },
            "/v1/conflicts": {
                "get": {"summary": "List conflict clusters"}
            },
            "/v1/conflicts/{id}": {"get": {"summary": "Get a conflict cluster"}},
            "/v1/conflicts/{id}/resolve": {
                "post": {"summary": "Resolve a conflict cluster"}
            },
            "/v1/sync/conflicts": {
                "get": {"summary": "List recorded sync conflicts"}
            },
            "/v1/sync/conflicts/{id}": {
                "get": {"summary": "Get a recorded sync conflict"}
            },
            "/v1/sync/conflicts/{id}/resolve": {
                "post": {
                    "summary": "Resolve a sync conflict",
                    "description": (
                        "Picks a side for one recorded divergence: keep_local "
                        "re-records the local row so the decision propagates, "
                        "keep_remote merges the peer's present payload fields "
                        "over the local row; merge merges a rival_live row per field (LWW by timestamp/device/value hash, tags and aliases union, tombstone wins). Requires expected_local_version; "
                        "409 stale/gone, 403 locked for a sensitive row without "
                        "include_sensitive."
                    ),
                }
            },
            "/v1/runs": {
                "get": {
                    "summary": "List runs",
                    "description": (
                        "With stale=1, returns only runs in `running` whose lease "
                        "expired: the candidates of the startup recovery sweep."
                    ),
                    "parameters": [_limit(), _offset(), _cursor()],
                    "responses": {"400": _invalid_cursor_response()},
                },
                "post": {"summary": "Propose a plan"},
            },
            "/v1/runs/{id}": {"get": {"summary": "Get a run"}},
            "/v1/runs/{id}/ledger": {"get": {"summary": "Get ledger steps"}},
            "/v1/runs/{id}/receipt": {
                "get": {
                    "summary": "Get a verifiable run receipt",
                    "description": (
                        "Returns the same JSON document as `dt receipt <id> --json` "
                        "inside a `receipt` field, plus a `verified` boolean. "
                        "`verified` is true only when the receipt is self-consistent "
                        "AND the live ledger hash chain verifies; it is not an "
                        "authenticity or truthfulness attestation. Requires the "
                        "bearer token; unknown runs return 404 and unfinished runs 400."
                    ),
                }
            },
            "/v1/runs/{id}/approve": {
                "post": {
                    "summary": "Approve a run",
                    "description": (
                        "Approves the pending run and records the decision against "
                        "the diff the approver saw. The body may carry "
                        "`{\"scope\": \"once\"|\"session\"|\"standing\", "
                        "\"expires_in\": \"30m\"|\"12h\"|\"7d\", "
                        "\"session\": \"<id>\", \"note\": \"...\", "
                        "\"standing\": {...}}`. `once` (the default) authorises "
                        "one completed run; `session` is bound to the `session` id "
                        "and refused from any other; `standing` also writes a "
                        "consent grant in the same transaction. The decision "
                        "expires 24h after it is made (72h for read-only, 1h for "
                        "destructive) unless `expires_in` says otherwise."
                    ),
                }
            },
            "/v1/runs/{id}/reject": {"post": {"summary": "Reject a run"}},
            "/v1/runs/{id}/wake": {
                "post": {
                    "summary": "Wake a run a durable wait suspended",
                    "description": (
                        "Answers 409 unless the run is `waiting`. Waking is "
                        "explicit, so it does not wait for `wake_at`; the wake "
                        "record keeps `late_by_seconds` when the timer was already "
                        "due, and the run resumes from the same checkpoint under "
                        "the normal lease/fencing claim."
                    ),
                }
            },
            "/v1/human_tasks": {
                "get": {
                    "summary": "List human tasks",
                    "description": (
                        "A human task is a durable question a run is waiting on. "
                        "`status` is one of pending, answered, timed_out; "
                        "`pending` in the payload is the count of pending tasks "
                        "across the store."
                    ),
                    "parameters": [
                        {
                            "name": "status",
                            "in": "query",
                            "schema": {
                                "type": "string",
                                "enum": ["pending", "answered", "timed_out"],
                            },
                        },
                        _limit(),
                    ],
                }
            },
            "/v1/human_tasks/{id}": {"get": {"summary": "Get a human task"}},
            "/v1/human_tasks/{id}/answer": {
                "post": {
                    "summary": "Answer a pending human task",
                    "description": (
                        "The body is `{\"response\": {...}}`. The answer validates "
                        "against the task's JSON schema; unknown keys, missing "
                        "required keys and wrong types answer 400 with the field "
                        "path. Only a pending, unexpired task accepts an answer "
                        "(409 otherwise), and the bearer token acts as the "
                        "assignee `user`, so a task assigned to a device must be "
                        "answered on that device. Answering never approves a run: "
                        "it only makes a waiting run due, and the scheduler or "
                        "this request wakes it through the same path as a timer."
                    ),
                }
            },
            "/v1/runs/{id}/undo": {"post": {"summary": "Undo a run"}},
            "/v1/runs/{id}/compensate": {
                "post": {
                    "summary": "Compensate a failed run",
                    "description": (
                        "Compensates the succeeded steps of a failed run in reverse "
                        "completion order. Accepts `{\"allow_external\": true}` to "
                        "approve an external (connector/mcp) compensation; the "
                        "ledger records the approval. A run with no compensable "
                        "work stays failed."
                    ),
                }
            },
            "/v1/runs/{id}/resume": {"post": {"summary": "Resume a run"}},
            "/v1/runs/{id}/cancel": {"post": {"summary": "Cancel a run"}},
            "/v1/runs/{id}/recover": {
                "post": {
                    "summary": "Recover a run whose lease expired",
                    "description": (
                        "Takes over a run whose lease expired, bumps its fencing "
                        "token and moves it to `paused`. A run with an uncertain "
                        "non-idempotent step becomes `failed` with a "
                        "`needs_review:` error and is not retried. A run with a "
                        "live lease is returned unchanged with recovered=false."
                    ),
                }
            },
            "/v1/candidates": {"get": {"summary": "List proactive candidates", "parameters": [_limit(), _offset()]}},
            "/v1/feedback": {"post": {"summary": "Record feedback"}},
            "/v1/proactivity/report": {
                "get": {"summary": "Weekly proactivity transparency report"},
                "post": {"summary": "Build and optionally deliver the weekly report"},
            },
            "/v1/proactivity/quiet_windows": {
                "get": {"summary": "List quiet windows"},
                "post": {"summary": "Add a quiet window"},
            },
            "/v1/proactivity/travel_periods": {
                "get": {"summary": "List travel periods"},
                "post": {"summary": "Add a travel period"},
            },
            "/v1/commitments": {
                "get": {"summary": "List commitments"},
                "post": {"summary": "Propose a commitment"},
            },
            "/v1/commitments/{id}/confirm": {"post": {"summary": "Confirm a commitment"}},
            "/v1/commitments/{id}/snooze": {"post": {"summary": "Snooze a commitment"}},
            "/v1/commitments/{id}/drop": {"post": {"summary": "Drop a commitment"}},
            "/v1/commitments/{id}/complete": {"post": {"summary": "Complete with evidence"}},
            "/v1/commitments/{id}/followup": {"post": {"summary": "Propose a follow-up send"}},
            "/v1/connectors": {"get": {"summary": "List connectors"}},
            "/v1/connectors/{id}/sync": {"post": {"summary": "Sync a connector"}},
            "/v1/connectors/{id}/actions/{action}": {
                "post": {"summary": "Propose a connector action"}
            },
            "/v1/notifications": {
                "get": {
                    "summary": "List notifications",
                    "parameters": [_limit(), _offset(), _cursor()],
                    "responses": {"400": _invalid_cursor_response()},
                }
            },
            "/v1/tick": {"post": {"summary": "Run a scheduler job"}},
            "/v1/models": {"get": {"summary": "Model gateway config and usage"}},
            "/v1/models/route": {
                "get": {
                    "summary": "Explain the model route a task would select",
                    "description": (
                        "Read-only route decision: the same object as "
                        "`dt model route --json`. It resolves the configured "
                        "`model.routes` rows and the static chain without calling "
                        "a provider or writing any event or audit row. A missing "
                        "or empty `task` and an unknown `task` or `sensitivity` "
                        "answer 400 validation_error naming the accepted values."
                    ),
                    "parameters": [
                        {
                            "name": "task",
                            "in": "query",
                            "required": True,
                            "schema": {
                                "type": "string",
                                "enum": list(models.ROUTE_TASKS),
                            },
                        },
                        {
                            "name": "sensitivity",
                            "in": "query",
                            "required": False,
                            "schema": {
                                "type": "string",
                                "enum": list(memory.SENSITIVITIES),
                                "default": "normal",
                            },
                        },
                    ],
                }
            },
            "/v1/dlp/scan": {
                "post": {
                    "summary": "DLP preflight: scan text for secrets and PII",
                    "description": (
                        "The same deterministic detectors as `dt dlp scan`, on the "
                        "local API: API keys, tokens, private keys, JWTs, URLs with "
                        "userinfo, high-entropy strings, plus phone, email and "
                        "Luhn-valid card numbers. The body is `{\"text\": \"...\"}` "
                        "and the text may be at most "
                        + str(DLP_TEXT_LIMIT)
                        + " characters; a longer body answers 400 naming the limit "
                        "instead of being truncated, because a partial scan would "
                        "report clean for the part it never read. The answer "
                        "carries kinds, spans and match digests only - never the "
                        "matched text - so callers redact from the spans and the "
                        "response is safe to log. A detector failure is an error, "
                        "not a clean scan."
                    ),
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["text"],
                                    "additionalProperties": False,
                                    "properties": {
                                        "text": {
                                            "type": "string",
                                            "maxLength": DLP_TEXT_LIMIT,
                                        }
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Findings as kinds, spans and digests",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "#/components/schemas/DlpScan"
                                    }
                                }
                            },
                        },
                        "400": {
                            "description": (
                                "`text` is missing, is not a string, or is longer "
                                "than the scan cap"
                            )
                        },
                        "401": {"description": "Missing or wrong bearer token"},
                    },
                }
            },
            "/v1/ask": {"post": {"summary": "Ask the configured model"}},
            "/v1/metrics": {"get": {"summary": "Metrics snapshot"}},
            "/metrics": {"get": {"summary": "Prometheus metrics"}},
            "/ui": {"get": {"summary": "Local dashboard", "security": []}},
            "/v1/webhooks/{source}": {
                "post": {"summary": "Signed webhook ingestion", "security": []}
            },
            "/v1/webhooks/subscriptions": {
                "get": {"summary": "List webhook subscriptions"},
                "post": {"summary": "Create a webhook subscription"},
            },
            "/v1/webhooks/subscriptions/{source}": {
                "get": {"summary": "Get a webhook subscription"},
                "delete": {"summary": "Delete a webhook subscription"},
            },
            "/v1/webhooks/subscriptions/{source}/rotate": {
                "post": {"summary": "Rotate a webhook secret"}
            },
            "/v1/webhooks/subscriptions/{source}/pause": {
                "post": {"summary": "Pause ingestion for a source"}
            },
            "/v1/webhooks/subscriptions/{source}/resume": {
                "post": {"summary": "Resume ingestion for a source"}
            },
        },
    }
    return _document_problem_responses(document)


def _document_problem_responses(document: Dict[str, Any]) -> Dict[str, Any]:
    """Publish the error contract: one Problem schema, a default response per operation."""
    schemas = document["components"].setdefault("schemas", {})
    schemas["Problem"] = {
        "type": "object",
        "description": (
            "RFC 9457 problem document. `trace_id` is random and copyable; `detail` is "
            "redacted of secrets and internal paths."
        ),
        "required": [
            "type",
            "title",
            "status",
            "detail",
            "code",
            "category",
            "retryable",
            "remediation",
            "trace_id",
        ],
        "properties": {
            "type": {"type": "string", "description": "docs/ERRORS.md anchor for the code"},
            "title": {"type": "string"},
            "status": {"type": "integer"},
            "detail": {"type": "string"},
            "code": {"type": "string", "description": "stable snake_case code"},
            "category": {"type": "string"},
            "retryable": {"type": "boolean"},
            "remediation": {"type": "string"},
            "trace_id": {"type": "string"},
            "details": {"type": "object", "additionalProperties": True},
        },
    }
    response = {
        "description": "Error, as application/problem+json (RFC 9457).",
        "content": {
            "application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}
        },
    }
    for operations in document["paths"].values():
        for operation in operations.values():
            operation.setdefault("responses", {})["default"] = response
    return document


def _limit() -> Dict[str, Any]:
    return {"name": "limit", "in": "query", "schema": {"type": "integer", "maximum": 200}}


def _cursor() -> Dict[str, Any]:
    return {
        "name": "cursor",
        "in": "query",
        "schema": {"type": "string"},
        "description": (
            "Keyset cursor from `next_cursor` or `X-Next-Cursor`. Bound to one "
            "endpoint, filter set and home; refused 400 `invalid_cursor` when "
            "tampered or replayed elsewhere. Mutually exclusive with `offset`."
        ),
    }


def _invalid_cursor_response() -> Dict[str, Any]:
    return {
        "description": (
            "The cursor did not verify for this endpoint, filter set or home; "
            "resync from the first page without it."
        )
    }


def _if_match() -> Dict[str, Any]:
    return {
        "name": "If-Match",
        "in": "header",
        "required": True,
        "description": (
            "Strong ETag returned by GET /v1/facts/{id}. `*` matches any current "
            "state; a stale value is refused with 412, a missing one with 428."
        ),
        "schema": {"type": "string"},
    }


def _fact_write_contract() -> Dict[str, Any]:
    """The precondition fragment shared by every mutating fact route."""
    return {
        "parameters": [_if_match()],
        "responses": {
            "412": {"description": "If-Match did not match the current fact"},
            "428": {"description": "If-Match was not supplied"},
        },
    }


def _offset() -> Dict[str, Any]:
    return {"name": "offset", "in": "query", "schema": {"type": "integer"}}

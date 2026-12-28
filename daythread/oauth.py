"""OAuth2 authorization-code + PKCE flow with encrypted token storage."""

# Hosted browser authorization returns consent to the authenticated HTTPS workspace.

from __future__ import annotations

import base64
import contextlib
import hashlib
import html as html_module
import json
import logging
import random
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None

try:  # optional dependency: pip install daythread[crypto]
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
except Exception:  # noqa: BLE001 - keep the stdlib-only baseline importable
    hashes = None
    serialization = None
    ec = None
    asym_utils = None

from . import crypto, net, obs
from .crypto import CryptoUnavailable, SecretVault
from .db import get_setting
from .errors import DaythreadError, ProviderError, ValidationError

DEVICE_KEY_NAME = "oauth.device_key"
TOKEN_BINDING_SETTING = "oauth.{}.token_binding"
TOKEN_BINDING_VALUES = ("device", "dpop")

PROVIDERS = {
    "google": {
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
    },
    "microsoft": {
        "auth_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    },
    "github": {
        "auth_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
    },
    "feishu": {
        "auth_url": "https://accounts.feishu.cn/open-apis/authen/v1/authorize",
        "token_url": "https://open.feishu.cn/open-apis/authen/v2/oauth/token",
    },
    "lark": {
        "auth_url": "https://accounts.larksuite.com/open-apis/authen/v1/authorize",
        "token_url": "https://open.larksuite.com/open-apis/authen/v2/oauth/token",
    },
}


_SECRET_KEY = (
    r"access_token|refresh_token|client_secret|code_verifier|id_token|token|code"
)
_SECRET_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([\"']?)(" + _SECRET_KEY + r")\1(\s*[=:]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^&\s,;}]+)"
)
_TOKEN_RUN_RE = re.compile(r"(?<![A-Za-z0-9._-])[A-Za-z0-9_-]{40,}(?![A-Za-z0-9._-])")

LOG = logging.getLogger(__name__)


def redact_secret_like(text: str) -> str:
    """Replace token-shaped material in a message with `<redacted:kind>`.

    Applied at the formatting boundary — every raised provider message and the
    response-body excerpt echoed into it — so a provider that repeats the token
    it rejected cannot put it into an exception, a log line, or an audit row.
    Idempotent: markers contain no long base64url run or `key=` form.
    """
    def keep_kind(match: "re.Match[str]") -> str:
        value = match.group(4)
        quote = value[0] if value[:1] in ("'", '"') and value[-1:] == value[:1] else ""
        return "{q}{key}{q}{sep}{vq}<redacted:{kind}>{vq}".format(
            q=match.group(1),
            key=match.group(2),
            sep=match.group(3),
            kind=match.group(2).lower(),
            vq=quote,
        )

    redacted = _SECRET_KV_RE.sub(keep_kind, str(text))
    return _TOKEN_RUN_RE.sub("<redacted:token>", redacted)


def _scope_count(token: Dict[str, Any]) -> int:
    value = token.get("scope") or token.get("scopes") or []
    if isinstance(value, str):
        return len([part for part in re.split(r"[, ]+", value) if part])
    if isinstance(value, (list, tuple)):
        return len([part for part in value if str(part).strip()])
    return 0


def record_audit(
    conn,
    action: str,
    connector_id: str,
    token: Optional[Dict[str, Any]] = None,
    *,
    request_id: Optional[str] = None,
    outcome: str = "ok",
    commit: bool = True,
) -> None:
    """Audit one OAuth action without writing token material.

    ``version`` is the token version; it is not called ``token_version`` because
    the audit redactor blanks any key containing "token". A failed write is
    logged and swallowed so a user-initiated grant is not lost.
    """
    detail = {"action": action, "outcome": outcome,
              "version": int((token or {}).get("token_version", 0) or 0),
              "scope_count": _scope_count(token or {}),
              "request_id": request_id or secrets.token_hex(8)}
    try:
        obs.audit(
            conn,
            "oauth.{}".format(action),
            actor="user",
            target=connector_id,
            detail=detail,
            commit=commit,
        )
    except Exception as exc:  # noqa: BLE001 - the operation must survive
        LOG.warning(
            "oauth audit write failed for %s %s: %s",
            action,
            connector_id,
            redact_secret_like(str(exc)),
        )
# Per-provider allowlist: the only scope strings that may reach a URL. A
# connector action names its scopes here, never at the call site.
PROVIDER_SCOPES = {
    "google": {
        "openid",
        "email",
        "profile",
        "https://www.googleapis.com/auth/calendar",
        "https://www.googleapis.com/auth/calendar.readonly",
        "https://www.googleapis.com/auth/gmail.modify",
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/gmail.send",
    },
    "microsoft": {
        "openid",
        "profile",
        "email",
        "offline_access",
        "User.Read",
        "Calendars.Read",
        "Calendars.ReadWrite",
        "Mail.Read",
        "Mail.ReadWrite",
        "Mail.Send",
    },
    "github": {"notifications"},
    "feishu": {"calendar:calendar", "task:task:read", "task:task:write"},
    "lark": {"calendar:calendar", "task:task:read", "task:task:write"},
}

# The minimum a provider needs to identify the account. A connector with no
# action enabled requests exactly this.
IDENTITY_SCOPES = {
    "google": ("openid", "email", "profile"),
    "microsoft": ("openid", "profile", "email", "offline_access"),
    "github": (),
    "feishu": (),
    "lark": (),
}

# One table from an action to the scopes it needs. An OAuth connector must have
# an entry here; a missing action or connector fails closed instead of guessing.
CONNECTOR_ACTION_SCOPES = {
    "google.calendar": {
        "list_events": ("https://www.googleapis.com/auth/calendar.readonly",),
        "create_event": ("https://www.googleapis.com/auth/calendar",),
        "move_event": ("https://www.googleapis.com/auth/calendar",),
        "delete_event": ("https://www.googleapis.com/auth/calendar",),
    },
    "google.gmail": {
        "list_messages": ("https://www.googleapis.com/auth/gmail.readonly",),
        "create_draft": ("https://www.googleapis.com/auth/gmail.modify",),
        "send": ("https://www.googleapis.com/auth/gmail.send",),
    },
    "github.notifications": {
        "list_notifications": ("notifications",),
    },
    "microsoft.calendar": {
        "list_events": ("offline_access", "User.Read", "Calendars.Read"),
        "create_event": ("offline_access", "User.Read", "Calendars.ReadWrite"),
        "move_event": ("offline_access", "User.Read", "Calendars.ReadWrite"),
    },
    "microsoft.mail": {
        "list_messages": ("offline_access", "User.Read", "Mail.Read"),
        "create_draft": ("offline_access", "User.Read", "Mail.ReadWrite"),
        "send": ("offline_access", "User.Read", "Mail.Send"),
    },
    "feishu.calendar": {
        "list_events": ("calendar:calendar",),
        "create_event": ("calendar:calendar",),
    },
    "feishu.tasks": {
        "list_tasks": ("task:task:read",),
        "create_task": ("task:task:read", "task:task:write"),
    },
    "lark.calendar": {
        "list_events": ("calendar:calendar",),
        "create_event": ("calendar:calendar",),
    },
    "lark.tasks": {
        "list_tasks": ("task:task:read",),
        "create_task": ("task:task:read", "task:task:write"),
    },
}

ACTIONS_SETTING = "connector.{}.actions"


class ReauthorizeRequired(ValidationError):
    """The grant lacks scopes an enabled action needs; refresh must not widen it."""

    def __init__(self, connector_id: str, missing: List[str]) -> None:
        self.connector_id = connector_id
        self.missing_scopes = list(missing)
        super(ReauthorizeRequired, self).__init__(
            "connector {} is missing scope(s) {}; re-authorize: "
            "dt connector auth {}".format(
                connector_id, ", ".join(missing), connector_id
            )
        )


def validate_scopes(provider: str, scopes: List[str]) -> None:
    """Refuse a scope the provider may not grant, naming scope and provider."""
    allowed = PROVIDER_SCOPES.get(provider)
    if allowed is None:
        raise ValidationError(
            "OAuth provider {} has no scope table".format(provider)
        )
    for scope in scopes:
        if scope not in allowed:
            raise ValidationError(
                "OAuth scope {} is not allowed for provider {}".format(
                    scope, provider
                )
            )


def enabled_actions(conn, spec) -> List[str]:
    """Action names the connector may use; all declared actions by default."""
    declared = [
        str(item["name"]) for item in spec.actions if isinstance(item, dict)
    ]
    value = get_setting(conn, ACTIONS_SETTING.format(spec.id))
    if value is None:
        return declared
    chosen = [part.strip() for part in str(value).split(",") if part.strip()]
    unknown = [name for name in chosen if name not in declared]
    if unknown:
        raise ValidationError(
            "connector {} has no action(s) {}".format(
                spec.id, ", ".join(unknown)
            )
        )
    return chosen


def action_scopes(connector_id: str, actions: Optional[List[str]] = None) -> List[str]:
    """Scopes needed by ``actions`` for one connector, from the single table."""
    table = CONNECTOR_ACTION_SCOPES.get(connector_id)
    if table is None:
        raise ValidationError(
            "connector {} has no action scope table".format(connector_id)
        )
    names = list(actions or [])
    unknown = [name for name in names if name not in table]
    if unknown:
        raise ValidationError(
            "connector {} has no scope for action(s) {}".format(
                connector_id, ", ".join(unknown)
            )
        )
    scopes: List[str] = []
    for name in names:
        for scope in table[name]:
            if scope not in scopes:
                scopes.append(scope)
    return scopes


def requested_scopes(spec, enabled: Optional[List[str]] = None) -> List[str]:
    """Exactly the identity plus enabled-action scopes, validated and sorted."""
    provider = spec.oauth_provider
    if provider not in PROVIDER_SCOPES:
        raise ValidationError(
            "OAuth provider {} has no scope table".format(provider or "<none>")
        )
    if enabled is None:
        enabled = [
            str(item["name"]) for item in spec.actions if isinstance(item, dict)
        ]
    scopes = set(IDENTITY_SCOPES.get(provider, ()))
    scopes.update(action_scopes(spec.id, enabled))
    validate_scopes(provider, scopes)
    return sorted(scopes)


# A provider that grants a read/write scope already carries its read half.
# Recorded here so a minimal request can be checked against an older, wider
# grant without forcing a needless re-authorization.
SCOPE_IMPLIES = {
    "Calendars.ReadWrite": ("Calendars.Read",),
    "Mail.ReadWrite": ("Mail.Read",),
    # Google's write scopes include their read counterpart, so an existing
    # grant is not sent back through consent for a listing action.
    "https://www.googleapis.com/auth/calendar": (
        "https://www.googleapis.com/auth/calendar.readonly",
    ),
    "https://www.googleapis.com/auth/gmail.modify": (
        "https://www.googleapis.com/auth/gmail.readonly",
    ),
}


def missing_scopes(required: List[str], granted: Any) -> List[str]:
    """Required scopes not present in a provider's granted scope value.

    GitHub joins scopes with commas and Google/Microsoft with spaces, so both
    separators parse here; the short name of a Google URL scope also matches.
    """
    if isinstance(granted, str):
        granted_list = [part for part in re.split(r"[,\s]+", granted) if part]
    elif isinstance(granted, (list, tuple)):
        granted_list = [str(part) for part in granted if str(part).strip()]
    else:
        granted_list = []
    expanded = list(granted_list)
    for scope in granted_list:
        for implied in SCOPE_IMPLIES.get(scope, ()):
            if implied not in expanded:
                expanded.append(implied)
    return [scope for scope in required if not _scope_ok([scope], expanded)]

GRANT_REVOKED_ERRORS = frozenset({"invalid_grant", "unauthorized_client"})
TOKEN_ATTEMPTS = 3
TOKEN_RETRY_BASE_SECONDS = 0.2

# Providers with a token revocation endpoint; absent means local-only.
PROVIDER_REVOCATION = {
    "google": ("POST", "https://oauth2.googleapis.com/revoke", "form"),
    "github": (
        "DELETE",
        "https://api.github.com/applications/{client_id}/token",
        "json",
    ),
}


class GrantRevoked(ValidationError):
    """The provider retired the grant; retrying cannot help (unlike an outage)."""

    def __init__(self, reason: str, connector_id: str = "") -> None:
        self.reason = reason
        self.connector_id = connector_id
        if connector_id:
            message = (
                "connector {} was disconnected by the provider ({}); "
                "re-authorize: dt connector auth {}".format(
                    connector_id, reason, connector_id
                )
            )
        else:
            message = "the provider disconnected the grant ({}); re-authorize".format(
                reason
            )
        super(GrantRevoked, self).__init__(message)


@dataclass
class OAuthConfig:
    provider: str
    auth_url: str
    token_url: str
    client_id: str
    client_secret: Optional[str]
    scopes: List[str]
    redirect_host: str = "127.0.0.1"
    redirect_port: int = 0
    home: Optional[Path] = None
    token_binding: str = "device"


def _safe_return_url(value: Optional[str]) -> Optional[str]:
    """Only a well-formed http(s) URL may become a callback-page link."""
    text = str(value or "").strip()
    if not text:
        return None
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return text


class CallbackServer:
    def __init__(
        self, host: str = "127.0.0.1", port: int = 0, return_url: Optional[str] = None
    ) -> None:
        self.host = host
        self.return_url = _safe_return_url(return_url)
        self.result: Optional[Dict[str, Optional[str]]] = None
        self.event = threading.Event()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path != "/callback":
                    self.send_response(404)
                    self.end_headers()
                    return
                params = parse_qs(parsed.query)
                owner.result = {
                    "code": params.get("code", [None])[0],
                    "state": params.get("state", [None])[0],
                    "error": params.get("error", [None])[0],
                }
                body = owner._page().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; "
                    "base-uri 'none'; form-action 'none'",
                )
                self.end_headers()
                self.wfile.write(body)
                owner.event.set()

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self.httpd = HTTPServer((host, port), Handler)
        self.port = int(self.httpd.server_address[1])
        self._thread: Optional[threading.Thread] = None

    def _page(self) -> str:
        failed = bool((self.result or {}).get("error"))
        heading = "Authorization failed" if failed else "Authorization received"
        lead = (
            "The provider returned an error. Close this window and try again "
            "from Daythread."
            if failed
            else "The token was stored in the local vault. You can close this "
            "window and run a sync."
        )
        link = ""
        if self.return_url:
            link = '<p><a href="{url}">Return to Connections</a></p>'.format(
                url=html_module.escape(self.return_url)
            )
        return (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            "<title>%s · Daythread</title><style>"
            ":root{color-scheme:dark}"
            "body{margin:0;min-height:100vh;display:grid;place-items:center;"
            "background:#0a0b0d;color:#f5f6f8;font:15px/1.6 ui-sans-serif,"
            "system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}"
            "main{max-width:420px;padding:28px 30px;border:1px solid #26282f;"
            "border-radius:14px;background:#14151a}"
            "h1{margin:0 0 10px;font-size:20px;letter-spacing:-.02em}"
            "p{margin:0 0 12px;color:#a6acb7}"
            "a{color:#a3adff}"
            "</style></head><body><main><h1>%s</h1>"
            "<p>%s</p>%s</main></body></html>"
        ) % (heading, heading, lead, link)

    @property
    def redirect_uri(self) -> str:
        return "http://{}:{}/callback".format(self.host, self.port)

    def start(self) -> "CallbackServer":
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread:
            self._thread.join(timeout=2)

    def wait_for_code(self, timeout: float = 300.0) -> Dict[str, Optional[str]]:
        if not self.event.wait(timeout):
            raise DaythreadError("OAuth callback timed out after {:.0f}s".format(timeout))
        return self.result or {}


class ConnectorLockTimeout(DaythreadError):
    """Another process held the connector lock past the deadline."""

    def __init__(self, connector_id: str, seconds: float) -> None:
        self.connector_id = connector_id
        self.seconds = seconds
        super(ConnectorLockTimeout, self).__init__(
            "connector {} is busy: another process held its lock for more "
            "than {:g}s; no second exchange was attempted".format(
                connector_id, seconds
            )
        )


@contextlib.contextmanager
def connector_lock(home: Path, connector_id: str, timeout: float = 10.0):
    """Exclusive connector lock with a bounded wait.

    A blocking ``flock`` waited forever when another process died mid-refresh.
    The non-blocking loop gives the caller a named error instead of a second
    exchange against a lock it does not hold.
    """
    directory = Path(home) / "locks"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "oauth.{}.lock".format(connector_id.replace("/", "_"))
    handle = open(path, "a+")
    try:
        if fcntl is not None:
            deadline = time.monotonic() + max(0.0, timeout)
            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ConnectorLockTimeout(connector_id, timeout)
                    time.sleep(0.05)
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


def _scope_ok(required: List[str], granted: List[str]) -> bool:
    granted_set = set(granted)
    granted_short = {item.rsplit("/", 1)[-1] for item in granted_set}
    for scope in required:
        if scope in granted_set or scope.rsplit("/", 1)[-1] in granted_short:
            continue
        return False
    return True


class TokenReused(ValidationError):
    """A rotated-out refresh token was presented; the grant is revoked."""

    def __init__(self, connector_id: str, presented: int, stored: int) -> None:
        self.connector_id = connector_id
        self.presented_version = presented
        self.stored_version = stored
        super(TokenReused, self).__init__(
            "connector {} presented refresh token version {} after version {} "
            "was issued; the grant was revoked, re-authorize: "
            "dt connector auth {}".format(
                connector_id, presented, stored, connector_id
            )
        )


class TokenBindingMismatch(ValidationError):
    """The stored token is bound to a different device key than this home's."""

    def __init__(self, connector_id: str) -> None:
        self.connector_id = connector_id
        super(TokenBindingMismatch, self).__init__(
            "connector {} token binding mismatch; re-authorize: dt connector auth {}".format(connector_id, connector_id)
        )


def token_version(token: Dict[str, Any], default: int = 1) -> int:
    """The stored ``token_version``, validated as a positive integer.

    A token written before rotation existed has no field and reads as
    ``default``. ``0``, a negative number, a bool and a string are refused so a
    corrupted vault entry cannot look like a very old version and be reused.
    """
    value = token.get("token_version", default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(
            "token_version must be a positive integer (got {!r})".format(value)
        )
    return value


def _require_device_crypto() -> None:
    if not crypto.HAVE_CRYPTO or ec is None or hashes is None or serialization is None or asym_utils is None:
        # ``ensure_crypto`` names the optional extra and, when HAVE_CRYPTO is
        # false, raises before any vault or network operation.
        crypto.ensure_crypto()
        raise CryptoUnavailable(
            "OAuth device binding requires the cryptography package with P-256 support"
        )


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _public_jwk(public_key: Any) -> Dict[str, str]:
    numbers = public_key.public_numbers()
    size = (public_key.curve.key_size + 7) // 8
    return {"crv": "P-256", "kty": "EC",
            "x": _b64url(numbers.x.to_bytes(size, "big")),
            "y": _b64url(numbers.y.to_bytes(size, "big"))}


def _public_thumbprint(public_key: Any) -> str:
    # RFC 7638: the required members in lexicographic order, no whitespace.
    canonical = json.dumps(_public_jwk(public_key), sort_keys=True, separators=(",", ":")).encode("ascii")
    return _b64url(hashlib.sha256(canonical).digest())


def _device_key_from_pem(pem: str) -> Any:
    try:
        key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    except Exception:  # noqa: BLE001 - never echo key bytes
        raise ValidationError(
            "stored OAuth device key is unreadable; delete oauth.device_key and re-authorize"
        ) from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValidationError(
            "stored OAuth device key is not a P-256 key; delete oauth.device_key and re-authorize"
        )
    return key


def _device_private_key(conn, home: Path) -> Any:
    """Return this home's P-256 key, creating the vault entry on first use."""
    _require_device_crypto()
    vault = SecretVault(conn, Path(home))
    try:
        pem = vault.get(DEVICE_KEY_NAME)
    except KeyError:
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        vault.set(DEVICE_KEY_NAME, pem)
        return key
    return _device_key_from_pem(pem)


def device_thumbprint(conn, home: Path) -> str:
    """RFC 7638 JWK SHA-256 thumbprint of the per-home P-256 device key."""
    return _public_thumbprint(_device_private_key(conn, home).public_key())


def _existing_device_thumbprint(conn, home: Path) -> Optional[str]:
    """Read the thumbprint without creating a device key (status is read-only)."""
    _require_device_crypto()
    vault = SecretVault(conn, Path(home))
    try:
        pem = vault.get(DEVICE_KEY_NAME)
    except KeyError:
        return None
    return _public_thumbprint(_device_key_from_pem(pem).public_key())


def _htu(url: str) -> str:
    parts = urlparse(url)
    return urlunparse((parts.scheme, parts.netloc, parts.path, parts.params, "", ""))


def _jwt_segment(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return _b64url(raw.encode("ascii"))


def dpop_proof(
    conn,
    home: Optional[Path],
    *,
    method: str,
    url: str,
    access_token: Optional[str] = None,
    key: Any = None,
    nonce: Optional[str] = None,
) -> str:
    """Sign one RFC 9449 DPoP proof; token proofs omit ``ath``, resource proofs include it."""
    _require_device_crypto()
    if key is None:
        if home is None:
            raise ValidationError("home is required to sign a DPoP proof")
        if conn is None:
            path = Path(home) / "daythread.db"
            if not path.exists():
                raise ValidationError("home has no database; authorize a connector first")
            from .db import connect

            local = connect(path)
            try:
                key = _device_private_key(local, home)
            finally:
                local.close()
        else:
            key = _device_private_key(conn, home)
    public = key.public_key()
    header = {"alg": "ES256", "jwk": _public_jwk(public), "typ": "dpop+jwt"}
    payload: Dict[str, Any] = {
        "htm": str(method).upper(), "htu": _htu(url),
        "iat": int(time.time()), "jti": secrets.token_urlsafe(16),
    }
    if access_token:
        payload["ath"] = _b64url(hashlib.sha256(access_token.encode("ascii")).digest())
    if isinstance(nonce, str) and nonce:
        payload["nonce"] = nonce
    signing_input = "{}.{}".format(_jwt_segment(header), _jwt_segment(payload))
    signature = key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(signature)
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return "{}.{}".format(signing_input, _b64url(raw))


def token_binding_setting(conn, provider: str) -> str:
    key = TOKEN_BINDING_SETTING.format(provider)
    value = get_setting(conn, key, "device")
    if value not in TOKEN_BINDING_VALUES:
        raise ValidationError("invalid {} {!r}; expected device or dpop".format(key, value))
    return value


class TokenStore:
    def __init__(self, conn, home: Path) -> None:
        self.conn = conn
        self.home = Path(home)
        self.vault = SecretVault(conn, self.home)

    def save(
        self,
        connector_id: str,
        token: Dict[str, Any],
        *,
        kind: str = "grant",
        requested_binding: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Store a token, stamping its version and issue/refresh time.

        The vault is the version authority: a grant starts at 1 and every save
        that follows advances it. ``_get_token()`` writes the returned number to
        the connector row, so the two ledgers cannot drift apart.
        """
        previous = self._load_quiet(connector_id) or {}
        current = previous.get("token_version", 0)
        if isinstance(current, bool) or not isinstance(current, int) or current < 0:
            raise ValidationError(
                "stored token_version must be a non-negative integer "
                "(got {!r})".format(current)
            )
        stored = dict(token)
        stored["token_version"] = current + 1
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        if kind == "refresh":
            stored["issued_at"] = previous.get("issued_at") or now
            stored["refreshed_at"] = now
            # A refresh response may omit ``scope`` (the repository's own fake
            # endpoint does). The grant still covers what it covered, so keep
            # the previous record instead of dropping it: the re-authorize
            # check compares enabled actions against this value for the life
            # of the grant. A provider that does echo a scope keeps its answer.
            for field in ("scope", "scopes"):
                if field not in stored and previous.get(field):
                    stored[field] = previous[field]
        else:
            stored.setdefault("issued_at", now)
        if requested_binding is not None and requested_binding not in TOKEN_BINDING_VALUES:
            raise ValidationError(
                "invalid token binding {!r}; expected device or dpop".format(requested_binding)
            )
        provider_type = str(stored.get("token_type") or "").strip().lower()
        fallback_bearer = requested_binding == "dpop" and provider_type != "dpop"
        if fallback_bearer:
            # A provider that ignores DPoP still gets the device binding's
            # integrity: the token can only be used where this home's key is.
            LOG.warning("OAuth DPoP request for %s returned a bearer token", connector_id)
            binding_kind = "device"
        elif provider_type == "dpop":
            binding_kind = "dpop"
        elif kind == "refresh" and previous.get("binding_kind") in (
            "device",
            "dpop",
        ):
            binding_kind = previous["binding_kind"]
        else:
            binding_kind = "device"
        if kind == "refresh" and previous.get("binding"):
            stored["binding"] = previous["binding"]
        else:
            stored["binding"] = device_thumbprint(self.conn, self.home)
        stored["binding_kind"] = binding_kind
        self.vault.set(
            "oauth.{}".format(connector_id), json.dumps(stored, sort_keys=True)
        )
        if fallback_bearer:
            try:
                obs.audit(
                    self.conn,
                    "oauth.binding.fallback",
                    actor="agent",
                    target=connector_id,
                    detail={"reason": "provider_returned_bearer"},
                )
            except Exception:  # noqa: BLE001 - the grant is already stored
                LOG.warning("could not record OAuth binding fallback for %s", connector_id)
        return stored

    def _load_quiet(self, connector_id: str) -> Optional[Dict[str, Any]]:
        try:
            return self.load(connector_id)
        except (KeyError, ValueError, OSError, DaythreadError):
            # A row encrypted under a rotated master key fails as a
            # ``DaythreadError`` from the crypto layer and malformed JSON as a
            # ``ValueError``; both mean "no usable token here", not a crash.
            return None

    def load(self, connector_id: str) -> Optional[Dict[str, Any]]:
        try:
            return json.loads(self.vault.get("oauth.{}".format(connector_id)))
        except KeyError:
            return None

    def delete(self, connector_id: str) -> None:
        self.vault.delete("oauth.{}".format(connector_id))


def pkce_pair() -> tuple:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorization_url(
    config: OAuthConfig,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    extra: Optional[Dict[str, str]] = None,
) -> str:
    params = {
        "response_type": "code",
        "client_id": config.client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(config.scopes),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    params.update(extra or {})
    return "{}?{}".format(config.auth_url, urlencode(params))


def get_oauth_config(
    conn,
    provider: str,
    scopes: List[str],
    home: Path,
) -> OAuthConfig:
    if provider not in PROVIDERS:
        raise ValidationError("unknown OAuth provider: {}".format(provider))
    validate_scopes(provider, list(scopes))
    base = PROVIDERS[provider]
    client_id = get_setting(conn, "oauth.{}.client_id".format(provider), "") or ""
    if not client_id:
        raise ValidationError(
            "set oauth.{}.client_id first (dt config set oauth.{}.client_id ...)".format(
                provider, provider
            )
        )
    secret_ref = get_setting(conn, "oauth.{}.client_secret_ref".format(provider), "") or ""
    client_secret = _resolve_ref(conn, home, secret_ref, provider=provider)
    redirect_host = get_setting(conn, "oauth.redirect_host", "127.0.0.1") or "127.0.0.1"
    redirect_port = int(get_setting(conn, "oauth.redirect_port", "0") or 0)
    binding = token_binding_setting(conn, provider)
    return OAuthConfig(
        provider=provider,
        auth_url=str(get_setting(conn, "oauth.{}.auth_url".format(provider), base["auth_url"])),
        token_url=str(get_setting(conn, "oauth.{}.token_url".format(provider), base["token_url"])),
        client_id=client_id,
        client_secret=client_secret,
        scopes=list(scopes),
        redirect_host=redirect_host,
        redirect_port=redirect_port,
        home=Path(home),
        token_binding=binding,
    )


def exchange_code(
    config: OAuthConfig,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    *,
    conn=None,
) -> Dict[str, Any]:
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": config.client_id,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
    }
    if config.client_secret:
        data["client_secret"] = config.client_secret
    return _token_request(
        config.token_url,
        data,
        opener,
        home=config.home,
        conn=conn,
        dpop=config.token_binding == "dpop",
    )


def refresh_token(
    config: OAuthConfig,
    token: Dict[str, Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    *,
    conn=None,
) -> Dict[str, Any]:
    refresh = token.get("refresh_token")
    if not refresh:
        raise ValidationError(
            "token has no refresh_token; re-authorize: dt connector auth"
        )
    data = {
        "grant_type": "refresh_token",
        "refresh_token": refresh,
        "client_id": config.client_id,
    }
    if config.client_secret:
        data["client_secret"] = config.client_secret
    refreshed = _token_request(
        config.token_url,
        data,
        opener,
        home=config.home,
        conn=conn,
        dpop=config.token_binding == "dpop",
    )
    if "refresh_token" not in refreshed:
        refreshed["refresh_token"] = refresh
    return refreshed


def is_expired(token: Dict[str, Any], skew_seconds: int = 60) -> bool:
    expires_at = token.get("expires_at")
    if not expires_at:
        return False
    try:
        expires = datetime.fromisoformat(str(expires_at))
    except ValueError:
        return False
    return expires <= datetime.now(timezone.utc) + timedelta(seconds=skew_seconds)


def ensure_token(
    config: OAuthConfig,
    token: Dict[str, Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    *,
    conn=None,
) -> Dict[str, Any]:
    if is_expired(token):
        return refresh_token(config, token, opener, conn=conn)
    return token


def authorize(
    conn,
    home: Path,
    connector_id: str,
    open_browser: bool = False,
    timeout: float = 300.0,
    on_url: Optional[Callable[[str], None]] = None,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    return_url: Optional[str] = None,
    scopes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    from .connectors import get_connector
    from .crypto import ensure_crypto

    ensure_crypto()

    spec = get_connector(connector_id)
    if spec.auth != "oauth2" or not spec.oauth_provider:
        raise ValidationError("connector {} does not use OAuth".format(connector_id))
    chosen = list(scopes) if scopes is not None else requested_scopes(
        spec, enabled_actions(conn, spec)
    )
    validate_scopes(spec.oauth_provider, chosen)
    config = get_oauth_config(conn, spec.oauth_provider, chosen, home)
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    server = CallbackServer(
        config.redirect_host, config.redirect_port, return_url=return_url
    ).start()
    try:
        url = build_authorization_url(
            config,
            server.redirect_uri,
            state,
            challenge,
            extra={"access_type": "offline", "prompt": "consent"},
        )
        if on_url:
            on_url(url)
        if open_browser:
            webbrowser.open(url)
        result = server.wait_for_code(timeout)
    finally:
        server.stop()
    if result.get("error"):
        raise DaythreadError(
            "OAuth error: {}".format(redact_secret_like(str(result["error"])))
        )
    if not result.get("code"):
        raise DaythreadError("OAuth callback did not include a code")
    if result.get("state") != state:
        raise DaythreadError("OAuth state mismatch")
    token = exchange_code(
        config, str(result["code"]), verifier, server.redirect_uri, opener, conn=conn
    )
    return save_grant(conn, home, connector_id, config, token)


def save_grant(conn, home: Path, connector_id: str, config: OAuthConfig,
               token: Dict[str, Any]) -> Dict[str, Any]:
    """Use the same binding, vault, connector version and audit path for both callbacks."""
    from .connectors import get_connector

    spec = get_connector(connector_id)
    token = TokenStore(conn, home).save(
        connector_id, token, requested_binding=config.token_binding
    )
    conn.execute(
        """
        INSERT OR REPLACE INTO connectors(id, version, status, scopes, connected_at, last_sync, token_ref, error, token_version)
        VALUES(?, ?, 'connected', ?, ?, NULL, NULL, NULL, ?)
        """,
        (
            connector_id,
            spec.version,
            json.dumps(config.scopes),
            datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            token["token_version"],
        ),
    )
    conn.commit()
    record_audit(conn, "grant", connector_id, token)
    return token


def _retry_delay(attempt: int) -> float:
    """Bounded exponential backoff with jitter, in seconds."""
    base = TOKEN_RETRY_BASE_SECONDS * (2 ** (attempt - 1))
    return base + random.uniform(0, base / 2)


def _provider_error(body: str) -> Optional[str]:
    """The provider's JSON error code in a token response body, if any."""
    try:
        payload = json.loads(body)
    except ValueError:
        return None
    code = payload.get("error") if isinstance(payload, dict) else None
    return code if isinstance(code, str) else None


def _grant_error(body: str) -> Optional[str]:
    """The provider's grant-revoked error code in a token response body."""
    code = _provider_error(body)
    return code if code is not None and code in GRANT_REVOKED_ERRORS else None


def _dpop_nonce_header(exc: urllib.error.HTTPError) -> Optional[str]:
    """The trimmed ``DPoP-Nonce`` response header (case-insensitive), or None."""
    headers = getattr(exc, "headers", None)
    if headers is None:
        return None
    value = None
    getter = getattr(headers, "get", None)
    if getter is not None:
        value = getter("DPoP-Nonce")
        if value is None:
            value = getter("dpop-nonce")
    if value is None:
        items = getattr(headers, "items", None)
        if items is not None:
            for name, candidate in items():
                if str(name).lower() == "dpop-nonce":
                    value = candidate
                    break
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def _token_request(
    url: str,
    data: Dict[str, str],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    *,
    home: Optional[Path] = None,
    conn=None,
    dpop: bool = False,
) -> Dict[str, Any]:
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    dpop_key = None
    if dpop:
        if home is None or conn is None:
            raise ValidationError(
                "home and an open database connection are required for DPoP"
            )
        # This also enforces the crypto prerequisite before any network call.
        dpop_key = _device_private_key(conn, home)
    last_error = ""
    nonce: Optional[str] = None
    nonce_retried = False
    attempt = 0
    while True:
        request_headers = dict(headers)
        if dpop:
            request_headers["DPoP"] = dpop_proof(
                conn, home, method="POST", url=url, key=dpop_key, nonce=nonce
            )
        request = urllib.request.Request(
            url,
            data=urlencode(data).encode("utf-8"),
            headers=request_headers,
            method="POST",
        )
        try:
            if opener is not None:
                raw = opener(request)
            else:
                raw = net.fetch(request, timeout=30)
            if hasattr(raw, "read"):
                raw = raw.read()
            payload = json.loads(
                raw.decode("utf-8") if isinstance(raw, bytes) else raw
            )
            break
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            reason = _grant_error(detail)
            if reason:
                # Transient retries cannot repair a grant the provider retired.
                raise GrantRevoked(reason)
            if (
                dpop
                and exc.code == 400
                and not nonce_retried
                and _provider_error(detail) == "use_dpop_nonce"
            ):
                challenge_nonce = _dpop_nonce_header(exc)
                if challenge_nonce is not None:
                    nonce = challenge_nonce
                    nonce_retried = True
                    continue
            if exc.code >= 500 or exc.code == 429:
                last_error = "OAuth token HTTP {}: {}".format(
                    exc.code, redact_secret_like(detail[:200])
                )
            else:
                raise ProviderError(
                    "OAuth token HTTP {}: {}".format(
                        exc.code, redact_secret_like(detail)
                    )
                )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = "OAuth token request failed: {}".format(
                redact_secret_like(str(exc))
            )
        except Exception as exc:  # noqa: BLE001 - malformed body, not an outage
            raise ProviderError(
                "OAuth token request failed: {}".format(redact_secret_like(str(exc)))
            )
        attempt += 1
        if attempt < TOKEN_ATTEMPTS:
            time.sleep(_retry_delay(attempt))
            continue
        raise ProviderError("{} after {} attempt(s)".format(last_error, attempt))
    if "access_token" not in payload:
        raise ProviderError("OAuth token response missing access_token")
    if "expires_in" in payload:
        try:
            expires = datetime.now(timezone.utc) + timedelta(seconds=int(payload["expires_in"]))
            payload["expires_at"] = expires.replace(microsecond=0).isoformat()
        except (TypeError, ValueError):
            pass
    return payload


def revoke_token(
    provider: str,
    token: Dict[str, Any],
    config: OAuthConfig,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> str:
    """Ask the provider to invalidate the token; ``local-only`` when it cannot.

    Returns ``"provider"`` after a successful call. The caller always deletes
    the local token, so a missing endpoint or a failed call is not fatal.
    """
    endpoint = PROVIDER_REVOCATION.get(provider)
    target = token.get("refresh_token") or token.get("access_token")
    if endpoint is None or not target:
        return "local-only"
    method, url, style = endpoint
    headers = {"Accept": "application/json"}
    if style == "form":
        body = urlencode({"token": target}).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        url = url.format(client_id=config.client_id)
        body = json.dumps({"access_token": token.get("access_token")}).encode("utf-8")
        headers["Content-Type"] = "application/json"
        credentials = "{}:{}".format(config.client_id, config.client_secret or "")
        headers["Authorization"] = "Basic " + base64.b64encode(
            credentials.encode("utf-8")
        ).decode("ascii")
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    if opener is not None:
        raw = opener(request)
    else:
        raw = net.fetch(request, timeout=30)
    if hasattr(raw, "read"):
        raw.read()
    return "provider"


def _resolve_ref(
    conn, home: Path, ref: str, provider: Optional[str] = None
) -> Optional[str]:
    """Resolve an OAuth client secret from the encrypted vault only.

    Empty or whitespace-only refs mean a public client. Only a ``secret:``
    reference naming a stored vault entry resolves; ``env:`` refs and bare
    plaintext values are refused fail-closed with a migration hint, and the
    reference text is never echoed because a plaintext ref is the secret.
    """
    label = provider or "provider"
    if not ref or not ref.strip():
        return None
    if ref.startswith("secret:"):
        try:
            return SecretVault(conn, home).get(ref[len("secret:"):])
        except KeyError:
            raise ValidationError(
                "OAuth client secret for {} is missing from the encrypted vault; "
                "run: dt connector secret set {}".format(label, label)
            )
    raise ValidationError(
        "OAuth client secret for {} must come from the encrypted vault "
        "(legacy env: and plaintext refs are refused); run: "
        "dt connector secret set {}".format(label, label)
    )


def token_status(conn, home: Path, connector_id: Optional[str] = None) -> Any:
    """Token liveness and scopes; never returns or prints the token.

    ``connector_id=None`` returns one entry per OAuth connector; a single id
    returns one dict and raises ``ValidationError`` for an unknown or non-OAuth
    connector.
    """
    from .connectors import REGISTRY, get_connector

    if connector_id is not None:
        try:
            spec = get_connector(connector_id)
        except KeyError:
            raise ValidationError("unknown connector: {}".format(connector_id))
        if spec.auth != "oauth2":
            raise ValidationError("connector {} does not use OAuth".format(connector_id))
        return _one_status(conn, home, spec)

    result = []
    for cid in sorted(REGISTRY):
        spec = REGISTRY[cid]
        if spec.auth == "oauth2":
            result.append(_one_status(conn, home, spec))
    return result


def _one_status(conn, home: Path, spec) -> Dict[str, Any]:
    from .connectors import _granted_scopes

    store = TokenStore(conn, home)
    token = store._load_quiet(spec.id)
    row = conn.execute(
        "SELECT status, scopes, error FROM connectors WHERE id = ?", (spec.id,)
    ).fetchone()
    client_id = get_setting(conn, "oauth.{}.client_id".format(spec.oauth_provider), "") or ""
    granted = token.get("scope") or token.get("scopes") if token else None
    scopes = sorted(_granted_scopes(granted)) if granted else sorted(spec.scopes)
    status = row["status"] if row is not None else "available"
    version = int((token or {}).get("token_version", 0) or 0)
    binding = (token or {}).get("binding_kind")
    if binding not in TOKEN_BINDING_VALUES:
        binding = "none"
    binding_mismatch = False
    if token and token.get("binding"):
        try:
            current = _existing_device_thumbprint(conn, home)
        except DaythreadError:
            current = None
        binding_mismatch = current != token.get("binding")
    return {"id": spec.id, "configured": bool(client_id),
            "has_token": token is not None,
            "expired": bool(token is not None and is_expired(token)),
            "version": version,
            # The card names this number ``token_version``. The stored token
            # calls it that, so the status document says it too; ``version``
            # stays beside it for callers that already read that name, and the
            # two always carry the same int.
            "token_version": version,
            "binding": binding,
            "binding_mismatch": binding_mismatch,
            "storage": crypto.inspect_root_key(home)["storage"],
            "last_refresh_at": (
                token.get("refreshed_at") or token.get("issued_at") if token else None
            ),
            "scopes": scopes, "status": status,
            "disconnected_reason": (
                row["error"] if row is not None and status != "connected" else None
            )}

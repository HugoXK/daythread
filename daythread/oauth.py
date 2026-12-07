"""OAuth2 authorization-code + PKCE flow with encrypted token storage."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import html as html_module
import json
import os
import secrets
import threading
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlparse

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None

from . import net
from .crypto import SecretVault
from .db import get_setting
from .errors import DaythreadError, ProviderError, ValidationError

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


@contextlib.contextmanager
def connector_lock(home: Path, connector_id: str):
    directory = Path(home) / "locks"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "oauth.{}.lock".format(connector_id.replace("/", "_"))
    handle = open(path, "a+")
    try:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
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


class TokenStore:
    def __init__(self, conn, home: Path) -> None:
        self.conn = conn
        self.vault = SecretVault(conn, Path(home))

    def save(self, connector_id: str, token: Dict[str, Any]) -> None:
        self.vault.set("oauth.{}".format(connector_id), json.dumps(token, sort_keys=True))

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
    base = PROVIDERS[provider]
    client_id = get_setting(conn, "oauth.{}.client_id".format(provider), "") or ""
    if not client_id:
        raise ValidationError(
            "set oauth.{}.client_id first (dt config set oauth.{}.client_id ...)".format(
                provider, provider
            )
        )
    secret_ref = get_setting(conn, "oauth.{}.client_secret_ref".format(provider), "") or ""
    client_secret = _resolve_ref(conn, home, secret_ref)
    redirect_host = get_setting(conn, "oauth.redirect_host", "127.0.0.1") or "127.0.0.1"
    redirect_port = int(get_setting(conn, "oauth.redirect_port", "0") or 0)
    return OAuthConfig(
        provider=provider,
        auth_url=str(get_setting(conn, "oauth.{}.auth_url".format(provider), base["auth_url"])),
        token_url=str(get_setting(conn, "oauth.{}.token_url".format(provider), base["token_url"])),
        client_id=client_id,
        client_secret=client_secret,
        scopes=list(scopes),
        redirect_host=redirect_host,
        redirect_port=redirect_port,
    )


def exchange_code(
    config: OAuthConfig,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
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
    return _token_request(config.token_url, data, opener)


def refresh_token(
    config: OAuthConfig,
    token: Dict[str, Any],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    refresh = token.get("refresh_token")
    if not refresh:
        raise DaythreadError("token has no refresh_token")
    data = {
        "grant_type": "refresh_token",
        "refresh_token": refresh,
        "client_id": config.client_id,
    }
    if config.client_secret:
        data["client_secret"] = config.client_secret
    refreshed = _token_request(config.token_url, data, opener)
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
) -> Dict[str, Any]:
    if is_expired(token):
        return refresh_token(config, token, opener)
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
) -> Dict[str, Any]:
    from .connectors import get_connector
    from .crypto import ensure_crypto

    ensure_crypto()

    spec = get_connector(connector_id)
    if spec.auth != "oauth2" or not spec.oauth_provider:
        raise ValidationError("connector {} does not use OAuth".format(connector_id))
    config = get_oauth_config(conn, spec.oauth_provider, spec.scopes, home)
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
        raise DaythreadError("OAuth error: {}".format(result["error"]))
    if not result.get("code"):
        raise DaythreadError("OAuth callback did not include a code")
    if result.get("state") != state:
        raise DaythreadError("OAuth state mismatch")
    token = exchange_code(config, str(result["code"]), verifier, server.redirect_uri, opener)
    TokenStore(conn, home).save(connector_id, token)
    conn.execute(
        """
        INSERT OR REPLACE INTO connectors(id, version, status, scopes, connected_at, last_sync, token_ref, error)
        VALUES(?, ?, 'connected', ?, ?, NULL, NULL, NULL)
        """,
        (
            connector_id,
            spec.version,
            json.dumps(spec.scopes),
            datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        ),
    )
    conn.commit()
    return token


def _token_request(
    url: str,
    data: Dict[str, str],
    opener: Optional[Callable[[urllib.request.Request], Any]] = None,
) -> Dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=urlencode(data).encode("utf-8"),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        if opener is not None:
            raw = opener(request)
        else:
            raw = net.fetch(request, timeout=30)
        if hasattr(raw, "read"):
            raw = raw.read()
        payload = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise ProviderError("OAuth token HTTP {}: {}".format(exc.code, detail))
    except Exception as exc:  # noqa: BLE001
        raise ProviderError("OAuth token request failed: {}".format(exc))
    if "access_token" not in payload:
        raise ProviderError("OAuth token response missing access_token")
    if "expires_in" in payload:
        try:
            expires = datetime.now(timezone.utc) + timedelta(seconds=int(payload["expires_in"]))
            payload["expires_at"] = expires.replace(microsecond=0).isoformat()
        except (TypeError, ValueError):
            pass
    return payload


def _resolve_ref(conn, home: Path, ref: str) -> Optional[str]:
    if not ref:
        return None
    if ref.startswith("env:"):
        value = os.environ.get(ref[len("env:"):])
        if not value:
            raise DaythreadError("environment variable {} is not set".format(ref[len("env:"):]))
        return value
    if ref.startswith("secret:"):
        return SecretVault(conn, home).get(ref[len("secret:"):])
    return ref

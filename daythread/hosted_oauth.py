"""Single-operator HTTPS OAuth callbacks. No provider secrets in browser storage."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from . import connectors, controls, crypto, oauth
from .errors import PolicyDeniedError, ValidationError

PREFIX = "/ui/oauth/callback/"
TTL = 300


def validate_origin(value: str) -> str:
    """Never derive the redirect destination from request headers."""
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?", value):
        raise ValueError("DAYTHREAD_UI_ORIGIN must be an HTTPS origin without a path")
    parsed = urlparse(value)
    if parsed.port == 0 or not parsed.hostname or any(
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in parsed.hostname.split(".")
    ):
        raise ValueError("Invalid DAYTHREAD_UI_ORIGIN host or port")
    return value.lower()


def cookie_name(connector_id: str) -> str:
    return "__Host-dt-oauth-" + connector_id


def _config(conn, home, connector_id):
    if controls.gate_denial(conn):
        raise PolicyDeniedError("OAuth is paused. Check Trust before continuing.")
    spec = connectors.get_connector(connector_id)
    if spec.auth != "oauth2" or not spec.oauth_provider:
        raise ValidationError("This connector does not use OAuth.")
    scopes = oauth.requested_scopes(spec, oauth.enabled_actions(conn, spec))
    config = oauth.get_oauth_config(conn, spec.oauth_provider, scopes, home)
    # Hosted flows only use the built-in provider endpoints.
    provider = oauth.PROVIDERS[config.provider]
    if config.auth_url != provider["auth_url"] or config.token_url != provider["token_url"]:
        raise ValidationError("Custom OAuth endpoints require local CLI authorization.")
    return config


def _revision(config: oauth.OAuthConfig) -> bytes:
    # Bind consent to the client and exact requested permissions without
    # retaining credentials in the in-memory pending request.
    values = [config.provider, config.client_id, config.client_secret, config.scopes,
              config.token_binding, config.auth_url, config.token_url]
    return hashlib.sha256(json.dumps(values).encode()).digest()


@dataclass(frozen=True, repr=False)
class _Attempt:
    state: str
    browser: str
    verifier: str
    revision: bytes
    expires: float


@dataclass
class HostedOAuth:
    home: Path
    origin: str
    _pending: Dict[str, _Attempt] = field(default_factory=dict, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def start(self, conn, connector_id: str) -> tuple:
        crypto.ensure_crypto()
        with oauth.connector_lock(self.home, connector_id):
            config = _config(conn, self.home, connector_id)
            verifier, challenge = oauth.pkce_pair()
            attempt = _Attempt(secrets.token_urlsafe(32), secrets.token_urlsafe(32),
                               verifier, _revision(config), time.monotonic() + TTL)
            url = oauth.build_authorization_url(
                config, self.origin + PREFIX + connector_id, attempt.state, challenge,
                extra={"access_type": "offline", "prompt": "consent"} if config.provider == "google" else None,
            )
            with self._lock:
                # One pending attempt per registered connector, including across tabs.
                self._pending[connector_id] = attempt
            cookie = "{}={}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Lax".format(
                cookie_name(connector_id), attempt.browser, TTL,
            )
            return url, cookie, config.scopes

    def invalidate(self, connector_id: str) -> None:
        with self._lock:
            self._pending.pop(connector_id, None)

    def finish(self, conn, connector_id: str, browser: str,
               params: Dict[str, List[str]]) -> Optional[str]:
        states = params.get("state", [])
        if len(states) != 1 or not states[0].isascii() or not browser.isascii():
            return None
        with self._lock:
            attempt = self._pending.get(connector_id)
            if not attempt or not secrets.compare_digest(attempt.state, states[0]):
                return None
            if not secrets.compare_digest(attempt.browser, browser):
                return None
        with oauth.connector_lock(self.home, connector_id):
            with self._lock:
                if self._pending.get(connector_id) is not attempt:
                    return None
                del self._pending[connector_id]
            if attempt.expires <= time.monotonic():
                return "expired"
            codes = params.get("code", [])
            if "error" in params or len(codes) != 1 or not codes[0]:
                return "denied"
            config = _config(conn, self.home, connector_id)
            if attempt.revision != _revision(config):
                return "changed"
            token = oauth.exchange_code(config, codes[0], attempt.verifier,
                                        self.origin + PREFIX + connector_id, conn=conn)
            if attempt.revision != _revision(_config(conn, self.home, connector_id)):
                return "changed"
            if not isinstance(token.get("access_token"), str) or not token["access_token"].strip():
                return "failed"
            # RFC 6749 permits an omitted scope when the grant matches the
            # request. An explicit partial grant must not replace a working one.
            granted = token.get("scope", token.get("scopes"))
            if granted is not None:
                spec = connectors.get_connector(connector_id)
                required = oauth.action_scopes(connector_id, oauth.enabled_actions(conn, spec))
                if oauth.missing_scopes(required, granted):
                    return "denied"
            oauth.save_grant(conn, self.home, connector_id, config, token)
            return "granted"

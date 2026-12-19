import base64
import hashlib
import io
import json
import logging
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

from daythread import connectors, crypto, oauth
from daythread.cli import main as cli_main
from daythread.db import connect, get_setting, init_db, set_setting
from daythread.errors import ProviderError, ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class FakeTokenEndpoint:
    def __call__(self, request):
        return json.dumps(
            {
                "access_token": "access-123",
                "refresh_token": "refresh-123",
                "expires_in": 3600,
                "token_type": "Bearer",
            }
        ).encode("utf-8")


class OAuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_pkce_pair(self):
        verifier, challenge = oauth.pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        self.assertEqual(challenge, expected)

    def test_authorization_url(self):
        config = oauth.OAuthConfig(
            provider="google",
            auth_url="https://example.invalid/auth",
            token_url="https://example.invalid/token",
            client_id="client",
            client_secret=None,
            scopes=["scope.a", "scope.b"],
        )
        url = oauth.build_authorization_url(
            config, "http://127.0.0.1:1/callback", "state", "challenge"
        )
        params = parse_qs(urlparse(url).query)
        self.assertEqual(params["client_id"], ["client"])
        self.assertEqual(params["scope"], ["scope.a scope.b"])
        self.assertEqual(params["code_challenge_method"], ["S256"])

    def test_exchange_and_refresh(self):
        config = oauth.OAuthConfig(
            provider="google",
            auth_url="https://example.invalid/auth",
            token_url="https://example.invalid/token",
            client_id="client",
            client_secret="secret",
            scopes=["scope"],
        )
        token = oauth.exchange_code(
            config, "code", "verifier", "http://127.0.0.1/callback", FakeTokenEndpoint()
        )
        self.assertEqual(token["access_token"], "access-123")
        self.assertIn("expires_at", token)
        refreshed = oauth.refresh_token(config, token, FakeTokenEndpoint())
        self.assertEqual(refreshed["refresh_token"], "refresh-123")

    def test_expiry(self):
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self.assertTrue(oauth.is_expired({"expires_at": past}))
        self.assertFalse(oauth.is_expired({"expires_at": future}))
        self.assertFalse(oauth.is_expired({}))

    def test_microsoft_provider_config(self):
        set_setting(self.conn, "oauth.microsoft.client_id", "ms-client")
        config = oauth.get_oauth_config(self.conn, "microsoft", ["offline_access"], self.home)
        self.assertIn("login.microsoftonline.com", config.auth_url)
        self.assertIn("login.microsoftonline.com", config.token_url)

    def test_github_provider_config(self):
        set_setting(self.conn, "oauth.github.client_id", "gh-client")
        spec = connectors.get_connector("github.notifications")
        config = oauth.get_oauth_config(self.conn, "github", spec.scopes, self.home)
        self.assertEqual(config.auth_url, "https://github.com/login/oauth/authorize")
        self.assertEqual(
            config.token_url, "https://github.com/login/oauth/access_token"
        )
        self.assertEqual(config.scopes, ["notifications"])
        url = oauth.build_authorization_url(
            config, "http://127.0.0.1:1/callback", "state", "challenge"
        )
        params = parse_qs(urlparse(url).query)
        self.assertEqual(params["scope"], ["notifications"])
        self.assertEqual(params["code_challenge_method"], ["S256"])

    def test_callback_server(self):
        server = oauth.CallbackServer(
            port=0, return_url="http://127.0.0.1:8765/ui/connections"
        ).start()
        try:
            url = "{}?code=abc&state=xyz".format(server.redirect_uri)
            body = urllib.request.urlopen(url, timeout=5).read().decode("utf-8")
            result = server.wait_for_code(timeout=5)
        finally:
            server.stop()
        self.assertEqual(result["code"], "abc")
        self.assertEqual(result["state"], "xyz")
        self.assertIn("Authorization received", body)
        self.assertIn('href="http://127.0.0.1:8765/ui/connections"', body)

    def test_callback_server_rejects_unsafe_return_urls(self):
        for value in ("javascript:alert(1)", "//evil.example/x", ""):
            self.assertIsNone(oauth._safe_return_url(value))
        self.assertEqual(
            oauth._safe_return_url("https://example.test/ui"),
            "https://example.test/ui",
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_token_store(self):
        store = oauth.TokenStore(self.conn, self.home)
        store.save("google.gmail", {"access_token": "a", "refresh_token": "r"})
        self.assertEqual(store.load("google.gmail")["access_token"], "a")
        store.delete("google.gmail")
        self.assertIsNone(store.load("google.gmail"))

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_refresh_without_scope_keeps_the_stored_grant(self):
        store = oauth.TokenStore(self.conn, self.home)
        store.save(
            "google.gmail",
            {
                "access_token": "a",
                "refresh_token": "r",
                "scope": "https://mail.google.com/ gmail.send",
            },
        )
        # The refresh response need not echo `scope`; dropping it would leave
        # the stored grant shorter than the provider still honours.
        refreshed = store.save(
            "google.gmail",
            {"access_token": "a2", "refresh_token": "r2", "expires_in": 3600},
            kind="refresh",
        )
        self.assertEqual(
            refreshed["scope"], "https://mail.google.com/ gmail.send"
        )
        self.assertEqual(
            store.load("google.gmail")["scope"],
            "https://mail.google.com/ gmail.send",
        )

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_refresh_with_a_narrower_scope_is_not_widened(self):
        store = oauth.TokenStore(self.conn, self.home)
        store.save(
            "google.gmail",
            {"access_token": "a", "refresh_token": "r", "scope": "gmail.send gmail.modify"},
        )
        refreshed = store.save(
            "google.gmail",
            {"access_token": "a2", "scope": "gmail.readonly"},
            kind="refresh",
        )
        # A provider that narrows the grant wins: the old record must not be
        # resurrected over an answer the provider did give.
        self.assertEqual(refreshed["scope"], "gmail.readonly")

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_new_grant_does_not_inherit_a_previous_scope(self):
        store = oauth.TokenStore(self.conn, self.home)
        store.save(
            "google.gmail",
            {"access_token": "a", "refresh_token": "r", "scope": "gmail.send"},
        )
        granted = store.save(
            "google.gmail", {"access_token": "b", "refresh_token": "r2"}
        )
        # Only a refresh carries a grant forward; a fresh grant is a new
        # consent and says exactly what it was given.
        self.assertNotIn("scope", granted)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_full_authorize_flow(self):
        set_setting(self.conn, "oauth.google.client_id", "client")
        set_setting(self.conn, "oauth.google.auth_url", "https://example.invalid/auth")
        set_setting(self.conn, "oauth.google.token_url", "https://example.invalid/token")

        captured = {}

        def on_url(url):
            params = parse_qs(urlparse(url).query)
            captured.update(params)
            callback = "{}?code=abc&state={}".format(
                params["redirect_uri"][0], params["state"][0]
            )
            urllib.request.urlopen(callback, timeout=5).read()

        token = oauth.authorize(
            self.conn,
            self.home,
            "google.calendar",
            open_browser=False,
            timeout=5,
            on_url=on_url,
            opener=FakeTokenEndpoint(),
        )
        self.assertEqual(token["access_token"], "access-123")
        self.assertIn("code_challenge", captured)
        store = oauth.TokenStore(self.conn, self.home)
        self.assertEqual(store.load("google.calendar")["access_token"], "access-123")
        row = self.conn.execute(
            "SELECT status FROM connectors WHERE id = 'google.calendar'"
        ).fetchone()
        self.assertEqual(row["status"], "connected")


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class OAuthAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        # The CLI resolves --home to daythread.db; share that file so the
        # status command reads the token these tests grant.
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "oauth.google.client_id", "client")
        set_setting(self.conn, "oauth.google.auth_url", "https://example.invalid/auth")
        set_setting(self.conn, "oauth.google.token_url", "https://example.invalid/token")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def grant(self):
        def on_url(url):
            params = parse_qs(urlparse(url).query)
            callback = "{}?code=abc&state={}".format(
                params["redirect_uri"][0], params["state"][0]
            )
            urllib.request.urlopen(callback, timeout=5).read()

        return oauth.authorize(
            self.conn, self.home, "google.calendar", open_browser=False,
            timeout=5, on_url=on_url, opener=FakeTokenEndpoint(),
        )

    def test_grant_refresh_revoke_audited(self):
        token = self.grant()
        oauth.TokenStore(self.conn, self.home).save(
            "google.calendar",
            dict(token, expires_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()),
        )
        connectors._get_token(
            self.conn, connectors.get_connector("google.calendar"), self.home,
            opener=FakeTokenEndpoint(),
        )
        connectors.revoke(self.conn, self.home, "google.calendar")
        rows = [
            dict(row)
            for row in self.conn.execute(
                "SELECT action, target, detail FROM audit "
                "WHERE action LIKE 'oauth.%' ORDER BY seq"
            )
        ]
        self.assertEqual(
            [row["action"] for row in rows],
            ["oauth.grant", "oauth.refresh", "oauth.revoke"],
        )
        for row in rows:
            detail = json.loads(row["detail"])
            self.assertEqual(row["target"], "google.calendar")
            self.assertEqual(set(detail), {
                "action", "outcome", "version", "scope_count", "request_id"
            })
            self.assertEqual(detail["outcome"], "ok")
            self.assertGreaterEqual(detail["version"], 1)
            self.assertTrue(detail["request_id"])
            self.assertNotIn("access-123", row["detail"])
            self.assertNotIn("refresh-123", row["detail"])

    def test_token_never_in_logs(self):
        token = "gho_" + "A" * 48
        secret = "client-" + "s" * 40

        def failing(request):
            body = json.dumps({
                "error": "bad_verification_code",
                "access_token": token,
                "refresh_token": token,
                "client_secret": secret,
            }).encode("utf-8")
            raise urllib.error.HTTPError(
                request.full_url, 400, "Bad Request", {}, io.BytesIO(body)
            )

        records = []
        handler = logging.Handler()
        handler.emit = lambda record: records.append(record.getMessage())
        root = logging.getLogger()
        root.addHandler(handler)
        try:
            self.grant()
            config = oauth.OAuthConfig(
                provider="google", auth_url="https://a.invalid/auth",
                token_url="https://a.invalid/token", client_id="client",
                client_secret=secret, scopes=["scope"],
            )
            with self.assertRaises(ProviderError) as caught:
                oauth.exchange_code(
                    config, "the-code", "the-verifier", "http://127.0.0.1/cb", failing
                )
        finally:
            root.removeHandler(handler)
        self.assertNotIn(token, str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))
        self.assertIn("<redacted:", str(caught.exception))
        for line in records:
            self.assertNotIn(token, line)
            self.assertNotIn(secret, line)

    def test_redaction_idempotent(self):
        raw = "access_token={a}&refresh_token={b} code=the-code client_secret={c}".format(
            a="a" * 50, b="b" * 50, c="s" * 44
        )
        once = oauth.redact_secret_like(raw)
        self.assertEqual(once, oauth.redact_secret_like(once))
        self.assertIn("<redacted:access_token>", once)
        self.assertIn("<redacted:client_secret>", once)
        self.assertNotIn("a" * 50, once)

    def test_status_hides_token(self):
        self.grant()
        status = oauth.token_status(self.conn, self.home, "google.calendar")
        self.assertTrue(status["configured"] and status["has_token"])
        self.assertFalse(status["expired"])
        self.assertEqual(status["version"], 1)
        # The card names this number ``token_version``; both names carry it.
        self.assertEqual(status["token_version"], 1)
        self.assertTrue(status["last_refresh_at"])
        self.assertNotIn("access-123", json.dumps(status))

        code, out, _ = run_cli([
            "--home", str(self.home), "connector", "token", "status",
            "google.calendar", "--json",
        ])
        self.assertEqual(code, 0)
        self.assertNotIn("access-123", out)
        self.assertEqual(json.loads(out)["version"], 1)
        self.assertEqual(json.loads(out)["token_version"], 1)

        connectors.revoke(self.conn, self.home, "google.calendar")
        code, _, _ = run_cli([
            "--home", str(self.home), "connector", "token", "status", "google.calendar",
        ])
        self.assertNotEqual(code, 0)
        with self.assertRaises(ValidationError):
            oauth.token_status(self.conn, self.home, "nope.nope")
        # An unknown connector is a usage refusal: exit 2 (`validation_error`),
        # the same family every bad argument gets. The docs pin that wording.
        code, _, err = run_cli([
            "--home", str(self.home), "connector", "token", "status", "nope.nope",
        ])
        self.assertEqual(code, 2)
        self.assertIn("validation_error", err)


def _http_error(url, status, body):
    return urllib.error.HTTPError(
        url, status, "provider error", {}, io.BytesIO(json.dumps(body).encode("utf-8"))
    )


class RevokedGrantEndpoint:
    """A token endpoint that says the grant is gone."""

    def __init__(self, code="invalid_grant"):
        self.code = code
        self.calls = 0

    def __call__(self, request):
        self.calls += 1
        raise _http_error(request.full_url, 400, {"error": self.code})


class TransientTokenEndpoint:
    """A token endpoint that is down for every attempt."""

    def __init__(self, status=503):
        self.status = status
        self.calls = 0

    def __call__(self, request):
        self.calls += 1
        raise urllib.error.HTTPError(
            request.full_url,
            self.status,
            "service unavailable",
            {},
            io.BytesIO(b"upstream down"),
        )


class CountingRevokeEndpoint:
    """Count provider revocation requests; answer 204 with an empty body."""

    def __init__(self):
        self.calls = []

    def __call__(self, request):
        self.calls.append((request.get_method(), request.full_url))
        return b""


class FlakyTokenEndpoint:
    """A provider that is down for every attempt (5xx)."""

    def __init__(self):
        self.calls = 0

    def __call__(self, request):
        self.calls += 1
        raise urllib.error.HTTPError(
            request.full_url, 503, "unavailable", {},
            io.BytesIO(b"upstream down"),
        )


class OAuthRevocationTest(unittest.TestCase):
    """#437: a retired grant disconnects; an outage does not; revoke is idempotent."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db = self.home / "daythread.db"
        self.conn = connect(self.db)
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _connect(self, connector_id, version, scope):
        self.conn.execute(
            "INSERT OR REPLACE INTO connectors"
            "(id, version, status, scopes, connected_at) "
            "VALUES(?, ?, 'connected', '[]', '2026-01-01')",
            (connector_id, version),
        )
        self.conn.commit()
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        oauth.TokenStore(self.conn, self.home).save(
            connector_id,
            {
                "access_token": "access",
                "refresh_token": "refresh",
                "expires_at": past,
                "scope": scope,
            },
        )

    def test_invalid_grant_disconnects(self):
        set_setting(self.conn, "oauth.google.client_id", "client")
        self._connect(
            "google.calendar",
            "1.0.0",
            "https://www.googleapis.com/auth/calendar",
        )
        endpoint = RevokedGrantEndpoint()
        spec = connectors.get_connector("google.calendar")
        with self.assertRaises(oauth.GrantRevoked) as caught:
            connectors._get_token(self.conn, spec, self.home, opener=endpoint)
        self.assertEqual(caught.exception.reason, "invalid_grant")
        self.assertEqual(caught.exception.connector_id, "google.calendar")
        self.assertEqual(endpoint.calls, 1)
        self.assertIsNone(
            oauth.TokenStore(self.conn, self.home).load("google.calendar")
        )
        row = self.conn.execute(
            "SELECT status, error FROM connectors WHERE id = 'google.calendar'"
        ).fetchone()
        self.assertEqual(row["status"], "disconnected")
        self.assertIn("invalid_grant", row["error"])
        audit = self.conn.execute(
            "SELECT actor, detail FROM audit WHERE action = 'connector.disconnected'"
        ).fetchone()
        self.assertIsNotNone(audit)
        self.assertEqual(audit["actor"], "provider")
        self.assertEqual(json.loads(audit["detail"])["reason"], "invalid_grant")

    def test_transient_error_keeps_connector(self):
        set_setting(self.conn, "oauth.google.client_id", "client")
        self._connect(
            "google.calendar",
            "1.0.0",
            "https://www.googleapis.com/auth/calendar",
        )
        endpoint = TransientTokenEndpoint()
        spec = connectors.get_connector("google.calendar")
        with mock.patch("daythread.oauth._retry_delay", return_value=0):
            with self.assertRaises(oauth.ProviderError) as caught:
                connectors._get_token(self.conn, spec, self.home, opener=endpoint)
        self.assertEqual(endpoint.calls, oauth.TOKEN_ATTEMPTS)
        self.assertIn("after 3 attempt(s)", str(caught.exception))
        self.assertIsNotNone(
            oauth.TokenStore(self.conn, self.home).load("google.calendar")
        )
        row = self.conn.execute(
            "SELECT status FROM connectors WHERE id = 'google.calendar'"
        ).fetchone()
        self.assertEqual(row["status"], "connected")

    def test_revoke_is_idempotent(self):
        set_setting(self.conn, "oauth.github.client_id", "gh-client")
        self._connect(
            "github.notifications", "1.0.0", "notifications"
        )
        endpoint = CountingRevokeEndpoint()
        first = connectors.revoke(
            self.conn, self.home, "github.notifications", opener=endpoint
        )
        second = connectors.revoke(
            self.conn, self.home, "github.notifications", opener=endpoint
        )
        self.assertEqual(
            [call for call in endpoint.calls if call[0] == "DELETE"],
            [("DELETE", "https://api.github.com/applications/gh-client/token")],
        )
        self.assertFalse(first["already_disconnected"])
        self.assertTrue(second["already_disconnected"])
        self.assertIsNone(
            oauth.TokenStore(self.conn, self.home).load("github.notifications")
        )
        count = self.conn.execute(
            "SELECT COUNT(*) AS n FROM audit WHERE action = 'connector.revoked'"
        ).fetchone()["n"]
        self.assertEqual(count, 1)

        # A second CLI revoke is a no-op success with a stderr note.
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli_main(["--home", str(self.home), "connector", "revoke",
                         "github.notifications"])
        self.assertEqual(code, 0)
        self.assertIn("already disconnected", err.getvalue())

    def test_revoke_survives_a_corrupt_token_row(self):
        set_setting(self.conn, "oauth.github.client_id", "gh-client")
        self._connect("github.notifications", "1.0.0", "notifications")
        self.conn.execute(
            "UPDATE secrets SET ciphertext = 'corrupted' WHERE name = ?",
            ("oauth.github.notifications",),
        )
        self.conn.commit()
        endpoint = CountingRevokeEndpoint()
        result = connectors.revoke(
            self.conn, self.home, "github.notifications", opener=endpoint
        )
        self.assertEqual(result["status"], "disconnected")
        self.assertIsNone(
            oauth.TokenStore(self.conn, self.home).load("github.notifications")
        )
        # The unusable row is gone too: a later revoke is a plain no-op, and a
        # reconnect starts from version 1 instead of tripping over the corpse.
        rows = self.conn.execute(
            "SELECT COUNT(*) AS n FROM secrets WHERE name = ?",
            ("oauth.github.notifications",),
        ).fetchone()["n"]
        self.assertEqual(rows, 0)
        row = self.conn.execute(
            "SELECT status FROM connectors WHERE id = 'github.notifications'"
        ).fetchone()
        self.assertEqual(row["status"], "disconnected")

    def test_unknown_connector_rejected(self):
        with self.assertRaises(connectors.ValidationError):
            connectors.revoke(self.conn, self.home, "nope")


class RecordingOpener:
    """An opener that records the request it was asked to make."""

    def __init__(self):
        self.calls = []

    def __call__(self, request):
        self.calls.append(request)
        raise AssertionError("unexpected HTTP request: {}".format(request.full_url))


class OAuthScopeTest(unittest.TestCase):
    """#436: the requested set is the enabled actions' union and nothing more."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_scopes_equal_enabled_actions(self):
        set_setting(
            self.conn,
            "connector.google.calendar.actions",
            "list_events,create_event",
        )
        spec = connectors.get_connector("google.calendar")
        scopes = oauth.requested_scopes(
            spec, oauth.enabled_actions(self.conn, spec)
        )
        table = oauth.CONNECTOR_ACTION_SCOPES["google.calendar"]
        expected = set(oauth.IDENTITY_SCOPES["google"])
        expected.update(table["list_events"])
        expected.update(table["create_event"])
        self.assertEqual(scopes, sorted(expected))

        set_setting(self.conn, "oauth.google.client_id", "client")
        config = oauth.get_oauth_config(self.conn, "google", scopes, self.home)
        url = oauth.build_authorization_url(
            config, "http://127.0.0.1:1/callback", "state", "challenge"
        )
        params = parse_qs(urlparse(url).query)
        self.assertEqual(params["scope"], [" ".join(sorted(expected))])
        # A write action is absent unless it was enabled.
        set_setting(self.conn, "connector.google.calendar.actions", "list_events")
        only_read = oauth.requested_scopes(
            spec, oauth.enabled_actions(self.conn, spec)
        )
        self.assertEqual(
            only_read, sorted(set(oauth.IDENTITY_SCOPES["google"]) | set(table["list_events"]))
        )
        # A read-only install asks for the readonly scope, never the write one.
        self.assertIn(
            "https://www.googleapis.com/auth/calendar.readonly", only_read
        )
        self.assertNotIn("https://www.googleapis.com/auth/calendar", only_read)

        gmail = connectors.get_connector("google.gmail")
        set_setting(self.conn, "connector.google.gmail.actions", "list_messages")
        gmail_read = oauth.requested_scopes(
            gmail, oauth.enabled_actions(self.conn, gmail)
        )
        self.assertIn("https://www.googleapis.com/auth/gmail.readonly", gmail_read)
        self.assertNotIn("https://www.googleapis.com/auth/gmail.modify", gmail_read)
        self.assertNotIn("https://www.googleapis.com/auth/gmail.send", gmail_read)

    def test_no_actions_requests_identity_only(self):
        set_setting(self.conn, "connector.google.calendar.actions", "")
        spec = connectors.get_connector("google.calendar")
        scopes = oauth.requested_scopes(
            spec, oauth.enabled_actions(self.conn, spec)
        )
        self.assertEqual(scopes, sorted(oauth.IDENTITY_SCOPES["google"]))

        # Feishu has no identity scope, so an empty enablement requests nothing.
        set_setting(self.conn, "connector.feishu.tasks.actions", "")
        feishu = connectors.get_connector("feishu.tasks")
        self.assertEqual(
            oauth.requested_scopes(
                feishu, oauth.enabled_actions(self.conn, feishu)
            ),
            [],
        )

    def test_unknown_scope_rejected(self):
        with self.assertRaises(oauth.ValidationError) as caught:
            oauth.validate_scopes("google", ["admin:everything"])
        self.assertIn("admin:everything", str(caught.exception))
        self.assertIn("google", str(caught.exception))

        opener = RecordingOpener()
        with self.assertRaises(oauth.ValidationError):
            oauth.authorize(
                self.conn,
                self.home,
                "google.calendar",
                open_browser=False,
                timeout=5,
                scopes=["admin:everything"],
                opener=opener,
            )
        self.assertEqual(opener.calls, [])

    def test_missing_scope_forces_reauth(self):
        spec = connectors.get_connector("google.gmail")
        set_setting(
            self.conn, "connector.google.gmail.actions", "list_messages,send"
        )
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        oauth.TokenStore(self.conn, self.home).save(
            "google.gmail",
            {
                "access_token": "access",
                "refresh_token": "refresh",
                "expires_at": past,
                "scope": "https://www.googleapis.com/auth/gmail.modify",
            },
        )
        opener = RecordingOpener()
        with self.assertRaises(oauth.ReauthorizeRequired) as caught:
            connectors._get_token(self.conn, spec, self.home, opener=opener)
        self.assertIn("gmail.send", str(caught.exception))
        self.assertIn("re-authorize", str(caught.exception))
        self.assertEqual(caught.exception.missing_scopes, ["https://www.googleapis.com/auth/gmail.send"])
        # The expired token is not refreshed into a wider grant.
        self.assertEqual(opener.calls, [])

class InterruptedTokenEndpoint:
    """Return a body the exchange cannot parse, so no token is written."""

    def __init__(self):
        self.calls = 0

    def __call__(self, request):
        self.calls += 1
        return b"{not json"


class OAuthRotationTest(unittest.TestCase):
    """#435: refresh rotates the version; a replay is revoked, not retried."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "oauth.google.client_id", "client")
        self.spec = connectors.get_connector("google.calendar")
        self.store = oauth.TokenStore(self.conn, self.home)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _connect(self, version=1, token_version=None, expired=True):
        self.conn.execute(
            "INSERT OR REPLACE INTO connectors"
            "(id, version, status, scopes, connected_at, token_version) "
            "VALUES('google.calendar', '1.0.0', 'connected', '[]', "
            "'2026-01-01', ?)",
            (version,),
        )
        self.conn.commit()
        token = {
            "access_token": "access",
            "refresh_token": "refresh",
            "scope": "https://www.googleapis.com/auth/calendar",
        }
        if expired:
            token["expires_at"] = (
                datetime.now(timezone.utc) - timedelta(hours=1)
            ).isoformat()
        if token_version is not None:
            token["token_version"] = token_version
        self.store.save("google.calendar", token)

    def _row(self):
        return self.conn.execute(
            "SELECT token_version, last_refresh_at, status, error "
            "FROM connectors WHERE id = 'google.calendar'"
        ).fetchone()

    def test_refresh_bumps_version(self):
        self._connect(version=1, expired=True)
        token = connectors._get_token(
            self.conn, self.spec, self.home, opener=FakeTokenEndpoint()
        )
        self.assertEqual(token["token_version"], 2)
        self.assertTrue(token["last_refresh_at"])
        stored = self.store.load("google.calendar")
        self.assertEqual(stored["token_version"], 2)
        self.assertEqual(stored["refresh_token"], "refresh-123")
        row = self._row()
        self.assertEqual(row["token_version"], 2)
        self.assertEqual(row["last_refresh_at"], token["last_refresh_at"])
        self.assertEqual(row["status"], "connected")

    def test_rotated_out_token_is_rejected(self):
        self._connect(version=2, token_version=1, expired=True)
        opener = mock.Mock(side_effect=AssertionError("must not retry a replay"))
        with self.assertRaises(oauth.TokenReused) as caught:
            connectors._get_token(self.conn, self.spec, self.home, opener=opener)
        self.assertEqual(caught.exception.presented_version, 1)
        self.assertEqual(caught.exception.stored_version, 2)
        opener.assert_not_called()
        self.assertIsNone(self.store.load("google.calendar"))
        row = self._row()
        self.assertEqual(row["status"], "disconnected")
        self.assertIn("version 1", row["error"])
        audit = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'connector.token_reused'"
        ).fetchone()
        self.assertIsNotNone(audit)
        detail = json.loads(audit["detail"])
        self.assertEqual(detail["presented_version"], 1)
        self.assertEqual(detail["stored_version"], 2)

    def test_interrupted_rotation_keeps_old_token(self):
        self._connect(version=1, expired=True)
        endpoint = InterruptedTokenEndpoint()
        with self.assertRaises(oauth.ProviderError):
            connectors._get_token(
                self.conn, self.spec, self.home, opener=endpoint
            )
        self.assertEqual(endpoint.calls, 1)
        old = self.store.load("google.calendar")
        self.assertEqual(old["refresh_token"], "refresh")
        self.assertEqual(_stored_version(old), 1)
        self.assertEqual(self._row()["token_version"], 1)
        # The old token still works: a later good refresh rotates to version 2.
        token = connectors._get_token(
            self.conn, self.spec, self.home, opener=FakeTokenEndpoint()
        )
        self.assertEqual(token["token_version"], 2)

    def test_negative_token_version_rejected(self):
        with self.assertRaises(ValidationError):
            oauth.token_version({"token_version": -1})
        self._connect(version=1, expired=True)
        # save() owns the version now, so corrupt the vault directly to model
        # a hand-edited or rolled-back entry.
        corrupt = self.store.load("google.calendar")
        corrupt["token_version"] = -1
        self.store.vault.set("oauth.google.calendar", json.dumps(corrupt))
        with self.assertRaises(ValidationError):
            connectors._get_token(
                self.conn, self.spec, self.home, opener=FakeTokenEndpoint()
            )
        self.assertIsNotNone(self.store.load("google.calendar"))


    def test_grant_then_refresh_keeps_vault_and_row_equal(self):
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        granted = self.store.save(
            "google.calendar",
            {"access_token": "a", "refresh_token": "r", "expires_at": past},
        )
        self.assertEqual(granted["token_version"], 1)
        self.conn.execute(
            "INSERT OR REPLACE INTO connectors(id, version, status, scopes,"
            " connected_at, token_version) VALUES('google.calendar', '1.0.0',"
            " 'connected', '[]', '2026-01-01', ?)",
            (granted["token_version"],),
        )
        self.conn.commit()
        token = connectors._get_token(
            self.conn, self.spec, self.home, opener=FakeTokenEndpoint()
        )
        self.assertEqual(token["token_version"], 2)
        self.assertEqual(self.store.load("google.calendar")["token_version"], 2)
        self.assertEqual(self._row()["token_version"], 2)

    def test_invalid_grant_disconnects(self):
        self._connect(version=1, expired=True)

        def revoked(request):
            raise urllib.error.HTTPError(
                request.full_url, 400, "bad request", {},
                io.BytesIO(b'{"error": "invalid_grant"}'),
            )

        with self.assertRaises(oauth.GrantRevoked) as caught:
            connectors._get_token(
                self.conn, self.spec, self.home, opener=revoked
            )
        self.assertEqual(caught.exception.reason, "invalid_grant")
        self.assertEqual(caught.exception.connector_id, "google.calendar")
        self.assertIsNone(self.store.load("google.calendar"))
        row = self._row()
        self.assertEqual(row["status"], "disconnected")
        self.assertIn("invalid_grant", row["error"])
        audit = self.conn.execute(
            "SELECT actor FROM audit WHERE action = 'connector.disconnected'"
        ).fetchone()
        self.assertEqual(audit["actor"], "provider")

    def test_transient_error_retries_and_keeps_token(self):
        self._connect(version=1, expired=True)
        endpoint = FlakyTokenEndpoint()
        with mock.patch("daythread.oauth._retry_delay", return_value=0):
            with self.assertRaises(oauth.ProviderError) as caught:
                connectors._get_token(
                    self.conn, self.spec, self.home, opener=endpoint
                )
        self.assertEqual(endpoint.calls, 3)
        self.assertIn("after 3 attempt(s)", str(caught.exception))
        self.assertEqual(self.store.load("google.calendar")["token_version"], 1)
        row = self._row()
        self.assertEqual(row["status"], "connected")
        self.assertEqual(row["token_version"], 1)

    def test_lock_timeout_is_named(self):
        with oauth.connector_lock(self.home, "google.calendar", timeout=5):
            with self.assertRaises(oauth.ConnectorLockTimeout) as caught:
                with oauth.connector_lock(
                    self.home, "google.calendar", timeout=0.2
                ):
                    pass  # pragma: no cover - must not be reached
        self.assertEqual(caught.exception.connector_id, "google.calendar")
        self.assertIn("no second exchange", str(caught.exception))


class CountingOpener:
    def __init__(self):
        self.calls = 0
    def __call__(self, request):
        self.calls += 1
        raise AssertionError("unexpected provider call")


class OAuthHomeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        # The CLI resolves --home to daythread.db, so use that filename here.
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "oauth.google.client_id", "client")
        set_setting(self.conn, "oauth.google.auth_url", "https://example.invalid/auth")
        set_setting(self.conn, "oauth.google.token_url", "https://example.invalid/token")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def grant(self, opener=None):
        def on_url(url):
            params = parse_qs(urlparse(url).query)
            callback = "{}?code=abc&state={}".format(
                params["redirect_uri"][0], params["state"][0]
            )
            urllib.request.urlopen(callback, timeout=5).read()

        return oauth.authorize(
            self.conn,
            self.home,
            "google.calendar",
            open_browser=False,
            timeout=5,
            on_url=on_url,
            opener=opener or FakeTokenEndpoint(),
        )

    def _audit(self, action):
        return [
            json.loads(row["detail"])
            for row in self.conn.execute(
                "SELECT detail FROM audit WHERE action = ? ORDER BY seq", (action,)
            )
        ]


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class OAuthBindingTest(OAuthHomeCase):
    def test_grant_records_device_binding_and_thumbprint(self):
        stored = self.grant()
        thumbprint = oauth.device_thumbprint(self.conn, self.home)
        self.assertEqual((stored["binding"], stored["binding_kind"]), (thumbprint, "device"))
        self.assertNotIn("PRIVATE KEY", json.dumps(stored))
        self.assertIn("oauth.device_key", crypto.SecretVault(self.conn, self.home).names())

    def test_existing_token_without_binding_is_bound_on_refresh(self):
        token = self.grant()
        token.pop("binding", None)
        token.pop("binding_kind", None)
        token["expires_at"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        store = oauth.TokenStore(self.conn, self.home)
        # Write the pre-slice shape directly: save() is the code under test.
        store.vault.set("oauth.google.calendar", json.dumps(token))
        self.assertEqual(oauth.token_status(self.conn, self.home, "google.calendar")["binding"], "none")
        refreshed = connectors._get_token(
            self.conn, connectors.get_connector("google.calendar"), self.home,
            opener=FakeTokenEndpoint(),
        )
        self.assertEqual(
            (refreshed["binding"], refreshed["binding_kind"]),
            (oauth.device_thumbprint(self.conn, self.home), "device"),
        )

    def test_token_status_reports_binding_and_storage(self):
        self.grant()
        status = oauth.token_status(self.conn, self.home, "google.calendar")
        self.assertEqual(status["binding"], "device")
        self.assertEqual(status["storage"], crypto.inspect_root_key(self.home)["storage"])
        self.assertNotIn(
            oauth.device_thumbprint(self.conn, self.home), json.dumps(status)
        )

    def test_binding_mismatch_refuses_without_provider_call(self):
        self.grant()
        store = oauth.TokenStore(self.conn, self.home)
        stored = store.load("google.calendar")
        stored["binding"] = "A" * 43
        store.vault.set("oauth.google.calendar", json.dumps(stored))
        self.assertTrue(oauth.token_status(self.conn, self.home, "google.calendar")["binding_mismatch"])
        opener = CountingOpener()
        with self.assertRaises(oauth.TokenBindingMismatch) as caught:
            connectors._get_token(
                self.conn,
                connectors.get_connector("google.calendar"),
                self.home,
                opener=opener,
            )
        self.assertEqual(opener.calls, 0)
        self.assertIn("dt connector auth google.calendar", str(caught.exception))
        self.assertIsNone(store.load("google.calendar"))
        row = self.conn.execute(
            "SELECT status, error FROM connectors WHERE id = 'google.calendar'"
        ).fetchone()
        self.assertEqual(
            (row["status"], row["error"]), ("disconnected", "token binding mismatch")
        )
        rows = [dict(row) for row in self.conn.execute(
            "SELECT action, actor, target, detail FROM audit WHERE action = 'connector.token_binding_mismatch'"
        )]
        self.assertEqual(len(rows), 1)
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(
            (rows[0]["actor"], rows[0]["target"], detail["connector"]),
            ("agent", "google.calendar", "google.calendar"),
        )
        self.assertIn("thumbprint_prefix", detail)
        self.assertNotIn(stored["binding"], rows[0]["detail"])

    def test_missing_crypto_fails_closed_before_network(self):
        opener = CountingOpener()
        with mock.patch.object(crypto, "HAVE_CRYPTO", False):
            with self.assertRaises(crypto.CryptoUnavailable):
                oauth.authorize(
                    self.conn,
                    self.home,
                    "google.calendar",
                    open_browser=False,
                    timeout=5,
                    on_url=lambda url: None,
                    opener=opener,
                )
            with self.assertRaises(crypto.CryptoUnavailable):
                oauth.device_thumbprint(self.conn, self.home)
            with self.assertRaises(crypto.CryptoUnavailable):
                oauth.dpop_proof(
                    self.conn, self.home, method="POST",
                    url="https://example.invalid/token",
                )
        self.assertEqual(opener.calls, 0)
        names = self.conn.execute(
            "SELECT COUNT(*) FROM secrets WHERE name IN ('oauth.google.calendar', 'oauth.device_key')"
        ).fetchone()[0]
        self.assertEqual(names, 0)
        self.assertFalse((self.home / "master.key").exists())
        self.assertEqual(crypto.inspect_root_key(self.home)["storage"], "missing")

    def test_status_reports_storage_and_binding_in_text_and_json(self):
        self.grant()
        expected_storage = crypto.inspect_root_key(self.home)["storage"]
        code, out, _ = run_cli(["--home", str(self.home), "connector", "token",
                               "status", "google.calendar", "--json"])
        status = json.loads(out)
        self.assertEqual((code, status["binding"], status["storage"]),
                         (0, "device", expected_storage))
        code, text, _ = run_cli(["--home", str(self.home), "connector", "token",
                                "status", "google.calendar"])
        self.assertEqual(code, 0)
        self.assertIn("binding: device", text)
        self.assertIn("storage: {}".format(expected_storage), text)
        self.assertNotIn(oauth.device_thumbprint(self.conn, self.home), text)
        self.assertNotIn("access-123", text)

    def test_token_stays_encrypted_under_fallback_root_key(self):
        access = "access-" + "A" * 60
        refresh = "refresh-" + "B" * 60

        def endpoint(request):
            return json.dumps({**_dpop_response(access, refresh), "token_type": "Bearer"}).encode()

        with mock.patch.object(crypto.keychain, "default_backend", return_value=None):
            self.grant(opener=endpoint)
        self.assertEqual(crypto.inspect_root_key(self.home)["storage"], "fallback")
        blob = b"".join(path.read_bytes() for path in sorted(self.home.glob("daythread.db*")))
        self.assertNotIn(access.encode("utf-8"), blob)
        self.assertNotIn(refresh.encode("utf-8"), blob)
        self.assertNotIn(b"BEGIN PRIVATE KEY", blob)
        self.assertTrue(self._audit("keys.fallback_used"))
        code, out, _ = run_cli(["--home", str(self.home), "connector", "token",
                               "status", "google.calendar", "--json"])
        status = json.loads(out)
        self.assertEqual((code, status["binding"], status["storage"]), (0, "device", "fallback"))


def _decode_dpop(proof):
    parts = proof.split(".")

    def decode(part):
        return json.loads(
            base64.urlsafe_b64decode((part + "=" * (-len(part) % 4)).encode())
        )

    return decode(parts[0]), decode(parts[1])


def _jwk_thumbprint(jwk):
    canonical = json.dumps(
        {key: jwk[key] for key in ("crv", "kty", "x", "y")},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    digest = hashlib.sha256(canonical).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _request_headers(request):
    return {str(key).lower(): str(value) for key, value in request.header_items()}


class SequenceOpener:
    def __init__(self, *responses):
        self.requests, self.responses = [], list(responses)

    def __call__(self, request):
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("unexpected provider call")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        if isinstance(response, (bytes, str)):
            return response if isinstance(response, bytes) else response.encode()
        return json.dumps(response).encode()


def _http_error(url, status, body, headers=None):
    return urllib.error.HTTPError(
        url, status, "error", headers or {}, io.BytesIO(json.dumps(body).encode())
    )


def _dpop_response(access="dpop-access", refresh="dpop-refresh"):
    return {"access_token": access, "refresh_token": refresh,
            "expires_in": 3600, "token_type": "DPoP"}


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class OAuthDPoPTest(OAuthHomeCase):
    def setUp(self):
        super().setUp()
        set_setting(self.conn, "oauth.google.token_binding", "dpop")

    def stored(self):
        return oauth.TokenStore(self.conn, self.home).load("google.calendar")

    def expire(self):
        token = self.stored()
        token["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(hours=1)
        ).isoformat()
        oauth.TokenStore(self.conn, self.home).vault.set(
            "oauth.google.calendar", json.dumps(token)
        )
        return token

    def _get_token(self, opener):
        return connectors._get_token(
            self.conn, connectors.get_connector("google.calendar"), self.home,
            opener=opener,
        )

    def proof(self, request):
        return _decode_dpop(_request_headers(request)["dpop"])[1]

    def test_dpop_grant_sends_proof_and_binds_jkt(self):
        opener = SequenceOpener(_dpop_response())
        self.grant(opener)
        headers = _request_headers(opener.requests[0])
        self.assertIn("dpop", headers)
        self.assertNotIn("authorization", headers)
        header, payload = _decode_dpop(headers["dpop"])
        self.assertEqual((header["typ"], header["alg"]), ("dpop+jwt", "ES256"))
        self.assertEqual(set(header), {"typ", "alg", "jwk"})
        self.assertEqual(set(header["jwk"]), {"crv", "kty", "x", "y"})
        thumbprint = oauth.device_thumbprint(self.conn, self.home)
        self.assertEqual(_jwk_thumbprint(header["jwk"]), thumbprint)
        self.assertEqual(
            (payload["htm"], payload["htu"]),
            ("POST", "https://example.invalid/token"),
        )
        self.assertIsInstance(payload["iat"], int)
        self.assertTrue(payload["jti"])
        self.assertEqual(set(payload), {"htm", "htu", "iat", "jti"})
        stored = self.stored()
        self.assertEqual(
            (stored["binding_kind"], stored["binding"]), ("dpop", thumbprint)
        )
        set_setting(self.conn, "oauth.google.token_binding", "bogus")
        with self.assertRaisesRegex(ValidationError, "oauth.google.token_binding"):
            oauth.token_binding_setting(self.conn, "google")

    def test_dpop_refresh_sends_a_fresh_proof(self):
        grant_opener = SequenceOpener(_dpop_response())
        self.grant(grant_opener)
        grant = self.proof(grant_opener.requests[0])
        self.expire()
        refresh_opener = SequenceOpener(_dpop_response("access-2", "refresh-2"))
        refreshed = self._get_token(refresh_opener)
        refresh = self.proof(refresh_opener.requests[0])
        self.assertNotEqual(refresh["jti"], grant["jti"])
        self.assertEqual(refreshed["binding_kind"], "dpop")
        self.assertEqual(
            refreshed["binding"], oauth.device_thumbprint(self.conn, self.home)
        )

    def test_bearer_response_falls_back_with_audit(self):
        opener = SequenceOpener(
            {
                **_dpop_response("bearer-access", "bearer-refresh"),
                "token_type": "Bearer",
            }
        )
        with self.assertLogs(oauth.LOG, level="WARNING") as logs:
            self.grant(opener)
        self.assertTrue(any("returned a bearer token" in line for line in logs.output))
        self.assertNotIn("bearer-access", "\n".join(logs.output))
        stored = self.stored()
        self.assertEqual(stored["binding_kind"], "device")
        self.assertEqual(
            stored["binding"], oauth.device_thumbprint(self.conn, self.home)
        )
        audits = self._audit("oauth.binding.fallback")
        self.assertEqual(
            [audit["reason"] for audit in audits], ["provider_returned_bearer"]
        )

    def test_dpop_resource_request_uses_dpop_scheme_and_ath(self):
        self.grant(SequenceOpener(_dpop_response()))
        token = self.stored()
        opener = SequenceOpener({})
        result = connectors._http_json(
            "https://api.example.invalid/items?page=2",
            token,
            opener=opener,
            method="GET",
            home=self.home,
        )
        self.assertEqual(result, {})
        headers = _request_headers(opener.requests[0])
        self.assertEqual(
            headers["authorization"], "DPoP {}".format(token["access_token"])
        )
        header, payload = _decode_dpop(headers["dpop"])
        expected_ath = base64.urlsafe_b64encode(
            hashlib.sha256(token["access_token"].encode("ascii")).digest()
        ).decode("ascii").rstrip("=")
        self.assertEqual(payload["ath"], expected_ath)
        self.assertEqual(payload["htm"], "GET")
        self.assertEqual(payload["htu"], "https://api.example.invalid/items")
        self.assertEqual(_jwk_thumbprint(header["jwk"]), token["binding"])

    def test_dpop_resource_call_without_home_fails_closed(self):
        self.grant(SequenceOpener(_dpop_response()))
        opener = CountingOpener()
        with self.assertRaises(ValidationError):
            connectors._http_json(
                "https://api.example.invalid/items", self.stored(),
                opener=opener, method="GET",
            )
        self.assertEqual(opener.calls, 0)

    def test_dpop_error_keeps_old_token_and_does_not_retry(self):
        self.grant(SequenceOpener(_dpop_response()))
        self.expire()
        before = self.stored()
        opener = SequenceOpener(
            _http_error("https://example.invalid/token", 400, {"error": "invalid_dpop_proof"})
        )
        with self.assertRaises(ProviderError):
            self._get_token(opener)
        self.assertEqual(len(opener.requests), 1)
        after = self.stored()
        self.assertEqual(_stored_version(after), _stored_version(before))
        self.assertEqual(after["access_token"], before["access_token"])
        self.assertEqual(after["refresh_token"], before["refresh_token"])

    def test_dpop_retry_attempts_use_fresh_proofs(self):
        self.grant(SequenceOpener(_dpop_response()))
        self.expire()
        opener = SequenceOpener(
            _http_error("https://example.invalid/token", 503, {"error": "temporarily_unavailable"}),
            _dpop_response("access-2", "refresh-2"),
        )
        with mock.patch("daythread.oauth.time.sleep", return_value=None):
            refreshed = self._get_token(opener)
        self.assertEqual(len(opener.requests), 2)
        first = self.proof(opener.requests[0])
        second = self.proof(opener.requests[1])
        self.assertNotEqual(first["jti"], second["jti"])
        self.assertGreaterEqual(second["iat"], first["iat"])
        self.assertEqual(refreshed["access_token"], "access-2")

    def test_dpop_nonce_challenge_retries_once_with_nonce_claim(self):
        self.grant(SequenceOpener(_dpop_response()))
        self.expire()
        opener = SequenceOpener(
            _http_error(
                "https://example.invalid/token",
                400,
                {"error": "use_dpop_nonce"},
                headers={"DPoP-Nonce": "nonce-1"},
            ),
            _dpop_response("access-2", "refresh-2"),
        )
        refreshed = self._get_token(opener)
        self.assertEqual(len(opener.requests), 2)
        first = self.proof(opener.requests[0])
        second = self.proof(opener.requests[1])
        self.assertNotIn("nonce", first)
        self.assertEqual(second["nonce"], "nonce-1")
        self.assertNotEqual(first["jti"], second["jti"])
        self.assertEqual(refreshed["access_token"], "access-2")
        stored = self.stored()
        self.assertEqual(stored["access_token"], "access-2")
        self.assertEqual(stored["refresh_token"], "refresh-2")

    def test_dpop_nonce_header_lookup_is_case_insensitive(self):
        self.grant(SequenceOpener(_dpop_response()))
        self.expire()
        opener = SequenceOpener(
            _http_error(
                "https://example.invalid/token",
                400,
                {"error": "use_dpop_nonce"},
                headers={"dpop-nonce": "nonce-2"},
            ),
            _dpop_response("access-2", "refresh-2"),
        )
        refreshed = self._get_token(opener)
        self.assertEqual(len(opener.requests), 2)
        self.assertEqual(self.proof(opener.requests[1])["nonce"], "nonce-2")
        self.assertEqual(refreshed["access_token"], "access-2")

    def test_dpop_nonce_without_header_fails_without_retry(self):
        self.grant(SequenceOpener(_dpop_response()))
        self.expire()
        before = self.stored()
        for headers in (None, {"DPoP-Nonce": "   "}):
            opener = SequenceOpener(
                _http_error(
                    "https://example.invalid/token",
                    400,
                    {"error": "use_dpop_nonce"},
                    headers=headers,
                )
            )
            with self.assertRaises(ProviderError):
                self._get_token(opener)
            self.assertEqual(len(opener.requests), 1)
            after = self.stored()
            self.assertEqual(_stored_version(after), _stored_version(before))
            self.assertEqual(after["access_token"], before["access_token"])
            self.assertEqual(after["refresh_token"], before["refresh_token"])

    def test_dpop_nonce_retry_is_bounded_to_one(self):
        self.grant(SequenceOpener(_dpop_response()))
        self.expire()
        before = self.stored()
        opener = SequenceOpener(
            _http_error(
                "https://example.invalid/token",
                400,
                {"error": "use_dpop_nonce"},
                headers={"DPoP-Nonce": "nonce-1"},
            ),
            _http_error(
                "https://example.invalid/token",
                400,
                {"error": "use_dpop_nonce"},
                headers={"DPoP-Nonce": "nonce-2"},
            ),
        )
        with mock.patch("daythread.oauth.time.sleep", return_value=None) as sleep:
            with self.assertRaises(ProviderError):
                self._get_token(opener)
        sleep.assert_not_called()
        self.assertEqual(len(opener.requests), 2)
        self.assertNotIn("nonce", self.proof(opener.requests[0]))
        self.assertEqual(self.proof(opener.requests[1])["nonce"], "nonce-1")
        after = self.stored()
        self.assertEqual(_stored_version(after), _stored_version(before))
        self.assertEqual(after["access_token"], before["access_token"])
        self.assertEqual(after["refresh_token"], before["refresh_token"])

    def test_dpop_nonce_retry_keeps_transient_attempt_budget(self):
        self.grant(SequenceOpener(_dpop_response()))
        self.expire()
        opener = SequenceOpener(
            _http_error(
                "https://example.invalid/token",
                400,
                {"error": "use_dpop_nonce"},
                headers={"DPoP-Nonce": "nonce-1"},
            ),
            _http_error(
                "https://example.invalid/token", 503, {"error": "temporarily_unavailable"}
            ),
            _dpop_response("access-2", "refresh-2"),
        )
        with mock.patch("daythread.oauth.time.sleep", return_value=None) as sleep:
            refreshed = self._get_token(opener)
        self.assertEqual(len(opener.requests), 3)
        second = self.proof(opener.requests[1])
        third = self.proof(opener.requests[2])
        self.assertEqual(second["nonce"], "nonce-1")
        self.assertEqual(third["nonce"], "nonce-1")
        self.assertNotEqual(second["jti"], third["jti"])
        sleep.assert_called_once()
        self.assertEqual(refreshed["access_token"], "access-2")

    def test_dpop_nonce_challenge_is_ignored_for_device_binding(self):
        set_setting(self.conn, "oauth.google.token_binding", "device")
        self.grant(
            SequenceOpener(
                {
                    "access_token": "device-access",
                    "refresh_token": "device-refresh",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                }
            )
        )
        self.expire()
        before = self.stored()
        opener = SequenceOpener(
            _http_error(
                "https://example.invalid/token",
                400,
                {"error": "use_dpop_nonce"},
                headers={"DPoP-Nonce": "nonce-1"},
            )
        )
        with self.assertRaises(ProviderError):
            self._get_token(opener)
        self.assertEqual(len(opener.requests), 1)
        self.assertNotIn("dpop", _request_headers(opener.requests[0]))
        after = self.stored()
        self.assertEqual(_stored_version(after), _stored_version(before))
        self.assertEqual(after["access_token"], before["access_token"])
        self.assertEqual(after["refresh_token"], before["refresh_token"])


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class OAuthClientSecretTest(OAuthHomeCase):
    CANONICAL = "oauth.google.client_secret"
    REF_KEY = "oauth.google.client_secret_ref"

    def _vault(self):
        return crypto.SecretVault(self.conn, self.home)

    def _set_ref(self, ref):
        set_setting(self.conn, self.REF_KEY, ref)

    def _secret_audit(self, action):
        return [
            (row["target"], row["detail"])
            for row in self.conn.execute(
                "SELECT target, detail FROM audit WHERE action = ? ORDER BY seq",
                (action,),
            )
        ]

    def test_get_oauth_config_accepts_only_vault_secret_ref(self):
        # No ref (and a whitespace-only ref) is a public client.
        self.assertIsNone(
            oauth.get_oauth_config(self.conn, "google", [], self.home).client_secret
        )
        self._set_ref("   ")
        self.assertIsNone(
            oauth.get_oauth_config(self.conn, "google", [], self.home).client_secret
        )
        self._vault().set(self.CANONICAL, "vault-secret-value")
        self._set_ref("secret:" + self.CANONICAL)
        config = oauth.get_oauth_config(self.conn, "google", [], self.home)
        self.assertEqual(config.client_secret, "vault-secret-value")

    def test_env_and_plaintext_refs_are_refused_without_echo(self):
        plaintext = "plaintext-client-secret-abc123"
        with mock.patch.dict(os.environ, {"GOOGLE_CLIENT_SECRET": "env-secret-value"}):
            for ref in ("env:GOOGLE_CLIENT_SECRET", plaintext):
                self._set_ref(ref)
                with self.assertRaises(ValidationError) as caught:
                    oauth.get_oauth_config(self.conn, "google", [], self.home)
                message = str(caught.exception)
                self.assertIn("google", message)
                self.assertIn("dt connector secret set google", message)
                self.assertNotIn(ref, message)
                self.assertNotIn("env-secret-value", message)
                self.assertNotIn(plaintext, message)

    def test_missing_vault_secret_refuses_with_migration_hint(self):
        ref = "secret:" + self.CANONICAL
        self._set_ref(ref)
        with self.assertRaises(ValidationError) as caught:
            oauth.get_oauth_config(self.conn, "google", [], self.home)
        message = str(caught.exception)
        self.assertIn("google", message)
        self.assertIn("dt connector secret set google", message)
        self.assertNotIn(ref, message)
        self.assertNotIn(self.CANONICAL, message)

    def test_connector_secret_set_reads_stdin_stores_vault_and_sets_ref(self):
        value = "  vault client secret  "
        stream = io.StringIO(value + "\r\nsecond line\n")
        with mock.patch.dict(os.environ, {"GOOGLE_CLIENT_SECRET": "env-secret-value"}), \
                mock.patch("sys.stdin", stream):
            code, out, err = run_cli(
                ["--home", str(self.home), "connector", "secret", "set", "google"]
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "stored client secret for google\n")
        # Exactly one stdin line is consumed; only the trailing CR/LF is stripped.
        self.assertEqual(stream.readline(), "second line\n")
        self.assertNotIn(value.strip(), out + err)
        self.assertNotIn("env-secret-value", out + err)
        self.assertEqual(self._vault().get(self.CANONICAL), value)
        self.assertEqual(
            get_setting(self.conn, self.REF_KEY, ""), "secret:" + self.CANONICAL
        )
        rows = self._secret_audit("oauth.client_secret.stored")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "google")
        self.assertNotIn(value.strip(), rows[0][1])
        self.assertNotIn("env-secret-value", rows[0][1])

    def test_connector_secret_status_never_prints_secret_or_legacy_ref(self):
        vault = self._vault()
        vault.set(self.CANONICAL, "vault-secret-value")
        vault.set("oauth.google.other_secret", "other-secret-value")
        cases = (
            ("", "missing"),
            ("secret:" + self.CANONICAL, "vault"),
            ("secret:oauth.google.other_secret", "vault_other"),
            ("env:GOOGLE_CLIENT_SECRET", "legacy_env"),
            ("plaintext-ref-secret-value", "legacy_plaintext"),
        )
        for ref, expected_kind in cases:
            self._set_ref(ref)
            code, out, err = run_cli(
                ["--home", str(self.home), "--json", "connector", "secret", "status", "google"]
            )
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertEqual(payload["provider"], "google")
            self.assertTrue(payload["configured"])
            self.assertTrue(payload["has_secret"])
            self.assertEqual(payload["ref_kind"], expected_kind)
            code, text, err = run_cli(
                ["--home", str(self.home), "connector", "secret", "status", "google"]
            )
            self.assertEqual(code, 0, err)
            self.assertIn("ref_kind={}".format(expected_kind), text)
            combined = out + text + err
            self.assertNotIn("vault-secret-value", combined)
            self.assertNotIn("other-secret-value", combined)
            self.assertNotIn("GOOGLE_CLIENT_SECRET", combined)
            self.assertNotIn("plaintext-ref-secret-value", combined)
            if ref:
                self.assertNotIn(ref, combined)
        vault.delete(self.CANONICAL)
        self._set_ref("")
        code, out, err = run_cli(
            ["--home", str(self.home), "--json", "connector", "secret", "status", "google"]
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertFalse(payload["has_secret"])
        self.assertEqual(payload["ref_kind"], "missing")

    def test_connector_secret_clear_removes_canonical_entry_and_ref(self):
        vault = self._vault()
        vault.set("oauth.google.other_secret", "other-secret-value")
        vault.set(self.CANONICAL, "vault-secret-value")
        self._set_ref("secret:oauth.google.other_secret")
        code, out, err = run_cli(
            ["--home", str(self.home), "--json", "connector", "secret", "status", "google"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["ref_kind"], "vault_other")
        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "secret", "clear", "google"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "cleared client secret for google\n")
        self.assertNotIn("vault-secret-value", out + err)
        self.assertNotIn("other-secret-value", out + err)
        self.assertEqual(get_setting(self.conn, self.REF_KEY, ""), "")
        self.assertNotIn(self.CANONICAL, self._vault().names())
        self.assertIn("oauth.google.other_secret", self._vault().names())
        rows = self._secret_audit("oauth.client_secret.cleared")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "google")
        self.assertNotIn("vault-secret-value", rows[0][1])
        self.assertNotIn("other-secret-value", rows[0][1])
        # Second clear is idempotent and still audits the call.
        code, out, err = run_cli(
            ["--home", str(self.home), "connector", "secret", "clear", "google"]
        )
        self.assertEqual(code, 0, err)
        rows = self._secret_audit("oauth.client_secret.cleared")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0], "google")
        self.assertIn("oauth.google.other_secret", self._vault().names())
        code, out, err = run_cli(
            ["--home", str(self.home), "--json", "connector", "secret", "status", "google"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["ref_kind"], "missing")

    def test_connector_secret_rejects_unknown_provider_and_empty_stdin(self):
        for cmd in ("set", "status", "clear"):
            with mock.patch("sys.stdin", io.StringIO("some-secret\n")):
                code, out, err = run_cli(
                    ["--home", str(self.home), "connector", "secret", cmd, "unknown"]
                )
            self.assertEqual(code, 2)
            self.assertIn("unknown OAuth provider: unknown", err)
            self.assertNotIn("some-secret", out + err)
        for raw in ("", "\n", "   \n", "x" * 4097 + "\n"):
            with mock.patch("sys.stdin", io.StringIO(raw)):
                code, out, err = run_cli(
                    ["--home", str(self.home), "connector", "secret", "set", "google"]
                )
            self.assertEqual(code, 2)
            self.assertNotIn("x" * 32, out + err)
            self.assertEqual(get_setting(self.conn, self.REF_KEY, "") or "", "")
            self.assertNotIn(self.CANONICAL, self._vault().names())
            self.assertEqual(self._secret_audit("oauth.client_secret.stored"), [])
        # Exactly 4096 bytes is the accepted boundary.
        boundary = "y" * 4096
        with mock.patch("sys.stdin", io.StringIO(boundary + "\n")):
            code, out, err = run_cli(
                ["--home", str(self.home), "connector", "secret", "set", "google"]
            )
        self.assertEqual(code, 0, err)
        self.assertNotIn("y" * 32, out + err)
        self.assertEqual(self._vault().get(self.CANONICAL), boundary)


def _stored_version(token):
    return token.get("token_version", 1)


if __name__ == "__main__":
    unittest.main()

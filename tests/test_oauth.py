import base64
import hashlib
import io
import json
import logging
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from daythread import connectors, crypto, oauth
from daythread.cli import main as cli_main
from daythread.db import connect, init_db, set_setting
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


if __name__ == "__main__":
    unittest.main()

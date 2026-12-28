"""HTTP and vault integration for the authenticated HTTPS callback."""

import base64
import hashlib
import html
import os
import re
import unittest
import urllib.error
import urllib.request
from unittest import mock
from urllib.parse import parse_qs, urlparse

from daythread import controls, crypto, hosted_oauth, oauth
from daythread.db import set_setting
from daythread.server import ApiServer
from tests.test_ui_workspace import WorkspaceTest


class OriginTest(unittest.TestCase):
    def test_only_https_authorities(self):
        self.assertEqual(hosted_oauth.validate_origin("https://Web.Example:8443"), "https://web.example:8443")
        for value in ("http://host", "https://host/", "https://host?next=x", "https://host#fragment",
                      "https://a@b", "https://host:65536", "https://host:0", "https://a..b", "https://a\nb"):
            with self.assertRaises(ValueError):
                hosted_oauth.validate_origin(value)


@unittest.skipUnless(crypto.HAVE_CRYPTO, "OAuth requires the encrypted vault")
class HostedTest(WorkspaceTest):
    origin = "https://operator.example"
    action = "/ui/connectors/google.calendar"
    callback = "/ui/oauth/callback/google.calendar"

    def setUp(self):
        super().setUp()
        self.headers = {"Host": "operator.example", "X-Forwarded-Proto": "https",
                        "X-Daythread-Proxy-Key": os.urandom(32).hex()}
        set_setting(self.conn, "api.allowed_hosts", "operator.example,127.0.0.1")
        set_setting(self.conn, "oauth.google.client_id", "operator")
        self.restart(self.origin)
        fetch = mock.patch("daythread.oauth.net.fetch", return_value=b'{"access_token":"private-grant"}')
        self.exchange = fetch.start()
        self.addCleanup(fetch.stop)

    def get(self, path, headers=None):
        # Inspect the redirect itself before the browser consumes the notice.
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        try:
            response = self.opener.open(urllib.request.Request(url, headers=headers or {}), timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            return response.code, response.headers, response.read().decode()

    def restart(self, origin):
        self.server.stop()
        with mock.patch.dict(os.environ, DAYTHREAD_UI_ORIGIN=origin,
                             DAYTHREAD_UI_PROXY_KEY=self.headers["X-Daythread-Proxy-Key"]):
            self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.page = self.get("/ui/connections", self.headers)[2]
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.page).group(1)
        self.fields = {"csrf": csrf, "action": "authorize"}

    def start(self):
        status, headers, page = self.post(self.action, self.fields, self.headers)
        self.assertEqual(status, 200, page[-250:])
        self.assertIn("form-action 'self'", headers["Content-Security-Policy"])
        cookie = headers["Set-Cookie"]
        self.assertIn("Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Lax", cookie)
        link = html.unescape(re.search(r'href="(https://accounts.google.com/[^"]+)"', page).group(1))
        query = parse_qs(urlparse(link).query)
        self.assertEqual(query["redirect_uri"], [self.origin + self.callback])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.challenge = query["code_challenge"][0]
        self.state = query["state"][0]
        self.browser = dict(self.headers, Cookie=cookie.split(";")[0])
        self.url = self.callback + "?state=" + self.state + "&code=private-code"

    def test_bound_single_use_exchange_and_no_query_logging(self):
        self.start()
        with mock.patch("daythread.server.obs.get_logger") as logger:
            self.assertEqual(self.get(self.url, self.headers)[0], 400)
            self.assertEqual(self.get(self.url, dict(self.browser, Host="127.0.0.1"))[0], 400)
            self.assertEqual(self.get(self.url + "&state=x", self.browser)[0], 400)
            self.assertEqual(self.get(self.url.replace(self.state, "wrong"), self.browser)[0], 400)
            self.assertEqual(self.get(self.url.replace("google.calendar", "google.gmail"), self.browser)[0], 400)
            self.exchange.assert_not_called()
            status, headers, body = self.get(self.url, self.browser)
            self.assertEqual(status, 303)
            self.assertEqual(headers["Location"], "/ui/connections")
            self.assertIn("granted:google.calendar", headers["Set-Cookie"])
            self.assertEqual(self.get(self.url, self.browser)[0], 400)
            for secret in ("private-code", "private-grant", self.state):
                self.assertNotIn(secret, str(logger.mock_calls) + str(headers) + body)
        self.exchange.assert_called_once()
        grant = parse_qs(self.exchange.call_args.args[0].data.decode())
        self.assertEqual(grant["redirect_uri"], [self.origin + self.callback])
        digest = hashlib.sha256(grant["code_verifier"][0].encode()).digest()
        self.assertEqual(base64.urlsafe_b64encode(digest).decode().rstrip("="), self.challenge)
        self.assertEqual(oauth.TokenStore(self.conn, self.home).load("google.calendar")["access_token"], "private-grant")
        self.assertEqual(self.connector("google.calendar")["status"], "connected")

    def test_denial_expiry_settings_and_freeze(self):
        self.start()
        result = self.get(self.url + "&error=access_denied", self.browser)
        self.assertIn("denied:google.calendar", result[1]["Set-Cookie"])
        self.assertEqual(self.get(self.url, self.browser)[0], 400)
        self.start()
        with mock.patch("daythread.hosted_oauth.time", monotonic=lambda: float("inf")):
            self.assertIn("expired:", self.get(self.url, self.browser)[1]["Set-Cookie"])
        self.start()
        set_setting(self.conn, "oauth.google.client_id", "changed")
        self.assertIn("changed:google.calendar", self.get(self.url, self.browser)[1]["Set-Cookie"])
        self.start()
        controls.freeze(self.conn, "external", "maintenance")
        self.assertIn("paused:google.calendar", self.get(self.url, self.browser)[1]["Set-Cookie"])
        self.assertEqual(self.post(self.action, self.fields, self.headers)[0], 403)
        self.exchange.assert_not_called()

    def test_superseded_disconnected_or_duplicate_grant(self):
        self.start()
        old = self.url, self.browser
        self.start()
        self.assertEqual(self.get(*old)[0], 400)
        self.assertIn("denied:", self.get(self.url + "&code=other", self.browser)[1]["Set-Cookie"])
        self.start()
        self.assertEqual(self.post(self.action, dict(self.fields, action="disconnect"), self.headers)[0], 303)
        self.assertEqual(self.get(self.url, self.browser)[0], 400)
        self.exchange.assert_not_called()

    def test_reauthorization_preserves_grant_on_incomplete_response(self):
        self.start()
        self.assertIn("granted:", self.get(self.url, self.browser)[1]["Set-Cookie"])
        store = oauth.TokenStore(self.conn, self.home)
        original = store.load("google.calendar")
        for payload, message in ((b'{"access_token":""}', "failed:"),
                                 (b'{"access_token":"other","scope":"openid"}', "denied:")):
            self.start()
            self.exchange.return_value = payload
            self.assertIn(message, self.get(self.url, self.browser)[1]["Set-Cookie"])
            self.assertEqual(store.load("google.calendar"), original)

    def test_external_endpoint_overrides_never_receive_codes(self):
        set_setting(self.conn, "oauth.google.token_url", "https://example.invalid/token")
        self.assertEqual(self.post(self.action, self.fields, self.headers)[0], 400)
        self.exchange.assert_not_called()

    def test_error_does_not_echo_provider_details_or_persist(self):
        self.start()
        self.exchange.side_effect = ValueError("untrusted private response")
        status, headers, body = self.get(self.url, self.browser)
        self.assertEqual(status, 303)
        self.assertIn("failed:google.calendar", headers["Set-Cookie"])
        self.assertNotIn("untrusted private response", body + str(headers))
        self.assertNotEqual(self.connector("google.calendar")["status"], "connected")
        self.assertEqual(self.get(self.url, self.browser)[0], 400)

    def test_fail_closed_without_proxy_csrf_origin_or_ui(self):
        self.assertEqual(self.post(self.action, self.fields)[0], 401)
        self.assertEqual(self.post(self.action, dict(self.fields, csrf="bad"), self.headers)[0], 403)
        self.assertEqual(self.post(self.action, self.fields, dict(self.headers, **{"X-Forwarded-Proto": "http"}))[0], 400)
        self.start()
        set_setting(self.conn, "api.ui_enabled", "0")
        self.assertEqual(self.get(self.url, self.browser)[0], 404)
        set_setting(self.conn, "api.ui_enabled", "1")
        self.restart("")
        self.assertIn("DAYTHREAD_UI_ORIGIN", self.page)
        self.assertNotIn("Authorize in browser", self.page)
        with mock.patch("daythread.oauth.authorize") as loopback:
            self.assertEqual(self.post(self.action, self.fields, self.headers)[0], 400)
            loopback.assert_not_called()
        self.exchange.assert_not_called()

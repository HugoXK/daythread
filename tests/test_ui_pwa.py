"""#107 slice 4: installable PWA shell over the real ``ApiServer``."""

import json
import re
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import Mock

from daythread import brief, ui
from daythread.db import connect, init_db, set_setting
from daythread.server import ApiServer

TOKEN = "dt-pwa-test-token-0123456789abcdef"
PWA_ROUTES = ("/ui/manifest.webmanifest", "/ui/icon.svg", "/ui-sw.js", "/ui/offline")
STATIC_CSP = "default-src 'none'; frame-ancestors 'none'"
WORKER_CSP = "default-src 'none'; connect-src 'self'; frame-ancestors 'none'"
KEYS = ("short_name", "start_url", "scope", "display", "background_color", "theme_color",
        "icons")


class PwaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        (self.home / "api_token").write_text(TOKEN, encoding="utf-8")
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.server = ApiServer(self.home, self.db_path, port=0).start()

    def tearDown(self):
        self.server.stop()
        self.conn.close()
        self.tmp.cleanup()

    def request(self, path, method="GET"):
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=b"" if method == "POST" else None, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.headers, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read().decode("utf-8")

    def set_setting(self, key, value):
        set_setting(self.conn, key, value)
        self.conn.commit()

    def assert_static(self, headers, csp=STATIC_CSP):
        for name, value in (("Cache-Control", "no-store"),
                            ("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"),
                            ("Content-Security-Policy", csp)):
            self.assertEqual(headers.get(name), value)

    def code(self, body):
        scripts = re.findall(r'<script nonce="([^"]+)">(.*?)</script>', body, re.S)
        self.assertTrue(scripts)
        return "\n".join(text for _, text in scripts), scripts

    def test_cancelled_static_response_closes_socket_without_second_response(self):
        send = self.server.httpd.RequestHandlerClass._static
        for error in (BrokenPipeError, ConnectionResetError):
            handler = Mock()
            handler.wfile.write.side_effect = error
            send(handler, "image/svg+xml", "<svg/>", "req")
            self.assertIs(handler.close_connection, True)
            handler.send_response.assert_called_once_with(200)
        handler = Mock()
        handler.wfile.write.side_effect = OSError("unrelated")
        with self.assertRaises(OSError):
            send(handler, "image/svg+xml", "<svg/>", "req")

    def test_manifest_declares_standalone_local_start_and_icon(self):
        status, headers, body = self.request("/ui/manifest.webmanifest")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "application/manifest+json; charset=utf-8")
        self.assert_static(headers)
        document = json.loads(body)
        self.assertTrue(document["name"])
        self.assertTrue(document["description"])
        self.assertEqual(
            {key: document[key] for key in KEYS},
            {"short_name": "Daythread", "start_url": "/ui", "scope": "/ui",
             "display": "standalone", "background_color": "#f4ede1", "theme_color": "#f4ede1",
             "icons": [{"src": "/ui/icon.svg", "sizes": "any",
                        "type": "image/svg+xml", "purpose": "any"}]})
        self.assertNotIn("http://", body)
        self.assertNotIn("https://", body)

    def test_icon_is_self_contained_local_svg(self):
        status, headers, body = self.request("/ui/icon.svg")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "image/svg+xml; charset=utf-8")
        self.assert_static(headers)
        self.assertIn("<svg", body)
        for forbidden in ("href=", "<script", "<img", "<text", "<foreignObject", "url("):
            self.assertNotIn(forbidden, body)
        self.assertEqual(re.findall(r"https?://[^\s\"'<>]+", body),
                         ["http://www.w3.org/2000/svg"])
        self.assertRegex(body, r'fill="#[0-9a-fA-F]{6}"')

    def test_service_worker_is_network_first_and_caches_only_the_offline_shell(self):
        status, headers, body = self.request("/ui-sw.js")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "application/javascript; charset=utf-8")
        self.assert_static(headers, WORKER_CSP)
        self.assertEqual(body, ui._UI_SW_JS)
        for required in ("daythread-ui-v1", "/ui/offline", "fetch(request)", "caches.match",
                         "caches.open", "clients.claim()",
                         "cache.addAll(['/ui/offline'])", "event.respondWith"):
            self.assertIn(required, body)
        for handler in ("install", "activate", "fetch"):
            self.assertIn("addEventListener('{}'".format(handler), body)
        for forbidden in (".put(", "/v1/", "localStorage", "Authorization", "Bearer",
                          "skipWaiting", "cache.put"):
            self.assertNotIn(forbidden, body)
        for handler in ("push", "sync", "notificationclick"):
            self.assertNotIn("addEventListener('{}'".format(handler), body)

    def test_worker_csp_is_scoped_to_the_service_worker(self):
        status, headers, _ = self.request("/ui-sw.js")
        self.assertEqual(status, 200)
        csp = headers.get("Content-Security-Policy", "")
        self.assertEqual(csp, WORKER_CSP)
        for relaxed in ("http:", "https:", "connect-src *", "'unsafe-inline'",
                        "script-src 'self'"):
            self.assertNotIn(relaxed, csp)
        for path in ("/ui/manifest.webmanifest", "/ui/icon.svg"):
            status, other_headers, _ = self.request(path)
            self.assertEqual(status, 200, path)
            self.assertEqual(other_headers.get("Content-Security-Policy"), STATIC_CSP, path)

    def test_csp_adds_manifest_and_worker_src_without_relaxing_script_src(self):
        for path in ("/ui", "/ui/system"):
            status, headers, _ = self.request(path)
            self.assertEqual(status, 200, path)
            csp = headers.get("Content-Security-Policy", "")
            for directive in ("default-src 'none'", "manifest-src 'self'", "worker-src 'self'"):
                self.assertIn(directive, csp)
            script_src = re.search(r"script-src ([^;]+)", csp).group(1)
            self.assertIn("'nonce-", script_src)
            for relaxed in ("'self'", "'unsafe-inline'", "'unsafe-eval'"):
                self.assertNotIn(relaxed, script_src, path)

    def test_shell_links_manifest_hides_install_control_and_registers_scope(self):
        status, headers, body = self.request("/ui")
        self.assertEqual(status, 200)
        for needle in ('<link rel="manifest" href="/ui/manifest.webmanifest">',
                       '<link rel="icon" type="image/svg+xml" href="/ui/icon.svg">',
                       '<meta name="theme-color" content="#f4ede1" media="(prefers-color-scheme: light)">',
                       '<meta name="theme-color" content="#14100b" media="(prefers-color-scheme: dark)">',
                       '<button type="button" class="head-link" data-pwa-install hidden>Install app</button>', '[hidden]{display:none!important}'):
            self.assertIn(needle, body)
        self.assertNotRegex(body, r"\son[a-z]+\s*=")
        self.assertNotIn(" style=", body)
        nonce = re.search(r"'nonce-([A-Za-z0-9_-]+)'",
                          headers.get("Content-Security-Policy", "")).group(1)
        code, scripts = self.code(body)
        for script_nonce, _ in scripts:
            self.assertEqual(script_nonce, nonce)
        for needle in ("navigator.serviceWorker.register('/ui-sw.js', {scope: '/ui'})",
                       "beforeinstallprompt", "preventDefault()", "appinstalled", "window.isSecureContext"):
            self.assertIn(needle, code)

    def test_offline_page_is_static_with_stale_banner_and_no_secret(self):
        status, headers, body = self.request("/ui/offline")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "text/html; charset=utf-8")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        banner = re.search(r"<div[^>]*data-offline-banner[^>]*>", body)
        self.assertIsNotNone(banner, "no offline stale banner")
        self.assertIn('role="status"', banner.group(0))
        self.assertIn("stale", body[banner.start():])
        for needle in ("data-offline-brief", '<button type="button" data-offline-retry>Try again</button>'):
            self.assertIn(needle, body)
        code, _ = self.code(body)
        for needle in ("daythread-last-brief", "localStorage", "textContent", "createElement"):
            self.assertIn(needle, code)
        self.assertNotIn("innerHTML", code)
        for forbidden in ("<form", 'name="csrf"', "fetch(", "XMLHttpRequest", "Bearer"):
            self.assertNotIn(forbidden, body)
        self.assertNotIn(self.server.token, body)

    def test_static_routes_never_echo_embedded_token(self):
        self.set_setting("api.ui_embed_token", "1")
        status, _, today = self.request("/ui")
        self.assertEqual(status, 200)
        self.assertEqual(today.count(self.server.token), 1)
        for path in PWA_ROUTES:
            status, _, body = self.request(path)
            self.assertEqual(status, 200, path)
            self.assertNotIn(self.server.token, body, path)

    def test_today_payload_and_scripts_carry_last_brief_snapshot(self):
        status, _, body = self.request("/ui")
        self.assertEqual(status, 200)
        payload = json.loads(re.search(
            r'<script type="application/json" id="dt-data" nonce="[^"]+">(.*?)</script>',
            body, re.S).group(1))
        offline = payload["offline"]
        self.assertEqual(set(offline), {"date", "items"})
        self.assertTrue(offline["date"])
        self.assertEqual(offline["items"], ui._brief_items(brief.morning_brief(self.conn)))
        for item in offline["items"]:
            self.assertEqual(set(item), {"kind", "when", "title"})
        code, _ = self.code(body)
        index = code.index("daythread-last-brief")
        self.assertIn("localStorage.setItem", code[max(0, index - 300):index + 100])
        self.assertIn("savedAt", code[index:index + 400])
        self.assertIn("try {", code[max(0, index - 400):index])
        self.assertIn("} catch", code[index:index + 400])

    def test_pwa_routes_respect_ui_gate_and_reject_non_get(self):
        names = [row[0] for row in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]

        def rows():
            return {name: self.conn.execute(
                'SELECT COUNT(*) FROM "{}"'.format(name)).fetchone()[0] for name in names}

        for path in PWA_ROUTES:
            self.assertEqual(self.request(path)[0], 200, path)
        before = rows()
        for path in PWA_ROUTES:
            status, _, _ = self.request(path, "POST")
            self.assertFalse(200 <= status < 300, (path, status))
        self.assertEqual(rows(), before)
        self.set_setting("api.ui_enabled", "0")
        for path in PWA_ROUTES:
            self.assertEqual(self.request(path)[0], 404, path)
        self.assertEqual(self.request("/ui")[0], 404)

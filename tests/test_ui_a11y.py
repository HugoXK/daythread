"""A03-1 (#378): the operator shell's accessibility properties, asserted.

Every claim in ``docs/A11Y.md`` points at a test here; the pages are read from
a real ``ApiServer`` over HTTP, so the assertions run on the served HTML/CSS.
"""

import re
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from pathlib import Path

from daythread import controls, runtime, ui
from daythread.db import connect, init_db
from daythread.server import ApiServer

PAGES = (
    "/ui",
    "/ui/ask",
    "/ui/calendar",
    "/ui/inbox",
    "/ui/tasks",
    "/ui/runs",
    "/ui/approvals",
    "/ui/proactivity",
    "/ui/commitments",
    "/ui/conflicts",
    "/ui/facts",
    "/ui/connections",
    "/ui/trust",
    "/ui/system",
)

# (foreground, background, minimum ratio) read back from :root, so a colour
# change is re-measured instead of trusted.  Body text 4.5:1, borders 3:1.
PAIRS = [
    ("text", "bg", 4.5), ("text", "panel", 4.5), ("text", "rail-bg", 4.5),
    ("muted", "panel", 4.5), ("muted", "bg", 4.5), ("muted", "rail-bg", 4.5),
    ("accent", "panel", 4.5), ("accent", "bg", 4.5),
    ("ok", "panel", 4.5), ("ok", "panel-2", 4.5), ("bad", "panel", 4.5),
    ("warn", "panel", 4.5), ("warn", "panel-2", 4.5),
    ("faint", "bg", 4.5), ("faint", "panel", 4.5), ("faint", "rail-bg", 4.5),
    ("line", "panel", 3.0), ("line", "bg", 3.0),
]


def _linear(channel):
    return channel / 12.92 if channel <= 0.03928 else ((channel + 0.055) / 1.055) ** 2.4


def luminance(colour):
    red, green, blue = (int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5))
    return 0.2126 * _linear(red) + 0.7152 * _linear(green) + 0.0722 * _linear(blue)


def contrast(foreground, background):
    high, low = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def palette(css, theme="light"):
    """Read one served palette; dark is a token block, not a second sheet."""
    if theme == "light":
        match = re.search(r":root\{([^}]*--bg:[^}]*)\}", css)
    else:
        match = re.search(r"html\[data-theme=dark\]\{([^}]*--bg:[^}]*)\}", css)
    assert match is not None, "the served stylesheet has no {} palette".format(theme)
    return dict(re.findall(r"--([a-z0-9-]+):(#[0-9a-fA-F]{6})", match.group(1)))


class A11yTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.server = ApiServer(self.home, self.db_path, port=0).start()

    def tearDown(self):
        self.server.stop()
        self.conn.close()
        self.tmp.cleanup()

    def get(self, path, headers=None):
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path), headers=headers or {}
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.headers, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read().decode("utf-8")

    def css(self):
        _, _, body = self.get("/ui")
        return re.search(r'<style nonce="[^"]*">(.*?)</style>', body, re.S).group(1)

    def test_landmarks_and_skip_link(self):
        for path in (*PAGES, "/ui/ask/setup"):
            status, _, body = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertEqual(body.count('<header class="top">'), 1, path)
            self.assertEqual(body.count("<nav>"), 1, path)
            self.assertEqual(body.count('<main id="main">'), 1, path)
            self.assertIn('<body>\n<a class="skip" href="#main">Skip to content</a>\n<header', body, path)
        css = self.css()
        self.assertIn(".skip{position:absolute;left:-9999px}", css)
        self.assertIn(".skip:focus{left:8px;top:8px;background:var(--panel);padding:8px}", css)

    def test_focus_visible_ring_and_contrast(self):
        css = self.css()
        self.assertNotIn("li.row:focus,", css, ":focus must not be the ring key")
        self.assertRegex(css, r"a:focus-visible[^{]*button:focus-visible[^{]*\{outline:2px solid var\(--accent\)")
        for theme in ("light", "dark"):
            colours = palette(css, theme)
            self.assertGreaterEqual(contrast(colours["accent"], colours["panel"]), 3.0)
            for foreground, background, minimum in PAIRS:
                ratio = contrast(colours[foreground], colours[background])
                self.assertGreaterEqual(
                    round(ratio, 2), minimum,
                    "{}: --{} on --{} is {:.2f}:1".format(theme, foreground, background, ratio),
                )

    def test_no_inline_style_attributes(self):
        # The CSP allows only nonce-bearing <style> blocks, so an inline
        # ``style`` attribute is silently dropped by the browser. Meters use
        # <progress> instead; this keeps the rule from regressing.
        for path in (*PAGES, "/ui/ask/setup"):
            status, _, body = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertNotIn(' style="', body, path)

    def test_reduced_motion_block(self):
        match = re.search(r"@media \(prefers-reduced-motion: reduce\)\{(.*?)\}", self.css(), re.S)
        self.assertIsNotNone(match, "no prefers-reduced-motion block in the served CSS")
        self.assertIn("transition:none", match.group(1))

    def test_live_regions(self):
        controls.freeze(self.conn, scope="external", reason="test freeze")
        self.conn.commit()
        _, _, body = self.get("/ui")
        self.assertIn('data-controls role="status" aria-live="polite" aria-atomic="true"', body)
        _, _, body = self.get("/ui/conflicts")
        self.assertIn('data-conflict-count>0 conflicts in view.<', body)
        from daythread import ui
        error = ui.error_page({"title": "Denied", "code": "x", "trace_id": "t1"})
        self.assertIn('role="alert"', error)
        self.assertNotIn('aria-live="polite"', error)

    def test_decision_banner_takes_focus(self):
        run = runtime.propose(
            self.conn, self.home, "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"}, intent="send deck",
        )
        self.conn.commit()
        _, _, page = self.get("/ui/approvals")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        request = urllib.request.Request(
            "http://127.0.0.1:{}/ui/approvals/{}".format(self.server.port, run["id"]),
            data=urllib.parse.urlencode({"csrf": csrf, "decision": "approve"}).encode("utf-8"),
            method="POST",
        )
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=5) as response:
                status, location, cookie = response.status, response.headers["Location"], response.headers["Set-Cookie"]
        except urllib.error.HTTPError as exc:  # the 303 itself, unfollowed
            status, location, cookie = exc.code, exc.headers["Location"], exc.headers["Set-Cookie"]
        self.assertEqual(status, 303)
        self.assertEqual(location, "/ui/approvals")  # test_ui_v2 pins this too
        jar = SimpleCookie()
        jar.load(cookie)
        flash = jar["dt_ui_decision"].value
        self.assertTrue(flash.startswith("approve:"), flash)
        _, _, body = self.get("/ui/approvals", {"Cookie": "dt_ui_decision={}".format(flash)})
        self.assertIn('role="status" aria-live="polite"', body)
        self.assertIn('tabindex="-1" autofocus data-decision="approve"', body)
        self.assertIn("Approved run <code>{}</code>".format(run["id"]), body)

    def test_icons_are_inline_and_self_contained(self):
        _, _, body = self.get("/ui")
        links = re.findall(r'<a href="(/ui[^"]*)"[^>]*>(.*?)</a>', body, re.S)
        self.assertTrue(links, "no navigation links found")
        for href, inner in links:
            if "nav-icon" in inner:
                self.assertIn("aria-hidden=\"true\"", inner, href)
        self.assertCountEqual([href for href, inner in links if "nav-icon" in inner], PAGES)
        # Every rail entry draws its own icon; nothing is fetched from a CDN.
        self.assertEqual(
            len(re.findall(r'class="icon nav-icon"', body)), len(PAGES),
            "expected one inline icon per navigation entry",
        )
        self.assertNotIn("<img", body)
        self.assertNotRegex(body, r'(?:src|href)="https?://')

    def test_connector_marks_use_local_geometry(self):
        status, _, body = self.get("/ui/connections")
        self.assertEqual(status, 200)
        for provider in (
            "google", "gmail", "microsoft", "feishu", "lark", "github", "mock",
            "weather", "files", "ics", "maildir", "git", "rss",
        ):
            self.assertIn(
                'class="provider-mark provider-{}"'.format(provider), body,
                "missing {} mark".format(provider),
            )
        # Every registered connector now maps to its own provider, so the
        # generic local fallback is exercised through the helper rather than
        # by a card on this page.
        self.assertIn("provider-local", ui._connector_mark("local.unknown"))
        marks = re.findall(r'<span class="provider-mark[^"]*"[^>]*>.*?</span>', body, re.S)
        self.assertTrue(marks)
        for mark in marks:
            self.assertIn(
                '<svg viewBox="0 0 32 32" aria-hidden="true" focusable="false">',
                mark,
            )
        self.assertNotIn("<img", body)
        self.assertNotIn(" style=", body)
        self.assertNotRegex(body, r'(?:src|href)="https?://')
        self.assertIn("data-copy=", body)

    def test_axe_never_becomes_a_dependency(self):
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
        self.assertNotIn("axe-core", pyproject)
        import shutil
        if not shutil.which("axe"):
            self.skipTest("skipped: axe-core not installed")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


if __name__ == "__main__":
    unittest.main()

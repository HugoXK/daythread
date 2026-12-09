"""#15 Option A: embedding the API token in /ui is an explicit, default-off opt-in."""

import io
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.server import ApiServer

# A fixed token keeps the served-bytes assertions about a value this test owns,
# not about whatever ``ensure_token`` happened to generate in the home.
TOKEN = "dt-ui-optin-test-token-0123456789abcdef"


class UiTokenOptInTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        (self.home / "api_token").write_text(TOKEN, encoding="utf-8")
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.server = self._start()

    def _start(self, **kwargs):
        return ApiServer(self.home, self.db_path, port=0, **kwargs).start()

    def _restart(self, **kwargs):
        self.server.stop()
        self.server = self._start(**kwargs)

    def tearDown(self):
        self.server.stop()
        self.conn.close()
        self.tmp.cleanup()

    def get(self, path, headers=None, auth=False):
        request_headers = dict(headers or {})
        if auth:
            request_headers["Authorization"] = "Bearer {}".format(TOKEN)
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            method="GET",
            headers=request_headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return (
                    response.status,
                    dict(response.headers),
                    response.read().decode("utf-8"),
                )
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def send_json(self, path, payload, auth=True):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = "Bearer {}".format(TOKEN)
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}

    def set_embed(self, value):
        set_setting(self.conn, "api.ui_embed_token", value)
        self.conn.commit()

    def test_default_ui_and_approvals_served_bytes_contain_no_token(self):
        status, headers, today = self.get("/ui")
        self.assertEqual(status, 200)
        self.assertEqual(self.server.token, TOKEN)
        self.assertNotIn(TOKEN, today)
        self.assertNotIn("Set-Cookie", headers)
        status, headers, approvals = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertNotIn(TOKEN, approvals)
        self.assertNotIn("Set-Cookie", headers)

    def test_default_page_explains_the_operator_opt_in(self):
        _, _, body = self.get("/ui")
        self.assertIn("api.ui_embed_token=0", body)
        self.assertIn("dt ui --embed-token", body)
        self.assertIn("data-embed-token-off", body)
        self.assertNotIn("data-embed-token-warning", body)
        self.assertNotIn("DAYTHREAD_TOKEN", body)

    def test_opt_in_serves_the_token_and_the_warning(self):
        self.set_embed("1")
        status, _, body = self.get("/ui")
        self.assertEqual(status, 200)
        self.assertIn(TOKEN, body)
        self.assertIn("DAYTHREAD_TOKEN", body)
        self.assertIn("data-embed-token-warning", body)
        self.assertIn("browser history", body)
        self.assertNotIn("data-embed-token-off", body)
        # The token rides the page's existing inline script, not a new tag.
        # Since the theme system landed there is a third tag: the pre-paint
        # theme bootstrap (`_THEME_JS`), which must never carry the token.
        self.assertEqual(body.count("<script"), 3)
        before_data, _, _ = body.partition('<script type="application/json"')
        self.assertNotIn(TOKEN, before_data)
        status, _, approvals = self.get("/ui/approvals")
        self.assertEqual(status, 200)
        self.assertIn(TOKEN, approvals)
        self.assertIn("data-embed-token-warning", approvals)

    def test_unknown_or_empty_setting_fails_closed(self):
        for value in ("maybe", "", "0", "no", "off"):
            with self.subTest(value=value):
                self.set_embed(value)
                _, _, body = self.get("/ui")
                self.assertNotIn(TOKEN, body)
                self.assertIn("data-embed-token-off", body)

    def test_cli_override_wins_over_the_setting_in_both_directions(self):
        self.set_embed("0")
        self._restart(ui_embed_token=True)
        _, _, body = self.get("/ui")
        self.assertIn(TOKEN, body)
        self.assertIn("data-embed-token-warning", body)

        self.set_embed("1")
        self._restart(ui_embed_token=False)
        _, _, body = self.get("/ui")
        self.assertNotIn(TOKEN, body)
        self.assertIn("data-embed-token-off", body)

    def test_bearer_flow_still_works_when_embedding_is_explicitly_off(self):
        self.set_embed("0")
        status, _ = self.send_json(
            "/v1/facts",
            {
                "subject_type": "self",
                "subject_id": "self",
                "predicate": "ui_embed_test",
                "value": "works",
            },
        )
        self.assertEqual(status, 201)
        status, payload = self.send_json(
            "/v1/facts",
            {
                "subject_type": "self",
                "subject_id": "self",
                "predicate": "ui_embed_test",
                "value": "works",
            },
            auth=False,
        )
        self.assertEqual(status, 401)

        status, _, today = self.get("/v1/today", auth=True)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(today)["date"])
        status, _, unauthenticated = self.get("/v1/today")
        self.assertEqual(status, 401)
        self.assertIn("unauthorized", unauthenticated)

    def test_script_context_without_a_bearer_token_cannot_read_an_endpoint(self):
        self.set_embed("1")
        origin = "http://127.0.0.1:{}".format(self.server.port)
        status, headers, body = self.get(
            "/v1/facts",
            headers={
                "Origin": origin,
                "Cookie": "daythread_session=forged",
                "Sec-Fetch-Mode": "cors",
            },
        )
        self.assertEqual(status, 401)
        self.assertIn("unauthorized", body)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

        status, _, _ = self.get(
            "/v1/today",
            headers={"Origin": "https://evil.example", "Sec-Fetch-Mode": "cors"},
        )
        self.assertEqual(status, 401)


class UiCommandTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def run_ui(self, *extra):
        started = []

        class FakeServer:
            scheme = "http"
            port = 4321

            def __init__(self, *args, **kwargs):
                self.kwargs = kwargs
                started.append(self)

            def serve_forever(self):
                raise KeyboardInterrupt

            def stop(self):
                pass

        out = io.StringIO()
        with mock.patch("daythread.cli.ApiServer", FakeServer):
            with redirect_stdout(out):
                code = main(["--home", self.home, "ui", "--no-browser", *extra])
        return code, out.getvalue(), started[0]

    def test_embed_flag_is_an_explicit_per_process_opt_in(self):
        code, out, server = self.run_ui()
        self.assertEqual(code, 0)
        self.assertIsNone(server.kwargs["ui_embed_token"])
        self.assertIn("token embedding: off", out)
        self.assertIn("dt ui --embed-token", out)

        code, out, server = self.run_ui("--embed-token")
        self.assertEqual(code, 0)
        self.assertIs(server.kwargs["ui_embed_token"], True)
        self.assertIn("warning: --embed-token", out)
        self.assertIn("browser history", out)


if __name__ == "__main__":
    unittest.main()

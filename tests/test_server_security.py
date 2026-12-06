import json
import logging
import os
import shlex
import stat
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from daythread import obs
from daythread.db import connect, init_db
from daythread.server import ApiServer, TokenPermissionError, ensure_token


class TokenPermissionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_serve_corrects_existing_token_and_home_modes(self):
        os.chmod(self.home, 0o755)
        token_path = self.home / "api_token"
        token_path.write_text("pre-existing-token", encoding="utf-8")
        os.chmod(token_path, 0o644)
        server = ApiServer(self.home, self.db_path, port=0).start()
        try:
            self.assertEqual(server.token, "pre-existing-token")
            self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.home.stat().st_mode), 0o700)
        finally:
            server.stop()

    def test_serve_fails_closed_when_token_chmod_fails(self):
        token_path = self.home / "api_token"
        token_path.write_text("pre-existing-token", encoding="utf-8")
        real_chmod = os.chmod

        def fake_chmod(path, mode):
            if Path(path) == token_path:
                raise PermissionError("operation not permitted")
            return real_chmod(path, mode)

        with mock.patch("daythread.server.os.chmod", side_effect=fake_chmod):
            with self.assertRaises(TokenPermissionError) as caught:
                ApiServer(self.home, self.db_path, port=0)
        message = str(caught.exception)
        self.assertIn(str(token_path), message)
        self.assertIn("chmod 600 {}".format(token_path), message)

    def test_serve_fails_closed_when_home_chmod_fails(self):
        real_chmod = os.chmod

        def fake_chmod(path, mode):
            if Path(path) == self.home:
                raise PermissionError("operation not permitted")
            return real_chmod(path, mode)

        with mock.patch("daythread.server.os.chmod", side_effect=fake_chmod):
            with self.assertRaises(TokenPermissionError) as caught:
                ApiServer(self.home, self.db_path, port=0)
        message = str(caught.exception)
        self.assertIn(str(self.home), message)
        self.assertIn("chmod 700 {}".format(self.home), message)

    def test_rotate_token_sets_private_mode_before_write(self):
        token_path = self.home / "api_token"
        token_path.write_text("old-token", encoding="utf-8")
        os.chmod(token_path, 0o644)
        observed = []
        real_fchmod = os.fchmod

        def fake_fchmod(fd, mode):
            real_fchmod(fd, mode)
            observed.append(stat.S_IMODE(os.fstat(fd).st_mode))

        with mock.patch("daythread.server.os.fchmod", side_effect=fake_fchmod):
            token = ensure_token(self.home, rotate=True)
        self.assertNotEqual(token, "old-token")
        self.assertEqual(observed, [0o600])
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)

    def test_token_symlink_is_refused(self):
        target = Path(self.tmp.name) / "outside-token"
        target.write_text("do-not-read", encoding="utf-8")
        token_path = self.home / "api_token"
        token_path.symlink_to(target)
        with self.assertRaises(TokenPermissionError) as caught:
            ensure_token(self.home)
        message = str(caught.exception)
        self.assertIn("symlink", message.lower())
        self.assertIn(str(token_path), message)
        self.assertEqual(target.read_text(encoding="utf-8"), "do-not-read")

    def test_fail_closed_quotes_home_path_with_spaces(self):
        home = Path(self.tmp.name) / "home with space"
        home.mkdir()
        real_chmod = os.chmod

        def fake_chmod(path, mode):
            if Path(path) == home:
                raise PermissionError("operation not permitted")
            return real_chmod(path, mode)

        with mock.patch("daythread.server.os.chmod", side_effect=fake_chmod):
            with self.assertRaises(TokenPermissionError) as caught:
                ensure_token(home)
        message = str(caught.exception)
        command = "chmod 700 {}".format(shlex.quote(str(home)))
        self.assertIn(command, message)
        self.assertEqual(shlex.split(command), ["chmod", "700", str(home)])

    def test_fail_closed_quotes_token_path_with_spaces(self):
        home = Path(self.tmp.name) / "home with space"
        home.mkdir()
        token_path = home / "api_token"
        token_path.write_text("pre-existing-token", encoding="utf-8")
        real_chmod = os.chmod

        def fake_chmod(path, mode):
            if Path(path) == token_path:
                raise PermissionError("operation not permitted")
            return real_chmod(path, mode)

        with mock.patch("daythread.server.os.chmod", side_effect=fake_chmod):
            with self.assertRaises(TokenPermissionError) as caught:
                ensure_token(home)
        message = str(caught.exception)
        command = "chmod 600 {}".format(shlex.quote(str(token_path)))
        self.assertIn(command, message)
        self.assertEqual(shlex.split(command), ["chmod", "600", str(token_path)])


    def test_rotation_failure_preserves_the_old_token(self):
        token_path = self.home / "api_token"
        token_path.write_text("old-token", encoding="utf-8")
        os.chmod(token_path, 0o600)

        def failing_fchmod(fd, mode):
            raise OSError("operation not permitted")

        with mock.patch("daythread.server.os.fchmod", side_effect=failing_fchmod):
            with self.assertRaises(TokenPermissionError):
                ensure_token(self.home, rotate=True)
        self.assertEqual(token_path.read_text(encoding="utf-8"), "old-token")
        self.assertTrue(token_path.exists())
        leftovers = [
            item.name for item in self.home.iterdir() if item.name.startswith(".api_token.")
        ]
        self.assertEqual(leftovers, [])

    def test_symlinked_home_is_refused(self):
        real = Path(self.tmp.name) / "real-home"
        real.mkdir()
        link = Path(self.tmp.name) / "linked-home"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(TokenPermissionError) as caught:
            ensure_token(link)
        message = str(caught.exception)
        self.assertIn("symlink", message.lower())
        self.assertEqual([item.name for item in real.iterdir()], [])

    def test_token_failure_uses_a_specific_exception(self):
        target = Path(self.tmp.name) / "outside-token"
        target.write_text("do-not-read", encoding="utf-8")
        (self.home / "api_token").symlink_to(target)
        with self.assertRaises(TokenPermissionError):
            ensure_token(self.home)


class ServerHeaderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def _get(self, path):
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        request = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.headers, response.read()

    def _assert_security_headers(self, headers):
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn(
            "frame-ancestors 'none'", headers.get("Content-Security-Policy", "")
        )
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")

    def test_ui_security_headers(self):
        status, headers, body = self._get("/ui")
        self.assertEqual(status, 200)
        self.assertIn(b"Daythread", body)
        self._assert_security_headers(headers)

    def test_api_security_headers(self):
        status, headers, _ = self._get("/v1/health")
        self.assertEqual(status, 200)
        self._assert_security_headers(headers)

    def test_access_log_records_headers_without_token(self):
        log_path = self.home / "access.log"
        logger = obs.get_logger()
        handler = logging.FileHandler(str(log_path), encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        previous_level = logger.level
        logger.setLevel(logging.DEBUG)
        try:
            status, _, _ = self._get("/ui")
            self.assertEqual(status, 200)
            handler.flush()
        finally:
            logger.removeHandler(handler)
            logger.setLevel(previous_level)
            handler.close()

        logged = log_path.read_text(encoding="utf-8")
        self.assertIn("X-Frame-Options", logged)
        self.assertIn("DENY", logged)
        self.assertIn("frame-ancestors 'none'", logged)
        self.assertIn("nosniff", logged)
        self.assertIn("no-referrer", logged)
        self.assertNotIn(self.token, logged)


class RunPreviewRedactionTest(unittest.TestCase):
    SECRET = "AKIAIOSFODNN7EXAMPLE"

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

    def request(self, method, path, payload=None):
        data = None
        headers = {"Authorization": "Bearer {}".format(self.server.token)}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=headers,
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())

    def pending_secret(self):
        status, run = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "nobody@unknown.example",
                            "subject": "Deck",
                            "body": "token {}".format(self.SECRET),
                        },
                    }
                ]
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(run["state"], "pending_approval")
        return run

    def test_run_api_redacts_preview_but_stored_and_executed_payload_stay_raw(self):
        run = self.pending_secret()
        self.assertNotIn(self.SECRET, json.dumps(run))
        self.assertIn("[REDACTED:aws_access_key]", json.dumps(run["plan"]))
        self.assertIn("aws_access_key", [item["kind"] for item in run["findings"]])

        status, body = self.request("GET", "/v1/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(self.SECRET, json.dumps(body))
        self.assertIn("[REDACTED:aws_access_key]", json.dumps(body["plan"]))
        self.assertIn("aws_access_key", [item["kind"] for item in body["findings"]])

        status, listed = self.request("GET", "/v1/runs")
        self.assertEqual(status, 200)
        self.assertNotIn(self.SECRET, json.dumps(listed))

        row = self.conn.execute(
            "SELECT plan FROM runs WHERE id = ?", (run["id"],)
        ).fetchone()
        self.assertIn(self.SECRET, row["plan"])

        status, approved = self.request(
            "POST", "/v1/runs/{}/approve".format(run["id"])
        )
        self.assertEqual(status, 200)
        self.assertEqual(approved["state"], "completed")
        self.assertNotIn(self.SECRET, json.dumps(approved))
        sent = (self.home / "outbox" / "sent.jsonl").read_text(encoding="utf-8")
        self.assertIn(self.SECRET, sent)

    def test_clean_run_api_preview_is_not_redacted(self):
        status, run = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {"id": "s1", "tool": "note.write",
                     "args": {"path": "note.md", "content": "hello"}}
                ]
            },
        )
        self.assertEqual(status, 201)
        self.assertNotIn("redacted", run)
        self.assertNotIn("findings", run)
        self.assertEqual(
            run["plan"]["steps"][0]["args"],
            {"path": "note.md", "content": "hello"},
        )

    def test_redactor_failure_fails_closed_on_the_run_api(self):
        run = self.pending_secret()
        with mock.patch(
            "daythread.runtime.dlp.scan", side_effect=RuntimeError("boom")
        ):
            status, body = self.request("GET", "/v1/runs/{}".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(self.SECRET, json.dumps(body))
        # A scan fault makes every key unjudgeable, so the key and its value
        # are both masked and the entry count is kept (#375 B3).
        args = body["plan"]["steps"][0]["args"]
        self.assertEqual(len(args), 3)
        self.assertEqual(set(args.values()), {"[REDACTED]"})
        self.assertEqual(
            sorted(args), ["[REDACTED]", "[REDACTED]#2", "[REDACTED]#3"]
        )
        self.assertEqual(
            body["dlp"]["error"],
            "preview redaction failed; a field was hidden",
        )


if __name__ == "__main__":
    unittest.main()

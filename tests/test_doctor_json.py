"""dt doctor --json: machine report, new probes, and redaction (#123)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread.cli import main
from daythread.db import connect, init_db, utc_now


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class DoctorJsonTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def doctor(self):
        code, out, err = run_cli(["--home", str(self.home), "doctor", "--json"])
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def test_report_has_the_documented_shape(self):
        report = self.doctor()
        self.assertEqual(report["format"], "daythread.doctor.v1")
        self.assertEqual(report["schema"]["version"], report["schema"]["latest"])
        self.assertEqual(report["schema"]["drift"], 0)
        self.assertEqual(report["integrity"], "ok")
        self.assertTrue(report["writable"])
        self.assertEqual(report["counts"]["facts"], 0)
        self.assertIn(report["keychain"], {
            "macos-security", "linux-secret-tool", "unavailable",
        })
        self.assertIsNone(report["scheduler_last_tick"])
        self.assertIsNotNone(report["disk"])
        self.assertGreater(report["disk"]["free_mb"], 0)
        self.assertGreater(report["disk"]["total_mb"], 0)
        self.assertIn("sandbox", report)
        self.assertIn("webhooks", report)
        self.assertIn("net", report)

    def test_report_carries_no_paths_or_token(self):
        (self.home / "api_token").write_text("doctor-secret-token", encoding="utf-8")
        code, out, err = run_cli(["--home", str(self.home), "doctor", "--json"])
        self.assertEqual(code, 0, err)
        self.assertNotIn(str(self.home), out)
        self.assertNotIn("doctor-secret-token", out)
        self.assertTrue(json.loads(out)["api_token"])
        self.assertNotIn("home", json.loads(out).get("db", {}))

    def test_scheduler_last_tick_is_reported(self):
        conn = connect(self.home / "daythread.db")
        try:
            init_db(conn)
            conn.execute(
                "INSERT INTO scheduler_runs(id, job, scheduled_for, started_at,"
                " finished_at, status) VALUES(?, ?, ?, ?, ?, ?)",
                ("r1", "morning", "2026-12-07:morning", utc_now(), utc_now(), "ok"),
            )
            conn.commit()
        finally:
            conn.close()
        tick = self.doctor()["scheduler_last_tick"]
        self.assertEqual(tick["job"], "morning")
        self.assertEqual(tick["status"], "ok")

    def test_unsupported_disk_is_null_not_zero(self):
        with mock.patch(
            "daythread.cli.shutil.disk_usage", side_effect=OSError("unsupported")
        ):
            self.assertIsNone(self.doctor()["disk"])

    def test_human_output_keeps_the_existing_lines_and_adds_the_probes(self):
        code, out, err = run_cli(["--home", str(self.home), "doctor"])
        self.assertEqual(code, 0, err)
        for needle in ("integrity:", "counts:", "keychain:", "scheduler:", "disk_free:"):
            self.assertIn(needle, out)


if __name__ == "__main__":
    unittest.main()

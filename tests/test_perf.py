"""Performance profile and query-plan gate tests (#126)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import perf
from daythread.cli import main
from daythread.db import connect, init_db


class QueryPlanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_every_hot_statement_uses_its_required_index(self):
        report = perf.query_plan_report(self.conn)
        self.assertEqual([item["name"] for item in report], [
            "facts.active", "messages.recent", "runs.paused",
            "connector_items.kind", "commitments.open",
        ])
        for item in report:
            self.assertTrue(item["ok"], "{}: {}".format(item["name"], item["detail"]))
            self.assertIn("USING INDEX", item["detail"])

    def test_a_dropped_index_fails_the_gate(self):
        self.conn.execute("DROP INDEX idx_messages_ts")
        report = {item["name"]: item for item in perf.query_plan_report(self.conn)}
        self.assertFalse(report["messages.recent"]["ok"])
        self.assertNotIn("idx_messages_ts", report["messages.recent"]["detail"])
        self.assertTrue(report["facts.active"]["ok"])

    def test_a_broken_statement_is_a_miss_not_a_crash(self):
        broken = (perf.HotStatement("broken", "SELECT * FROM no_such_table", "idx_x"),)
        with mock.patch.object(perf, "HOT_STATEMENTS", broken):
            report = perf.query_plan_report(self.conn)
        self.assertFalse(report[0]["ok"])
        self.assertIn("no such table", report[0]["detail"])

    def test_the_report_carries_no_parameter_values(self):
        text = json.dumps(perf.query_plan_report(self.conn))
        self.assertNotIn("github.notifications", text)
        self.assertNotIn('"paused"', text)


class ProfileTest(unittest.TestCase):
    def test_profile_reports_time_memory_and_plans(self):
        result = perf.run_profile("memory-smoke")
        self.assertEqual(result["format"], perf.PROFILE_FORMAT)
        self.assertEqual(result["scenario"], "memory-smoke")
        self.assertTrue(result["pass"], result.get("error"))
        self.assertGreater(result["wall_ms"], 0)
        self.assertTrue(result["checks"]["scenario"])
        self.assertTrue(result["checks"]["query_plan"])
        self.assertEqual(result["checks"]["rss"], result["rss_supported"])
        self.assertEqual(len(result["query_plans"]), len(perf.HOT_STATEMENTS))
        self.assertTrue(all(item["ok"] for item in result["query_plans"]))
        if result["rss_supported"]:
            self.assertGreater(result["rss_mb"], 0)
        if result["alloc_peak_mb"] is not None:
            self.assertGreater(result["alloc_peak_mb"], 0)
        # The throwaway home is not part of the artifact.
        self.assertNotIn("home", result)
        self.assertNotIn(tempfile.gettempdir(), json.dumps(result))

    def test_a_failing_scenario_fails_the_profile(self):
        source = perf.bench.SCENARIO_ROOT / "memory" / "memory-smoke.json"
        scenario = json.loads(source.read_text(encoding="utf-8"))
        scenario["expect"]["run_states"] = ["failed"] * len(scenario["steps"])
        result = perf.run_profile(scenario)
        self.assertFalse(result["pass"])
        self.assertFalse(result["checks"]["scenario"])
        self.assertTrue(result["checks"]["query_plan"])

    def test_cli_run_prints_one_json_document(self):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as home:
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["--home", home, "profile", "run", "memory-smoke", "--json"])
        self.assertEqual(code, 0, err.getvalue())
        document = json.loads(out.getvalue())
        self.assertEqual(document["format"], perf.PROFILE_FORMAT)
        self.assertTrue(document["pass"])
        self.assertEqual(document["scenario"], "memory-smoke")


if __name__ == "__main__":
    unittest.main()

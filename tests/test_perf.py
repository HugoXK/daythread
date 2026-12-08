"""Performance profile and query-plan gate tests (#126)."""

import io
import json
import tempfile
import time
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


class BenchWindowTest(unittest.TestCase):
    def test_suite_samples_the_child_clock_not_process_start(self):
        scenario = {"name": "s", "suite": "memory"}
        record = {
            "name": "s", "pass": True, "ms": 900.0, "scenario_ms": 120.0,
            "timeout_ms": 30000, "timeout_clamped": False,
        }
        with mock.patch.object(perf.bench, "load_scenarios", return_value=[scenario]), \
                mock.patch.object(perf.bench, "run_scenario", return_value=record):
            summary = perf.bench.run_bench("memory", repeat=1)
        self.assertEqual(summary["scenarios"][0]["durations_ms"], [120.0])
        self.assertEqual(summary["suite_metrics"]["p50_ms"], 120.0)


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
        # CPU is a subset of the whole child; wall can never be smaller.
        if result["cpu_ms"] is not None:
            self.assertGreaterEqual(result["wall_ms"], result["cpu_ms"])
        # The throwaway home is not part of the artifact.
        self.assertNotIn("home", result)
        self.assertNotIn(tempfile.gettempdir(), json.dumps(result))

    def test_wall_covers_the_whole_child_not_only_the_scenario_span(self):
        source = perf.bench.SCENARIO_ROOT / "memory" / "memory-smoke.json"
        scenario = json.loads(source.read_text(encoding="utf-8"))
        child = {"name": "memory-smoke", "pass": True, "error": None, "ms": 1.0,
                 "cpu_ms": 5.0, "rss_mb": 32.0, "alloc_peak_mb": 1.0}
        proc = mock.Mock(returncode=0, stderr="",
                         stdout=perf.bench._RESULT_PREFIX + json.dumps(child) + "\n")

        def fake_run(*args, **kwargs):
            time.sleep(0.12)  # stands in for interpreter start, imports, run, exit
            return proc

        with mock.patch.object(perf.bench.subprocess, "run", side_effect=fake_run):
            result = perf.run_profile(scenario)
        # The parent's clock spans the whole child, so it includes the sleep;
        # the child's own 1 ms scenario clock is reported separately.
        self.assertGreaterEqual(result["wall_ms"], 80.0)
        self.assertEqual(result["scenario_ms"], 1.0)
        self.assertGreater(result["wall_ms"], result["scenario_ms"])
        self.assertGreaterEqual(result["wall_ms"], result["cpu_ms"])

    def test_a_failed_profile_error_does_not_leak_the_temp_home(self):
        source = perf.bench.SCENARIO_ROOT / "memory" / "memory-smoke.json"
        scenario = json.loads(source.read_text(encoding="utf-8"))
        scenario["seed"]["notes"][0]["path"] = "."  # raises while seeding the home
        result = perf.run_profile(scenario)
        self.assertFalse(result["pass"])
        self.assertTrue(result["error"])
        text = json.dumps(result)
        self.assertNotIn(tempfile.gettempdir(), text)
        self.assertNotIn("daythread-bench-", text)
        self.assertIn("<temp-home>", result["error"])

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

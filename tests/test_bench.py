import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import bench
from daythread.cli import main
from daythread.db import connect, init_db


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class BenchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_bench_run(self):
        results = bench.run(self.conn, self.home, facts=10, runs=2)
        self.assertEqual(results["facts"], 10)
        self.assertEqual(results["runs"], 2)
        self.assertTrue(results["safety_pass"])
        self.assertIn("memory_search_ms_mean", results)
        self.assertIn("memory_search_ms_max", results)
        self.assertIn("memory_insert_per_sec", results)
        self.assertIn("runtime_plan_ms", results)
        self.assertIn("runtime_runs_per_sec", results)
        self.assertIn("proactivity_candidates", results)
        self.assertEqual(set(results["safety_cases"][0]), {"name", "pass", "ms"})
        self.assertGreater(results["memory_insert_per_sec"], 0)

    def test_bench_cli(self):
        code, out, _ = run_cli(
            ["--home", str(self.home), "--json", "bench", "--facts", "5", "--runs", "1"]
        )
        self.assertEqual(code, 0)
        results = json.loads(out)
        self.assertTrue(results["safety_pass"])


    def test_bench_safety_cases_shape(self):
        results = bench.run(self.conn, self.home, facts=5, runs=1)
        cases = results["safety_cases"]
        self.assertEqual(
            [case["name"] for case in cases],
            ["receipt_tamper_rejected", "undo_restores_baseline"],
        )
        for case in cases:
            self.assertTrue(case["pass"])
            self.assertIsInstance(case["ms"], (int, float))
            self.assertGreaterEqual(case["ms"], 0)
        self.assertTrue(results["safety_receipt_tamper_rejected"])
        self.assertTrue(results["safety_undo_restores_baseline"])

    def test_bench_cli_json_includes_safety_cases(self):
        code, out, _ = run_cli(
            ["--home", str(self.home), "--json", "bench", "--facts", "5", "--runs", "1"]
        )
        self.assertEqual(code, 0)
        results = json.loads(out)
        cases = results["safety_cases"]
        self.assertEqual(len(cases), 2)
        for case in cases:
            self.assertTrue(case["pass"])
            self.assertIn("ms", case)

    def test_bench_is_stable_across_ten_cli_runs(self):
        signatures = []
        for _ in range(10):
            code, out, _ = run_cli(
                [
                    "--home",
                    str(self.home),
                    "--json",
                    "bench",
                    "--facts",
                    "3",
                    "--runs",
                    "1",
                ]
            )
            self.assertEqual(code, 0)
            results = json.loads(out)
            signatures.append(
                [(case["name"], case["pass"]) for case in results["safety_cases"]]
            )
        self.assertEqual(len(set(tuple(signature) for signature in signatures)), 1)
        self.assertTrue(all(passed for signature in signatures for _, passed in signature))

    def test_bench_failure_returns_nonzero(self):
        fake = {
            "safety_pass": False,
            "safety_cases": [
                {"name": "receipt_tamper_rejected", "pass": False, "ms": 0.1}
            ],
        }
        with mock.patch("daythread.bench.run", return_value=fake):
            code, out, err = run_cli(["--home", str(self.home), "--json", "bench"])
        self.assertNotEqual(code, 0)
        self.assertIn("error:", err)
        self.assertIn("bench safety failed", err)
        self.assertIn("receipt_tamper_rejected", err)
        self.assertNotIn("Traceback", err)


class SuiteSpanTest(unittest.TestCase):
    """#421 review B3: suite percentiles use the child span, not process start."""

    def test_suite_samples_use_the_child_scenario_span(self):
        data = [
            {"name": "one", "suite": "memory"},
            {"name": "two", "suite": "memory"},
            {"name": "legacy", "suite": "memory"},
        ]
        records = [
            {"name": "one", "pass": True, "ms": 1000.0, "scenario_ms": 100.0,
             "timeout_ms": 5000, "timeout_clamped": False},
            {"name": "two", "pass": True, "ms": 900.0, "scenario_ms": 90.0,
             "timeout_ms": 5000, "timeout_clamped": False},
            # A child that reports no scenario clock still yields a sample,
            # from the whole-child wall, instead of a zero.
            {"name": "legacy", "pass": True, "ms": 200.0, "scenario_ms": None,
             "timeout_ms": 5000, "timeout_clamped": False},
        ]
        with mock.patch("daythread.bench.load_scenarios", return_value=data), \
                mock.patch("daythread.bench.run_scenario", side_effect=records):
            summary = bench.run_bench("memory", repeat=1)
        self.assertEqual(
            [item["durations_ms"] for item in summary["scenarios"]],
            [[100.0], [90.0], [200.0]],
        )
        self.assertEqual(summary["suite_metrics"]["p50_ms"], 100.0)
        self.assertEqual(summary["suite_metrics"]["p99_ms"], 200.0)


class ScenarioChildProfileOrderTest(unittest.TestCase):
    """#433: the profile's allocation window must not cover fixture seeding."""

    def test_tracemalloc_starts_after_seeding_and_before_the_steps(self):
        events = []
        scenario = {
            "name": "order",
            "seed": {"facts": [], "notes": [], "tasks": [], "calendar": [],
                     "signals": []},
            "steps": [
                {"tool": "memory.write", "args": {}},
                {"tool": "memory.read", "args": {}},
            ],
            "expect": {"run_states": ["ok", "ok"]},
        }
        conn = mock.MagicMock()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with mock.patch.dict("os.environ", {bench.PROFILE_ENV: "1"}), \
                mock.patch("daythread.bench._install_scenario_guards"), \
                mock.patch("daythread.bench._load_one", return_value=scenario), \
                mock.patch("daythread.bench.connect", return_value=conn), \
                mock.patch("daythread.bench.init_db"), \
                mock.patch("daythread.bench._seed_scenario",
                           side_effect=lambda *a, **k: events.append("seed")), \
                mock.patch("daythread.bench.tracemalloc.start",
                           side_effect=lambda: events.append("tracemalloc.start")), \
                mock.patch("daythread.bench.runtime.propose",
                           side_effect=lambda *a, **k: (
                               events.append("step") or {"state": "ok"})), \
                mock.patch("daythread.bench._self_metrics", return_value={}), \
                redirect_stdout(io.StringIO()):
            code = bench._scenario_child("scenario.json", tmp.name)
        self.assertEqual(code, 0)
        self.assertEqual(
            events, ["seed", "tracemalloc.start", "step", "step"])


if __name__ == "__main__":
    unittest.main()

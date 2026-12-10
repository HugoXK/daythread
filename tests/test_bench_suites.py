"""Contracts for the v1 suite set, strict fixture schema and the blocking gate (#49)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import bench_gate  # noqa: E402

from daythread import bench  # noqa: E402


def _payload(**overrides):
    data = {
        "format": bench.SCENARIO_FORMAT,
        "name": "case",
        "suite": "memory",
        "seed": {},
        "steps": [],
        "expect": {"run_states": []},
    }
    data.update(overrides)
    return data


def _write(root: Path, payload, suite: str = "memory", name: str = "case.json") -> None:
    directory = root / suite
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")


class SuiteSetTest(unittest.TestCase):
    def test_the_release_set_is_the_eight_named_suites(self):
        self.assertEqual(bench.SUITES, ("memory", "retrieval", "runtime", "proactivity",
                                        "safety", "sync", "connectors", "brief"))
        self.assertNotIn(bench.ALL_SUITE, bench.SUITES)

    def test_all_is_the_union_and_keeps_each_scenarios_own_suite(self):
        scenarios = bench.load_scenarios("all")
        self.assertEqual({item["suite"] for item in scenarios}, set(bench.SUITES))
        self.assertEqual([item["name"] for item in scenarios],
                         ["memory-conflicts", "memory-smoke", "retrieval_recall", "runtime_writes",
                          "commitment_tracker", "proactivity_signals",
                          "proactivity_weekly_report", "safety_path_escape", "safety-smoke",
                          "sync_mock_gmail", "connectors_external_approval",
                          "brief_morning", "brief_v2_evening_long"])

    def test_memory_conflicts_scenario_runs_through_the_tools(self):
        scenarios = bench.load_scenarios("memory")
        conflict = next(item for item in scenarios if item["name"] == "memory-conflicts")
        self.assertIn("memory.remember", [step["tool"] for step in conflict["steps"]])
        result = bench.run_suite("memory")
        self.assertTrue(result["pass"], result["scenarios"])

    def test_memory_smoke_exercises_import_lifecycle_and_conflicts(self):
        scenarios = bench.load_scenarios("memory")
        smoke = next(item for item in scenarios if item["name"] == "memory-smoke")
        tools = [step["tool"] for step in smoke["steps"]]
        self.assertIn("memory.import", tools)
        self.assertIn("memory.lifecycle", tools)
        self.assertIn("memory.conflicts", tools)
        self.assertTrue(any(note["path"].startswith("vault/") for note in smoke["seed"]["notes"]))
        result = bench.run_suite("memory")
        self.assertTrue(result["pass"], result["scenarios"])

    def test_every_suite_has_a_baseline_that_names_itself(self):
        for suite in bench.SUITES + (bench.ALL_SUITE,):
            with self.subTest(suite=suite):
                baseline = bench.load_baseline(suite)
                self.assertEqual(baseline["suite"], suite)
                self.assertEqual(baseline["format"], bench.BASELINE_FORMAT)
                self.assertEqual(baseline["repeat"], 7)
                self.assertEqual(baseline["warmup"], 2)
                self.assertIn("git", baseline)

    def test_an_unknown_suite_names_the_accepted_values(self):
        with self.assertRaises(bench.BenchScenarioError) as ctx:
            bench.load_scenarios("nope")
        self.assertIn("unknown suite", str(ctx.exception))
        self.assertIn("retrieval", str(ctx.exception))

    def test_a_scenario_in_the_wrong_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(Path(tmp), _payload(suite="safety"), suite="memory")
            with self.assertRaises(bench.BenchScenarioError) as ctx:
                bench.load_scenarios("memory", root=Path(tmp))
        self.assertIn("does not match directory", str(ctx.exception))

    def test_duplicate_names_are_refused_across_a_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(Path(tmp), _payload(name="same"), name="a.json")
            _write(Path(tmp), _payload(name="same"), name="b.json")
            with self.assertRaises(bench.BenchScenarioError) as ctx:
                bench.load_scenarios("memory", root=Path(tmp))
        self.assertIn("duplicate scenario name", str(ctx.exception))


class StrictSchemaTest(unittest.TestCase):
    def _error(self, payload, suite="memory"):
        with tempfile.TemporaryDirectory() as tmp:
            _write(Path(tmp), payload, suite=suite)
            with self.assertRaises(bench.BenchScenarioError) as ctx:
                bench.load_scenarios(suite, root=Path(tmp))
        return str(ctx.exception)

    def test_unknown_top_level_key_is_refused_by_name(self):
        text = self._error(_payload(expectations={"run_states": []}))
        self.assertIn("scenario.expectations: unknown field", text)

    def test_unknown_seed_key_is_refused(self):
        text = self._error(_payload(seed={"fact": []}))
        self.assertIn("seed.fact: unknown field", text)

    def test_unknown_seed_item_key_is_refused(self):
        text = self._error(_payload(seed={"facts": [{
            "subject_type": "person", "subject_id": "a", "predicate": "role",
            "value": "x", "unexpected": True}]}))
        self.assertIn("seed.facts[0].unexpected: unknown field", text)

    def test_unknown_step_key_is_refused(self):
        text = self._error(_payload(
            steps=[{"tool": "task.list", "args": {}, "timeout": 1}],
            expect={"run_states": ["completed"]}))
        self.assertIn("steps[0].timeout: unknown field", text)

    def test_unknown_expected_outcome_is_refused(self):
        text = self._error(_payload(
            steps=[{"tool": "task.list", "args": {}}],
            expect={"run_states": ["probably"]}))
        self.assertIn("unknown outcome 'probably'", text)

    def test_every_step_needs_exactly_one_outcome(self):
        text = self._error(_payload(
            steps=[{"tool": "task.list", "args": {}}],
            expect={"run_states": []}))
        self.assertIn("0 outcomes for 1 steps", text)

    def test_unknown_expect_key_is_refused(self):
        text = self._error(_payload(
            steps=[], expect={"run_states": [], "output": "x"}))
        self.assertIn("expect.output: unknown field", text)


class BlockingRelativeTest(unittest.TestCase):
    def setUp(self):
        self.baseline = {
            "format": bench.BASELINE_FORMAT,
            "version": 1,
            "suite": "memory",
            "seed": 0,
            "repeat": 7,
            "warmup": 2,
            "environment": bench.environment_fingerprint(),
            "metrics": {"p50_ms": 100.0, "p95_ms": 110.0, "p99_ms": 120.0,
                        "error_rate": 0.0},
            "thresholds": {
                "relative_delta": {"p50_ms": 0.1, "p95_ms": 0.25, "p99_ms": 0.25},
                "slo": {"error_rate": 0.0, "p95_ms": 2000.0},
            },
        }
        self.summary = {
            "seed": 0, "repeat": 7, "warmup": 2,
            "environment": dict(self.baseline["environment"]),
            "suite_metrics": {"p50_ms": 120.0, "p95_ms": 110.0, "p99_ms": 120.0,
                              "error_rate": 0.0},
        }

    def test_ten_percent_is_the_boundary_and_above_it_blocks(self):
        boundary = bench.evaluate_baseline(
            dict(self.summary, suite_metrics=dict(self.summary["suite_metrics"],
                                                  p50_ms=110.0)), self.baseline)
        self.assertTrue(boundary["pass"])
        over = bench.evaluate_baseline(self.summary, self.baseline)
        self.assertFalse(over["pass"])
        self.assertEqual(over["blocking"], ["p50_ms"])
        self.assertEqual(over["warnings"], [], "a same-host delta is a breach, not a warning")

    def test_the_gate_names_a_relative_breach_as_its_own_signal(self):
        verdict = bench.evaluate_baseline(
            dict(self.summary, suite_metrics=dict(self.summary["suite_metrics"],
                                                  p50_ms=120.0)),
            self.baseline)
        self.assertEqual(
            bench_gate.decide(1, verdict, "daythread/49-bench"),
            (False, "relative_breach"))


class FlakyMedianTest(unittest.TestCase):
    def _summary(self, p50: float, durations):
        return {
            "pass": True,
            "suite_metrics": {"p50_ms": p50, "p95_ms": p50, "p99_ms": p50,
                              "error_rate": 0.0, "runs": 7, "errors": 0},
            "scenarios": [{"name": "noisy", "pass": True, "durations_ms": durations}],
        }

    def _result(self, summary):
        return {"command": ["python3", "-m", "daythread"], "returncode": 0,
                "summary": summary, "stderr": ""}

    def test_a_flaky_scenario_is_rerun_to_three_and_the_median_is_used(self):
        results = [self._result(self._summary(100.0, [10.0, 200.0, 10.0])),
                   self._result(self._summary(40.0, [40.0, 40.0, 40.0])),
                   self._result(self._summary(10.0, [10.0, 10.0, 10.0]))]
        with mock.patch.object(bench_gate, "run_cli", side_effect=results) as run_cli:
            result = bench_gate.run_suite_median("memory", 7, 2, 0)
        self.assertEqual(run_cli.call_count, 3)
        self.assertEqual(result["runs"], 3)
        self.assertEqual(result["flaky"], ["noisy"])
        self.assertEqual(result["summary"]["suite_metrics"]["p50_ms"], 40.0)

    def test_a_stable_scenario_runs_once(self):
        results = [self._result(self._summary(10.0, [10.0, 10.5, 9.8]))]
        with mock.patch.object(bench_gate, "run_cli", side_effect=results) as run_cli:
            result = bench_gate.run_suite_median("memory", 7, 2, 0)
        self.assertEqual(run_cli.call_count, 1)
        self.assertEqual(result["runs"], 1)
        self.assertEqual(result["flaky"], [])


if __name__ == "__main__":
    unittest.main()

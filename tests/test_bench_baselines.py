"""Golden-baseline provenance: the checked-in yardsticks name the host that recorded them.

#49 AC3 asks for baselines that are versioned, reviewed and carry a schema, an environment
fingerprint and a git SHA. The gate refuses a relative comparison across hosts, so a
checked-in number is only useful if it names the run that produced it. These tests pin that
contract, and that the nine files are one recording.
"""
from __future__ import annotations

import json
import unittest

from daythread import bench

GATED = bench.SUITES


class BaselineProvenanceTest(unittest.TestCase):
    def test_every_baseline_names_the_run_that_recorded_it(self):
        for suite in bench.SUITES + (bench.ALL_SUITE,):
            with self.subTest(suite=suite):
                doc = bench.load_baseline(suite)
                self.assertEqual(doc["suite"], suite)
                self.assertEqual(doc["format"], bench.BASELINE_FORMAT)
                self.assertRegex(doc["git"]["sha"], r"^[0-9a-f]{40}$")
                self.assertGreaterEqual(doc["repeat"], 1)
                self.assertGreaterEqual(doc["warmup"], 0)
                self.assertIsInstance(doc["seed"], int)
                for field in bench.ENVIRONMENT_FIELDS:
                    self.assertIn(field, doc["environment"])

    def test_metrics_are_ordered_and_thresholds_cover_every_relative_metric(self):
        for suite in bench.SUITES + (bench.ALL_SUITE,):
            with self.subTest(suite=suite):
                doc = bench.load_baseline(suite)
                metrics = doc["metrics"]
                self.assertLessEqual(metrics["p50_ms"], metrics["p95_ms"])
                self.assertLessEqual(metrics["p95_ms"], metrics["p99_ms"])
                for name in bench.RELATIVE_METRICS:
                    self.assertIn(name, doc["thresholds"]["relative_delta"])
                    self.assertGreater(float(doc["thresholds"]["relative_delta"][name]), 0.0)

    def test_all_nine_baselines_were_recorded_in_one_run(self):
        # One environment, one commit and one sample size: a re-record that forgets a suite
        # leaves it on another host and the gate would treat it as advisory, or compare a
        # suite against numbers taken at a different sample size.
        suites = bench.SUITES + (bench.ALL_SUITE,)
        envs = {json.dumps(bench.load_baseline(suite)["environment"], sort_keys=True)
                for suite in suites}
        shas = {bench.load_baseline(suite)["git"]["sha"] for suite in suites}
        samples = {(bench.load_baseline(suite)["repeat"], bench.load_baseline(suite)["warmup"])
                   for suite in suites}
        self.assertEqual(len(envs), 1, "the baselines disagree about their host")
        self.assertEqual(len(shas), 1, "the baselines disagree about their commit")
        self.assertEqual(len(samples), 1, "the baselines disagree about their sample")


    def test_a_like_for_like_delta_above_the_band_fails(self):
        # The companion of the cross-host tests: same provenance, so the band is live.
        baseline = bench.load_baseline("memory")
        summary = {"suite": "memory", "seed": baseline["seed"],
                   "repeat": baseline["repeat"], "warmup": baseline["warmup"],
                   "environment": dict(baseline["environment"]),
                   "git": dict(baseline["git"]),
                   "suite_metrics": {
                       "p50_ms": round(baseline["metrics"]["p50_ms"] * 1.11, 1),
                       "p95_ms": baseline["metrics"]["p95_ms"],
                       "p99_ms": baseline["metrics"]["p99_ms"],
                       "error_rate": 0.0, "errors": 0}}
        verdict = bench.evaluate_baseline(summary, baseline)
        self.assertTrue(verdict["same_host"])
        self.assertEqual(verdict["warnings"], [])
        self.assertIn("p50_ms", verdict["blocking"])
        self.assertFalse(verdict["pass"])


class BaselineValidationTest(unittest.TestCase):
    def _load(self, **overrides):
        doc = {
            "format": bench.BASELINE_FORMAT, "version": 1, "suite": "memory",
            "seed": 0, "repeat": 7, "warmup": 2,
            "environment": {"python": "3.12.0", "platform": "linux-x86_64",
                            "cpu_count": 4, "cpu_model": "test-cpu"},
            "git": {"sha": "a" * 40},
            "thresholds": {"relative_delta": {"p50_ms": 0.1, "p95_ms": 0.25,
                                              "p99_ms": 0.25},
                           "slo": {"error_rate": 0.0, "p95_ms": 2000.0}},
            "metrics": {"p50_ms": 1.0, "p95_ms": 2.0, "p99_ms": 3.0, "error_rate": 0.0},
        }
        doc.update(overrides)
        bench._validate_baseline(doc, "memory.json")
        return doc

    def test_a_baseline_without_a_commit_is_refused_by_name(self):
        doc = self._load()
        del doc["git"]
        with self.assertRaises(bench.BenchBaselineError) as ctx:
            bench._validate_baseline(doc, "memory.json")
        self.assertIn("git", str(ctx.exception))
        self.assertIn("memory.json", str(ctx.exception))

    def test_a_short_or_uppercase_sha_is_refused(self):
        for bad in ("abc123", "A" * 40, "g" * 40, ""):
            with self.subTest(sha=bad):
                doc = self._load()
                doc["git"]["sha"] = bad
                with self.assertRaises(bench.BenchBaselineError) as ctx:
                    bench._validate_baseline(doc, "memory.json")
                self.assertIn("git.sha", str(ctx.exception))

    def test_an_environment_without_a_fingerprint_field_is_refused(self):
        for field in bench.ENVIRONMENT_FIELDS:
            with self.subTest(field=field):
                doc = self._load()
                del doc["environment"][field]
                with self.assertRaises(bench.BenchBaselineError) as ctx:
                    bench._validate_baseline(doc, "memory.json")
                self.assertIn("environment." + field, str(ctx.exception))

    def test_an_environment_field_of_the_wrong_type_is_refused(self):
        for field, bad in (("cpu_count", "4"), ("python", 3.12), ("platform", None)):
            with self.subTest(field=field):
                doc = self._load()
                doc["environment"][field] = bad
                with self.assertRaises(bench.BenchBaselineError) as ctx:
                    bench._validate_baseline(doc, "memory.json")
                self.assertIn("environment." + field, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()

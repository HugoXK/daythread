"""Performance profile and query-plan gate tests (#126)."""

import argparse
import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import bench, errors, perf
from daythread.cli import _profile as cli_profile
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
        with tempfile.TemporaryDirectory() as home, mock.patch.object(
            perf, "load_perf_baseline", return_value=None
        ), mock.patch.object(
            perf.bench, "baseline_missing_decision",
            return_value={"missing": True, "branch": "feature", "release": False,
                          "exit_code": 0, "message": "feature branch: warn"},
        ):
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["--home", home, "profile", "run", "memory-smoke",
                             "--json", "--repeat", "1"])
        self.assertEqual(code, 0, err.getvalue())
        document = json.loads(out.getvalue())
        self.assertEqual(document["format"], perf.PROFILE_FORMAT)
        self.assertTrue(document["pass"])
        self.assertEqual(document["scenario"], "memory-smoke")
        self.assertEqual(document["repeat"], 1)
        self.assertEqual(len(document["runs"]), 1)


class PerfSurfaceTest(unittest.TestCase):
    """#433: one JSON writer, the CLI's, instead of a second uncalled helper."""

    def test_the_uncalled_dumps_helper_is_gone(self):
        self.assertFalse(hasattr(perf, "dumps"))


def _profile(overrides=None):
    """A complete profile document for verdict tests, no child process."""
    base = {
        "scenario": "memory-smoke",
        "p95_ms": 100.0,
        "wall_ms": 100.0,
        "rss_mb": 10.0,
        "durations_ms": [90.0],
        "rss_supported": True,
        "query_plans": [],
        "checks": {"scenario": True, "query_plan": True, "rss": True},
        "repeat": 3,
        "seed": 0,
        "warmup": 0,
        "environment": {"python": "3.12.0", "platform": "test-x86_64",
                        "cpu_count": 4, "cpu_model": "test"},
        "git": {"sha": "0" * 40},
    }
    base.update(overrides or {})
    return base


def _baseline(overrides=None):
    base = {
        "format": perf.PERF_BASELINE_FORMAT,
        "version": 1,
        "seed": 0,
        "repeat": 3,
        "warmup": 0,
        "environment": {"python": "3.12.0", "platform": "test-x86_64",
                        "cpu_count": 4, "cpu_model": "test"},
        "git": {"sha": "0" * 40},
        "thresholds": {"p95_ms": 0.10, "rss_mb": 0.15},
        "scenarios": {"memory-smoke": {"p95_ms": 100.0, "rss_mb": 10.0}},
    }
    base.update(overrides or {})
    return base


class PerfBaselineTest(unittest.TestCase):
    """#126: the regression half — repeat, verdict, recorded baseline, meta-tests."""

    def test_repeat_takes_the_median_and_keeps_every_run(self):
        runs = [
            _profile({"wall_ms": wall, "rss_mb": rss,
                      "durations_ms": [wall, wall]})
            for wall, rss in ((100.0, 10.0), (200.0, 14.0), (300.0, 18.0))
        ]
        with mock.patch.object(perf, "run_profile", side_effect=runs):
            result = perf.run_profile_repeated("memory-smoke", repeat=3)
        self.assertEqual(result["repeat"], 3)
        self.assertEqual([run["wall_ms"] for run in result["runs"]],
                         [100.0, 200.0, 300.0])
        self.assertEqual(result["wall_ms"], 200.0)
        self.assertEqual(result["rss_mb"], 14.0)
        self.assertEqual(result["p95_ms"], 300.0)

    def test_each_threshold_can_go_red(self):
        cases = (
            ("p95_ms", {"p95_ms": 111.0}),
            ("rss_mb", {"rss_mb": 11.6}),
            ("query_plan", {
                "checks": {"scenario": True, "query_plan": False, "rss": True}
            }),
        )
        for metric, changes in cases:
            with self.subTest(metric=metric):
                verdict = perf.evaluate_profile(_profile(changes), _baseline())
                self.assertFalse(verdict["pass"])
                self.assertIn(metric, verdict["blocking"])

    def test_equal_to_the_baseline_passes(self):
        verdict = perf.evaluate_profile(_profile(), _baseline())
        self.assertTrue(verdict["pass"], verdict["blocking"])
        self.assertEqual(verdict["blocking"], [])

    def test_unsupported_rss_is_not_a_pass(self):
        verdict = perf.evaluate_profile(
            _profile({"rss_mb": None, "rss_supported": False}), _baseline()
        )
        self.assertFalse(verdict["pass"])
        self.assertIn("rss_mb", verdict["blocking"])
        self.assertEqual(verdict["checks"][1]["verdict"], "unsupported")

    def test_a_missing_scenario_is_named(self):
        verdict = perf.evaluate_profile(_profile(), _baseline({"scenarios": {}}))
        self.assertFalse(verdict["pass"])
        self.assertTrue(verdict["missing_entry"])
        self.assertEqual(verdict["blocking"], ["missing_entry"])

    _OTHER_HOST = {"python": "3.11.9", "platform": "linux-x86_64",
                   "cpu_count": 16, "cpu_model": "runner"}

    def test_a_different_repeat_still_blocks_a_p95_regression(self):
        """A parameter is not a host: --repeat 5 must not demote the p95 band."""
        verdict = perf.evaluate_profile(
            _profile({"repeat": 5, "p95_ms": 111.0}), _baseline()
        )
        self.assertTrue(verdict["same_host"])
        self.assertTrue(verdict["run_parameters"])
        self.assertIn("p95_ms", verdict["blocking"])
        self.assertEqual(verdict["warnings"], [])

    def test_a_different_seed_or_warmup_does_not_demote_the_band(self):
        for field, value in (("seed", 1), ("warmup", 1)):
            with self.subTest(field=field):
                verdict = perf.evaluate_profile(
                    _profile({field: value, "p95_ms": 111.0}), _baseline()
                )
                self.assertIn("p95_ms", verdict["blocking"])
                self.assertEqual(verdict["warnings"], [])

    def test_off_host_p95_over_band_blocks_at_the_runner_ceiling(self):
        """The band is the only ceiling off-host, so a breach blocks there too.

        The gate runs on the ubuntu runner against a baseline recorded on a
        laptop; demoting the breach to a warning left the reviewed regression
        green (#126), so an off-host over-band is a hard failure at
        ``baseline x (1 + band)``.
        """
        verdict = perf.evaluate_profile(
            _profile({"environment": self._OTHER_HOST, "p95_ms": 111.0}), _baseline()
        )
        self.assertFalse(verdict["pass"])
        self.assertIn("p95_ms", verdict["blocking"])
        self.assertNotIn("p95_ms", verdict["warnings"])
        self.assertEqual(verdict["checks"][0]["verdict"], "runner_ceiling")
        self.assertEqual(verdict["checks"][0]["ceiling"], 110.0)

    def test_off_host_p95_inside_the_band_still_passes(self):
        verdict = perf.evaluate_profile(
            _profile({"environment": self._OTHER_HOST, "p95_ms": 109.0}), _baseline()
        )
        self.assertTrue(verdict["pass"], verdict["blocking"])
        self.assertNotIn("p95_ms", verdict["warnings"])
        self.assertEqual(verdict["checks"][0]["verdict"], "pass")

    def test_off_host_rss_uses_the_absolute_ceiling(self):
        baseline = _baseline({"thresholds": {
            "p95_ms": 0.10, "rss_mb": 0.15, "rss_absolute_mb": 200,
        }})
        near = perf.evaluate_profile(
            _profile({"environment": self._OTHER_HOST, "rss_mb": 11.6}), baseline
        )
        self.assertTrue(near["pass"], near["blocking"])
        self.assertIn("rss_mb", near["warnings"])
        self.assertEqual(near["checks"][1]["verdict"], "absolute_ceiling")
        far = perf.evaluate_profile(
            _profile({"environment": self._OTHER_HOST, "rss_mb": 250.0}), baseline
        )
        self.assertFalse(far["pass"])
        self.assertIn("rss_mb", far["blocking"])
        self.assertEqual(far["checks"][1]["verdict"], "absolute_ceiling")
        self.assertEqual(far["checks"][1]["ceiling"], 200.0)

    def test_off_host_rss_without_a_ceiling_blocks(self):
        """The recorder's laptop reading is never a pass condition elsewhere."""
        verdict = perf.evaluate_profile(
            _profile({"environment": self._OTHER_HOST, "rss_mb": 11.6}), _baseline()
        )
        self.assertFalse(verdict["pass"])
        self.assertIn("rss_mb", verdict["blocking"])
        self.assertEqual(verdict["checks"][1]["verdict"], "unsupported_off_host")

    def test_no_step_samples_is_unsupported_and_blocks(self):
        runs = [_profile({"durations_ms": [], "wall_ms": 500.0})]
        with mock.patch.object(perf, "run_profile", side_effect=runs):
            result = perf.run_profile_repeated("memory-smoke", repeat=1)
        self.assertIsNone(result["p95_ms"])
        verdict = perf.evaluate_profile(_profile({"p95_ms": None}), _baseline())
        self.assertFalse(verdict["pass"])
        self.assertIn("p95_ms", verdict["blocking"])
        self.assertEqual(verdict["checks"][0]["verdict"], "unsupported")

    def test_the_shipped_baseline_names_its_host_and_ceiling(self):
        document = perf.load_perf_baseline()
        self.assertIsInstance(
            document["thresholds"].get("rss_absolute_mb"), (int, float)
        )
        self.assertIn("recorded_on", document)
        self.assertEqual(document["environment"]["platform"], "darwin-x86_64")

    def test_a_missing_entry_follows_the_branch_decision(self):
        warning = {"missing": True, "branch": "feature/x", "release": False,
                   "exit_code": 0,
                   "message": "missing baseline on feature branch feature/x: "
                              "warn and continue"}
        with tempfile.TemporaryDirectory() as home, \
                mock.patch("daythread.cli.perf.run_profile_repeated",
                           return_value=_profile()), \
                mock.patch("daythread.cli.perf.load_perf_baseline",
                           return_value=_baseline({"scenarios": {}})), \
                mock.patch("daythread.cli.bench.baseline_missing_decision",
                           return_value=warning):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["--home", home, "--json", "profile", "run",
                             "memory-smoke"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("warn and continue", err.getvalue())
        document = json.loads(out.getvalue())
        self.assertTrue(document["baseline"]["missing_entry_warned"])
        self.assertEqual(document["baseline"]["blocking"], [])
        self.assertTrue(document["baseline"]["pass"])

    def test_a_real_profile_carries_its_step_samples(self):
        """The copy whitelist dropped ``durations_ms`` once; only a real run sees it."""
        profile = perf.run_profile_repeated(
            "bench/scenarios/memory/memory-smoke.json", repeat=1
        )
        self.assertTrue(profile["durations_ms"], profile.get("error"))
        self.assertTrue(profile["steps_measured"])
        self.assertIsNotNone(profile["p95_ms"])
        measured = profile["p95_ms"]
        baseline = _baseline({"scenarios": {"memory-smoke": {
            "p95_ms": measured, "rss_mb": profile["rss_mb"] or 1.0,
        }}})
        verdict = perf.evaluate_profile(profile, baseline)
        self.assertTrue(verdict["pass"], verdict["blocking"])
        self.assertEqual(verdict["checks"][0]["observed"], measured)

    def test_an_unmeasured_profile_is_not_the_same_as_no_steps(self):
        record = {"name": "memory-smoke", "pass": True, "ms": 1.0,
                  "scenario_ms": 1.0, "cpu_ms": None, "rss_mb": None,
                  "alloc_peak_mb": None, "home": ""}
        with mock.patch.object(perf.bench, "run_scenario", return_value=record):
            unmeasured = perf.run_profile("memory-smoke")
        self.assertIsNone(unmeasured["durations_ms"])
        self.assertFalse(unmeasured["steps_measured"])
        record_steps = dict(record, durations_ms=[])
        with mock.patch.object(perf.bench, "run_scenario", return_value=record_steps):
            no_steps = perf.run_profile("memory-smoke")
        self.assertEqual(no_steps["durations_ms"], [])
        self.assertTrue(no_steps["steps_measured"])
        for profile, reason in ((unmeasured, "unmeasured"), (no_steps, "no_steps")):
            verdict = perf.evaluate_profile(profile, _baseline())
            check = verdict["checks"][0]
            self.assertEqual(check["verdict"], "unsupported")
            self.assertEqual(check["reason"], reason)
            self.assertIn("p95_ms", verdict["blocking"])

    def test_a_zero_in_the_baseline_is_refused(self):
        for thresholds, entry in (
            ({"p95_ms": 0.0, "rss_mb": 0.15}, {"p95_ms": 100.0, "rss_mb": 10.0}),
            ({"p95_ms": 0.10, "rss_mb": 0.15}, {"p95_ms": 0.0, "rss_mb": 10.0}),
            ({"p95_ms": 0.10, "rss_mb": 0.0}, {"p95_ms": 100.0, "rss_mb": 10.0}),
        ):
            with self.subTest(thresholds=thresholds, entry=entry):
                document = _baseline({"thresholds": thresholds,
                                      "scenarios": {"memory-smoke": entry}})
                with self.assertRaises(perf.bench.BenchBaselineError) as caught:
                    perf._validate_perf_baseline(document, "perf.json")
                self.assertIn("positive number", str(caught.exception))

    def test_a_malformed_baseline_fails_closed_with_its_name_and_entry(self):
        with tempfile.TemporaryDirectory() as root:
            path = perf._perf_baseline_path(Path(root))
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"format": perf.PERF_BASELINE_FORMAT}),
                            encoding="utf-8")
            with self.assertRaises(perf.bench.BenchBaselineError) as caught:
                perf.load_perf_baseline(Path(root))
        self.assertIn("perf.json", str(caught.exception))
        self.assertIn("version", str(caught.exception))


class RepeatedProfileShapeTest(unittest.TestCase):
    """#526: pin the shape `docs/PERFORMANCE.md` promises for `--repeat N`.

    The page says the top-level `durations_ms` is the *last* run's sample list
    and that `runs` keeps metrics, not samples. Both statements are one careless
    edit away from being false — pooling every run into the top-level field, or
    letting `runs` entries carry `durations_ms` again — and neither change would
    fail any other test, so the shape is asserted here rather than read.
    """

    def test_the_last_run_owns_the_samples_and_runs_keep_metrics(self):
        runs = [
            _profile({"wall_ms": 300.0, "durations_ms": [10.0, 11.0, 12.0]}),
            _profile({"wall_ms": 100.0, "durations_ms": [1.0, 2.0, 3.0]}),
        ]
        with mock.patch.object(perf, "run_profile", side_effect=runs):
            document = perf.run_profile_repeated("memory-smoke", repeat=2)

        self.assertEqual(document["repeat"], 2)
        self.assertEqual(len(document["runs"]), 2)
        # The last run's samples, exactly: run0 + run1 pooled would be six.
        self.assertEqual(document["durations_ms"], [1.0, 2.0, 3.0])
        # No run entry carries samples; `runs` is metrics only.
        for entry in document["runs"]:
            self.assertNotIn("durations_ms", entry)
        # The p95 still pools every run's steps, so the slow run's tail shows up
        # even though its sample list does not survive into the document.
        self.assertEqual(document["p95_ms"],
                         bench._percentile([10.0, 11.0, 12.0, 1.0, 2.0, 3.0], 95))
        self.assertNotEqual(document["p95_ms"],
                            bench._percentile([1.0, 2.0, 3.0], 95))

    def test_a_scenario_without_steps_keeps_an_empty_list_not_a_pool(self):
        # `[]` means "measured, no steps", and the last run owns the field, so
        # two step-less runs must not grow the list to `[] + []` or to `None`.
        runs = [_profile({"durations_ms": []}), _profile({"durations_ms": []})]
        with mock.patch.object(perf, "run_profile", side_effect=runs):
            document = perf.run_profile_repeated("memory-smoke", repeat=2)
        self.assertEqual(document["durations_ms"], [])
        self.assertIsNone(document["p95_ms"])

class BreachReportTest(unittest.TestCase):
    """AC5: a red gate names the scenario and both numbers, not just metrics."""

    def test_a_breach_line_carries_the_scenario_baseline_and_observed(self):
        verdict = {
            "blocking": ["p95_ms", "rss_mb"],
            "checks": [
                {"metric": "p95_ms", "verdict": "fail", "baseline": 500.0,
                 "observed": 700.0},
                {"metric": "rss_mb", "verdict": "fail", "baseline": 20.0,
                 "observed": 30.0},
            ],
        }
        lines = perf.describe_breaches("memory-smoke", verdict)
        self.assertIn("memory-smoke", lines[0])
        self.assertIn("  p95_ms: baseline 500.0 -> observed 700.0", lines)
        self.assertIn("  rss_mb: baseline 20.0 -> observed 30.0", lines)

    def test_a_blocking_name_without_a_comparable_value_is_still_named(self):
        verdict = {
            "blocking": ["missing_entry"],
            "checks": [],
        }
        lines = perf.describe_breaches("retrieval-recall", verdict)
        self.assertIn("retrieval-recall", lines[0])
        self.assertTrue(any("missing_entry" in line for line in lines))

    def test_a_passing_verdict_produces_no_lines(self):
        self.assertEqual(perf.describe_breaches("memory-smoke", {"blocking": [],
                                                                "checks": []}), [])

    def test_the_cli_writes_the_breach_report_to_stderr(self):
        profile = {
            "scenario": "memory-smoke", "repeat": 3, "p95_ms": 700.0,
            "wall_ms": 1.0, "cpu_ms": 1.0, "rss_mb": 30.0,
            "alloc_peak_mb": None, "query_plans": [],
            "checks": {"scenario": True, "query_plan": True, "rss": True},
            "environment": {}, "git": {}, "seed": 0, "warmup": 0,
        }
        verdict = {
            "blocking": ["p95_ms"], "warnings": [],
            "checks": [{"metric": "p95_ms", "verdict": "fail",
                        "baseline": 500.0, "observed": 700.0}],
        }
        stderr = io.StringIO()
        with mock.patch.object(perf, "run_profile_repeated", return_value=profile), \
                mock.patch.object(perf, "load_perf_baseline", return_value={}), \
                mock.patch.object(perf, "evaluate_profile", return_value=verdict), \
                redirect_stderr(stderr), redirect_stdout(io.StringIO()):
            args = argparse.Namespace(
                scenario="memory-smoke", repeat=3, as_json=True,
                update_baseline=False,
            )
            with self.assertRaises(errors.BenchError):
                cli_profile(args)
        text = stderr.getvalue()
        self.assertIn("profile memory-smoke baseline breach", text)
        self.assertIn("p95_ms: baseline 500.0 -> observed 700.0", text)


if __name__ == "__main__":
    unittest.main()

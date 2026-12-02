import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import bench
from tests.test_bench_metrics import run_cli

ENV = {"python": "3.12.0", "platform": "linux", "cpu_count": 1, "cpu_model": "test-cpu"}
BANDS = {"p50_ms": 0.1, "p95_ms": 0.1, "p99_ms": 0.1}


def _baseline(**overrides):
    doc = {"format": bench.BASELINE_FORMAT, "version": 1, "suite": "memory", "seed": 1,
           "repeat": 1, "warmup": 0, "environment": dict(ENV),
           "git": {"sha": "a" * 40},
           "thresholds": {"relative_delta": dict(BANDS), "slo": {}},
           "metrics": {"p50_ms": 100.0, "p95_ms": 100.0, "p99_ms": 100.0, "error_rate": 0.0}}
    return dict(doc, **overrides)


def _summary(p50=100.0, p95=100.0, p99=100.0, error_rate=0.0, **provenance):
    summary = {"seed": 1, "repeat": 1, "warmup": 0, "environment": dict(ENV), "pass": True,
               "scenarios": [], "suite_metrics": {"p50_ms": p50, "p95_ms": p95, "p99_ms": p99,
                                                 "error_rate": error_rate}}
    return dict(summary, **provenance)


def _idle():
    return (0.0, 0.0, 0.0)


def _git(repo, *argv):
    subprocess.run(["git", "-C", str(repo), *argv], check=True, capture_output=True, text=True)


def _repo(tmp, branch="main"):
    repo = Path(tmp)
    _git(repo, "init", "-q", "-b", branch)
    _git(repo, "config", "user.name", "Daythread Test")
    _git(repo, "config", "user.email", "test@daythread.invalid")
    (repo / "keep.txt").write_text("x", encoding="utf-8")
    _git(repo, "add", "keep.txt")
    _git(repo, "commit", "-q", "-m", "base")
    return repo


def _write_baseline(repo, suite="memory", **overrides):
    path = Path(repo) / "bench" / "baselines" / (suite + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_baseline(**overrides), indent=2), encoding="utf-8")
    _git(repo, "add", str(path))
    _git(repo, "commit", "-q", "-m", "baseline")
    return path


class BaselineSchemaTest(unittest.TestCase):
    def test_baseline_document_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            doc = bench.load_baseline("memory", root=repo)
        self.assertEqual(doc["format"], "daythread.bench.baseline.v1")
        for key in ("metrics", "thresholds", "environment", "seed", "repeat", "warmup",
                    "git"):
            self.assertIn(key, doc)
        self.assertRegex(doc["git"]["sha"], r"^[0-9a-f]{40}$")

    def test_unknown_format_names_field_and_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            path = Path(repo) / "bench" / "baselines" / "memory.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(_baseline(format="nope")), encoding="utf-8")
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.load_baseline("memory", root=repo)
        self.assertIn("memory.json", str(ctx.exception))
        self.assertIn("format", str(ctx.exception))


class GateMathTest(unittest.TestCase):
    def test_ten_percent_boundary_both_directions(self):
        baseline = _baseline()
        self.assertEqual(bench.evaluate_baseline(_summary(p95=110.0), baseline)["checks"][1]["verdict"],
                         "pass")
        over = bench.evaluate_baseline(_summary(p95=110.1), baseline)
        self.assertEqual(over["checks"][1]["verdict"], "relative_delta")
        self.assertEqual(over["warnings"], [])
        self.assertEqual(over["blocking"], ["p95_ms"])
        self.assertFalse(over["pass"])

    def test_slo_breach_blocks_within_relative_window(self):
        baseline = _baseline(thresholds={"relative_delta": dict(BANDS),
                                         "slo": {"p95_ms": 104.0}})
        verdict = bench.evaluate_baseline(_summary(p95=105.0), baseline)
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["blocking"], ["p95_ms"])

    def test_missing_band_fails_closed_and_names_the_metric(self):
        bands = dict(BANDS)
        del bands["p95_ms"]
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            path = Path(repo) / "bench" / "baselines" / "memory.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(_baseline(thresholds={"relative_delta": bands,
                                                             "slo": {}})), encoding="utf-8")
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.load_baseline("memory", root=repo)
        self.assertIn("thresholds.relative_delta.p95_ms", str(ctx.exception))

    def test_provenance_mismatch_is_named_and_advisory(self):
        # A wall-clock band belongs to the machine that recorded it. Cross-host the same
        # delta is named in `warnings`, never in `blocking`, and the SLO still decides.
        cases = (("seed", 7, "seed"), ("repeat", 3, "repeat"),
                 ("environment", dict(ENV, cpu_count=8), "environment.cpu_count"),
                 ("environment", dict(ENV, cpu_model="other-cpu"), "environment.cpu_model"))
        for key, wrong, field in cases:
            verdict = bench.evaluate_baseline(_summary(**{key: wrong}), _baseline())
            self.assertTrue(verdict["pass"], key)
            self.assertFalse(verdict["same_host"], key)
            self.assertEqual(verdict["blocking"], [], key)
            self.assertIn(field, " ".join(verdict["mismatches"]), key)

    def test_a_cross_host_relative_delta_is_a_warning_not_a_breach(self):
        verdict = bench.evaluate_baseline(
            _summary(p50=200.0, environment=dict(ENV, python="3.11.0")), _baseline())
        self.assertTrue(verdict["pass"])
        self.assertFalse(verdict["same_host"])
        self.assertEqual(verdict["blocking"], [])
        self.assertEqual(verdict["warnings"], ["p50_ms"])

    def test_a_cross_host_slo_breach_still_blocks(self):
        baseline = _baseline(thresholds={"relative_delta": dict(BANDS),
                                         "slo": {"p95_ms": 104.0}})
        verdict = bench.evaluate_baseline(
            _summary(p95=105.0, environment=dict(ENV, python="3.11.0")), baseline)
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["blocking"], ["p95_ms"])


class UpdateGuardTest(unittest.TestCase):
    def test_refuses_without_the_explicit_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=False,
                                      load_reader=_idle)
        self.assertIn("--update-baseline", str(ctx.exception))

    def test_refuses_with_a_dirty_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            (repo / "dirty.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=_idle)
        self.assertIn("not clean", str(ctx.exception))

    def test_clean_tree_update_rewrites_only_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            path = _write_baseline(repo)
            before = json.loads(path.read_text(encoding="utf-8"))
            bench.update_baseline("memory", _summary(p50=42.0, p95=43.0, p99=44.0), root=repo,
                                  explicit=True, load_reader=_idle)
            after = json.loads(path.read_text(encoding="utf-8"))
        changed = {key for key in before if before[key] != after[key]}
        self.assertEqual(changed, {"metrics"})
        self.assertEqual(after["metrics"]["p50_ms"], 42.0)

    def test_refuses_an_update_from_another_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(seed=7), root=repo, explicit=True,
                                      load_reader=_idle)
        self.assertIn("provenance mismatch", str(ctx.exception))
        self.assertIn("seed", str(ctx.exception))


class IdleHostTest(unittest.TestCase):
    """#166: a timing baseline may not be recorded on a busy host."""

    def _snapshot(self, path):
        return hashlib.sha256(path.read_bytes()).hexdigest(), sorted(
            item.name for item in path.parent.iterdir())

    def test_idle_host_refuses_the_evidence_case_on_the_real_host(self):
        """The proof: real cpu_count, no patch, the card's own evidence numbers."""
        env = bench.environment_fingerprint()
        evidence_baseline = {"p50_ms": 24.4, "p95_ms": 26.2, "p99_ms": 26.2, "error_rate": 0.0}
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            path = _write_baseline(repo, environment=env, metrics=evidence_baseline)
            sha_before, files_before = self._snapshot(path)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(p50=59.1, p95=64.0, p99=64.0),
                                      root=repo, explicit=True,
                                      load_reader=lambda: (3.2, 3.0, 2.8))
            sha_after, files_after = self._snapshot(path)
            reloaded = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            str(ctx.exception),
            "baseline update refused: host load average 3.20 (5-min 3.00) exceeds the idle threshold 2.00")
        self.assertEqual(sha_before, sha_after)
        self.assertEqual(files_before, files_after)
        self.assertEqual(reloaded["metrics"]["p50_ms"], 24.4)
        self.assertEqual(reloaded["environment"]["cpu_count"], os.cpu_count() or 1)

    def test_idle_host_refuses_a_busy_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=lambda: (8.5, 8.0, 7.5))
        self.assertEqual(
            str(ctx.exception),
            "baseline update refused: host load average 8.50 (5-min 8.00) exceeds the idle threshold 2.00")

    def test_idle_host_writes_and_provenance_still_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            path = _write_baseline(repo)
            summary = _summary(p50=42.0)
            bench.update_baseline("memory", summary, root=repo, explicit=True,
                                  load_reader=lambda: (0.1, 0.1, 0.1))
            reloaded = bench.load_baseline("memory", root=repo)
            written = json.loads(path.read_text(encoding="utf-8"))["metrics"]["p50_ms"]
        self.assertEqual(written, 42.0)
        self.assertEqual(bench.provenance_mismatches(summary, reloaded), [])

    def test_idle_host_threshold_boundary_is_pinned_at_the_constant(self):
        threshold = bench.IDLE_LOAD_THRESHOLD
        self.assertAlmostEqual(threshold, 2.0)
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError):
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=lambda: (threshold + 0.01, 0.0, 0.0))
            bench.update_baseline("memory", _summary(p50=41.0), root=repo, explicit=True,
                                  load_reader=lambda: (threshold - 0.01, 0.0, 0.0))
            written = bench.load_baseline("memory", root=repo)
        self.assertEqual(written["metrics"]["p50_ms"], 41.0)

    def test_idle_host_unit_case_with_patched_core_count(self):
        """Shape only, not the proof: the threshold is absolute, so the core count is inert."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with mock.patch("daythread.bench.os.cpu_count", return_value=6), \
                    self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=lambda: (3.2, 3.0, 2.8))
        self.assertIn("idle threshold 2.00", str(ctx.exception))

    def test_idle_host_refuses_the_five_minute_window(self):
        """The blind spot: a quiet minute on a host saturated for five (#177)."""
        message = ("baseline update refused: host load average 1.90 (5-min 30.00) "
                   "exceeds the idle threshold 2.00")
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            path = _write_baseline(repo)
            sha_before, files_before = self._snapshot(path)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=lambda: (1.9, 30.0, 30.0))
            sha_after, files_after = self._snapshot(path)
        self.assertEqual(str(ctx.exception), message)
        self.assertEqual(sha_before, sha_after)
        self.assertEqual(files_before, files_after)

    def test_idle_host_motivating_measurement_names_both_readings(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=lambda: (2.05, 12.31, 26.92))
        message = str(ctx.exception)
        self.assertIn("2.05", message)
        self.assertIn("12.31", message)
        self.assertIn("idle threshold 2.00", message)

    def test_idle_host_second_window_cannot_hide_an_unreadable_value(self):
        non_finite = ("baseline update refused: load average is not a finite number, "
                      "so the host's state cannot be verified")
        not_a_number = ("baseline update refused: load average reading is not a number, "
                        "so the host's state cannot be verified")
        empty = ("baseline update refused: load average reading is empty, "
                 "so the host's state cannot be verified")
        cases = {
            "nan in 5-min": (lambda: (0.1, float("nan"), 0.1), non_finite),
            "inf in 5-min": (lambda: (0.1, float("inf"), 0.1), non_finite),
            "non-numeric 5-min": (lambda: (0.1, "abc", 0.1), not_a_number),
            "single figure": (lambda: (0.1,), empty),
            "two figures": (lambda: (0.1, 0.1), empty),
            "none in 5-min": (lambda: (0.1, None, 0.1), empty),
        }
        for label, (reader, message) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                repo = _repo(tmp)
                path = _write_baseline(repo)
                sha_before, files_before = self._snapshot(path)
                with self.assertRaises(bench.BenchBaselineError) as ctx:
                    bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                          load_reader=reader)
                sha_after, files_after = self._snapshot(path)
                self.assertEqual(str(ctx.exception), message, label)
                self.assertEqual(sha_before, sha_after, label)
                self.assertEqual(files_before, files_after, label)

    def test_idle_host_floor_is_unchanged_by_the_second_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            bench.update_baseline("memory", _summary(p50=41.0), root=repo, explicit=True,
                                  load_reader=lambda: (1.99, 1.99, 1.99))
            written = bench.load_baseline("memory", root=repo)
        self.assertEqual(written["metrics"]["p50_ms"], 41.0)
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=lambda: (2.01, 0.1, 0.1))
        self.assertIn("2.01", str(ctx.exception))

    def test_idle_host_unreadable_load_names_the_cause(self):
        """#176: the three causes must not collapse into the platform message."""
        def refuses():
            raise OSError("no load average here")

        platform = ("baseline update refused: cannot read load average on this platform, "
                    "so the host's state cannot be verified")
        empty = ("baseline update refused: load average reading is empty, "
                 "so the host's state cannot be verified")
        not_a_number = ("baseline update refused: load average reading is not a number, "
                        "so the host's state cannot be verified")
        non_finite = ("baseline update refused: load average is not a finite number, "
                      "so the host's state cannot be verified")
        cases = {
            "OSError": (refuses, platform),
            "empty tuple": (lambda: (), empty),
            "None reading": (lambda: (None,), empty),
            "non-numeric": (lambda: ("abc", 0.1, 0.0), not_a_number),
            "NaN": (lambda: (float("nan"), 0.0, 0.0), non_finite),
            "inf": (lambda: (float("inf"), 0.0, 0.0), non_finite),
        }
        self.assertEqual(len({text for _, text in cases.values()}), 4)
        for label, (reader, message) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                repo = _repo(tmp)
                path = _write_baseline(repo)
                sha_before, files_before = self._snapshot(path)
                with self.assertRaises(bench.BenchBaselineError) as ctx:
                    bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                          load_reader=reader)
                sha_after, files_after = self._snapshot(path)
                self.assertEqual(str(ctx.exception), message, label)
                self.assertEqual(sha_before, sha_after, label)
                self.assertEqual(files_before, files_after, label)

    def test_idle_host_guard_keeps_existing_refusals_first(self):
        busy = lambda: (99.0, 99.0, 99.0)  # noqa: E731
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=False,
                                      load_reader=busy)
            self.assertEqual(str(ctx.exception),
                             "baseline update refused: pass --update-baseline explicitly")
            (repo / "dirty.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True,
                                      load_reader=busy)
            self.assertEqual(str(ctx.exception),
                             "baseline update refused: working tree is not clean "
                             "(commit or stash first)")


class CliContractTest(unittest.TestCase):
    def test_json_output_stays_one_document(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "memory.json"
            path.write_text(json.dumps(_baseline()), encoding="utf-8")
            with mock.patch("daythread.cli.bench.run_bench", return_value=_summary()), \
                    mock.patch("daythread.cli.bench._baseline_path", return_value=path), \
                    mock.patch("daythread.cli.bench.load_baseline", return_value=_baseline()):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory", "--baseline"])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertTrue(doc["pass"])
        self.assertEqual(doc["gate"], {"pass": True, "suite_failed": False,
                                       "same_host": True, "blocking": [], "warnings": [],
                                       "mismatches": [], "checks": doc["gate"]["checks"]})
        self.assertIn("baseline: OK", err)

    def test_a_failed_suite_sets_the_field_and_pins_the_abort_sentence(self):
        # AC2: one test, two reds. Reword the CLI sentence without moving the field and the
        # first assertion fails; move the field without rewording and the second one does.
        failing = _summary(**{"pass": False}, scenarios=[
            {"name": "broken", "pass": False, "errors": 1, "error_rate": 1.0}])
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "memory.json"
            path.write_text(json.dumps(_baseline()), encoding="utf-8")
            with mock.patch("daythread.cli.bench.run_bench", return_value=failing), \
                    mock.patch("daythread.cli.bench._baseline_path", return_value=path), \
                    mock.patch("daythread.cli.bench.load_baseline", return_value=_baseline()):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory", "--baseline"])
        self.assertEqual(code, 1)
        self.assertEqual(err.strip().splitlines()[-1], "error: bench suite failed: broken")
        self.assertIs(json.loads(out)["gate"]["suite_failed"], True)

    def test_a_cross_host_run_warns_and_stays_green_on_a_feature_branch(self):
        # A laptop cannot reproduce the CI runner's wall clock, so the mismatch is named
        # and the relative bands go advisory; the SLO still decides.
        baseline = _baseline(environment=dict(ENV, python="3.11.0"))
        passing = _summary(p50=120.0, scenarios=[{"name": "ok", "pass": True}])
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "memory.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            with mock.patch("daythread.cli.bench.run_bench", return_value=passing), \
                    mock.patch("daythread.cli.bench._baseline_path", return_value=path), \
                    mock.patch("daythread.cli.bench.load_baseline", return_value=baseline), \
                    mock.patch("daythread.cli.bench.provenance_decision",
                               return_value={"exit_code": 0, "release": False,
                                             "branch": "feature/x",
                                             "message": "baseline provenance mismatch "
                                                        "on feature branch feature/x: "
                                                        "environment.python"}):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory", "--baseline"])
        self.assertEqual(code, 0)
        self.assertIn("baseline provenance mismatch", err)
        doc = json.loads(out)
        self.assertIs(doc["gate"]["suite_failed"], False)
        self.assertIs(doc["gate"]["same_host"], False)
        self.assertEqual(doc["gate"]["blocking"], [])
        self.assertEqual(doc["gate"]["warnings"], ["p50_ms"])

    def test_a_cross_host_run_still_fails_closed_on_a_release_branch(self):
        baseline = _baseline(environment=dict(ENV, python="3.11.0"))
        passing = _summary(scenarios=[{"name": "ok", "pass": True}])
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "memory.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            with mock.patch("daythread.cli.bench.run_bench", return_value=passing), \
                    mock.patch("daythread.cli.bench._baseline_path", return_value=path), \
                    mock.patch("daythread.cli.bench.load_baseline", return_value=baseline), \
                    mock.patch("daythread.cli.bench.provenance_decision",
                               return_value={"exit_code": 1, "release": True,
                                             "branch": "main",
                                             "message": "baseline provenance mismatch "
                                                        "on release branch main: fail closed"}):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory", "--baseline"])
        self.assertEqual(code, 1)
        self.assertIn("baseline provenance mismatch", err)

    def test_relative_delta_blocks_in_the_document(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "memory.json"
            path.write_text(json.dumps(_baseline()), encoding="utf-8")
            with mock.patch("daythread.cli.bench.run_bench", return_value=_summary(p50=120.0)), \
                    mock.patch("daythread.cli.bench._baseline_path", return_value=path), \
                    mock.patch("daythread.cli.bench.load_baseline", return_value=_baseline()):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory", "--baseline"])
        doc = json.loads(out)
        self.assertEqual(code, 1)
        self.assertFalse(doc["pass"])
        self.assertFalse(doc["gate"]["pass"])
        self.assertEqual(doc["gate"]["blocking"], ["p50_ms"])
        self.assertEqual(doc["gate"]["warnings"], [])
        self.assertEqual(doc["gate"]["checks"][0]["delta"], 0.2)
        self.assertIn("baseline breach: p50_ms", err)

    def test_slo_breach_document_and_exit_agree(self):
        baseline = _baseline(thresholds={"relative_delta": dict(BANDS),
                                         "slo": {"p95_ms": 104.0}})
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "memory.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            with mock.patch("daythread.cli.bench.run_bench", return_value=_summary(p95=105.0)), \
                    mock.patch("daythread.cli.bench._baseline_path", return_value=path), \
                    mock.patch("daythread.cli.bench.load_baseline", return_value=baseline):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory", "--baseline"])
        doc = json.loads(out)
        self.assertEqual(code, 1)
        self.assertFalse(doc["pass"])
        self.assertFalse(doc["gate"]["pass"])
        self.assertIn("baseline breach: p95_ms", err)

    def test_baseline_flags_require_suite(self):
        with tempfile.TemporaryDirectory() as home:
            code, out, err = run_cli(["--home", home, "bench", "--update-baseline"])
        self.assertNotEqual(code, 0)
        self.assertIn("--suite", err)
        self.assertNotIn("Daythread Bench v0", out)


class MissingBaselineTest(unittest.TestCase):
    def test_release_branch_fails_closed_and_feature_branch_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            release = bench.baseline_missing_decision(repo)
            _git(repo, "checkout", "-q", "-b", "feature/x")
            feature = bench.baseline_missing_decision(repo)
        self.assertEqual(release["exit_code"], 1)
        self.assertTrue(release["release"])
        self.assertIn("fail closed", release["message"])
        self.assertEqual(feature["exit_code"], 0)
        self.assertFalse(feature["release"])
        self.assertIn("warn and continue", feature["message"])

    def test_cli_exit_follows_the_branch_policy(self):
        failing = {"missing": True, "branch": "main", "release": True, "exit_code": 1,
                   "message": "missing baseline on release branch main: fail closed"}
        warning = dict(failing, branch="feature/x", release=False, exit_code=0,
                       message="missing baseline on feature branch feature/x: warn and continue")
        for decision, expected, text in ((failing, 1, "fail closed"),
                                         (warning, 0, "warn and continue")):
            with tempfile.TemporaryDirectory() as home, \
                    mock.patch("daythread.cli.bench._baseline_path") as path_mock, \
                    mock.patch("daythread.cli.bench.baseline_missing_decision",
                               return_value=decision):
                path_mock.return_value = Path(home) / "missing.json"
                code, _, err = run_cli(["--home", home, "--json", "bench", "--suite", "memory",
                                        "--baseline"])
            self.assertEqual(code, expected)
            self.assertIn(text, err)

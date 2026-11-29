import json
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
           "thresholds": {"relative_delta": dict(BANDS), "slo": {}},
           "metrics": {"p50_ms": 100.0, "p95_ms": 100.0, "p99_ms": 100.0, "error_rate": 0.0}}
    return dict(doc, **overrides)


def _summary(p50=100.0, p95=100.0, p99=100.0, error_rate=0.0, **provenance):
    summary = {"seed": 1, "repeat": 1, "warmup": 0, "environment": dict(ENV), "pass": True,
               "scenarios": [], "suite_metrics": {"p50_ms": p50, "p95_ms": p95, "p99_ms": p99,
                                                 "error_rate": error_rate}}
    return dict(summary, **provenance)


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
        for key in ("metrics", "thresholds", "environment", "seed", "repeat", "warmup"):
            self.assertIn(key, doc)
        self.assertNotIn("git", doc)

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
        self.assertEqual(over["warnings"], ["p95_ms"])
        self.assertEqual(over["blocking"], [])
        self.assertTrue(over["pass"])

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

    def test_provenance_mismatch_is_named_and_blocks(self):
        cases = (("seed", 7, "seed"), ("repeat", 3, "repeat"),
                 ("environment", dict(ENV, cpu_count=8), "environment.cpu_count"),
                 ("environment", dict(ENV, cpu_model="other-cpu"), "environment.cpu_model"))
        for key, wrong, field in cases:
            verdict = bench.evaluate_baseline(_summary(**{key: wrong}), _baseline())
            self.assertFalse(verdict["pass"], key)
            self.assertIn(field, " ".join(verdict["mismatches"]), key)


class UpdateGuardTest(unittest.TestCase):
    def test_refuses_without_the_explicit_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=False)
        self.assertIn("--update-baseline", str(ctx.exception))

    def test_refuses_with_a_dirty_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            (repo / "dirty.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(), root=repo, explicit=True)
        self.assertIn("not clean", str(ctx.exception))

    def test_clean_tree_update_rewrites_only_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            path = _write_baseline(repo)
            before = json.loads(path.read_text(encoding="utf-8"))
            bench.update_baseline("memory", _summary(p50=42.0, p95=43.0, p99=44.0), root=repo,
                                  explicit=True)
            after = json.loads(path.read_text(encoding="utf-8"))
        changed = {key for key in before if before[key] != after[key]}
        self.assertEqual(changed, {"metrics"})
        self.assertEqual(after["metrics"]["p50_ms"], 42.0)

    def test_refuses_an_update_from_another_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = _repo(tmp)
            _write_baseline(repo)
            with self.assertRaises(bench.BenchBaselineError) as ctx:
                bench.update_baseline("memory", _summary(seed=7), root=repo, explicit=True)
        self.assertIn("provenance mismatch", str(ctx.exception))
        self.assertIn("seed", str(ctx.exception))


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
        self.assertEqual(doc["gate"], {"pass": True, "warnings": [], "mismatches": [],
                                       "checks": doc["gate"]["checks"]})
        self.assertIn("baseline: OK", err)

    def test_relative_delta_is_advisory_in_the_document(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home) / "memory.json"
            path.write_text(json.dumps(_baseline()), encoding="utf-8")
            with mock.patch("daythread.cli.bench.run_bench", return_value=_summary(p50=120.0)), \
                    mock.patch("daythread.cli.bench._baseline_path", return_value=path), \
                    mock.patch("daythread.cli.bench.load_baseline", return_value=_baseline()):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory", "--baseline"])
        doc = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(doc["pass"])
        self.assertEqual(doc["gate"]["warnings"], ["p50_ms"])
        self.assertEqual(doc["gate"]["checks"][0]["delta"], 0.2)
        self.assertIn("relative delta above the band in p50_ms", err)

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

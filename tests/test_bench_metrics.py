"""Bench metrics tests.

The bench harness pins the scenario child's ``PYTHONHASHSEED`` to ``0`` in one
place (`bench.scenario_env`, constant `bench.PINNED_HASH_SEED`). Keep that pin
and the canonical key sort in `bench.deterministic_projection`: the
cross-process test below is what turns removing either one into a red test
instead of a suite that stays green by luck (#154).
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import bench
from daythread.cli import main


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _payload(name, **overrides):
    data = {"format": bench.SCENARIO_FORMAT, "name": name, "suite": "memory",
            "seed": {"facts": [], "tasks": [], "calendar": [], "signals": [],
                     "connector_items": [], "webhooks": []},
            "steps": [{"tool": "memory.search", "args": {"query": "x"}}],
            "expect": {"run_states": ["completed"]}}
    data.update(overrides)
    return data


def _write(root, name, payload):
    directory = Path(root) / "memory"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")


class PercentileTest(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        samples = [float(value) for value in range(1, 101)]
        self.assertEqual(bench._percentile(samples, 50), 50.0)
        self.assertEqual(bench._percentile(samples, 95), 95.0)
        self.assertEqual(bench._percentile(samples, 99), 99.0)
        self.assertEqual(bench._percentile([7.0], 99), 7.0)
        self.assertEqual(bench._percentile([], 50), 0.0)


class SummaryTest(unittest.TestCase):
    def test_deterministic_projection_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.json", _payload("a"))
            first = bench.run_bench("memory", seed=7, repeat=2, warmup=1, root=Path(tmp))
            second = bench.run_bench("memory", seed=7, repeat=2, warmup=1, root=Path(tmp))
        self.assertIn("durations_ms", first["scenarios"][0])
        stripped = bench.deterministic_projection(first)
        self.assertNotIn("durations_ms", stripped["scenarios"][0])
        self.assertNotIn("p95_ms", stripped["scenarios"][0])
        self.assertNotIn("generated_at", stripped)
        self.assertEqual(json.dumps(stripped, sort_keys=True),
                         json.dumps(bench.deterministic_projection(second), sort_keys=True))

    def test_scenario_env_pins_the_hash_seed_in_one_place(self):
        pinned = bench.scenario_env(Path("/tmp/bench-home"), base={"PYTHONHASHSEED": "12345"})
        self.assertEqual(pinned["PYTHONHASHSEED"], bench.PINNED_HASH_SEED)
        self.assertEqual(pinned["PYTHONHASHSEED"], "0")
        self.assertEqual(bench.scenario_env(Path("/tmp/bench-home"), base={})["PYTHONHASHSEED"],
                         "0")
        overridden = bench.scenario_env(Path("/tmp/bench-home"), base={}, hash_seed=12345)
        self.assertEqual(overridden["PYTHONHASHSEED"], "12345")

    def test_deterministic_projection_normalises_key_order(self):
        first = {"beta": 1, "alpha": {"y": 2, "x": 1}}
        second = {}
        second["alpha"] = {}
        second["alpha"]["x"] = 1
        second["alpha"]["y"] = 2
        second["beta"] = 1
        self.assertEqual(json.dumps(bench.deterministic_projection(first)),
                         json.dumps(bench.deterministic_projection(second)))

    def test_deterministic_projection_is_byte_identical_across_processes(self):
        repo_root = Path(bench.__file__).resolve().parents[1]
        script = (
            "import json, sys\n"
            "from daythread import bench\n"
            "summary = bench.run_bench('memory', seed=7, repeat=2, warmup=0,\n"
            "                          root=sys.argv[1], hash_seed=int(sys.argv[2]))\n"
            "sys.stdout.write(json.dumps(bench.deterministic_projection(summary)))\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.json", _payload("a"))
            outputs = []
            for hash_seed in ("0", "12345"):
                env = dict(os.environ)
                env["PYTHONHASHSEED"] = hash_seed
                proc = subprocess.run(
                    [sys.executable, "-c", script, tmp, hash_seed], cwd=str(repo_root),
                    env=env, capture_output=True, text=True, check=True)
                outputs.append(proc.stdout)
        self.assertIn('"scenarios"', outputs[0])
        self.assertEqual(outputs[0], outputs[1])

    def test_summary_carries_contract_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.json", _payload("a"))
            summary = bench.run_bench("memory", seed=3, repeat=2, warmup=1, root=Path(tmp))
        self.assertEqual(summary["format"], "daythread.bench.summary.v1")
        self.assertEqual(summary["version"], 1)
        self.assertEqual((summary["seed"], summary["repeat"], summary["warmup"]), (3, 2, 1))
        self.assertEqual(sorted(summary["environment"]),
                         ["cpu_count", "cpu_model", "platform", "python"])
        self.assertRegex(summary["environment"]["python"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(len(summary["scenarios"]), 1)
        self.assertIn("error_rate", summary["scenarios"][0])
        self.assertEqual(summary["suite_metrics"]["runs"], 2)
        self.assertEqual(summary["scenarios"][0]["timeout_ms"], bench.DEFAULT_SCENARIO_TIMEOUT_MS)
        self.assertFalse(summary["scenarios"][0]["timeout_clamped"])
        self.assertTrue(summary["pass"])

    def test_shipped_suite_summary_carries_git_sha(self):
        if shutil.which("git") is None:
            self.skipTest("git executable is not installed; cannot build a checkout fixture")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "a.json", _payload("a"))
            git = ["git", "-C", tmp, "-c", "user.name=Daythread Bench",
                   "-c", "user.email=bench@daythread.invalid"]
            subprocess.run(git + ["init", "-q"], check=True, capture_output=True)
            (root / "seed.txt").write_text("bench fixture\n", encoding="utf-8")
            subprocess.run(git + ["add", "seed.txt"], check=True, capture_output=True)
            subprocess.run(git + ["commit", "-q", "-m", "bench fixture"],
                           check=True, capture_output=True)
            head = subprocess.run(git + ["rev-parse", "HEAD"], check=True,
                                  capture_output=True, text=True).stdout.strip()
            summary = bench.run_bench("memory", seed=1, repeat=1, warmup=0, root=root)
        self.assertRegex(summary["git"].get("sha") or "", r"^[0-9a-f]{40}$")
        self.assertEqual(summary["git"]["sha"], head)

    def test_shipped_suite_summary_states_reason_without_a_git_checkout(self):
        if shutil.which("git") is None:
            self.skipTest("git executable is not installed; cannot distinguish exit 128")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "a.json", _payload("a"))
            summary = bench.run_bench("memory", seed=1, repeat=1, warmup=0, root=root)
        self.assertIsNone(summary["git"].get("sha"))
        self.assertIn("not a git checkout", summary["git"].get("reason") or "")

    def test_missing_git_sha_states_the_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            info = bench._git_sha(Path(tmp))
        self.assertIsNone(info["sha"])
        self.assertIn("not a git checkout", info["reason"])

    def test_scenario_timeout_above_the_ceiling_is_rejected_at_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "slow.json", _payload("slow", timeout_ms=86400000))
            with self.assertRaises(bench.BenchScenarioError) as ctx:
                bench.load_scenarios("memory", root=Path(tmp))
        self.assertIn("timeout_ms", str(ctx.exception))
        self.assertIn(str(bench.MAX_SCENARIO_TIMEOUT_MS), str(ctx.exception))

    def test_caller_timeout_above_the_ceiling_is_clamped_and_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.json", _payload("a"))
            scenario = bench.load_scenarios("memory", root=Path(tmp))[0]
            clamped = bench.run_scenario(scenario, timeout_ms=86400000)
            normal = bench.run_scenario(scenario)
        self.assertTrue(clamped["pass"], clamped)
        self.assertTrue(clamped["timeout_clamped"])
        self.assertEqual(clamped["timeout_ms"], bench.MAX_SCENARIO_TIMEOUT_MS)
        self.assertFalse(normal["timeout_clamped"])
        self.assertEqual(normal["timeout_ms"], bench.DEFAULT_SCENARIO_TIMEOUT_MS)

    def test_crashing_scenario_is_recorded_and_suite_continues(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a-crash.json", _payload("crash", steps=[{"tool": "nope", "args": {}}]))
            _write(tmp, "b-green.json", _payload("green"))
            summary = bench.run_bench("memory", seed=1, repeat=2, warmup=0, root=Path(tmp))
        self.assertFalse(summary["pass"])
        by_name = {item["name"]: item for item in summary["scenarios"]}
        self.assertEqual(by_name["crash"]["errors"], 2)
        self.assertEqual(by_name["crash"]["error_rate"], 1.0)
        self.assertTrue(by_name["green"]["pass"])
        self.assertEqual(summary["suite_metrics"]["errors"], 2)


class BenchCliTest(unittest.TestCase):
    def test_json_exit_is_zero_for_a_passing_suite(self):
        with tempfile.TemporaryDirectory() as home:
            code, out, err = run_cli(["--home", home, "--json", "bench", "--suite", "memory",
                                      "--repeat", "1"])
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertEqual(summary["format"], "daythread.bench.summary.v1")
        self.assertTrue(summary["pass"])

    def test_json_exit_is_non_zero_when_a_scenario_fails(self):
        failing = {"format": bench.SUMMARY_FORMAT, "version": 1, "suite": "memory",
                   "seed": 0, "repeat": 1, "warmup": 0, "pass": False,
                   "environment": {"python": "3.12.0", "platform": "linux", "cpu_count": 1},
                   "git": {"sha": None, "reason": "not a git checkout (exit 128)"},
                   "generated_at": "2026-11-29T00:00:00Z",
                   "scenarios": [{"name": "broken", "pass": False, "errors": 1}],
                   "suite_metrics": {"runs": 1, "errors": 1, "error_rate": 1.0}}
        with tempfile.TemporaryDirectory() as home:
            with mock.patch("daythread.cli.bench.run_bench", return_value=failing):
                code, out, err = run_cli(["--home", home, "--json", "bench",
                                          "--suite", "memory"])
        self.assertNotEqual(code, 0)
        self.assertEqual(json.loads(out)["pass"], False)
        self.assertIn("broken", err)
        self.assertNotIn("Traceback", err)

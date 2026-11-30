from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import bench_gate  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


def _verdict(passed=True, warnings=None):
    return {"pass": passed, "warnings": warnings or [], "mismatches": [], "checks": [
        {"metric": "p50_ms", "baseline": 24.4, "observed": 25.0, "delta": 0.024,
         "verdict": "relative_delta" if warnings else "pass"},
        {"metric": "p95_ms", "baseline": 26.2, "observed": 26.9, "delta": 0.027,
         "verdict": "pass"},
    ]}


BASELINE = {"thresholds": {
    "relative_delta": {"p50_ms": 0.10, "p95_ms": 0.25, "p99_ms": 0.25},
    "slo": {"error_rate": 0.0, "p95_ms": 2000.0}}}


class MalformedBaselineTest(unittest.TestCase):
    def test_threshold_text_names_a_baseline_without_relative_delta(self):
        text = bench_gate._threshold_text({"thresholds": {}})
        self.assertIn("cannot judge", text)
        self.assertIn("relative_delta", text)

    def test_threshold_text_keeps_the_normal_case(self):
        self.assertIn("relative_delta p50_ms 10%", bench_gate._threshold_text(BASELINE))


class ProvenanceRuleTest(unittest.TestCase):
    def _mismatched(self, *fields):
        verdict = _verdict(passed=False)
        verdict["mismatches"] = list(fields) or [
            "environment.python (run 3.12.16, baseline 3.12.3)"]
        return verdict

    def test_provenance_mismatch_warns_on_a_feature_base(self):
        verdict = self._mismatched()
        self.assertTrue(bench_gate.suite_passed(1, verdict, "daythread/141-bench-d", ""))

    def test_provenance_mismatch_still_fails_closed_on_a_release_base(self):
        verdict = self._mismatched()
        self.assertFalse(bench_gate.suite_passed(1, verdict, "main", ""))

    def test_a_failing_suite_is_not_masked_by_a_provenance_warning(self):
        verdict = self._mismatched()
        self.assertFalse(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "error: bench suite failed: memory/load"))

    def test_an_slo_breach_is_not_masked_by_a_provenance_warning(self):
        verdict = self._mismatched()
        verdict["checks"][1]["verdict"] = "slo_breach"
        self.assertFalse(bench_gate.suite_passed(1, verdict, "daythread/141-bench-d", ""),
                         "the gate block has no `blocking` key; checks must decide")
        text = bench_gate.render_suite("memory", 1, verdict, BASELINE, "repro", "",
                                       branch="daythread/141-bench-d")
        self.assertIn("Verdict: **FAIL** (slo breach in p95_ms; provenance mismatch:", text)

    def test_render_names_both_environments_and_says_green_is_not_same_host(self):
        verdict = self._mismatched(
            "environment.cpu_count (run 4, baseline 16)",
            "environment.python (run 3.12.16, baseline 3.12.3)")
        text = bench_gate.render_suite("memory", 1, verdict, BASELINE, "repro", "",
                                       branch="daythread/141-bench-d")
        self.assertIn("PASS", text)
        self.assertIn("Provenance: **warning**", text)
        self.assertIn("run 4, baseline 16", text)
        self.assertIn("run 3.12.16, baseline 3.12.3", text)
        self.assertIn("does **not** mean same-host", text)
        self.assertNotIn("Verdict: **FAIL**", text)


class BranchRuleTest(unittest.TestCase):
    def test_release_branches_and_unknown_fail_closed(self):
        for name in ("main", "master", "release/0.25", ""):
            self.assertTrue(bench_gate.is_release_branch(name), name)
        for name in ("feat/x", "daythread/141-bench-d"):
            self.assertFalse(bench_gate.is_release_branch(name), name)

    def test_missing_baseline_blocks_on_release_and_warns_on_feature(self):
        release = bench_gate.missing_baseline("memory", "main", exists=False)
        self.assertTrue(release["blocked"])
        self.assertIn("fail closed", release["message"])
        feature = bench_gate.missing_baseline("memory", "feat/x", exists=False)
        self.assertFalse(feature["blocked"])
        self.assertIn("warn and continue", feature["message"])
        present = bench_gate.missing_baseline("memory", "main", exists=True)
        self.assertEqual((present["blocked"], present["message"]), (False, ""))


class GateDecisionTest(unittest.TestCase):
    def test_a_green_gate_needs_both_the_suite_and_the_verdict(self):
        self.assertTrue(bench_gate.suite_passed(0, _verdict()))
        self.assertFalse(bench_gate.suite_passed(1, _verdict()), "a failing suite cannot pass")
        self.assertFalse(bench_gate.suite_passed(0, _verdict(passed=False)))
        self.assertTrue(bench_gate.suite_passed(0, None), "no baseline: nothing to gate")

    def test_render_names_baseline_current_delta_threshold_and_command(self):
        text = bench_gate.render_suite("memory", 0, _verdict(), BASELINE,
                                       bench_gate.reproduce("memory", 7, 2, 0))
        self.assertIn("| metric | baseline | current | delta | verdict |", text)
        self.assertIn("| p50_ms | 24.4 | 25.0 |", text)
        self.assertIn("slo (blocking) error_rate 0.0, p95_ms 2000.0", text)
        self.assertIn("python3 -m daythread --json bench --suite memory"
                      " --repeat 7 --warmup 2 --seed 0 --baseline", text)
        self.assertIn("Verdict: **PASS**", text)

    def test_render_fails_on_an_slo_breach_and_keeps_advisory_deltas_advisory(self):
        breach = _verdict(passed=False)
        breach["checks"][1]["verdict"] = "slo_breach"
        text = bench_gate.render_suite("memory", 1, breach, BASELINE, "cmd")
        self.assertIn("Verdict: **FAIL** (slo breach in p95_ms)", text)
        advisory = bench_gate.render_suite("memory", 0, _verdict(warnings=["p50_ms"]),
                                           BASELINE, "cmd")
        self.assertIn("Verdict: **PASS** (advisory relative-delta in p50_ms)", advisory)
        self.assertIn("no baseline: the gate could not run",
                      bench_gate.render_suite("memory", 0, None, None, "cmd"))


class CliRunTest(unittest.TestCase):
    def test_run_cli_calls_the_command_a_laptop_runs_and_parses_stdout(self):
        seen = {}

        def runner(command, **kwargs):
            seen.update(command=command, cwd=kwargs.get("cwd"))
            return types.SimpleNamespace(
                returncode=0, stdout=json.dumps({"pass": True, "gate": _verdict()}),
                stderr="baseline: OK")

        result = bench_gate.run_cli("safety", 7, 2, 0, runner=runner)
        command = seen["command"]
        self.assertEqual((result["returncode"], result["summary"]["gate"]["pass"]), (0, True))
        self.assertEqual(command[1:3], ["-m", "daythread"])
        self.assertLess(command.index("--json"), command.index("bench"),
                        "--json is a root flag, not a bench flag")
        self.assertEqual((command[-1], seen["cwd"]), ("--baseline", str(REPO)))

    def test_run_cli_reports_unparseable_output_as_no_summary(self):
        def runner(command, **kwargs):
            return types.SimpleNamespace(returncode=2, stdout="not json", stderr="boom")

        result = bench_gate.run_cli("memory", 7, 2, 0, runner=runner)
        self.assertEqual((result["summary"], result["returncode"]), (None, 2))


class GuardProbeTest(unittest.TestCase):
    """The CI-path assertion: a scenario cannot reach the network or the real home."""

    def test_every_probe_is_refused_by_the_scenario_guard(self):
        from daythread import bench

        probes = bench_gate.guard_probes(bench.run_scenario,
                                         Path(tempfile.gettempdir()).resolve())
        self.assertEqual([item["probe"] for item in probes], list(bench_gate.PROBES))
        for item in probes:
            self.assertTrue(item["refused"], item)
            self.assertTrue(item["in_temp_root"], item)
        self.assertIn("socket access", probes[1]["error"])
        self.assertIn("read outside temp home", probes[0]["error"])
        self.assertIn("write outside temp home", probes[2]["error"])


if __name__ == "__main__":
    unittest.main()


class WorkflowBranchTest(unittest.TestCase):
    """The gate must be told what it measures, not what the PR merges into."""

    def test_the_workflow_passes_the_head_ref_not_the_base_ref(self):
        workflow = (REPO / ".github" / "workflows" / "bench-gate.yml").read_text()
        self.assertIn('GITHUB_HEAD_REF: ${{ github.head_ref }}', workflow)
        self.assertIn('GITHUB_HEAD_REF:-$GITHUB_REF_NAME', workflow)
        self.assertNotIn('--branch "$GITHUB_BASE_REF"', workflow)

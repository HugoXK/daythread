from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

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
        self.assertTrue(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "", summary={"scenarios": [{"pass": True}]}))

    def test_provenance_mismatch_still_fails_closed_on_a_release_base(self):
        verdict = self._mismatched()
        self.assertFalse(bench_gate.suite_passed(1, verdict, "main", ""))

    def test_a_repeat_mismatch_is_advisory_on_a_feature_branch(self):
        # A sample-size mismatch is one provenance field: the same tree must not turn it into
        # a red relative band on a PR, because the band belongs to the recording host.
        verdict = self._mismatched("repeat (run 20, baseline 7)")
        passed, label = bench_gate.decide(
            0, verdict, "daythread/49-bench-v1", summary={"scenarios": [{"pass": True}]})
        self.assertTrue(passed)
        self.assertEqual(label, "provenance_advisory")

    def test_a_repeat_mismatch_fails_closed_on_main(self):
        verdict = self._mismatched("repeat (run 20, baseline 7)")
        passed, label = bench_gate.decide(
            0, verdict, "main", summary={"scenarios": [{"pass": True}]})
        self.assertFalse(passed)
        self.assertEqual(label, "provenance_release")

    def test_a_failing_suite_is_not_masked_by_a_provenance_warning(self):
        verdict = self._mismatched()
        self.assertFalse(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "error: bench suite failed: memory/load",
            summary={"scenarios": [{"pass": True}, {"pass": False}]}))

    def test_an_slo_breach_is_not_masked_by_a_provenance_warning(self):
        verdict = self._mismatched()
        verdict["checks"][1]["verdict"] = "slo_breach"
        self.assertFalse(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "",
            summary={"scenarios": [{"pass": True}]}),
            "the gate block has no `blocking` key; checks must decide")
        text = bench_gate.render_suite("memory", 1, verdict, BASELINE, "repro", "",
                                       branch="daythread/141-bench-d",
                                       summary={"scenarios": [{"pass": True}]})
        self.assertIn("Verdict: **FAIL** (slo breach in p95_ms", text)

    def test_the_verdict_does_not_depend_on_the_cli_wording(self):
        # The CLI may reword its abort; the scenario flags, not the prose, decide.
        verdict = self._mismatched()
        self.assertFalse(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "error: benchmark crashed unexpectedly",
            summary={"scenarios": [{"pass": False}]}))

    def test_a_provenance_abort_with_every_scenario_passing_still_passes(self):
        verdict = self._mismatched()
        self.assertTrue(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "error: baseline provenance mismatch: x",
            summary={"scenarios": [{"pass": True}, {"pass": True}]}))

    def test_a_nonzero_exit_with_no_summary_never_reads_as_success(self):
        verdict = self._mismatched()
        self.assertFalse(bench_gate.suite_passed(1, verdict, "daythread/141-bench-d", "boom"))
        self.assertFalse(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "boom", summary={"scenarios": []}))

    def test_an_explicit_suite_failed_field_wins_over_inference(self):
        verdict = self._mismatched()
        verdict["suite_failed"] = True
        self.assertFalse(bench_gate.suite_passed(
            1, verdict, "daythread/141-bench-d", "", summary={"scenarios": [{"pass": True}]}))

    def test_render_names_both_environments_and_says_green_is_not_same_host(self):
        verdict = self._mismatched(
            "environment.cpu_count (run 4, baseline 16)",
            "environment.python (run 3.12.16, baseline 3.12.3)")
        text = bench_gate.render_suite("memory", 1, verdict, BASELINE, "repro", "",
                                       branch="daythread/141-bench-d",
                                       summary={"scenarios": [{"pass": True}]})
        self.assertIn("PASS", text)
        self.assertIn("Provenance: **warning**", text)
        self.assertIn("run 4, baseline 16", text)
        self.assertIn("run 3.12.16, baseline 3.12.3", text)
        self.assertIn("does **not** mean same-host", text)
        self.assertNotIn("Verdict: **FAIL**", text)


class DecidedByTest(unittest.TestCase):
    """AC3: the artifact and the rendered summary name the signal that decided the run."""

    def _mismatched(self):
        verdict = _verdict(passed=False)
        verdict["mismatches"] = ["environment.python (run 3.12.16, baseline 3.12.3)"]
        return verdict

    def test_decide_names_the_signal_for_every_rule(self):
        feature = "daythread/194-bench-gate-field"
        self.assertEqual(bench_gate.decide(0, _verdict(), feature, summary={}),
                         (True, "ok"))
        breach = _verdict()
        breach["checks"][1]["verdict"] = "slo_breach"
        relative = _verdict(passed=False)
        relative["checks"][0]["verdict"] = "relative_delta"
        relative["blocking"] = ["p50_ms"]
        relative["warnings"] = ["p50_ms"]
        self.assertEqual(bench_gate.decide(1, breach, feature), (False, "slo_breach"))
        self.assertEqual(bench_gate.decide(
            1, _verdict(passed=False), feature, summary={"scenarios": [{"pass": False}]}),
            (False, "suite_failed"))
        mismatched = self._mismatched()
        self.assertEqual(bench_gate.decide(
            1, mismatched, feature, summary={"scenarios": [{"pass": True}]}),
            (True, "provenance_advisory"))
        self.assertEqual(bench_gate.decide(
            1, mismatched, "main", summary={"scenarios": [{"pass": True}]}),
            (False, "provenance_release"))
        explicit = self._mismatched()
        explicit["suite_failed"] = True
        self.assertEqual(bench_gate.decide(
            1, explicit, feature, summary={"scenarios": [{"pass": True}]}),
            (False, "suite_failed"))

    def test_the_label_and_the_verdict_cannot_disagree(self):
        feature = "daythread/194-bench-gate-field"
        mismatched = self._mismatched()
        for summary in ({"scenarios": [{"pass": True}]}, {"scenarios": [{"pass": False}]},
                        {"scenarios": []}, None):
            passed, _ = bench_gate.decide(1, mismatched, feature, summary=summary)
            self.assertEqual(passed, bench_gate.suite_passed(
                1, mismatched, feature, "error: bench suite failed: memory", summary=summary))

    def test_the_decision_never_reads_the_wording(self):
        verdict = self._mismatched()
        summary = {"scenarios": [{"pass": True}, {"pass": False}]}
        decisions = {bench_gate.suite_passed(1, verdict, "daythread/194-x", stderr,
                                             summary=summary)
                     for stderr in ("", "error: benchmark crashed unexpectedly",
                                    "error: bench suite failed: memory")}
        self.assertEqual(decisions, {False})

    def test_the_rendered_summary_names_the_same_value(self):
        text = bench_gate.render_suite("memory", 1, self._mismatched(), BASELINE, "repro", "",
                                       branch="daythread/194-x",
                                       summary={"scenarios": [{"pass": True}]})
        self.assertIn("Decided by: `provenance_advisory`", text)
        failed = _verdict(passed=False)
        text = bench_gate.render_suite("memory", 1, failed, BASELINE, "repro", "",
                                       summary={"scenarios": [{"name": "broken", "pass": False}]})
        self.assertIn("Decided by: `suite_failed`", text)
        self.assertIn("suite failed in broken", text)

    def test_the_recorded_payload_names_it_per_suite_and_at_run_level(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_file = root / "memory.json"
            baseline_file.write_text(json.dumps(BASELINE), encoding="utf-8")
            summary = {"pass": True, "gate": _verdict(),
                       "scenarios": [{"name": "ok", "pass": True}]}
            result = {"command": ["python3", "-m", "daythread"], "returncode": 0,
                      "summary": summary, "stderr": ""}
            probes = [{"probe": "path", "refused": True, "error": "BenchGuardError: x",
                       "home": str(root / "home"), "in_temp_root": True}]
            out = root / "out"
            with mock.patch.dict(os.environ, {"HOME": str(root)}), \
                    mock.patch.object(bench_gate, "baseline_path", return_value=baseline_file), \
                    mock.patch.object(bench_gate, "run_cli", return_value=result), \
                    mock.patch.object(bench_gate, "guard_probes", return_value=probes):
                code = bench_gate.main(["--suite", "memory", "--out", str(out)])
            payload = json.loads((out / "bench-gate.json").read_text(encoding="utf-8"))
            text = (out / "bench-gate.json").read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertEqual(payload["suites"]["memory"]["decided_by"], "ok")
        self.assertEqual(payload["decided_by"], "ok")
        self.assertIn('"decided_by": "ok"', text)

    def test_run_level_decided_by_names_baseline_changes_and_guard_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_file = root / "memory.json"
            baseline_file.write_text(json.dumps(BASELINE), encoding="utf-8")
            summary = {"pass": True, "gate": _verdict(),
                       "scenarios": [{"name": "ok", "pass": True}]}
            result = {"command": ["python3", "-m", "daythread"], "returncode": 0,
                      "summary": summary, "stderr": ""}
            good = [{"probe": "path", "refused": True, "error": "BenchGuardError: x",
                     "home": str(root / "home"), "in_temp_root": True}]
            bad = [dict(good[0], refused=False, error="")]
            cases = (
                (["--baseline-changes", "bench/baselines/memory.json"], good,
                 "baseline_changes", 1),
                (["--baseline-changes", ""], bad, "guard_probe", 1),
            )
            for extra, probes, expected, expected_code in cases:
                out = root / ("out-" + expected)
                with mock.patch.dict(os.environ, {"HOME": str(root)}), \
                        mock.patch.object(bench_gate, "baseline_path",
                                          return_value=baseline_file), \
                        mock.patch.object(bench_gate, "run_cli", return_value=result), \
                        mock.patch.object(bench_gate, "guard_probes", return_value=probes):
                    code = bench_gate.main(["--suite", "memory", "--out", str(out), *extra])
                payload = json.loads((out / "bench-gate.json").read_text(encoding="utf-8"))
                self.assertEqual(code, expected_code, expected)
                self.assertEqual(payload["decided_by"], expected)


class BranchRuleTest(unittest.TestCase):
    def test_release_branches_and_unknown_fail_closed(self):
        for name in ("main", "master", "release/0.25", ""):
            self.assertTrue(bench_gate.is_release_branch(name), name)
        for name in ("feat/x", "daythread/141-bench-d"):
            self.assertFalse(bench_gate.is_release_branch(name), name)

    def test_missing_baseline_fails_closed_on_every_run(self):
        # The job measures the PR head, so a "release branch" never happens there; a split
        # rule would mean "delete the baseline and the gate is green".
        for suite in ("memory", "safety"):
            missing = bench_gate.missing_baseline(suite, exists=False)
            self.assertTrue(missing["blocked"])
            self.assertIn("fail closed", missing["message"])
        present = bench_gate.missing_baseline("memory", exists=True)
        self.assertEqual((present["blocked"], present["message"]), (False, ""))

    def test_a_pull_request_that_touches_a_baseline_fails_the_gate(self):
        self.assertEqual(bench_gate.baseline_changes_failure([]), "")
        message = bench_gate.baseline_changes_failure(["bench/baselines/safety.json"])
        self.assertIn("bench/baselines/safety.json", message)
        self.assertIn("cannot approve itself", message)


class GateDefaultsTest(unittest.TestCase):
    def test_the_gate_and_the_package_agree_on_the_recorded_sample(self):
        from daythread import bench

        self.assertEqual(bench_gate.DEFAULT_REPEAT, bench.DEFAULT_REPEAT)
        self.assertEqual(bench_gate.DEFAULT_WARMUP, bench.DEFAULT_WARMUP)
        self.assertEqual(bench_gate.DEFAULT_SEED, bench.DEFAULT_SEED)
        # The gate measures at the sample the checked-in baselines recorded, so the recording
        # host is like-for-like and its relative band can still block. A 20-sample re-record
        # moves the metrics and is its own data-only change.
        for suite in bench.SUITES + (bench.ALL_SUITE,):
            with self.subTest(suite=suite):
                baseline = bench.load_baseline(suite)
                self.assertEqual(bench_gate.DEFAULT_REPEAT, baseline["repeat"])
                self.assertEqual(bench_gate.DEFAULT_WARMUP, baseline["warmup"])
                self.assertEqual(bench_gate.DEFAULT_SEED, baseline["seed"])


class GateDecisionTest(unittest.TestCase):
    def test_a_green_gate_needs_both_the_suite_and_the_verdict(self):
        self.assertTrue(bench_gate.suite_passed(0, _verdict()))
        self.assertFalse(bench_gate.suite_passed(1, _verdict()), "a failing suite cannot pass")
        self.assertFalse(bench_gate.suite_passed(0, _verdict(passed=False)))
        self.assertFalse(
            bench_gate.suite_passed(0, None),
            "a missing verdict is not evidence of a pass: the CLI can exit 0 with "
            "unreadable JSON, and `verdict.get('pass', True)` read that as green",
        )
        for unusable in ({}, {"warnings": []}, ["pass"], "pass", {"pass": 1}):
            with self.subTest(verdict=unusable):
                self.assertFalse(bench_gate.suite_passed(0, unusable))
        self.assertTrue(bench_gate.suite_passed(0, {"pass": True}))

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


class SummaryEscapingTest(unittest.TestCase):
    """#195: PR-controlled text cannot forge the step summary or the log."""

    def _verdict_with_metric(self, metric):
        return {"pass": False, "warnings": [], "mismatches": [], "checks": [
            {"metric": metric, "baseline": 1.0, "observed": 2.0, "delta": 1.0,
             "verdict": "slo_breach"}]}

    def test_a_pipe_in_a_metric_name_cannot_open_a_table_column(self):
        text = bench_gate.render_suite("memory", 1, self._verdict_with_metric("a|b"),
                                       BASELINE, "cmd")
        row = [line for line in text.splitlines() if "a\\|b" in line][0]
        self.assertTrue(row.startswith("| a\\|b |"), row)
        cells = [cell for cell in re.split(r"(?<!\\)\|", row)[1:-1]]
        self.assertEqual(len(cells), 5, row)

    def test_a_terminal_escape_is_dropped_from_the_summary(self):
        text = bench_gate.render_suite("memory", 1,
                                       self._verdict_with_metric("\x1b[31mp95_ms"),
                                       BASELINE, "cmd")
        self.assertNotIn("\x1b", text)
        self.assertIn("[31mp95_ms", text)

    def test_a_line_feed_in_a_metric_name_cannot_open_a_heading(self):
        text = bench_gate.render_suite(
            "memory", 1, self._verdict_with_metric("p95_ms\n\n## injected"),
            BASELINE, "cmd")
        self.assertNotIn("\n##", text)
        for line in text.splitlines():
            self.assertFalse(line.startswith("## injected"), line)
        row = [line for line in text.splitlines() if "p95_ms" in line][0]
        self.assertIn("p95_ms ## injected", row)

    def test_line_feed_and_tab_are_folded_to_one_space(self):
        self.assertEqual(bench_gate.escaped("p95_ms\n\n## injected"),
                         "p95_ms ## injected")
        self.assertEqual(bench_gate.escaped("a\tb"), "a b")
        self.assertEqual(bench_gate.escaped("a\r\nb"), "a b")

    def test_warnings_and_mismatches_are_escaped_too(self):
        advisory = bench_gate.render_suite("memory", 0, _verdict(warnings=["p50|ms"]),
                                           BASELINE, "cmd")
        self.assertIn("advisory relative-delta in p50\\|ms", advisory)
        verdict = self._verdict_with_metric("p50_ms")
        verdict["mismatches"] = ["host|name"]
        text = bench_gate.render_suite("memory", 1, verdict, BASELINE, "cmd")
        self.assertIn("host\\|name", text)

    def test_escaped_leaves_ordinary_text_alone(self):
        self.assertEqual(bench_gate.escaped("p95_ms"), "p95_ms")
        self.assertEqual(bench_gate.escaped(24.4), "24.4")


class RealHomeTest(unittest.TestCase):
    """#195: the artifact names the runner's home only as a boolean."""

    def test_the_payload_carries_a_boolean_not_an_absolute_home(self):
        real = {"payload": None}

        def runner(command, **kwargs):
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(
                {"pass": True, "gate": _verdict()}), stderr="")

        def record(path, payload):
            real["payload"] = payload

        with mock.patch.object(bench_gate, "run_cli", runner), \
                mock.patch.object(bench_gate, "_write_json", record), \
                mock.patch.object(bench_gate, "guard_probes", lambda *a, **k: []), \
                mock.patch.object(bench_gate, "baseline_path",
                                  lambda suite, root=None: Path("/nonexistent")), \
                mock.patch.dict(os.environ, {"HOME": "/home/runner"}):
            bench_gate.main(["--suite", "memory"])
        payload = real["payload"]
        self.assertIsNotNone(payload)
        self.assertNotIn("real_home", payload)
        self.assertIsInstance(payload["real_home_differs"], bool)
        self.assertNotIn("/home/runner", json.dumps(payload))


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

    def test_the_workflow_hands_the_gate_its_baseline_changes(self):
        workflow = (REPO / ".github" / "workflows" / "bench-gate.yml").read_text()
        # The base is resolved from the API, not from the event payload (#204): the step
        # delegates to bench_base.py and never diffs the payload ref.
        self.assertIn("python3 .github/scripts/bench_base.py", workflow)
        self.assertIn("--pull", workflow)
        self.assertNotIn("origin/${GITHUB_BASE_REF}", workflow)
        # A trailing backslash inside `run:` reaches the shell literally; that shipped a
        # "--baseline-changes: unrecognized arguments" failure, so the flags share one line.
        self.assertIn(
            '--branch "${GITHUB_HEAD_REF:-$GITHUB_REF_NAME}" '
            '--baseline-changes "${BASELINE_CHANGES}"', workflow)
        self.assertIn("fetch-depth: 0", workflow)
        self.assertIn("types: [opened, synchronize, reopened, ready_for_review, edited]",
                      workflow)


class MainExitCodeTest(unittest.TestCase):
    """main() must turn the flags into exit codes, not only the helpers into messages."""

    def _run(self, argv):
        probes = [{"probe": name, "refused": True, "in_temp_root": True, "error": "x",
                   "home": "/tmp/x"} for name in ("path", "socket", "write")]
        summary = {"scenarios": [{"name": "s", "pass": True}],
                   "gate": {"pass": True, "warnings": [], "mismatches": [], "checks": []}}
        result = {"command": ["x"], "returncode": 0,
                  "summary": dict(summary, gate=_verdict()), "stderr": ""}
        with mock.patch.object(bench_gate, "guard_probes", return_value=probes), \
                mock.patch.object(bench_gate, "run_cli", return_value=result):
            return bench_gate.main(argv)

    def test_a_touched_baseline_exits_1_and_a_clean_run_exits_0(self):
        original = os.environ.get("HOME")
        try:
            with tempfile.TemporaryDirectory() as out:
                self.assertEqual(self._run(["--branch", "feat/x", "--out", out]), 0)
                self.assertEqual(self._run([
                    "--branch", "feat/x", "--out", out,
                    "--baseline-changes", "bench/baselines/safety.json"]), 1)
        finally:
            if original is not None:
                os.environ["HOME"] = original


class ReleasePrecedenceTest(unittest.TestCase):
    """AC4: on a release branch the stronger signal is named, and ``passed`` stays False."""

    def _mismatched(self, suite_failed=None):
        verdict = _verdict(passed=False)
        verdict["mismatches"] = ["environment.python (run 3.12.16, baseline 3.12.3)"]
        if suite_failed is not None:
            verdict["suite_failed"] = suite_failed
        return verdict

    def test_a_failed_suite_is_named_suite_failed_on_a_release_branch(self):
        verdict = self._mismatched(suite_failed=True)
        self.assertEqual(
            bench_gate.decide(1, verdict, "main", summary={"scenarios": [{"pass": True}]}),
            (False, "suite_failed"))
        text = bench_gate.render_suite("memory", 1, verdict, BASELINE, "cmd", branch="main",
                                       summary={"scenarios": [{"pass": True}]})
        self.assertIn("Decided by: `suite_failed`", text)
        self.assertNotIn("provenance_release", text)

    def test_a_suite_that_is_not_failing_keeps_provenance_release(self):
        for verdict in (self._mismatched(suite_failed=False), self._mismatched()):
            self.assertEqual(bench_gate.decide(1, verdict, "main"), (False, "provenance_release"))
            self.assertEqual(bench_gate.decide(1, verdict, ""), (False, "provenance_release"))

    def test_the_reorder_moves_only_the_name(self):
        self.assertEqual(bench_gate.decide(1, self._mismatched(suite_failed=True),
                                           "daythread/199-x"),
                         (False, "suite_failed"))
        self.assertEqual(bench_gate.decide(1, self._mismatched(suite_failed=False),
                                           "daythread/199-x"),
                         (True, "provenance_advisory"))


class LabelSetIsLiveTest(unittest.TestCase):
    """AC3: a name that is not declared cannot be recorded, and a typo goes red."""

    def test_a_suite_label_typo_is_refused(self):
        for typo in ("slo_breachh", "provenance_releas", "missing_baselin", ""):
            with self.assertRaises(ValueError, msg=typo):
                bench_gate.decided_by_label(typo)
            with self.assertRaises(ValueError, msg=typo):
                bench_gate.decided_by_line(typo)

    def test_a_run_level_label_typo_is_refused(self):
        for typo in ("guard_prob", "baseline_change", "slo_breach"):
            with self.assertRaises(ValueError, msg=typo):
                bench_gate.decided_by_label(typo, run_level=True)

    def test_decide_refuses_a_label_outside_the_set(self):
        # The precedence itself cannot hand back an undeclared name: decide() validates what
        # _suite_decision() returns, so a typo at any of its return sites fails closed.
        with mock.patch.object(bench_gate, "_suite_decision",
                               return_value=(True, "slo_breachh")):
            with self.assertRaises(ValueError):
                bench_gate.decide(0, _verdict())


class EverySignalRendersTest(unittest.TestCase):
    """AC1/AC2: every signal a payload can carry renders its own ``Decided by:`` line.

    The label set is derived from the declared sets, and the scenarios are keyed by label, so
    a declared label with no rendering, or a rendering deleted from any one path, is red
    here. The rendered labels must equal what the payload recorded, so the human half and
    the machine half cannot drift.
    """

    def _probes(self, root, refused=True):
        return [{"probe": name, "refused": refused, "in_temp_root": True,
                 "error": "" if refused else "ALLOWED", "home": str(root / "home")}
                for name in bench_gate.PROBES]

    def _result(self, returncode=0, summary=None):
        if summary is None:
            summary = {"pass": True, "gate": _verdict(),
                       "scenarios": [{"name": "ok", "pass": True}]}
        return {"command": ["python3", "-m", "daythread"], "returncode": returncode,
                "summary": summary, "stderr": ""}

    def _run(self, root, branch="daythread/199-x", baseline="valid", result=None,
             probes=None, extra=()):
        baseline_file = root / "memory.json"
        if baseline == "json":
            baseline_file.write_text("{not json", encoding="utf-8")
        elif baseline == "thresholds":
            baseline_file.write_text(json.dumps({"thresholds": {}}), encoding="utf-8")
        elif baseline == "valid":
            baseline_file.write_text(json.dumps(BASELINE), encoding="utf-8")
        out = root / "out"
        summary_path = root / "summary.md"
        with mock.patch.dict(os.environ, {"HOME": str(root)}), \
                mock.patch.object(bench_gate, "baseline_path", return_value=baseline_file), \
                mock.patch.object(bench_gate, "run_cli", return_value=result
                                  or self._result()), \
                mock.patch.object(bench_gate, "guard_probes",
                                  return_value=probes or self._probes(root)):
            code = bench_gate.main(["--suite", "memory", "--branch", branch,
                                    "--out", str(out), "--summary", str(summary_path),
                                    *extra])
        payload = json.loads((out / "bench-gate.json").read_text(encoding="utf-8"))
        return code, payload, summary_path.read_text(encoding="utf-8")

    def _cases(self):
        mismatched = _verdict(passed=False)
        mismatched["mismatches"] = ["environment.python (run 3.12.16, baseline 3.12.3)"]
        green = {"scenarios": [{"name": "ok", "pass": True}]}
        failing = {"pass": False, "scenarios": [{"name": "broken", "pass": False}]}
        breach = _verdict()
        breach["checks"][1]["verdict"] = "slo_breach"
        relative = _verdict(passed=False)
        relative["checks"][0]["verdict"] = "relative_delta"
        relative["blocking"] = ["p50_ms"]
        relative["warnings"] = ["p50_ms"]

        def advisory(root):
            return self._run(root, result=self._result(
                1, {"pass": False, "gate": mismatched, **green}))

        return {
            "ok": [lambda root: self._run(root)],
            "slo_breach": [lambda root: self._run(root, result=self._result(
                1, {"pass": False, "gate": breach, **green}))],
            "suite_failed": [lambda root: self._run(root, result=self._result(1, failing))],
            "relative_breach": [lambda root: self._run(
                root, result=self._result(1, {"pass": False, "gate": relative, **green}))],
            "provenance_advisory": [advisory],
            "provenance_release": [lambda root: self._run(
                root, branch="main", result=self._result(
                    1, {"pass": False, "gate": mismatched, **green}))],
            "missing_baseline": [lambda root: self._run(root, baseline="absent")],
            # Both malformed-baseline paths write the same label, so both are pinned: deleting
            # either section's line leaves the other green and must still be caught here.
            "malformed_baseline": [
                lambda root: self._run(root, baseline="json"),
                lambda root: self._run(root, baseline="thresholds"),
            ],
            "baseline_changes": [lambda root: self._run(
                root, extra=("--baseline-changes", "bench/baselines/memory.json"))],
            "guard_probe": [lambda root: self._run(
                root, probes=self._probes(root, refused=False))],
        }

    def test_a_baseline_change_and_a_failing_guard_name_the_run_level_value(self):
        """#204 F2: the product of the two run-level signals, pinned with exact text.

        Each half is covered on its own above; here both fire at once, and the recorded
        run-level value must be the same one both sections render. `baseline_changes` is
        written first and a failing guard probe does not overwrite it, so it wins.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code, payload, text = self._run(
                root, probes=self._probes(root, refused=False),
                extra=("--baseline-changes", "bench/baselines/memory.json"))
        self.assertEqual(code, 1, "either signal alone fails the job, so both must")
        self.assertEqual(payload["decided_by"], "baseline_changes")
        self.assertIn("Verdict: **FAIL** (the pull request changes "
                      "bench/baselines/memory.json: a baseline cannot approve itself; "
                      "land a baseline change on its own data-only PR, with the recording "
                      "host, command and commit in the description)", text)
        self.assertIn("Verdict: **FAIL** — the scenario guard did not refuse a probe", text)
        self.assertEqual(text.count("Decided by: `baseline_changes`"), 2,
                         "both run-level sections must render the recorded value")
        self.assertEqual(set(re.findall(r"Decided by: `([^`]+)`", text)),
                         {"ok", "baseline_changes"},
                         "no third label may appear")

    def test_every_recorded_signal_renders_its_line(self):
        declared = set(bench_gate.DECIDED_BY) | set(bench_gate.RUN_DECIDED_BY)
        cases = self._cases()
        self.assertEqual(set(cases), declared,
                         "every declared label needs a scenario, or the pin stops covering it")
        seen = set()
        for label in sorted(cases):
            for builder in cases[label]:
                with tempfile.TemporaryDirectory() as tmp:
                    code, payload, text = builder(Path(tmp))
                self.assertEqual(code == 0, payload["pass"], label)
                recorded = {item["decided_by"] for item in payload["suites"].values()}
                if payload["decided_by"] != "ok":
                    # ``ok`` at run level is the payload's "a per-suite value decided this
                    # run" placeholder (docs/BENCH.md), so it has no run-level section; every
                    # other run-level name must appear in the summary as well.
                    recorded.add(payload["decided_by"])
                rendered = set(re.findall(r"Decided by: `([^`]+)`", text))
                self.assertEqual(rendered, recorded,
                                 "{}: the summary and the payload disagree".format(label))
                self.assertIn(label, rendered, label)
                seen.add(label)
        self.assertEqual(seen, declared)

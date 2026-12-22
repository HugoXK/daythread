"""Tests for the chaos recovery step summary and annotations (#779)."""

import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.chaos import report as report_mod
from tests.chaos.summary import (
    SEVERITY_BY_RESULT,
    SummaryError,
    annotations,
    append_summary,
    escape_cell,
    render_markdown,
)
from tests.test_chaos_workflow import (
    CHECKOUT,
    SETUP_PYTHON,
    UPLOAD,
    evaluate_mode,
)
from tests.test_workflows import parse_workflow

ROOT = Path(__file__).resolve().parent.parent
CHAOS = ROOT / ".github" / "workflows" / "chaos.yml"
REPORT_ARG = "$RUNNER_TEMP/recovery-report-${MODE}.json"
SUMMARY_ARG = "$GITHUB_STEP_SUMMARY"


def make_row(scenario="s1", result="pass", recovery_ms=12.5, fault="clock", invariant="inv-1"):
    return {
        "scenario": scenario,
        "fault": fault,
        "invariant": invariant,
        "result": result,
        "recovery_ms": recovery_ms,
    }


def make_report(rows, mode="pr-subset"):
    return {"format": report_mod.REPORT_FORMAT, "mode": mode, "rows": rows}


class MarkdownTest(unittest.TestCase):
    def test_heading_counts_table_and_row_order(self):
        rows = [
            make_row("a", "pass", 12.5),
            make_row("b", "fail", 0),
            make_row("c", "unsupported", 3.25),
            make_row("d", "quarantined", 1),
            make_row("e", "error", 7.125),
        ]
        text = render_markdown(make_report(rows, "nightly"))
        lines = text.splitlines()
        self.assertEqual(lines[0], "## Chaos recovery report: nightly")
        self.assertEqual(
            lines[1], "pass=1 fail=1 unsupported=1 quarantined=1 error=1"
        )
        self.assertEqual(lines[2], "")
        self.assertEqual(
            lines[3], "| scenario | fault | invariant | result | recovery_ms |"
        )
        self.assertEqual([line.split(" | ")[0].strip("| ") for line in lines[5:]],
                         ["a", "b", "c", "d", "e"])
        self.assertTrue(lines[5].endswith("| 12.500 |"))
        self.assertTrue(lines[6].endswith("| 0.000 |"))
        self.assertTrue(lines[7].endswith("| 3.250 |"))
        self.assertTrue(lines[8].endswith("| 1.000 |"))
        self.assertTrue(lines[9].endswith("| 7.125 |"))
        self.assertTrue(text.endswith("\n"))

    def test_cell_escaping_keeps_one_row(self):
        rows = [make_row("a|b", "fail", invariant="x\ry\nz%")]
        self.assertEqual(escape_cell("a|b"), "a\\|b")
        self.assertEqual(escape_cell("x\ry\nz%"), "x y z%")
        self.assertEqual(escape_cell("back\\slash"), "back\\slash")
        lines = render_markdown(make_report(rows)).splitlines()
        self.assertEqual(len(lines), 6)
        row = lines[5]
        self.assertIn("a\\|b", row)
        self.assertIn("x y z%", row)
        self.assertNotIn("\r", row)
        self.assertNotIn("\n", row)


class AnnotationsTest(unittest.TestCase):
    def test_severity_mapping_and_order(self):
        self.assertEqual(
            SEVERITY_BY_RESULT,
            {"pass": None, "fail": "error", "error": "error",
             "unsupported": "warning", "quarantined": "warning"},
        )
        rows = [
            make_row("p", "pass", 2),
            make_row("f", "fail", 2),
            make_row("e", "error", 2),
            make_row("u", "unsupported", 2),
            make_row("q", "quarantined", 2),
        ]
        lines = annotations(make_report(rows))
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0].startswith("::error title=chaos-recovery::scenario=f "))
        self.assertTrue(lines[1].startswith("::error title=chaos-recovery::scenario=e "))
        self.assertTrue(lines[2].startswith("::warning title=chaos-recovery::scenario=u "))
        self.assertTrue(lines[3].startswith("::warning title=chaos-recovery::scenario=q "))
        for line in lines:
            self.assertTrue(line.endswith(" recovery_ms=2.000"))

    def test_message_escaping(self):
        rows = [make_row("s%1\r\nx", "fail", fault="clock")]
        (line,) = annotations(make_report(rows))
        self.assertEqual(
            line,
            "::error title=chaos-recovery::scenario=s%251%0D%0Ax "
            "fault=clock result=fail recovery_ms=12.500",
        )


class CliTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "tests.chaos.summary", *args],
            cwd=str(ROOT), capture_output=True, text=True,
        )

    def test_cli_appends_and_returns_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            report = tmp / "report.json"
            summary = tmp / "summary.md"
            report.write_text(json.dumps(make_report(
                [make_row("p", "pass"), make_row("f", "fail")]
            )), encoding="utf-8")
            summary.write_text("keep me\n", encoding="utf-8")
            proc = self.run_cli("--report", str(report), "--summary", str(summary))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            text = summary.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("keep me\n## Chaos recovery report: pr-subset\n"))
            self.assertIn("| f | clock | inv-1 | fail | 12.500 |", text)
            out = proc.stdout.splitlines()
            self.assertEqual(len(out), 1)
            self.assertIn("result=fail", out[0])

    def test_cli_all_pass_has_no_annotations(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            report = tmp / "report.json"
            summary = tmp / "summary.md"
            report.write_text(json.dumps(make_report([make_row()])), encoding="utf-8")
            proc = self.run_cli("--report", str(report), "--summary", str(summary))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "")
            self.assertIn("| s1 | clock | inv-1 | pass | 12.500 |",
                          summary.read_text(encoding="utf-8"))

    def test_cli_invalid_report_returns_two_without_annotations(self):
        cases = {
            "missing": None,
            "malformed": "{not json",
            "unknown_fault": json.dumps(make_report([make_row(fault="nope")])),
            "unknown_result": json.dumps(make_report([make_row(result="nope")])),
            "negative_ms": json.dumps(make_report([make_row(recovery_ms=-1)])),
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, payload in cases.items():
                with self.subTest(name=name):
                    report = tmp / (name + ".json")
                    if payload is not None:
                        report.write_text(payload, encoding="utf-8")
                    summary = tmp / (name + ".md")
                    proc = self.run_cli(
                        "--report", str(report), "--summary", str(summary)
                    )
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("report error:", proc.stderr)
                    self.assertNotIn("::", proc.stdout)
                    self.assertFalse(summary.exists())

    def test_cli_unwritable_summary_returns_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            report = tmp / "report.json"
            report.write_text(json.dumps(make_report([make_row(result="fail")])),
                              encoding="utf-8")
            proc = self.run_cli("--report", str(report), "--summary", str(tmp))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("summary error:", proc.stderr)
            self.assertNotIn("::", proc.stdout)

    def test_append_summary_raises_summary_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SummaryError):
                append_summary(tmp, "x")
            manual = self.run_cli("--report", "x")
            self.assertEqual(manual.returncode, 2)
            self.assertIn("usage:", manual.stderr)


class MetricsTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "tests.chaos.summary", *args],
            cwd=str(ROOT), capture_output=True, text=True,
        )

    def write_report(self, path, rows):
        path.write_text(json.dumps(make_report(rows)), encoding="utf-8")

    def test_metrics_export_shape_arithmetic_and_opt_in(self):
        rows = [
            make_row("p", "pass", 10.0),
            make_row("f", "fail", 20.5),
            make_row("u", "unsupported", 5.0),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            report = tmp / "report.json"
            self.write_report(report, rows)
            metrics = tmp / "metrics.json"
            without = self.run_cli(
                "--report", str(report), "--summary", str(tmp / "without.md")
            )
            self.assertEqual(without.returncode, 0, without.stderr)
            self.assertFalse(metrics.exists())
            proc = self.run_cli(
                "--report", str(report), "--summary", str(tmp / "with.md"),
                "--metrics", str(metrics),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, without.stdout)
            self.assertEqual(
                (tmp / "with.md").read_text(encoding="utf-8"),
                (tmp / "without.md").read_text(encoding="utf-8"),
            )
            doc = json.loads(metrics.read_text(encoding="utf-8"))
            self.assertEqual(doc, {
                "format": "daythread.eval.metrics.v1",
                "source": "chaos",
                "metrics": {
                    "chaos.non_pass.total": 2,
                    "chaos.recovery_ms.max": 20.5,
                    "chaos.recovery_ms.mean": round(35.5 / 3, 3),
                    "chaos.scenarios.error": 0,
                    "chaos.scenarios.fail": 1,
                    "chaos.scenarios.pass": 1,
                    "chaos.scenarios.quarantined": 0,
                    "chaos.scenarios.total": 3,
                    "chaos.scenarios.unsupported": 1,
                },
            })
            self.assertEqual(
                metrics.read_text(encoding="utf-8"),
                json.dumps(doc, indent=2, sort_keys=True) + "\n",
            )
            extra_report = tmp / "extra.json"
            self.write_report(extra_report, [
                make_row("p", "pass", 10.0),
                make_row("f", "fail", 20.5),
                make_row("q", "quarantined", 1.0),
                make_row("e", "error", 2.0),
            ])
            extra = tmp / "extra-metrics.json"
            extra_proc = self.run_cli(
                "--report", str(extra_report), "--summary", str(tmp / "extra.md"),
                "--metrics", str(extra),
            )
            self.assertEqual(extra_proc.returncode, 0, extra_proc.stderr)
            metrics2 = json.loads(extra.read_text(encoding="utf-8"))["metrics"]
            self.assertEqual(metrics2["chaos.scenarios.total"], 4)
            self.assertEqual(metrics2["chaos.scenarios.quarantined"], 1)
            self.assertEqual(metrics2["chaos.scenarios.error"], 1)
            self.assertEqual(metrics2["chaos.non_pass.total"], 3)
            for value in metrics2.values():
                self.assertIsInstance(value, (int, float))
                self.assertNotIsInstance(value, bool)

    def test_invalid_report_writes_no_metrics_and_leaves_summary(self):
        cases = {
            "missing": None,
            "malformed": "{not json",
            "empty_rows": json.dumps(make_report([])),
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, payload in cases.items():
                with self.subTest(name=name):
                    report = tmp / (name + ".json")
                    if payload is not None:
                        report.write_text(payload, encoding="utf-8")
                    summary = tmp / (name + ".md")
                    summary.write_text("keep me\n", encoding="utf-8")
                    metrics = tmp / (name + "-metrics.json")
                    proc = self.run_cli(
                        "--report", str(report), "--summary", str(summary),
                        "--metrics", str(metrics),
                    )
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("report error:", proc.stderr)
                    self.assertEqual(proc.stdout, "")
                    self.assertEqual(summary.read_text(encoding="utf-8"), "keep me\n")
                    self.assertFalse(metrics.exists())

    def test_unwritable_metrics_path_leaves_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            report = tmp / "report.json"
            self.write_report(report, [make_row()])
            summary = tmp / "summary.md"
            summary.write_text("keep me\n", encoding="utf-8")
            proc = self.run_cli(
                "--report", str(report), "--summary", str(summary),
                "--metrics", str(tmp),
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("metrics error:", proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertEqual(summary.read_text(encoding="utf-8"), "keep me\n")


def summary_problems(workflow):
    """Every structural problem in the parsed chaos workflow's summary step."""
    bad = []
    job = (workflow.get("jobs") or {}).get("chaos") or {}
    steps = job.get("steps")
    if not isinstance(steps, list):
        return ["jobs.chaos.steps must be a list"]
    named = [s for s in steps if isinstance(s, dict)
             and s.get("name") == "Write recovery summary"]
    if len(named) != 1:
        return ["jobs.chaos must have one Write recovery summary step, got {}".format(
            len(named))]
    step = named[0]
    uploads = [i for i, s in enumerate(steps)
               if isinstance(s, dict) and str(s.get("uses", "")).startswith(UPLOAD)]
    if len(uploads) != 1:
        bad.append("jobs.chaos must have one pinned upload step")
    elif steps.index(step) < uploads[0]:
        bad.append("Write recovery summary step must come after the upload step")
    if step.get("if") != "always()":
        bad.append("Write recovery summary step must run with if: always()")
    env = step.get("env") if isinstance(step.get("env"), dict) else {}
    mode = env.get("MODE")
    if not isinstance(mode, str) or "github.event_name" not in mode:
        bad.append("summary step MODE must be computed from github.event_name")
    else:
        for event, expected in (
            ("pull_request", "pr-subset"),
            ("schedule", "nightly"),
            ("workflow_dispatch", "nightly"),
        ):
            try:
                actual = evaluate_mode(mode, event)
            except AssertionError as exc:
                bad.append("summary step MODE cannot be evaluated: {}".format(exc))
                break
            if actual != expected:
                bad.append("summary step MODE for {!r} is {!r}".format(event, actual))
    run_text = str(step.get("run", ""))
    if "python3 -m tests.chaos.summary" not in run_text:
        bad.append("summary step does not run the summary module")
    reports = re.findall(r'--report\s+"?([^"\s]+)"?', run_text)
    summaries = re.findall(r'--summary\s+"?([^"\s]+)"?', run_text)
    if reports != [REPORT_ARG]:
        bad.append("summary step --report must be {!r}, got {!r}".format(REPORT_ARG, reports))
    if summaries != [SUMMARY_ARG]:
        bad.append("summary step --summary must be {!r}, got {!r}".format(SUMMARY_ARG, summaries))
    if "bench/" in run_text:
        bad.append("summary step references a bench/ report path")
    if step.get("uses") is not None:
        bad.append("summary step must not add a uses: action")
    if step.get("continue-on-error") not in (None, False, "false"):
        bad.append("summary step masks the exit code with continue-on-error")
    if re.search(r"\|\|\s*(?:true|:)\b", run_text):
        bad.append("summary step masks the exit code with '|| true'")
    if re.search(r";\s*exit\s+0\b", run_text):
        bad.append("summary step masks the exit code with 'exit 0'")
    allowed = {CHECKOUT, SETUP_PYTHON, UPLOAD}
    for item in steps:
        ref = str(item.get("uses", "")).split("#", 1)[0].strip() if isinstance(item, dict) else ""
        if ref and ref not in allowed:
            bad.append("summary step adds an action uses: {}".format(ref))
    return bad


class SummaryWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = CHAOS.read_text(encoding="utf-8")
        cls.workflow = parse_workflow(cls.text)

    def test_real_workflow_has_no_summary_problems(self):
        self.assertEqual(summary_problems(self.workflow), [])

    def test_existing_upload_remains_first_always_step(self):
        steps = self.workflow["jobs"]["chaos"]["steps"]
        always = [s.get("name") for s in steps if s.get("if") == "always()"]
        self.assertEqual(always, ["Upload recovery report", "Write recovery summary"])

    def _summary_step(self, workflow):
        return next(s for s in workflow["jobs"]["chaos"]["steps"]
                    if s.get("name") == "Write recovery summary")

    def _rejects(self, workflow, needle):
        found = summary_problems(workflow)
        self.assertTrue(any(needle in item for item in found),
                        "expected {!r} in {!r}".format(needle, found))

    def test_missing_summary_step_is_rejected(self):
        wf = copy.deepcopy(self.workflow)
        steps = wf["jobs"]["chaos"]["steps"]
        steps.remove(self._summary_step(wf))
        self._rejects(wf, "must have one Write recovery summary step")

    def test_summary_before_upload_is_rejected(self):
        wf = copy.deepcopy(self.workflow)
        steps = wf["jobs"]["chaos"]["steps"]
        summary = self._summary_step(wf)
        steps.remove(summary)
        upload = next(i for i, s in enumerate(steps)
                      if str(s.get("uses", "")).startswith(UPLOAD))
        steps.insert(upload, summary)
        self._rejects(wf, "must come after the upload step")

    def test_missing_always_is_rejected(self):
        wf = copy.deepcopy(self.workflow)
        self._summary_step(wf).pop("if")
        self._rejects(wf, "if: always()")

    def test_wrong_mode_is_rejected(self):
        wf = copy.deepcopy(self.workflow)
        self._summary_step(wf)["env"]["MODE"] = (
            "${{ github.event_name == 'pull_request' && 'nightly' || 'pr-subset' }}"
        )
        self._rejects(wf, "summary step MODE for 'pull_request'")

    def test_bench_path_is_rejected(self):
        wf = copy.deepcopy(self.workflow)
        step = self._summary_step(wf)
        step["run"] = step["run"].replace(
            REPORT_ARG, "bench/recovery-report-${MODE}.json"
        )
        self._rejects(wf, "bench/")

    def test_masked_exit_is_rejected(self):
        for suffix, needle in (
            (" || true", "masks the exit code"),
            ("; exit 0", "masks the exit code"),
        ):
            with self.subTest(suffix=suffix):
                wf = copy.deepcopy(self.workflow)
                step = self._summary_step(wf)
                step["run"] = step["run"].rstrip() + suffix + "\n"
                self._rejects(wf, needle)
        wf = copy.deepcopy(self.workflow)
        self._summary_step(wf)["continue-on-error"] = True
        self._rejects(wf, "masks the exit code")

    def test_added_uses_is_rejected(self):
        wf = copy.deepcopy(self.workflow)
        self._summary_step(wf)["uses"] = "actions/cache@aa"
        self._rejects(wf, "must not add a uses: action")


if __name__ == "__main__":
    unittest.main()

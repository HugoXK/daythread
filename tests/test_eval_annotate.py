"""Tests for proactivity-eval workflow annotations (#795)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS = ("precision_at_anchor", "recall_must", "fp_per_day", "interruption_cost", "budget_violations", "coverage")


def metrics(precision=0.5, **overrides):
    values = dict(zip(KEYS, (precision, 1, 0, 1, 0, 1)))
    values.update(overrides)
    return values


def make_report():
    return {
        "format": "daythread.proactivity_quality.v1", "stream": "stream-ci",
        "strategies": {"static": metrics(0.5, interruption_cost=2.5, budget_violations=3, coverage=0.75),
                       "bandit": metrics(0.25, interruption_cost=1.5, coverage=1.0)},
        "gate": {"passed": False, "failures": {"static": ["precision_at_anchor", "budget_violations"]}},
    }


def variant(change):
    report = make_report()
    change(report)
    return json.dumps(report)


class EvalAnnotateTest(unittest.TestCase):
    def run_cli(self, report):
        return subprocess.run([sys.executable, "scripts/eval_annotate.py", "--kind",
                               "proactivity-quality", "--report", report],
                              cwd=str(ROOT), capture_output=True, text=True)

    def run_report(self, report):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            return self.run_cli(str(path))

    def test_failing_report_exact_lines_and_repeatability(self):
        first = self.run_report(make_report())
        second = self.run_report(make_report())
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stderr, "")
        self.assertEqual(first.stdout.splitlines(), [
            "::error title=proactivity-eval (static)::precision_at_anchor",
            "::error title=proactivity-eval (static)::budget_violations",
            "::notice title=proactivity-eval (stream-ci / bandit)::precision_at_anchor=0.25 recall_must=1 fp_per_day=0 interruption_cost=1.5 budget_violations=0 coverage=1.0 gate=failed",
            "::notice title=proactivity-eval (stream-ci / static)::precision_at_anchor=0.5 recall_must=1 fp_per_day=0 interruption_cost=2.5 budget_violations=3 coverage=0.75 gate=failed",
        ])
        self.assertTrue(first.stdout.endswith("\n"))
        self.assertEqual(first.stdout, second.stdout)

    def test_passing_report_prints_only_notices(self):
        report = make_report()
        report["gate"] = {"passed": True, "failures": {}}
        proc = self.run_report(report)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [
            "::notice title=proactivity-eval (stream-ci / bandit)::precision_at_anchor=0.25 recall_must=1 fp_per_day=0 interruption_cost=1.5 budget_violations=0 coverage=1.0 gate=passed",
            "::notice title=proactivity-eval (stream-ci / static)::precision_at_anchor=0.5 recall_must=1 fp_per_day=0 interruption_cost=2.5 budget_violations=3 coverage=0.75 gate=passed",
        ])

    def test_unknown_failure_and_null_precision(self):
        report = make_report()
        report["strategies"] = {"probe": metrics(None, interruption_cost=2)}
        report["gate"] = {"passed": False, "failures": {"probe": ["baseline_drift"]}}
        proc = self.run_report(report)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [
            "::error title=proactivity-eval (probe)::baseline_drift",
            "::notice title=proactivity-eval (stream-ci / probe)::precision_at_anchor=null recall_must=1 fp_per_day=0 interruption_cost=2 budget_violations=0 coverage=1 gate=failed",
        ])

    def test_escaping_in_title_and_data(self):
        report = make_report()
        report["stream"] = "st:ream,%\n"
        report["strategies"] = {"a:b,c%\r": metrics(0.5, interruption_cost=2)}
        report["gate"] = {"passed": False, "failures": {"a:b,c%\r": ["f:ail,%\r\n"]}}
        proc = self.run_report(report)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [
            "::error title=proactivity-eval (a%3Ab%2Cc%25%0D)::f:ail,%25%0D%0A",
            "::notice title=proactivity-eval (st%3Aream%2C%25%0A / a%3Ab%2Cc%25%0D)::precision_at_anchor=0.5 recall_must=1 fp_per_day=0 interruption_cost=2 budget_violations=0 coverage=1 gate=failed",
        ])

    def test_invalid_reports_fail_closed(self):
        cases = [
            ("wrong_format", variant(lambda r: r.update(format="x"))),
            ("missing_stream", variant(lambda r: r.pop("stream"))),
            ("empty_stream", variant(lambda r: r.update(stream=""))),
            ("missing_strategies", variant(lambda r: r.pop("strategies"))),
            ("empty_strategies", variant(lambda r: r.update(strategies={}))),
            ("missing_gate", variant(lambda r: r.pop("gate"))),
            ("empty_gate", variant(lambda r: r.update(gate={}))),
            ("non_bool_passed", variant(lambda r: r["gate"].update(passed="yes"))),
            ("failure_strategy_absent", variant(lambda r: r["gate"].update(failures={"ghost": ["precision_at_anchor"]}))),
            ("failure_non_string", variant(lambda r: r["gate"].update(failures={"static": [1]}))),
            ("bool_metric", variant(lambda r: r["strategies"]["static"].update(coverage=True))),
            ("string_metric", variant(lambda r: r["strategies"]["static"].update(coverage="1"))),
            ("nan_metric", variant(lambda r: r["strategies"]["static"].update(coverage=float("nan")))),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for label, payload in [("missing_file", None), ("malformed", "{not json")] + cases:
                with self.subTest(label):
                    report = Path(tmp) / (label + ".json")
                    if payload is not None:
                        report.write_text(payload, encoding="utf-8")
                    proc = self.run_cli(str(report))
                    self.assertEqual(proc.returncode, 2)
                    self.assertIn("annotation error:", proc.stderr)
                    self.assertEqual(proc.stdout, "")
                    self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()

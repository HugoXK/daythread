"""Slice C of #112 (part 2): recovery report, suites and quarantine.

The suites emit the recovery report next to ``bench/baselines``; a quarantine
needs a named owner and an expiry that bites; an unknown fault in a row is an
error, not a skipped line.
"""

import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from tests.chaos import harness, report

REPO = Path(__file__).resolve().parents[1]
SCENARIOS = REPO / "bench" / "chaos" / "scenarios"


def _valid_row(**overrides):
    row = {
        "scenario": "s",
        "fault": "disk",
        "invariant": "disk_full_named",
        "result": "pass",
        "recovery_ms": 1.5,
    }
    row.update(overrides)
    return row


def _run_cli(argv, env="1"):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, {harness.ENV_FLAG: env}):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = harness.main(argv)
    return code, out.getvalue(), err.getvalue()


class QuarantineTest(unittest.TestCase):
    def _base(self, **overrides):
        spec = {
            "name": "quarantined-scenario",
            "fault": "network",
            "point": "connection_fault",
            "invariant": ["no_real_network"],
            "expect": "pass",
            "asserts": ["counter:net.dials"],
        }
        spec.update(overrides)
        return spec

    def test_parse_quarantine_requires_owner_and_an_iso_expiry(self):
        def fail(message):
            raise ValueError(message)

        self.assertIsNone(report.parse_quarantine(None, fail))
        self.assertIsNone(report.parse_quarantine(False, fail))
        with self.assertRaises(ValueError) as caught:
            report.parse_quarantine(True, fail)
        self.assertIn("owner", str(caught.exception))
        self.assertIn("expires", str(caught.exception))
        for bad, field in (
            ({"owner": "dev-1"}, "expires"),
            ({"expires": "2099-01-01"}, "owner"),
            ({"owner": "dev-1", "expires": "tomorrow"}, "ISO date"),
            ({"owner": "dev-1", "expires": "2099-01-01", "extra": 1}, "unknown"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError) as caught:
                    report.parse_quarantine(bad, fail)
                self.assertIn(field, str(caught.exception))
        parsed = report.parse_quarantine(
            {"owner": " dev-1 ", "expires": "2099-01-01", "reason": "flaky"}, fail
        )
        self.assertEqual(parsed["owner"], "dev-1")
        self.assertEqual(parsed["expires"], "2099-01-01")

    def test_missing_owner_or_expiry_is_refused_with_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps(self._base(quarantine={"owner": "dev-1"})))
            code, _out, err = _run_cli([str(path)])
            self.assertEqual(code, 2)
            self.assertIn("expires", err)
            path.write_text(json.dumps(self._base(quarantine=True)))
            code, _out, err = _run_cli([str(path)])
            self.assertEqual(code, 2)
            self.assertIn("owner", err)
            self.assertIn("expires", err)

    def test_quarantine_expiry_is_inclusive_and_bites_after_the_day(self):
        quarantine = {"owner": "dev-1", "expires": "2026-12-15"}
        self.assertFalse(report.quarantine_expired(quarantine, today=date(2026, 12, 15)))
        self.assertTrue(report.quarantine_expired(quarantine, today=date(2026, 12, 16)))

    def test_suite_quarantines_a_live_entry_and_fails_an_expired_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            live = self._base(
                name="live", quarantine={"owner": "dev-1", "expires": "2099-01-01"}
            )
            expired = self._base(
                name="expired", quarantine={"owner": "dev-1", "expires": "2026-01-01"}
            )
            (root / "live.json").write_text(json.dumps(live))
            (root / "expired.json").write_text(json.dumps(expired))
            out = root / "report.json"
            code, rows, path = harness.run_suite(
                "nightly",
                scenario_dir=root,
                report_path=out,
                today=date(2026, 12, 15),
            )
            self.assertEqual(code, 4)
            by_name = {row["scenario"]: row for row in rows}
            self.assertEqual(by_name["live"]["result"], "quarantined")
            self.assertEqual(by_name["expired"]["result"], "fail")
            self.assertIn("2026-01-01", by_name["expired"]["detail"])
            loaded = report.load_report(path, harness.FAULTS)
            self.assertEqual(len(loaded["rows"]), 2)

            only_live = root / "live-only"
            only_live.mkdir()
            (only_live / "live.json").write_text(json.dumps(live))
            code, rows, _path = harness.run_suite(
                "nightly",
                scenario_dir=only_live,
                report_path=root / "live-report.json",
                today=date(2026, 12, 15),
            )
            self.assertEqual(code, 0)
            self.assertEqual(rows[0]["result"], "quarantined")


class ReportTest(unittest.TestCase):
    def test_report_row_carries_the_clock_jump_marker(self):
        outcome = harness.run_scenario(
            harness.load_scenario(SCENARIOS / "clock-jump-forward.json")
        )
        row = report.row_from_outcome(outcome)
        self.assertEqual(row["marker"], "clock-jump-+3600s")
        self.assertIn("recovery_ms", row)

    def test_report_row_has_the_five_required_fields(self):
        row = {
            "scenario": "s",
            "fault": "disk",
            "invariant": "disk_full_named",
            "result": "pass",
            "recovery_ms": 1.5,
        }
        self.assertIs(report.validate_row(row, harness.FAULTS), row)
        for missing in report.REQUIRED_ROW_FIELDS:
            broken = dict(row)
            del broken[missing]
            with self.assertRaises(report.ReportError):
                report.validate_row(broken, harness.FAULTS)

    def test_unknown_fault_in_a_row_is_an_error_not_a_skipped_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(
                json.dumps(
                    {
                        "format": report.REPORT_FORMAT,
                        "mode": "nightly",
                        "rows": [
                            {
                                "scenario": "s",
                                "fault": "gamma-ray",
                                "invariant": "no_real_network",
                                "result": "pass",
                                "recovery_ms": 1.0,
                            }
                        ],
                    }
                )
            )
            with self.assertRaises(report.ReportError) as caught:
                report.load_report(path, harness.FAULTS)
            self.assertIn("unknown fault", str(caught.exception))
            self.assertIn("gamma-ray", str(caught.exception))
            code, _out, err = _run_cli(["--verify-report", str(path)])
            self.assertEqual(code, 2)
            self.assertIn("unknown fault", err)

    def test_a_missing_report_is_never_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with self.assertRaises(report.ReportError):
                report.load_report(missing, harness.FAULTS)
            code, _out, err = _run_cli(["--verify-report", str(missing)])
            self.assertEqual(code, 2)
            self.assertIn("not found", err)

    def test_an_empty_report_and_empty_nightly_suite_are_not_green(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty.json"
            empty.write_text(
                json.dumps(
                    {
                        "format": report.REPORT_FORMAT,
                        "mode": "nightly",
                        "rows": [],
                    }
                )
            )
            with self.assertRaises(report.ReportError) as caught:
                report.load_report(empty, harness.FAULTS)
            self.assertIn("empty", str(caught.exception))
            code, _out, err = _run_cli(["--verify-report", str(empty)])
            self.assertEqual(code, 2)
            self.assertIn("empty", err)

            written = root / "written.json"
            with self.assertRaises(report.ReportError):
                report.write_report(written, "nightly", [], harness.FAULTS)
            self.assertFalse(written.exists())

            scenarios = root / "no-scenarios"
            scenarios.mkdir()
            out = root / "nightly.json"
            with self.assertRaises(harness.ScenarioError) as caught:
                harness.run_suite("nightly", scenario_dir=scenarios, report_path=out)
            self.assertIn("no scenario", str(caught.exception))
            self.assertFalse(out.exists())

    def test_malformed_mode_and_non_finite_recovery_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "report.json"
            for mode in (None, "", "nonsense"):
                document = {
                    "format": report.REPORT_FORMAT,
                    "rows": [_valid_row()],
                }
                if mode is not None:
                    document["mode"] = mode
                path.write_text(json.dumps(document))
                with self.subTest(mode=mode):
                    with self.assertRaises(report.ReportError) as caught:
                        report.load_report(path, harness.FAULTS)
                    self.assertIn("mode", str(caught.exception))
                    code, _out, err = _run_cli(["--verify-report", str(path)])
                    self.assertEqual(code, 2)
                    self.assertIn("mode", err)
            for value in (float("nan"), float("inf"), float("-inf")):
                path.write_text(
                    json.dumps(
                        {
                            "format": report.REPORT_FORMAT,
                            "mode": "nightly",
                            "rows": [_valid_row(recovery_ms=value)],
                        }
                    )
                )
                with self.subTest(recovery_ms=value):
                    with self.assertRaises(report.ReportError) as caught:
                        report.load_report(path, harness.FAULTS)
                    self.assertIn("recovery_ms", str(caught.exception))
                    code, _out, err = _run_cli(["--verify-report", str(path)])
                    self.assertEqual(code, 2)
                    self.assertIn("recovery_ms", err)

    def test_report_write_failure_fails_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a directory")
            with self.assertRaises(report.ReportError):
                report.write_report(
                    blocker / "report.json",
                    "nightly",
                    [_valid_row()],
                    harness.FAULTS,
                )
            code, _out, err = _run_cli(
                ["--suite", "pr-subset", "--report", str(blocker / "report.json")]
            )
            self.assertEqual(code, 5)
            self.assertIn("could not write recovery report", err)

    def test_suites_emit_valid_reports_and_stay_inside_their_time_budget(self):
        budgets = {"pr-subset": 120.0, "nightly": 1200.0}
        for mode, budget in budgets.items():
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / (mode + ".json")
                    started = time.monotonic()
                    code, out, err = _run_cli(
                        ["--suite", mode, "--report", str(path)]
                    )
                    elapsed = time.monotonic() - started
                    self.assertEqual(code, 0, err)
                    self.assertLess(elapsed, budget)
                    summary = json.loads(out)
                    self.assertEqual(summary["mode"], mode)
                    self.assertEqual(summary["exit"], 0)
                    loaded = report.load_report(path, harness.FAULTS)
                    self.assertEqual(loaded["mode"], mode)
                    rows = loaded["rows"]
                    self.assertGreaterEqual(len(rows), 8)
                    for row in rows:
                        for field in report.REQUIRED_ROW_FIELDS:
                            self.assertIn(field, row)
                        self.assertEqual(row["result"], "pass")
                        self.assertGreater(row["recovery_ms"], 0.0)
                    if mode == "pr-subset":
                        self.assertEqual(
                            {row["scenario"] for row in rows},
                            set(report.PR_SUBSET),
                        )
                    verify, _out, _err = _run_cli(["--verify-report", str(path)])
                    self.assertEqual(verify, 0)


if __name__ == "__main__":
    unittest.main()

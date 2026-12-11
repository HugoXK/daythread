"""The merge-fence timeout signer (#401).

`decide()` is a pure function over what the API said at one instant, so every
condition can be tested without a network: the five negative fixtures the card
names are five calls here, and each one must produce zero writes.
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / ".github" / "scripts"))

import fence_sla  # noqa: E402

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
SHA = "635f41c5fe19b4b55593408ed8c02e089d411e59"
OTHER = "d1677784" + "0" * 32


def candidate(**over):
    base = {
        "pr": 535,
        "head_sha": SHA,
        "other_green": True,
        "pending": [],
        "labels": ["risk:T2", "review:approved"],
        "draft": False,
        "has_fence": False,
        "request": {"sha": SHA, "at": NOW - timedelta(minutes=31)},
        "auto_signed": False,
        "sha_unchanged": True,
        "green_since": NOW - timedelta(minutes=45),
    }
    base.update(over)
    return base


class DecideTest(unittest.TestCase):
    def test_signs_when_all_six_conditions_hold(self):
        report = fence_sla.decide(candidate(), NOW)
        self.assertEqual(report["action"], "sign")
        self.assertEqual(
            report["conditions"], {"1": True, "2": True, "3": True, "4": True,
                                   "5": True, "6": True}
        )

    # --- the five negative fixtures the card requires ---------------------

    def test_a_29_minute_old_request_waits(self):
        report = fence_sla.decide(
            candidate(request={"sha": SHA, "at": NOW - timedelta(minutes=29)}), NOW
        )
        self.assertEqual(report["action"], "wait")
        self.assertFalse(report["conditions"]["3"])

    def test_a_request_naming_another_sha_is_skipped(self):
        report = fence_sla.decide(
            candidate(request={"sha": OTHER, "at": NOW - timedelta(minutes=90)}), NOW
        )
        self.assertEqual(report["action"], "skip:request-sha")
        self.assertFalse(report["conditions"]["3"])

    def test_risk_t3_is_skipped(self):
        report = fence_sla.decide(candidate(labels=["risk:T3"]), NOW)
        self.assertEqual(report["action"], "skip:risk-t3")
        self.assertFalse(report["conditions"]["4"])

    def test_one_other_context_pending_waits(self):
        report = fence_sla.decide(
            candidate(other_green=False, pending=["review-gate"]), NOW
        )
        self.assertEqual(report["action"], "wait")
        self.assertFalse(report["conditions"]["1"])

    def test_a_second_run_at_a_signed_sha_writes_nothing(self):
        report = fence_sla.decide(candidate(auto_signed=True), NOW)
        self.assertEqual(report["action"], "skip:auto-signed")
        self.assertFalse(report["conditions"]["6"])

    # --- the remaining refusals ------------------------------------------

    def test_an_existing_fence_status_is_never_overwritten(self):
        report = fence_sla.decide(candidate(has_fence=True), NOW)
        self.assertEqual(report["action"], "skip:fenced")
        self.assertFalse(report["conditions"]["2"])

    def test_a_draft_is_skipped(self):
        report = fence_sla.decide(candidate(draft=True), NOW)
        self.assertEqual(report["action"], "skip:draft")

    def test_security_block_is_skipped(self):
        report = fence_sla.decide(candidate(labels=["security-block"]), NOW)
        self.assertEqual(report["action"], "skip:risk-t3")

    def test_no_request_on_record_waits(self):
        report = fence_sla.decide(candidate(request=None), NOW)
        self.assertEqual(report["action"], "wait")
        self.assertFalse(report["conditions"]["3"])

    def test_a_head_that_moved_waits(self):
        report = fence_sla.decide(candidate(sha_unchanged=False), NOW)
        self.assertEqual(report["action"], "wait")
        self.assertFalse(report["conditions"]["5"])

    def test_a_skipped_head_reports_why_and_keeps_the_condition_map(self):
        report = fence_sla.decide(candidate(draft=True, other_green=False), NOW)
        self.assertTrue(report["action"].startswith("skip:"))
        self.assertEqual(set(report["conditions"]), {"1", "2", "3", "4", "5", "6"})
        self.assertEqual(report["reason"], "draft")


class ParseRequestTest(unittest.TestCase):
    def _comment(self, body, login="HugoXK", created_at=None):
        return {"body": body, "user": {"login": login},
                "created_at": (created_at or NOW).isoformat().replace("+00:00", "Z")}

    def test_a_request_line_yields_the_sha_and_the_instant(self):
        parsed = fence_sla.parse_request(
            [self._comment("Fence-request: {} at 2026-12-11T11:20:00Z".format(SHA))]
        )
        self.assertEqual(parsed["sha"], SHA)
        self.assertEqual(parsed["at"], datetime(2026, 12, 11, 11, 20, tzinfo=timezone.utc))

    def test_a_request_without_a_time_is_not_a_request(self):
        self.assertIsNone(
            fence_sla.parse_request([self._comment("Fence-request: {}".format(SHA))])
        )

    def test_a_fenced_code_block_does_not_request(self):
        body = "```\nFence-request: {} at 2026-12-11T11:20:00Z\n```".format(SHA)
        self.assertIsNone(fence_sla.parse_request([self._comment(body)]))

    def test_the_newest_request_wins(self):
        parsed = fence_sla.parse_request([
            self._comment("Fence-request: {} at 2026-12-11T09:00:00Z".format(OTHER)),
            self._comment("Fence-request: {} at 2026-12-11T11:20:00Z".format(SHA)),
        ])
        self.assertEqual(parsed["sha"], SHA)


class ReportTest(unittest.TestCase):
    def test_report_carries_the_documented_keys(self):
        reports = fence_sla.evaluate([candidate()], NOW)
        report = reports[0]
        for key in ("pr", "sha12", "age_m", "conditions", "action"):
            self.assertIn(key, report)
        self.assertEqual(report["sha12"], SHA[:12])
        self.assertEqual(report["age_m"], 31)

    def test_the_missing_line_names_the_wait(self):
        line = fence_sla.missing_line("daythread", 394, "e3941243376f", 47)
        self.assertEqual(line, "Fence-missing: daythread#394 e3941243376f 47m")

    def test_a_green_pr_without_a_request_inside_the_sla_is_quiet(self):
        reports = fence_sla.evaluate(
            [candidate(request=None, green_since=NOW - timedelta(minutes=20))], NOW
        )
        self.assertEqual(fence_sla.missing(reports), [])

    def test_a_green_pr_past_the_sla_without_a_request_is_the_alarm(self):
        reports = fence_sla.evaluate(
            [candidate(request=None, green_since=NOW - timedelta(minutes=61))], NOW
        )
        self.assertEqual(
            fence_sla.missing(reports),
            ["Fence-missing: daythread#535 {} 61m".format(SHA[:12])],
        )

    def test_a_pr_with_another_red_context_is_not_the_alarm(self):
        reports = fence_sla.evaluate(
            [candidate(request=None, other_green=False,
                       green_since=NOW - timedelta(minutes=90))], NOW
        )
        self.assertEqual(fence_sla.missing(reports), [])

    def test_check_exit_is_non_zero_only_for_a_missing_fence(self):
        self.assertEqual(fence_sla.check_exit([]), 0)
        self.assertEqual(
            fence_sla.check_exit(["Fence-missing: daythread#535 {} 61m".format(SHA[:12])]),
            1,
        )

    def test_the_constants_are_defined_once(self):
        self.assertEqual(fence_sla.REQUEST_MIN_AGE_MINUTES, 30)
        self.assertEqual(fence_sla.MISSING_SLA_MINUTES, 60)
        workflow = (REPO / ".github" / "workflows" / "fence-timeout.yml").read_text(
            encoding="utf-8"
        )
        for number in ("30", "60"):
            self.assertNotIn("{} minutes".format(number), workflow)


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = (REPO / ".github" / "workflows" / "fence-timeout.yml").read_text(
            encoding="utf-8"
        )

    def test_it_runs_every_ten_minutes_and_on_demand(self):
        self.assertIn("schedule:", self.text)
        self.assertIn('cron: "*/10 * * * *"', self.text)
        self.assertIn("workflow_dispatch:", self.text)

    def test_dry_run_defaults_to_true(self):
        self.assertIn("dry_run:", self.text)
        self.assertIn("default: true", self.text)

    def test_it_has_exactly_the_three_permissions(self):
        block = []
        for line in self.text.split("\npermissions:\n", 1)[1].splitlines():
            if not line.startswith("  "):
                break
            if line.strip():
                block.append(line.split(":")[0].strip())
        granted = set(block)
        self.assertEqual(
            granted, {"contents", "pull-requests", "statuses"}
        )
        for line in ("contents: read", "pull-requests: write", "statuses: write"):
            self.assertIn("\n  " + line, self.text)

    def test_the_token_is_the_only_secret(self):
        self.assertIn("secrets.GITHUB_TOKEN", self.text)
        self.assertNotIn("secrets.", self.text.replace("secrets.GITHUB_TOKEN", ""))


class JsonTest(unittest.TestCase):
    def test_json_is_serialisable_and_says_the_action(self):
        payload = fence_sla.evaluate([candidate(), candidate(pr=536, draft=True)], NOW)
        text = json.dumps({"candidates": payload}, sort_keys=True)
        self.assertIn('"action": "sign"', text)
        self.assertIn('"action": "skip:draft"', text)

    def test_json_mode_keeps_stdout_parseable_and_the_alarm_on_stderr(self):
        # The PR body pastes this document, so a human line inside it would break
        # the only machine evidence AC6 asks for.
        stale = candidate(
            request=None, other_green=True, green_since=NOW - timedelta(minutes=90)
        )
        with mock.patch.object(fence_sla, "collect", return_value=[stale]), \
                mock.patch.dict("os.environ", {"GH_TOKEN": "token"}):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = fence_sla.main(["--repo", "o/r", "--json", "--check"])
        self.assertEqual(code, 1)
        document = json.loads(out.getvalue())
        self.assertEqual(document["candidates"][0]["action"], "wait")
        self.assertIn("Fence-missing: r#535", err.getvalue())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

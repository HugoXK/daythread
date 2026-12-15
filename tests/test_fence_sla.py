"""The merge-fence timeout signer (#401).

`decide()` is a pure function over what the API said at one instant, so every
condition can be tested without a network: the five negative fixtures the card
names are five calls here, and each one must produce zero writes. The two API
readers that can be wrong in the same way -- the per-context state picker and
the open-pull pagination -- run against a fake client.
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / ".github" / "scripts"))

import fence_sla  # noqa: E402

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
SHA = "635f41c5fe19b4b55593408ed8c02e089d411e59"
OTHER = "d1677784" + "0" * 32


def request(at=None, sha=SHA, author_ok=True, offset=0):
    """A request as `parse_request` now shapes it: aged from `created_at`."""
    at = at or (NOW - timedelta(minutes=31))
    return {"sha": sha, "at": at, "declared": at + timedelta(minutes=offset),
            "declared_offset_m": offset, "author": "HugoXK", "author_ok": author_ok}


def candidate(**over):
    base = {
        "pr": 535,
        "head_sha": SHA,
        "other_green": True,
        "pending": [],
        "labels": ["risk:T2", "review:approved"],
        "draft": False,
        "has_fence": False,
        "fence_state": None,
        "request": request(),
        "auto_signed": False,
        "sha_unchanged": True,
        "green_since": NOW - timedelta(minutes=45),
        "required": ["ci-ok", "review-gate-runner"],
        "contexts_source": "ruleset",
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
            candidate(request=request(at=NOW - timedelta(minutes=29))), NOW
        )
        self.assertEqual(report["action"], "wait")
        self.assertFalse(report["conditions"]["3"])

    def test_a_request_naming_another_sha_is_skipped(self):
        report = fence_sla.decide(
            candidate(request=request(at=NOW - timedelta(minutes=90), sha=OTHER)), NOW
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

    # --- the backdating rule the review made blocking ---------------------

    def test_a_backdated_body_never_starts_the_clock(self):
        # A comment posted ten seconds ago whose body claims an old instant: the
        # server timestamp wins, and the mismatch is named instead of signed.
        fresh = request(at=NOW - timedelta(seconds=10), offset=-40)
        report = fence_sla.decide(candidate(request=fresh), NOW)
        self.assertEqual(report["action"], "wait")
        self.assertEqual(report["reason"], "request-backdated")
        self.assertFalse(report["conditions"]["3"])

    def test_a_body_instant_matching_the_comment_is_accepted(self):
        matched = request(at=NOW - timedelta(minutes=31), offset=2)
        report = fence_sla.decide(candidate(request=matched), NOW)
        self.assertEqual(report["action"], "sign")

    def test_a_request_from_a_non_writer_never_signs(self):
        report = fence_sla.decide(
            candidate(request=request(author_ok=False)), NOW
        )
        self.assertEqual(report["action"], "wait")
        self.assertEqual(report["reason"], "request-unauthorised")

    def test_a_declaration_in_the_future_is_refused(self):
        ahead = request(at=NOW - timedelta(minutes=31), offset=120)
        report = fence_sla.decide(candidate(request=ahead), NOW)
        self.assertEqual(report["action"], "wait")
        self.assertEqual(report["reason"], "request-future")

    # --- the remaining refusals ------------------------------------------

    def test_an_existing_fence_status_is_never_overwritten(self):
        report = fence_sla.decide(candidate(has_fence=True, fence_state="failure"), NOW)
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
        self.assertEqual(report["reason"], "no-request")
        self.assertFalse(report["conditions"]["3"])

    def test_condition_five_is_null_until_the_write_re_reads_the_head(self):
        # The report must not claim a check the code has not run: the write-time
        # re-read in `sign()` is what turns it true.
        fixture = candidate()
        del fixture["sha_unchanged"]
        report = fence_sla.decide(fixture, NOW)
        self.assertIsNone(report["conditions"]["5"])

    def test_a_head_that_moved_waits(self):
        report = fence_sla.decide(candidate(sha_unchanged=False), NOW)
        self.assertEqual(report["action"], "wait")
        self.assertEqual(report["reason"], "head-moved")

    def test_a_skipped_head_reports_why_and_keeps_the_condition_map(self):
        report = fence_sla.decide(candidate(draft=True, other_green=False), NOW)
        self.assertTrue(report["action"].startswith("skip:"))
        self.assertEqual(set(report["conditions"]), {"1", "2", "3", "4", "5", "6"})
        self.assertEqual(report["reason"], "draft")


class ParseRequestTest(unittest.TestCase):
    def _comment(self, body, login="HugoXK", created_at=None):
        created = created_at or NOW
        return {"body": body, "user": {"login": login},
                "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ")}

    def _body(self, at, sha=SHA):
        return "Fence-request: {} at {}".format(sha, at.strftime("%Y-%m-%dT%H:%M:%SZ"))

    def test_the_age_comes_from_the_comment_not_from_the_body(self):
        created = NOW - timedelta(minutes=10)
        parsed = fence_sla.parse_request([
            self._comment(self._body(NOW - timedelta(minutes=90)), created_at=created)
        ])
        self.assertEqual(parsed["at"], created)
        self.assertEqual(parsed["declared_offset_m"], -80)

    def test_a_request_without_a_parsable_time_is_still_a_request(self):
        parsed = fence_sla.parse_request([
            self._comment("Fence-request: {} at garbage".format(SHA))
        ])
        self.assertIsNotNone(parsed)
        self.assertIsNone(parsed["declared_offset_m"])
        report = fence_sla.decide(candidate(request=parsed), NOW)
        self.assertEqual(report["action"], "wait")
        self.assertEqual(report["reason"], "request-malformed")

    def test_a_malformed_newer_request_does_not_fall_back_to_an_older_one(self):
        # The reviewer's counterexample: an older valid request must not stay in
        # force after the requester posts a newer, unreadable replacement.
        old = NOW - timedelta(minutes=31)
        parsed = fence_sla.parse_request([
            self._comment(self._body(old), created_at=old),
            self._comment("Fence-request: {} at garbage".format(SHA)),
        ])
        self.assertIsNone(parsed["declared_offset_m"])
        report = fence_sla.decide(candidate(request=parsed), NOW)
        self.assertEqual(report["action"], "wait")
        self.assertEqual(report["reason"], "request-malformed")
        self.assertFalse(report["conditions"]["3"])

    def test_the_same_two_comments_in_the_other_order_agree(self):
        old = NOW - timedelta(minutes=31)
        parsed = fence_sla.parse_request([
            self._comment("Fence-request: {} at garbage".format(SHA)),
            self._comment(self._body(old), created_at=old),
        ])
        self.assertIsNone(parsed["declared_offset_m"])
        self.assertEqual(
            fence_sla.decide(candidate(request=parsed), NOW)["reason"],
            "request-malformed",
        )

    def test_a_request_without_a_server_timestamp_is_not_a_request(self):
        comment = {"body": self._body(NOW), "user": {"login": "HugoXK"}}
        self.assertIsNone(fence_sla.parse_request([comment]))

    def test_a_fenced_code_block_does_not_request(self):
        body = "```\n{}\n```".format(self._body(NOW))
        self.assertIsNone(fence_sla.parse_request([self._comment(body)]))

    def test_the_newest_comment_wins_not_the_newest_declared_instant(self):
        old = NOW - timedelta(minutes=90)
        parsed = fence_sla.parse_request([
            self._comment(self._body(old, sha=OTHER), created_at=old),
            self._comment(self._body(NOW)),  # posted now, declares now
        ])
        self.assertEqual(parsed["sha"], SHA)
        self.assertEqual(parsed["at"], NOW)


class ReportTest(unittest.TestCase):
    def test_report_carries_the_documented_keys(self):
        reports = fence_sla.evaluate([candidate()], NOW)
        report = reports[0]
        for key in ("pr", "sha12", "age_m", "conditions", "action",
                    "required", "contexts_source", "fence_state", "reason"):
            self.assertIn(key, report)
        self.assertEqual(report["sha12"], SHA[:12])
        self.assertEqual(report["age_m"], 31)
        self.assertEqual(report["contexts_source"], "ruleset")

    def test_a_static_fallback_is_visible_in_the_record_not_only_on_stderr(self):
        report = fence_sla.evaluate([candidate(contexts_source="static")], NOW)[0]
        self.assertEqual(report["contexts_source"], "static")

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

    def test_a_backdated_request_is_alarmed_as_silence(self):
        reports = fence_sla.evaluate(
            [candidate(request=request(at=NOW - timedelta(seconds=5), offset=-200),
                       green_since=NOW - timedelta(minutes=90))],
            NOW,
        )
        self.assertEqual(len(fence_sla.missing(reports)), 1)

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


class FakeClient(object):
    """Answers the handful of reads `collect`/`context_states` perform."""

    def __init__(self, paths=None, pages=None, unreadable=()):
        self.paths = paths or {}
        self.pages = list(pages or [])
        self.unreadable = tuple(unreadable)
        self.writes = []
        self.asked = []

    def get(self, path):
        self.asked.append(path)
        for prefix in self.unreadable:
            if path.startswith(prefix):
                raise urllib.error.HTTPError(path, 403, "forbidden", {}, None)
        for prefix, body in self.paths.items():
            if path.startswith(prefix):
                return body
        return []

    def get_page(self, path):
        if self.pages:
            self.asked.append(path)
            return self.pages.pop(0)
        return self.get(path), ""

    def post(self, path, payload):
        self.writes.append((path, payload))
        return {}


class ContextStatesTest(unittest.TestCase):
    """A newer failure must never be overwritten by an older success."""

    def _states(self, statuses, runs, sha="abc"):
        client = FakeClient({
            "/repos/o/r/commits/{}/statuses".format(sha): statuses,
            "/repos/o/r/commits/{}/check-runs".format(sha): {"check_runs": runs},
        })
        return fence_sla.context_states(client, "o/r", sha)

    def test_a_newer_failure_beats_an_older_success(self):
        older = "2026-12-11T11:00:00Z"
        newer = "2026-12-11T11:30:00Z"
        states = self._states(
            [{"context": "ci-ok", "state": "failure", "updated_at": newer},
             {"context": "ci-ok", "state": "success", "updated_at": older}],
            [],
        )
        self.assertEqual(states["ci-ok"]["state"], "failure")

    def test_the_same_pairs_in_the_other_order_agree(self):
        older = "2026-12-11T11:00:00Z"
        newer = "2026-12-11T11:30:00Z"
        states = self._states(
            [{"context": "ci-ok", "state": "success", "updated_at": older},
             {"context": "ci-ok", "state": "failure", "updated_at": newer}],
            [],
        )
        self.assertEqual(states["ci-ok"]["state"], "failure")

    def test_check_runs_and_statuses_are_merged_by_time_not_by_source(self):
        states = self._states(
            [{"context": "review-gate-runner", "state": "success",
              "updated_at": "2026-12-11T11:00:00Z"}],
            [{"name": "review-gate-runner", "conclusion": "failure",
              "completed_at": "2026-12-11T11:20:00Z"}],
        )
        self.assertEqual(states["review-gate-runner"]["state"], "failure")

    def test_a_queued_run_without_timestamps_displaces_an_older_success(self):
        # A queued check run has neither started_at nor completed_at, so time
        # cannot order it: it is still the current state of that name and must
        # not leave an older success standing, whichever list is read first.
        success = {"context": "ci-ok", "state": "success",
                   "updated_at": "2026-12-11T11:00:00Z"}
        queued = {"name": "ci-ok", "status": "queued", "conclusion": None,
                  "started_at": None, "completed_at": None}
        # The queued run is the current state whichever order it arrives in:
        # across the two sources, and inside the check-run list either way.
        self.assertEqual(self._states([success], [queued])["ci-ok"]["state"], "queued")
        self.assertEqual(self._states([], [queued, success])["ci-ok"]["state"], "queued")
        self.assertEqual(self._states([], [success, queued])["ci-ok"]["state"], "queued")

    def test_a_same_second_success_and_failure_fails_closed(self):
        moment = "2026-12-11T11:00:00Z"
        for pair in (
            [{"context": "ci-ok", "state": "success", "updated_at": moment},
             {"context": "ci-ok", "state": "failure", "updated_at": moment}],
            [{"context": "ci-ok", "state": "failure", "updated_at": moment},
             {"context": "ci-ok", "state": "success", "updated_at": moment}],
        ):
            states = self._states(pair, [])
            self.assertEqual(states["ci-ok"]["state"], "failure")

    def test_an_undated_failure_displaces_a_dated_success(self):
        states = self._states(
            [{"context": "ci-ok", "state": "success",
              "updated_at": "2026-12-11T11:00:00Z"}],
            [{"name": "ci-ok", "status": "completed", "conclusion": "failure",
              "completed_at": None}],
        )
        self.assertEqual(states["ci-ok"]["state"], "failure")

    def test_an_skipped_context_is_not_green(self):
        states = self._states(
            [{"context": "ci-ok", "state": "pending",
              "updated_at": "2026-12-11T11:00:00Z"}],
            [{"name": "ci-ok", "status": "completed", "conclusion": "skipped",
              "completed_at": "2026-12-11T11:10:00Z"}],
        )
        self.assertNotIn(states["ci-ok"]["state"], fence_sla.GREEN_STATES)

    def test_the_ranking_orders_green_below_pending_below_bad(self):
        self.assertLess(fence_sla.state_rank("success"), fence_sla.state_rank("queued"))
        self.assertLess(fence_sla.state_rank("queued"), fence_sla.state_rank("failure"))
        self.assertEqual(fence_sla.state_rank("success"), fence_sla.state_rank("pass"))

    def test_an_unreadable_context_is_not_green(self):
        client = FakeClient({})
        candidate = {
            "pr": 1, "head_sha": "abc", "draft": False, "labels": [],
            "required": ["ci-ok"], "contexts_source": "ruleset",
        }
        states = fence_sla.context_states(client, "o/r", "abc")
        pending = [name for name in candidate["required"]
                   if states.get(name, {}).get("state") not in ("success", "pass")]
        self.assertEqual(pending, ["ci-ok"])


class PaginationTest(unittest.TestCase):
    def test_every_open_pull_request_page_is_walked(self):
        link = ("<https://api.github.com/repos/o/r/pulls?state=open&per_page=50"
                "&page=2>; rel=\"next\"")
        client = FakeClient(pages=[([{"number": 1}], link), ([{"number": 2}], "")])
        warn = []
        pulls = fence_sla.walk_pulls(client, "o/r", warn)
        self.assertEqual([pull["number"] for pull in pulls], [1, 2])
        self.assertEqual(warn, [])

    def test_a_foreign_next_link_is_refused(self):
        link = "<https://evil.example/pulls?page=2>; rel=\"next\""
        client = FakeClient(pages=[([{"number": 1}], link)])
        warn = []
        pulls = fence_sla.walk_pulls(client, "o/r", warn)
        self.assertEqual(len(pulls), 1)
        self.assertTrue(any("foreign" in note for note in warn))

    def test_the_page_cap_is_reported_never_silent(self):
        link = ("<https://api.github.com/repos/o/r/pulls?state=open&per_page=50"
                "&page=2>; rel=\"next\"")
        client = FakeClient(pages=[([{"number": 1}], link)] * fence_sla.PULL_PAGES_MAX)
        warn = []
        fence_sla.walk_pulls(client, "o/r", warn)
        self.assertTrue(any("cap" in note for note in warn))


class CollectTest(unittest.TestCase):
    def _client(self, permission="write"):
        return FakeClient({
            "/repos/o/r/branches/main/protection":
                {"required_status_checks": {"contexts": ["ci-ok"]}},
            "/repos/o/r/rules/branches/main": [{
                "type": "required_status_checks",
                "parameters": {"required_status_checks": [
                    {"context": "review-gate-runner"},
                ]},
            }],
            "/repos/o/r/pulls": [{"number": 7, "head": {"sha": SHA},
                                  "draft": False, "labels": []}],
            "/repos/o/r/commits/{}/statuses".format(SHA): [
                {"context": "ci-ok", "state": "success",
                 "updated_at": "2026-12-11T11:00:00Z"},
            ],
            "/repos/o/r/commits/{}/check-runs".format(SHA): {"check_runs": [
                {"name": "review-gate-runner", "conclusion": "success",
                 "completed_at": "2026-12-11T11:10:00Z"},
            ]},
            "/repos/o/r/issues/7/comments": [
                {"body": "Fence-request: {} at 2026-12-11T11:00:00Z".format(SHA),
                 "user": {"login": "HugoXK"},
                 "created_at": "2026-12-11T11:00:00Z"},
            ],
            "/repos/o/r/collaborators/HugoXK/permission": {"permission": permission},
        })

    def test_a_green_pr_with_a_writer_request_is_collected_as_signable(self):
        warn = []
        candidates = fence_sla.collect(self._client(), "o/r", warn)
        self.assertEqual(len(candidates), 1)
        report = fence_sla.evaluate(candidates, NOW)[0]
        self.assertEqual(report["action"], "sign")
        self.assertTrue(report["conditions"]["1"])
        self.assertEqual(report["contexts_source"], "ruleset")

    def test_a_read_only_commenter_is_not_a_request(self):
        warn = []
        candidates = fence_sla.collect(self._client(permission="read"), "o/r", warn)
        report = fence_sla.evaluate(candidates, NOW)[0]
        self.assertEqual(report["action"], "wait")
        self.assertEqual(report["reason"], "request-unauthorised")

    def test_a_ruleset_read_failure_marks_the_record_degraded(self):
        client = self._client()
        client.unreadable = ("/repos/o/r/rules/branches/main",)
        warn = []
        candidates = fence_sla.collect(client, "o/r", warn)
        self.assertTrue(any("ruleset unreadable" in note for note in warn))
        self.assertEqual(candidates[0]["contexts_source"], "mixed")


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
        self.assertEqual(set(block), {"contents", "pull-requests", "statuses"})
        for line in ("contents: read", "pull-requests: write", "statuses: write"):
            self.assertIn("\n  " + line, self.text)

    def test_the_token_is_the_only_secret(self):
        self.assertIn("secrets.GITHUB_TOKEN", self.text)
        self.assertNotIn("secrets.", self.text.replace("secrets.GITHUB_TOKEN", ""))

    def test_an_alarm_exit_is_a_warning_not_a_failed_run(self):
        # `#401`: the `Fence-missing:` alarm is AC3's non-zero exit, so the
        # workflow must not read it as a broken signer; only an exit with no
        # alarm line (a traceback also exits 1) or a `Fence-error:` still fails.
        self.assertIn('if [ "${rc}" -eq 1 ]; then', self.text)
        self.assertIn("grep '^Fence-missing:'", self.text)
        self.assertIn("::warning::", self.text)
        self.assertIn("grep '^Fence-error:'", self.text)
        self.assertIn("exit 0", self.text)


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


class SignTest(unittest.TestCase):
    """`sign()` decides on its own reads, not on the report it was handed."""

    def test_a_head_move_after_the_state_read_aborts_the_write(self):
        client = FakeClient({"/repos/o/r/pulls/7": {"head": {"sha": OTHER}}})
        with mock.patch.object(fence_sla, "collect", return_value=[candidate(pr=7)]):
            outcome = fence_sla.sign(client, "o/r", candidate(pr=7), NOW)
        self.assertEqual(outcome, "skip:head-moved")
        self.assertEqual(client.writes, [])

    def test_a_still_decision_writes_one_status_and_one_comment(self):
        client = FakeClient({"/repos/o/r/pulls/7": {"head": {"sha": SHA}}})
        with mock.patch.object(fence_sla, "collect", return_value=[candidate(pr=7)]):
            outcome = fence_sla.sign(client, "o/r", candidate(pr=7), NOW)
        self.assertIsNone(outcome)
        self.assertEqual(len(client.writes), 2)
        self.assertIn("/statuses/" + SHA, client.writes[0][0])
        self.assertEqual(client.writes[0][1]["context"],
                         fence_sla.FENCE_CONTEXT)
        self.assertIn("Fence-auto:", client.writes[1][1]["body"])

    def test_a_re_evaluated_wait_writes_nothing(self):
        stale = candidate(pr=7, other_green=False, pending=["ci-ok"])
        client = FakeClient({"/repos/o/r/pulls/7": {"head": {"sha": SHA}}})
        with mock.patch.object(fence_sla, "collect", return_value=[stale]):
            outcome = fence_sla.sign(client, "o/r", candidate(pr=7), NOW)
        self.assertEqual(outcome, "skip:re-evaluated-other-contexts")
        self.assertEqual(client.writes, [])



class ApplyLoopTest(unittest.TestCase):
    """`#401`: one head's write failure must not abort the remaining heads."""

    def run_apply(self, candidates, side_effect, argv):
        signer = mock.Mock(side_effect=side_effect)
        env = {"GH_TOKEN": "token"}
        with mock.patch.object(fence_sla, "Client", return_value=FakeClient()), \
                mock.patch.object(fence_sla, "collect", return_value=candidates), \
                mock.patch.object(fence_sla, "sign", signer), \
                mock.patch.dict("os.environ", env):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = fence_sla.main(argv)
        return code, out.getvalue(), err.getvalue(), signer

    def test_a_per_head_error_does_not_abort_the_remaining_heads(self):
        candidates = [candidate(pr=7), candidate(pr=8)]
        code, _, err, signer = self.run_apply(
            candidates, [RuntimeError("boom"), None], ["--repo", "o/r", "--apply"]
        )
        self.assertEqual(code, 2)
        self.assertEqual(signer.call_count, 2)
        self.assertEqual(signer.call_args_list[1][0][2]["pr"], 8)
        self.assertIn("Fence-error: r#7 RuntimeError: boom", err)

    def test_a_per_head_error_still_prints_alarms_and_exits_two(self):
        candidates = [
            candidate(pr=7),
            candidate(pr=8, request=None, other_green=True,
                      green_since=NOW - timedelta(minutes=90)),
        ]
        code, out, err, signer = self.run_apply(
            candidates, [RuntimeError("boom")],
            ["--repo", "o/r", "--apply", "--check"],
        )
        self.assertEqual(code, 2)
        self.assertIn("Fence-missing: r#8", out)
        self.assertIn("Fence-error: r#7 RuntimeError: boom", err)
        self.assertEqual(signer.call_count, 1)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

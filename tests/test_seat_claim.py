"""#399: the seat-claim artifact names every refusal and gates the AC shapes.

The rule ships outside the merge gate as ``docs/399-seatclaim/seatclaim.py``;
these tests pin one named rejection per reason the parser can give, the AC4
provisional window, the AC5/AC6 surplus shapes (including ``need=0``), and the
AC7 rollout: WARN inside 72 hours, FAIL after it, short SHA as one clean FAIL
line and never a traceback.
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docs" / "399-seatclaim" / "seatclaim.py"
spec = importlib.util.spec_from_file_location("seatclaim", SCRIPT)
seatclaim = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = seatclaim
spec.loader.exec_module(seatclaim)

SHA = "a" * 40
LEAD = seatclaim.LEAD
R1, R2 = seatclaim.REVIEWERS
LANDED = datetime(2026, 12, 9, 0, tzinfo=timezone.utc)


def claim(comment_id, at, reviewer=R1, by=LEAD, sha=SHA, extra=""):
    body = "Seat-claim: {} seat=1/2 reviewer={} by={} at={}".format(
        sha, reviewer, by, at
    )
    if extra:
        body += "\n" + extra
    return seatclaim.parse_claim(comment_id, by, body)


def obj(object_id, at, reviewer, dismissed=False):
    return seatclaim.FormalObject(
        object_id=object_id,
        reviewer=reviewer,
        at=seatclaim.parse_instant(at),
        dismissed=dismissed,
    )


class NamedRejectionTest(unittest.TestCase):
    """One test per reason ``parse_claim`` can refuse a comment."""

    def rejected(self, body, reason, comment_id="1", author=LEAD):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.parse_claim(comment_id, author, body)
        self.assertIn(reason, str(caught.exception))

    def test_empty_comment(self):
        self.rejected("", "empty comment")
        self.rejected("\n\n", "empty comment")

    def test_first_line_must_start_the_claim(self):
        self.rejected(
            "hi\nSeat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
                SHA, R1, LEAD
            ),
            "first line must start with 'Seat-claim: '",
        )

    def test_quoted_claim_after_the_first_line(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z\n"
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:01:00Z".format(
                SHA, R1, LEAD, SHA, R2, LEAD
            ),
            "only on the first line",
        )

    def test_short_sha(self):
        self.rejected(
            "Seat-claim: abc123 seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
                R1, LEAD
            ),
            "full 40-hex commit id",
        )

    def test_overlong_sha(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
                "a" * 41, R1, LEAD
            ),
            "full 40-hex commit id",
        )

    def test_uppercase_sha(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
                "A" * 40, R1, LEAD
            ),
            "full 40-hex commit id",
        )

    def test_missing_at(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={}".format(SHA, R1, LEAD),
            "'at=' is required",
        )

    def test_malformed_seat_line(self):
        # A token the format does not allow (a seat name outside the two) keeps
        # the line shape, so the refusal is the generic malformed one.
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer=Daythread Review Lead by={} "
            "at=2026-12-09T00:00:00Z".format(SHA, LEAD),
            "malformed Seat-claim line",
        )

    def test_seat_out_of_range(self):
        self.rejected(
            "Seat-claim: {} seat=2/1 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
                SHA, R1, LEAD
            ),
            "1 <= n <= m <= 2",
        )
        self.rejected(
            "Seat-claim: {} seat=3/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
                SHA, R1, LEAD
            ),
            "1 <= n <= m <= 2",
        )

    def test_impossible_instant(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-02-30T00:00:00Z".format(
                SHA, R1, LEAD
            ),
            "real UTC instant",
        )

    def test_instant_without_z(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00+00:00".format(
                SHA, R1, LEAD
            ),
            "ISO UTC instant ending in Z",
        )

    def test_malformed_supersedes(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z\n"
            "Supersedes: abc".format(SHA, R1, LEAD),
            "malformed 'Supersedes: <comment-id>' line",
        )

    def test_only_the_lead_may_supersede(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by=ReviewerLogin "
            "at=2026-12-09T00:00:00Z\nSupersedes: 10".format(SHA, R1),
            "only the Lead allocation may carry Supersedes",
        )

    def test_a_claim_cannot_supersede_itself(self):
        self.rejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z\n"
            "Supersedes: 10".format(SHA, R1, LEAD),
            "a claim cannot supersede itself",
            comment_id="10",
        )


class AllocationTest(unittest.TestCase):
    def test_earliest_lead_line_governs(self):
        allocation = seatclaim.resolve(
            [claim("10", "2026-12-09T00:00:00Z"), claim("11", "2026-12-09T00:01:00Z", R2)],
            SHA,
        )
        self.assertEqual(allocation.governing.comment_id, "10")
        self.assertEqual(allocation.conflicts[0]["later"], "11")
        verdict, message, code = seatclaim.gate(allocation, [], False)
        self.assertEqual((verdict, code), ("FAIL", 1))
        self.assertIn("Supersedes", message)

    def test_supersedes_chain_moves_the_governing_line(self):
        allocation = seatclaim.resolve(
            [
                claim("10", "2026-12-09T00:00:00Z"),
                claim("11", "2026-12-09T00:01:00Z", R2, extra="Supersedes: 10"),
            ],
            SHA,
        )
        self.assertEqual(allocation.governing.comment_id, "11")
        self.assertEqual(allocation.superseded, ["10"])
        self.assertEqual(allocation.conflicts, [])

    def test_reviewer_line_never_governs(self):
        reviewer_claim = claim("20", "2026-12-09T00:00:00Z", R2, by="ReviewerLogin")
        allocation = seatclaim.resolve(
            [reviewer_claim, claim("21", "2026-12-09T00:00:18Z", R1)], SHA
        )
        self.assertEqual(allocation.governing.reviewer, R1)
        status = seatclaim.reviewer_status(
            reviewer_claim, allocation, [], datetime(2026, 12, 9, 2, tzinfo=timezone.utc)
        )
        self.assertTrue(status.startswith("void"), status)


class AC4ProvisionalTest(unittest.TestCase):
    def setUp(self):
        self.claim = claim("30", "2026-12-09T00:00:00Z", R1, by="ReviewerLogin")
        self.allocation = seatclaim.resolve([self.claim], SHA)

    def test_object_inside_five_minutes_binds(self):
        objects = [obj("r1", "2026-12-09T00:05:00Z", R1)]
        status = seatclaim.reviewer_status(
            self.claim, self.allocation, objects, datetime(2026, 12, 9, 2, tzinfo=timezone.utc)
        )
        self.assertTrue(status.startswith("valid"), status)

    def test_no_object_after_sixteen_minutes_is_void(self):
        status = seatclaim.reviewer_status(
            self.claim,
            self.allocation,
            [],
            datetime(2026, 12, 9, 0, 16, tzinfo=timezone.utc),
        )
        self.assertTrue(status.startswith("void"), status)

    def test_an_object_older_than_the_claim_never_binds(self):
        objects = [obj("r9", "2026-12-08T23:50:00Z", R1)]
        status = seatclaim.reviewer_status(
            self.claim,
            self.allocation,
            objects,
            datetime(2026, 12, 9, 2, tzinfo=timezone.utc),
        )
        self.assertTrue(status.startswith("void"), status)
        self.assertIn("predates", status)


class ACSurplusTest(unittest.TestCase):
    def test_mismatched_object_is_surplus_and_is_named(self):
        allocation = seatclaim.resolve([claim("40", "2026-12-09T00:00:00Z")], SHA)
        objects = [obj("r2", "2026-12-09T00:10:00Z", "Daythread Review Lead")]
        report = seatclaim.surplus(allocation, objects, 1)
        self.assertEqual(report["surplus_seat"], 1)
        self.assertEqual(report["surplus_objects"], ["r2"])

    def test_dismissed_object_is_not_surplus(self):
        allocation = seatclaim.resolve([claim("40", "2026-12-09T00:00:00Z")], SHA)
        objects = [
            obj("r2", "2026-12-09T00:10:00Z", "Daythread Review Lead", dismissed=True)
        ]
        self.assertEqual(seatclaim.surplus(allocation, objects, 1)["surplus_seat"], 0)

    def test_need_zero_still_sees_a_rogue_object(self):
        # AC6: today's `need=0` check cannot see this at all.
        objects = [
            obj("r3", "2026-12-09T00:10:00Z", R1),
            obj("r4", "2026-12-09T00:11:00Z", R2),
        ]
        report = seatclaim.surplus(seatclaim.Allocation(lead=LEAD, sha=SHA), objects, 0)
        self.assertEqual(report["surplus_seat"], 1)

    def test_a_real_reviewer_body_resolves_to_its_seat(self):
        body = (
            "Verdict: PASS at {}\n\nWritten-by: HugoXK-bot\n"
            "Reviewer: {} (HugoXK-bot)\nSeat: 1 of 1\n".format(SHA, R1)
        )
        objects = seatclaim.load_objects(
            [{"id": "o1", "at": "2026-12-09T00:05:00Z", "body": body}]
        )
        allocation = seatclaim.resolve([claim("50", "2026-12-09T00:00:00Z")], SHA)
        verdict, message, code = seatclaim.gate(allocation, objects, False)
        self.assertEqual((verdict, code), ("PASS", 0), message)
        self.assertEqual(seatclaim.surplus(allocation, objects, 1)["surplus_seat"], 0)


class RolloutTest(unittest.TestCase):
    def test_warn_inside_72_hours_and_fail_after(self):
        allocation = seatclaim.resolve([], SHA)
        verdict, message, code = seatclaim.gate_at(
            allocation, [], LANDED + timedelta(hours=71), LANDED
        )
        self.assertEqual((verdict, code), ("WARN", 0), message)
        verdict, message, code = seatclaim.gate_at(
            allocation, [], LANDED + timedelta(hours=73), LANDED
        )
        self.assertEqual((verdict, code), ("FAIL", 1), message)
        self.assertIn(SHA[:12], message)

    def test_no_landing_instant_is_strict_fail(self):
        verdict, _lines, code = seatclaim.check([], SHA)
        self.assertEqual((verdict, code), ("FAIL", 1))


class CliTest(unittest.TestCase):
    """The gate's own output: exit codes and one-line failures, no traceback."""

    def run_cli(self, comments, *extra, objects=None):
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "comments.json"
            cpath.write_text(json.dumps(comments), encoding="utf-8")
            argv = [sys.executable, str(SCRIPT), "check", "--comments", str(cpath)]
            argv += ["--head", SHA]
            if objects is not None:
                opath = Path(tmp) / "objects.json"
                opath.write_text(json.dumps(objects), encoding="utf-8")
                argv += ["--objects", str(opath)]
            argv += list(extra)
            return subprocess.run(argv, capture_output=True, text=True, check=False)

    def seat_line(self, comment_id="100", at="2026-12-09T00:00:00Z", reviewer=R1):
        return {
            "id": comment_id,
            "author": LEAD,
            "body": "Seat-claim: {} seat=1/2 reviewer={} by={} at={}".format(
                SHA, reviewer, LEAD, at
            ),
        }

    def test_short_sha_is_one_clean_fail_line(self):
        done = self.run_cli(
            [
                {
                    "id": "900",
                    "author": LEAD,
                    "body": "Seat-claim: abc123 seat=1/2 reviewer={} by={} "
                    "at=2026-12-09T00:00:00Z".format(R1, LEAD),
                }
            ]
        )
        self.assertEqual(done.returncode, 1, done)
        self.assertNotIn("Traceback", done.stdout + done.stderr)
        self.assertIn("FAIL comment 900:", done.stderr)
        self.assertIn("full 40-hex commit id", done.stderr)
        self.assertEqual(done.stdout, "")

    def test_no_governing_claim_warns_then_fails(self):
        warn = self.run_cli([], "--now", "2026-12-09T01:00:00Z", "--landed-at", "2026-12-09T00:00:00Z")
        self.assertEqual(warn.returncode, 0, warn)
        self.assertEqual(warn.stdout.splitlines()[0], "WARN no governing Seat-claim at " + SHA[:12])
        late = self.run_cli([], "--now", "2026-12-12T01:00:00Z", "--landed-at", "2026-12-09T00:00:00Z")
        self.assertEqual(late.returncode, 1, late)
        self.assertEqual(late.stdout.splitlines()[0], "FAIL no governing Seat-claim at " + SHA[:12])

    def test_surplus_line_names_the_object(self):
        done = self.run_cli(
            [self.seat_line()],
            "--now",
            "2026-12-09T01:00:00Z",
            objects=[
                {
                    "id": "o1",
                    "at": "2026-12-09T00:10:00Z",
                    "reviewer": "Daythread Review Lead",
                }
            ],
        )
        self.assertEqual(done.returncode, 1, done)
        self.assertIn("surplus_seat=1 ids=o1", done.stdout)
        self.assertIn("FAIL no object bound to the governing claim", done.stdout)

    def test_need_zero_surplus_fails_when_asked(self):
        objects = [
            {"id": "r3", "at": "2026-12-09T00:10:00Z", "reviewer": R1},
            {"id": "r4", "at": "2026-12-09T00:11:00Z", "reviewer": R2},
        ]
        done = self.run_cli([], "--fail-on-surplus", objects=objects)
        self.assertEqual(done.returncode, 1, done)
        self.assertIn("surplus_seat=1", done.stdout)
        self.assertIn("dispatched_not_landed=0", done.stdout)

    def test_bound_claim_passes(self):
        done = self.run_cli(
            [self.seat_line()],
            objects=[
                {
                    "id": "o2",
                    "at": "2026-12-09T00:05:00Z",
                    "reviewer": "{} (HugoXK-bot)".format(R1),
                }
            ],
        )
        self.assertEqual(done.returncode, 0, done)
        self.assertTrue(done.stdout.startswith("PASS "), done.stdout)
        self.assertIn("surplus_seat=0 ids=none", done.stdout)

    def test_selftest_is_green(self):
        done = subprocess.run(
            [sys.executable, str(SCRIPT), "selftest"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        cases = len(seatclaim._selftest_cases())
        self.assertIn("{}/{} fixture tests passed".format(cases, cases), done.stdout)


if __name__ == "__main__":
    unittest.main()

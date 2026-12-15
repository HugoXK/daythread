"""Tests for the Seat-claim rule engine (#399).

The engine at ``docs/399-seatclaim/seatclaim.py`` is the single implementation;
these tests pin the acceptance shapes from the issue:

* every rejection carries a named reason (AC1-AC3),
* a short SHA fails the gate cleanly instead of crashing (AC6),
* the surplus report counts seats, not objects, and still reports one seat when
  the requirement cannot be read (AC5/AC7, the ``thread-audit.py:120-124``
  ``need=0`` blind spot),
* the gate is WARN before the cutoff and FAIL after it (AC6),
* the declared ``by=`` must be the login that wrote the comment, so a
  bot-authored ``by=HugoXK`` cannot govern a head,
* ``check()`` prints the AC3/AC4 status of every non-Lead claim, so the
  reviewer-claim path is reachable from the tool and not only from a helper.

Run: ``python3 -m unittest tests.test_seat_claim -v``.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "dt_seatclaim", ROOT / "docs" / "399-seatclaim" / "seatclaim.py"
)
seatclaim = importlib.util.module_from_spec(SPEC)
# dataclasses resolve ``__module__`` through sys.modules during exec_module.
sys.modules["dt_seatclaim"] = seatclaim
SPEC.loader.exec_module(seatclaim)

HEAD = "a" * 40
OTHER = "c" * 40
NOW = datetime(2026, 12, 12, 7, 0, 0, tzinfo=timezone.utc)


def claim(
    cid="1",
    at="2026-12-12T06:00:00Z",
    reviewer="Daythread Reviewer 1",
    by="HugoXK",
    extra="",
    sha=HEAD,
):
    body = "Seat-claim: {} seat=1/2 reviewer={} by={} at={}".format(sha, reviewer, by, at)
    if extra:
        body += "\n" + extra
    return seatclaim.parse_claim(cid, by, body)


def obj(oid, at, reviewer, dismissed=False):
    return seatclaim.FormalObject(
        object_id=oid,
        reviewer=reviewer,
        at=seatclaim.parse_instant(at),
        dismissed=dismissed,
    )


def body_identity(body):
    return seatclaim.object_identity(body)


class RejectionTest(unittest.TestCase):
    """Every refusal names its reason; a quoted line is never an allocation."""

    def assertRejected(self, body, needle, author="HugoXK", cid="1"):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.parse_claim(cid, author, body)
        self.assertIn(needle, str(caught.exception))

    def test_empty_comment(self):
        self.assertRejected("", "empty comment")
        self.assertRejected("\n\n", "empty comment")

    def test_first_line_must_be_the_claim(self):
        self.assertRejected("hello there\n", "first line must start with")

    def test_claim_only_on_the_first_line(self):
        good = "Seat-claim: {} seat=1/2 reviewer=Daythread Reviewer 1 by=HugoXK at=2026-12-12T06:00:00Z".format(HEAD)
        self.assertRejected(
            good + "\nSeat-claim: {} seat=2/2 reviewer=Daythread Reviewer 2 by=HugoXK at=2026-12-12T06:01:00Z".format(HEAD),
            "only on the first line",
        )

    def test_short_sha_is_named(self):
        self.assertRejected(
            "Seat-claim: {} seat=1/2 reviewer=Daythread Reviewer 1 by=HugoXK at=2026-12-12T06:00:00Z".format(HEAD[:12]),
            "full 40-hex",
        )

    def test_missing_at_is_named(self):
        self.assertRejected(
            "Seat-claim: {} seat=1/2 reviewer=Daythread Reviewer 1 by=HugoXK".format(HEAD),
            "'at=' is required",
        )

    def test_malformed_tokens_are_named(self):
        self.assertRejected(
            "Seat-claim: {} seat=x/2 reviewer=Daythread Reviewer 1 by=HugoXK at=2026-12-12T06:00:00Z".format(HEAD),
            "malformed Seat-claim line",
        )

    def test_seat_range_is_named(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.parse_claim(
                "1",
                "HugoXK",
                "Seat-claim: {} seat=3/2 reviewer=Daythread Reviewer 1 by=HugoXK at=2026-12-12T06:00:00Z".format(HEAD),
            )
        self.assertIn("1 <= n <= m <= 2", str(caught.exception))

    def test_instant_format_is_named(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.parse_instant("2026-12-12T06:00:00+00:00")
        self.assertIn("ISO UTC instant ending in Z", str(caught.exception))

    def test_impossible_instant_is_named(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.parse_instant("2026-02-30T00:00:00Z")
        self.assertIn("real UTC instant", str(caught.exception))

    def test_malformed_supersedes_is_named(self):
        self.assertRejected(
            "Seat-claim: {} seat=1/2 reviewer=Daythread Reviewer 1 by=HugoXK at=2026-12-12T06:00:00Z\nSupersedes: abc".format(HEAD),
            "malformed 'Supersedes: <comment-id>' line",
        )

    def test_only_the_lead_may_supersede(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            claim(by="ReviewerLogin", extra="Supersedes: 9")
        self.assertIn("only the Lead allocation may carry Supersedes", str(caught.exception))
        self.assertRejected(
            "Seat-claim: {} seat=1/2 reviewer={} by=ReviewerLogin "
            "at=2026-12-12T06:00:00Z\nSupersedes: 10".format(HEAD, R1),
            "only the Lead allocation may carry Supersedes",
            author="ReviewerLogin",
        )

    def test_a_claim_cannot_supersede_itself(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            claim(cid="9", extra="Supersedes: 9")
        self.assertIn("cannot supersede itself", str(caught.exception))
        self.assertRejected(
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-12T06:00:00Z\n"
            "Supersedes: 10".format(HEAD, R1, LEAD),
            "cannot supersede itself",
            cid="10",
        )


class GateTest(unittest.TestCase):
    """R6: the same head is WARN before the cutoff and FAIL after it."""

    def test_short_sha_head_fails_cleanly(self):
        allocation = seatclaim.Allocation(lead="HugoXK", sha="abc123")
        verdict, message, code = seatclaim.gate(allocation, [], False)
        self.assertEqual((verdict, code), ("FAIL", 1))
        self.assertIn("no governing Seat-claim at abc123", message)

    def test_no_claim_warns_then_fails(self):
        allocation = seatclaim.resolve([], HEAD)
        self.assertEqual(seatclaim.gate(allocation, [], True)[0], "WARN")
        verdict, message, code = seatclaim.gate(allocation, [], False)
        self.assertEqual((verdict, code), ("FAIL", 1))
        self.assertIn("no governing Seat-claim at {}".format(HEAD[:12]), message)

    def test_bound_object_passes_and_names_the_seat(self):
        allocation = seatclaim.resolve([claim()], HEAD)
        body = "Verdict: APPROVE at {}\n\nReviewer: Daythread Reviewer 1 (HugoXK-bot)\n".format(HEAD)
        o = seatclaim.FormalObject(
            object_id="o1",
            reviewer=body_identity(body),
            at=seatclaim.parse_instant("2026-12-12T06:05:00Z"),
        )
        verdict, message, code = seatclaim.gate(allocation, [o], False)
        self.assertEqual((verdict, code), ("PASS", 0))
        self.assertIn("Daythread Reviewer 1", message)

    def test_unbound_object_fails_after_the_cutoff(self):
        allocation = seatclaim.resolve([claim()], HEAD)
        o = obj("o2", "2026-12-12T06:05:00Z", "Daythread Reviewer 2")
        verdict, message, code = seatclaim.gate(allocation, [o], False)
        self.assertEqual((verdict, code), ("FAIL", 1))
        self.assertIn("no object bound", message)

    def test_conflicting_dispatch_fails_and_names_both_ids(self):
        allocation = seatclaim.resolve(
            [claim("10"), claim("11", at="2026-12-12T06:18:00Z")], HEAD
        )
        verdict, message, code = seatclaim.gate(allocation, [], False)
        self.assertEqual((verdict, code), ("FAIL", 1))
        self.assertIn("10", message)
        self.assertIn("11", message)
        self.assertEqual(seatclaim.gate(allocation, [], True)[0], "WARN")

    def test_supersedes_chain_moves_governance(self):
        allocation = seatclaim.resolve(
            [
                claim("10"),
                claim(
                    "11",
                    at="2026-12-12T06:10:00Z",
                    reviewer="Daythread Reviewer 2",
                    extra="Supersedes: 10",
                ),
            ],
            HEAD,
        )
        self.assertEqual(allocation.governing.comment_id, "11")
        self.assertEqual(allocation.superseded, ["10"])
        self.assertEqual(allocation.conflicts, [])

    def test_stale_head_is_ignored(self):
        allocation = seatclaim.resolve([claim(sha=OTHER)], HEAD)
        self.assertIsNone(allocation.governing)


class SurplusTest(unittest.TestCase):
    """R4: seats are counted by identity, and a zero requirement still counts."""

    def test_mismatched_object_is_one_surplus_seat(self):
        allocation = seatclaim.resolve([claim()], HEAD)
        report = seatclaim.surplus(
            allocation, [obj("r2", "2026-12-12T06:10:00Z", "Daythread Review Lead")], 1
        )
        self.assertEqual(report["surplus_seat"], 1)
        self.assertEqual(report["surplus_objects"], ["r2"])

    def test_dismissed_object_clears_the_surplus(self):
        allocation = seatclaim.resolve([claim()], HEAD)
        report = seatclaim.surplus(
            allocation,
            [obj("r2", "2026-12-12T06:10:00Z", "Daythread Review Lead", dismissed=True)],
            1,
        )
        self.assertEqual(report["surplus_seat"], 0)
        self.assertEqual(report["surplus_objects"], [])

    def test_two_foreign_seats_are_two_not_three(self):
        # The old report added an identity tally to an object tally: 2 -> 3.
        allocation = seatclaim.resolve([claim()], HEAD)
        report = seatclaim.surplus(
            allocation,
            [
                obj("r5", "2026-12-12T06:10:00Z", "Daythread Review Lead"),
                obj("r6", "2026-12-12T06:11:00Z", "Daythread Reviewer 2"),
            ],
            1,
        )
        self.assertEqual(report["surplus_seat"], 2)
        self.assertEqual(report["surplus_objects"], ["r5", "r6"])

    def test_unlanded_dispatch_is_not_a_surplus_seat(self):
        # R5: a competing Lead dispatch that produced no object of its own is
        # reported through dispatched_not_landed only, never as a surplus seat.
        allocation = seatclaim.resolve(
            [claim("90"), claim("91", at="2026-12-12T06:05:00Z", reviewer="Daythread Reviewer 2")],
            HEAD,
        )
        report = seatclaim.surplus(
            allocation,
            [obj("r1", "2026-12-12T06:10:00Z", "Daythread Reviewer 1")],
            1,
        )
        self.assertEqual(report["surplus_seat"], 0)
        self.assertEqual(report["dispatched_not_landed"], 1)
        self.assertEqual(report["conflict_count"], 1)

    def test_zero_requirement_still_reports_the_extra_seat(self):
        # thread-audit.py skipped this with ``if need and len(seats) > need``.
        self.assertEqual(seatclaim.surplus_seat_count(["a", "b"], 0), 1)
        self.assertEqual(seatclaim.surplus_seat_count(["a", "b", "c"], 2), 1)
        self.assertEqual(seatclaim.surplus_seat_count(["a"], 0), 0)
        self.assertEqual(seatclaim.surplus_seat_count([], 0), 0)

    def test_undeclared_head_reports_one_surplus_seat(self):
        report = seatclaim.surplus(
            seatclaim.Allocation(lead="HugoXK", sha=HEAD),
            [
                obj("r3", "2026-12-12T06:10:00Z", "Daythread Reviewer 1"),
                obj("r4", "2026-12-12T06:11:00Z", "Daythread Reviewer 2"),
            ],
            0,
        )
        self.assertEqual(report["surplus_seat"], 1)


class ClaimLifecycleTest(unittest.TestCase):
    """R3: a reviewer line never governs, provisional claims bind for 15 minutes."""

    def test_reviewer_line_never_governs(self):
        early = claim("20", reviewer="Daythread Reviewer 2", by="ReviewerLogin")
        late = claim("21", at="2026-12-12T06:00:18Z", reviewer="Daythread Reviewer 1")
        allocation = seatclaim.resolve([early, late], HEAD)
        self.assertEqual(allocation.governing.comment_id, "21")
        self.assertEqual(allocation.governing.reviewer, "Daythread Reviewer 1")
        status = seatclaim.reviewer_status(early, allocation, [], NOW)
        self.assertTrue(status.startswith("void:"), status)
        self.assertIn("names Daythread Reviewer 1", status)

    def test_provisional_claim_binds_then_expires(self):
        provisional = claim("30", by="ReviewerLogin")
        allocation = seatclaim.resolve([provisional], HEAD)
        landed = seatclaim.reviewer_status(
            provisional,
            allocation,
            [obj("r1", "2026-12-12T06:05:00Z", "Daythread Reviewer 1")],
            NOW,
        )
        self.assertTrue(landed.startswith("valid: provisional"), landed)
        expired = seatclaim.reviewer_status(
            provisional, allocation, [], NOW.replace(minute=16)
        )
        self.assertEqual(expired, "void: provisional claim expired without an object")

    def test_object_before_the_claim_never_binds_it(self):
        provisional = claim("60", at="2026-12-12T06:15:00Z", by="ReviewerLogin")
        allocation = seatclaim.resolve([provisional], HEAD)
        status = seatclaim.reviewer_status(
            provisional,
            allocation,
            [obj("r9", "2026-12-12T06:00:00Z", "Daythread Reviewer 1")],
            NOW,
        )
        self.assertTrue(status.startswith("void:"), status)
        self.assertIn("predates", status)


class SelftestTest(unittest.TestCase):
    """The shipped artifact's own fixtures stay green."""

    def test_engine_selftest_is_green(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = seatclaim.selftest()
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("/{} fixture tests passed".format(len(seatclaim._selftest_cases())), out.getvalue())

# ---------------------------------------------------------------------------
# Coverage carried over from head 6360665e (kept by the merge; main's helpers
# above stay the single set of fixtures, and main's tests above stay intact).
# ---------------------------------------------------------------------------

SHA = HEAD
R1, R2 = seatclaim.REVIEWERS
LEAD = seatclaim.LEAD
SCRIPT = ROOT / "docs" / "399-seatclaim" / "seatclaim.py"
LANDED = datetime(2026, 12, 9, 0, tzinfo=timezone.utc)


class NamedRejectionTest(unittest.TestCase):
    """One test per reason ``parse_claim`` can refuse a comment."""

    def rejected(self, body, reason, comment_id="1", author=LEAD):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.parse_claim(comment_id, author, body)
        self.assertIn(reason, str(caught.exception))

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
        self.assertTrue(done.stdout.startswith("FAIL "), done.stdout)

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

    def test_ac3_void_claim_is_named_on_stdout(self):
        done = self.run_cli(
            [
                {
                    "id": "20",
                    "author": "HugoXK-bot",
                    "body": "Seat-claim: {} seat=1/2 reviewer={} by=HugoXK-bot "
                    "at=2026-12-09T00:00:00Z".format(SHA, R2),
                },
                self.seat_line("21", at="2026-12-09T00:00:18Z", reviewer=R1),
            ],
            objects=[
                {
                    "id": "o1",
                    "at": "2026-12-09T00:05:00Z",
                    "reviewer": "{} (HugoXK-bot)".format(R1),
                }
            ],
        )
        self.assertEqual(done.returncode, 0, done)
        self.assertIn("void comment 20:", done.stdout)
        self.assertIn("governing allocation names {}".format(R1), done.stdout)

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


class AuthorTest(unittest.TestCase):
    """R1: the body's by= must be the login that actually wrote the comment."""

    def body(self, by=LEAD):
        return "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-12T06:00:00Z".format(
            HEAD, R1, by
        )

    def test_a_bot_may_not_declare_itself_the_lead(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.parse_claim("1", "HugoXK-bot", self.body(by=LEAD))
        message = str(caught.exception)
        self.assertIn("comment 1", message)
        self.assertIn("HugoXK-bot", message)
        self.assertIn("'HugoXK'", message)

    def test_a_forged_lead_is_refused_at_load_time(self):
        comments = [{"id": "7", "author": "HugoXK-bot", "body": self.body(by=LEAD)}]
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.load_comments(comments)
        self.assertIn("comment 7", str(caught.exception))
        with self.assertRaises(seatclaim.SeatClaimError):
            seatclaim.check(comments, HEAD)
        # A refused claim never reaches resolve(), so it cannot govern.
        self.assertIsNone(seatclaim.resolve([], HEAD).governing)

    def test_a_genuine_lead_comment_still_governs(self):
        comments = [{"id": "8", "author": LEAD, "body": self.body(by=LEAD)}]
        objects = [obj("o1", "2026-12-12T06:05:00Z", R1)]
        verdict, lines, code = seatclaim.check(comments, HEAD, objects)
        self.assertEqual((verdict, code), ("PASS", 0), lines)
        claims, _skipped = seatclaim.load_comments(comments)
        allocation = seatclaim.resolve(claims, HEAD)
        self.assertEqual(allocation.governing.comment_id, "8")
        self.assertEqual(allocation.governing.by, LEAD)


class ReviewerClaimPathTest(unittest.TestCase):
    """AC3/AC4 through ``check()``: the status lines the tool prints."""

    def reviewer_comment(self, cid, at, reviewer, author="HugoXK-bot"):
        return {
            "id": cid,
            "author": author,
            "body": "Seat-claim: {} seat=1/2 reviewer={} by={} at={}".format(
                HEAD, reviewer, author, at
            ),
        }

    def lead_comment(self, cid, at, reviewer):
        return {
            "id": cid,
            "author": LEAD,
            "body": "Seat-claim: {} seat=1/2 reviewer={} by={} at={}".format(
                HEAD, reviewer, LEAD, at
            ),
        }

    def test_named_by_the_governing_allocation_is_valid(self):
        comments = [
            self.reviewer_comment("20", "2026-12-12T06:00:00Z", R1),
            self.lead_comment("21", "2026-12-12T06:00:18Z", R1),
        ]
        objects = [obj("o1", "2026-12-12T06:05:00Z", R1)]
        verdict, lines, code = seatclaim.check(comments, HEAD, objects)
        self.assertEqual((verdict, code), ("PASS", 0), lines)
        self.assertIn("valid comment 20: named by the governing allocation", lines)

    def test_another_seat_named_is_void_with_its_id(self):
        # The #396 shape: reviewer line at T, Lead names the other seat at T+18s.
        comments = [
            self.reviewer_comment("20", "2026-12-12T06:00:00Z", R2),
            self.lead_comment("21", "2026-12-12T06:00:18Z", R1),
        ]
        objects = [obj("o1", "2026-12-12T06:05:00Z", R1)]
        verdict, lines, code = seatclaim.check(comments, HEAD, objects)
        self.assertEqual((verdict, code), ("PASS", 0), lines)
        self.assertIn("void comment 20: governing allocation names {}".format(R1), lines)

    def test_provisional_claim_binds_its_first_object(self):
        comments = [self.reviewer_comment("30", "2026-12-12T06:00:00Z", R1)]
        objects = [obj("r1", "2026-12-12T06:05:00Z", R1)]
        verdict, lines, code = seatclaim.check(
            comments,
            HEAD,
            objects,
            now=datetime(2026, 12, 12, 6, 6, tzinfo=timezone.utc),
        )
        self.assertEqual((verdict, code), ("PASS", 0), lines)
        self.assertIn(
            "valid comment 30: provisional claim landed its first object", lines
        )

    def test_provisional_claim_expires_void_without_an_object(self):
        comments = [self.reviewer_comment("30", "2026-12-12T06:00:00Z", R1)]
        verdict, lines, code = seatclaim.check(
            comments,
            HEAD,
            [],
            now=datetime(2026, 12, 12, 6, 16, tzinfo=timezone.utc),
        )
        self.assertEqual((verdict, code), ("FAIL", 1), lines)
        self.assertIn(
            "void comment 30: provisional claim expired without an object", lines
        )


class AC5FixtureTest(unittest.TestCase):
    """The review's exact AC5 fixture: the governing object is in the list."""

    def test_governing_object_plus_one_foreign_counts_one(self):
        allocation = seatclaim.resolve([claim("60", "2026-12-12T06:00:00Z")], HEAD)
        objects = [
            obj("o1", "2026-12-12T06:05:00Z", R1),
            obj("o2", "2026-12-12T06:06:00Z", "Daythread Review Lead"),
        ]
        report = seatclaim.surplus(allocation, objects, 1)
        self.assertEqual(report["surplus_seat"], 1)
        self.assertEqual(report["surplus_objects"], ["o2"])

    def test_governing_object_plus_two_foreign_counts_two(self):
        allocation = seatclaim.resolve([claim("60", "2026-12-12T06:00:00Z")], HEAD)
        objects = [
            obj("o1", "2026-12-12T06:05:00Z", R1),
            obj("o2", "2026-12-12T06:06:00Z", "Daythread Review Lead"),
            obj("o3", "2026-12-12T06:07:00Z", R2),
        ]
        report = seatclaim.surplus(allocation, objects, 1)
        self.assertEqual(report["surplus_seat"], 2)
        self.assertEqual(report["surplus_objects"], ["o2", "o3"])


class FailOnSurplusOutputTest(unittest.TestCase):
    def test_the_verdict_line_is_fail_when_the_flag_fails_the_gate(self):
        comments = [
            {
                "id": "100",
                "author": LEAD,
                "body": "Seat-claim: {} seat=1/2 reviewer={} by={} "
                "at=2026-12-12T06:00:00Z".format(HEAD, R1, LEAD),
            }
        ]
        objects = [
            obj("o1", "2026-12-12T06:05:00Z", R1),
            obj("o2", "2026-12-12T06:06:00Z", R2),
        ]
        verdict, lines, code = seatclaim.check(
            comments, HEAD, objects, required=1, fail_on_surplus=True
        )
        self.assertEqual((verdict, code), ("FAIL", 1), lines)
        self.assertTrue(lines[0].startswith("FAIL surplus_seat=1"), lines)

class UnknownAuthorTest(unittest.TestCase):
    """A claim whose author cannot be verified is refused, never trusted."""

    def body(self):
        return "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-12T06:00:00Z".format(
            HEAD, R1, LEAD
        )

    def test_parse_claim_refuses_an_unknown_author(self):
        for author in ("", "   "):
            with self.assertRaises(seatclaim.SeatClaimError) as caught:
                seatclaim.parse_claim("1", author, self.body())
            self.assertIn("author is unknown", str(caught.exception))

    def test_load_comments_refuses_a_comment_without_an_author(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.load_comments([{"id": "2", "body": self.body()}])
        self.assertIn("comment 2", str(caught.exception))
        self.assertIn("author is missing", str(caught.exception))

    def test_check_does_not_treat_it_as_a_lead_allocation(self):
        with self.assertRaises(seatclaim.SeatClaimError):
            seatclaim.check([{"id": "2", "body": self.body()}], HEAD)

    def test_the_cli_prints_one_named_fail_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "comments.json"
            path.write_text(
                json.dumps([{"id": "2", "body": self.body()}]), encoding="utf-8"
            )
            done = subprocess.run(
                [sys.executable, str(SCRIPT), "check", "--comments", str(path), "--head", HEAD],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(done.returncode, 1, done)
        self.assertEqual(done.stdout, "")
        self.assertIn("FAIL comment 2: the author is missing", done.stderr)
        self.assertNotIn("Traceback", done.stderr)


class UnattributableObjectTest(unittest.TestCase):
    """An object with no ``Reviewer:`` line cannot bind a seat."""

    def lead_comment(self):
        return {
            "id": "100",
            "author": LEAD,
            "body": "Seat-claim: {} seat=1/2 reviewer={} by={} "
            "at=2026-12-12T06:00:00Z".format(HEAD, R1, LEAD),
        }

    def test_load_objects_refuses_it(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            seatclaim.load_objects([{"id": "o2", "at": "2026-12-12T06:06:00Z", "body": "hi"}])
        self.assertIn("object o2", str(caught.exception))
        self.assertIn("no Reviewer: line", str(caught.exception))

    def test_it_fails_the_surplus_gate_when_passed_directly(self):
        objects = [
            obj("o1", "2026-12-12T06:05:00Z", R1),
            obj("o2", "2026-12-12T06:06:00Z", None),
        ]
        verdict, lines, code = seatclaim.check(
            [self.lead_comment()], HEAD, objects, required=1, fail_on_surplus=True
        )
        self.assertEqual((verdict, code), ("FAIL", 1), lines)
        self.assertIn("ids=o2", lines[0])

    def test_the_cli_never_sees_one_because_the_loader_refuses_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "comments.json"
            cpath.write_text(json.dumps([self.lead_comment()]), encoding="utf-8")
            opath = Path(tmp) / "objects.json"
            opath.write_text(
                json.dumps(
                    [
                        {"id": "o1", "at": "2026-12-12T06:05:00Z", "reviewer": R1},
                        {"id": "o2", "at": "2026-12-12T06:06:00Z", "body": "hi"},
                    ]
                ),
                encoding="utf-8",
            )
            done = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "check",
                    "--comments",
                    str(cpath),
                    "--head",
                    HEAD,
                    "--objects",
                    str(opath),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(done.returncode, 1, done)
        self.assertIn("FAIL object o2: no Reviewer: line", done.stderr)


class MalformedFeedTest(unittest.TestCase):
    """A feed entry that cannot be read is one named FAIL, never a traceback."""

    HEAD40 = "a" * 40

    def claim(self, **over):
        body = (
            "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-12T06:00:00Z".format(
                self.HEAD40, R1, LEAD
            )
        )
        item = {"id": "1", "author": LEAD, "body": body}
        item.update(over)
        return {k: v for k, v in item.items() if v is not None}

    def run_cli(self, comments, objects=None):
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "c.json"
            cpath.write_text(json.dumps(comments), encoding="utf-8")
            argv = [sys.executable, str(SCRIPT), "check", "--comments", str(cpath)]
            argv += ["--head", self.HEAD40]
            if objects is not None:
                opath = Path(tmp) / "o.json"
                opath.write_text(json.dumps(objects), encoding="utf-8")
                argv += ["--objects", str(opath)]
            return subprocess.run(argv, capture_output=True, text=True, check=False)

    def test_a_comment_without_an_id_is_named(self):
        done = self.run_cli([self.claim(id=None)])
        self.assertEqual((done.returncode, done.stdout), (1, ""), done)
        self.assertEqual(
            done.stderr.strip(),
            "FAIL comment id must be a non-negative integer, got None",
        )
        self.assertNotIn("Traceback", done.stderr)

    def test_an_object_without_at_is_named(self):
        done = self.run_cli([self.claim()], [{"id": "o1", "reviewer": R1}])
        self.assertEqual((done.returncode, done.stdout), (1, ""), done)
        self.assertEqual(done.stderr.strip(), "FAIL object o1: 'at' is required")
        self.assertNotIn("Traceback", done.stderr)

    def test_an_object_without_an_id_is_named(self):
        done = self.run_cli([self.claim()], [{"at": "2026-12-12T06:05:00Z", "reviewer": R1}])
        self.assertEqual((done.returncode, done.stdout), (1, ""), done)
        self.assertEqual(done.stderr.strip(), "FAIL an object entry has no id")
        self.assertNotIn("Traceback", done.stderr)

    def test_the_loaders_raise_the_same_reasons(self):
        with self.assertRaises(seatclaim.SeatClaimError) as commented:
            seatclaim.load_comments([self.claim(id="")])
        self.assertIn("comment id must be", str(commented.exception))
        with self.assertRaises(seatclaim.SeatClaimError) as no_at:
            seatclaim.load_objects([{"id": "o1", "reviewer": R1}])
        self.assertIn("'at' is required", str(no_at.exception))


class UnverifiableInputTest(unittest.TestCase):
    """#572: malformed feed inputs are one named FAIL, never a traceback."""

    def run_cli(self, comments, objects=None):
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "c.json"
            cpath.write_text(json.dumps(comments), encoding="utf-8")
            argv = [sys.executable, str(SCRIPT), "check", "--comments", str(cpath)]
            argv += ["--head", SHA]
            if objects is not None:
                opath = Path(tmp) / "o.json"
                opath.write_text(json.dumps(objects), encoding="utf-8")
                argv += ["--objects", str(opath)]
            return subprocess.run(argv, capture_output=True, text=True, check=False)

    def claim(self, cid="1", at="2026-12-12T06:00:00Z"):
        return {
            "id": cid,
            "author": LEAD,
            "body": "Seat-claim: {} seat=1/2 reviewer={} by={} at={}".format(
                SHA, R1, LEAD, at
            ),
        }

    def test_non_decimal_comment_id_is_named_not_a_sort_crash(self):
        for bad in ("²", "١٢٣"):
            done = self.run_cli([self.claim(bad), self.claim("11")])
            self.assertEqual((done.returncode, done.stdout), (1, ""), done)
            self.assertIn("FAIL comment id must be a non-negative integer", done.stderr)
            self.assertIn(repr(bad), done.stderr)
            self.assertNotIn("Traceback", done.stderr)

    def test_non_string_at_is_named_as_a_seat_claim_error(self):
        for bad in (None, 123):
            done = self.run_cli(
                [self.claim()],
                [{"id": "o1", "at": bad, "reviewer": R1}],
            )
            self.assertEqual((done.returncode, done.stdout), (1, ""), done)
            self.assertIn("object o1: 'at' must be an ISO-8601 string", done.stderr)
            self.assertNotIn("Traceback", done.stderr)

    def test_non_string_reviewer_is_named_with_its_type(self):
        for bad, name in ((123, "int"), ({"seat": 1}, "dict")):
            done = self.run_cli(
                [self.claim()],
                [{"id": "o1", "at": "2026-12-12T06:05:00Z", "reviewer": bad}],
            )
            self.assertEqual((done.returncode, done.stdout), (1, ""), done)
            self.assertIn(
                "object o1: 'reviewer' must be a string, got {}".format(name),
                done.stderr,
            )
            self.assertNotIn("Traceback", done.stderr)

    def test_dismissed_unattributable_object_does_not_abort_the_audit(self):
        objects = [
            {"id": "o1", "at": "2026-12-12T06:05:00Z", "reviewer": R1},
            {
                "id": "o2",
                "at": "2026-12-12T06:06:00Z",
                "body": "inline comment only",
                "dismissed": True,
            },
        ]
        done = self.run_cli([self.claim()], objects)
        self.assertEqual(done.returncode, 0, done)
        self.assertTrue(done.stdout.startswith("PASS "), done.stdout)
        self.assertIn("surplus_seat=0 ids=none", done.stdout)
        live = [dict(objects[1], dismissed=False)]
        refused = self.run_cli([self.claim()], live)
        self.assertEqual(refused.returncode, 1, refused)
        self.assertIn("FAIL object o2: no Reviewer: line", refused.stderr)
        self.assertNotIn("Traceback", refused.stderr)


if __name__ == "__main__":
    unittest.main()

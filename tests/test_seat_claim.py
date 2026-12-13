"""Tests for the Seat-claim rule engine (#399).

The engine at ``docs/399-seatclaim/seatclaim.py`` is the single implementation;
these tests pin the acceptance shapes from the issue:

* every rejection carries a named reason (AC1-AC3),
* a short SHA fails the gate cleanly instead of crashing (AC6),
* the surplus report counts seats, not objects, and still reports one seat when
  the requirement cannot be read (AC5/AC7, the ``thread-audit.py:120-124``
  ``need=0`` blind spot),
* the gate is WARN before the cutoff and FAIL after it (AC6).

Run: ``python3 -m unittest tests.test_seat_claim -v``.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import unittest
from datetime import datetime, timezone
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

    def test_a_claim_cannot_supersede_itself(self):
        with self.assertRaises(seatclaim.SeatClaimError) as caught:
            claim(cid="9", extra="Supersedes: 9")
        self.assertIn("cannot supersede itself", str(caught.exception))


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


if __name__ == "__main__":
    unittest.main()

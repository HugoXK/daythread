import json
import unittest
from pathlib import Path

POLICY = Path(__file__).resolve().parents[1] / ".github" / "agent" / "review-policy.json"


class ReviewPolicyTest(unittest.TestCase):
    """Pin the seat arithmetic the merge check reads from the base branch.

    The check takes ``t3Seats`` and ``seatLogins`` from the pull request's base
    policy and refuses a ``risk:T3`` merge when the policy asks for more seats
    than the admitted logins can fill. Asking for more than the file admits is
    not a stricter gate, it is a gate that never opens, so the two keys are held
    consistent here instead of being discovered at merge time.
    """

    def setUp(self):
        self.policy = json.loads(POLICY.read_text(encoding="utf-8"))

    def test_version_is_three(self):
        self.assertEqual(self.policy["version"], 3)

    def test_seat_count_is_a_positive_integer(self):
        seats = self.policy["t3Seats"]
        # ``isinstance(True, int)`` is true, so the shape claim must be literal:
        # the merge check refuses a JSON boolean one layer later, and this test
        # should say the same thing at the file.
        self.assertIs(type(seats), int)
        self.assertGreaterEqual(seats, 1)

    def test_every_seat_has_a_distinct_login(self):
        seats = self.policy["t3Seats"]
        logins = self.policy["seatLogins"]
        self.assertTrue(logins)
        for login in logins:
            self.assertIsInstance(login, str)
            self.assertTrue(login)
        # Equality, not <=: the deviation note promises that the count rises to
        # 2 only in the same write that adds a distinct login per seat. <= would
        # let a later write add that login and leave the count at 1, which is
        # the same drift in the other direction.
        self.assertEqual(
            seats,
            len(set(logins)),
            "t3Seats must equal the number of distinct admitted logins; asking "
            "for fewer lowers the floor the deviation note raises only with a "
            "second login, and asking for more is refused by the merge check",
        )

    def test_deviation_is_written_down(self):
        note = self.policy["note"]
        self.assertIn("11.16", note)
        self.assertIn("Ruling C deviation", note)
        self.assertIn("same write", note)


def _seat(policy):
    """Mirror `check-verdict.sh:88-110` as measured, not as intended.

    jq accepts `1.0`, then `tostring` renders "1.0"; both integer comparisons
    error and the gate refuses, so that edge is modelled as a refusal.
    """
    seats = policy.get("t3Seats")
    if isinstance(seats, bool) or not isinstance(seats, (int, float, type(None))):
        need = "invalid"
    elif seats is None:
        need = "2"
    elif isinstance(seats, float):
        need = str(seats) if seats >= 1 and seats.is_integer() else "invalid"
    else:
        need = str(seats) if seats >= 1 else "invalid"
    logins = policy.get("seatLogins")
    if isinstance(logins, list):
        pool = logins
    else:
        required = policy.get("requiredPass")
        pool = [required] if isinstance(required, str) else list(required or [])
        pool += list(policy.get("reviewers") or [])
    nadm = len({login for login in pool if isinstance(login, str) and login.strip()})
    if need == "invalid":
        return "refuse", "not a positive integer"
    if nadm == 0:
        return "refuse", "names no admitted login"
    if not need.isdigit():
        return "refuse", "integer expression expected"
    if int(need) > nadm:
        return "refuse", "asks {} seats but names {} login(s)".format(need, nadm)
    return "accept", "{}/{}".format(need, nadm)


def _marker_error(policy):
    seats = policy.get("t3Seats")
    logins = policy.get("seatLogins") or []
    if policy.get("t3Exemption") != "ruling-c":
        return "t3Exemption must be exactly 'ruling-c'"
    if seats != 1 or len(set(logins)) != 1:
        return (
            "t3Exemption='ruling-c' needs t3Seats == 1 and one login; got t3Seats="
            "{!r} with {} login(s), and the same write that adds a second login "
            "must remove the marker".format(seats, len(set(logins)))
        )
    return None


class MarkerTest(unittest.TestCase):
    """#562 AC1/AC4/AC6: one marker, pair-legal, anchored in the note, never dropped."""

    def setUp(self):
        self.policy = json.loads(POLICY.read_text(encoding="utf-8"))

    def test_the_shipped_policy_carries_the_paired_marker(self):
        self.assertIsNone(_marker_error(self.policy))

    def test_the_marker_is_refused_when_the_deviation_ends(self):
        cases = {
            "two seats": dict(self.policy, t3Seats=2),
            "two logins": dict(self.policy, seatLogins=["a", "b"]),
            "renamed": dict(self.policy, t3Exemption="ruling-C"),
        }
        for name, policy in cases.items():
            with self.subTest(case=name):
                self.assertIn("t3Exemption", _marker_error(policy) or "")

    def test_the_note_names_the_marker_card_and_decision(self):
        note = self.policy["note"]
        for anchor in ("t3Exemption", "#562", "7678078881"):
            with self.subTest(anchor=anchor):
                self.assertIn(anchor, note)
        self.assertIn("ends in the same write that adds the second review-only login", note)

    def test_the_seat_count_stays_explicit(self):
        seats = self.policy.get("t3Seats")
        logins = self.policy.get("seatLogins") or []
        self.assertIs(type(seats), int)
        self.assertGreaterEqual(seats, 1)
        self.assertEqual(len(set(logins)), 1)
        if seats != 1:
            self.fail(
                "dropping the explicit t3Seats key makes the merge check compute "
                "need=2 > nadm=1 and refuse every risk:T3; t3Seats is {!r} with "
                "{} login(s)".format(seats, len(set(logins)))
            )


class SeatMirrorTest(unittest.TestCase):
    """#562 AC3a: the reader's need/nadm branch, both directions, plus three edges."""

    def test_the_branch_in_both_directions(self):
        cases = {
            "explicit 1 + one login": ({"t3Seats": 1, "seatLogins": ["a"]}, "accept", "1/1"),
            "explicit 2 + one login": ({"t3Seats": 2, "seatLogins": ["a"]}, "refuse", "asks 2 seats but names 1 login(s)"),
            "explicit 2 + two logins": ({"t3Seats": 2, "seatLogins": ["a", "b"]}, "accept", "2/2"),
            "absent t3Seats floors at 2": ({"seatLogins": ["a", "b"]}, "accept", "2/2"),
            "absent t3Seats + one login": ({"seatLogins": ["a"]}, "refuse", "asks 2 seats but names 1 login(s)"),
            "non-integer t3Seats": ({"t3Seats": "two", "seatLogins": ["a"]}, "refuse", "positive integer"),
            "zero t3Seats": ({"t3Seats": 0, "seatLogins": ["a"]}, "refuse", "positive integer"),
            "negative t3Seats": ({"t3Seats": -1, "seatLogins": ["a"]}, "refuse", "positive integer"),
            "seatLogins beats requiredPass": ({"t3Seats": 1, "seatLogins": ["a"], "requiredPass": "b"}, "accept", "1/1"),
            "requiredPass as a string": ({"t3Seats": 2, "requiredPass": "only"}, "refuse", "names 1 login"),
            "requiredPass as an array": ({"t3Seats": 2, "requiredPass": ["a", "b"]}, "accept", "2/2"),
            # Edge 1: refusal, never an acceptance of 1.
            "integral float t3Seats": ({"t3Seats": 1.0, "seatLogins": ["a"]}, "refuse", "integer expression expected"),
            # Edge 2: a present empty array disables the requiredPass fallback.
            "empty seatLogins array": ({"t3Seats": 1, "seatLogins": [], "requiredPass": "a"}, "refuse", "names no admitted login"),
            # Edge 3: JSON true is not a number.
            "boolean t3Seats": ({"t3Seats": True, "seatLogins": ["a"]}, "refuse", "positive integer"),
        }
        for name, (policy, decision, detail) in cases.items():
            with self.subTest(case=name):
                got_decision, got_detail = _seat(policy)
                self.assertEqual(got_decision, decision, got_detail)
                self.assertIn(detail, got_detail)

if __name__ == "__main__":
    unittest.main()

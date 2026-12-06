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


if __name__ == "__main__":
    unittest.main()

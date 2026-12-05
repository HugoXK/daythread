"""The owner-approval guard is the line grammar, not two substrings (#209)."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "owner_approval", ROOT / "scripts" / "owner_approval.py"
)
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)

HEAD = "2a7121b9ce244c459a666effcb867aec0ebc2d52"
OTHER = "943d07dfd3b2c6b9bfadd4b0d9aa92b09873bebe"
REAL = "Owner approval — {} at 2026-12-03T16:00:00Z".format(HEAD)
AUTHOR = (
    "Owner approval — {} — by Chief (delegated) — "
    "2026-12-03T16:00:00Z — owner away".format(HEAD)
)


class OwnerApprovalTest(unittest.TestCase):
    def test_a_real_line_is_accepted(self):
        self.assertTrue(owner.owner_line_present([REAL], HEAD))

    def test_the_author_instant_reason_form_is_accepted(self):
        self.assertTrue(owner.owner_line_present([AUTHOR], HEAD))

    def test_words_without_the_grammar_are_refused(self):
        text = "Gate record: the Owner approval — {} at <ISO> line is missing.".format(HEAD)
        self.assertFalse(owner.owner_line_present([text], HEAD))
        self.assertFalse(
            owner.owner_line_present(
                ["T3 needs Owner approval — {} at 2026-12-03T16:00:00Z".format(HEAD)],
                HEAD,
            )
        )

    def test_a_quoted_example_is_refused(self):
        fenced = "```\n{}\n```".format(REAL)
        indented = "    " + REAL
        inline = "`{}`".format(REAL)
        for text in (fenced, indented, inline, "> " + REAL):
            self.assertFalse(owner.owner_line_present([text], HEAD), text)

    def test_a_line_after_prose_is_still_anchored(self):
        self.assertTrue(owner.owner_line_present(["Context.\n\n" + REAL], HEAD))
        self.assertFalse(owner.owner_line_present(["Context: " + REAL], HEAD))

    def test_a_line_for_another_head_is_refused(self):
        self.assertFalse(owner.owner_line_present([REAL], OTHER))

    def test_a_placeholder_or_bad_instant_is_refused(self):
        for line in (
            "Owner approval — {} at <ISO>".format(HEAD),
            "Owner approval — {} at 2026-13-03T16:00:00Z".format(HEAD),
            "Owner approval — {} at 2026-12-03T16:00:00Z (missing)".format(HEAD),
        ):
            self.assertFalse(owner.owner_line_present([line], HEAD), line)

    def test_a_bullet_form_is_accepted(self):
        self.assertTrue(owner.owner_line_present(["- " + REAL], HEAD))


if __name__ == "__main__":
    unittest.main()

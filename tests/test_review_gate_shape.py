from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import review_gate

HEAD = "a" * 40
OTHER = "b" * 40


class FakeApi:
    def __init__(self, reviews=None, issue_comments=None, commit_comments=None, files=None):
        self.reviews = reviews or []
        self.issue_comments = issue_comments or []
        self.commit_comments = commit_comments or []
        self.files = files or []

    def __call__(self, path, method="GET", data=None):
        if "/files" in path:
            return self.files
        if "/pulls/" in path and "/reviews" in path:
            return self.reviews
        if "/issues/" in path and "/comments" in path:
            return self.issue_comments
        if "/commits/" in path and "/comments" in path:
            return self.commit_comments
        raise AssertionError("unexpected API path: {}".format(path))


def pull(author="HugoXK"):
    return {
        "number": 7,
        "user": {"login": author},
        "head": {"sha": HEAD},
        "changed_files": 1,
    }


def review(body, state="APPROVED", commit_id=HEAD):
    return {
        "user": {"login": "HugoXK-bot"},
        "commit_id": commit_id,
        "state": state,
        "body": body,
        "submitted_at": "2026-01-01T00:00:00Z",
    }


def evaluate(reviews, files=None):
    with patch.object(review_gate, "api", FakeApi(reviews=reviews, files=files or [])):
        return review_gate.evaluate(pull(), "HugoXK-bot", False)


class ReviewObjectShapeTest(unittest.TestCase):
    """#400: the gate must read the body, not trust the object's existence."""

    def test_the_object_from_396_passes_because_the_attribution_is_anywhere(self):
        # The same body that failed while the gate demanded a *trailing*
        # attribution: a section appended after `Written-by:` does not make the
        # object unauthored, and 13 of the 16 live objects look like this.
        body = (
            "Verdict: PASS at {}\n"
            "Written-by: HugoXK-bot\n"
            "Reviewer: Daythread Reviewer 1\n"
            "\n"
            "Diff review: looked at the two changed files.\n"
            "\n"
            "Note: this finding was appended after the attribution line."
        ).format(HEAD[:7])
        ok, detail = evaluate([review(body)])
        self.assertTrue(ok, detail)
        self.assertIn("approving review", detail)

    def test_a_body_with_no_attribution_at_all_fails(self):
        body = (
            "Verdict: PASS at {}\n"
            "Reviewer: Daythread Reviewer 1\n"
            "\n"
            "Diff review: nothing says who wrote this."
        ).format(HEAD[:7])
        ok, detail = evaluate([review(body)])
        self.assertFalse(ok, detail)
        self.assertIn("FAIL missing 'Written-by:", detail)

    def test_the_same_body_with_the_attribution_last_passes(self):
        body = (
            "Verdict: PASS at {}\n"
            "Reviewer: Daythread Reviewer 1\n"
            "\n"
            "Diff review: looked at the two changed files.\n"
            "Ran: make ci\n"
            "\n"
            "Written-by: HugoXK-bot"
        ).format(HEAD[:7])
        ok, detail = evaluate([review(body)])
        self.assertTrue(ok, detail)

    def test_a_foreign_sha_prefix_fails_and_names_both_shas(self):
        body = (
            "Verdict: PASS at {}\n"
            "Reviewer: Daythread Reviewer 1\n"
            "Written-by: HugoXK-bot"
        ).format(OTHER[:7])
        ok, detail = evaluate([review(body)])
        self.assertFalse(ok, detail)
        self.assertIn(OTHER[:7], detail)
        self.assertIn(HEAD[:7], detail)

    def test_a_missing_reviewer_line_fails(self):
        body = "Verdict: PASS at {}\n\nWritten-by: HugoXK-bot".format(HEAD[:7])
        ok, detail = evaluate([review(body)])
        self.assertFalse(ok, detail)
        self.assertIn("Reviewer:", detail)

    def test_a_full_head_sha_still_passes(self):
        body = (
            "Verdict: PASS at {}\n"
            "Reviewer: Daythread Reviewer 1\n"
            "Written-by: HugoXK-bot"
        ).format(HEAD)
        ok, detail = evaluate([review(body)])
        self.assertTrue(ok, detail)

    def test_a_shaped_changes_requested_object_blocks_and_names_its_branch(self):
        body = (
            "Verdict: REQUEST_CHANGES at {}\n"
            "Reviewer: Daythread Reviewer 1\n"
            "\n"
            "Diff review: two findings, both blocking.\n"
            "\n"
            "Written-by: HugoXK-bot"
        ).format(HEAD[:7])
        ok, detail = evaluate([review(body, state="CHANGES_REQUESTED")])
        self.assertFalse(ok, detail)
        self.assertIn("REQUEST_CHANGES", detail)
        self.assertIn("changes-requested review", detail)

    def test_an_unshaped_changes_requested_object_still_blocks_and_names_the_rule(self):
        # #400: shape never downgrades a block into silence. The object blocks
        # by state, and the summary still carries the rule its body failed.
        body = (
            "Verdict: REQUEST_CHANGES at {}\n"
            "Reviewer: Daythread Reviewer 1"
        ).format(HEAD[:7])
        ok, detail = evaluate([review(body, state="CHANGES_REQUESTED")])
        self.assertFalse(ok, detail)
        self.assertIn("REQUEST_CHANGES", detail)
        self.assertIn("Written-by:", detail)

    PASS_BODY = (
        "Verdict: PASS at {}\n"
        "Reviewer: Daythread Reviewer 1\n"
        "\n"
        "Diff review: nothing blocking.\n"
        "\n"
        "Written-by: HugoXK-bot"
    )

    def test_a_shaped_pass_alone_passes(self):
        ok, detail = evaluate([review(self.PASS_BODY.format(HEAD[:7]))])
        self.assertTrue(ok, detail)
        self.assertIn("PASS", detail)

    def test_an_unshaped_block_alone_blocks_and_names_the_block(self):
        body = "Verdict: REQUEST_CHANGES at {}\nReviewer: Daythread Reviewer 1".format(
            HEAD[:7]
        )
        ok, detail = evaluate([review(body, state="CHANGES_REQUESTED")])
        self.assertFalse(ok, detail)
        self.assertIn("REQUEST_CHANGES", detail)
        self.assertIn("Written-by:", detail)

    def test_a_shaped_pass_cannot_outrank_an_unshaped_block(self):
        # The block is the later object at the same head. Its body fails rule 3,
        # which must not turn it into a non-event: state blocks, shape does not.
        body = "Verdict: REQUEST_CHANGES at {}\nReviewer: Daythread Reviewer 1".format(
            HEAD[:7]
        )
        ok, detail = evaluate(
            [
                review(self.PASS_BODY.format(HEAD[:7])),
                review(body, state="CHANGES_REQUESTED"),
            ]
        )
        self.assertFalse(ok, detail)
        self.assertIn("REQUEST_CHANGES", detail)

    def test_a_shaped_pass_cannot_outrank_a_dismissed_block(self):
        body = "Verdict: REQUEST_CHANGES at {}\nReviewer: Daythread Reviewer 1\n\nWritten-by: HugoXK-bot".format(
            HEAD[:7]
        )
        ok, detail = evaluate(
            [
                review(self.PASS_BODY.format(HEAD[:7])),
                review(body, state="DISMISSED"),
            ]
        )
        self.assertFalse(ok, detail)
        self.assertIn("REQUEST_CHANGES", detail)
        self.assertIn("dismissed review", detail)

    def test_a_commented_block_blocks_before_shape(self):
        """#400 follow-up: the COMMENTED branch must read the verdict first.

        The four state branches now agree: a shaped block, an unshaped block, a
        dismissal, and a COMMENTED object whose bound verdict is
        REQUEST_CHANGES all block. Shape may still refuse to read an
        unattributed PASS as authored, but it can no longer drop a block, so a
        shaped PASS cannot outrank any of these.
        """
        block = (
            "Verdict: REQUEST_CHANGES at {}\nReviewer: Daythread Reviewer 1"
        ).format(HEAD[:7])
        shaped_pass = self.PASS_BODY.format(HEAD[:7])
        # A COMMENTED object only binds when its token is a full head sha; the
        # body still fails shape (no Written-by line), which is the case that
        # used to vanish and let the shaped PASS win.
        commented_block = (
            "Verdict: REQUEST_CHANGES at {}\nReviewer: Daythread Reviewer 1"
        ).format(HEAD)
        cases = {
            "shaped block (state)": (
                review(
                    block
                    + "\n\nDiff review: nothing to add.\n\nWritten-by: HugoXK-bot",
                    state="CHANGES_REQUESTED",
                ),
                "changes-requested review",
            ),
            "unshaped block (state)": (
                review(block, state="CHANGES_REQUESTED"),
                "Written-by:",
            ),
            "dismissed object": (review(block, state="DISMISSED"), "dismissed review"),
            "commented block (verdict, unshaped)": (
                review(commented_block, state="COMMENTED"),
                "Written-by:",
            ),
        }
        for name, (blocking, expected) in cases.items():
            with self.subTest(case=name):
                ok, detail = evaluate([review(shaped_pass), blocking])
                self.assertFalse(ok, detail)
                self.assertIn("REQUEST_CHANGES", detail)
                self.assertIn(expected, detail)

    def test_a_shaped_pass_still_passes_next_to_an_unshaped_pass(self):
        # Shape may still refuse to read an unattributed PASS as authored; that
        # only downgrades the PASS side, it never creates a block.
        unshaped_pass = "Verdict: PASS at {}\nReviewer: Daythread Reviewer 1".format(
            HEAD[:7]
        )
        ok, detail = evaluate(
            [review(unshaped_pass), review(self.PASS_BODY.format(HEAD[:7]))]
        )
        self.assertTrue(ok, detail)

    def test_a_docs_only_pull_request_still_needs_no_object(self):
        with patch.object(review_gate, "api", FakeApi(reviews=[], files=[{"filename": "docs/review.md"}])):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", True)
        self.assertTrue(ok, detail)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import review_gate

HEAD = "a" * 40
OTHER = "b" * 40


def _comment_page(pages, page):
    return pages[page - 1] if 0 < page <= len(pages) else []


class FakeApi:
    def __init__(
        self,
        reviews=None,
        issue_comments=None,
        commit_comments=None,
        files=None,
        issue_comment_pages=None,
        commit_comment_pages=None,
    ):
        self.reviews = reviews or []
        self.issue_comments = issue_comments or []
        self.issue_comment_pages = issue_comment_pages
        self.commit_comments = commit_comments or []
        self.commit_comment_pages = commit_comment_pages
        self.files = files or []

    def __call__(self, path, method="GET", data=None):
        if "/files" in path:
            return self.files
        if "/pulls/" in path and "/reviews" in path:
            return self.reviews
        match = re.search(r"[?&]page=(\d+)", path)
        page = int(match.group(1)) if match else 1
        if "/issues/" in path and "/comments" in path:
            if self.issue_comment_pages is not None:
                return _comment_page(self.issue_comment_pages, page)
            return self.issue_comments
        if "/commits/" in path and "/comments" in path:
            if self.commit_comment_pages is not None:
                return _comment_page(self.commit_comment_pages, page)
            return self.commit_comments
        raise AssertionError("unexpected API path: {}".format(path))


def pull(author="HugoXK", labels=None):
    return {
        "number": 7,
        "user": {"login": author},
        "head": {"sha": HEAD},
        "changed_files": 1,
        # `#560`: the risk label decides whether the object must cite Security.
        "labels": [{"name": name} for name in (labels or [])],
    }


def review(body, state="APPROVED", commit_id=HEAD):
    return {
        "user": {"login": "HugoXK-bot"},
        "commit_id": commit_id,
        "state": state,
        "body": body,
        "submitted_at": "2026-01-01T00:00:00Z",
    }


CLAIM = {
    "user": {"login": "HugoXK-bot"},
    "body": "Seat-claim: {}".format(HEAD),
    "created_at": "2026-01-01T00:00:00Z",
}


def evaluate(reviews, files=None, issue_comments=None, labels=None, posters=None):
    # `#560`: a shaped object is a PASS only when the same login claimed the
    # seat at this head; the fixtures that are about a *different* rule carry
    # the claim so the rule under test is the one that decides.
    comments = issue_comments if issue_comments is not None else [CLAIM]
    with patch.object(
        review_gate,
        "api",
        FakeApi(reviews=reviews, issue_comments=comments, files=files or []),
    ):
        return review_gate.evaluate(pull(labels=labels), "HugoXK-bot", False, posters)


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


class SeatClaimAndSecurityTest(unittest.TestCase):
    """`#560`: a shaped object is not a claimed seat, and a risk label needs Security.

    The incident object is `6320743795` at `#557`: an `APPROVED` review from the
    reviewer login at the head, first line `Verdict: PASS at <sha>`, carrying
    `Reviewer:` and `Written-by:` and nothing else. It satisfied every rule the
    gate had, and it greened twice (`49130490014`, `49131233620`). The fixtures
    below replay it and then show each half of the new rule.
    """

    @staticmethod
    def object_557(extra=""):
        return (
            "Verdict: PASS at {}\n"
            "Reviewer: HugoXK-bot\n"
            "Written-by: HugoXK-bot (Daythread Reviewer 1)\n"
            "{}"
        ).format(HEAD[:7], extra)

    def claim(self, head=HEAD, who="HugoXK-bot", stamp="2026-01-01T00:00:00Z"):
        return {
            "user": {"login": who},
            "body": "Seat-claim: {}".format(head),
            "created_at": stamp,
        }

    def test_the_557_object_is_refused_when_no_seat_claimed_it(self):
        ok, detail = evaluate([review(self.object_557())], issue_comments=[])
        self.assertFalse(ok, detail)
        self.assertIn("Seat-claim", detail)
        self.assertIn(HEAD[:7], detail)

    def test_a_claim_at_another_head_does_not_carry_to_this_one(self):
        ok, detail = evaluate(
            [review(self.object_557())], issue_comments=[self.claim(head=OTHER)]
        )
        self.assertFalse(ok, detail)
        self.assertIn("Seat-claim", detail)

    def test_a_claim_from_another_login_does_not_count(self):
        ok, detail = evaluate(
            [review(self.object_557())], issue_comments=[self.claim(who="someone-else")]
        )
        self.assertFalse(ok, detail)
        self.assertIn("Seat-claim", detail)

    def test_the_reviewers_own_claim_at_this_head_passes(self):
        ok, detail = evaluate([review(self.object_557())])
        self.assertTrue(ok, detail)
        self.assertIn("approving review", detail)

    def test_a_claim_inside_the_object_passes(self):
        body = self.object_557("Seat-claim: {}\n".format(HEAD))
        ok, detail = evaluate([review(body)], issue_comments=[])
        self.assertTrue(ok, detail)

    def test_a_risk_t2_object_without_a_security_line_is_refused(self):
        ok, detail = evaluate([review(self.object_557())], labels=["risk:T2"])
        self.assertFalse(ok, detail)
        self.assertIn("Security:", detail)
        self.assertIn(HEAD, detail)

    def test_a_risk_t2_object_citing_a_clear_at_its_head_passes(self):
        body = self.object_557("Security: {} — CLEAR\n".format(HEAD))
        ok, detail = evaluate([review(body)], labels=["risk:T2"])
        self.assertTrue(ok, detail)

    def test_a_risk_t2_object_citing_a_block_is_refused(self):
        body = self.object_557("Security: {} — BLOCK\n".format(HEAD))
        ok, detail = evaluate([review(body)], labels=["risk:T2"])
        self.assertFalse(ok, detail)
        self.assertIn("BLOCK", detail)

    def test_a_security_line_for_another_head_does_not_satisfy_the_tip(self):
        # A `risk:T3` tip needs the sibling citation *and* the object's own
        # citation; the object here cites another head, so it is not this tip.
        body = self.object_557("Security: {} — CLEAR\n".format(OTHER))
        comments = [
            self.claim(),
            {
                "user": {"login": "HugoXK"},
                "body": "Security: {} — CLEAR".format(HEAD),
                "created_at": "2026-01-02T00:00:00Z",
            },
        ]
        ok, detail = evaluate(
            [review(body)], issue_comments=comments, labels=["risk:T3"], posters=["HugoXK"]
        )
        self.assertFalse(ok, detail)
        self.assertIn("Security:", detail)
        self.assertIn(HEAD, detail)

    def test_an_unlabelled_object_needs_no_security_line(self):
        # The label decides: an unlabelled pull request is judged exactly as it
        # was before `#560`, so this is the no-regression row.
        ok, detail = evaluate([review(self.object_557())], labels=["priority:P2"])
        self.assertTrue(ok, detail)

    # -- Finding 1: the comment walks carried a PASS past the rule ------------

    def comment(self, body, stamp="2026-01-01T00:00:00Z", who="HugoXK-bot"):
        return {"user": {"login": who}, "body": body, "created_at": stamp}

    def test_a_pull_request_comment_pass_needs_a_claim(self):
        # The reviewer's counterexample: the same body posted as a PR comment
        # greened a risk:T2 tip with no claim and no Security row, so the
        # incident class stayed reachable with one comment.
        ok, detail = evaluate(
            [],
            issue_comments=[self.comment("Verdict: PASS at {}".format(HEAD))],
            labels=["risk:T2"],
        )
        self.assertFalse(ok, detail)
        self.assertIn("Seat-claim", detail)

    def test_a_commit_comment_pass_needs_a_claim(self):
        body = "Verdict: PASS at {}".format(HEAD)
        with patch.object(
            review_gate,
            "api",
            FakeApi(reviews=[], issue_comments=[], commit_comments=[self.comment(body)]),
        ):
            ok, detail = review_gate.evaluate(pull(labels=["risk:T2"]), "HugoXK-bot", False)
        self.assertFalse(ok, detail)
        self.assertIn("Seat-claim", detail)

    def test_a_comment_pass_after_a_claim_still_passes(self):
        # The fix is evidence, not a ban on the source: a claimed, cited comment
        # is a PASS exactly as before.
        body = "Verdict: PASS at {}\nSecurity: {} — CLEAR".format(HEAD, HEAD)
        ok, detail = evaluate(
            [],
            issue_comments=[
                self.claim(stamp="2025-12-31T00:00:00Z"),
                self.comment(body),
            ],
            labels=["risk:T2"],
        )
        self.assertTrue(ok, detail)
        self.assertIn("pull request comment", detail)

    # -- Finding 2: a claim written later cannot seat an object ---------------

    def test_a_claim_stamped_after_the_object_does_not_seat_it(self):
        # The retrofit: the object is at `2026-01-01T00:00:00Z`, the claim a day
        # later. Sorting by stamp lets the newer claim seat the older object.
        ok, detail = evaluate(
            [review(self.object_557())],
            issue_comments=[self.claim(stamp="2026-01-02T00:00:00Z")],
        )
        self.assertFalse(ok, detail)
        self.assertIn("Seat-claim", detail)
        self.assertIn("precedes", detail)

    def test_a_claim_stamped_before_the_object_seats_it(self):
        ok, detail = evaluate(
            [review(self.object_557())],
            issue_comments=[self.claim(stamp="2025-12-31T00:00:00Z")],
        )
        self.assertTrue(ok, detail)

    # -- Finding 3: one markdown rule for both lines --------------------------

    def test_an_indented_claim_does_not_count(self):
        # A four-space-indented line renders as a code block, so it is a
        # quotation, not a claim — the same rule the `Security:` line follows.
        ok, detail = evaluate(
            [review(self.object_557())],
            issue_comments=[self.comment("    Seat-claim: {}".format(HEAD))],
        )
        self.assertFalse(ok, detail)
        self.assertIn("Seat-claim", detail)

    def test_an_indented_security_line_does_not_count(self):
        body = self.object_557("    Security: {} — CLEAR\n".format(HEAD))
        ok, detail = evaluate([review(body)], labels=["risk:T2"])
        self.assertFalse(ok, detail)
        self.assertIn("Security:", detail)

    def test_the_claim_sentence_form_in_the_record_is_read(self):
        # AC1 quotes `Seat-claim: I am the single reviewer for daythread#552 at
        # d5838a28`, so the sha sits after words: the token, not adjacency to
        # the colon, is what binds.
        claim = self.comment(
            "Seat-claim: I am the single reviewer for daythread#552 at {}".format(
                HEAD[:7]
            )
        )
        ok, detail = evaluate([review(self.object_557())], issue_comments=[claim])
        self.assertTrue(ok, detail)

    # -- Review Lead's read fact: the claim list is paginated -----------------

    def test_a_claim_past_the_first_page_is_read(self):
        filler = [
            self.comment("Reviewed by hand, no verdict {}".format(index), stamp="2025-12-30T00:00:00Z")
            for index in range(review_gate.COMMENTS_PER_PAGE)
        ]
        pages = [filler, [self.claim(stamp="2026-01-01T00:00:00Z")]]
        with patch.object(
            review_gate,
            "api",
            FakeApi(reviews=[review(self.object_557())], issue_comment_pages=pages),
        ):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertTrue(ok, detail)



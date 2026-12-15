from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import review_gate

from tests.test_workflows import parse_workflow

HEAD = "a" * 40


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


def pull(author="HugoXK", changed_files=1):
    return {
        "number": 7,
        "user": {"login": author},
        "head": {"sha": HEAD},
        "changed_files": changed_files,
    }


def seat_claim(head=HEAD, who="HugoXK-bot", created_at="2025-12-31T23:59:59Z"):
    """`#560` finding 1: a comment-source PASS carries the seat line too."""
    return {
        "user": {"login": who},
        "body": "Seat-claim: {}".format(head),
        "created_at": created_at,
    }


class ReviewGateTest(unittest.TestCase):
    def test_verdict_lines(self):
        self.assertEqual(review_gate.parse_verdict("Verdict: PASS at " + HEAD), "PASS")
        self.assertEqual(
            review_gate.parse_verdict("Verdict: REQUEST_CHANGES at " + HEAD),
            "REQUEST_CHANGES",
        )
        self.assertEqual(review_gate.parse_verdict("## Review — PASS"), "PASS")
        self.assertIsNone(review_gate.parse_verdict("looks good"))

    def test_docs_only(self):
        self.assertTrue(
            review_gate.is_docs_only(["docs/review.md", "README.md", "CHANGELOG.md"])
        )
        self.assertFalse(review_gate.is_docs_only(["daythread/runtime.py"]))
        self.assertFalse(review_gate.is_docs_only([]))

    def test_t0_docs_auto_pass(self):
        fake = FakeApi(files=[{"filename": "docs/review.md"}])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", True)
        self.assertTrue(ok)
        self.assertIn("T0 docs-only", detail)

    def test_code_without_verdict_blocks(self):
        fake = FakeApi(files=[{"filename": "daythread/runtime.py"}])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", True)
        self.assertFalse(ok)

    def test_bot_cannot_pass_its_own_tip(self):
        fake = FakeApi()
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(author="HugoXK-bot"), "HugoXK-bot", False)
        self.assertFalse(ok)
        self.assertIn("identities must be separate", detail)

    def test_commit_comment_pass(self):
        fake = FakeApi(
            issue_comments=[seat_claim()],
            commit_comments=[
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": "Verdict: PASS at " + HEAD,
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ],
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertTrue(ok)
        self.assertIn("commit comment", detail)

    def _evaluate_issue_comment(self, body):
        fake = FakeApi(
            issue_comments=[
                seat_claim(),
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": body,
                    "created_at": "2026-01-01T00:00:00Z",
                },
            ]
        )
        with patch.object(review_gate, "api", fake):
            return review_gate.evaluate(pull(), "HugoXK-bot", False)

    def _evaluate_review(self, body):
        review = {
            "user": {"login": "HugoXK-bot"},
            "commit_id": HEAD,
            "state": "COMMENTED",
            "body": body,
            "submitted_at": "2026-01-01T00:00:00Z",
        }
        # `#560`: a shaped object is a PASS only when the same login claimed the
        # seat at this head, so every fixture that expects a PASS carries one.
        fake = FakeApi(reviews=[review], issue_comments=[seat_claim()])
        with patch.object(review_gate, "api", fake):
            return review_gate.evaluate(pull(), "HugoXK-bot", False)

    def test_issue_comment_markdown_wrapped_sha_binds(self):
        ok, detail = self._evaluate_issue_comment(
            "Verdict: PASS at **{}**".format(HEAD)
        )
        self.assertTrue(ok, detail)
        ok, detail = self._evaluate_issue_comment(
            "Verdict: PASS at **{}**".format("b" * 40)
        )
        self.assertFalse(ok, detail)

    def test_commented_review_wrapped_sha_forms_bind(self):
        old = "b" * 40
        for template in (
            "Verdict: PASS at {}",
            "Verdict: PASS at **{}**",
            "Verdict: PASS at ({})",
            "Verdict: PASS at `{}`",
            "Verdict: PASS at — {}",
            "Verdict: PASS sha {}",
            "Verdict: PASS at sha {}",
        ):
            suffix = "\nReviewer: Daythread Reviewer 1\nWritten-by: HugoXK-bot"
            ok, detail = self._evaluate_review(template.format(old) + suffix)
            self.assertFalse(ok, detail)
            ok, detail = self._evaluate_review(template.format(HEAD) + suffix)
            self.assertTrue(ok, detail)

    def test_commit_comment_markdown_wrapped_old_sha_is_red(self):
        fake = FakeApi(
            commit_comments=[
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": "Verdict: PASS at **{}**".format("b" * 40),
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ]
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_issue_comment_old_sha_with_new_head_in_prose_is_red(self):
        old = "b" * 40
        body = "head moved to {head}; my earlier verdict is superseded:\n\nVerdict: PASS at {old}".format(
            head=HEAD, old=old
        )
        ok, detail = self._evaluate_issue_comment(body)
        self.assertFalse(ok, detail)

    def test_issue_comment_genuine_head_verdict_is_green(self):
        body = "Verdict: PASS at {head}\n\nhead is {head}".format(head=HEAD)
        ok, detail = self._evaluate_issue_comment(body)
        self.assertTrue(ok, detail)

    def test_issue_comment_fenced_old_verdict_is_red(self):
        old = "b" * 40
        body = "head moved to {head}\n```\nVerdict: PASS at {old}\n```".format(
            head=HEAD, old=old
        )
        ok, detail = self._evaluate_issue_comment(body)
        self.assertFalse(ok, detail)

    def test_issue_comment_seven_char_prefix_is_rejected(self):
        body = "Verdict: PASS at {short}\nhead is {head}".format(
            short=HEAD[:7], head=HEAD
        )
        ok, detail = self._evaluate_issue_comment(body)
        self.assertFalse(ok, detail)

    def test_issue_comment_requires_adjacent_sha_token(self):
        old = "b" * 40
        for label, body in (
            ("no-at", "Verdict: PASS head {}".format(HEAD)),
            ("sha-old", "Verdict: PASS sha {}".format(old)),
            ("short-then-head", "Verdict: PASS at {} head {}".format(HEAD[:7], HEAD)),
            ("39-then-head", "Verdict: PASS at {} head {}".format(HEAD[:39], HEAD)),
            ("old-then-head", "Verdict: PASS at {} head {}".format(old, HEAD)),
        ):
            ok, detail = self._evaluate_issue_comment(body)
            self.assertFalse(ok, "{}: {}".format(label, detail))

    def test_issue_comment_adjacent_wrapper_forms_bind(self):
        old = "b" * 40
        for template in (
            "Verdict: PASS at {}",
            "Verdict: PASS at **{}**",
            "Verdict: PASS at ({})",
            "Verdict: PASS at `{}`",
            "Verdict: PASS at — {}",
            "Verdict: PASS at sha {}",
            "Verdict: PASS sha {}",
            "Verdict: PASS @{}",
        ):
            ok, detail = self._evaluate_issue_comment(template.format(HEAD))
            self.assertTrue(ok, "{}: {}".format(template, detail))
            ok, detail = self._evaluate_issue_comment(template.format(old))
            self.assertFalse(ok, "{}: {}".format(template, detail))

    def test_commented_review_short_adjacent_token_blocks(self):
        old = "b" * 40
        for body in (
            "Verdict: PASS at {} head {}".format(HEAD[:7], HEAD),
            "Verdict: PASS at {} head {}".format(HEAD[:39], HEAD),
            "Verdict: PASS at {} head {}".format(old, HEAD),
            "Verdict: PASS head {}".format(HEAD),
        ):
            ok, detail = self._evaluate_review(body)
            self.assertFalse(ok, "{}: {}".format(body, detail))

    def test_issue_comment_without_sha_is_red(self):
        ok, detail = self._evaluate_issue_comment("Verdict: PASS\nhead is " + HEAD)
        self.assertFalse(ok, detail)

    def test_issue_comment_first_verdict_decides(self):
        old = "b" * 40
        first_old = "Verdict: PASS at {old}\n\nhead moved to {head}".format(
            old=old, head=HEAD
        )
        ok, detail = self._evaluate_issue_comment(first_old)
        self.assertFalse(ok, detail)

        first_head = "Verdict: PASS at {head}\n\nReplaces: earlier Verdict: PASS at {old}".format(
            head=HEAD, old=old
        )
        ok, detail = self._evaluate_issue_comment(first_head)
        self.assertTrue(ok, detail)

    def test_commented_review_unfenced_old_sha_is_red(self):
        old = "b" * 40
        review = {
            "user": {"login": "HugoXK-bot"},
            "commit_id": HEAD,
            "state": "COMMENTED",
            "body": "Verdict: PASS at {}\nhead is {}".format(old, HEAD),
            "submitted_at": "2026-01-01T00:00:00Z",
        }
        fake = FakeApi(reviews=[review])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commented_review_earlier_old_sha_quote_blocks(self):
        old = "b" * 40
        review = {
            "user": {"login": "HugoXK-bot"},
            "commit_id": HEAD,
            "state": "COMMENTED",
            "body": "Earlier:\nVerdict: PASS at {}".format(old),
            "submitted_at": "2026-01-01T00:00:00Z",
        }
        fake = FakeApi(reviews=[review])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commit_comment_earlier_old_sha_quote_blocks(self):
        old = "b" * 40
        fake = FakeApi(
            commit_comments=[
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": "Earlier:\nVerdict: PASS at {}".format(old),
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ]
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commented_review_no_sha_verdict_first_line_only(self):
        def review(body):
            return {
                "user": {"login": "HugoXK-bot"},
                "commit_id": HEAD,
                "state": "COMMENTED",
                "body": body,
                "submitted_at": "2026-01-01T00:00:00Z",
            }

        # `#400`: a review object must bind the head on its first line; a sha
        # that only appears in the prose below it is no longer a binding.
        fake = FakeApi(reviews=[review("Verdict: PASS\nhead is " + HEAD)])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

        fake = FakeApi(reviews=[review("head is {}\nVerdict: PASS".format(HEAD))])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commented_review_fenced_old_verdict_is_red(self):
        old = "b" * 40
        review = {
            "user": {"login": "HugoXK-bot"},
            "commit_id": HEAD,
            "state": "COMMENTED",
            "body": "```\nVerdict: PASS at {}\n```\nhead is {}".format(old, HEAD),
            "submitted_at": "2026-01-01T00:00:00Z",
        }
        fake = FakeApi(reviews=[review])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commit_comment_fenced_old_verdict_is_red(self):
        old = "b" * 40
        fake = FakeApi(
            commit_comments=[
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": "```\nVerdict: PASS at {}\n```\nhead is {}".format(
                        old, HEAD
                    ),
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ]
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commit_comment_old_sha_is_red(self):
        old = "b" * 40
        fake = FakeApi(
            commit_comments=[
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": "Verdict: PASS at {}\nhead is {}".format(old, HEAD),
                    "created_at": "2026-01-01T00:00:00Z",
                }
            ]
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commit_comment_no_sha_verdict_first_line_only(self):
        def comment(body):
            return {
                "user": {"login": "HugoXK-bot"},
                "body": body,
                "created_at": "2026-01-01T00:00:00Z",
            }

        fake = FakeApi(
            issue_comments=[seat_claim()],
            commit_comments=[comment("Verdict: PASS\nhead is " + HEAD)],
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertTrue(ok, detail)

        fake = FakeApi(
            issue_comments=[seat_claim()],
            commit_comments=[comment("looks fine\n\nVerdict: PASS")],
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_commented_review_no_sha_after_blank_line_is_red(self):
        review = {
            "user": {"login": "HugoXK-bot"},
            "commit_id": HEAD,
            "state": "COMMENTED",
            "body": "looks fine\n\nVerdict: PASS",
            "submitted_at": "2026-01-01T00:00:00Z",
        }
        fake = FakeApi(reviews=[review])
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(), "HugoXK-bot", False)
        self.assertFalse(ok, detail)

    def test_parse_verdict_ignores_fences_and_quotes(self):
        self.assertIsNone(
            review_gate.parse_verdict("```\nVerdict: PASS at {}\n```".format(HEAD))
        )
        self.assertIsNone(
            review_gate.parse_verdict("> Verdict: PASS at {}".format(HEAD))
        )
        self.assertEqual(review_gate.parse_verdict("Verdict: PASS"), "PASS")

    def test_comment_path_is_a_separate_workflow(self):
        root = Path(__file__).resolve().parents[1] / ".github" / "workflows"
        comment = root / "review-gate-comment.yml"
        # The issue_comment run is attached to the default branch, so it needs
        # its own workflow name; `main` must never show a `review-gate` run that
        # did not gate `main`.
        self.assertTrue(comment.exists(), "review-gate-comment.yml must exist")
        text = comment.read_text()
        self.assertIn("name: review-gate-comment", text)
        self.assertIn("issue_comment:", text)
        self.assertIn("types: [created, edited]", text)
        self.assertIn("github.event.issue.pull_request != null", text)
        main_workflow = (root / "review-gate.yml").read_text()
        self.assertNotIn("issue_comment:", main_workflow)

    def test_publish_check_refuses_default_branch(self):
        posts = []

        def fake(path, method="GET", data=None):
            if method == "POST":
                posts.append(data)
                return {}
            if "/commits/main" in path:
                return {"sha": "f" * 40}
            return {"check_runs": []}

        pull = {"head": {"sha": "f" * 40}}
        with patch.object(review_gate, "api", fake), patch.object(
            review_gate, "event", lambda: {"repository": {"default_branch": "main"}}
        ):
            review_gate.publish_check(pull, True, "ok")
        self.assertEqual(posts, [])

    def test_publish_check_still_publishes_on_a_pull_request_head(self):
        posts = []

        def fake(path, method="GET", data=None):
            if method == "POST":
                posts.append(data)
                return {}
            if "/commits/main" in path:
                return {"sha": "f" * 40}
            return {"check_runs": []}

        pull = {"head": {"sha": "a" * 40}}
        with patch.object(review_gate, "api", fake), patch.object(
            review_gate, "event", lambda: {"repository": {"default_branch": "main"}}
        ):
            review_gate.publish_check(pull, True, "ok")
        self.assertEqual([post["name"] for post in posts], ["review-gate"])
        self.assertEqual(posts[0]["head_sha"], "a" * 40)

    def test_state_hold_refuses_even_when_a_pass_exists(self):
        # #414 merged with `state:hold` still applied and a PASS at the tip;
        # the gate must refuse on the label, before it reads any verdict.
        held = pull()
        held["labels"] = [{"name": "state:hold"}, {"name": "review:approved"}]
        fake = FakeApi(
            issue_comments=[
                seat_claim(),
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": "Verdict: PASS at " + HEAD,
                    "created_at": "2026-01-01T00:00:00Z",
                },
            ],
            files=[{"filename": "daythread/runtime.py"}],
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(held, "HugoXK-bot", False)
        self.assertFalse(ok)
        self.assertIn("state:hold", detail)
        self.assertIn("held", detail)

    def test_no_hold_still_reads_the_verdict(self):
        # Without the label the same fixture is a plain PASS, so the refusal
        # comes from the hold and nothing else.
        unheld = pull()
        unheld["labels"] = [{"name": "needs-review"}]
        fake = FakeApi(
            issue_comments=[
                seat_claim(),
                {
                    "user": {"login": "HugoXK-bot"},
                    "body": "Verdict: PASS at " + HEAD,
                    "created_at": "2026-01-01T00:00:00Z",
                },
            ],
            files=[{"filename": "daythread/runtime.py"}],
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(unheld, "HugoXK-bot", False)
        self.assertTrue(ok)
        self.assertIn("PASS", detail)

    def test_inline_and_quoted_verdict_forms_are_already_non_parsing(self):
        old = "b" * 40
        self.assertIsNone(review_gate.parse_verdict("Earlier: Verdict: PASS at " + old))
        self.assertIsNone(review_gate.parse_verdict("> Verdict: PASS at " + old))



WORKFLOW = (
    Path(__file__).resolve().parents[1] / ".github" / "workflows" / "review-gate.yml"
)
PR_TYPES = ["opened", "synchronize", "reopened", "ready_for_review"]
LABEL_TRIGGERS = ["labeled", "unlabeled"]
REVIEW_TYPES = ["submitted", "edited", "dismissed"]
GROUP_OPERANDS = (
    "github.event.pull_request.number",
    "github.event.issue.number",
    "github.run_id",
)
# #588: label-only transitions must re-run the gate, but they must not cancel a
# same-head run (that is the #579/#580 cancelled required context). Cross-head
# cancellation stays on for every other event.
CANCEL_IN_PROGRESS = (
    "${{ !(github.event_name == 'pull_request' && "
    "(github.event.action == 'labeled' || "
    "github.event.action == 'unlabeled')) }}"
)


def load_review_gate_workflow():
    return parse_workflow(WORKFLOW.read_text(encoding="utf-8"))


def assert_review_gate_trigger_policy(workflow):
    """#588: label flips re-run the gate without cancelling a same-head run.

    Cross-head cancellation stays on (#581 AC2): the concurrency group stays
    PR-scoped and `cancel-in-progress` stays true for pushes/reviews. It is
    disabled only for the pull_request `labeled`/`unlabeled` actions, so a
    same-head label flip queues behind a running gate instead of cancelling its
    `review-gate-runner` required context (#579, #580). The gate reads live
    labels (`state:hold`) at run time; a label-only transition changes no head.
    """
    on = workflow.get("on")
    assert isinstance(on, dict), "on: must be a mapping, got {!r}".format(on)
    pull = on.get("pull_request")
    assert isinstance(pull, dict), "on.pull_request must be a mapping"
    types = pull.get("types")
    assert isinstance(types, list), "on.pull_request.types must be a list"
    for event in LABEL_TRIGGERS:
        assert event in types, (
            "on.pull_request.types is missing {!r}: a label-only transition on an "
            "unchanged head must re-run the gate without waiting for the schedule "
            "(#588 AC1)".format(event)
        )
    assert types == PR_TYPES + LABEL_TRIGGERS, (
        "on.pull_request.types is {!r}, expected {!r}".format(
            types, PR_TYPES + LABEL_TRIGGERS
        )
    )
    reviews = on.get("pull_request_review")
    assert isinstance(reviews, dict), "on.pull_request_review must be a mapping"
    assert reviews.get("types") == REVIEW_TYPES, (
        "on.pull_request_review.types is {!r}, expected {!r}".format(
            reviews.get("types"), REVIEW_TYPES
        )
    )
    schedule = on.get("schedule")
    assert isinstance(schedule, list) and schedule and schedule[0].get(
        "cron"
    ) == "*/10 * * * *", "on.schedule is {!r}, expected the */10 cron".format(schedule)
    assert "workflow_dispatch" in on, "on.workflow_dispatch must stay"
    concurrency = workflow.get("concurrency")
    assert isinstance(concurrency, dict), "concurrency: must be a mapping"
    group = concurrency.get("group")
    assert isinstance(group, str) and group.startswith("review-gate-"), (
        "concurrency.group is {!r}, expected review-gate-<pr-key>".format(group)
    )
    expression = group[len("review-gate-") :].strip()
    assert expression.startswith("${{") and expression.endswith("}}"), (
        "concurrency.group is {!r}, expected a single ${{ ... }} expression".format(
            group
        )
    )
    operands = tuple(part.strip() for part in expression[3:-2].split("||"))
    assert operands == GROUP_OPERANDS, (
        "concurrency.group operands are {!r}, expected {!r} so one PR shares one "
        "group and push/schedule/dispatch fall back to run_id".format(
            operands, GROUP_OPERANDS
        )
    )
    cancel = concurrency.get("cancel-in-progress")
    assert cancel == CANCEL_IN_PROGRESS, (
        "concurrency.cancel-in-progress is {!r}, expected the label-scoped "
        "expression {!r}: true for cross-head cancellation (#581 AC2), false "
        "for pull_request labeled/unlabeled so a same-head label flip cannot "
        "cancel the same-head review-gate-runner (#588 AC1)".format(
            cancel, CANCEL_IN_PROGRESS
        )
    )


class ReviewGateWorkflowTriggerTest(unittest.TestCase):
    """#588: label flips re-run the gate; same-head runs are never cancelled."""

    def test_workflow_matches_the_label_trigger_policy(self):
        assert_review_gate_trigger_policy(load_review_gate_workflow())

    def test_guard_refuses_missing_label_trigger(self):
        workflow = copy.deepcopy(load_review_gate_workflow())
        workflow["on"]["pull_request"]["types"].remove("labeled")
        with self.assertRaises(AssertionError) as caught:
            assert_review_gate_trigger_policy(workflow)
        self.assertIn("labeled", str(caught.exception))
        self.assertIn("#588", str(caught.exception))

    def test_guard_refuses_same_head_cancel_on_label_flip(self):
        """Negative control: unconditional cancel turns the guard red."""
        workflow = copy.deepcopy(load_review_gate_workflow())
        workflow["concurrency"]["cancel-in-progress"] = True
        with self.assertRaises(AssertionError) as caught:
            assert_review_gate_trigger_policy(workflow)
        message = str(caught.exception)
        self.assertIn("cancel-in-progress", message)
        self.assertIn("#588", message)

    def test_guard_refuses_lost_cross_head_cancellation(self):
        workflow = copy.deepcopy(load_review_gate_workflow())
        workflow["concurrency"]["cancel-in-progress"] = "false"
        with self.assertRaises(AssertionError) as caught:
            assert_review_gate_trigger_policy(workflow)
        self.assertIn("cancel-in-progress", str(caught.exception))

    def test_guard_refuses_a_per_head_group(self):
        workflow = copy.deepcopy(load_review_gate_workflow())
        workflow["concurrency"]["group"] = (
            "review-gate-${{ github.event.pull_request.number }}-${{ github.event.pull_request.head.sha }}"
        )
        with self.assertRaises(AssertionError) as caught:
            assert_review_gate_trigger_policy(workflow)
        self.assertIn("concurrency.group", str(caught.exception))

    def test_docs_describe_the_live_trigger_and_concurrency_shape(self):
        text = (
            Path(__file__).resolve().parents[1] / "docs" / "REVIEW.md"
        ).read_text(encoding="utf-8")
        section = text.split("## What triggers the gate", 1)[1].split(
            "## Requesting review", 1
        )[0]
        flat = " ".join(section.split())
        self.assertIn("labeled", flat)
        self.assertIn("unlabeled", flat)
        self.assertIn("cancel-in-progress", flat)
        self.assertIn("same-head", flat)
        self.assertNotIn("in seconds", flat)
        self.assertNotIn("every 10 minutes", flat)


if __name__ == "__main__":
    unittest.main()

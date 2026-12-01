"""The Security-evidence rule for `risk:T3` pull requests (`#202`).

A compliant line is exactly `Security: <40-hex sha> — CLEAR|BLOCK` on the first
non-empty line of a comment. Void forms (`Security-clear:`, a wrong-length SHA,
a SHA other than the tip, a quoted or fenced line, a relayed line) never count,
and a body that carries a void form is rejected even when a compliant line
precedes it. On a `risk:T3` pull request the gate is fail-closed: no accepted
line is a failure, and an accepted `BLOCK` is a failure that names Security's
refusal rather than a missing line.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import review_gate

HEAD = "a" * 40
OLD = "b" * 40


class FakeApi:
    def __init__(self, issue_comments=None, reviews=None, commit_comments=None, files=None):
        self.issue_comments = issue_comments or []
        self.reviews = reviews or []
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


def pull(labels=None, author="HugoXK"):
    return {
        "number": 7,
        "user": {"login": author},
        "head": {"sha": HEAD},
        "changed_files": 1,
        "labels": [{"name": name} for name in (labels or [])],
    }


def comment(body, who="HugoXK", created_at="2026-01-01T00:00:00Z"):
    return {"user": {"login": who}, "body": body, "created_at": created_at}


class SecurityLineParserTest(unittest.TestCase):
    """Table-driven: every row asserts the decision, the accept flag and a reason."""

    CASES = (
        (
            "compliant-clear",
            "Security: {head} — CLEAR",
            True,
            "CLEAR",
            "compliant",
        ),
        (
            "compliant-block",
            "Security: {head} — BLOCK",
            True,
            "BLOCK",
            "compliant",
        ),
        (
            "compliant-after-blank-lines",
            "\n\nSecurity: {head} — CLEAR\n",
            True,
            "CLEAR",
            "compliant",
        ),
        (
            "security-clear-form",
            "Security-clear: {head}",
            False,
            None,
            "not the required form",
        ),
        (
            "short-sha",
            "Security: {head} — CLEAR".replace("{head}", "a" * 39),
            False,
            None,
            "not the required form",
        ),
        (
            "old-sha",
            "Security: " + OLD + " — CLEAR",
            False,
            None,
            "not the tip",
        ),
        (
            "hyphen-instead-of-em-dash",
            "Security: {head} - CLEAR",
            False,
            None,
            "not the required form",
        ),
        (
            "relayed-line",
            "Forwarding Security: {head} — CLEAR",
            False,
            None,
            "not the required form",
        ),
        (
            "quoted-line",
            "> Security: {head} — CLEAR",
            False,
            None,
            "not the required form",
        ),
        (
            "fenced-line",
            "```\nSecurity: {head} — CLEAR\n```",
            False,
            None,
            "not the required form",
        ),
        (
            "compliant-plus-void-form",
            "Security: {head} — CLEAR\nSecurity-clear: {head}",
            False,
            None,
            "void",
        ),
        (
            "compliant-with-trailing-spaces",
            "Security: {head} — CLEAR   ",
            True,
            "CLEAR",
            "compliant",
        ),
        (
            "indented-first-line",
            "    Security: {head} — CLEAR",
            False,
            None,
            "not the required form",
        ),
        (
            "compliant-plus-quoted-void-below",
            "Security: {head} — CLEAR\n> Security: {head} — BLOCK",
            False,
            None,
            "void",
        ),
        (
            "compliant-plus-fenced-void-below",
            "Security: {head} — CLEAR\n```\nSecurity: {head} — BLOCK\n```",
            False,
            None,
            "void",
        ),
        (
            "nested-fence-four-open-three-close",
            "Security: {head} — CLEAR\n````\nSecurity: {head} — BLOCK\n```",
            False,
            None,
            "void",
        ),
    )

    def test_table(self):
        for name, template, accept, decision, reason in self.CASES:
            body = template.format(head=HEAD)
            result = review_gate.parse_security_line(body, HEAD)
            with self.subTest(case=name):
                self.assertEqual(
                    result["accepted"], accept, "{}: {}".format(name, result["reason"])
                )
                self.assertEqual(result["decision"], decision, name)
                self.assertIn(reason, result["reason"], name)

    def test_void_form_beside_a_compliant_line_is_still_rejected(self):
        result = review_gate.parse_security_line(
            "Security: {head} — CLEAR\n\nSecurity-clear: {head}".format(head=HEAD),
            HEAD,
        )
        self.assertFalse(result["accepted"])
        self.assertIsNone(result["decision"])

    def test_a_security_clear_comment_elsewhere_does_not_poison_another(self):
        fake = FakeApi(
            issue_comments=[
                comment(
                    "Security-clear: {}".format(HEAD),
                    who="Daythread Security",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="Daythread Security",
                    created_at="2026-01-02T00:00:00Z",
                ),
                comment("Verdict: PASS at " + HEAD, who="HugoXK-bot"),
            ],
            reviews=[],
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(pull(labels=["risk:T3"]), "HugoXK-bot", False)
        self.assertTrue(ok, detail)


class SecurityGateTest(unittest.TestCase):
    def _evaluate(self, labels, comments, reviews=None):
        fake = FakeApi(issue_comments=comments, reviews=reviews or [])
        with patch.object(review_gate, "api", fake):
            return review_gate.evaluate(pull(labels=labels), "HugoXK-bot", False)

    def test_t3_without_a_security_line_fails_and_names_the_tip(self):
        ok, detail = self._evaluate(["risk:T3"], [])
        self.assertFalse(ok)
        self.assertIn(HEAD, detail)
        self.assertIn("Security:", detail)

    def test_t3_block_fails_and_says_security_refused(self):
        ok, detail = self._evaluate(
            ["risk:T3"], [comment("Security: {} — BLOCK".format(HEAD))]
        )
        self.assertFalse(ok)
        self.assertIn(HEAD, detail)
        self.assertIn("Security BLOCK", detail)

    def test_the_two_failures_do_not_share_wording(self):
        _, missing = self._evaluate(["risk:T3"], [])
        _, blocked = self._evaluate(
            ["risk:T3"], [comment("Security: {} — BLOCK".format(HEAD))]
        )
        self.assertNotEqual(missing, blocked)

    def test_t3_clear_with_a_pass_verdict_is_green(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [
                comment("Security: {} — CLEAR".format(HEAD), who="Daythread Security"),
                comment("Verdict: PASS at " + HEAD, who="HugoXK-bot"),
            ],
        )
        self.assertTrue(ok, detail)

    def test_t3_clear_still_needs_the_reviewer_verdict(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [comment("Security: {} — CLEAR".format(HEAD), who="Daythread Security")],
        )
        self.assertFalse(ok)
        self.assertIn("no verdict", detail)

    def test_t3_block_beats_a_pass_verdict(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [
                comment("Verdict: PASS at " + HEAD, who="HugoXK-bot"),
                comment("Security: {} — BLOCK".format(HEAD), who="Daythread Security"),
            ],
        )
        self.assertFalse(ok)
        self.assertIn("Security BLOCK", detail)

    def test_t3_line_at_an_old_sha_does_not_clear_the_tip(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [
                comment("Security: {} — CLEAR".format(OLD), who="Daythread Security"),
                comment("Verdict: PASS at " + HEAD, who="HugoXK-bot"),
            ],
        )
        self.assertFalse(ok)
        self.assertIn(HEAD, detail)
        self.assertIn("Security:", detail)

    def test_an_old_sha_block_is_a_missing_line_not_a_refusal(self):
        """A BLOCK bound to an old SHA refuses that SHA, not the current tip."""
        ok, detail = self._evaluate(
            ["risk:T3"],
            [
                comment("Security: {} — BLOCK".format(OLD), who="Daythread Security"),
                comment("Verdict: PASS at " + HEAD, who="HugoXK-bot"),
            ],
        )
        self.assertFalse(ok)
        self.assertIn(HEAD, detail)
        self.assertIn("Security:", detail)
        self.assertNotIn("BLOCK at", detail)
        self.assertNotIn("refused this tip", detail)

    def test_the_newest_security_line_wins(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [
                comment(
                    "Security: {} — BLOCK".format(HEAD),
                    who="Daythread Security",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="Daythread Security",
                    created_at="2026-01-02T00:00:00Z",
                ),
                comment("Verdict: PASS at " + HEAD, who="HugoXK-bot"),
            ],
        )
        self.assertTrue(ok, detail)

    def test_non_t3_pull_request_is_unchanged(self):
        ok, detail = self._evaluate(
            ["risk:T2"], [comment("Verdict: PASS at " + HEAD, who="HugoXK-bot")]
        )
        self.assertTrue(ok, detail)
        ok, detail = self._evaluate(["risk:T2"], [])
        self.assertFalse(ok)
        self.assertIn("no verdict", detail)


if __name__ == "__main__":
    unittest.main()

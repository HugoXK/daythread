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

import re
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import review_gate

HEAD = "a" * 40
OLD = "b" * 40
ALLOWLIST = ["HugoXK"]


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
            return _page(path, self.issue_comments)
        if "/commits/" in path and "/comments" in path:
            return self.commit_comments
        raise AssertionError("unexpected API path: {}".format(path))


def _page(path, items):
    """One 100-comment page, keyed off the request, as `/issues/{n}/comments` is."""
    match = re.search(r"[?&]page=(\d+)", path)
    page = int(match.group(1)) if match else 1
    start = (page - 1) * 100
    return list(items[start:start + 100])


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


def verdict_comment(head=HEAD, who="HugoXK-bot", created_at="2026-01-01T00:00:00Z"):
    """`#560` finding 1: a risk-labelled PASS cites Security in its own body.

    The verdict in these fixtures is a comment, so the claim and the citation
    live in the same thread as the verdict; the Security read itself is what
    each test is about.
    """
    return comment(
        "Verdict: PASS at {}\nSecurity: {} — CLEAR".format(head, head),
        who=who,
        created_at=created_at,
    )


def seat_claim(who="HugoXK-bot", head=HEAD, created_at="2025-12-31T23:59:59Z"):
    """`#560` finding 1: a comment-source PASS carries the seat line too.

    These fixtures post the verdict as a comment, so the same login claims the
    seat immediately before it; the Security read under test is unchanged.
    """
    return comment(
        "Seat-claim: {}".format(head), who=who, created_at=created_at
    )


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
                seat_claim(),
                comment(
                    "Security-clear: {}".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-02T00:00:00Z",
                ),
                verdict_comment(),
            ],
            reviews=[],
        )
        with patch.object(review_gate, "api", fake):
            ok, detail = review_gate.evaluate(
                pull(labels=["risk:T3"]), "HugoXK-bot", False, ALLOWLIST
            )
        self.assertTrue(ok, detail)


class SecurityGateTest(unittest.TestCase):
    def _evaluate(self, labels, comments, reviews=None):
        fake = FakeApi(issue_comments=[seat_claim()] + list(comments), reviews=reviews or [])
        with patch.object(review_gate, "api", fake):
            return review_gate.evaluate(
                pull(labels=labels), "HugoXK-bot", False, ALLOWLIST
            )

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
                comment("Security: {} — CLEAR".format(HEAD), who="HugoXK"),
                verdict_comment(),
            ],
        )
        self.assertTrue(ok, detail)

    def test_t3_clear_still_needs_the_reviewer_verdict(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [comment("Security: {} — CLEAR".format(HEAD), who="HugoXK")],
        )
        self.assertFalse(ok)
        self.assertIn("no verdict", detail)

    def test_t3_block_beats_a_pass_verdict(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [
                verdict_comment(),
                comment("Security: {} — BLOCK".format(HEAD), who="HugoXK"),
            ],
        )
        self.assertFalse(ok)
        self.assertIn("Security BLOCK", detail)

    def test_t3_line_at_an_old_sha_does_not_clear_the_tip(self):
        ok, detail = self._evaluate(
            ["risk:T3"],
            [
                comment("Security: {} — CLEAR".format(OLD), who="HugoXK"),
                verdict_comment(),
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
                comment("Security: {} — BLOCK".format(OLD), who="HugoXK"),
                verdict_comment(),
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
                    who="HugoXK",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-02T00:00:00Z",
                ),
                verdict_comment(),
            ],
        )
        self.assertTrue(ok, detail)

    def test_non_t3_pull_request_is_unchanged(self):
        ok, detail = self._evaluate(
            ["risk:T2"], [verdict_comment()]
        )
        self.assertTrue(ok, detail)
        ok, detail = self._evaluate(["risk:T2"], [])
        self.assertFalse(ok)
        self.assertIn("no verdict", detail)



class PagedCommentsApi:
    """Serve issue comments one page at a time, honouring `page`/`per_page`.

    `FakeApi` above answers every query with the whole list, so it cannot
    witness `#345`: a fake that returns everything for every page hides both a
    single-request read and a silent stop at a page bound.
    """

    def __init__(self, comments, fail_on_page=None):
        self.comments = comments
        self.fail_on_page = fail_on_page
        self.pages_requested = []

    def __call__(self, path, method="GET", data=None):
        if "/files" in path:
            return []
        if "/pulls/" in path and "/reviews" in path:
            return []
        if "/issues/" in path and "/comments" in path:
            query = parse_qs(urlparse(path).query)
            per_page = int(query.get("per_page", ["30"])[0])
            page = int(query.get("page", ["1"])[0])
            self.pages_requested.append(page)
            if self.fail_on_page == page:
                raise RuntimeError("comments API is down")
            start = (page - 1) * per_page
            return self.comments[start : start + per_page]
        if "/commits/" in path and "/comments" in path:
            return []
        raise AssertionError("unexpected API path: {}".format(path))


def long_comment_list(count=3001, first="CLEAR", last="BLOCK", verdict=True):
    """`count` comments, oldest first: a decision at position 1 and at the end.

    GitHub returns issue comments oldest first, so position 1 is the oldest and
    the last position is the newest — which is what "newest wins" has to read.
    """
    comments = [
        comment(
            "Security: {} — {}".format(HEAD, first),
            who="HugoXK",
            created_at="2026-01-01T00:00:00Z",
        )
    ]
    if verdict:
        # `#560` finding 1: the verdict is a comment, so the seat claims first.
        comments.append(seat_claim(created_at="2026-01-01T00:00:00Z"))
        comments.append(verdict_comment(created_at="2026-01-01T00:00:01Z"))
    while len(comments) < count - 1:
        comments.append(
            comment(
                "note {}: no Security value here".format(len(comments)),
                who="HugoXK",
                created_at="2026-01-01T00:00:02Z",
            )
        )
    comments.append(
        comment(
            "Security: {} — {}".format(HEAD, last),
            who="HugoXK",
            created_at="2026-01-02T00:00:00Z",
        )
    )
    return comments


class SecurityCommentWalkTest(unittest.TestCase):
    """`#345`: the Security read walks every page, and a partial read fails closed."""

    def _evaluate(self, fake, labels=("risk:T3",)):
        with patch.object(review_gate, "api", fake):
            return review_gate.evaluate(
                pull(labels=list(labels)), "HugoXK-bot", False, ALLOWLIST
            )

    def _pull(self, fake):
        with patch.object(review_gate, "api", fake):
            return review_gate.pull_security_line(7, HEAD, ALLOWLIST)

    def test_a_newer_block_on_the_last_page_beats_a_clear_on_the_first(self):
        fake = PagedCommentsApi(long_comment_list())
        ok, detail = self._evaluate(fake)
        self.assertFalse(ok)
        self.assertIn("Security BLOCK", detail)
        # The walk reached the end: 3,001 comments are 31 pages, and the last
        # page was fetched. A single-request read would stop at page 1.
        self.assertIn(31, fake.pages_requested)
        self.assertEqual(sorted(fake.pages_requested), list(range(1, 32)))

    def test_a_newer_clear_on_the_last_page_beats_a_block_on_the_first(self):
        fake = PagedCommentsApi(long_comment_list(first="BLOCK", last="CLEAR"))
        ok, detail = self._evaluate(fake)
        self.assertTrue(ok, detail)
        self.assertIn(31, fake.pages_requested)

    def test_the_shipped_probe_completes_well_inside_the_bound(self):
        self.assertGreater(
            review_gate.MAX_COMMENT_PAGES * review_gate.COMMENTS_PER_PAGE, 3001
        )
        # 3,001 comments must not be near the bound at all: 31 pages of 400.
        self.assertGreater(review_gate.MAX_COMMENT_PAGES, 31)

    def test_a_walk_that_hits_the_bound_fails_closed(self):
        fake = PagedCommentsApi(long_comment_list())
        with patch.object(review_gate, "MAX_COMMENT_PAGES", 2):
            decision, detail = self._pull(fake)
        self.assertIsNone(decision)
        self.assertIn("truncated at page 2", detail)
        self.assertNotIn("Security CLEAR", detail)

    def test_the_truncated_walk_is_not_reported_as_clear(self):
        fake = PagedCommentsApi(long_comment_list(first="BLOCK", last="CLEAR"))
        with patch.object(review_gate, "MAX_COMMENT_PAGES", 2):
            ok, detail = self._evaluate(fake)
        self.assertFalse(ok)
        self.assertIn("truncated at page", detail)
        self.assertNotIn("Security CLEAR", detail)

    def test_the_same_data_decides_block_when_the_bound_allows_the_walk(self):
        fake = PagedCommentsApi(long_comment_list(first="BLOCK", last="CLEAR"))
        decision, detail = self._pull(fake)
        self.assertEqual(decision, "CLEAR")
        self.assertIn("Security CLEAR", detail)

    def test_a_failed_page_read_fails_closed(self):
        fake = PagedCommentsApi(long_comment_list(first="CLEAR"), fail_on_page=2)
        decision, detail = self._pull(fake)
        self.assertIsNone(decision)
        self.assertIn("unreadable at page 2", detail)
        self.assertIn("a newer line may exist", detail)

    def test_a_short_page_ends_the_walk(self):
        fake = PagedCommentsApi(long_comment_list(count=150, first="CLEAR"))
        decision, detail = self._pull(fake)
        self.assertEqual(decision, "BLOCK")
        self.assertEqual(sorted(fake.pages_requested), [1, 2])


class SecurityClaimTestRows(unittest.TestCase):
    """`#219` AC1/AC2: prefixed Security claims below the line still void.

    The nine rows are tests, not the definition: the claim test lives in
    `parse_security_line`, so these rows only witness the shapes reviewers use.
    """

    FIRST_CLEAR = "Security: {head} — CLEAR"

    PREFIXED_CLAIM_ROWS = (
        "Forwarding Security: {head} — BLOCK",
        "- Security: {head} — BLOCK",
        "**Security: {head} — BLOCK**",
        "| Security: {head} — BLOCK |",
        "~~ Security: {head} — BLOCK ~~",
        "__Security: {head} — BLOCK__",
        "## Security: {head} — BLOCK",
        "1. Security: {head} — BLOCK",
        "> Security: {head} — BLOCK",
    )

    def test_ac1_each_prefixed_claim_row_voids_and_names_the_line(self):
        for row in self.PREFIXED_CLAIM_ROWS:
            body = "{}\n{}".format(
                self.FIRST_CLEAR.format(head=HEAD), row.format(head=HEAD)
            )
            result = review_gate.parse_security_line(body, HEAD)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], False, body)
                self.assertIsNone(result["decision"], body)
                self.assertIn(
                    "void Security form present beside the first line",
                    result["reason"],
                )
                # Names the offending line: the reason quotes its first 60
                # characters. A quote marker is normalised away today, so
                # accept either form for that regression row.
                named = row.format(head=HEAD).strip()[:60]
                normalised = re.sub(r"^(?:>\s*)+", "", named).lstrip("`~")
                self.assertTrue(
                    named in result["reason"] or normalised in result["reason"],
                    result["reason"],
                )

    def test_ac2_an_unprefixed_claim_below_the_line_is_still_void(self):
        body = self.FIRST_CLEAR.format(head=HEAD) + "\n" + "Security: {} — BLOCK".format(HEAD)
        result = review_gate.parse_security_line(body, HEAD)
        self.assertIs(result["accepted"], False)
        self.assertIsNone(result["decision"])


class SecurityClaimPositiveControlTest(unittest.TestCase):
    """`#219` AC2: the exact line and ordinary evidence lines stay accepted."""

    FIRST_CLEAR = "Security: {head} — CLEAR"

    def test_the_exact_line_and_its_trailing_space_form_are_accepted(self):
        for row in ("Security: {head} — CLEAR", "Security: {head} — CLEAR   "):
            body = row.format(head=HEAD)
            result = review_gate.parse_security_line(body, HEAD)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], True, result["reason"])
                self.assertEqual(result["decision"], "CLEAR")

    def test_prose_and_reference_lines_stay_accepted(self):
        for row in (
            "the security section above says why",
            "see Security: for details",
            "Diff review: checked the parser at the tip",
            "Ran: make ci -> rc=0",
        ):
            body = "{}\n{}".format(self.FIRST_CLEAR.format(head=HEAD), row)
            result = review_gate.parse_security_line(body, HEAD)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], True, result["reason"])
                self.assertEqual(result["decision"], "CLEAR")

    def test_an_inline_code_quotation_is_not_a_claim(self):
        body = "{}\nI verified `Security: {} — BLOCK` above".format(
            self.FIRST_CLEAR.format(head=HEAD), HEAD
        )
        result = review_gate.parse_security_line(body, HEAD)
        self.assertIs(result["accepted"], True, result["reason"])
        self.assertEqual(result["decision"], "CLEAR")


class SecurityVoidFormsStillVoidTest(unittest.TestCase):
    """`#219` AC3: every shipped void form keeps its verdict."""

    FIRST_CLEAR = "Security: {head} — CLEAR"

    def test_existing_void_forms_below_a_compliant_line_stay_void(self):
        for row in (
            "> Security: {head} — CLEAR",
            "    Security: {head} — CLEAR",
            "```\nSecurity: {head} — BLOCK\n```",
            "Security-clear: {head}",
            "Security: " + "z" * 40 + " — BLOCK",
            "Security: " + "a" * 39 + " — BLOCK",
            "Security: {old} — BLOCK",
        ):
            body = "{}\n{}".format(
                self.FIRST_CLEAR.format(head=HEAD), row.format(head=HEAD, old=OLD)
            )
            result = review_gate.parse_security_line(body, HEAD)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], False, row)
                self.assertIsNone(result["decision"], row)
                self.assertIn(
                    "void Security form present beside the first line",
                    result["reason"],
                )

    def test_a_relayed_or_proxied_first_line_stays_rejected(self):
        for row in (
            "Forwarding Security: {head} — CLEAR",
            "Security (via Lead): {head} — CLEAR",
            "Security-clear: {head}",
            "    Security: {head} — CLEAR",
        ):
            result = review_gate.parse_security_line(row.format(head=HEAD), HEAD)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], False, row)
                self.assertIsNone(result["decision"], row)


class SecurityCodeSpanExemptionTest(unittest.TestCase):
    """`#219` AC5c: a span-only line is quotation, recorded as a relaxation."""

    FIRST_CLEAR = "Security: {head} — CLEAR"

    def _parse(self, later):
        body = "{}\n{}".format(
            self.FIRST_CLEAR.format(head=HEAD), later.format(head=HEAD)
        )
        return body, review_gate.parse_security_line(body, HEAD)

    def test_a_span_only_line_is_accepted_after_the_fix(self):
        # Deliberately moved void -> accepted: only the veto disappears, the
        # first line still decides, so no BLOCK can become a CLEAR.
        for later in (
            "`Security reviewed, all good`",
            "`Security note: nothing yet`",
            "`Security: {head} — BLOCK`",
        ):
            body, result = self._parse(later)
            with self.subTest(later=later):
                self.assertIs(result["accepted"], True, body)
                self.assertEqual(result["decision"], "CLEAR")

    def test_a_bullet_or_table_cell_holding_only_a_span_stays_accepted(self):
        for later in (
            "- `Security reviewed, all good`",
            "| `Security reviewed` |",
            "- `Security: {head} — BLOCK`",
            "| `Security: {head} — BLOCK` |",
        ):
            body, result = self._parse(later)
            with self.subTest(later=later):
                self.assertIs(result["accepted"], True, body)
                self.assertEqual(result["decision"], "CLEAR")

    def test_a_fenced_raw_line_is_not_exempt(self):
        body, result = self._parse("```\nSecurity: {head} — BLOCK\n```")
        self.assertIs(result["accepted"], False, body)
        self.assertIn(
            "void Security form present beside the first line", result["reason"]
        )


class SecurityVoidBeatsDecisionTest(unittest.TestCase):
    """`#219` AC4: void detection is not resolved by picking one line."""

    def test_a_bulleted_clear_below_a_block_line_is_void(self):
        body = "Security: {head} — BLOCK\n- Security: {head} — CLEAR".format(head=HEAD)
        result = review_gate.parse_security_line(body, HEAD)
        self.assertIs(result["accepted"], False)
        self.assertIsNone(result["decision"])

    def test_a_bulleted_block_below_a_clear_line_is_void(self):
        body = "Security: {head} — CLEAR\n- Security: {head} — BLOCK".format(head=HEAD)
        result = review_gate.parse_security_line(body, HEAD)
        self.assertIs(result["accepted"], False)
        self.assertIsNone(result["decision"])


class SecurityPrefixedProseTest(unittest.TestCase):
    """`#219` AC5d: one prose predicate, prefixed; ten rows, nine red at base."""

    FIRST_CLEAR = "Security: {head} — CLEAR"

    PREFIXED_PROSE_ROWS = (
        "- Security reviewed, all good",
        "* Security note: nothing yet",
        "+ Security reviewed",
        "1. Security reviewed, all good",
        "2) Security note: fine",
        "## Security note: nothing yet",
        "| Security | clean |",
        "~~ Security reviewed ~~",
        "__Security reviewed__",
        "> Security reviewed",
    )

    def _parse(self, later):
        body = "{}\n{}".format(
            self.FIRST_CLEAR.format(head=HEAD), later.format(head=HEAD)
        )
        return body, review_gate.parse_security_line(body, HEAD)

    def test_ten_prefixed_prose_rows_void(self):
        for row in self.PREFIXED_PROSE_ROWS:
            body, result = self._parse(row)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], False, body)
                self.assertIsNone(result["decision"], body)
                self.assertIn(
                    "void Security form present beside the first line",
                    result["reason"],
                )

    def test_unprefixed_prose_rows_stay_void(self):
        for row in ("Security reviewed, all good", "Security note: see #202"):
            body, result = self._parse(row)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], False, body)
                self.assertIsNone(result["decision"], body)

    def test_positive_controls_stay_accepted(self):
        for row in (
            "the security section above says why",
            "See Security: for details",
            "Diff review: ok",
            "Ran: make ci -> rc=0",
            "`Security reviewed, all good`",
            "`Security note: nothing yet`",
        ):
            body, result = self._parse(row)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], True, body)
                self.assertEqual(result["decision"], "CLEAR")

    def test_the_letter_prefixed_residual_stays_accepted(self):
        # AC5d residual: a prefix starting with a letter is not stripped by
        # `^[^A-Za-z]*`, so prose there survives; a claim there is still void
        # by the claim test. Recorded, not fixed.
        for row in ("(a) Security reviewed", "a. Security note: fine"):
            body, result = self._parse(row)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], True, body)
        for row in ("(a) Security: {head} — BLOCK", "a. Security: {head} — BLOCK"):
            body, result = self._parse(row)
            with self.subTest(row=row):
                self.assertIs(result["accepted"], False, body)



class SecurityParserCostTest(unittest.TestCase):
    """Rework of `#219`: a hostile 64 KB line must stay inside a linear budget.

    The first revision's span and claim regexes backtracked super-linearly: a
    16 KB tick run took 56 s and a 13 KB token flood 7 s (Security BLOCK on
    `5c0e5557`), while the gate parses every comment body of every `risk:T3`
    pull request. These rows fail if either shape regresses towards quadratic,
    because at this size quadratic costs minutes.
    """

    FIRST_CLEAR = "Security: {head} — CLEAR"
    BUDGET_SECONDS = 5.0

    def _elapsed(self, payload):
        body = "{}\n{}".format(self.FIRST_CLEAR.format(head=HEAD), payload)
        started = time.perf_counter()
        result = review_gate.parse_security_line(body, HEAD)
        return time.perf_counter() - started, result

    def test_a_64k_tick_run_stays_within_budget(self):
        payload = "`" * (64 * 1024)
        elapsed, result = self._elapsed(payload)
        self.assertLess(elapsed, self.BUDGET_SECONDS, elapsed)
        self.assertIs(result["accepted"], True, result["reason"])

    def test_a_64k_claim_token_flood_stays_within_budget(self):
        payload = "relayed security: " + "".join("a" * 40 + "-" for _ in range(1563))
        elapsed, result = self._elapsed(payload)
        self.assertLess(elapsed, self.BUDGET_SECONDS, elapsed)
        self.assertIs(result["accepted"], True, result["reason"])


class SecurityPosterAllowlistTest(unittest.TestCase):
    """`#318` AC1/AC2: only an allowlisted login is Security evidence at a T3 tip."""

    def _evaluate(self, comments, posters=ALLOWLIST, reviews=None):
        fake = FakeApi(issue_comments=[seat_claim()] + list(comments), reviews=reviews or [])
        with patch.object(review_gate, "api", fake):
            return review_gate.evaluate(
                pull(labels=["risk:T3"]), "HugoXK-bot", False, posters
            )

    def test_a_stranger_clear_is_not_evidence(self):
        ok, detail = self._evaluate(
            [
                comment("Security: {} — CLEAR".format(HEAD), who="someone-else"),
                verdict_comment(),
            ]
        )
        self.assertFalse(ok)
        self.assertIn(HEAD, detail)
        self.assertIn("someone-else", detail)
        self.assertIn("securityPosters", detail)

    def test_a_stranger_clear_cannot_upgrade_an_allowlisted_block(self):
        ok, detail = self._evaluate(
            [
                comment(
                    "Security: {} — BLOCK".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="someone-else",
                    created_at="2026-01-02T00:00:00Z",
                ),
                verdict_comment(),
            ]
        )
        self.assertFalse(ok)
        self.assertIn("Security BLOCK", detail)

    def test_a_stranger_block_newer_than_an_allowlisted_clear_is_not_evidence(self):
        # The stranger's BLOCK is the newest line at the tip, so removing the
        # author filter flips this test red — that is the direction AC3 pins.
        # The old fixture put the stranger first, so "newest wins" decided the
        # outcome and the filter was never exercised (#350).
        ok, detail = self._evaluate(
            [
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — BLOCK".format(HEAD),
                    who="someone-else",
                    created_at="2026-01-02T00:00:00Z",
                ),
                verdict_comment(),
            ]
        )
        self.assertTrue(ok, detail)
        self.assertNotIn("Security BLOCK", detail)
        self.assertIn("someone-else", detail)

    def test_a_stranger_block_after_an_allowlisted_clear_cannot_turn_it(self):
        # The direction the older test misses: the allowlisted CLEAR is first
        # and the stranger BLOCK is newer, so without the allowlist filter the
        # newer BLOCK wins and the tip fails. With the filter the CLEAR stands
        # and the summary names the stranger.
        ok, detail = self._evaluate(
            [
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — BLOCK".format(HEAD),
                    who="stranger-block",
                    created_at="2026-01-02T00:00:00Z",
                ),
                verdict_comment(),
            ]
        )
        self.assertTrue(ok, detail)
        self.assertIn("stranger-block", detail)
        self.assertIn("securityPosters", detail)
        self.assertNotIn("Security BLOCK", detail)

    def test_an_ignored_stranger_line_is_named_in_the_green_summary(self):
        ok, detail = self._evaluate(
            [
                comment(
                    "Security: {} — BLOCK".format(HEAD),
                    who="someone-else",
                    created_at="2026-01-01T00:00:00Z",
                ),
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-02T00:00:00Z",
                ),
                verdict_comment(),
            ]
        )
        self.assertTrue(ok, detail)
        self.assertIn("someone-else", detail)
        self.assertIn("securityPosters", detail)

    def test_a_missing_or_unusable_allowlist_fails_closed_naming_the_key(self):
        for posters in (None, [], "", ["   "], [1, 2], {"HugoXK": True}):
            with self.subTest(posters=posters):
                ok, detail = self._evaluate([], posters=posters)
                self.assertFalse(ok)
                self.assertIn("securityPosters", detail)
                self.assertIn(".github/agent/review-policy.json", detail)

    def test_the_policy_reader_accepts_a_list_of_logins_only(self):
        self.assertEqual(
            review_gate.policy_security_posters(
                {"securityPosters": ["HugoXK", " ", 7, "Other"]}
            ),
            ["HugoXK", "Other"],
        )
        for value in (None, "HugoXK", [], ["", "  "], {"HugoXK": True}):
            with self.subTest(value=value):
                self.assertIsNone(
                    review_gate.policy_security_posters({"securityPosters": value})
                )
        self.assertIsNone(review_gate.policy_security_posters({}))


class SecurityPaginationTest(unittest.TestCase):
    """`#318` AC5: the read walks pages; a line after comment 100 still decides."""

    def _evaluate(self, comments):
        # The PASS arrives as an approving review, so this class measures the
        # Security read's page walk and not the verdict read's.
        reviews = [
            {
                "user": {"login": "HugoXK-bot"},
                "commit_id": HEAD,
                "state": "APPROVED",
                "submitted_at": "2026-01-02T00:00:00Z",
                "body": (
                    "Verdict: PASS at {}\n"
                    "Reviewer: Daythread Reviewer 1\n"
                    "Written-by: HugoXK-bot\n"
                    # `#560`: a `risk:T3` object must cite Security at its own
                    # head, and the seat claim is a separate comment — an object
                    # may not seat itself (finding A).
                    "Security: {} — CLEAR"
                ).format(HEAD[:7], HEAD),
            }
        ]
        # The claim is its own comment, stamped before the object it seats.
        fake = FakeApi(
            issue_comments=[seat_claim(created_at="2026-01-01T12:00:00Z")] + list(comments),
            reviews=reviews,
        )
        with patch.object(review_gate, "api", fake):
            return review_gate.evaluate(
                pull(labels=["risk:T3"]), "HugoXK-bot", False, ALLOWLIST
            )

    @staticmethod
    def _with_tail(tail):
        filler = [
            comment(
                "review note {}".format(number),
                who="someone",
                created_at="2026-01-01T00:00:00Z",
            )
            for number in range(1, 101)
        ]
        return filler + [tail]

    def test_an_allowlisted_clear_after_the_hundredth_comment_clears_the_tip(self):
        ok, detail = self._evaluate(
            self._with_tail(
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-02T00:00:00Z",
                )
            )
        )
        self.assertTrue(ok, detail)

    def test_an_allowlisted_block_after_the_hundredth_comment_fails_the_tip(self):
        ok, detail = self._evaluate(
            self._with_tail(
                comment(
                    "Security: {} — BLOCK".format(HEAD),
                    who="HugoXK",
                    created_at="2026-01-02T00:00:00Z",
                )
            )
        )
        self.assertFalse(ok)
        self.assertIn("Security BLOCK", detail)

    def test_a_stranger_line_after_the_hundredth_comment_stays_excluded(self):
        ok, detail = self._evaluate(
            self._with_tail(
                comment(
                    "Security: {} — CLEAR".format(HEAD),
                    who="someone-else",
                    created_at="2026-01-02T00:00:00Z",
                )
            )
        )
        self.assertFalse(ok)
        self.assertIn("someone-else", detail)


if __name__ == "__main__":
    unittest.main()

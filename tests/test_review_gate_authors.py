"""The `authors` list as a consumer: decide who may be named as a PR author.

`#179`/`#181` put the admitted-author names into the policy file as a
declaration; this file pins the reader that gives it effect. The reader keys on
the commit's email, not on its display name, because a name is freely typeable.
"""

from __future__ import annotations

import contextlib
import datetime
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import review_gate

ROOT = Path(__file__).resolve().parents[1]

POLICY = {
    "version": 3,
    "requiredPass": "HugoXK-bot",
    "authors": [
        {"name": "HugoXK", "until": "2030-01-01"},
        {"name": "Daythread Dev 1", "until": "2030-01-01"},
        {"name": "Daythread Dev 2", "until": "2030-01-01"},
        {"name": "Daythread Dev Lead", "until": "2030-01-01"},
        {"name": "Daythread Test", "until": "2030-01-01"},
        {"name": "Daythread Security", "until": "2030-01-01"},
    ],
}

# A clock the tests own: the fixture's `until` dates are far away, so every case
# below is about the rule and never about the day the suite happens to run.
TODAY = datetime.date(2026, 12, 1)


def attribute(raw, policy=None, today=TODAY):
    return review_gate.attribute_author(
        raw, dict(POLICY) if policy is None else policy, today=today
    )


class AuthorAttributionTest(unittest.TestCase):
    def test_listed_seat_is_admitted_and_named(self):
        result = attribute("Daythread Dev 2 <dev-2@daythread.invalid>")
        self.assertEqual(result["state"], "admitted")
        self.assertEqual(result["seat"], "Daythread Dev 2")
        self.assertIn("admitted", review_gate.attribution_line(result))
        self.assertIn("Daythread Dev 2", review_gate.attribution_line(result))

    def test_unlisted_name_is_unattributed_and_echoes_the_author(self):
        result = attribute("Daythread Dev 9 <dev-9@daythread.invalid>")
        self.assertEqual(result["state"], "unattributed")
        self.assertNotEqual(result["state"], "admitted")
        self.assertIn("Daythread Dev 9 <dev-9@daythread.invalid>", review_gate.attribution_line(result))

    def test_spoofed_display_name_with_foreign_email_is_unattributed(self):
        # A commit can carry any name; the email domain is what a lane constrains.
        result = attribute("Daythread Dev 1 <someone@gmail.com>")
        self.assertEqual(result["state"], "unattributed")

    def test_seat_email_must_match_its_own_seat(self):
        result = attribute("Daythread Dev 1 <dev-2@daythread.invalid>")
        self.assertEqual(result["state"], "unattributed")

    def test_wrong_lane_domain_is_unattributed(self):
        result = attribute("Daythread Dev 2 <dev-2@fledge.invalid>")
        self.assertEqual(result["state"], "unattributed")

    def test_missing_policy_never_admits(self):
        for policy in ({}, {"authors": None}, {"version": 2}):
            with self.subTest(policy=policy):
                self.assertEqual(attribute("Daythread Dev 2 <dev-2@daythread.invalid>", policy)["state"], "unattributed")

    def test_unknown_policy_version_fails_closed(self):
        policy = dict(POLICY)
        policy["version"] = 99
        self.assertEqual(attribute("Daythread Dev 2 <dev-2@daythread.invalid>", policy)["state"], "unattributed")
        policy["version"] = "two"
        self.assertEqual(attribute("Daythread Dev 2 <dev-2@daythread.invalid>", policy)["state"], "unattributed")

    def test_malformed_policy_file_is_unattributed_not_an_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent = Path(tmp) / ".github" / "agent"
            agent.mkdir(parents=True)
            (agent / "review-policy.json").write_text("{ not json", encoding="utf-8")
            previous = os.getcwd()
            try:
                os.chdir(tmp)
                result = review_gate.attribute_author("Daythread Dev 2 <dev-2@daythread.invalid>")
            finally:
                os.chdir(previous)
        self.assertEqual(result["state"], "unattributed")

    def test_owner_login_is_not_a_lane_seat(self):
        # `HugoXK` is admitted as a login, but it names no `<lane>.invalid` seat;
        # the object must refuse rather than invent an address for it.
        result = attribute("HugoXK <hugoxk@daythread.invalid>")
        self.assertEqual(result["state"], "unattributed")

    def test_unparseable_author_is_unattributed(self):
        for raw in ("", "Daythread Dev 2", "<dev-2@daythread.invalid>", "Daythread Dev 2 <>", None):
            with self.subTest(raw=raw):
                self.assertEqual(attribute(raw or "")["state"], "unattributed")

    def test_decided_list_is_stable_across_callers(self):
        # No global caches: the same policy gives the same answer twice.
        first = attribute("Daythread Test <test@daythread.invalid>")
        second = attribute("Daythread Test <test@daythread.invalid>")
        self.assertEqual(first, second)
        self.assertEqual(first["seat"], "Daythread Test")


class AttributionSurfaceTest(unittest.TestCase):
    def test_cli_reports_the_decision_and_exit_code(self):
        script = str(ROOT / ".github" / "scripts" / "review_gate.py")
        admitted = subprocess.run(
            [sys.executable, script, "--attribute", "Daythread Dev 1 <dev-1@daythread.invalid>"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(admitted.returncode, 0, admitted.stderr)
        self.assertIn("admitted: Daythread Dev 1", admitted.stdout)

        refused = subprocess.run(
            [sys.executable, script, "--attribute", "Daythread Dev 9 <dev-9@daythread.invalid>"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(refused.returncode, 1, refused.stderr)
        self.assertIn("unattributed:", refused.stdout)

    def test_gate_reads_the_tip_commit_author(self):
        payload = {"sha": "a" * 40, "commit": {"author": {"name": "Daythread Dev 2", "email": "dev-2@daythread.invalid"}}}
        previous = review_gate.api
        review_gate.api = lambda path, method="GET", data=None: payload
        try:
            result = review_gate.pull_attribution({"number": 7, "head": {"sha": "a" * 40}}, dict(POLICY))
        finally:
            review_gate.api = previous
        self.assertEqual(result["state"], "admitted")
        self.assertEqual(result["seat"], "Daythread Dev 2")

    def test_gate_survives_an_unreadable_commit(self):
        def boom(path, method="GET", data=None):
            raise RuntimeError("GitHub API 500")

        previous = review_gate.api
        review_gate.api = boom
        try:
            result = review_gate.pull_attribution({"number": 7, "head": {"sha": "a" * 40}}, dict(POLICY))
        finally:
            review_gate.api = previous
        self.assertEqual(result["state"], "unattributed")
        self.assertIn("attribution unavailable", review_gate.attribution_line(result))

    def test_check_summary_carries_the_attribution_line(self):
        captured = {}

        class FakeApi:
            def __call__(self, path, method="GET", data=None):
                captured["data"] = data
                return data or {}

        previous_api = review_gate.api
        previous_latest = review_gate.latest_check
        review_gate.api = FakeApi()
        review_gate.latest_check = lambda head: None
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                review_gate.publish_check(
                    {"number": 7, "head": {"sha": "a" * 40}},
                    True,
                    "HugoXK-bot PASS at aaaaaaa",
                    attribution="admitted: Daythread Dev 2",
                )
        finally:
            review_gate.api = previous_api
            review_gate.latest_check = previous_latest
        summary = captured["data"]["output"]["summary"]
        self.assertIn("HugoXK-bot PASS", summary)
        self.assertIn("tip author admitted: Daythread Dev 2", summary)


class PolicyShapeTest(unittest.TestCase):
    """AC1: every entry is `{name, until}`, and a malformed table admits nobody."""

    def _with_authors(self, authors):
        policy = dict(POLICY)
        policy["authors"] = authors
        return policy

    def test_the_version_two_string_form_is_refused(self):
        policy = self._with_authors(["Daythread Dev 1"])
        result = attribute("Daythread Dev 1 <dev-1@daythread.invalid>", policy)
        self.assertEqual(result["state"], "unattributed")
        self.assertIn("not an object", result["reason"])

    def test_a_malformed_entry_invalidates_the_whole_table(self):
        good = {"name": "Daythread Dev 1", "until": "2030-01-01"}
        cases = {
            "missing until": {"name": "Daythread Dev 2"},
            "unparseable until": {"name": "Daythread Dev 2", "until": "soon"},
            "short iso": {"name": "Daythread Dev 2", "until": "2030-1-1"},
            "unknown key": {"name": "Daythread Dev 2", "until": "2030-01-01",
                            "seat": "live"},
            "no name": {"until": "2030-01-01"},
            "null entry": None,
        }
        for label, bad in cases.items():
            with self.subTest(label=label):
                policy = self._with_authors([good, bad])
                result = attribute("Daythread Dev 1 <dev-1@daythread.invalid>", policy)
                self.assertEqual(result["state"], "unattributed")
                self.assertIn("authors entry 2", result["reason"])

    def test_a_version_two_policy_is_refused(self):
        policy = dict(POLICY)
        policy["version"] = 2
        result = attribute("Daythread Dev 1 <dev-1@daythread.invalid>", policy)
        self.assertEqual(result["state"], "unattributed")
        self.assertIn("not supported (3)", result["reason"])


class AdmissionLifetimeTest(unittest.TestCase):
    """AC2: admission ends at `until`, on the day boundary, with a fixed clock."""

    def _policy(self, until):
        policy = dict(POLICY)
        policy["authors"] = [{"name": "Daythread Dev 1", "until": until}]
        return policy

    def test_one_day_before_the_boundary_is_admitted(self):
        result = attribute(
            "Daythread Dev 1 <dev-1@daythread.invalid>",
            self._policy("2026-12-02"),
            today=datetime.date(2026, 12, 1),
        )
        self.assertEqual(result["state"], "admitted")

    def test_the_boundary_day_still_admits(self):
        result = attribute(
            "Daythread Dev 1 <dev-1@daythread.invalid>",
            self._policy("2026-12-01"),
            today=datetime.date(2026, 12, 1),
        )
        self.assertEqual(result["state"], "admitted")

    def test_one_day_after_the_boundary_is_unattributed_and_names_the_date(self):
        result = attribute(
            "Daythread Dev 1 <dev-1@daythread.invalid>",
            self._policy("2026-12-01"),
            today=datetime.date(2026, 12, 2),
        )
        self.assertEqual(result["state"], "unattributed")
        self.assertIn("admission ended 2026-12-01", result["reason"])

    def test_a_lapsed_entry_still_carries_its_own_address(self):
        # Expiry is checked before the address, so a retired seat reads as retired
        # and not as a typo'd email.
        result = attribute(
            "Daythread Dev 1 <dev-1@daythread.invalid>",
            self._policy("2020-01-01"),
            today=datetime.date(2026, 12, 1),
        )
        self.assertIn("admission ended 2020-01-01", result["reason"])


class CommittedPolicyTest(unittest.TestCase):
    """AC3: every name the committed policy admits carries its own lifetime."""

    def setUp(self):
        self.policy = review_gate.load_policy()

    def test_the_committed_policy_declares_lifetimes(self):
        self.assertEqual(self.policy.get("version"), 3)
        entries = self.policy.get("authors")
        self.assertIsInstance(entries, list)
        for entry in entries:
            with self.subTest(entry=entry):
                self.assertIsInstance(entry, dict)
                self.assertEqual(sorted(entry), ["name", "until"])
                datetime.date.fromisoformat(entry["until"])

    def test_the_two_new_lanes_are_admitted(self):
        # Dev 4 and Dev 5 have no Bot and no bots-created.json entry; this
        # policy is what admits them, and it admits them for exactly one
        # thing: being named as a pull request tip author. Review weight stays
        # in `reviewers`/`seatLogins` and clearance stays in `securityPosters`.
        for name, email in (
            ("Daythread Dev 4", "dev-4@daythread.invalid"),
            ("Daythread Dev 5", "dev-5@daythread.invalid"),
        ):
            with self.subTest(seat=name):
                result = review_gate.attribute(
                    name, email, self.policy, today=datetime.date(2026, 12, 1),
                )
                self.assertEqual(result["state"], "admitted", result.get("reason"))
                self.assertEqual(result["seat"], name)

    def test_a_name_in_no_table_is_unattributed(self):
        # The negative case is kept with a name no policy ever admitted: the
        # `until` bound retires a seat, but an unknown name must still read as
        # unknown rather than as expired.
        result = review_gate.attribute(
            "Daythread Dev 6", "dev-6@daythread.invalid", self.policy,
            today=datetime.date(2026, 12, 1),
        )
        self.assertEqual(result["state"], "unattributed")
        self.assertIn("not in authors", result["reason"])

    def test_a_live_seat_is_admitted(self):
        result = review_gate.attribute(
            "Daythread Dev 1", "dev-1@daythread.invalid", self.policy,
            today=datetime.date(2026, 12, 1),
        )
        self.assertEqual(result["state"], "admitted")
        self.assertEqual(result["seat"], "Daythread Dev 1")

    def test_every_live_seat_is_admitted(self):
        # One case per live seat, the address written out literally: deriving it
        # from review_gate.seat_email would mirror a mutation of the reader.
        for name, email in (
            ("Daythread Lead", "lead@daythread.invalid"),
            ("Daythread Dev 2", "dev-2@daythread.invalid"),
            ("Daythread Dev 3", "dev-3@daythread.invalid"),
        ):
            with self.subTest(seat=name):
                result = review_gate.attribute(
                    name, email, self.policy,
                    today=datetime.date(2026, 12, 1),
                )
                self.assertEqual(result["state"], "admitted", result.get("reason"))
                self.assertEqual(result["seat"], name)

class T3ExemptionIsInertTest(unittest.TestCase):
    """#562 AC2: the marker changes no derived value and no decision.

    `load_policy()` returns the whole file, so the key legitimately appears in
    its value; every value the gate derives from that dict must be equal, and so
    must the decision those values feed. `evaluate()` takes no policy dict
    (`review_gate.py:923-928`), so the decision test derives exactly what
    `main()` feeds it (`:1121-1123`); with identical arguments twice it would
    prove nothing, which is what the first revision of this test did.
    """

    HEAD = "090ece47b38bc99f100b09661032663bb7e5e678"

    def setUp(self):
        shipped = review_gate.load_policy()
        self.marked = dict(shipped, t3Exemption="ruling-c")
        self.plain = {key: val for key, val in shipped.items() if key != "t3Exemption"}
        body = (
            "Verdict: PASS at {}\n\n"
            "Security: {} \u2014 CLEAR\n\n"
            "Reviewer: Daythread Review Lead\n\n"
            "Written-by: HugoXK-bot"
        ).format(self.HEAD[:7], self.HEAD)
        reviews = [{"id": 1, "user": {"login": "HugoXK-bot"}, "commit_id": self.HEAD,
                    "state": "APPROVED", "body": body,
                    "submitted_at": "2026-12-13T20:00:00Z"}]
        security = [{"user": {"login": "HugoXK-bot"},
                     "created_at": "2026-12-13T19:59:00Z",
                     "updated_at": "2026-12-13T19:59:00Z",
                     "body": "Seat-claim: I am the single reviewer for "
                             f"daythread#7 at {self.HEAD}"},
                    {"user": {"login": "HugoXK"},
                     "created_at": "2026-12-13T20:01:00Z",
                     "body": f"Security: {self.HEAD} \u2014 CLEAR"}]
        commit = {"commit": {"author": {"name": "Daythread Dev 5",
                                        "email": "dev-5@daythread.invalid"}}}

        def api(path, method="GET", data=None):
            # `newest_verdict` and `pull_security_line` read one comments
            # endpoint with different query strings, so match on the prefix,
            # never on equality. Inline review comments are a separate endpoint
            # that `evaluate()` never reads, so anything else raises.
            if path.startswith("/pulls/7/reviews"):
                return reviews
            if path.startswith("/issues/7/comments"):
                return security
            if path == "/commits/" + self.HEAD:
                return commit
            if path.startswith("/commits/"):
                return []
            raise AssertionError(f"unstubbed endpoint {path}")

        self.api = api
        self.pull = {"number": 7, "user": {"login": "HugoXK"},
                     "head": {"sha": self.HEAD}, "changed_files": 1}

    def _decision(self, policy, pull=None, security_posters=None):
        """`evaluate()` fed the same derivation `main()` does (`:1121-1123`)."""
        pull = self.pull if pull is None else pull
        if security_posters is None:
            security_posters = review_gate.policy_security_posters(policy)
        with patch.object(review_gate, "load_policy", lambda: policy), \
                patch.object(review_gate, "api", self.api):
            return review_gate.evaluate(
                pull,
                review_gate.reviewer_login(policy),
                policy.get("t0DocsAutoPass") is True,
                security_posters,
            )

    def test_the_five_derived_values_are_equal(self):
        for derive in (review_gate.reviewer_login, review_gate.policy_security_posters,
                       review_gate.policy_version):
            with self.subTest(derive=derive.__name__):
                self.assertEqual(derive(self.plain), derive(self.marked))
        self.assertEqual(review_gate.authors_table(self.plain.get("authors")),
                         review_gate.authors_table(self.marked.get("authors")))
        self.assertIs(self.plain.get("t0DocsAutoPass") is True,
                      self.marked.get("t0DocsAutoPass") is True)

    def test_the_decision_is_equal_under_both_dicts(self):
        """A: the marker is invisible to both the derived args and the decision."""
        self.assertEqual({key for key in self.plain} ^ {key for key in self.marked},
                         {"t3Exemption"})
        self.assertEqual(
            (review_gate.reviewer_login(self.plain),
             review_gate.policy_security_posters(self.plain),
             self.plain.get("t0DocsAutoPass") is True),
            (review_gate.reviewer_login(self.marked),
             review_gate.policy_security_posters(self.marked),
             self.marked.get("t0DocsAutoPass") is True),
        )
        plain = self._decision(self.plain)
        marked = self._decision(self.marked)
        self.assertEqual(plain, marked)
        self.assertTrue(marked[0], marked[1])
        with patch.object(review_gate, "api", self.api):
            self.assertEqual(review_gate.report_attribution(7, self.pull, self.plain),
                             review_gate.report_attribution(7, self.pull, self.marked))

    def test_a_t3_tip_runs_the_security_path_not_the_docs_exemption(self):
        """B: a PASS on a `risk:T3` tip clears through Security evidence only."""
        pull = dict(self.pull, labels=[{"name": "risk:T3"}])
        ok, reason = self._decision(self.marked, pull, security_posters=["HugoXK"])
        self.assertTrue(ok, reason)
        self.assertIn(f"[Security CLEAR at {self.HEAD}]", reason)
        self.assertFalse(reason.startswith("T0 docs-only"), reason)

    def test_an_unusable_allowlist_fails_closed_on_a_t3_tip(self):
        """C: reverse control — the allowlist, not the marker, decides the tip."""
        pull = dict(self.pull, labels=[{"name": "risk:T3"}])
        ok, reason = self._decision(self.marked, pull, security_posters=[])
        self.assertFalse(ok, reason)
        self.assertIn("securityPosters", reason)

if __name__ == "__main__":
    unittest.main()

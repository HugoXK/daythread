"""#218: an exception is a result, and it must publish it.

The `review-gate` check-run resolves from the latest completed run on the
head sha, so a run that dies without publishing leaves the previous `success`
standing: the job goes red, the required check stays green, nothing was
verified. These tests read the recorded POST body, not stdout.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import review_gate

HEAD = "a" * 40
MAIN_SHA = "f" * 40


def pull(labels=None):
    return {
        "number": 7,
        "head": {"sha": HEAD},
        "user": {"login": "HugoXK"},
        "labels": [{"name": name} for name in labels or []],
        "changed_files": 1,
    }


class FakeApi:
    """Route table over `review_gate.api`; `raises` names paths that raise."""

    def __init__(self, raises=None, latest=None, notes=None, pull_ok=True, labels=None):
        self.raises = raises or {}
        self.latest = latest
        self.notes = notes or []
        self.pull_ok = pull_ok
        self.labels = labels or ["risk:T2"]
        self.posts = []

    def __call__(self, path, method="GET", data=None):
        if method == "POST" and path == "/check-runs":
            self.posts.append(data)
            return {}
        for fragment, error in self.raises.items():
            if fragment in path:
                raise error
        if path == "/pulls/7":
            if not self.pull_ok:
                raise RuntimeError("GitHub API 502 /pulls/7")
            return pull(labels=self.labels)
        if "/check-runs" in path:
            return {"check_runs": [self.latest] if self.latest else []}
        if "/comments" in path:
            return self.notes
        if "/reviews" in path:
            return []
        if "/commits/main" in path:
            return {"sha": MAIN_SHA}
        if "/commits/" in path:
            return {"sha": HEAD, "commit": {"author": {"name": "HugoXK",
                                                       "email": "xuke127@huawei.com"}}}
        if "/pulls/7/files" in path:
            return []
        return {}


DEFAULT_PAYLOAD = {"pull_request": {"number": 7, "head": {"sha": HEAD}}}


def run_gate(fake, payload=None):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "event.json"
        path.write_text(json.dumps(DEFAULT_PAYLOAD if payload is None else payload),
                        encoding="utf-8")
        env = {"GITHUB_EVENT_PATH": str(path), "GITHUB_EVENT_NAME": "pull_request",
               "GITHUB_REPOSITORY": "HugoXK/daythread"}
        output = io.StringIO()
        with mock.patch.object(review_gate, "api", fake), \
                mock.patch.dict(os.environ, env), \
                contextlib.redirect_stdout(output):
            try:
                review_gate.main()
                code = 0
            except SystemExit as exc:
                code = exc.code
        return code, output.getvalue()


class ExceptionPublishesFailureTest(unittest.TestCase):
    def test_an_api_failure_publishes_failure_for_the_tip(self):
        # `#560` finding 3: the review read fails closed with a named gap and a
        # ruling, so an escaped exception is pinned here through the T3 Security
        # read, which is still a bare call inside `evaluate`.
        fake = FakeApi(labels=["risk:T3"])
        with mock.patch.object(
            review_gate, "pull_security_line", side_effect=RuntimeError("GitHub API 500")
        ):
            code, output = run_gate(fake)
        self.assertEqual(code, 1, output)
        self.assertEqual(len(fake.posts), 1, output)
        posted = fake.posts[0]
        self.assertEqual(posted["name"], "review-gate")
        self.assertEqual(posted["head_sha"], HEAD)
        self.assertEqual(posted["conclusion"], "failure")
        summary = posted["output"]["summary"]
        self.assertIn(HEAD, summary)
        self.assertIn("gate could not evaluate", summary)
        self.assertIn("RuntimeError: GitHub API 500", summary)

    def test_a_non_runtime_error_inside_evaluate_also_publishes(self):
        # `evaluate` can raise KeyError/TypeError/ValueError; the old catch only
        # named RuntimeError, so these died without a check run.
        fake = FakeApi(labels=["risk:T3"])
        with mock.patch.object(
            review_gate, "pull_security_line", side_effect=KeyError("head")
        ):
            code, output = run_gate(fake)
        self.assertEqual(code, 1, output)
        self.assertEqual(len(fake.posts), 1, output)
        summary = fake.posts[0]["output"]["summary"]
        self.assertIn("gate could not evaluate", summary)
        self.assertIn("KeyError", summary)

    def test_an_unreadable_review_page_is_a_ruling_not_a_pass(self):
        # A page read that raises is a gap: the gate publishes `failure` naming
        # the page instead of reporting whatever it managed to read. The job
        # stays green exactly as it does for any other substantive refusal — the
        # required `review-gate` context is what blocks the merge.
        fake = FakeApi(raises={"/reviews": RuntimeError("GitHub API 500")})
        code, output = run_gate(fake)
        self.assertEqual(code, 0, output)
        self.assertEqual(len(fake.posts), 1, output)
        self.assertEqual(fake.posts[0]["conclusion"], "failure")
        summary = fake.posts[0]["output"]["summary"]
        self.assertIn("review objects unreadable at page 1", summary)
        self.assertIn("GitHub API 500", summary)

    def test_the_failure_uses_the_payload_sha_when_the_pull_call_raised(self):
        fake = FakeApi(pull_ok=False)
        payload = {"pull_request": {"number": 7, "head": {"sha": HEAD}}}
        code, output = run_gate(fake, payload)
        self.assertEqual(code, 1, output)
        self.assertEqual([post["head_sha"] for post in fake.posts], [HEAD], output)

    def test_no_sha_anywhere_stays_red_and_says_no_check_was_published(self):
        fake = FakeApi(pull_ok=False)
        code, output = run_gate(fake, {"pull_request": {"number": 7}})
        self.assertEqual(code, 1, output)
        self.assertEqual(fake.posts, [])
        self.assertIn("no check run published", output)


class OnlyNarrowTest(unittest.TestCase):
    def test_a_previous_success_is_narrowed_to_failure(self):
        # The idempotence shortcut must not preserve an earlier green on the error path.
        fake = FakeApi(
            labels=["risk:T3"],
            latest={
                "status": "completed",
                "conclusion": "success",
                "output": {"summary": "HugoXK-bot PASS at aaaaaaa"},
            },
        )
        with mock.patch.object(
            review_gate, "pull_security_line", side_effect=RuntimeError("GitHub API 500")
        ):
            code, output = run_gate(fake)
        self.assertEqual(code, 1, output)
        self.assertEqual(len(fake.posts), 1, output)
        self.assertEqual(fake.posts[0]["conclusion"], "failure")

class TwoFailurePathsStayDistinctTest(unittest.TestCase):
    def _summary(self, fake, code=0):
        actual, output = run_gate(fake)
        # A substantive verdict publishes its check and leaves the job green; the
        # required context is what blocks the merge.
        self.assertEqual(actual, code, output)
        self.assertEqual(len(fake.posts), 1, output)
        return fake.posts[0]["output"]["summary"]

    def test_the_error_summary_does_not_read_like_a_missing_security_line(self):
        fake = FakeApi(labels=["risk:T3"])
        with mock.patch.object(
            review_gate, "pull_security_line", side_effect=RuntimeError("boom")
        ):
            summary = self._summary(fake, code=1)
        self.assertIn("gate could not evaluate", summary)
        self.assertNotIn("no Security: line", summary)

    def test_the_missing_security_summary_does_not_read_like_an_error(self):
        # A risk:T3 tip with no accepted Security line: evaluate returns the gap
        # as a ruling, which publishes failure without the error wording.
        fake = FakeApi(labels=["risk:T3"])
        summary = self._summary(fake)
        self.assertIn("no Security: line", summary)
        self.assertNotIn("gate could not evaluate", summary)


if __name__ == "__main__":
    unittest.main()

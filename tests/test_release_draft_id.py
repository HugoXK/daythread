"""The publish job's draft-id lookup (card #332).

``GET /releases/tags/<tag>`` cannot see the draft the publish step has just created, so
the old lookup 404s under ``set -euo pipefail`` and a ``v*`` tag never publishes. The fix
reads the paginated release list and picks the one draft whose ``tag_name`` is the tag;
these tests pin the listing parser and the refusal branches. The 404 itself is GitHub API
behaviour and is proved end-to-end in a scratch repository, not here -- a mocked endpoint
would only assert the mock.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, ".github", "scripts", "release_draft_id.py")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "release.yml")
TAG = "v0.26.1"

spec = importlib.util.spec_from_file_location("release_draft_id", SCRIPT)
draft_id = importlib.util.module_from_spec(spec)
spec.loader.exec_module(draft_id)


def line(rid, tag, draft=True):
    return "%d\t%s\t%s" % (rid, tag, "true" if draft else "false")


def listing(*rows):
    return "\n".join(rows) + "\n"


class DraftIdTest(unittest.TestCase):
    def test_single_draft_of_the_tag_is_returned(self):
        text = listing(line(1, "v1.0.0", False), line(469717574, TAG))
        self.assertEqual(draft_id.draft_release_id(text, TAG), 469717574)

    def test_paginated_output_concatenates_cleanly(self):
        # `--paginate --jq` prints one TSV line per release across all pages, with a
        # trailing newline per page: blank lines must not break the parse.
        text = "1\tv0.1.0\ttrue\n2\tv0.2.0\ttrue\n\n3\tv0.25.0\tfalse\n4\t%s\ttrue\n\n" % TAG
        self.assertEqual(draft_id.draft_release_id(text, TAG), 4)

    def test_a_published_release_of_the_tag_is_not_a_draft_match(self):
        with self.assertRaises(draft_id.ResolutionError) as caught:
            draft_id.draft_release_id(listing(line(7, TAG, False)), TAG)
        self.assertEqual(caught.exception.matches, 0)
        self.assertIn("0 draft releases match tag " + TAG, str(caught.exception))

    def test_zero_drafts_fails_closed_and_prints_the_count(self):
        with self.assertRaises(draft_id.ResolutionError) as caught:
            draft_id.draft_release_id(listing(line(1, "v0.25.0")), TAG)
        self.assertEqual(caught.exception.matches, 0)
        self.assertIn("0 draft releases", str(caught.exception))
        self.assertIn("1 release(s) listed in total", str(caught.exception))

    def test_two_drafts_of_the_tag_fail_closed_and_print_the_count(self):
        with self.assertRaises(draft_id.ResolutionError) as caught:
            draft_id.draft_release_id(listing(line(1, TAG), line(2, TAG)), TAG)
        self.assertEqual(caught.exception.matches, 2)
        self.assertIn("2 draft releases match tag " + TAG, str(caught.exception))

    def test_an_empty_listing_fails_closed(self):
        with self.assertRaises(draft_id.ResolutionError) as caught:
            draft_id.draft_release_id("", TAG)
        self.assertEqual(caught.exception.matches, 0)

    def test_an_empty_tag_is_refused(self):
        with self.assertRaises(draft_id.ResolutionError):
            draft_id.draft_release_id(listing(line(1, TAG)), "")

    def test_a_malformed_line_is_refused_rather_than_read_as_no_draft(self):
        for broken in (
            "77\tv0.26.1",  # missing the draft field
            "77\tv0.26.1\ttrue\textra",  # one field too many
            "not-an-id\tv0.26.1\ttrue",
            "0\tv0.26.1\ttrue",
            "-5\tv0.26.1\ttrue",
            "77\tv0.26.1\tyes",  # draft is not a boolean
            '{"message": "Not Found"}',  # an API error body is not "no draft"
        ):
            with self.assertRaises(draft_id.ResolutionError):
                draft_id.draft_release_id(broken + "\n", TAG)

    def test_parse_listing_reports_what_it_read(self):
        parsed = draft_id.parse_listing(listing(line(9, TAG), line(10, "v0.25.0", False)))
        self.assertEqual(parsed, [(9, TAG, True), (10, "v0.25.0", False)])


class CliTest(unittest.TestCase):
    def write(self, text):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".tsv", prefix="releases-", delete=False, encoding="utf-8"
        )
        with handle:
            handle.write(text)
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def run_script(self, *args):
        return subprocess.run(
            [sys.executable, SCRIPT] + list(args), capture_output=True, text=True
        )

    def test_resolved_id_goes_to_stdout_with_exit_zero(self):
        done = self.run_script(self.write(listing(line(5, TAG))), TAG)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "5")

    def test_zero_match_exits_two_with_the_count(self):
        done = self.run_script(self.write(listing(line(5, "v0.25.0"))), TAG)
        self.assertEqual(done.returncode, 2)
        self.assertIn("::error::", done.stderr)
        self.assertIn("0 draft releases match tag " + TAG, done.stderr)
        self.assertEqual(done.stdout.strip(), "")

    def test_two_matches_exit_two_with_the_count(self):
        done = self.run_script(self.write(listing(line(5, TAG), line(6, TAG))), TAG)
        self.assertEqual(done.returncode, 2)
        self.assertIn("2 draft releases match tag " + TAG, done.stderr)

    def test_an_unreadable_file_exits_two(self):
        done = self.run_script("/nonexistent/releases.tsv", TAG)
        self.assertEqual(done.returncode, 2)
        self.assertIn("::error::", done.stderr)

    def test_wrong_argument_count_is_a_usage_error(self):
        done = self.run_script("only-one-argument")
        self.assertEqual(done.returncode, 2)
        self.assertIn("usage:", done.stderr)


class ReleaseWorkflowTest(unittest.TestCase):
    """AC 1: the publish job cannot ask the by-tag endpoint, and keeps its semantics."""

    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, encoding="utf-8") as handle:
            cls.text = handle.read()
        cls.publish = cls.text[cls.text.index("\n  publish:"):]

    def test_publish_job_has_no_by_tag_lookup(self):
        # The id must not come from the endpoint that cannot see drafts. A negative
        # assertion on the bare path would also trip over the comment explaining why it
        # is gone, so this pins the call itself.
        self.assertNotIn('gh api "repos/${GITHUB_REPOSITORY}/releases/tags/', self.publish)
        self.assertNotIn("releases/tags/${GITHUB_REF_NAME}", self.publish)

    def test_publish_job_resolves_the_id_from_the_paginated_list(self):
        self.assertIn(
            'gh api --paginate "repos/${GITHUB_REPOSITORY}/releases?per_page=100"',
            self.publish,
        )
        self.assertIn(".[] | [.id, .tag_name, .draft] | @tsv", self.publish)
        self.assertIn(
            'release_draft_id.py releases.tsv "${GITHUB_REF_NAME}"', self.publish
        )
        # The tag_name AND draft pair-filter, and its 0/2-match branches, are pinned by
        # DraftIdTest above; the workflow must not re-implement them inline.
        self.assertNotIn("--jq .id", self.publish)
        # `--slurp` is newer than the runner's `gh`; a step that used it would fail with
        # a usage error, which is the same dead end this card closes. Checked on the
        # calls, not the prose, because the comment above names the flag it avoids.
        api_lines = [row for row in self.publish.splitlines() if "gh api" in row]
        self.assertTrue(api_lines)
        self.assertEqual([row for row in api_lines if "--slurp" in row], [], api_lines)

    def test_the_parser_is_on_disk_before_it_is_called(self):
        # The publish job downloads an artifact, not a checkout, so the script has to be
        # checked out ahead of the call or the step dies with "No such file".
        self.assertIn("uses: actions/checkout", self.publish)
        self.assertLess(
            self.publish.index("uses: actions/checkout"),
            self.publish.index("release_draft_id.py releases.tsv"),
        )

    def test_publish_job_keeps_its_guard_reconciliation_and_success_line(self):
        self.assertIn("refusing to adopt it", self.publish)
        self.assertIn("gh release delete", self.publish)
        self.assertIn("assets, expected", self.publish)
        self.assertIn("-F draft=false", self.publish)
        self.assertIn(
            "Published ${GITHUB_REF_NAME} as release ${release_id} with ${actual} assets.",
            self.publish,
        )
        self.assertIn("UNSIGNED", self.publish)


if __name__ == "__main__":
    unittest.main()

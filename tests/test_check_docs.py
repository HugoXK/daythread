"""The docs checker: links resolve, marked examples run, failures are named."""

import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts import check_docs

ROOT = Path(__file__).resolve().parents[1]


class TempTree(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="docs-check-"))
        self.addCleanup(shutil.rmtree, self.root, True)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path


class RepositoryDocsTest(unittest.TestCase):
    def test_every_relative_link_in_the_repository_resolves(self):
        self.assertEqual(check_docs.check_links(ROOT), [])

    def test_quickstart_examples_are_marked_for_execution(self):
        path = ROOT / "docs" / "quickstart.md"
        blocks = check_docs.fenced_blocks(path.read_text(encoding="utf-8"))
        marked = [block for block in blocks if "docs:run" in block[1].split()]
        self.assertGreaterEqual(len(marked), 3)
        for number, info, _ in marked:
            self.assertIn(info.split()[0], ("sh", "bash"), number)


class LinkCheckTest(TempTree):
    def test_a_broken_relative_link_is_named_with_file_and_line(self):
        self.write("docs/GUIDE.md", "# Guide\n\nSee [the other page](MISSING.md).\n")
        problems = check_docs.check_links(self.root)
        self.assertEqual(len(problems), 1)
        self.assertIn("docs/GUIDE.md:3", problems[0])
        self.assertIn("MISSING.md", problems[0])

    def test_external_fragment_angle_and_valid_links_pass(self):
        self.write("docs/SPACED NAME.md", "x\n")
        self.write("docs/OTHER.md", "x\n")
        self.write(
            "docs/GUIDE.md",
            "[site](https://example.com/x) [mail](mailto:a@b.c) [anchor](#local)"
            " [angle](<SPACED NAME.md>) [sect](OTHER.md#section)\n",
        )
        self.assertEqual(check_docs.check_links(self.root), [])

    def test_reference_style_links_resolve_through_their_definition(self):
        self.write("docs/OTHER.md", "x\n")
        self.write("docs/SPACED NAME.md", "x\n")
        self.write(
            "docs/GUIDE.md",
            "see [other][o], [collapsed][] and [spaced]\n\n"
            "[o]: OTHER.md\n"
            "[collapsed]: OTHER.md#sect\n"
            "[spaced]: <SPACED NAME.md>\n",
        )
        self.assertEqual(check_docs.check_links(self.root), [])

    def test_broken_reference_target_names_the_definition_line(self):
        self.write("docs/GUIDE.md", "see [gone][g]\n\n[g]: MISSING.md\n")
        problems = check_docs.check_links(self.root)
        self.assertEqual(len(problems), 1)
        self.assertIn("docs/GUIDE.md:3", problems[0])
        self.assertIn("MISSING.md", problems[0])

    def test_reference_without_a_definition_names_file_and_line(self):
        self.write("docs/GUIDE.md", "# Guide\n\nSee [the page][missing].\n")
        problems = check_docs.check_links(self.root)
        self.assertEqual(len(problems), 1)
        self.assertIn("docs/GUIDE.md:3", problems[0])
        self.assertIn("missing", problems[0])

    def test_reference_syntax_in_a_fence_or_code_span_is_not_a_link(self):
        self.write(
            "docs/GUIDE.md",
            "Literal text stays literal:\n"
            "\n"
            "```\n"
            "[x][undefined]\n"
            "```\n"
            "\n"
            "`[y][undefined]`\n",
        )
        self.assertEqual(check_docs.check_links(self.root), [])

    def test_unused_reference_definition_is_not_a_link(self):
        self.write("docs/GUIDE.md", "no links here\n\n[unused]: MISSING.md\n")
        self.assertEqual(check_docs.check_links(self.root), [])

    def test_external_reference_definition_is_skipped(self):
        self.write("docs/GUIDE.md", "see [site][s]\n\n[s]: https://example.com/x\n")
        self.assertEqual(check_docs.check_links(self.root), [])

    def test_allowlist_entry_suppresses_one_expected_gap(self):
        self.write("docs/GUIDE.md", "[soon](FUTURE.md)\n")
        self.write("docs/link-allowlist.txt", "# note\n\ndocs/GUIDE.md:FUTURE.md\n")
        self.assertEqual(check_docs.check_links(self.root), [])

    def test_main_exits_one_on_a_problem(self):
        self.write("docs/GUIDE.md", "[gone](NOWHERE.md)\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = check_docs.main(["--root", str(self.root), "--links-only"])
        self.assertEqual(status, 1)
        self.assertIn("NOWHERE.md", out.getvalue())


class ExampleRunnerTest(TempTree):
    def run_docs(self, text):
        return check_docs.run_blocks(self.root, [self.write("docs/GUIDE.md", text)])

    def test_marked_block_runs_against_a_throwaway_home(self):
        text = (
            "```sh docs:run\n"
            'test -n "$DAYTHREAD_HOME" && test -d "$DAYTHREAD_HOME"\n'
            'touch "$DAYTHREAD_HOME/probe"\n'
            "```\n"
        )
        self.assertEqual(self.run_docs(text), [])
        self.assertFalse((self.root / "probe").exists())

    def test_failing_block_reports_the_exit_status_and_output(self):
        problems = self.run_docs("```sh docs:run\necho oops >&2\nexit 3\n```\n")
        self.assertEqual(len(problems), 1)
        self.assertIn("exited 3", problems[0])
        self.assertIn("oops", problems[0])

    def test_pipefail_is_on_so_a_masked_failure_still_fails(self):
        problems = self.run_docs("```sh docs:run\nfalse | true\n```\n")
        self.assertEqual(len(problems), 1)
        self.assertIn("exited 1", problems[0])

    def test_unmarked_block_is_never_executed(self):
        self.assertEqual(self.run_docs("```sh\nexit 9\n```\n"), [])

    def test_example_does_not_inherit_the_callers_environment(self):
        os.environ["DAYTHREAD_DOCS_PROBE"] = "leaked"
        self.addCleanup(os.environ.pop, "DAYTHREAD_DOCS_PROBE", None)
        text = (
            "```sh docs:run\n"
            'test -z "${DAYTHREAD_DOCS_PROBE:-}" || { echo inherited; exit 4; }\n'
            "```\n"
        )
        self.assertEqual(self.run_docs(text), [])

    def test_non_shell_fence_is_refused_before_running(self):
        problems = self.run_docs("```python docs:run\nprint(1)\n```\n")
        self.assertEqual(len(problems), 1)
        self.assertIn("needs a sh/bash fence", problems[0])


if __name__ == "__main__":
    unittest.main()

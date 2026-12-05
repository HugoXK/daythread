"""Every workflow action is SHA-pinned and every workflow declares permissions (#236)."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "check_workflows", ROOT / "scripts" / "check_workflows.py"
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

SHA = "a" * 40
VALID = """name: fixture
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-22.04
    steps:
      - uses: actions/checkout@{sha}  # v4
      - uses: actions/setup-python@{sha}  # v5
        with:
          python-version: "3.12"
""".format(sha=SHA)
FLOATING = VALID.replace("actions/checkout@" + SHA, "actions/checkout@v4")
NO_PERMISSIONS = VALID.replace("permissions:\n  contents: read\n", "")
NO_TAG = VALID.replace("  # v4", "")
JOB_ONLY = VALID.replace(
    "permissions:\n  contents: read\n",
    "",
).replace("    runs-on: ubuntu-22.04\n", "    runs-on: ubuntu-22.04\n    permissions:\n      contents: read\n")


class WorkflowPinTest(unittest.TestCase):
    def test_live_workflows_pass(self):
        self.assertEqual(checker.scan_tree(ROOT), [])

    def test_valid_fixture_passes(self):
        self.assertEqual(checker.scan_text(VALID, "fixture.yml"), [])

    def test_floating_tag_is_refused(self):
        problems = checker.scan_text(FLOATING, "fixture.yml")
        self.assertEqual(len(problems), 1)
        self.assertIn("not a 40-hex SHA", problems[0])

    def test_spaced_colon_is_parsed_like_the_plain_form(self):
        pinned = VALID.replace("uses:", "uses :")
        self.assertEqual(checker.scan_text(pinned, "fixture.yml"), [])
        floating = pinned.replace("@" + SHA, "@v4", 1)
        self.assertIn("not a 40-hex SHA", checker.scan_text(floating, "fixture.yml")[0])

    def test_missing_workflow_permissions_is_refused(self):
        problems = checker.scan_text(NO_PERMISSIONS, "fixture.yml")
        self.assertEqual(len(problems), 1)
        self.assertIn("workflow-level permissions", problems[0])

    def test_job_level_permissions_do_not_replace_the_workflow_block(self):
        problems = checker.scan_text(JOB_ONLY, "fixture.yml")
        self.assertEqual(len(problems), 1)
        self.assertIn("workflow-level permissions", problems[0])

    def test_a_comment_without_the_tag_is_refused(self):
        problems = checker.scan_text(NO_TAG, "fixture.yml")
        self.assertEqual(len(problems), 1)
        self.assertIn("trailing tag comment", problems[0])

    def test_commented_out_and_script_uses_are_ignored(self):
        text = VALID.replace(
            "      - uses: actions/checkout@" + SHA + "  # v4",
            "      # - uses: actions/checkout@v4\n"
            "      - name: note\n"
            "        run: |\n"
            "          uses: actions/checkout@v4\n"
            "      - uses: actions/checkout@" + SHA + "  # v4",
        )
        self.assertEqual(checker.scan_text(text, "fixture.yml"), [])

    def test_contents_write_is_refused_at_workflow_level(self):
        text = VALID.replace("contents: read", "contents: write")
        problems = checker.scan_text(text, "fixture.yml")
        self.assertEqual(len(problems), 1)
        self.assertIn("contents", problems[0])


if __name__ == "__main__":
    unittest.main()

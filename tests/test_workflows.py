"""Structural checks for the repository workflows (stdlib only).

The workflow is parsed as a YAML subset (mappings, sequences, flow lists,
literal blocks, comments and blank lines ignored) so assertions are made on
parsed values rather than on substrings of the file. The ``github-script``
step's JavaScript is then read for its assignee list: the reviewer identity
must not be assigned to new issues or pull requests. YAML parsing scope is
limited to the shapes used by ``.github/workflows/``; unknown shapes fail the
test instead of being silently skipped.
"""

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "review-request.yml"
REVIEWER_IDENTITY = "HugoXK-bot"
POLICY_SENTENCE = (
    "Reviewer policy: a PASS must be posted at the current head SHA before merge."
)


def _scalar(text):
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        return [_scalar(item) for item in text[1:-1].split(",") if item.strip()]
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _parse_map(lines, index, indent):
    result = {}
    while index < len(lines):
        line_indent, content = lines[index]
        if line_indent != indent or content.startswith("- "):
            break
        if ":" not in content:
            raise AssertionError("unsupported YAML line: {!r}".format(content))
        key, _, rest = content.partition(":")
        key = key.strip()
        rest = rest.strip()
        index += 1
        if rest == "|":
            block = []
            while index < len(lines) and lines[index][0] > indent:
                block.append(lines[index][1])
                index += 1
            result[key] = "\n".join(block)
        elif rest == "":
            if index < len(lines) and lines[index][0] > indent:
                child_indent = lines[index][0]
                if lines[index][1].startswith("- "):
                    result[key], index = _parse_seq(lines, index, child_indent)
                else:
                    result[key], index = _parse_map(lines, index, child_indent)
            else:
                result[key] = None
        else:
            result[key] = _scalar(rest)
    return result, index


def _parse_seq(lines, index, indent):
    items = []
    while index < len(lines):
        line_indent, content = lines[index]
        if line_indent != indent or not content.startswith("- "):
            break
        first = content[2:].strip()
        item_lines = [(indent + 2, first)]
        index += 1
        while index < len(lines) and lines[index][0] > indent:
            item_lines.append(lines[index])
            index += 1
        item, _ = _parse_map(item_lines, 0, item_lines[0][0])
        items.append(item)
    return items, index


def parse_workflow(text):
    lines = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, stripped))
    if not lines:
        raise AssertionError("empty workflow")
    if lines[0][1].startswith("- "):
        value, _ = _parse_seq(lines, 0, lines[0][0])
    else:
        value, _ = _parse_map(lines, 0, lines[0][0])
    return value


def _github_script(workflow):
    steps = workflow["jobs"]["request"]["steps"]
    for step in steps:
        uses = str(step.get("uses", ""))
        if uses.startswith("actions/github-script"):
            return step["with"]["script"]
    raise AssertionError("review-request has no actions/github-script step")


def _add_assignee_lists(script):
    """Parse every ``github.rest.issues.addAssignees({...assignees: [...]})`` call."""
    lists = []
    for match in re.finditer(r"addAssignees\s*\(", script):
        depth = 1
        position = match.end()
        while position < len(script) and depth:
            if script[position] == "(":
                depth += 1
            elif script[position] == ")":
                depth -= 1
            position += 1
        call = script[match.end() : position]
        for values in re.finditer(r"assignees\s*:\s*\[([^\]]*)\]", call):
            lists.append(_scalar("[{}]".format(values.group(1))))
    return lists


class ReviewRequestWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = parse_workflow(WORKFLOW.read_text(encoding="utf-8"))
        cls.script = _github_script(cls.workflow)

    def test_assigns_no_reviewer_identity(self):
        assignee_lists = _add_assignee_lists(self.script)
        self.assertEqual(assignee_lists, [])
        flattened = [item for group in assignee_lists for item in group]
        self.assertNotIn(REVIEWER_IDENTITY, flattened)

    def test_review_comment_and_policy_survive(self):
        normalized = " ".join(self.script.split())
        self.assertIn("@HugoXK-bot please review this ${kind}.", normalized)
        self.assertIn(POLICY_SENTENCE, normalized)

    def test_request_de_duplication_survives(self):
        self.assertIn("alreadyRequested", self.script)
        self.assertIn("listComments", self.script)

    def test_triggers_cover_issues_and_pull_requests(self):
        triggers = self.workflow["on"]
        self.assertIn("opened", triggers["issues"]["types"])
        self.assertIn("reopened", triggers["issues"]["types"])
        self.assertIn("opened", triggers["pull_request"]["types"])


if __name__ == "__main__":
    unittest.main()

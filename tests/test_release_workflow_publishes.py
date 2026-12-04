"""Structural guards for `.github/workflows/release.yml` (#307).

The workflow built, signed and uploaded the distribution and stopped: a tag run
ended green with no GitHub Release at all, so the weekly planner saw an
unreleased tag and refused to advance. These tests parse the workflow (YAML
subset, stdlib only, no PyYAML) and assert the three properties the card asks
for, on parsed values rather than on substrings of the file:

* the publish step creates the Release for the dispatched tag, with notes and
  the built artifacts, and it runs after ``Lint`` and ``Tests``;
* a ref that is not a ``v*`` tag, or a tree whose version disagrees with the
  tag, fails before any Release exists;
* a Release that already exists turns the run into a no-op that exits 0
  instead of creating or editing one.

Boundary: this is a lexical guard over the workflow file. It cannot prove what
GitHub Actions executes at run time; that is what an actual tag run is for. It
does pin the ordering and the refusals in one place, so a later edit that drops
one of them fails here instead of silently re-opening the half-published state.
"""

import re
import unittest
from pathlib import Path

WORKFLOW = (
    Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml"
)
HEX40 = re.compile(r"^[0-9a-f]{40}$")
PUBLISH_NAME = "Publish the GitHub Release"


def _strip_comment(text):
    """Drop a trailing ``#`` comment that is not inside quotes."""
    quote = None
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#":
            return text[:index]
    return text


def _lines(text):
    """Rows of ``(indent, content, raw)``; comments and blanks are ``None``-indent."""
    rows = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            rows.append((None, "", raw))
            continue
        content = _strip_comment(raw).rstrip()
        if not content.strip():
            rows.append((None, "", raw))
            continue
        rows.append((len(content) - len(content.lstrip()), content.lstrip(), raw.rstrip()))
    return rows


def _skip_blanks(rows, index):
    while index < len(rows) and rows[index][0] is None:
        index += 1
    return index


def _scalar(text):
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        return [_scalar(item) for item in text[1:-1].split(",") if item.strip()]
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if text in ("true", "false"):
        return text == "true"
    if text in ("", "null", "~"):
        return None
    return text


def _literal(rows, index, indent):
    """A ``|`` block keeps its relative indentation; only the block indent goes."""
    block = []
    while index < len(rows):
        row_indent = rows[index][0]
        if row_indent is None:
            block.append("")
            index += 1
            continue
        if row_indent <= indent:
            break
        block.append(rows[index][2])
        index += 1
    while block and block[0] == "":
        block.pop(0)
    while block and block[-1] == "":
        block.pop()
    widths = [len(line) - len(line.lstrip()) for line in block if line.strip()]
    floor = min(widths) if widths else 0
    return "\n".join(line[floor:] if line.strip() else "" for line in block), index


def _mapping(rows, index, indent):
    result = {}
    while index < len(rows):
        index = _skip_blanks(rows, index)
        if index >= len(rows):
            break
        row_indent = rows[index][0]
        content = rows[index][1]
        if row_indent != indent or content.startswith("- "):
            break
        key, _, rest = content.partition(":")
        key = key.strip()
        rest = rest.strip()
        index += 1
        if rest in ("|", "|-", "|+", ">", ">-", ">+"):
            value, index = _literal(rows, index, indent)
        elif rest == "":
            nxt = _skip_blanks(rows, index)
            if nxt < len(rows) and rows[nxt][0] > indent:
                value, index = _node(rows, nxt, rows[nxt][0])
            else:
                value = None
        else:
            value = _scalar(rest)
        result[key] = value
    return result, index


def _sequence(rows, index, indent):
    items = []
    while index < len(rows):
        index = _skip_blanks(rows, index)
        if index >= len(rows):
            break
        row_indent = rows[index][0]
        content = rows[index][1]
        if row_indent != indent or not content.startswith("- "):
            break
        first = content[2:].strip()
        if ":" in first:
            rewritten = list(rows)
            rewritten[index] = (indent + 2, first, first)
            value, index = _mapping(rewritten, index, indent + 2)
        else:
            value = _scalar(first)
            index += 1
        items.append(value)
    return items, index


def _node(rows, index, indent):
    index = _skip_blanks(rows, index)
    if rows[index][1].startswith("- "):
        return _sequence(rows, index, indent)
    return _mapping(rows, index, indent)


def parse(text):
    rows = _lines(text)
    rows = [row for row in rows]
    index = _skip_blanks(rows, 0)
    if index >= len(rows):
        return {}
    value, _ = _node(rows, index, rows[index][0])
    return value


def load_workflow():
    return parse(WORKFLOW.read_text(encoding="utf-8"))


def steps():
    jobs = load_workflow().get("jobs") or {}
    release = jobs.get("release") or {}
    return release.get("steps") or []


def step_named(name):
    for step in steps():
        if isinstance(step, dict) and step.get("name") == name:
            return step
    raise AssertionError("no step named %r; steps: %r" % (name, [s.get("name") or s.get("uses") for s in steps() if isinstance(s, dict)]))


def step_using(action):
    for step in steps():
        if isinstance(step, dict) and str(step.get("uses", "")).startswith(action + "@"):
            return step
    raise AssertionError("no step using %r" % action)


def run_of(step):
    return step.get("run") or ""


class ParserTest(unittest.TestCase):
    """The guard is only as good as the parser under it."""

    def test_the_workflow_parses_into_the_release_job(self):
        parsed = load_workflow()
        self.assertIn("jobs", parsed)
        self.assertIn("release", parsed["jobs"])

    def test_steps_are_mappings_with_a_name_uses_or_run(self):
        for step in steps():
            self.assertIsInstance(step, dict)
            self.assertTrue(
                {"name", "uses", "run"} & set(step),
                "step without name/uses/run: %r" % (step,),
            )

    def test_a_literal_block_keeps_its_lines(self):
        parsed = parse("jobs:\n  j:\n    steps:\n      - name: x\n        run: |\n          echo one\n          echo two\n")
        step = parsed["jobs"]["j"]["steps"][0]
        self.assertEqual(step["run"], "echo one\necho two")

    def test_a_flow_list_parses(self):
        parsed = parse("on:\n  push:\n    tags: [\"v*\"]\n")
        self.assertEqual(parsed["on"]["push"]["tags"], ["v*"])


class PublishStepTest(unittest.TestCase):
    def test_the_release_is_created_for_the_dispatched_tag(self):
        run = run_of(step_named(PUBLISH_NAME))
        self.assertIn('gh release create "${GITHUB_REF_NAME}"', run)
        self.assertIn("--verify-tag", run)
        self.assertIn("--generate-notes", run)

    def test_the_built_distribution_is_attached(self):
        run = run_of(step_named(PUBLISH_NAME))
        self.assertIn("dist/*", run)

    def test_the_step_can_authenticate(self):
        step = step_named(PUBLISH_NAME)
        env = step.get("env") or {}
        joined = " ".join(str(value) for value in env.values())
        self.assertIn("token", joined.lower())

    def test_job_may_write_releases(self):
        parsed = load_workflow()
        permissions = parsed.get("permissions") or {}
        job_permissions = (parsed["jobs"]["release"] or {}).get("permissions") or {}
        merged = dict(permissions)
        merged.update(job_permissions)
        self.assertEqual(merged.get("contents"), "write")

    def test_publish_runs_after_lint_and_tests(self):
        names = [step.get("name") for step in steps() if isinstance(step, dict)]
        self.assertIn("Tests", names)
        self.assertIn("Lint", names)
        self.assertIn(PUBLISH_NAME, names)
        self.assertLess(names.index("Lint"), names.index(PUBLISH_NAME))
        self.assertLess(names.index("Tests"), names.index(PUBLISH_NAME))

    def test_the_distribution_is_uploaded_before_publishing(self):
        names = [step.get("name") or step.get("uses") for step in steps()]
        artifact = step_using("actions/upload-artifact")
        self.assertLess(names.index(artifact.get("name") or artifact.get("uses")), names.index(PUBLISH_NAME))


class RefusalTest(unittest.TestCase):
    def test_a_ref_that_is_not_a_version_tag_is_refused(self):
        run = run_of(step_named("Validate the release ref"))
        self.assertIn("refs/tags/v*", run)
        self.assertIn("$GITHUB_REF", run)
        self.assertIn("exit 1", run)

    def test_the_tree_version_must_match_the_tag(self):
        run = run_of(step_named("Validate the release ref"))
        self.assertIn("pyproject.toml", run)
        self.assertIn("daythread/__init__.py", run)
        self.assertIn("GITHUB_REF_NAME", run)

    def test_validation_runs_before_anything_is_published(self):
        names = [step.get("name") for step in steps() if isinstance(step, dict)]
        self.assertLess(names.index("Validate the release ref"), names.index(PUBLISH_NAME))

    def test_an_existing_release_turns_the_run_into_a_no_op(self):
        check = step_named("Check for an existing Release")
        run = run_of(check)
        self.assertIn("gh release view", run)
        self.assertIn("GITHUB_OUTPUT", run)
        self.assertTrue(check.get("id"), "the check needs an id so the publish step can gate on it")

    def test_the_no_op_exits_zero_instead_of_failing(self):
        check = step_named("Check for an existing Release")
        self.assertNotIn("exit 1", run_of(check))

    def test_publishing_is_gated_on_the_existing_release_check(self):
        check = step_named("Check for an existing Release")
        step = step_named(PUBLISH_NAME)
        condition = step.get("if") or ""
        self.assertIn(check["id"], condition)
        self.assertIn(" !=", condition)


class PinningTest(unittest.TestCase):
    def test_every_action_is_pinned_to_a_full_commit_sha(self):
        for step in steps():
            if not isinstance(step, dict) or "uses" not in step:
                continue
            reference = str(step["uses"])
            action, _, version = reference.partition("@")
            self.assertTrue(
                HEX40.match(version),
                "%s is not pinned to a full commit SHA: %r" % (action, reference),
            )

    def test_no_action_floats_on_a_major_tag(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"uses:\s*[^@\s]+@v\d+\s*$")
        self.assertNotRegex(text, r"uses:\s*[^@\s]+@v\d+\s*#")


if __name__ == "__main__":
    unittest.main()

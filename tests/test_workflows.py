"""Structural guards for `.github/workflows` (stdlib only, no PyYAML).

The workflow is parsed as a YAML subset (mappings, sequences, flow lists,
literal blocks; comments and blank lines ignored) so assertions are made on
parsed values, never on substrings of the file. Every `actions/github-script`
step in every job is scanned; for every `addAssignees` call the `assignees`
argument must be *statically resolvable* — a literal flow list, or one
`const`/`let`/`var` assignment of a literal list in the same script. Anything
else raises :class:`UnresolvableAssigneeError`, naming the call site: a guard
that returns "no violations" when it cannot tell what is assigned is worse
than one that refuses. YAML shapes the parser does not understand raise
`unsupported YAML line: ...` instead of being skipped.

Boundary: this is a lexical guard. Aliasing the method
(`const f = issues.addAssignees; f({...})`) is out of scope and must be caught
by review, not by the scanner; the docstring says so instead of implying
closure over it.
"""

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "review-request.yml"
REVIEWER_IDENTITY = "HugoXK-bot"
POLICY_SENTENCE = (
    "Reviewer policy: a PASS must be posted at the current head SHA before merge."
)
_SCRIPTS_USE = "actions/github-script"
_QUOTED = re.compile(r"\"([^\"]*)\"|'([^']*)'")


class UnresolvableAssigneeError(RuntimeError):
    """Raised when the guard cannot statically resolve an assignee argument."""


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


def _strip_js_comments(script):
    """Remove `//` and `/* */` comments, keeping quoted strings intact."""
    result = []
    index = 0
    quote = ""
    while index < len(script):
        char = script[index]
        if quote:
            result.append(char)
            if char == "\\" and index + 1 < len(script):
                result.append(script[index + 1])
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'`":
            quote = char
            result.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < len(script) and script[index + 1] == "/":
            end = script.find("\n", index)
            index = len(script) if end == -1 else end
            continue
        if char == "/" and index + 1 < len(script) and script[index + 1] == "*":
            end = script.find("*/", index + 2)
            index = len(script) if end == -1 else end + 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _call_arguments(script, name):
    """Yield the raw argument text of every ``name(...)`` call in the script.

    Parentheses are counted with quote/escape awareness, so a ``)`` inside a
    string argument cannot end the call early; the optional-chaining spelling
    ``name?.()`` is the same call site.
    """
    pattern = r"\b{}\s*(?:\?\.\s*)?\(".format(re.escape(name))
    for match in re.finditer(pattern, script):
        depth = 1
        position = match.end()
        quote = ""
        while position < len(script) and depth:
            char = script[position]
            if quote:
                if char == "\\" and position + 1 < len(script):
                    position += 2
                    continue
                if char == quote:
                    quote = ""
                position += 1
                continue
            if char in "\"'`":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            position += 1
        if depth or quote:
            raise UnresolvableAssigneeError(
                "unbalanced parentheses or string in {} call at offset {}".format(
                    name, match.start()
                )
            )
        yield script[match.end() : position - 1]


def _argument_expression(arguments, key):
    """Return the raw expression assigned to ``key`` inside a call's arguments."""
    match = re.search(
        r"(?:[\"']{0}[\"']|\b{0})\s*:\s*".format(re.escape(key)), arguments
    )
    if match is None:
        return None
    start = match.end()
    depth = 0
    index = start
    while index < len(arguments):
        char = arguments[index]
        if char in "[{(":
            depth += 1
        elif char in "]})":
            if depth == 0:
                break
            depth -= 1
        elif char == "," and depth == 0:
            break
        index += 1
    return arguments[start:index].strip()


def _literal_list(expression, where):
    if not (expression.startswith("[") and expression.endswith("]")):
        raise UnresolvableAssigneeError(
            "cannot resolve assignees at {}: {!r} is not statically resolvable".format(
                where, expression
            )
        )
    # Comma splitting is intentionally literal: a value containing a comma is
    # rejected (fail-closed), not guessed apart.
    body = expression[1:-1]
    if not body.strip():
        return []
    values = []
    for item in body.split(","):
        item = item.strip()
        match = _QUOTED.fullmatch(item)
        if match is None:
            raise UnresolvableAssigneeError(
                "cannot resolve assignees at {}: {!r} is not a literal".format(where, item)
            )
        values.append(match.group(1) if match.group(1) is not None else match.group(2))
    return values


def resolve_assignees(script, arguments, where):
    """Resolve the ``assignees`` argument, or raise instead of guessing."""
    expression = _argument_expression(arguments, "assignees")
    if expression is None:
        if re.search(r"(?<!\.)\.\.\.", arguments):
            raise UnresolvableAssigneeError(
                "cannot resolve assignees at {}: spread arguments hide the list".format(where)
            )
        return None
    if expression.startswith("["):
        return _literal_list(expression, where)
    identifier = expression
    if not re.fullmatch(r"[A-Za-z_$][\w$]*", identifier):
        raise UnresolvableAssigneeError(
            "cannot resolve assignees at {}: {!r} is not statically resolvable".format(
                where, expression
            )
        )
    assignments = re.findall(
        r"\b(?:const|let|var)\s+{}\s*=\s*([^\n;]+)".format(re.escape(identifier)), script
    )
    if len(assignments) != 1:
        raise UnresolvableAssigneeError(
            "cannot resolve assignees at {}: '{}' has {} literal assignments".format(
                where, identifier, len(assignments)
            )
        )
    return _literal_list(assignments[0].strip(), where)


def scan_script(script, where):
    """Return violation messages for one github-script block (raises if unsure)."""
    violations = []
    cleaned = _strip_js_comments(script)
    for arguments in _call_arguments(cleaned, "addAssignees"):
        values = resolve_assignees(cleaned, arguments, where)
        if values is None:
            continue
        if REVIEWER_IDENTITY in values:
            violations.append(
                "{}: addAssignees assigns the reviewer identity {}".format(where, values)
            )
    return violations


def scan_workflow(text):
    """Scan every job's every github-script step; return all violations."""
    workflow = parse_workflow(text)
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        raise AssertionError("workflow has no jobs mapping")
    violations = []
    for job_name, job in jobs.items():
        steps = job.get("steps")
        if steps is None:
            continue
        if not isinstance(steps, list):
            raise AssertionError("job {} has a non-sequence steps".format(job_name))
        for index, step in enumerate(steps):
            uses = str(step.get("uses", ""))
            if not uses.startswith(_SCRIPTS_USE):
                continue
            with_block = step.get("with") or {}
            if not isinstance(with_block, dict):
                raise AssertionError(
                    "job {} step {} has a non-mapping with".format(job_name, index)
                )
            script = with_block.get("script")
            if not isinstance(script, str):
                raise AssertionError(
                    "job {} step {} has no script literal".format(job_name, index)
                )
            where = "jobs.{}.steps[{}]".format(job_name, index)
            violations.extend(scan_script(script, where))
    return violations


def _workflow_with(steps_yaml):
    return (
        "name: fixture\n"
        "on:\n"
        "  issues:\n"
        "    types: [opened, reopened]\n"
        "jobs:\n"
        "  request:\n"
        "    runs-on: ubuntu-22.04\n"
        "    steps:\n" + steps_yaml
    )


def _script_step(script):
    body = "\n".join("            " + line for line in script.splitlines())
    return (
        "      - uses: actions/github-script@v7\n"
        "        with:\n"
        "          script: |\n" + body + "\n"
    )


def _workflow_with_scripts(scripts):
    return _workflow_with("".join(_script_step(script) for script in scripts))


class ReviewRequestWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = parse_workflow(cls.text)

    def test_live_workflow_assigns_no_reviewer_identity(self):
        self.assertEqual(scan_workflow(self.text), [])

    def test_literal_reviewer_list_fails(self):
        text = _workflow_with_scripts(
            ['await github.rest.issues.addAssignees({ owner, assignees: ["HugoXK-bot"] });']
        )
        violations = scan_workflow(text)
        self.assertEqual(len(violations), 1)
        self.assertIn("HugoXK-bot", violations[0])

    def test_literal_other_identity_passes(self):
        text = _workflow_with_scripts(
            ['await github.rest.issues.addAssignees({ owner, assignees: ["someone-else"] });']
        )
        self.assertEqual(scan_workflow(text), [])

    def test_indirect_identifier_resolves_to_reviewer(self):
        script = 'const reviewer = ["HugoXK-bot"];\nawait issues.addAssignees({ assignees: reviewer });'
        violations = scan_workflow(_workflow_with_scripts([script]))
        self.assertEqual(len(violations), 1)
        self.assertIn("jobs.request.steps[0]", violations[0])

    def test_unresolvable_concatenation_fails(self):
        script = 'await issues.addAssignees({ assignees: ["HugoXK" + "-bot"] });'
        with self.assertRaises(UnresolvableAssigneeError):
            scan_workflow(_workflow_with_scripts([script]))

    def test_unresolvable_template_fails(self):
        script = "const id = `HugoXK-bot`;\nawait issues.addAssignees({ assignees: id });"
        with self.assertRaises(UnresolvableAssigneeError):
            scan_workflow(_workflow_with_scripts([script]))

    def test_unresolvable_call_fails(self):
        script = "await issues.addAssignees({ assignees: pickAssignees() });"
        with self.assertRaises(UnresolvableAssigneeError):
            scan_workflow(_workflow_with_scripts([script]))

    def test_second_script_step_is_scanned(self):
        clean = "await issues.createComment({ owner, body: 'ok' });"
        bad = 'await issues.addAssignees({ assignees: ["HugoXK-bot"] });'
        violations = scan_workflow(_workflow_with_scripts([clean, bad]))
        self.assertEqual(len(violations), 1)
        self.assertIn("steps[1]", violations[0])

    def test_second_job_script_is_scanned(self):
        text = _workflow_with(_script_step("await issues.createComment({});"))
        text += (
            "  other:\n"
            "    runs-on: ubuntu-22.04\n"
            "    steps:\n"
            + _script_step('await issues.addAssignees({ assignees: ["HugoXK-bot"] });')
        )
        violations = scan_workflow(text)
        self.assertEqual(len(violations), 1)
        self.assertIn("jobs.other.steps[0]", violations[0])

    def test_quoted_assignees_key_is_resolved(self):
        text = _workflow_with_scripts(
            ['await issues.addAssignees({ "assignees": ["HugoXK-bot"] });']
        )
        violations = scan_workflow(text)
        self.assertEqual(len(violations), 1)
        self.assertIn("HugoXK-bot", violations[0])

    def test_parentheses_inside_string_do_not_truncate_the_call(self):
        for body in ('")"', '"))"', '"a(b)c)d"'):
            script = "await issues.addAssignees({{ body: {}, assignees: [\"HugoXK-bot\"] }});".format(body)
            violations = scan_workflow(_workflow_with_scripts([script]))
            self.assertEqual(len(violations), 1, script)
            self.assertIn("HugoXK-bot", violations[0])

    def test_optional_chaining_call_is_scanned(self):
        text = _workflow_with_scripts(
            ['await issues.addAssignees?.({ assignees: ["HugoXK-bot"] });']
        )
        violations = scan_workflow(text)
        self.assertEqual(len(violations), 1)
        with self.assertRaises(UnresolvableAssigneeError):
            scan_workflow(
                _workflow_with_scripts(["await issues.addAssignees?.({ assignees: pick() });"])
            )

    def test_spread_arguments_are_refused(self):
        script = "const o = { assignees: [\"HugoXK-bot\"] };\nawait issues.addAssignees({ ...o });"
        with self.assertRaises(UnresolvableAssigneeError):
            scan_workflow(_workflow_with_scripts([script]))
        literal_spread = 'await issues.addAssignees({ ...{ assignees: ["HugoXK-bot"] } });'
        violations = scan_workflow(_workflow_with_scripts([literal_spread]))
        self.assertEqual(len(violations), 1)

    def test_comment_mention_is_not_a_violation(self):
        text = _workflow_with_scripts(
            [
                "// addAssignees({ assignees: [\"HugoXK-bot\"] });\n"
                "/* addAssignees({ assignees: [\"HugoXK-bot\"] }); */\n"
                "await issues.createComment({ body: 'ok' });"
            ]
        )
        self.assertEqual(scan_workflow(text), [])
        commented = "# addAssignees({ assignees: [\"HugoXK-bot\"] });\n" + text
        self.assertEqual(scan_workflow(commented), [])

    def test_unsupported_yaml_shape_raises(self):
        with self.assertRaises(AssertionError) as caught:
            parse_workflow("jobs:\n  request:\n    steps:\n      - uses: x\n        this is not yaml\n")
        self.assertIn("unsupported YAML line", str(caught.exception))

    def test_resolver_refuses_to_guess(self):
        with self.assertRaises(UnresolvableAssigneeError) as caught:
            scan_script("await issues.addAssignees({ assignees: mystery });", "fixture")
        self.assertIn("cannot resolve assignees", str(caught.exception))
        self.assertIn("fixture", str(caught.exception))
        # No call site at all is the only empty result.
        self.assertEqual(scan_script("await issues.createComment({ body: 'ok' });", "fixture"), [])


class ReviewRequestNotificationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = parse_workflow(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["request"][
            "steps"
        ][0]["with"]["script"]

    def test_review_comment_and_policy_survive(self):
        normalized = " ".join(self.script.split())
        self.assertIn("@HugoXK-bot please review this ${kind}.", normalized)
        self.assertIn(POLICY_SENTENCE, normalized)

    def test_request_de_duplication_survives(self):
        self.assertIn("alreadyRequested", self.script)
        self.assertIn("listComments", self.script)


if __name__ == "__main__":
    unittest.main()

"""Structural guards for the `ci` workflow's triggers and concurrency (`#314`).

A head SHA used to collect several identical `ci` runs — one `push`, one
`pull_request`, and one per re-run — and a cancelled duplicate still reported
`cancelled` to `gh pr checks`, which is what made `ci-ok` red on a green head.
This module pins the chosen design (path B of `#314`) on parsed values:

- the `pull_request` trigger set is unchanged, so a body fix or a late
  `risk:T3` label still re-runs `security-review`;
- `push:` is restricted to `main` and tags, so a branch push no longer starts a
  second full run beside the `pull_request` run;
- `concurrency` groups runs per pull request (`|| github.ref` on `push`) and
  does **not** cancel in progress, so a superseded *pending* run is dropped by
  GitHub instead of being reported as `cancelled`.

Every assertion reads a parsed document. The negative control at the end takes
the pre-change shape as an inline document: a guard that cannot reject the old
file proves nothing about the new one.
"""

import unittest
from pathlib import Path

from tests.test_workflows import parse_workflow

WORKFLOW = (
    Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"
)

# Path B of `#314`: keep the trigger set, group the runs instead.
CHOSEN_PATH = "B"
PULL_REQUEST_TYPES = ["opened", "synchronize", "reopened", "edited", "labeled"]
PUSH_BRANCHES = ["main"]
PUSH_TAGS = ["*"]
CI_OK_NEEDS = [
    "test",
    "typecheck",
    "docker-sandbox",
    "bwrap-sandbox",
    "sidecar",
    "security-review",
]

OLD_WORKFLOW = """\
name: ci
on:
  push:
  pull_request:
    types: [opened, synchronize, reopened, edited, labeled]
jobs:
  ci-ok:
    needs: [test, typecheck, docker-sandbox, bwrap-sandbox, sidecar, security-review]
"""


def problems(document):
    """Every way `document` departs from the chosen design, as human sentences."""
    found = []
    triggers = document.get("on")
    if not isinstance(triggers, dict):
        return ["`on:` is not a mapping of triggers"]
    pull_request = triggers.get("pull_request")
    if not isinstance(pull_request, dict):
        found.append("`on.pull_request` is missing or carries no `types`")
    elif pull_request.get("types") != PULL_REQUEST_TYPES:
        found.append(
            "`on.pull_request.types` is {!r}, expected {!r}".format(
                pull_request.get("types"), PULL_REQUEST_TYPES
            )
        )
    push = triggers.get("push")
    if not isinstance(push, dict):
        found.append("`on.push:` is unrestricted; it must name main and tags")
    else:
        if push.get("branches") != PUSH_BRANCHES:
            found.append(
                "`on.push.branches` is {!r}, expected {!r}".format(
                    push.get("branches"), PUSH_BRANCHES
                )
            )
        if push.get("tags") != PUSH_TAGS:
            found.append(
                "`on.push.tags` is {!r}, expected {!r}".format(
                    push.get("tags"), PUSH_TAGS
                )
            )
    concurrency = document.get("concurrency")
    if not isinstance(concurrency, dict):
        found.append("no `concurrency` group: duplicate runs on one SHA are allowed")
    else:
        group = str(concurrency.get("group") or "")
        if "github.event.pull_request.number" not in group:
            found.append(
                "`concurrency.group` is {!r}, not keyed on the pull request "
                "number".format(group)
            )
        if "github.ref" not in group:
            found.append(
                "`concurrency.group` is {!r}, missing the `|| github.ref` "
                "fallback that `push` needs".format(group)
            )
        cancel = concurrency.get("cancel-in-progress")
        if cancel not in (None, False, "false"):
            found.append(
                "`concurrency.cancel-in-progress` is {!r}; cancelling in "
                "progress poisons `ci-ok` on the SHA".format(cancel)
            )
    needs = ((document.get("jobs") or {}).get("ci-ok") or {}).get("needs")
    if needs != CI_OK_NEEDS:
        found.append("`ci-ok.needs` is {!r}, expected {!r}".format(needs, CI_OK_NEEDS))
    return found


class CiWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.document = parse_workflow(WORKFLOW.read_text(encoding="utf-8"))

    def test_the_workflow_matches_the_chosen_path(self):
        self.assertEqual(CHOSEN_PATH, "B")
        self.assertEqual(problems(self.document), [])

    def test_pull_request_types_match_decision(self):
        types = self.document["on"]["pull_request"]["types"]
        self.assertEqual(types, PULL_REQUEST_TYPES)

    def test_the_late_t3_label_still_starts_a_run(self):
        """Path A would drop `labeled`; path B keeps it, and the test says so."""
        self.assertIn("labeled", self.document["on"]["pull_request"]["types"])
        self.assertIn("edited", self.document["on"]["pull_request"]["types"])

    def test_concurrency_group_is_pr_keyed(self):
        concurrency = self.document["concurrency"]
        self.assertIn("github.event.pull_request.number", concurrency["group"])
        self.assertIn("github.ref", concurrency["group"])
        self.assertNotEqual(concurrency.get("cancel-in-progress"), True)
        self.assertNotEqual(concurrency.get("cancel-in-progress"), "true")

    def test_push_is_main_only(self):
        push = self.document["on"]["push"]
        self.assertEqual(push["branches"], ["main"])
        self.assertEqual(push["tags"], ["*"])

    def test_ci_ok_needs_unchanged(self):
        self.assertEqual(
            self.document["jobs"]["ci-ok"]["needs"], CI_OK_NEEDS
        )

    def test_guard_detects_old_trigger_set(self):
        """The pre-change file is the negative control: the guard must reject it."""
        old = parse_workflow(OLD_WORKFLOW)
        found = problems(old)
        self.assertTrue(found, "the guard accepted the pre-change workflow")
        self.assertTrue(
            any("unrestricted" in item for item in found),
            found,
        )
        self.assertTrue(
            any("concurrency" in item for item in found),
            found,
        )


if __name__ == "__main__":  # pragma: no cover - unittest entry point
    unittest.main()

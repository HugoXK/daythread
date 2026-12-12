"""Structural guards for `.github/workflows/ci.yml` (#314).

One head used to accumulate several identical `ci` runs, and draining that
queue by cancelling runs left `ci-ok` red on a head whose code was green. The
chosen mechanism here is a `concurrency` group keyed on the pull-request
number (path B of #314) plus a `push` trigger restricted to `main` and tags.

Every assertion is made on values parsed by :func:`tests.test_workflows.parse_workflow`,
never on a substring of the file: a test that greps for `concurrency` would pass
on a commented-out line. YAML shapes the parser does not understand raise
`unsupported YAML line: ...` from the parser itself instead of being skipped.

Boundary: this is a structural guard on one workflow file. It cannot tell
whether GitHub honours `concurrency` for a given event; it can only pin what
the file declares, and the negative control at the bottom proves the guard
rejects the shape this card exists to remove.
"""

import copy
import unittest
from pathlib import Path

from tests.test_workflows import parse_workflow

CI = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"

# Path B of #314: the trigger set is kept (a late `risk:T3` label and a body
# fixed after a red run must both re-run `security-review`), and the duplicate
# runs are removed by grouping instead.
PULL_REQUEST_TYPES = ["opened", "synchronize", "reopened", "edited", "labeled"]
PUSH_BRANCHES = ["main"]
PUSH_TAGS = ["*"]
GROUP_KEY = "github.event.pull_request.number"
# #336: `push` runs have no pull-request number, so they must fall back to a
# per-run key. Keyed on `github.ref` instead, two quick merges to `main` share
# one group and the newer merge supersedes the older run *while it is still
# pending*, i.e. a merge commit silently gets no CI at all.
RUN_ID_KEY = "github.run_id"
JOBS = [
    "test",
    "typecheck",
    "docker-sandbox",
    "bwrap-sandbox",
    "sidecar",
    "security-review",
    # #540: the required-context doc check runs as its own job inside ci.
    "required-checks",
    "ci-ok",
]
CI_OK_NEEDS = [
    "test",
    "typecheck",
    "docker-sandbox",
    "bwrap-sandbox",
    "sidecar",
    "security-review",
    "required-checks",
]

# The shape this card removes: both `push:` and `pull_request:` unfiltered, and
# no `concurrency` at all. It is parsed by the same parser as the real file, so
# the negative control fails for the reason the guard states, not for a YAML
# error.
OLD_TRIGGER_YAML = """name: ci

on:
  push:
  pull_request:
    types: [opened, synchronize, reopened, edited, labeled]
"""

# Path A of #314 — narrowing the trigger set — is not the decision taken here.
# The guard must still refuse it if someone swaps the mechanism without saying
# so, because a dropped `labeled` event silently stops re-running
# `security-review` for a late `risk:T3` label.
NARROWED_TRIGGER_YAML = """name: ci

on:
  push:
    branches: [main]
    tags: ["*"]
  pull_request:
    types: [opened, synchronize, reopened, edited]

concurrency:
  group: ci-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: false
"""


GROUP_PREFIX = "ci-"


def load_workflow():
    return parse_workflow(CI.read_text(encoding="utf-8"))


def group_operands(group):
    """The two `||` operands of `concurrency.group`, whitespace-normalised.

    `${{ a || b }}` and `${{a||b}}` are the same GitHub expression, so the guard
    compares operands instead of the spacing around them (#346 AC2).
    """
    assert isinstance(group, str) and group.startswith(GROUP_PREFIX), (
        "concurrency.group is {!r}, expected a {!r} prefix so every run of this "
        "workflow stays in the `ci` namespace".format(group, GROUP_PREFIX)
    )
    expression = group[len(GROUP_PREFIX) :].strip()
    assert expression.startswith("${{") and expression.endswith("}}"), (
        "concurrency.group is {!r}, expected `ci-${{ <key> || <fallback> }}`".format(
            group
        )
    )
    operands = tuple(part.strip() for part in expression[3:-2].split("||"))
    assert len(operands) == 2, (
        "concurrency.group is {!r}, expected one `||` with two operands, got "
        "{!r}".format(group, operands)
    )
    return operands


def assert_group_operands(group):
    """Require `ci-${{ github.event.pull_request.number || github.run_id }}`.

    Operand *order* is the rule, not the presence of the two names (#346 F1).
    With `github.run_id` on the left the pull-request half is never reached —
    `github.run_id` is non-empty on every event — so the group is per-run and
    duplicate runs on one head come back (#314). With a ref-keyed fallback
    instead, two quick merges to `main` share one group, the newer supersedes
    the older *pending* run, and a merge commit silently gets no CI (#336).
    """
    operands = group_operands(group)
    assert operands == (GROUP_KEY, RUN_ID_KEY), (
        "concurrency.group is {!r}: its `||` operands are {!r}, expected "
        "({!r}, {!r}). With {!r} on the left the pull-request half never applies "
        "— github.run_id is non-empty on every event — so each event lands in a "
        "group of its own and duplicate runs pile up on one head (#314). With a "
        "ref-keyed fallback instead, two quick merges to main share one group "
        "and a merge commit silently gets no CI.".format(
            group, operands, GROUP_KEY, RUN_ID_KEY, RUN_ID_KEY
        )
    )


def _on(workflow):
    on = workflow.get("on")
    assert isinstance(on, dict), "on: must be a mapping, got {!r}".format(on)
    return on


def assert_trigger_policy(workflow):
    """Refuse a workflow whose CI trigger policy is not the one this card chose.

    Raises :class:`AssertionError` naming the violation. It is deliberately
    strict about shapes it does not know: `push:` as a bare key (unfiltered), a
    missing `concurrency:` mapping, or `cancel-in-progress: true` are all
    failures, not skips.
    """
    on = _on(workflow)

    pull = on.get("pull_request")
    assert isinstance(pull, dict), "on.pull_request must be a mapping".format()
    types = pull.get("types")
    assert types == PULL_REQUEST_TYPES, (
        "on.pull_request.types is {!r}, expected {!r} (path A was not chosen; "
        "a dropped `labeled` stops re-running security-review for a late "
        "risk:T3 label)".format(types, PULL_REQUEST_TYPES)
    )

    push = on.get("push")
    assert isinstance(push, dict), (
        "on.push must be a mapping with branches: [main] and tags: ['*'], got "
        "{!r} — an unfiltered `push:` runs a second full matrix on every "
        "pull-request head".format(push)
    )
    assert push.get("branches") == PUSH_BRANCHES, (
        "on.push.branches is {!r}, expected {!r}".format(
            push.get("branches"), PUSH_BRANCHES
        )
    )
    assert push.get("tags") == PUSH_TAGS, (
        "on.push.tags is {!r}, expected {!r}".format(push.get("tags"), PUSH_TAGS)
    )

    concurrency = workflow.get("concurrency")
    assert isinstance(concurrency, dict), (
        "concurrency: must be a mapping, got {!r} — without it every event "
        "queues another full run on the same head".format(concurrency)
    )
    group = concurrency.get("group")
    assert isinstance(group, str), (
        "concurrency.group is {!r}, expected a `ci-${{ ... }}` expression".format(
            group
        )
    )
    assert_group_operands(group)
    cancel = concurrency.get("cancel-in-progress")
    assert cancel in (False, "false"), (
        "concurrency.cancel-in-progress is {!r}, expected false — cancelling a "
        "matrix poisons ci-ok (47343147111 on f820b239)".format(cancel)
    )


def push_trigger_matches(workflow, branch, tag=None):
    """Whether the parsed `on.push` block matches a branch push or a tag push."""
    push = _on(workflow).get("push")
    if not isinstance(push, dict):
        return True
    branches = push.get("branches") or []
    tags = push.get("tags") or []
    if tag is not None:
        return tag in tags or "*" in tags
    return branch in branches or "*" in branches


class CiTriggerTest(unittest.TestCase):
    def setUp(self):
        self.workflow = load_workflow()

    def test_pull_request_types_match_decision(self):
        self.assertEqual(_on(self.workflow)["pull_request"]["types"], PULL_REQUEST_TYPES)

    def test_concurrency_group_is_pr_keyed(self):
        # Same order rule as the guard, read off the live file: presence of both
        # names is not enough (`ci-${{ github.run_id || … }}` has both and is a
        # per-run group), so the group cannot be satisfied by the control alone.
        assert_group_operands(self.workflow["concurrency"]["group"])

    def test_cancel_in_progress_is_false(self):
        self.assertEqual(self.workflow["concurrency"]["cancel-in-progress"], "false")

    def test_push_is_main_only(self):
        push = _on(self.workflow)["push"]
        self.assertEqual(push["branches"], ["main"])
        self.assertEqual(push["tags"], ["*"])
        self.assertFalse(push_trigger_matches(self.workflow, "daythread/314-ci-runs"))
        self.assertTrue(push_trigger_matches(self.workflow, "main"))
        self.assertTrue(push_trigger_matches(self.workflow, "main", tag="v0.27.0"))

    def test_every_job_is_still_declared(self):
        self.assertEqual(sorted(self.workflow["jobs"]), sorted(JOBS))

    def test_ci_ok_needs_unchanged(self):
        self.assertEqual(self.workflow["jobs"]["ci-ok"]["needs"], CI_OK_NEEDS)


class GuardTest(unittest.TestCase):
    def test_the_file_passes_the_guard(self):
        assert_trigger_policy(load_workflow())

    def test_guard_detects_old_trigger_set(self):
        old = parse_workflow(OLD_TRIGGER_YAML)
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(old)
        self.assertIn("on.push", str(caught.exception))

    def test_guard_detects_a_narrowed_trigger_set(self):
        narrowed = parse_workflow(NARROWED_TRIGGER_YAML)
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(narrowed)
        self.assertIn("labeled", str(caught.exception))

    def test_guard_detects_cancel_in_progress(self):
        workflow = load_workflow()
        workflow["concurrency"]["cancel-in-progress"] = "true"
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(workflow)
        self.assertIn("cancel-in-progress", str(caught.exception))

    def test_guard_rejects_a_ref_keyed_fallback(self):
        """Negated copy: the pre-#336 `|| github.ref` fallback must be refused.

        The copy keeps the pull-request half of the expression, so the only rule
        it can trip is the `run_id` fallback; the message must be that one, not an
        unrelated YAML or shape error.
        """
        workflow = copy.deepcopy(load_workflow())
        live = workflow["concurrency"]["group"]
        self.assertIn(RUN_ID_KEY, live)
        mutated = live.replace(RUN_ID_KEY, "github.ref")
        # The copy must have actually changed and still carry the pull-request
        # half, otherwise an empty/no-op replace could pass for the wrong reason.
        self.assertNotEqual(mutated, live)
        self.assertIn(GROUP_KEY, mutated)
        workflow["concurrency"]["group"] = mutated
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(workflow)
        message = str(caught.exception)
        self.assertIn(RUN_ID_KEY, message)
        self.assertIn("silently gets no CI", message)
        # It failed on the fallback rule, not on the trigger set or cancellation.
        self.assertNotIn("on.push", message)
        self.assertNotIn("cancel-in-progress", message)

    def test_guard_rejects_swapped_operands(self):
        """#346 F1: both keys present, order wrong, group per-run — refused.

        `ci-${{ github.run_id || github.event.pull_request.number }}` keeps all
        three literals the old presence checks looked for, so only the order rule
        can catch it. The mutation is asserted to have actually happened and to
        still carry both keys, so a no-op copy cannot pass for the wrong reason.
        """
        workflow = copy.deepcopy(load_workflow())
        live = workflow["concurrency"]["group"]
        # Built from the parsed operands, so the swap does not depend on the
        # spacing in the live file (AC2 edits that spacing on purpose).
        operands = group_operands(live)
        self.assertEqual(set(operands), {GROUP_KEY, RUN_ID_KEY})
        mutated = GROUP_PREFIX + "${{ " + " || ".join(reversed(operands)) + " }}"
        self.assertNotEqual(mutated, live)
        self.assertIn(GROUP_KEY, mutated)
        self.assertIn(RUN_ID_KEY, mutated)
        workflow["concurrency"]["group"] = mutated
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(workflow)
        message = str(caught.exception)
        self.assertIn("operands are", message)
        self.assertIn(RUN_ID_KEY, message)
        self.assertIn("duplicate runs", message)
        # It failed on the ordering rule, not on the trigger set or cancellation.
        self.assertNotIn("on.push", message)
        self.assertNotIn("cancel-in-progress", message)

    def test_guard_detects_a_missing_concurrency_block(self):
        workflow = load_workflow()
        del workflow["concurrency"]
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(workflow)
        self.assertIn("concurrency", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

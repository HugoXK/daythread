"""Structural guards for `.github/workflows/ci.yml` (#314, #538).

One head used to accumulate several identical `ci` runs, and draining that
queue by cancelling runs left `ci-ok` red on a head whose code was green. The
chosen mechanism here is a `concurrency` group keyed on the pull-request
number (path B of #314) plus a `push` trigger restricted to `main` and tags.

#538 separated the two event classes that used to share one trigger list.
`edited` stays: a body fixed after a red `security-review` must be repairable
at the same head, which is how `#532` was saved (run `48606150959` at
`ae510e5d`). `labeled` is gone: a verdict, risk, size or area flip changes no
byte of the head, and it started a full four-version matrix on that unchanged
head. `#531` accumulated three `ci` runs on one unchanged head; one never
started, because the concurrency group superseded it pending, and the other two
ran the full matrix. The cost is named in `docs/REVIEW.md`: a label
applied after the matrix ran does not re-run `security-review` by itself.

Every assertion is made on values parsed by :func:`tests.test_workflows.parse_workflow`,
never on a substring of the file: a test that greps for `concurrency` would pass
on a commented-out line. YAML shapes the parser does not understand raise
`unsupported YAML line: ...` from the parser itself instead of being skipped.

Boundary: this is a structural guard on one workflow file. It cannot tell
whether GitHub honours `concurrency` for a given event; it can only pin what
the file declares. The negative controls at the bottom prove the guard rejects
both shapes this card exists to keep apart: a labelled trigger (a matrix on
unchanged bytes) and a dropped `edited` (no same-head repair path).
"""

import copy
import unittest
from pathlib import Path

from tests.test_workflows import parse_workflow

CI = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"

# #538: `edited` is load-bearing (the same-head repair path) and `labeled` is
# the defect (a full matrix on bytes nobody changed). The guard checks both
# directions, because dropping the two together is the over-correction that
# removes the repair path while removing the waste.
PULL_REQUEST_TYPES = ["opened", "synchronize", "reopened", "edited"]
LABEL_EVENTS = ["labeled", "unlabeled"]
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

# The shape #538 removes: `labeled` in the trigger list, i.e. a full matrix on
# a head whose bytes nobody changed. #531 accumulated three `ci` runs on one
# unchanged head; the concurrency group superseded one while it was still
# pending, so only two ran the full matrix. Parsed by the same parser as the
# real file, so the negative control fails for the rule it names, not for a
# YAML error.
LABEL_TRIGGER_YAML = """name: ci

on:
  push:
    branches: [main]
    tags: ["*"]
  pull_request:
    types: [opened, synchronize, reopened, edited, labeled]

concurrency:
  group: ci-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: false
"""

# The over-correction #538 refuses: dropping `edited` together with `labeled`
# takes away the only cheap repair for a body-level gate failure at an
# unchanged head (#532, run 48606150959 at ae510e5d). The two event classes
# must stay apart, so this shape is a failure rather than a valid variant.
NO_EDIT_TRIGGER_YAML = """name: ci

on:
  push:
    branches: [main]
    tags: ["*"]
  pull_request:
    types: [opened, synchronize, reopened]

concurrency:
  group: ci-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: false
"""

# #314's shape, kept as a control: `push:` bare (unfiltered) and no
# `concurrency` at all, so every event queued another full run on one head.
UNFILTERED_PUSH_YAML = """name: ci

on:
  push:
  pull_request:
    types: [opened, synchronize, reopened, edited]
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
    assert isinstance(types, list), "on.pull_request.types must be a list".format()
    for event in LABEL_EVENTS:
        assert event not in types, (
            "on.pull_request.types lists {!r}: a label flip cannot change a byte "
            "of the head, so it must not start a matrix on it (#531 "
            "accumulated three `ci` runs on one unchanged head; one never "
            "started, because the concurrency group superseded it pending, "
            "and the other two ran the full matrix). #538 removed it on "
            "purpose.".format(event)
        )
    assert "edited" in types, (
        "on.pull_request.types is {!r} without `edited`: a body fixed after a "
        "red `security-review` must be repairable at the same head (#532, run "
        "48606150959 at ae510e5d). Dropping it together with `labeled` is the "
        "fix #538 refuses.".format(types)
    )
    assert types == PULL_REQUEST_TYPES, (
        "on.pull_request.types is {!r}, expected {!r}".format(
            types, PULL_REQUEST_TYPES
        )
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

    def test_a_label_flip_starts_no_ci_run(self):
        """B1 (#538): a label-only event is not a `ci` trigger at all.

        `labeled` used to be one (#531: three `ci` runs, two matrices — the
        concurrency group superseded the third while it was still pending).
        The check is on the parsed list, so `unlabeled` counts too: removing
        `review:approved` alone fired nothing before, and that asymmetry is not
        worth keeping.
        """
        types = _on(self.workflow)["pull_request"]["types"]
        for event in LABEL_EVENTS:
            self.assertNotIn(event, types)

    def test_a_body_edit_still_reruns_security_review(self):
        """B2 (#538): a body fix at an unchanged head must still repair the gate.

        `edited` is the event, and the jobs that consume the body are
        `security-review` plus the `ci-ok` aggregate. A trigger list without
        `edited` leaves a red checklist unrepairable without a new commit,
        which is the over-correction this test exists to refuse.
        """
        types = _on(self.workflow)["pull_request"]["types"]
        self.assertIn("edited", types)
        self.assertIn("security-review", self.workflow["jobs"])
        self.assertIn("ci-ok", self.workflow["jobs"])

    def test_a_queued_duplicate_is_superseded_not_cancelled(self):
        """B3 (#538): the per-PR group supersedes a pending duplicate, and only it.

        Keeping the pull-request key is the point: a same-PR duplicate joins the
        live group, so GitHub cancels the older *pending* run and never the
        in-flight one (`cancel-in-progress: false`). Keying the group per head
        sha instead would put two pushes in two groups and run the stale head's
        matrix to completion; `cancel-in-progress: true` would poison `ci-ok`.
        """
        concurrency = self.workflow["concurrency"]
        assert_group_operands(concurrency["group"])
        self.assertEqual(concurrency["cancel-in-progress"], "false")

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
        old = parse_workflow(UNFILTERED_PUSH_YAML)
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(old)
        self.assertIn("on.push", str(caught.exception))

    def test_guard_detects_a_label_triggered_matrix(self):
        """#538: the removed shape must be refused by name, not by a repr."""
        labelled = parse_workflow(LABEL_TRIGGER_YAML)
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(labelled)
        self.assertIn("labeled", str(caught.exception))
        self.assertIn("matrix on it", str(caught.exception))

    def test_guard_refuses_a_dropped_body_edit(self):
        """#538: `edited` may not be dropped with `labeled`; the classes split."""
        no_edit = parse_workflow(NO_EDIT_TRIGGER_YAML)
        with self.assertRaises(AssertionError) as caught:
            assert_trigger_policy(no_edit)
        self.assertIn("edited", str(caught.exception))
        self.assertIn("48606150959", str(caught.exception))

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

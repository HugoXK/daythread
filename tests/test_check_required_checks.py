"""#540: the required-context doc and docs/REVIEW.md must match the snapshot."""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "check_required_checks", ROOT / "scripts" / "check_required_checks.py"
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

SNAPSHOT = {
    "captured_at": "2026-01-01",
    "captured_main": "0" * 40,
    "captured_in": "https://github.com/HugoXK/daythread/issues/1#issuecomment-1",
    "commands": ["gh api a", "gh api b"],
    "protection": {"contexts": ["ci-ok", "review-gate-runner"], "strict": False, "enforce_admins": True, "required_conversation_resolution": True},
    "pull_request_reviews": {"required_approving_review_count": 1, "dismiss_stale_reviews": False, "require_code_owner_reviews": False},
    "ruleset": {"id": 1, "enforcement": "active", "required_status_checks": ["chief-merge-authorization"], "strict_required_status_checks_policy": False},
}

# Only `ci-ok` and `review-gate-runner` have a producing job; the
# `chief-merge-authorization` row must say `manual`: the fence is minted by hand.
WORKFLOWS = {
    "ci.yml": "name: ci\njobs:\n  ci-ok:\n    name: ci-ok\n    runs-on: ubuntu-22.04\n",
    "review-gate.yml": "name: rg\njobs:\n  review-gate-runner:\n    name: review-gate-runner\n",
}

DOC = (
    "# Required checks\n\n| Context | Kind | Producer | What it proves |\n|---|---|---|---|\n"
    "| `ci-ok` | job | `ci.yml` | green |\n"
    "| `review-gate-runner` | job | `review-gate.yml` | pass |\n"
    "| `chief-merge-authorization` | manual | ruleset | chief |\n\n"
    "## Settings\n\n```text\nenforce_admins: true\nstrict: false\n"
    "required_approving_review_count: 1\ndismiss_stale_reviews: false\n"
    "require_code_owner_reviews: false\nrequired_conversation_resolution: true\n"
    "ruleset_enforcement: active\nruleset_strict_required_status_checks_policy: false\n```\n"
)
REVIEW = "Required contexts: `ci-ok`, `review-gate-runner`, `chief-merge-authorization`.\n"


def problems(doc=DOC, review=REVIEW, snapshot=SNAPSHOT, workflows=WORKFLOWS):
    return checker.diagnose(doc, review, snapshot, workflows)


class CheckRequiredChecksTest(unittest.TestCase):
    def test_fixture_passes(self):
        self.assertEqual(problems(), [])

    def test_live_files_pass(self):
        agent = ROOT / ".github" / "agent"
        snapshot = json.loads((agent / "required-checks.snapshot.json").read_text(encoding="utf-8"))
        workflows = {p.name: p.read_text(encoding="utf-8") for p in sorted((ROOT / ".github" / "workflows").glob("*.yml"))}
        doc = (agent / "required-checks.md").read_text(encoding="utf-8")
        review = (ROOT / "docs" / "REVIEW.md").read_text(encoding="utf-8")
        self.assertEqual(checker.diagnose(doc, review, snapshot, workflows), [])

    def test_doc_mutations_fail(self):
        cases = {
            "missing row": (
                DOC.replace("| `ci-ok` | job | `ci.yml` | green |\n", ""),
                "`ci-ok` is missing from the table",
            ),
            "extra row": (
                DOC.replace(
                    "| `chief-merge-authorization` |",
                    "| `review-gate` | job | `review-gate.yml` | green |\n| `chief-merge-authorization` |",
                ),
                "`review-gate` is not required",
            ),
            "manual as job": (
                DOC.replace("| `chief-merge-authorization` | manual |", "| `chief-merge-authorization` | job |"),
                "no workflow job",
            ),
            "job as manual": (DOC.replace("| `ci-ok` | job |", "| `ci-ok` | manual |"), "a workflow job"),
            "wrong setting": (DOC.replace("strict: false", "strict: true"), "`strict: true`"),
        }
        for name, (doc, expected) in cases.items():
            with self.subTest(name):
                found = problems(doc=doc)
                self.assertTrue(any(expected in problem for problem in found), (name, found))

    def test_protection_checks_anchor_the_kind(self):
        # `app_id` 15368 is the Actions app; anything else (or no app) is hand-minted.
        anchored = json.loads(json.dumps(SNAPSHOT))
        anchored["protection"]["checks"] = [
            {"context": "ci-ok", "app_id": 15368},
            {"context": "review-gate-runner", "app_id": 15368},
            {"context": "chief-merge-authorization", "app_id": 999},
        ]
        self.assertEqual(problems(snapshot=anchored), [])
        wrong = json.loads(json.dumps(anchored))
        wrong["protection"]["checks"][0]["app_id"] = 999
        found = problems(snapshot=wrong)
        self.assertTrue(any("`ci-ok`" in problem and "says kind 'job'" in problem for problem in found), found)

    def test_review_doc_drift_fails(self):
        found = problems(review="Required contexts: `ci-ok`, `review-gate`.\n")
        self.assertTrue(any("docs/REVIEW.md lists" in problem for problem in found), found)

    def test_snapshot_mutations_fail(self):
        inactive = json.loads(json.dumps(SNAPSHOT))
        inactive["ruleset"]["enforcement"] = "disabled"
        no_metadata = json.loads(json.dumps(SNAPSHOT))
        for key in ("captured_at", "captured_main", "captured_in", "commands"):
            del no_metadata[key]
        cases = {
            "inactive ruleset": (inactive, "not 'active'"),
            "no capture metadata": (no_metadata, "captured_main"),
        }
        for name, (snapshot, expected) in cases.items():
            with self.subTest(name):
                found = problems(snapshot=snapshot)
                self.assertTrue(any(expected in problem for problem in found), (name, found))

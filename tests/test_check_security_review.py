import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "check_security_review", os.path.join(ROOT, "scripts", "check_security_review.py")
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

FULL = """## What changed

x

## Security review checklist

- [x] Boundary: B3
- [x] Taint: connector text keeps taint
- [x] Policy and approval: none
- [x] Secrets: none
- [x] File and path handling: O_EXCL used
- [x] Failure mode: fails closed
- [x] Logging and audit: audit event added
- [x] Tests: red at abc, green at def
- [x] Supply chain: no dependency
- [x] Residual risk: none
"""


class ChecklistTest(unittest.TestCase):
    def test_required_by_label_or_path(self):
        self.assertTrue(checker.requires_checklist(["docs/x.md"], ["risk:T3"]))
        self.assertTrue(checker.requires_checklist([".github/workflows/ci.yml"], []))
        self.assertTrue(checker.requires_checklist(["daythread/sandbox.py"], []))
        self.assertFalse(checker.requires_checklist(["docs/REVIEW.md"], ["risk:T1"]))

    def test_grandfathered_pr_is_exempt(self):
        self.assertEqual(
            checker.check("", ["daythread/crypto.py"], ["risk:T3"],
                          "2026-12-01T00:00:00Z"), [])

    def test_post_cutoff_pr_is_required(self):
        problems = checker.check("", ["daythread/crypto.py"], ["risk:T3"],
                                 "2026-12-02T03:00:00Z")
        self.assertEqual(len(problems), 1)

    def test_not_required_passes_empty_body(self):
        self.assertEqual(checker.check("", ["docs/REVIEW.md"], []), [])

    def test_full_section_passes(self):
        self.assertEqual(checker.check(FULL, ["daythread/policy.py"], []), [])

    def test_missing_section_is_named(self):
        problems = checker.check("## What changed\n\nx\n", ["daythread/policy.py"], [])
        self.assertEqual(len(problems), 1)
        self.assertIn(checker.SECTION, problems[0])

    def test_partial_section_lists_missing_item(self):
        partial = FULL.replace("- [x] Secrets: none\n", "")
        problems = checker.check(partial, ["daythread/policy.py"], [])
        self.assertEqual(len(problems), 1)
        self.assertIn("Secrets", problems[0])


    def test_waiver_needs_owner_and_expiry(self):
        body = FULL.replace(
            "- [x] Residual risk: none", "- [x] Residual risk: Waiver: owner=Security"
        )
        problems = checker.check(body, [], ["risk:T3"])
        self.assertEqual(len(problems), 1)
        self.assertIn("waiver", problems[0])

    def test_valid_waiver_passes(self):
        body = FULL.replace(
            "- [x] Residual risk: none",
            "- [x] Residual risk: Waiver: owner=Security expiry=2027-03-01",
        )
        self.assertEqual(checker.check(body, [], ["risk:T3"]), [])

    def test_main_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            body = os.path.join(tmp, "body.md")
            files = os.path.join(tmp, "files.txt")
            with open(body, "w", encoding="utf-8") as handle:
                handle.write("## What changed\n")
            with open(files, "w", encoding="utf-8") as handle:
                handle.write("daythread/policy.py\n")
            self.assertEqual(checker.main(["--body-file", body, "--files-file", files]), 1)
            with open(body, "w", encoding="utf-8") as handle:
                handle.write(FULL)
            self.assertEqual(checker.main(["--body-file", body, "--files-file", files]), 0)


if __name__ == "__main__":
    unittest.main()

import importlib.util
import os
import re
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "check_security_review", os.path.join(ROOT, "scripts", "check_security_review.py")
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

TEMPLATE = os.path.join(ROOT, ".github", "pull_request_template.md")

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


def fill_template(text):
    for item in checker.ITEMS:
        answer = "none" if item == "Residual risk" else "ok"
        text = re.sub(
            r"^- \[ \] " + re.escape(item) + r":.*$",
            "- [x] {}: {}".format(item, answer),
            text,
            flags=re.M,
        )
    return text


class ChecklistTest(unittest.TestCase):
    def test_required_by_label_or_path(self):
        self.assertTrue(checker.requires_checklist(["docs/x.md"], ["risk:T3"]))
        self.assertTrue(checker.requires_checklist([".github/workflows/ci.yml"], []))
        self.assertTrue(checker.requires_checklist(["daythread/sandbox.py"], []))
        self.assertFalse(checker.requires_checklist(["docs/REVIEW.md"], ["risk:T1"]))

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

    def test_unticked_box_fails(self):
        body = FULL.replace("- [x] Taint:", "- [ ] Taint:")
        problems = checker.check(body, ["daythread/policy.py"], [])
        self.assertEqual(len(problems), 1)
        self.assertIn("unchecked checklist items: Taint", problems[0])

    def test_placeholder_answer_fails(self):
        body = FULL.replace(
            "- [x] Tests: red at abc, green at def",
            "- [x] Tests: red at <base sha>, green at head; test id(s) …",
        )
        problems = checker.check(body, ["daythread/policy.py"], [])
        self.assertEqual(len(problems), 1)
        self.assertIn("placeholder answers", problems[0])

    def test_empty_answer_fails(self):
        body = FULL.replace("- [x] Secrets: none", "- [x] Secrets:")
        problems = checker.check(body, ["daythread/policy.py"], [])
        self.assertEqual(len(problems), 1)
        self.assertIn("placeholder answers", problems[0])

    def test_waiver_needs_owner_and_expiry(self):
        body = FULL.replace(
            "- [x] Residual risk: none", "- [x] Residual risk: Waiver: owner=Security"
        )
        problems = checker.check(body, [], ["risk:T3"])
        self.assertEqual(len(problems), 1)
        self.assertIn("waiver", problems[0])

    def test_fenced_heading_does_not_end_section(self):
        body = FULL.replace(
            "- [x] Boundary: B3",
            "- [x] Boundary: B3\n\n```text\n## Not a section heading\n```",
        )
        self.assertEqual(checker.check(body, ["daythread/policy.py"], []), [])

    def test_fenced_section_heading_is_not_the_section(self):
        body = "```\n## Security review checklist\n- [x] Boundary: B3\n```\n"
        problems = checker.check(body, ["daythread/policy.py"], [])
        self.assertEqual(len(problems), 1)
        self.assertIn("missing section", problems[0])

    def test_every_waiver_line_needs_owner_and_expiry(self):
        body = FULL.replace(
            "- [x] Residual risk: none",
            "- [x] Residual risk: Waiver: owner=Security expiry=2027-03-01\n"
            "  also Waiver: alice",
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

    def test_template_does_not_claim_a_waiver(self):
        with open(TEMPLATE, encoding="utf-8") as handle:
            template = handle.read()
        self.assertNotIn("Waiver:", template)
        problems = checker.check(template, ["daythread/policy.py"], [])
        self.assertTrue(problems)
        self.assertFalse(any("waiver" in problem for problem in problems))

    def test_filled_template_passes(self):
        with open(TEMPLATE, encoding="utf-8") as handle:
            template = fill_template(handle.read())
        self.assertEqual(checker.check(template, ["daythread/policy.py"], []), [])

    def test_unfilled_template_fails_on_checkboxes(self):
        with open(TEMPLATE, encoding="utf-8") as handle:
            template = handle.read()
        body = template.replace("…", "x").replace("<base sha>", "abc").replace("B__", "B3")
        problems = checker.check(body, ["daythread/policy.py"], [])
        self.assertEqual(len(problems), 1)
        self.assertIn("unchecked checklist items: Boundary", problems[0])

    def test_template_and_docs_list_every_critical_path(self):
        with open(os.path.join(ROOT, "docs", "REVIEW.md"), encoding="utf-8") as handle:
            docs = handle.read()
        with open(TEMPLATE, encoding="utf-8") as handle:
            template = handle.read()
        for path in checker.CRITICAL:
            token = path[len("daythread/"):] if path.startswith("daythread/") else path
            self.assertIn(token, docs, path)
            self.assertIn(token, template, path)
        self.assertNotIn("`api`", docs)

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

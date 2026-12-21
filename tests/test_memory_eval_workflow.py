"""Structural guards for `.github/workflows/memory-eval.yml` (#110 slice 2)."""

import re
import unittest
from pathlib import Path

from scripts.check_workflows import scan_text
from tests.test_workflows import parse_workflow

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "memory-eval.yml"
CHECKOUT = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
SETUP = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
UPLOAD = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
PR_TYPES = ["opened", "synchronize", "reopened", "ready_for_review"]
CRON = "17 4 * * *"
GROUP = "memory-eval-${{ github.event.pull_request.number || github.run_id }}"
PR_FAMILIES = "extraction,retrieval,conflicts,deletion"
NIGHTLY_FAMILIES = "extraction,retrieval,conflicts,deletion,temporal"
MODE = "${{ github.event_name == 'pull_request' && 'ci' || 'nightly' }}"
FAMILIES = "${{ github.event_name == 'pull_request' && '%s' || '%s' }}" % (PR_FAMILIES, NIGHTLY_FAMILIES)
REPORT = "$RUNNER_TEMP/memory-eval-${MODE}.json"
CMD = ("PYTHONPATH=. python3 scripts/evaluate_memory.py --json --labels bench/labels/memory "
       '--family "$FAMILIES" --seed 0 > "{}"'.format(REPORT))
UPLOAD_PATH = "${{ runner.temp }}/memory-eval-*.json"


def evaluate(expr, event):
    """Evaluate the pinned `event_name == 'x' && 'a' || 'b'` expression."""
    match = re.fullmatch(
        r"\$\{\{\s*github\.event_name == '([^']+)' && '([^']*)' \|\| '([^']*)'\s*\}\}",
        expr.strip(),
    )
    if not match:
        raise AssertionError("unsupported expression: {!r}".format(expr))
    return match.group(2) if event == match.group(1) else match.group(3)


def _ref(step):
    uses = step.get("uses")
    return str(uses).split("#", 1)[0].strip() if uses is not None else None


def _check(bad, ok, message):
    if not ok:
        bad.append(message)


def problems(workflow):
    """Return every structural problem in the parsed memory-eval workflow."""
    bad = []
    on = workflow.get("on")
    if not isinstance(on, dict):
        return ["on: must be a mapping"]
    pull = on.get("pull_request")
    types = pull.get("types") if isinstance(pull, dict) else None
    if types != PR_TYPES:
        bad.append("on.pull_request.types lists 'edited' (must not rerun)" if isinstance(types, list) and "edited" in types else "on.pull_request.types must be {!r}".format(PR_TYPES))
    schedule = on.get("schedule")
    crons = [e.get("cron") for e in schedule if isinstance(e, dict)] if isinstance(schedule, list) else []
    _check(bad, crons == [CRON], "on.schedule must be the daily UTC cron {!r}".format(CRON))
    _check(bad, "workflow_dispatch" in on, "on.workflow_dispatch is missing")
    conc = workflow.get("concurrency") or {}
    _check(bad, isinstance(conc, dict) and conc.get("group") == GROUP and conc.get("cancel-in-progress") in (True, "true"), "concurrency must use group {} with cancel-in-progress: true".format(GROUP))
    perms = workflow.get("permissions")
    _check(bad, isinstance(perms, dict) and perms.get("contents") == "read", "workflow-level permissions must declare contents: read")
    _check(bad, not (isinstance(perms, dict) and any(str(v) == "write" for v in perms.values())), "workflow-level permissions grants write")
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or list(jobs) != ["memory-eval"]:
        return bad + ["jobs must be exactly ['memory-eval']"]
    job = jobs["memory-eval"]
    if not isinstance(job, dict):
        return bad + ["jobs.memory-eval is missing"]
    _check(bad, job.get("runs-on") == "ubuntu-22.04", "jobs.memory-eval.runs-on must be ubuntu-22.04")
    _check(bad, str(job.get("timeout-minutes")) == "10", "jobs.memory-eval.timeout-minutes must be 10")
    _check(bad, str(job.get("continue-on-error")) not in ("True", "true"), "job masks the exit code with continue-on-error")
    _check(bad, not (isinstance(job.get("permissions"), dict) and any(str(v) == "write" for v in job["permissions"].values())), "jobs.memory-eval.permissions grants write")
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    _check(bad, all(isinstance(s, dict) for s in steps), "every job step must be a mapping")
    steps = [s for s in steps if isinstance(s, dict)]
    refs = [r for s in steps for r in [_ref(s)] if r is not None]
    for ref in refs:
        _check(bad, re.match(r"^[^@]+@[0-9a-f]{40}$", ref) is not None, "action is not pinned to a 40-hex SHA: {!r}".format(ref))
    for want in (CHECKOUT, SETUP, UPLOAD):
        _check(bad, want in refs, "missing pinned action {}".format(want))
    _check(bad, all(ref in (CHECKOUT, SETUP, UPLOAD) for ref in refs), "unexpected or unpinned action in {!r}".format(refs))
    runs = [s for s in steps if "evaluate_memory.py" in str(s.get("run", ""))]
    if len(runs) != 1:
        return bad + ["expected one evaluation run step, got {}".format(len(runs))]
    step = runs[0]
    _check(bad, step.get("continue-on-error") in (None, False, "false"), "run step masks the exit code with continue-on-error")
    run_text = str(step.get("run", "")).strip()
    _check(bad, re.search(r"\|\|\s*(?:true|:)\b", run_text) is None, "run step masks the exit code with '|| true'")
    _check(bad, re.search(r";\s*exit\s+0\b", run_text) is None, "run step masks the exit code with 'exit 0'")
    redirects = re.findall(r">>?\s*(\"[^\"]+\"|'[^']+'|\S+)", run_text)
    if len(redirects) != 1:
        bad.append("run step is missing the report redirect to $RUNNER_TEMP")
    else:
        target = redirects[0].strip("\"'")
        _check(bad, "bench/" not in target, "report redirect writes under bench/")
        _check(bad, target == REPORT, "report redirect must be {}".format(REPORT))
    env = step.get("env") if isinstance(step.get("env"), dict) else {}
    for key, want in (
        ("MODE", (("pull_request", "ci"), ("schedule", "nightly"), ("workflow_dispatch", "nightly"))),
        ("FAMILIES", (("pull_request", PR_FAMILIES), ("schedule", NIGHTLY_FAMILIES), ("workflow_dispatch", NIGHTLY_FAMILIES))),
    ):
        expr = env.get(key)
        if not isinstance(expr, str) or "github.event_name" not in expr:
            bad.append("run step {} must be computed from github.event_name".format(key))
            continue
        for event, value in want:
            try:
                actual = evaluate(expr, event)
            except AssertionError as exc:
                bad.append("run step {} cannot be evaluated: {}".format(key, exc))
                break
            if actual != value:
                if key == "FAMILIES" and event == "pull_request" and "temporal" in actual:
                    bad.append("pull_request families must not contain temporal")
                elif key == "FAMILIES" and event == "pull_request" and "deletion" not in actual:
                    bad.append("pull_request families must keep deletion")
                elif key == "FAMILIES" and event == "schedule" and "temporal" not in actual:
                    bad.append("nightly families must include temporal")
                else:
                    bad.append("run step {} mapping for {!r} is {!r}, expected {!r}".format(key, event, actual, value))
    _check(bad, run_text == CMD, "run step command does not match the pinned command")
    uploads = [s for s in steps if _ref(s) == UPLOAD]
    if len(uploads) != 1:
        bad.append("expected one pinned upload-artifact step")
    else:
        upload = uploads[0]
        _check(bad, upload.get("if") == "always()", "upload step must run with if: always()")
        opts = upload.get("with") if isinstance(upload.get("with"), dict) else {}
        path = str(opts.get("path", ""))
        _check(bad, "bench/" not in path, "upload step path points under bench/")
        _check(bad, opts.get("name") == "memory-eval-report" and path == UPLOAD_PATH, "upload step artifact name/path mismatch")
        _check(bad, opts.get("if-no-files-found") == "error" and str(opts.get("retention-days")) == "14", "upload step must use if-no-files-found: error and retention-days: 14")
    setup = [s for s in steps if _ref(s) == SETUP]
    _check(bad, len(setup) == 1 and str((setup[0].get("with") or {}).get("python-version")) == "3.12", "setup-python step must pin python-version 3.12")
    return bad


class MemoryEvalWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.workflow = parse_workflow(cls.text)

    def test_real_workflow_has_no_problems(self):
        self.assertEqual(problems(self.workflow), [])
        self.assertEqual(scan_text(self.text, "memory-eval.yml"), [])

    def test_triggers_and_mode_mapping(self):
        wf = self.workflow
        self.assertEqual(wf["on"]["pull_request"]["types"], PR_TYPES)
        self.assertNotIn("edited", wf["on"]["pull_request"]["types"])
        self.assertEqual(wf["on"]["schedule"], [{"cron": CRON}])
        self.assertIn("workflow_dispatch", wf["on"])
        self.assertEqual(wf["concurrency"], {"group": GROUP, "cancel-in-progress": "true"})
        self.assertEqual(wf["permissions"], {"contents": "read"})
        job = wf["jobs"]["memory-eval"]
        self.assertEqual((job["runs-on"], str(job["timeout-minutes"])), ("ubuntu-22.04", "10"))
        steps = job["steps"]
        self.assertEqual([r for s in steps for r in [_ref(s)] if r], [CHECKOUT, SETUP, UPLOAD])
        run = next(s for s in steps if "evaluate_memory.py" in str(s.get("run", "")))
        self.assertEqual((run["env"]["MODE"], run["env"]["FAMILIES"]), (MODE, FAMILIES))
        self.assertEqual(run["run"].strip(), CMD)
        for event, mode, families in (
            ("pull_request", "ci", PR_FAMILIES),
            ("schedule", "nightly", NIGHTLY_FAMILIES),
            ("workflow_dispatch", "nightly", NIGHTLY_FAMILIES),
        ):
            self.assertEqual((evaluate(MODE, event), evaluate(FAMILIES, event)), (mode, families))
        upload = next(s for s in steps if _ref(s) == UPLOAD)
        self.assertEqual(upload["if"], "always()")
        self.assertEqual(upload["with"], {"name": "memory-eval-report", "path": UPLOAD_PATH,
                                          "if-no-files-found": "error", "retention-days": "14"})

    def test_negative_fixtures_are_rejected(self):
        cases = [
            ("redirect removed", self.text.replace(CMD, CMD.split(">")[0].strip()), "report redirect"),
            ("bench redirect", self.text.replace(REPORT, "bench/memory-eval-${MODE}.json"), "bench/"),
            ("bench upload", self.text.replace(UPLOAD_PATH, "bench/memory-eval-*.json"), "bench/"),
            ("or-true", self.text.replace(CMD, CMD + " || true"), "masks the exit code"),
            ("exit-zero", self.text.replace(CMD, CMD + "; exit 0"), "masks the exit code"),
            ("always", self.text.replace("if: always()", "if: success()"), "if: always()"),
            ("write", self.text.replace("  contents: read\n", "  contents: write\n", 1), "write"),
            ("pr missing deletion", self.text.replace(PR_FAMILIES, "extraction,retrieval,conflicts"), "deletion"),
            ("pr includes temporal", self.text.replace("'%s' ||" % PR_FAMILIES, "'%s' ||" % NIGHTLY_FAMILIES), "temporal"),
            ("nightly missing temporal", self.text.replace("|| '%s' }}" % NIGHTLY_FAMILIES, "|| '%s' }}" % PR_FAMILIES), "temporal"),
            ("edited", self.text.replace("ready_for_review]", "ready_for_review, edited]"), "edited"),
            ("mutable pin", self.text.replace(CHECKOUT, "actions/checkout@v4"), "40-hex SHA"),
            ("missing pin", self.text.replace(CHECKOUT, "actions/checkout"), "40-hex SHA"),
        ]
        for label, text, needle in cases:
            with self.subTest(label):
                found = problems(parse_workflow(text))
                self.assertTrue(any(needle in item for item in found), (needle, found))

    def test_scan_text_rejects_unpinned_actions(self):
        for bad in ("actions/checkout@v4", "actions/checkout"):
            with self.subTest(bad):
                found = scan_text(self.text.replace(CHECKOUT, bad), "memory-eval.yml")
                self.assertTrue(any("not a 40-hex SHA" in item for item in found), found)


if __name__ == "__main__":
    unittest.main()

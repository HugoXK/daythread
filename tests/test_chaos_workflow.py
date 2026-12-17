"""Structural guards for `.github/workflows/chaos.yml` (#112, slice 1).

Assertions use the parsed workflow from :func:`tests.test_workflows.parse_workflow`,
never file substrings. Negative fixtures prove the guards reject a stripped
verify step, a `bench/` report path, a masked run exit, an upload without
`if: always()`, and `contents: write`. The PR's own `chaos` check-run and the
local nightly run are the execution evidence; this file pins the wiring.
"""

import re
import unittest
from pathlib import Path

from tests.test_workflows import parse_workflow

ROOT = Path(__file__).resolve().parent.parent
CHAOS = ROOT / ".github" / "workflows" / "chaos.yml"

CHECKOUT = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
SETUP_PYTHON = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
UPLOAD = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
PR_TYPES = ["opened", "synchronize", "reopened", "ready_for_review"]
GROUP = "chaos-${{ github.event.pull_request.number || github.run_id }}"
MODE = "${{ github.event_name == 'pull_request' && 'pr-subset' || 'nightly' }}"
REPORT = "$RUNNER_TEMP/recovery-report-${MODE}.json"
RUN = 'python3 -m tests.chaos.harness --suite "$MODE" --report "{}"'.format(REPORT)
VERIFY = 'python3 -m tests.chaos.harness --verify-report "{}"'.format(REPORT)


def load():
    return parse_workflow(CHAOS.read_text(encoding="utf-8"))


def _uses_ref(step):
    value = step.get("uses")
    return value.split("#", 1)[0].strip() if isinstance(value, str) else None


def evaluate_mode(expression, event_name):
    """Evaluate the supported boolean/string expression over github.event_name."""
    body = expression.strip()
    if not (body.startswith("${{") and body.endswith("}}")):
        raise AssertionError("MODE is not a GitHub expression: {!r}".format(expression))

    def value(token):
        token = token.strip()
        if token == "github.event_name":
            return event_name
        if len(token) > 1 and token[0] == token[-1] and token[0] in "\"'":
            return token[1:-1]
        raise AssertionError("unsupported token in MODE: {!r}".format(token))

    def evaluate(part):
        parts = [p.strip() for p in part.split("||")]
        if len(parts) > 1:
            result = None
            for p in parts:
                result = evaluate(p)
                if result:
                    return result
            return result
        parts = [p.strip() for p in part.split("&&")]
        if len(parts) > 1:
            result = None
            for p in parts:
                result = evaluate(p)
                if not result:
                    return result
            return result
        if "==" in part:
            left, right = part.split("==", 1)
            return value(left) == value(right)
        if "!=" in part:
            left, right = part.split("!=", 1)
            return value(left) != value(right)
        return value(part)

    return evaluate(body[3:-2])


def _args(run_text, flag):
    return re.findall(
        r"{}\s+(\"[^\"]+\"|'[^']+'|\S+)".format(re.escape(flag)), run_text
    )


def problems(workflow):
    """Return every structural problem in the parsed chaos workflow."""
    bad = []
    on = workflow.get("on")
    if not isinstance(on, dict):
        return ["on: must be a mapping"]
    pull = on.get("pull_request")
    if not isinstance(pull, dict) or not isinstance(pull.get("types"), list):
        bad.append("on.pull_request must be a mapping with a types list")
    else:
        types = pull["types"]
        for event in PR_TYPES:
            if event not in types:
                bad.append("on.pull_request.types missing {!r}".format(event))
        if "edited" in types:
            bad.append("on.pull_request.types lists 'edited' (must not rerun)")
    schedule = on.get("schedule")
    crons = [
        e.get("cron") for e in schedule if isinstance(e, dict)
    ] if isinstance(schedule, list) and schedule else []
    if not crons:
        bad.append("on.schedule must be a non-empty list")
    for cron in crons:
        fields = cron.split() if isinstance(cron, str) else []
        if len(fields) != 5 or fields[2:] != ["*", "*", "*"]:
            bad.append("on.schedule cron {!r} must be daily UTC".format(cron))
    if "workflow_dispatch" not in on:
        bad.append("on.workflow_dispatch is missing")

    conc = workflow.get("concurrency")
    if not isinstance(conc, dict):
        bad.append("concurrency: must be a mapping")
    else:
        if conc.get("group") != GROUP:
            bad.append("concurrency.group is {!r}".format(conc.get("group")))
        if conc.get("cancel-in-progress") not in (True, "true"):
            bad.append("concurrency.cancel-in-progress must be true")

    perms = workflow.get("permissions")
    if not isinstance(perms, dict) or perms.get("contents") != "read":
        bad.append("workflow-level permissions must declare contents: read")
    if isinstance(perms, dict) and any(str(v) == "write" for v in perms.values()):
        bad.append("workflow-level permissions grants write")

    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or list(jobs) != ["chaos"]:
        bad.append("jobs must be exactly ['chaos']")
        return bad
    job = jobs["chaos"]
    if not isinstance(job, dict):
        return bad + ["jobs.chaos is missing"]
    if job.get("runs-on") != "ubuntu-22.04":
        bad.append("jobs.chaos.runs-on must be ubuntu-22.04")
    if str(job.get("timeout-minutes")) != "25":
        bad.append("jobs.chaos.timeout-minutes must be 25")
    if isinstance(job.get("permissions"), dict) and any(
        str(v) == "write" for v in job["permissions"].values()
    ):
        bad.append("jobs.chaos.permissions grants write")
    if str(job.get("continue-on-error")) in ("True", "true"):
        bad.append("jobs.chaos masks the exit code with continue-on-error")

    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    suite_steps = [
        s for s in steps if isinstance(s, dict) and "--suite" in str(s.get("run", ""))
    ]
    if len(suite_steps) != 1:
        bad.append("jobs.chaos must have one suite run step, got {}".format(len(suite_steps)))
        return bad
    step = suite_steps[0]
    run_text = str(step.get("run", ""))
    if step.get("continue-on-error") not in (None, False, "false"):
        bad.append("run step masks the exit code with continue-on-error")
    if re.search(r"\|\|\s*(?:true|:)\b", run_text):
        bad.append("run step masks the exit code with '|| true'")
    if re.search(r";\s*exit\s+0\b", run_text):
        bad.append("run step masks the exit code with 'exit 0'")

    env = step.get("env") if isinstance(step.get("env"), dict) else {}
    if str(env.get("DAYTHREAD_CHAOS", "")).lower() not in ("1", "true", "yes"):
        bad.append("run step DAYTHREAD_CHAOS must be truthy")
    mode = env.get("MODE")
    if not isinstance(mode, str) or "github.event_name" not in mode:
        bad.append("run step MODE must be computed from github.event_name")
    else:
        for event, expected in (
            ("pull_request", "pr-subset"),
            ("schedule", "nightly"),
            ("workflow_dispatch", "nightly"),
        ):
            try:
                actual = evaluate_mode(mode, event)
            except AssertionError as exc:
                bad.append("run step MODE cannot be evaluated: {}".format(exc))
                break
            if actual != expected:
                bad.append("run step MODE for {!r} is {!r}".format(event, actual))
    if not re.search(r'--suite\s+"?\$\{?MODE\}?"?', run_text):
        bad.append("run step does not invoke --suite with the MODE value")
    reports = _args(run_text, "--report")
    verify = _args(run_text, "--verify-report")
    if len(reports) != 1:
        bad.append("run step must pass --report exactly once")
    if len(verify) != 1:
        bad.append("run step does not --verify-report the written report")
    if reports:
        if "bench/" in reports[0] or "bench/" in run_text:
            bad.append("run step writes the recovery report under bench/")
        if "RUNNER_TEMP" not in reports[0] and "runner.temp" not in reports[0]:
            bad.append("run step --report is not under the runner temp dir")
        if verify and verify[0] != reports[0]:
            bad.append("run step --verify-report does not match --report")

    uploads = [s for s in steps if isinstance(s, dict) and _uses_ref(s) == UPLOAD]
    if len(uploads) != 1:
        bad.append("jobs.chaos must have one pinned upload-artifact step")
    else:
        up = uploads[0]
        if up.get("if") != "always()":
            bad.append("upload step must run with if: always()")
        opts = up.get("with") if isinstance(up.get("with"), dict) else {}
        if opts.get("name") != "chaos-recovery-report":
            bad.append("upload step artifact name must be chaos-recovery-report")
        path = str(opts.get("path", ""))
        if "bench/" in path:
            bad.append("upload step path points under bench/")
        if "runner.temp" not in path and "RUNNER_TEMP" not in path:
            bad.append("upload step path is not under the runner temp dir")
        if "recovery-report-*.json" not in path:
            bad.append("upload step path does not match recovery-report-*.json")
        if opts.get("if-no-files-found") != "error":
            bad.append("upload step if-no-files-found must be error")
        if str(opts.get("retention-days")) != "14":
            bad.append("upload step retention-days must be 14")

    refs = [(s, _uses_ref(s)) for s in steps if isinstance(s, dict) and _uses_ref(s)]
    if not any(ref == CHECKOUT for _, ref in refs):
        bad.append("pinned checkout step is missing")
    setup = [(s, ref) for s, ref in refs if ref and ref.startswith("actions/setup-python@")]
    if not setup:
        bad.append("pinned setup-python step is missing")
    for s, ref in setup:
        if ref != SETUP_PYTHON:
            bad.append("setup-python must be pinned to {}".format(SETUP_PYTHON))
        if str((s.get("with") or {}).get("python-version")) != "3.12":
            bad.append("setup-python python-version must be 3.12")
    for _, ref in refs:
        if ref and ref.startswith("actions/checkout@") and ref != CHECKOUT:
            bad.append("checkout must be pinned to {}".format(CHECKOUT))
        if ref and ref.startswith("actions/upload-artifact@") and ref != UPLOAD:
            bad.append("upload-artifact must be pinned to {}".format(UPLOAD))
    return bad


def _fixture(text):
    return parse_workflow(text)


class ChaosWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = CHAOS.read_text(encoding="utf-8")
        cls.workflow = parse_workflow(cls.text)

    def test_real_workflow_has_no_problems(self):
        self.assertEqual(problems(self.workflow), [])

    def test_triggers_and_mode_mapping(self):
        on = self.workflow["on"]
        self.assertEqual(on["pull_request"]["types"], PR_TYPES)
        self.assertEqual(on["schedule"][0]["cron"], "23 3 * * *")
        self.assertIn("workflow_dispatch", on)
        self.assertEqual(evaluate_mode(MODE, "pull_request"), "pr-subset")
        self.assertEqual(evaluate_mode(MODE, "schedule"), "nightly")
        self.assertEqual(evaluate_mode(MODE, "workflow_dispatch"), "nightly")

    def test_run_step_runs_and_verifies_report(self):
        step = next(
            s for s in self.workflow["jobs"]["chaos"]["steps"]
            if s.get("name") == "Run chaos suite"
        )
        self.assertEqual(step["env"]["DAYTHREAD_CHAOS"], "1")
        self.assertEqual(step["env"]["MODE"], MODE)
        self.assertIn(RUN, step["run"])
        self.assertIn(VERIFY, step["run"])
        self.assertNotIn("continue-on-error", step)

    def test_permissions_are_read_only(self):
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", self.workflow["jobs"]["chaos"])

    def _rejects(self, text, needle):
        found = problems(_fixture(text))
        self.assertTrue(
            any(needle in item for item in found),
            "expected {!r} in {!r}".format(needle, found),
        )

    def test_stripped_verify_step_is_rejected(self):
        text = "".join(
            row for row in self.text.splitlines(True) if "--verify-report" not in row
        )
        self._rejects(text, "--verify-report")

    def test_bench_report_path_is_rejected(self):
        self._rejects(
            self.text.replace(REPORT, "bench/recovery-report-${MODE}.json"), "bench/"
        )

    def test_masked_run_exit_is_rejected(self):
        self._rejects(
            self.text.replace(
                "      - name: Run chaos suite\n",
                "      - name: Run chaos suite\n        continue-on-error: true\n",
            ),
            "masks the exit code",
        )
        line = next(row for row in self.text.splitlines() if "--suite" in row)
        self._rejects(self.text.replace(line, line + " || true"), "masks the exit code")

    def test_upload_without_always_is_rejected(self):
        self._rejects(self.text.replace("        if: always()\n", ""), "if: always()")

    def test_contents_write_is_rejected(self):
        self._rejects(
            self.text.replace("permissions:\n  contents: read\n", "permissions:\n  contents: write\n"),
            "write",
        )


if __name__ == "__main__":
    unittest.main()

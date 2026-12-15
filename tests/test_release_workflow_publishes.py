"""Guards for `.github/workflows/release.yml` (#307).

The workflow built, signed and uploaded the distribution and stopped: a tag run
ended green with no GitHub Release at all, so the weekly planner saw an
unreleased tag and refused to advance. These guards cover the publish path the
fix adds:

* **Structure.** The workflow is parsed (YAML subset, stdlib only, no PyYAML)
  and the jobs, their permissions and their step order are asserted on parsed
  values: validate -> lint/tests -> build -> verify -> upload in the read-only
  job, then download -> state check -> publish in the write job.
* **Behaviour.** The `run:` script of a step is extracted and executed with a
  `gh` shim (and `python`/`python3` shims) ahead on `PATH`, so the three-state
  refusal, the draft-then-undraft publish, the asset-count assertion, the empty
  `dist/` refusal, the dirty-`dist/` clear and the unsigned warning are driven
  as scripts, not read as text. Some assertions here do inspect text: a shim log
  line, a `::error::`/`::warning::` message, the argv a step handed to a tool.
  What is not claimed is that every assertion is structural.

Boundary: this is a lexical and shim-level guard. It cannot prove what GitHub
Actions executes against the real API; that is what a tag run is for. It does
pin the orderings, the refusals and the token split in one place, so a later
edit that drops one of them fails here instead of silently re-opening the
half-published state.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
TAG = "v0.25.0"
REPO = "HugoXK/daythread"
BUILD = "build"
PUBLISH = "publish"
VALIDATE = "Validate the release ref"
CHECK = "Check for an existing Release"
PUBLISH_STEP = "Publish the GitHub Release"
VERIFY = "Verify the distribution"
BUILD_STEP = "Build and sign"
# Verbatim from the accepted review ruling: the first line of an unsigned
# release's body, and it must be there before the release turns public.
UNSIGNED_MARKER = (
    "UNSIGNED \u2014 built without DAYTHREAD_SIGNING_KEY; cryptographic provenance "
    "(attestation) is not available for this release."
)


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
    """Rows of ``(indent, content, raw)``; comments and blanks get ``None``."""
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
    index = _skip_blanks(rows, 0)
    if index >= len(rows):
        return {}
    value, _ = _node(rows, index, rows[index][0])
    return value


def load_workflow():
    return parse(WORKFLOW.read_text(encoding="utf-8"))


def jobs():
    return load_workflow().get("jobs") or {}


def job_named(name):
    found = jobs()
    if name not in found:
        raise AssertionError("no job %r; jobs are %r" % (name, sorted(found)))
    return found[name] or {}


def steps_of(job_name):
    return job_named(job_name).get("steps") or []


def step_names(job_name):
    return [step.get("name") for step in steps_of(job_name) if isinstance(step, dict)]


def step_named(job_name, name):
    for step in steps_of(job_name):
        if isinstance(step, dict) and step.get("name") == name:
            return step
    raise AssertionError(
        "no step named %r in job %r; steps: %r"
        % (
            name,
            job_name,
            [s.get("name") or s.get("uses") for s in steps_of(job_name) if isinstance(s, dict)],
        )
    )


def step_using(job_name, action):
    for index, step in enumerate(steps_of(job_name)):
        if isinstance(step, dict) and str(step.get("uses", "")).startswith(action + "@"):
            return index, step
    raise AssertionError("no step using %r in job %r" % (action, job_name))


def run_of(step):
    return step.get("run") or ""


GH_SHIM = """#!/usr/bin/env bash
set -u
printf '%s\\n' "$*" >> "$GH_LOG"
if [ "${1:-}" = "release" ] && [ "${2:-}" = "view" ]; then
  case "${GH_STATE:-absent}" in
    absent) exit 1 ;;
    draft) printf '%s' '{"isDraft": true, "assets": []}' ;;
    published) printf '%s' '{"isDraft": false, "assets": [{"name": "SHA256SUMS"}]}' ;;
    incomplete) printf '%s' '{"isDraft": false, "assets": [{"name": "daythread-0.25.0.tar.gz"}]}' ;;
    *) exit 2 ;;
  esac
  exit 0
fi
if [ "${1:-}" = "release" ] && [ "${2:-}" = "create" ]; then
  # Real `gh` outside a clone prints this and exits 1 unless --repo or GH_REPO
  # names the repository, so the step must pass one of them explicitly.
  case " $* " in
    *" --repo "*) ;;
    *) [ -n "${GH_REPO:-}" ] || {
         echo "fatal: not a git repository (or any of the parent directories): .git" >&2
         exit 1
       } ;;
  esac
  exit 0
fi
case "$*" in
  *"--jq .body"*) printf '%s\\n' "Generated release notes." ;;
  *"/assets"*) printf '%s\\n' "${GH_ASSET_COUNT:-2}" ;;
  *"releases?per_page=100"*) printf '%s\\n' "${GH_RELEASES_TSV:-}" ;;
esac
exit 0
"""

PY_SHIM = """#!/usr/bin/env bash
set -u
printf '%s\\n' "$*" >> "$PY_LOG"
if [ "${PY_MODE:-record}" = "exec" ]; then
  exec "$REAL_PYTHON" "$@"
fi
if [ "${PY_EXIT:-0}" != "0" ]; then
  echo "FAIL simulated verifier problem" >&2
  exit "${PY_EXIT}"
fi
exit 0
"""

PYTHON_SHIM = """#!/usr/bin/env bash
set -u
printf '%s\\n' "$*" >> "$PYTHON_LOG"
if [ -d dist ]; then
  echo "dist-present" >> "$DIST_PROBE"
else
  echo "dist-absent" >> "$DIST_PROBE"
fi
exit "${PYTHON_EXIT:-0}"
"""


class Sandbox(object):
    """Temp dir with a `dist/`, shimmed tools on PATH and the env a step needs."""

    def __init__(
        self,
        dist_files=("SHA256SUMS", "daythread-0.25.0.tar.gz"),
        gh_state="absent",
        asset_count=None,
        py_mode="record",
        py_exit=0,
        python_exit=0,
        signed=True,
    ):
        self.dir = tempfile.mkdtemp(prefix="release-step-")
        bin_dir = os.path.join(self.dir, "bin")
        os.makedirs(bin_dir)
        self.dist = os.path.join(self.dir, "dist")
        os.makedirs(self.dist)
        for name in dist_files:
            with open(os.path.join(self.dist, name), "w", encoding="utf-8") as handle:
                handle.write("x")
        # The publish step resolves the draft id with the repo's own parser; with
        # `py_mode="exec"` the shim runs that file for real, so it has to be on disk in
        # the sandbox the same relative path a checkout would give it.
        script_dir = os.path.join(self.dir, ".github", "scripts")
        os.makedirs(script_dir)
        shutil.copyfile(
            os.path.join(ROOT, ".github", "scripts", "release_draft_id.py"),
            os.path.join(script_dir, "release_draft_id.py"),
        )
        self.gh_log = os.path.join(self.dir, "gh.log")
        self.py_log = os.path.join(self.dir, "py.log")
        self.python_log = os.path.join(self.dir, "python.log")
        self.dist_probe = os.path.join(self.dir, "dist.probe")
        self.output = os.path.join(self.dir, "github-output")
        for name in ("gh.log", "py.log", "python.log", "dist.probe", "github-output"):
            open(os.path.join(self.dir, name), "w").close()
        for name, text in (("gh", GH_SHIM), ("python3", PY_SHIM), ("python", PYTHON_SHIM)):
            path = os.path.join(bin_dir, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(path, 0o755)
        self.env = {
            "PATH": bin_dir + os.pathsep + os.environ.get("PATH", ""),
            "HOME": self.dir,
            "GH_LOG": self.gh_log,
            "PY_LOG": self.py_log,
            "PYTHON_LOG": self.python_log,
            "DIST_PROBE": self.dist_probe,
            "GITHUB_OUTPUT": self.output,
            "GITHUB_REF": "refs/tags/" + TAG,
            "GITHUB_REF_NAME": TAG,
            "GITHUB_REPOSITORY": REPO,
            "GH_STATE": gh_state,
            "GH_ASSET_COUNT": str(2 if asset_count is None else asset_count),
            # What `gh api --paginate … --jq '.[] | [.id, .tag_name, .draft] | @tsv'`
            # prints: one draft of the tag, which is the release this run just created.
            "GH_RELEASES_TSV": "77\t" + TAG + "\ttrue",
            "PY_MODE": py_mode,
            "PY_EXIT": str(py_exit),
            "PYTHON_EXIT": str(python_exit),
            "REAL_PYTHON": sys.executable,
            "DAYTHREAD_SIGNING_KEY": "",
            "SIGNED": "true" if signed else "false",
        }

    def run(self, step, **overrides):
        env = dict(self.env)
        env.update(overrides)
        return subprocess.run(
            ["bash", "-c", run_of(step)],
            cwd=self.dir,
            env=env,
            capture_output=True,
            text=True,
        )

    def calls(self, path=None):
        with open(path or self.gh_log, encoding="utf-8") as handle:
            return [line.rstrip("\n") for line in handle if line.strip()]

    def output_values(self):
        values = {}
        with open(self.output, encoding="utf-8") as handle:
            for line in handle:
                key, _, value = line.strip().partition("=")
                if key:
                    values[key] = value
        return values

    def probe(self):
        with open(self.dist_probe, encoding="utf-8") as handle:
            return [line.strip() for line in handle if line.strip()]


class ParserTest(unittest.TestCase):
    """The guard is only as good as the parser under it."""

    def test_the_workflow_parses_into_build_and_publish_jobs(self):
        self.assertEqual(sorted(jobs()), [BUILD, PUBLISH])

    def test_steps_are_mappings_with_a_name_uses_or_run(self):
        for job_name in (BUILD, PUBLISH):
            for step in steps_of(job_name):
                self.assertIsInstance(step, dict)
                self.assertTrue(
                    {"name", "uses", "run"} & set(step),
                    "step without name/uses/run in %s: %r" % (job_name, step),
                )

    def test_a_literal_block_keeps_its_lines(self):
        parsed = parse(
            "jobs:\n  j:\n    steps:\n      - name: x\n        run: |\n"
            "          echo one\n          echo two\n"
        )
        step = parsed["jobs"]["j"]["steps"][0]
        self.assertEqual(step["run"], "echo one\necho two")

    def test_a_heredoc_in_a_literal_block_loses_only_the_block_indent(self):
        parsed = parse(
            "jobs:\n  j:\n    steps:\n      - name: x\n        run: |\n"
            "          python3 - <<'PY'\n          print(1)\n          PY\n"
        )
        step = parsed["jobs"]["j"]["steps"][0]
        self.assertEqual(step["run"], "python3 - <<'PY'\nprint(1)\nPY")

    def test_a_flow_list_parses(self):
        parsed = parse("on:\n  push:\n    tags: [\"v*\"]\n")
        self.assertEqual(parsed["on"]["push"]["tags"], ["v*"])


class JobSplitTest(unittest.TestCase):
    """The token that can push must not be the token the tests run under."""

    def test_build_job_is_read_only(self):
        permissions = job_named(BUILD).get("permissions") or {}
        self.assertEqual(permissions.get("contents"), "read")

    def test_publish_job_may_write_releases(self):
        permissions = job_named(PUBLISH).get("permissions") or {}
        self.assertEqual(permissions.get("contents"), "write")

    def test_no_workflow_level_contents_write(self):
        permissions = load_workflow().get("permissions") or {}
        self.assertNotEqual(permissions.get("contents"), "write")

    def test_publish_needs_build(self):
        self.assertEqual(job_named(PUBLISH).get("needs"), BUILD)

    def test_build_checkout_does_not_persist_credentials(self):
        _, checkout = step_using(BUILD, "actions/checkout")
        with_ = checkout.get("with") or {}
        self.assertIs(with_.get("persist-credentials"), False)

    def test_tests_and_install_run_in_the_read_only_job(self):
        names = step_names(BUILD)
        for name in ("Install", "Lint", "Tests", BUILD_STEP, VERIFY):
            self.assertIn(name, names)

    def test_the_tests_do_not_run_in_the_write_job(self):
        self.assertNotIn("Tests", step_names(PUBLISH))

    def test_the_artifact_is_uploaded_in_build_and_downloaded_in_publish(self):
        step_using(BUILD, "actions/upload-artifact")
        _, download = step_using(PUBLISH, "actions/download-artifact")
        with_ = download.get("with") or {}
        self.assertEqual(with_.get("path"), "dist")

    def test_the_state_check_carries_a_token_and_an_id(self):
        step = step_named(PUBLISH, CHECK)
        env = step.get("env") or {}
        self.assertIn("token", " ".join(str(value) for value in env.values()).lower())
        self.assertTrue(step.get("id"))


class StepOrderTest(unittest.TestCase):
    def test_validate_runs_before_the_build(self):
        names = step_names(BUILD)
        self.assertLess(names.index(VALIDATE), names.index(BUILD_STEP))

    def test_lint_and_tests_run_before_the_build(self):
        names = step_names(BUILD)
        for name in ("Lint", "Tests"):
            self.assertLess(names.index(name), names.index(BUILD_STEP))

    def test_the_verifier_runs_between_build_and_upload(self):
        names = step_names(BUILD)
        upload_index, _ = step_using(BUILD, "actions/upload-artifact")
        self.assertLess(names.index(BUILD_STEP), names.index(VERIFY))
        self.assertLess(names.index(VERIFY), upload_index)

    def test_the_state_check_runs_before_publishing(self):
        names = step_names(PUBLISH)
        self.assertLess(names.index(CHECK), names.index(PUBLISH_STEP))

    def test_publishing_is_gated_on_the_absent_state(self):
        condition = step_named(PUBLISH, PUBLISH_STEP).get("if") or ""
        check = step_named(PUBLISH, CHECK)
        self.assertIn(check["id"], condition)
        self.assertIn("absent", condition)


class BuildStepTest(unittest.TestCase):
    def test_dist_is_cleared_before_building(self):
        run = run_of(step_named(BUILD, BUILD_STEP))
        self.assertIn("rm -rf dist", run)
        self.assertLess(run.index("rm -rf dist"), run.index("scripts/release.py"))

    def test_a_dirty_dist_is_gone_when_the_build_starts(self):
        # scripts/release.py folds every file in dist/ into the manifest, so a
        # stray file must not survive to be published.
        sandbox = Sandbox(dist_files=("release.pem", "leftover.tar.gz"))
        result = sandbox.run(step_named(BUILD, BUILD_STEP))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sandbox.probe(), ["dist-absent"])

    def test_signing_is_conditional_on_the_key(self):
        run = run_of(step_named(BUILD, BUILD_STEP))
        self.assertIn("DAYTHREAD_SIGNING_KEY", run)
        self.assertIn("--signing-key", run)
        self.assertIn("scripts/attest.py", run)

    def test_the_build_reports_whether_it_signed(self):
        run = run_of(step_named(BUILD, BUILD_STEP))
        self.assertIn("signed=true", run)
        self.assertIn("signed=false", run)
        outputs = job_named(BUILD).get("outputs") or {}
        self.assertEqual(outputs.get("signed"), "${{ steps.build.outputs.signed }}")

    def test_the_publishing_job_never_sees_the_signing_key(self):
        for step in steps_of(PUBLISH):
            env = step.get("env") or {} if isinstance(step, dict) else {}
            self.assertNotIn(
                "DAYTHREAD_SIGNING_KEY",
                env,
                "the job with contents: write must not receive the signing key",
            )
        env = step_named(PUBLISH, PUBLISH_STEP).get("env") or {}
        joined = " ".join(str(value) for value in env.values())
        self.assertIn("needs.build.outputs.signed", joined)


class VerifyStepTest(unittest.TestCase):
    def test_the_repository_verifier_is_the_one_that_runs(self):
        run = run_of(step_named(BUILD, VERIFY))
        self.assertIn("scripts/verify_release.py", run)
        self.assertIn("--dist dist", run)

    def test_a_signed_build_is_verified_strictly(self):
        sandbox = Sandbox()
        result = sandbox.run(step_named(BUILD, VERIFY), DAYTHREAD_SIGNING_KEY="c2VjcmV0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sandbox.calls(sandbox.py_log), ["scripts/verify_release.py --dist dist"]
        )
        self.assertNotIn("::warning::", result.stdout)

    def test_an_unsigned_build_is_verified_with_the_waiver(self):
        sandbox = Sandbox()
        result = sandbox.run(step_named(BUILD, VERIFY))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sandbox.calls(sandbox.py_log),
            ["scripts/verify_release.py --dist dist --allow-unsigned"],
        )

    def test_an_unsigned_build_warns_instead_of_failing(self):
        sandbox = Sandbox()
        result = sandbox.run(step_named(BUILD, VERIFY))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::", result.stdout)
        self.assertIn("DAYTHREAD_SIGNING_KEY", result.stdout)
        self.assertIn("attestation", result.stdout)

    def test_a_verifier_problem_fails_the_step(self):
        sandbox = Sandbox(py_exit=1)
        result = sandbox.run(step_named(BUILD, VERIFY), DAYTHREAD_SIGNING_KEY="c2VjcmV0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL", result.stderr)

    def test_a_second_wheel_build_is_compared_before_upload(self):
        run = run_of(step_named(BUILD, "Reproducible wheel check"))
        self.assertIn('repro="$RUNNER_TEMP/repro-dist"', run)
        self.assertIn("python3 -m pip wheel . -w \"$repro\"", run)
        self.assertIn(
            'python3 scripts/verify_release.py --repro-compare dist "$repro"', run
        )
        names = step_names(BUILD)
        upload_index, _ = step_using(BUILD, "actions/upload-artifact")
        self.assertLess(names.index(VERIFY), names.index("Reproducible wheel check"))
        self.assertLess(names.index("Reproducible wheel check"), upload_index)


class ThreeStateTest(unittest.TestCase):
    """Missing publishes, published-with-SHA256SUMS is a no-op, the rest refuse."""

    def check(self, **kwargs):
        sandbox = Sandbox(**kwargs)
        result = sandbox.run(step_named(PUBLISH, CHECK), PY_MODE="exec")
        return sandbox, result

    def test_a_missing_release_is_to_be_published(self):
        sandbox, result = self.check(gh_state="absent")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sandbox.output_values().get("state"), "absent")

    def test_a_published_release_with_sums_is_a_no_op(self):
        sandbox, result = self.check(gh_state="published")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sandbox.output_values().get("state"), "published")

    def test_an_existing_draft_is_refused(self):
        sandbox, result = self.check(gh_state="draft")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::", result.stderr)
        self.assertIn(TAG, result.stderr)
        self.assertIn("draft", result.stderr)
        self.assertIn("gh release delete", result.stderr)

    def test_an_existing_draft_writes_no_state(self):
        sandbox, result = self.check(gh_state="draft")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("state", sandbox.output_values())

    def test_a_published_release_without_sums_is_refused(self):
        sandbox, result = self.check(gh_state="incomplete")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::", result.stderr)
        self.assertIn(TAG, result.stderr)
        self.assertIn("SHA256SUMS", result.stderr)
        self.assertIn("gh release delete", result.stderr)

    def test_the_workflow_names_the_recovery_command_but_never_runs_it(self):
        for name in (CHECK, PUBLISH_STEP):
            run = run_of(step_named(PUBLISH, name))
            self.assertNotIn("gh release delete", run.replace("Recover with: gh release delete", ""))

    def test_the_refusal_tells_the_operator_how_to_recover(self):
        _, result = self.check(gh_state="draft")
        self.assertIn("Recover with: gh release delete", result.stderr)


class PublishTest(unittest.TestCase):
    def publish(self, **kwargs):
        sandbox = Sandbox(**kwargs)
        result = sandbox.run(step_named(PUBLISH, PUBLISH_STEP))
        return sandbox, result

    def test_the_release_is_created_as_a_draft_first(self):
        sandbox, result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        created = [call for call in sandbox.calls() if call.startswith("release create")]
        self.assertEqual(len(created), 1, sandbox.calls())
        self.assertIn("--draft", created[0])
        self.assertIn("--verify-tag", created[0])
        self.assertIn("--generate-notes", created[0])
        self.assertIn(TAG, created[0])

    def test_the_release_names_the_repository_explicitly(self):
        # Outside a clone `gh` has no repo context: `release create` dies with
        # "fatal: not a git repository" (rc=1) unless the step passes --repo.
        sandbox, result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        created = [call for call in sandbox.calls() if call.startswith("release create")][0]
        self.assertIn("--repo " + REPO, created)

    def test_every_file_in_dist_is_attached(self):
        sandbox, result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        created = [call for call in sandbox.calls() if call.startswith("release create")][0]
        self.assertIn("SHA256SUMS", created)
        self.assertIn("daythread-0.25.0.tar.gz", created)

    def test_the_asset_count_is_checked_before_undrafting(self):
        sandbox, result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = sandbox.calls()
        create = next(i for i, call in enumerate(calls) if call.startswith("release create"))
        count = next(i for i, call in enumerate(calls) if call.endswith("/assets --jq length"))
        patch = next(i for i, call in enumerate(calls) if call.startswith("api -X PATCH"))
        self.assertLess(create, count)
        self.assertLess(count, patch)

    def test_the_draft_id_comes_from_the_paginated_list_not_the_by_tag_endpoint(self):
        # #332: `GET /releases/tags/<tag>` resolves published releases only, so it 404s
        # for the draft `release create` made one line earlier. The id has to come from
        # the paginated list, matched on tag AND draft, or the tag can never publish.
        sandbox, result = self.publish(py_mode="exec")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = sandbox.calls()
        self.assertEqual([call for call in calls if "releases/tags/" in call], [], calls)
        listing = [call for call in calls if "releases?per_page=100" in call]
        self.assertEqual(len(listing), 1, calls)
        self.assertIn("--paginate", listing[0])
        self.assertIn("@tsv", listing[0])
        patch = [call for call in calls if call.startswith("api -X PATCH")][0]
        self.assertIn("/releases/77", patch)
        self.assertIn("Published " + TAG + " as release 77", result.stdout)

    def test_a_listing_with_two_drafts_fails_the_step_before_undrafting(self):
        # Fail closed: two drafts of the tag means the tree this run should publish is
        # not the one that is there, and guessing would publish the wrong one.
        sandbox = Sandbox(py_mode="exec")
        result = sandbox.run(
            step_named(PUBLISH, PUBLISH_STEP),
            GH_RELEASES_TSV="77\t" + TAG + "\ttrue\n78\t" + TAG + "\ttrue",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("2 draft releases match tag " + TAG, result.stderr)
        self.assertEqual(
            [call for call in sandbox.calls() if call.startswith("api -X PATCH")], []
        )

    def test_undrafting_uses_a_typed_value_not_a_string(self):
        sandbox, result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        patch = [call for call in sandbox.calls() if call.startswith("api -X PATCH")][0]
        self.assertIn("-F draft=false", patch)
        self.assertNotIn("-f draft=false", patch)

    def test_a_signed_release_carries_no_unsigned_marker(self):
        sandbox, result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        created = [call for call in sandbox.calls() if call.startswith("release create")][0]
        self.assertNotIn("--notes-file", created)
        self.assertFalse(os.path.exists(os.path.join(sandbox.dir, "release-notes.md")))

    def test_an_unsigned_release_passes_the_marker_at_create_time(self):
        sandbox, result = self.publish(signed=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        created = [call for call in sandbox.calls() if call.startswith("release create")][0]
        self.assertIn("--notes-file release-notes.md", created)
        self.assertIn("--draft", created)
        self.assertIn("--generate-notes", created)
        with open(os.path.join(sandbox.dir, "release-notes.md"), encoding="utf-8") as handle:
            first_line = handle.read().splitlines()[0]
        self.assertEqual(first_line, UNSIGNED_MARKER)

    def test_the_marker_is_in_the_body_before_the_release_turns_public(self):
        # The API pre-pends `body` to the generated notes, so a body supplied at
        # create time still leads the generated text once the draft is cleared.
        sandbox, result = self.publish(signed=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = sandbox.calls()
        create = next(i for i, call in enumerate(calls) if call.startswith("release create"))
        undraft = next(i for i, call in enumerate(calls) if "-F draft=false" in call)
        self.assertLess(create, undraft)
        self.assertIn("--notes-file", calls[create])
        self.assertNotIn("--notes-file", calls[undraft])
        with open(os.path.join(sandbox.dir, "release-notes.md"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().strip(), UNSIGNED_MARKER)

    def test_the_marker_text_is_the_accepted_one(self):
        self.assertEqual(
            UNSIGNED_MARKER,
            "UNSIGNED \u2014 built without DAYTHREAD_SIGNING_KEY; cryptographic provenance "
            "(attestation) is not available for this release.",
        )
        self.assertIn(UNSIGNED_MARKER, run_of(step_named(PUBLISH, PUBLISH_STEP)))

    def test_a_short_release_stays_a_draft(self):
        sandbox, result = self.publish(asset_count=1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::", result.stdout)
        self.assertIn(TAG, result.stdout)
        self.assertIn("stays a draft", result.stdout)
        self.assertFalse(
            [call for call in sandbox.calls() if call.startswith("api -X PATCH")],
            sandbox.calls(),
        )

    def test_an_empty_dist_is_refused_by_name(self):
        sandbox, result = self.publish(dist_files=())
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::", result.stdout)
        self.assertIn("dist/ is empty", result.stdout)
        self.assertIn(TAG, result.stdout)
        self.assertFalse(
            [call for call in sandbox.calls() if call.startswith("release create")],
            sandbox.calls(),
        )

    def test_the_glob_is_null_safe(self):
        run = run_of(step_named(PUBLISH, PUBLISH_STEP))
        self.assertIn("shopt -s nullglob", run)

    def test_publish_can_authenticate(self):
        env = step_named(PUBLISH, PUBLISH_STEP).get("env") or {}
        self.assertTrue(
            any("token" in str(value).lower() for value in env.values()),
            "publish needs GH_TOKEN: %r" % (env,),
        )


class PinningTest(unittest.TestCase):
    def test_every_action_in_both_jobs_is_pinned_to_a_full_commit_sha(self):
        for job_name in (BUILD, PUBLISH):
            for step in steps_of(job_name):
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

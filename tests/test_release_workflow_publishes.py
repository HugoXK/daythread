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

Boundary: this is a lexical and shim-level guard, expanded for slice 2 of
#117 to cover the SLSA generic generator job and the cosign keyless signer. It
cannot prove what GitHub Actions executes against the real API or the real
generator/cosign services; the first real tag-run evidence is recorded on the
next release and is not claimed from this PR. It does pin the pinned refs, the
job-scoped OIDC/contents permissions, the signing steps, the required
provenance/bundle assets and the orderings in one place, so a later edit that
drops one of them fails here instead of silently publishing without provenance.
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
PROVENANCE = "provenance"
SIGN = "sign"
PUBLISH = "publish"
VALIDATE = "Validate the release ref"
CHECK = "Check for an existing Release"
PUBLISH_STEP = "Publish the GitHub Release"
VERIFY = "Verify the distribution"
BUILD_STEP = "Build and sign"
GENERATOR_REF = (
    "slsa-framework/slsa-github-generator/.github/workflows/"
    "generator_generic_slsa3.yml@f7dd8c54c2067bafc12ca7a55595d5ee9b75204a"
)
COSIGN_INSTALLER_REF = (
    "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab"
)
PROVENANCE_NAME = "daythread.intoto.jsonl"
BUNDLE_SUMS = "SHA256SUMS.sigstore.json"
BUNDLE_PROVENANCE = "daythread.intoto.jsonl.sigstore.json"
REQUIRED_RELEASE_ASSETS = (
    "SHA256SUMS",
    PROVENANCE_NAME,
    BUNDLE_SUMS,
    BUNDLE_PROVENANCE,
)
# First line of an unsigned release's body when the generator provenance and
# its cosign bundle are attached. The marker must distinguish the repo-side
# signing gap from the provenance that is attached.
UNSIGNED_MARKER = (
    "UNSIGNED \u2014 built without DAYTHREAD_SIGNING_KEY; no Ed25519 manifest signature "
    "and no attestation.json were produced. The generator provenance "
    "daythread.intoto.jsonl and its cosign bundle daythread.intoto.jsonl.sigstore.json "
    "are attached."
)
# First line when the generator provenance or its cosign bundle is missing.
UNSIGNED_MARKER_MISSING_PROVENANCE = (
    "UNSIGNED \u2014 built without DAYTHREAD_SIGNING_KEY; no Ed25519 manifest signature "
    "and no attestation.json were produced. The generator provenance or its cosign "
    "bundle is missing from this release."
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

COSIGN_SHIM = """#!/usr/bin/env bash
set -u
printf '%s\\n' "$*" >> "$COSIGN_LOG"
if [ "${1:-}" = "sign-blob" ]; then
  bundle=""
  previous=""
  for argument in "$@"; do
    if [ "$previous" = "--bundle" ]; then
      bundle="$argument"
    fi
    previous="$argument"
  done
  if [ "${COSIGN_EXIT:-0}" != "0" ]; then
    echo "FAIL simulated cosign signing failure" >&2
    exit "${COSIGN_EXIT}"
  fi
  if [ -n "$bundle" ]; then
    mkdir -p "$(dirname "$bundle")"
    printf '{}\n' > "$bundle"
  fi
fi
exit 0
"""


class Sandbox(object):
    """Temp dir with a `dist/`, shimmed tools on PATH and the env a step needs."""

    def __init__(
        self,
        dist_files=None,
        gh_state="absent",
        asset_count=None,
        py_mode="record",
        py_exit=0,
        python_exit=0,
        signed=True,
        provenance_result="success",
        sign_result="success",
    ):
        self.dir = tempfile.mkdtemp(prefix="release-step-")
        bin_dir = os.path.join(self.dir, "bin")
        os.makedirs(bin_dir)
        if dist_files is None:
            dist_files = REQUIRED_RELEASE_ASSETS + ("daythread-0.25.0.tar.gz",)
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
        self.cosign_log = os.path.join(self.dir, "cosign.log")
        self.dist_probe = os.path.join(self.dir, "dist.probe")
        self.output = os.path.join(self.dir, "github-output")
        for name in ("gh.log", "py.log", "python.log", "cosign.log", "dist.probe", "github-output"):
            open(os.path.join(self.dir, name), "w").close()
        for name, text in (
            ("gh", GH_SHIM),
            ("python3", PY_SHIM),
            ("python", PYTHON_SHIM),
            ("cosign", COSIGN_SHIM),
        ):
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
            "COSIGN_LOG": self.cosign_log,
            "COSIGN_EXIT": "0",
            "DIST_PROBE": self.dist_probe,
            "GITHUB_OUTPUT": self.output,
            "GITHUB_REF": "refs/tags/" + TAG,
            "GITHUB_REF_NAME": TAG,
            "GITHUB_REPOSITORY": REPO,
            "GH_STATE": gh_state,
            "GH_ASSET_COUNT": str(
                len(dist_files) if asset_count is None else asset_count
            ),
            # What `gh api --paginate … --jq '.[] | [.id, .tag_name, .draft] | @tsv'`
            # prints: one draft of the tag, which is the release this run just created.
            "GH_RELEASES_TSV": "77\t" + TAG + "\ttrue",
            "PY_MODE": py_mode,
            "PY_EXIT": str(py_exit),
            "PYTHON_EXIT": str(python_exit),
            "REAL_PYTHON": sys.executable,
            "DAYTHREAD_SIGNING_KEY": "",
            "SIGNED": "true" if signed else "false",
            "PROVENANCE_RESULT": provenance_result,
            "SIGN_RESULT": sign_result,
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

    def test_the_workflow_parses_into_build_provenance_sign_and_publish_jobs(self):
        self.assertEqual(sorted(jobs()), sorted([BUILD, PROVENANCE, SIGN, PUBLISH]))

    def test_steps_are_mappings_with_a_name_uses_or_run(self):
        for job_name, job in jobs().items():
            if not isinstance(job, dict) or "steps" not in job:
                continue
            for step in job.get("steps") or []:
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

    def test_publish_needs_build_provenance_and_sign(self):
        self.assertEqual(job_named(PUBLISH).get("needs"), [BUILD, PROVENANCE, SIGN])

    def test_publish_still_runs_after_a_successful_build_when_upstream_fails(self):
        # A failed generator or signer must leave a draft, not no release at
        # all: `always()` waits for the failed needs, and the build result
        # guard keeps a failed build from reaching a write job.
        publish = job_named(PUBLISH)
        self.assertEqual(
            publish.get("if"), "always() && needs.build.result == 'success'"
        )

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
        self.assertEqual(with_.get("name"), "daythread-signed-dist")
        self.assertEqual(with_.get("path"), "dist")

    def test_publish_falls_back_to_build_artifacts_when_signing_fails(self):
        downloads = [
            step
            for step in steps_of(PUBLISH)
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/download-artifact@")
        ]
        by_name = {
            (step.get("with") or {}).get("name"): step for step in downloads
        }
        self.assertEqual(
            set(by_name),
            {"daythread-signed-dist", "daythread-dist", PROVENANCE_NAME},
        )
        self.assertEqual(
            by_name["daythread-signed-dist"].get("if"),
            "needs.sign.result == 'success'",
        )
        self.assertEqual(
            by_name["daythread-dist"].get("if"),
            "needs.sign.result != 'success'",
        )
        self.assertEqual(
            by_name[PROVENANCE_NAME].get("if"),
            "needs.sign.result != 'success' && needs.provenance.result == 'success'",
        )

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
        self.assertIn(
            "no Ed25519 manifest signature and no attestation.json",
            result.stdout,
        )
        self.assertNotIn("carry no cryptographic provenance", result.stdout)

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



class ProvenanceJobTest(unittest.TestCase):
    """AC1: the generator job is pinned, its grant satisfies GitHub's static
    validation of the reusable call, and it feeds publish."""

    def test_generator_job_calls_the_pinned_generic_workflow(self):
        job = job_named(PROVENANCE)
        self.assertEqual(job.get("uses"), GENERATOR_REF)
        action, _, ref = str(job.get("uses")).rpartition("@")
        self.assertTrue(action.startswith("slsa-framework/slsa-github-generator/"))
        self.assertTrue(HEX40.match(ref), job.get("uses"))
        raw = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(GENERATOR_REF + "  # v2.1.0", raw)

    def test_generator_inputs_cover_dist_and_do_not_upload_assets(self):
        with_ = job_named(PROVENANCE).get("with") or {}
        self.assertEqual(with_.get("upload-assets"), False)
        self.assertEqual(with_.get("provenance-name"), PROVENANCE_NAME)
        self.assertEqual(
            with_.get("base64-subjects"), "${{ needs.build.outputs.subjects }}"
        )

    def test_generator_compiles_the_builder_from_the_pinned_sha(self):
        # The prebuilt-builder path accepts only a tag ref and rejects the
        # 40-hex pin with exit 2 (release run 50808117605, #797). Compiling from
        # source at the same pinned ref is what the SHA pin requires.
        with_ = job_named(PROVENANCE).get("with") or {}
        self.assertIs(with_.get("compile-generator"), True)

    def test_generator_job_grants_what_the_reusable_call_is_validated_against(self):
        permissions = job_named(PROVENANCE).get("permissions") or {}
        self.assertEqual(permissions.get("id-token"), "write")
        self.assertEqual(permissions.get("actions"), "read")
        # GitHub validates a reusable call against every nested job's declared
        # permissions, not the subset an input-gated `if:` would run: the
        # generator's `upload-assets` job requests `contents: write` even while
        # `upload-assets: false` leaves it skipped, so a read-only grant fails
        # the whole workflow at startup ("The nested job 'upload-assets' is
        # requesting 'contents: write', but is only allowed 'contents: read'",
        # v0.26.0 run 50774580505). The grant carries the scope; the input
        # below keeps the job from ever exercising it.
        self.assertEqual(permissions.get("contents"), "write")
        with_ = job_named(PROVENANCE).get("with") or {}
        self.assertIs(with_.get("upload-assets"), False)

    def test_contents_write_is_confined_to_publish_and_the_generator_call(self):
        # `publish` is the only job whose own steps write a Release.
        # `provenance` holds `contents: write` solely to satisfy the static
        # validation of the reusable generator call: the generator's
        # `upload-assets` job requests the scope even though `upload-assets:
        # false` leaves that job skipped, so a narrower grant fails the whole
        # workflow at startup. That input stays false (asserted above), so no
        # generator step writes; every other job stays read-only.
        for name, job in jobs().items():
            permissions = (job or {}).get("permissions") or {}
            if name in (PUBLISH, PROVENANCE):
                self.assertEqual(
                    permissions.get("contents"),
                    "write",
                    "%s must hold contents: write" % name,
                )
            else:
                self.assertNotEqual(
                    permissions.get("contents"), "write", "%s has contents: write" % name
                )
        workflow_permissions = load_workflow().get("permissions") or {}
        self.assertEqual(workflow_permissions.get("contents"), "read")

    def test_oidc_is_job_scoped(self):
        workflow_permissions = load_workflow().get("permissions") or {}
        self.assertNotIn("id-token", workflow_permissions)
        for name in (BUILD, PUBLISH):
            self.assertNotIn(
                "id-token", (job_named(name).get("permissions") or {}), name
            )
        for name in (PROVENANCE, SIGN):
            self.assertEqual(
                (job_named(name).get("permissions") or {}).get("id-token"),
                "write",
                name,
            )

    def test_build_outputs_the_subjects_input_from_dist(self):
        outputs = job_named(BUILD).get("outputs") or {}
        self.assertEqual(outputs.get("subjects"), "${{ steps.subjects.outputs.base64 }}")
        names = step_names(BUILD)
        self.assertIn("Prepare provenance subjects", names)
        upload_index, _ = step_using(BUILD, "actions/upload-artifact")
        self.assertLess(names.index("Prepare provenance subjects"), upload_index)
        run = run_of(step_named(BUILD, "Prepare provenance subjects"))
        self.assertIn("sha256sum", run)
        self.assertIn("base64 -w0", run)
        self.assertIn("$GITHUB_OUTPUT", run)


class CosignSignTest(unittest.TestCase):
    """AC2: keyless signing steps and bundles precede publish/undraft."""

    def test_signer_has_oidc_and_no_contents_write(self):
        permissions = job_named(SIGN).get("permissions") or {}
        self.assertEqual(permissions.get("id-token"), "write")
        self.assertEqual(permissions.get("contents"), "read")

    def test_cosign_installer_is_pinned_and_versioned(self):
        _, step = step_using(SIGN, "sigstore/cosign-installer")
        self.assertEqual(step.get("uses"), COSIGN_INSTALLER_REF)
        self.assertTrue(HEX40.match(str(step.get("uses")).rpartition("@")[2]))
        self.assertEqual((step.get("with") or {}).get("cosign-release"), "v3.1.6")
        raw = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(COSIGN_INSTALLER_REF + "  # v4.1.4", raw)

    def test_signer_downloads_build_and_provenance_then_uploads_signed_tree(self):
        steps = steps_of(SIGN)
        downloads = [
            step
            for step in steps
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/download-artifact@")
        ]
        self.assertEqual(
            [(step.get("with") or {}).get("name") for step in downloads],
            ["daythread-dist", PROVENANCE_NAME],
        )
        names = step_names(SIGN)
        self.assertLess(names.index("Sign SHA256SUMS"), names.index("Sign generator provenance"))
        upload_index, upload = next(
            (index, step)
            for index, step in enumerate(steps)
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/upload-artifact@")
        )
        self.assertGreater(upload_index, names.index("Sign generator provenance"))
        self.assertEqual((upload.get("with") or {}).get("name"), "daythread-signed-dist")

    def test_both_blobs_are_signed_keylessly_with_bundles(self):
        sums = run_of(step_named(SIGN, "Sign SHA256SUMS"))
        provenance = run_of(step_named(SIGN, "Sign generator provenance"))
        self.assertIn(
            "cosign sign-blob --yes --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS",
            sums,
        )
        self.assertIn(
            "cosign sign-blob --yes --bundle dist/daythread.intoto.jsonl.sigstore.json dist/daythread.intoto.jsonl",
            provenance,
        )

    def test_signing_writes_both_bundles(self):
        sandbox = Sandbox(dist_files=("SHA256SUMS", PROVENANCE_NAME))
        first = sandbox.run(step_named(SIGN, "Sign SHA256SUMS"))
        second = sandbox.run(step_named(SIGN, "Sign generator provenance"))
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertTrue(os.path.isfile(os.path.join(sandbox.dist, BUNDLE_SUMS)))
        self.assertTrue(os.path.isfile(os.path.join(sandbox.dist, BUNDLE_PROVENANCE)))
        calls = sandbox.calls(sandbox.cosign_log)
        self.assertEqual(
            calls,
            [
                "sign-blob --yes --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS",
                "sign-blob --yes --bundle dist/daythread.intoto.jsonl.sigstore.json dist/daythread.intoto.jsonl",
            ],
        )

    def test_a_failed_signing_step_leaves_the_release_as_a_draft(self):
        sandbox = Sandbox(dist_files=("SHA256SUMS", PROVENANCE_NAME))
        result = sandbox.run(step_named(SIGN, "Sign SHA256SUMS"), COSIGN_EXIT="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAIL simulated cosign signing failure", result.stderr)
        self.assertFalse(os.path.exists(os.path.join(sandbox.dist, BUNDLE_SUMS)))
        self.assertIn(SIGN, job_named(PUBLISH).get("needs"))
        # The generator succeeded here, so publish runs on the build+
        # provenance fallback tree. The draft is created without the bundles
        # and the publish gate refuses to undraft it (no PATCH).
        blocked = sandbox.run(step_named(PUBLISH, PUBLISH_STEP), PY_MODE="exec")
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn(BUNDLE_SUMS, blocked.stdout)
        self.assertIn("stays a draft", blocked.stdout)
        calls = sandbox.calls()
        self.assertTrue(any(call.startswith("release create") for call in calls), calls)
        self.assertFalse(
            [call for call in calls if call.startswith("api -X PATCH")], calls
        )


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

    def test_unsigned_build_with_attached_provenance_names_it(self):
        sandbox, result = self.publish(signed=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(sandbox.dir, "release-notes.md"), encoding="utf-8") as handle:
            body = handle.read()
        self.assertEqual(body.splitlines()[0], UNSIGNED_MARKER)
        self.assertNotIn("not available for this release", body)
        self.assertIn("no Ed25519 manifest signature", body)
        self.assertIn("no attestation.json", body)
        self.assertIn("daythread.intoto.jsonl", body)
        self.assertIn("daythread.intoto.jsonl.sigstore.json", body)
        self.assertIn("are attached", body)

    def test_unsigned_build_when_provenance_or_sign_failed_says_it_is_missing(self):
        sandbox, result = self.publish(
            signed=False, provenance_result="failure", sign_result="failure"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(sandbox.dir, "release-notes.md"), encoding="utf-8") as handle:
            body = handle.read()
        self.assertEqual(body.splitlines()[0], UNSIGNED_MARKER_MISSING_PROVENANCE)
        self.assertIn("missing from this release", body)
        self.assertNotIn("are attached", body)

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

    def test_the_marker_text_names_the_repo_side_signing_gap_and_attached_provenance(self):
        self.assertEqual(
            UNSIGNED_MARKER,
            "UNSIGNED \u2014 built without DAYTHREAD_SIGNING_KEY; no Ed25519 manifest signature "
            "and no attestation.json were produced. The generator provenance "
            "daythread.intoto.jsonl and its cosign bundle daythread.intoto.jsonl.sigstore.json "
            "are attached.",
        )
        run = run_of(step_named(PUBLISH, PUBLISH_STEP))
        self.assertIn(UNSIGNED_MARKER, run)
        self.assertIn(UNSIGNED_MARKER_MISSING_PROVENANCE, run)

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



    def test_missing_provenance_keeps_the_draft(self):
        sandbox, result = self.publish(
            dist_files=("SHA256SUMS", "daythread-0.25.0.tar.gz")
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(PROVENANCE_NAME, result.stdout)
        self.assertIn("stays a draft", result.stdout)
        calls = sandbox.calls()
        self.assertTrue(any(call.startswith("release create") for call in calls), calls)
        self.assertFalse(
            [call for call in calls if call.startswith("api -X PATCH")], calls
        )

    def test_missing_cosign_bundles_keep_the_draft(self):
        dist_files = tuple(
            name
            for name in REQUIRED_RELEASE_ASSETS + ("daythread-0.25.0.tar.gz",)
            if name not in (BUNDLE_SUMS, BUNDLE_PROVENANCE)
        )
        sandbox, result = self.publish(dist_files=dist_files)
        self.assertEqual(result.returncode, 1)
        self.assertIn(BUNDLE_SUMS, result.stdout)
        self.assertIn("stays a draft", result.stdout)
        calls = sandbox.calls()
        self.assertTrue(any(call.startswith("release create") for call in calls), calls)
        self.assertFalse(
            [call for call in calls if call.startswith("api -X PATCH")], calls
        )

    def test_the_draft_carries_provenance_and_both_bundles(self):
        sandbox, result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        created = [
            call for call in sandbox.calls() if call.startswith("release create")
        ][0]
        for name in REQUIRED_RELEASE_ASSETS:
            self.assertIn(name, created)

class PinningTest(unittest.TestCase):
    def test_every_action_in_every_job_is_pinned_to_a_full_commit_sha(self):
        for job_name, job in jobs().items():
            if not isinstance(job, dict):
                continue
            references = []
            if "uses" in job:
                references.append(job["uses"])
            for step in job.get("steps") or []:
                if isinstance(step, dict) and "uses" in step:
                    references.append(step["uses"])
            for reference in references:
                action, _, version = str(reference).partition("@")
                self.assertTrue(
                    HEX40.match(version),
                    "%s in %s is not pinned to a full commit SHA: %r"
                    % (action, job_name, reference),
                )

    def test_no_action_floats_on_a_major_tag(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"uses:\s*[^@\s]+@v\d+\s*$")
        self.assertNotRegex(text, r"uses:\s*[^@\s]+@v\d+\s*#")


if __name__ == "__main__":
    unittest.main()

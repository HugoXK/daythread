from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github" / "scripts"))

import bench_base  # noqa: E402

# The shape observed on #133: the pull request was retargeted to main, but the event that
# ran the gate had been minted while the base was still a feature branch.
STALE_REF = "feat/0.24.1-release-hardening"
API_SHA = "1b370286d63a43e355ed0d944bc335ee8ade9184"


def _pull(ref="main", sha=API_SHA):
    return {"number": 133, "base": {"ref": ref, "sha": sha}}


class ResolveBaseTest(unittest.TestCase):
    def test_the_api_base_is_the_only_base_used(self):
        base = bench_base.resolve_base(_pull(), STALE_REF)
        self.assertEqual(base["sha"], API_SHA)
        self.assertEqual(base["ref"], "main")
        self.assertEqual(base["source"], "api")

    def test_a_stale_payload_ref_is_reported_as_a_disagreement(self):
        base = bench_base.resolve_base(_pull(), STALE_REF)
        self.assertTrue(base["disagreement"])
        self.assertEqual(base["payload_ref"], STALE_REF)

    def test_a_fresh_payload_ref_is_not_a_disagreement(self):
        self.assertFalse(bench_base.resolve_base(_pull(), "main")["disagreement"])
        self.assertFalse(bench_base.resolve_base(_pull(), "")["disagreement"])

    def test_a_new_baseline_is_not_an_edit_and_an_edit_is(self):
        added, edited = bench_base.split_baseline_changes([
            "A\tbench/baselines/brief.json",
            "M\tbench/baselines/memory.json",
            "M\tREADME.md"])
        self.assertEqual(added, ["bench/baselines/brief.json"])
        self.assertEqual(edited, ["bench/baselines/memory.json"])

    def test_only_baselines_are_kept(self):
        self.assertEqual(
            bench_base.baseline_paths(["README.md", "bench/baselines/memory.json",
                                       "bench/baselines/memory.json",
                                       " bench/baselines/safety.json "]),
            ["bench/baselines/memory.json", "bench/baselines/safety.json"])


class MetadataOnlyTest(unittest.TestCase):
    def test_a_metadata_edit_is_allowed_but_a_threshold_edit_is_not(self):
        old = {"metrics": {"p50_ms": 1.0}, "thresholds": {"relative_delta": {"p50_ms": 0.1}},
               "git": {"sha": "old"}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "bench" / "baselines" / "memory.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(dict(old, git={"sha": "new"})), encoding="utf-8")

            def runner(args, **kwargs):
                return subprocess.CompletedProcess(args, 0, json.dumps(old), "")

            self.assertTrue(bench_base.metadata_only_change(
                root, "abc", "bench/baselines/memory.json", runner))
            path.write_text(json.dumps(dict(old, git={"sha": "new"},
                                            thresholds={"relative_delta": {"p50_ms": 0.5}})),
                            encoding="utf-8")
            self.assertFalse(bench_base.metadata_only_change(
                root, "abc", "bench/baselines/memory.json", runner))


class StaleEventPayloadTest(unittest.TestCase):
    """The #133 shape: unchanged head, retargeted PR, stale payload -> must not be red."""

    def _run(self, pull=None, payload_ref=STALE_REF, diff="", rc=0):
        calls = []

        def api_fn(repo, number):
            self.assertEqual((repo, number), ("HugoXK/daythread", 133))
            return pull or _pull()

        def git_fn(args, **kwargs):
            calls.append(args)
            # The old behaviour, made visible: if anything diffs the stale payload ref, the
            # command is answered with the bench files #133 never touched.
            produced = diff
            if "diff" in args and any(STALE_REF in argument for argument in args):
                produced = "bench/baselines/memory.json\nbench/baselines/safety.json\n"
            return subprocess.CompletedProcess(args, 0, produced if "diff" in args else "", "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file, summary = root / "env", root / "summary.md"
            code = bench_base.main(
                ["--pull", "133", "--repo", "HugoXK/daythread",
                 "--payload-base-ref", payload_ref,
                 "--env-file", str(env_file), "--summary", str(summary)],
                api_fn=api_fn, git_fn=git_fn)
            return (code,
                    env_file.read_text(encoding="utf-8") if env_file.exists() else "",
                    summary.read_text(encoding="utf-8"), calls)

    def test_a_retargeted_pr_with_no_bench_file_is_not_red(self):
        code, env, text, calls = self._run(diff="CHANGELOG.md\ndaythread/cli.py\n")
        self.assertEqual(code, 0)
        self.assertIn("BASELINE_CHANGES=\n", env)
        self.assertIn("Baseline changes: none", text)
        self.assertNotIn("memory.json", text)
        self.assertNotIn("safety.json", text)
        # The diff ran against the API base sha, never the payload ref.
        self.assertTrue(any("diff" in call for call in calls))
        diff_call = " ".join(next(call for call in calls if "diff" in call))
        self.assertIn(API_SHA, diff_call)
        for call in calls:
            self.assertNotIn(STALE_REF, call)

    def test_the_disagreement_is_named_in_the_step_summary(self):
        _, _, text, _ = self._run(diff="")
        self.assertIn("Disagreement", text)
        self.assertIn(STALE_REF, text)
        self.assertIn("`main`", text)
        self.assertIn("resolved via `api`", text)

    def test_only_the_retargeted_diff_names_a_baseline(self):
        code, env, text, _ = self._run(
            diff="bench/baselines/memory.json\nCHANGELOG.md\n")
        self.assertEqual(code, 0)
        self.assertIn("BASELINE_CHANGES=bench/baselines/memory.json\n", env)
        self.assertIn("`bench/baselines/memory.json`", text)
        self.assertNotIn("safety.json", text)

    def test_a_fresh_payload_has_no_disagreement_line(self):
        _, _, text, _ = self._run(payload_ref="main", diff="")
        self.assertNotIn("Disagreement", text)
        self.assertIn("Baseline changes: none", text)

    def test_an_unresolvable_base_fails_instead_of_using_the_payload(self):
        code, env, text, calls = self._run(pull={"number": 133, "base": {"ref": "main"}})
        self.assertEqual(code, 1)
        self.assertEqual(calls, [], "no diff may run without an API base")
        self.assertIn("unresolved", text)
        self.assertNotIn("BASELINE_CHANGES", env)

    def test_an_api_error_fails_closed(self):
        def api_fn(repo, number):
            raise RuntimeError("GitHub API 502: upstream error")

        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            code = bench_base.main(["--pull", "133", "--repo", "HugoXK/daythread",
                                    "--summary", str(summary)],
                                   api_fn=api_fn)
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(code, 1)
        self.assertIn("unresolved", text)
        self.assertIn("502", text)


class WorkflowWiringTest(unittest.TestCase):
    """A correct module nothing calls is not a fix; the step must go through the API."""

    WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "bench-gate.yml"

    def test_the_base_step_reads_the_pull_request_from_the_api(self):
        text = self.WORKFLOW.read_text(encoding="utf-8")
        step = text[text.index("- name: Note baseline changes"):
                    text.index("- name: Gate the bench suites")]
        self.assertIn("python3 .github/scripts/bench_base.py", step)
        self.assertIn("--pull", step)
        self.assertIn("pull-requests: read", text)
        self.assertNotIn("origin/${GITHUB_BASE_REF}", step,
                         "the payload ref must not be fetched as the base")


if __name__ == "__main__":
    unittest.main()

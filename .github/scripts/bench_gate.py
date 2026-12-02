"""The CI bench gate (card #141).

Runs the exact command a laptop runs (``python3 -m daythread --json bench --suite <suite>
--repeat 7 --warmup 2 --seed 0 --baseline``), parses its JSON, renders the PR summary and
decides the job's exit code: SLO breaches block on every host, a relative delta above the
recorded band blocks on the host that recorded the baseline, a missing baseline fails closed,
and a baseline recorded on another machine is a named warning on a feature-branch run (a run
on main/release/* still fails closed). The ``branch`` argument is the ref being measured -- a
PR head, or the branch a push landed on -- so the same argument drives the missing-baseline
rule. Three guard probes prove in the CI path that a scenario cannot reach the network, read
outside its temp home, or write outside it, and ``HOME`` is replaced with a temp directory so
the runner's real home is never read.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # run from a checkout without any install
    sys.path.insert(0, str(REPO_ROOT))
SUITES = ("memory", "retrieval", "runtime", "proactivity", "safety", "sync",
          "connectors", "brief")
# Kept in step with daythread.bench.DEFAULT_REPEAT: this script runs from a bare checkout,
# so it does not import the package at module import time. ``test_bench_gate`` pins the pair.
# The gate measures at the sample size the checked-in baselines recorded (7). Raising it to
# 20 would make p95 a true quantile, but it moves the recorded metrics and is therefore its
# own data-only change, not this one.
DEFAULT_REPEAT = 7
DEFAULT_WARMUP = 2
DEFAULT_SEED = 0
PROBES = ("path", "socket", "write")
REPRODUCE = ("python3 -m daythread --json bench --suite {suite}"
             " --repeat {repeat} --warmup {warmup} --seed {seed} --baseline")


def is_release_branch(name: str) -> bool:
    """Match the CLI's rule: an unknown branch is treated as release, so it fails closed."""
    return not name or name in ("main", "master") or name.startswith("release/")


def baseline_path(suite: str, root: Optional[Path] = None) -> Path:
    return Path(root or REPO_ROOT) / "bench" / "baselines" / "{}.json".format(suite)


def missing_baseline(suite: str, exists: bool) -> Dict[str, Any]:
    """A missing baseline always fails closed: the gate will not compare against nothing.

    The earlier split (fail closed on a release branch, warn on a feature branch) was
    reachable only through a base-branch argument, and once the job started measuring the PR
    head it turned into "delete the baseline and the gate is green".
    """
    if exists:
        return {"blocked": False, "message": ""}
    return {"blocked": True,
            "message": "missing baseline for {}: fail closed".format(suite)}


def baseline_changes_failure(changed: List[str]) -> str:
    """A pull request that edits its own baseline can approve itself, so that is a failure."""
    if not changed:
        return ""
    return ("the pull request changes {}: a baseline cannot approve itself; land a "
            "baseline change on its own data-only PR, with the recording host, command "
            "and commit in the description".format(", ".join(sorted(changed))))


def reproduce(suite: str, repeat: int, warmup: int, seed: int) -> str:
    return REPRODUCE.format(suite=suite, repeat=repeat, warmup=warmup, seed=seed)


DECIDED_BY = ("ok", "slo_breach", "relative_breach", "suite_failed",
              "provenance_advisory", "provenance_release", "missing_baseline",
              "malformed_baseline")
# ``main()`` records a run-level label of its own; ``baseline_changes`` and ``guard_probe``
# are never produced by ``decide()``, and both already reached the payload before this set
# existed. Declaring them here is what makes the label set live instead of a written-once
# tuple: no name can be recorded or rendered unless it is listed above.
RUN_DECIDED_BY = ("ok", "baseline_changes", "guard_probe")


def decided_by_label(value: str, run_level: bool = False) -> str:
    """Return ``value`` if it is a declared signal name, raise ``ValueError`` otherwise.

    Every site that records or renders a label comes through here, so a name typo'd at any
    producing site is refused instead of reaching the payload or the summary, and a test
    that typo's one name goes red. Suite-level names are :data:`DECIDED_BY`; ``main()``'s
    run-level names are :data:`RUN_DECIDED_BY`.
    """
    allowed = RUN_DECIDED_BY if run_level else DECIDED_BY
    if value not in allowed:
        raise ValueError("unknown decided_by label {!r}; expected one of {}".format(
            value, ", ".join(allowed)))
    return value


def decided_by_line(value: str, run_level: bool = False) -> str:
    """The single rendering of a label, so a summary cannot spell it differently."""
    return "Decided by: `{}`".format(decided_by_label(value, run_level))


def decide(returncode: int, verdict: Optional[Dict[str, Any]], branch: str = "",
           summary: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
    """Return ``(passed, decided_by)`` for one suite; the single place the precedence lives.

    The CLI aborts with ``BenchError`` -- exit 1, message on stderr -- both for a provenance
    mismatch and for a failed suite, so neither the exit status nor the message separates the
    two. Its ``gate`` block carries ``checks`` but no ``blocking`` key, so an SLO breach is
    read from ``checks[].verdict`` as well; reading only ``blocking`` let a provenance warning
    mask a blocking breach. An explicit boolean ``suite_failed`` in that block wins over the
    structured inference (``scenarios[].pass`` in the JSON the CLI printed before it raised),
    so the CLI states the reason instead of the gate guessing it. ``decided_by`` names the
    signal that produced the verdict -- ``ok``, ``slo_breach``, ``suite_failed``,
    ``provenance_advisory`` (green, but the baseline is another machine) or
    ``provenance_release`` (the same mismatch on a run that fails closed) -- so the recorded
    payload and the rendered summary can be read without re-deriving the rule. ``stderr`` is
    not a parameter here on purpose: the wording can never decide anything.

    The returned label is checked against :data:`DECIDED_BY` before it leaves this function,
    so the set is read rather than merely declared: a name that is not in it cannot be
    recorded, and the test that typo's one name goes red. Only the name can change -- every
    branch below still yields the same ``passed`` value.
    """
    passed, label = _suite_decision(returncode, verdict, branch, summary)
    return passed, decided_by_label(label)


def _suite_decision(returncode: int, verdict: Optional[Dict[str, Any]], branch: str = "",
                    summary: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
    """The precedence itself; :func:`decide` is its only caller and validates the label."""
    verdict = verdict if isinstance(verdict, dict) else {}
    checks = verdict.get("checks") or []
    if any(item.get("verdict") == "slo_breach" for item in checks):
        return False, "slo_breach"
    if verdict.get("blocking") and any(
            item.get("verdict") == "relative_delta" for item in checks):
        return False, "relative_breach"
    if verdict.get("blocking"):
        return False, "slo_breach"
    if verdict.get("mismatches"):
        explicit = verdict.get("suite_failed")
        # The explicit field is the stronger signal: a run that reports its own suite as
        # failed must not be named after the release branch it happens to be on. ``passed``
        # is False on all three release-branch branches below, so only the readable name
        # moves.
        if isinstance(explicit, bool) and explicit:
            return False, "suite_failed"
        if is_release_branch(branch):
            return False, "provenance_release"
        if isinstance(explicit, bool):
            # An explicit False on a feature branch: the mismatch is advisory, suite is green.
            return True, "provenance_advisory"
        if returncode == 0:
            return True, "provenance_advisory"
        scenarios = (summary or {}).get("scenarios")
        if not isinstance(scenarios, list) or not scenarios:
            # A non-zero exit with no measurable evidence must not read as success.
            return False, "suite_failed"
        failed = [scenario for scenario in scenarios if not bool(scenario.get("pass"))]
        return (not failed), ("suite_failed" if failed else "provenance_advisory")
    # A missing or non-object ``gate`` block is not evidence of a pass: the CLI can exit 0
    # with unreadable JSON, and ``verdict.get("pass", True)`` read that as green. The pass
    # must be stated explicitly.
    passed = returncode == 0 and isinstance(verdict, dict) and verdict.get("pass") is True
    return passed, ("ok" if passed else "suite_failed")


def suite_passed(returncode: int, verdict: Optional[Dict[str, Any]], branch: str = "",
                 stderr: str = "", summary: Optional[Dict[str, Any]] = None) -> bool:
    """The decision only; see :func:`decide` for the rule and the ``decided_by`` label.

    ``stderr`` stays in the signature for callers that log it; it is never matched against.
    """
    return decide(returncode, verdict, branch, summary=summary)[0]


def _threshold_text(baseline: Optional[Dict[str, Any]]) -> str:
    if not baseline:
        return "no baseline: the gate could not run for this suite"
    thresholds = baseline.get("thresholds") or {}
    relative = thresholds.get("relative_delta") or {}
    if not isinstance(relative, dict) or not relative:
        return "baseline has no `thresholds.relative_delta`: the gate cannot judge this suite"
    slo = thresholds.get("slo") or {}
    parts = ["relative_delta " + ", ".join(
        "{} {:.0%}".format(name, float(value)) for name, value in sorted(relative.items()))]
    if slo:
        parts.append("slo (blocking) " + ", ".join(
            "{} {}".format(name, value) for name, value in sorted(slo.items())))
    return "; ".join(parts) + (
        " (relative delta blocks on the recording host, SLO blocks everywhere)")


CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
WHITESPACE_RUN_RE = re.compile(r"[\t\n\r\f\v]+")


def escaped(value: Any) -> str:
    """One field of the step summary, built from PR-controlled text.

    The summary is Markdown that anyone with repo access reads in the Actions UI, so a
    metric name must not be able to end a table cell (``|``), start a code span, carry a
    terminal escape into the job log, or end the line. A run of whitespace -- line feed,
    carriage return, tab, form feed -- is folded to one space before control bytes are
    dropped: a surviving newline starts a new Markdown block, and a name at column 0 can
    open a heading above the verdict. A backtick or a pipe is escaped rather than removed,
    so the text still reads as what it was.
    """
    text = CONTROL_CHARS_RE.sub("", WHITESPACE_RUN_RE.sub(" ", str(value)))
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")


def render_suite(suite: str, returncode: int, verdict: Optional[Dict[str, Any]],
                 baseline: Optional[Dict[str, Any]], reproduce_command: str,
                 stderr: str = "", branch: str = "",
                 summary: Optional[Dict[str, Any]] = None) -> str:
    """Markdown for one suite: baseline, current, delta, threshold, verdict, command."""
    lines = ["### bench · {}".format(escaped(suite)), ""]
    checks = (verdict or {}).get("checks") or []
    if checks:
        lines.append("| metric | baseline | current | delta | verdict |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in checks:
            lines.append("| {} | {} | {} | {:+.1%} | {} |".format(
                escaped(item["metric"]), escaped(item["baseline"]),
                escaped(item["observed"]), item["delta"],
                escaped(item["verdict"])))
        lines.append("")
    lines.append("Threshold: " + _threshold_text(baseline))
    blocking = [escaped(item["metric"]) for item in checks
                if item["verdict"] == "slo_breach"]
    warnings = (verdict or {}).get("warnings") or []
    mismatches = (verdict or {}).get("mismatches") or []
    provenance_warns = bool(mismatches) and not is_release_branch(branch)
    passed, decided_by = decide(returncode, verdict, branch, summary=summary)
    if passed:
        lines.append("Verdict: **PASS**" + (
            " (advisory relative-delta in {})".format(
                ", ".join(escaped(item) for item in warnings)) if warnings else ""))
    else:
        reasons = []
        if blocking:
            reasons.append("slo breach in {}".format(", ".join(blocking)))
        failed_scenarios = [escaped(item.get("name") or "?") for item in
                            (summary or {}).get("scenarios") or [] if not item.get("pass")]
        if failed_scenarios:
            reasons.append("suite failed in {}".format(", ".join(failed_scenarios)))
        if mismatches:
            reasons.append("provenance mismatch: {}".format(
                "; ".join(escaped(item) for item in mismatches)))
        if not reasons:
            reasons.append(escaped(stderr.strip().splitlines()[-1]) if stderr.strip()
                           else "gate exited {}".format(returncode))
        lines.append("Verdict: **FAIL** ({})".format("; ".join(reasons)))
    lines.append(decided_by_line(decided_by))
    if provenance_warns:
        lines.extend([
            "",
            "Provenance: **warning** — the baseline was recorded on another machine "
            "({}); advisory on this feature-branch run `{}`, while a run on "
            "`main`/`release/*` still fails closed. Green here does **not** mean same-host; "
            "see `docs/BENCH.md`.".format(
                "; ".join(escaped(item) for item in mismatches),
                escaped(branch) or "<unknown>"),
        ])
    lines.append("")
    lines.append("Reproduce: `{}`".format(reproduce_command))
    return "\n".join(lines)


FLAKY_CV = 0.35
FLAKY_RERUNS = 3


def flaky_reasons(summary: Optional[Dict[str, Any]]) -> List[str]:
    """Scenarios whose repeat samples vary enough that one aggregate is not evidence.

    The coefficient of variation is computed over the per-scenario ``durations_ms`` the
    runner already records. A suite is rerun twice more (three runs total) and the median of
    the suite metrics is compared with the baseline, so a single noisy run cannot block a
    pull request and a real regression cannot hide behind one lucky run.
    """
    reasons: List[str] = []
    for scenario in (summary or {}).get("scenarios") or []:
        values = [float(item) for item in scenario.get("durations_ms") or []]
        if len(values) < 3:
            continue
        mean = sum(values) / len(values)
        if mean <= 0:
            continue
        variance = sum((value - mean) ** 2 for value in values) / len(values)
        if (variance ** 0.5) / mean > FLAKY_CV:
            reasons.append(str(scenario.get("name") or "<unnamed>"))
    return reasons


def _median(values: List[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def median_summary(summaries: List[Dict[str, Any]],
                   baseline: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """A summary whose aggregate metrics are the median of the three runs.

    Per-scenario timing rows are kept from the first run for context; only the suite-level
    metrics drive the gate. With a baseline the ``gate`` block is recomputed here, because
    the CLI's block was computed from one run and would undo the median.
    """
    first = dict(summaries[0])
    metrics = [item.get("suite_metrics") or {} for item in summaries
               if isinstance(item.get("suite_metrics"), dict)]
    combined: Dict[str, Any] = {}
    for key in ("p50_ms", "p95_ms", "p99_ms", "error_rate"):
        values = [float(metric[key]) for metric in metrics if key in metric]
        if values:
            combined[key] = round(_median(values), 6)
    if "runs" in (metrics[0] if metrics else {}):
        combined["runs"] = int(metrics[0]["runs"])
    if "errors" in (metrics[0] if metrics else {}):
        combined["errors"] = int(metrics[0]["errors"])
    first["suite_metrics"] = combined
    first["pass"] = all(bool(item.get("pass")) for item in summaries)
    if baseline is not None:
        from daythread import bench  # noqa: PLC0415 - only used on the flaky path

        first["gate"] = bench.evaluate_baseline(first, baseline)
    return first


def run_suite_median(suite: str, repeat: int, warmup: int, seed: int,
                     baseline: Optional[Dict[str, Any]] = None,
                     runner: Optional[Callable[..., Any]] = None) -> Dict[str, Any]:
    """Run once; on a flaky measurement rerun to three and return the median."""
    runs = [run_cli(suite, repeat, warmup, seed, runner=runner)]
    reasons = flaky_reasons(runs[0]["summary"])
    if reasons:
        for _ in range(FLAKY_RERUNS - 1):
            runs.append(run_cli(suite, repeat, warmup, seed, runner=runner))
    summaries = [item["summary"] for item in runs if isinstance(item["summary"], dict)]
    if reasons and len(summaries) == FLAKY_RERUNS:
        combined = median_summary(summaries, baseline=baseline)
        return {"command": runs[0]["command"],
                "returncode": 0 if combined["pass"] else 1,
                "summary": combined,
                "stderr": "\n".join(item["stderr"] for item in runs),
                "flaky": reasons, "runs": FLAKY_RERUNS}
    return dict(runs[0], flaky=[], runs=1)


def run_cli(suite: str, repeat: int, warmup: int, seed: int, cwd: Optional[Path] = None,
            runner: Optional[Callable[..., Any]] = None) -> Dict[str, Any]:
    """Run the same command a laptop runs; return its returncode, JSON and stderr."""
    command = [sys.executable, "-m", "daythread", "--json", "bench", "--suite", suite,
               "--repeat", str(repeat), "--warmup", str(warmup), "--seed", str(seed),
               "--baseline"]
    runner = runner or subprocess.run
    proc = runner(command, cwd=str(cwd or REPO_ROOT), capture_output=True, text=True,
                  timeout=1800)
    summary: Any = None
    if proc.stdout.strip():
        try:
            summary = json.loads(proc.stdout)
        except ValueError:
            summary = None
    return {"command": command, "returncode": proc.returncode, "summary": summary,
            "stderr": proc.stderr or ""}


def guard_probes(runner: Callable[..., Dict[str, Any]], tmp_root: Path,
                 suite: str = "safety", real_home: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Prove the scenario guard is live here: each probe must be refused by name.

    ``in_temp_root`` means the scenario's home is under ``tmp_root`` and is neither inside
    the checkout nor inside the runner's real home — passing ``tmp_root`` and ``real_home``
    is what makes that assertion able to fail for the reason it advertises.
    """
    from daythread import bench  # noqa: PLC0415 - only main() and this helper run suites

    scenario = bench.load_scenarios(suite)[0]
    temp_root = Path(tmp_root).resolve()
    real = Path(real_home).resolve() if real_home is not None else None
    results: List[Dict[str, Any]] = []
    for probe in PROBES:
        record = runner(scenario, probe=probe)
        error = str(record.get("error") or "")
        home = Path(str(record.get("home") or ".")).resolve()
        outside_repo = home != REPO_ROOT and REPO_ROOT not in home.parents
        outside_real_home = real is None or (home != real and real not in home.parents)
        in_temp = (home == temp_root or temp_root in home.parents) and (
            outside_repo and outside_real_home)
        results.append({
            "probe": probe,
            "refused": bool(record.get("pass") is False and error.startswith("BenchGuardError")),
            "error": error,
            "home": str(home),
            "in_temp_root": bool(in_temp),
        })
    return results


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
def main(argv: Optional[List[str]] = None) -> int:
    from daythread import bench  # noqa: PLC0415 - main() is what talks to the bench module

    parser = argparse.ArgumentParser(description="Run and gate the Daythread bench suites")
    parser.add_argument("--suite", action="append", choices=SUITES + ("all",),
                        help="repeatable; default every named suite")
    parser.add_argument("--repeat", type=int, default=DEFAULT_REPEAT)
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--branch", default="",
                        help="the ref being measured (PR head, or the branch a push landed on)")
    parser.add_argument("--baseline-changes", default="",
                        help="baseline paths this pull request adds or edits (space/comma "
                             "separated); any path here fails the gate")
    parser.add_argument("--out", default="bench-artifacts")
    parser.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    args = parser.parse_args(argv)

    suites = args.suite or list(SUITES)
    branch = args.branch or os.environ.get("GITHUB_HEAD_REF") or os.environ.get(
        "GITHUB_BASE_REF", "")
    real_home = Path(os.path.expanduser("~")).resolve()
    tmp_home = Path(tempfile.mkdtemp(prefix="bench-gate-home-"))
    os.environ["HOME"] = str(tmp_home)

    baseline_changes = [item for item in
                        (args.baseline_changes or "").replace(",", " ").split() if item]
    out = Path(args.out)
    probes = guard_probes(bench.run_scenario, Path(tempfile.gettempdir()).resolve(),
                          real_home=real_home)
    sections: List[str] = ["## Bench gate", "",
                           "HOME replaced with `{}` for the run.".format(tmp_home), ""]
    payload: Dict[str, Any] = {"probes": probes, "suites": {}, "home": str(tmp_home),
                               "real_home_differs": real_home != tmp_home, "branch": branch,
                               "baseline_changes": baseline_changes,
                               "decided_by": decided_by_label("ok", run_level=True)}
    failed = bool(baseline_changes)
    blocked = False
    if baseline_changes:
        payload["decided_by"] = decided_by_label("baseline_changes", run_level=True)
        sections.extend(["### bench · baselines", "",
                         "Verdict: **FAIL** ({})".format(
                             baseline_changes_failure(baseline_changes)),
                         decided_by_line("baseline_changes", run_level=True), ""])
    for suite in suites:
        path = baseline_path(suite)
        exists = path.is_file()
        decision = missing_baseline(suite, exists)
        if decision["blocked"]:
            blocked = True
            sections.extend(["### bench · {}".format(suite), "",
                             "Verdict: **FAIL CLOSED** ({})".format(decision["message"]),
                             decided_by_line("missing_baseline"), ""])
            payload["suites"][suite] = {"missing_baseline": decision, "pass": False,
                                        "decided_by": decided_by_label("missing_baseline")}
            continue
        baseline: Optional[Dict[str, Any]] = None
        if exists:
            try:
                baseline = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                sections.extend(["### bench · {}".format(suite), "",
                                 "Verdict: **FAIL** (malformed baseline: {})".format(exc),
                                 decided_by_line("malformed_baseline"), ""])
                payload["suites"][suite] = {"malformed_baseline": str(exc), "pass": False,
                                            "decided_by": decided_by_label(
                                                "malformed_baseline")}
                failed = True
                continue
            if not (baseline.get("thresholds") or {}).get("relative_delta"):
                sections.extend([
                    "### bench · {}".format(suite), "",
                    "Verdict: **FAIL** (malformed baseline: no `thresholds.relative_delta`)",
                    decided_by_line("malformed_baseline")])
                payload["suites"][suite] = {"malformed_baseline": "missing thresholds.relative_delta",
                                            "pass": False,
                                            "decided_by": decided_by_label(
                                                "malformed_baseline")}
                failed = True
                continue
        result = run_suite_median(suite, args.repeat, args.warmup, args.seed,
                                  baseline=baseline)
        summary = result["summary"] if isinstance(result["summary"], dict) else {}
        verdict = summary.get("gate")
        passed, decided_by = decide(result["returncode"], verdict, branch, summary=summary)
        failed = failed or not passed
        command = reproduce(suite, args.repeat, args.warmup, args.seed)
        sections.append(render_suite(suite, result["returncode"], verdict, baseline,
                                     command, result["stderr"], branch=branch,
                                     summary=summary))
        if not exists:
            sections.extend(["", "Note: {} — the gate could not run for this suite.".format(
                decision["message"])])
        sections.append("")
        _write_json(out / "bench-{}.json".format(suite), summary)
        payload["suites"][suite] = {"pass": passed, "decided_by": decided_by,
                                    "command": result["command"],
                                    "returncode": result["returncode"], "verdict": verdict,
                                    "missing_baseline": decision, "reproduce": command,
                                    "flaky": result.get("flaky") or [],
                                    "runs": result.get("runs", 1),
                                    "stderr": result["stderr"][-2000:]}

    if not all(item["refused"] and item["in_temp_root"] for item in probes):
        failed = True
        if payload["decided_by"] == "ok":
            payload["decided_by"] = decided_by_label("guard_probe", run_level=True)
        sections.extend(["### guard probes", "",
                         "Verdict: **FAIL** — the scenario guard did not refuse a probe",
                         decided_by_line(payload["decided_by"], run_level=True), ""]
                        + ["- `{}`: {}".format(item["probe"], item["error"] or "ALLOWED")
                           for item in probes]
                        + ["- `{}`: home `{}` is outside the temp root".format(
                            item["probe"], item.get("home") or "<unreported>") for item in probes
                            if not item["in_temp_root"]] + [""])
    payload["pass"] = not failed and not blocked
    _write_json(out / "bench-gate.json", payload)
    text = "\n".join(sections)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    shutil.rmtree(tmp_home, ignore_errors=True)
    if blocked:
        return 2
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())

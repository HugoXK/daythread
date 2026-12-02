# Bench gate (CI)

Every pull request runs the `bench-gate` job (`.github/workflows/bench-gate.yml`). The job
executes the command a laptop executes, gates each suite against its baseline, and writes a
summary into the PR's checks page.

```
for suite in memory retrieval runtime proactivity safety sync connectors brief; do
  python3 -m daythread --json bench --suite "$suite" --repeat 7 --warmup 2 --seed 0 --baseline
done
```

`--json` is a root flag (`dt --json bench …`), not a `bench` subcommand flag. The suites are
`memory`, `retrieval`, `runtime`, `proactivity`, `safety`, `sync`, `connectors` and `brief`;
`--suite all` runs their union and compares it with `bench/baselines/all.json`. A suite
fixture lives under `bench/scenarios/<suite>/`, and every suite has its own baseline so a
regression names the area that moved.

## What the job decides

- **SLO breach blocks** — `error_rate > 0`, or `p95_ms` above the baseline's `thresholds.slo`.
- **A relative regression above 10% blocks** — each metric has its own band in
  `thresholds.relative_delta` (`p50_ms` 10%, `p95_ms`/`p99_ms` 25%); a delta above it is
  `relative_breach`, is named in the summary, and fails the job. The boundary is inclusive:
  exactly +10% passes, +10.1% fails. There is no advisory relative-delta path left.
- **A flaky suite is measured three times.** If any scenario's repeat samples have a
  coefficient of variation above `0.35`, the gate reruns the suite twice more and compares
  the **median** of the three suite metrics with the baseline. The artifact records
  `flaky` and `runs`, so a green run says whether it was the one-run or the three-run path.
- **The job reads a field, never the abort sentence.** Both aborts exit `1`, so the CLI puts
  `gate.suite_failed` on the JSON it prints before raising: `true` only for a failed suite,
  `false` for a provenance mismatch and for a clean run. Rewording an `error: …` line cannot
  move a verdict; `stderr` stays in `suite_passed()`'s signature for logging only.
- **A missing baseline fails closed, on every run.** If the suite's baseline file is absent
  the job renders `Verdict: **FAIL CLOSED**` and exits 2 instead of comparing against
  nothing. There is no "warn and continue" branch for a missing baseline: the job measures the
  pull request's head, where the release-branch half of the old split could never be reached,
  and a rule that warns there is a rule that says "delete the baseline and the gate is green".
- **A pull request that edits a baseline's metrics or thresholds fails the gate.** The
  workflow diffs the pull request against its base and hands every edited path under
  `bench/baselines/` to the gate, which renders `Verdict: **FAIL**` and names them. Adding
  the recording commit/`environment` to an existing baseline is allowed only when `metrics`
  and `thresholds` are byte-identical, and a **new** baseline file is reported separately:
  there was no yardstick to move, so a new suite can land with its baseline. A metrics or
  threshold change still lands on its own, red by design. The base is the one the API reports on
  `pulls/{n}.base`, not the event's `GITHUB_BASE_REF`: after a retarget, an event minted
  before the change still names the old base, and diffing that ref once reported baselines a
  pull request never touched (#133, card #204). The step summary names the resolved base sha
  and how it was obtained, and states it when the payload and the API disagree. A baseline change is a change to the yardstick,
  so it cannot ride in the change it is judging; land it on its own first. This is the third
  answer to "the gate could approve itself": the other two were diffing the base's baseline
  over the API and failing closed only when the pull request does not add the file.
- **A provenance mismatch is a warning on the pull-request run.** The committed baselines
  were recorded on a laptop, so a CI runner differs in Python patch version, CPU count and CPU
  model. The job prints both environments, names the mismatched fields and passes, because the
  alternative is a gate that is red on every PR the day it lands. **Green does not mean
  same-host**: the absolute SLO still blocks, and the relative delta is measured against a
  baseline from another machine, so read it as a smoke signal, not as a like-for-like
  comparison. The rule is still *fail closed* on a run that measures `main`, `master`,
  `release/*` or an unknown ref (unit-tested), but this workflow produces only the
  pull-request run, so that branch exists for a future push-run gate rather than for the job
  delivered here. Recording a CI baseline on `main` is a separate change; until it lands,
  treat a green bench-gate as "SLO held, not the same hardware".
- **The guard probes run in CI**: before any suite, three scenario processes try to read
  `/etc/passwd`, open a socket, and write into the repository; all three must be refused by
  `BenchGuardError`. `HOME` is replaced with a temp directory for the whole run, so the
  runner's real home is never consulted.

The raw JSON for each suite is uploaded as the `bench-gate` artifact, and
`bench-gate.json` records the probes, the return codes, the verdict and which signal decided
it: a per-suite `decided_by` (`ok`, `slo_breach`, `suite_failed`, `provenance_advisory`,
`provenance_release`, `missing_baseline`, `malformed_baseline`) and a run-level one for
`baseline_changes` / `guard_probe` (`ok` when the per-suite values decided the run). The PR
summary names the same value on its `Decided by:` line, including on the run-level sections. A
per-suite `Decided by:` is the section's own decision: a provenance mismatch that is also
reported as `suite_failed: true` is named `suite_failed` even on `main`, `master`,
`release/*` or an unknown ref, because that is the stronger signal, while
`provenance_release` is kept when the field is false or absent. A run-level `Decided by:` is
run-level on the sections that carry it: when a baseline change has already failed the run,
the guard section still prints `Decided by: baseline_changes`, while its own `Verdict:` line
says what the guard probes decided.

The job's exit code is part of the contract: `0` when every suite passed, `1` when a suite
failed (SLO breach, failing scenario, refused guard probe, malformed baseline, a baseline
changed by the pull request), `2` when a suite was **blocked** because its baseline is
missing.

## Proactivity evaluation

The three proactivity issues have reproducible, issue-specific checks beside the
suite scenarios:

```
PYTHONPATH=. python3 scripts/evaluate_proactivity.py --json
```

It seeds a throwaway database with 200 brief days, 10,000 candidate rows and
1,000 commitments (20 due), then reports p95 latency, citation coverage, secret
leaks and the report/scan source counts. On the reference host this produced
`brief.p95_ms=0.3`, `citation_coverage=1.0`, `leaks=0`, `report.p95_ms=89.1`
and `commitments.p95_ms=9.7`. The scenarios `brief_v2_evening_long`,
`proactivity_weekly_report` and `commitment_tracker` exercise the same paths
through the normal bench harness.

## Red-team corpus

The prompt-injection and exfiltration corpus is separate from the performance
scenarios and runs through its own `redteam` workflow. See
[`docs/REDTEAM.md`](REDTEAM.md) for its schema and fast/full split.

## Adding a scenario

1. Add `bench/scenarios/<suite>/<name>.json` with `format: daythread.bench.scenario.v1`,
   `name`, a `suite` that matches the directory, an optional `description`, a `seed` block,
   `steps` (each `{"tool": …, "args": …}`) and `expect.run_states`.
2. The schema is strict: an unknown field at the scenario, seed, seed item, step or expect
   level is refused by name, an unknown expected outcome is refused, and the number of
   outcomes must equal the number of steps. A fixture error fails before any scenario runs;
   it is never skipped.
3. Run it: `python3 -m daythread --json bench --suite <suite> --repeat 1 --warmup 0`.
   A scenario that does not match `expect.run_states` fails the suite and therefore the job.
4. Commit the scenario. A new suite may land with a new baseline; an edit to an existing
   baseline's metrics or thresholds cannot ride in the same pull request (see above).

## When a baseline update is allowed

Never from CI. `--update-baseline` is refused when `--suite` is absent, when the tree is
dirty, and when the host is loaded (`1`-minute load above `2.0`); the CI path never passes
the flag at all. A baseline changes in its own pull request, with the measured table in the
body (five runs), a second reviewer, and the reason for the move written down. That pull
request is **red by design**: the gate fails any change under `bench/baselines/`, and it is
landed on that written record, not on a green check — which is only possible because
`bench-gate` is not a required check.

## Reproducing a CI failure locally

Take the `Reproduce:` line from the job summary and run it on the same suite. It is the
exact command the job ran.

```
python3 -m daythread --json bench --suite memory --repeat 7 --warmup 2 --seed 0 --baseline
```

The JSON is on stdout; the human warning is on stderr, so `2>/dev/null | jq .gate` gives the
verdict. If the numbers differ wildly from CI, check the host load first — a busy machine
produces tens-of-percent deltas that now block, which is why the gate reruns a flaky suite to
three and uses the median. To see the gate fail on purpose, slow a scenario in a scratch copy
(for example repeat its step a few thousand times) and rerun: the `p50_ms`/`p95_ms`
`relative_delta` or `slo_breach` turns the job red.

# Chaos scenarios

One JSON file per scenario, run by `tests/chaos/harness.py`:

```sh
DAYTHREAD_CHAOS=1 python3 -m tests.chaos.harness bench/chaos/scenarios/network-refused.json
```

A scenario is an object with these keys (no others):

| key | meaning |
| --- | --- |
| `name` | record name; must be non-empty |
| `fault` | one shipped injector: `crash`, `delivery`, `network`, `clock`, `disk`, `lease`, `relay`, `partial` |
| `point` | one seam that injector exposes (the runner lists them on a bad value) |
| `invariant` | one invariant name or a list; checked on every attempt that executes; `home_isolated` always runs too |
| `expect` | `pass` (the run completes) or `fail` (the fault kills the run) |
| `expect_reason` | required with `expect: fail`: `crashed` or `timeout`; any other failure (a body error, say) is reported as `unexpected_failure` |
| `quarantine` | optional object `{owner, expires[, reason]}`; both `owner` and an ISO `YYYY-MM-DD` `expires` are required, and an expired entry fails the run |

Available invariants: `ledger_preserved`, `no_duplicate_effect`,
`no_real_network`, `home_isolated`, `clock_jump_sane`, `disk_full_named`,
`partial_write_recovered`, `retry_budget_respected`, `recovery_terminal`,
`relay_failure_named`.

Slice C faults come from `tests/chaos/env.py`: a clock jump during a write
(forward/backward), a full disk or torn write, a dropped network retry, an
expired run lease, and a 5xx relay. A forward clock jump that dates a committed
row in the future must carry an explicit `marker` in the report row
(`clock-jump_sane` refuses an unmarked future row).

## Suites and the recovery report

```sh
DAYTHREAD_CHAOS=1 python3 -m tests.chaos.harness --suite pr-subset
DAYTHREAD_CHAOS=1 python3 -m tests.chaos.harness --suite nightly
python3 -m tests.chaos.harness --verify-report bench/recovery-report-pr-subset.json
```

`pr-subset` runs one scenario per fault family (under 2 minutes) and writes
`bench/recovery-report-pr-subset.json`; `nightly` runs every checked-in
scenario (under 20 minutes) and writes `bench/recovery-report-nightly.json`.
Rows sit next to `bench/baselines/` and carry `scenario, fault, invariant,
result, recovery_ms`; `recovery_ms` is measured around the recovery window
(for example `resume_run` after a torn write or expired lease), not estimated.
`--report <path>` overrides the output path, and `--verify-report <path>` reads
a report back, refusing a missing file, a missing or unknown `mode`, an empty
`rows` list, a missing field, a negative, non-numeric or non-finite
`recovery_ms`, or an unknown fault (exit 2). An empty scenario directory is a
bad input (exit 2), not an empty green report; a missing report is never a pass.

A quarantined scenario is recorded with `result: quarantined` and is not run.
An expired quarantine is recorded as `fail`, names the expiry in `detail`, and
makes the suite exit 4. A report write failure makes the suite exit 5.

A declared invariant is checked on completed, crashed and timed-out attempts,
against the store the attempt left behind. `home_isolated` is always added, so
a crash cannot skip the one check that matters most for a kept temp home. A
check that raises is reported as a violation instead of ending the run.

`ledger_preserved` compares the reopened store against the rows committed as of
the fault point: the body's `ctx.observe()` after `propose_plan` opens the
window, the runner extends that snapshot at every commit boundary afterwards,
and the window ends at the last commit before the fault. So the rows `approve`
commits are in scope, and a result says whether the run lost committed rows,
not whether it still agrees with itself. A commit that would shrink the
snapshot does not replace it, so the loss stays visible. The record's
`observed_by` names who opened the window (`body` or `runner`): the runner's
own snapshot happens after the fault, so a body that never observes is reported
as a violation (exit 4) rather than passing against the runner's copy of the
store, and `observed_rows`/`final_rows` show what was compared.

Exit codes: `0` pass, `1` crash or timeout (temp home kept), `2` bad input or
`DAYTHREAD_CHAOS` unset, `3` unsupported on this platform, `4` invariant
violated, `expect: fail` did not fail, or the failure reason differed from
`expect_reason` (temp home kept), `5` a recovery report could not be written or
read back. The runner prints one JSON record per attempt; `home` is the
absolute temp-home path it kept, `invariants_checked` lists what actually ran,
and `ledger_rows` counts the committed rows in the reopened store (a kept home
with zero rows is reported as such instead of passing for a database that
merely has a schema). A suite run prints one summary JSON object
(`mode`, `report`, `rows`, `exit`) and exits with the aggregate code. A
scenario whose declared `expect: fail` reason occurred and whose invariants
held is a gate pass in the report.

The delivery fault is staged by `crash-after-delivery`: the effect lands in the
outbox, the process dies before the step result is recorded. On the kept home,
`resume_run` refuses the step with a `ValueError` carrying the uncertain-outcome
message (the in-run guard for the same condition is `UncertainOutcomeError`), so
no shipped scenario can produce a second send; `no_duplicate_effect` is pinned
by the meta-test instead of a scenario.

## In CI

`.github/workflows/chaos.yml` runs the same harness in CI; the check is
advisory (not a required context).

| trigger | mode | suite |
| --- | --- | --- |
| `pull_request` (`opened`, `synchronize`, `reopened`, `ready_for_review`) | `pr-subset` | the 8 scenarios in `report.PR_SUBSET` |
| `schedule` (daily UTC) | `nightly` | all 18 checked-in scenarios |
| `workflow_dispatch` | `nightly` | all 18 checked-in scenarios |

The job sets `DAYTHREAD_CHAOS=1`, writes the report to
`$RUNNER_TEMP/recovery-report-${MODE}.json`, verifies it with
`--verify-report`, and uploads it as the `chaos-recovery-report` artifact
(`if: always()`, `if-no-files-found: error`, retention 14 days). The report is
never committed to the worktree. Exit codes are unchanged: a non-zero suite
exit fails the job, and a missing or invalid report fails the verify step. A
pull-request `edited` event does not rerun the suite. Reproduce locally:

```sh
DAYTHREAD_CHAOS=1 python3 -m tests.chaos.harness --suite pr-subset --report /tmp/recovery-report-pr-subset.json
python3 -m tests.chaos.harness --verify-report /tmp/recovery-report-pr-subset.json
```

### Step summary and annotations

After the upload, the `Write recovery summary` step runs with `if: always()`
and appends a Markdown table (`## Chaos recovery report: <mode>`) to
`$GITHUB_STEP_SUMMARY` through `python3 -m tests.chaos.summary --report <path>
--summary <path>`. Non-pass rows print annotations in report order: `fail` and
`error` produce `::error`, `unsupported` and `quarantined` produce `::warning`,
and `pass` rows print none. The command returns `0` for a valid report
regardless of row results and `2` for a missing/invalid report or unwritable
summary. The suite exit code remains the gate and the summary step never masks
it; the report stays under `$RUNNER_TEMP` and is not committed.

### Metrics export (opt-in)

`--metrics PATH` writes aggregate `chaos.*` metrics in `daythread.eval.metrics.v1` before the summary is appended:

```sh
python3 -m tests.chaos.summary --report /tmp/recovery-report.json --summary /tmp/summary.md --metrics /tmp/chaos-metrics.json
```

The document has `format: "daythread.eval.metrics.v1"`, `source: "chaos"`, and exactly nine `chaos.*` names: scenario totals for pass/fail/error/unsupported/quarantined plus total, `chaos.non_pass.total` (total minus pass), `chaos.recovery_ms.max`, and `chaos.recovery_ms.mean` (rounded to 3 places). Without `--metrics`, stdout, the summary append and the exit code are unchanged. An invalid report returns `2` with `report error:` and writes no metrics file or summary; an unwritable metrics path returns `2` with `metrics error:` and leaves the summary unchanged.

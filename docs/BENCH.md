# Bench gate (CI)

Every pull request runs the `bench-gate` job (`.github/workflows/bench-gate.yml`). The job
executes the command a laptop executes, gates each suite against its baseline, and writes a
summary into the PR's checks page.

```
python3 -m daythread --json bench --suite memory --repeat 7 --warmup 2 --seed 0 --baseline
python3 -m daythread --json bench --suite safety --repeat 7 --warmup 2 --seed 0 --baseline
```

`--json` is a root flag (`dt --json bench …`), not a `bench` subcommand flag, and there is no
`--suite all`: the suites are `memory` and `safety`, each with its own baseline file.

## What the job decides

- **SLO breach blocks** — `error_rate > 0`, or `p95_ms` above the baseline's `thresholds.slo`.
- **Relative delta is advisory** — a delta above `thresholds.relative_delta` is named in the
  summary and does not fail the job.
- **A missing baseline fails closed on a release-branch run** (`main`, `master`,
  `release/*`, or an unknown ref) and only warns on a feature-branch run. What counts is the
  ref the job measures, not the branch the pull request will merge into.
- **A provenance mismatch is a warning on a pull-request run and fail-closed on a release-branch run.**
  The committed baselines were recorded on a laptop, so a CI runner differs in Python patch
  version, CPU count and CPU model. On a pull request the job prints both environments, names
  the mismatched fields and passes, because the alternative is a gate that is red on every PR
  the day it lands. **Green does not mean same-host**: the absolute SLO still blocks, and the
  relative delta is measured against a baseline from another machine, so read it as a smoke
  signal, not as a like-for-like comparison. A run on `main`, `master`, `release/*` or an
  unknown ref keeps the old rule and fails closed on any mismatch: the job measures the
  branch in `github.head_ref` on a pull request and `github.ref_name` on a push, so a PR into
  `main` is a feature run while a merge onto `main` is a release run. The same argument drives
  the missing-baseline rule. Recording a CI baseline on `main` is a separate change; until it
  lands, treat a green bench-gate as "SLO held, not the same hardware".
- **The guard probes run in CI**: before any suite, three scenario processes try to read
  `/etc/passwd`, open a socket, and write into the repository; all three must be refused by
  `BenchGuardError`. `HOME` is replaced with a temp directory for the whole run, so the
  runner's real home is never consulted.

The raw JSON for each suite is uploaded as the `bench-gate` artifact, and
`bench-gate.json` records the probes, the return codes and the verdict.

The job's exit code is part of the contract: `0` when every suite passed, `1` when a suite
failed (SLO breach, failing scenario, refused guard probe, malformed baseline), `2` when a
suite was **blocked** because its baseline is missing on a release base branch.

## Adding a scenario

1. Add `bench/scenarios/<suite>/<name>.json` with `format: daythread.bench.scenario.v1`,
   `name`, `suite`, a `seed` block, `steps` (each `{"tool": …, "args": …}`) and
   `expect.run_states`.
2. Run it: `python3 -m daythread --json bench --suite <suite> --repeat 1 --warmup 0`.
   A scenario that does not match `expect.run_states` fails the suite and therefore the job.
3. Commit the scenario. **Do not** commit a new baseline in the same pull request unless the
   card says so: the CI gate compares against the committed baseline, so a new scenario plus
   a new baseline is self-approving.

## When a baseline update is allowed

Never from CI. `--update-baseline` is refused when `--suite` is absent, when the tree is
dirty, and when the host is loaded (`1`-minute load above `2.0`); the CI path never passes
the flag at all. A baseline changes in its own pull request, with the measured table in the
body (five runs), a second reviewer, and the reason for the move written down.

## Reproducing a CI failure locally

Take the `Reproduce:` line from the job summary and run it on the same suite. It is the
exact command the job ran.

```
python3 -m daythread --json bench --suite memory --repeat 7 --warmup 2 --seed 0 --baseline
```

The JSON is on stdout; the human warning is on stderr, so `2>/dev/null | jq .gate` gives the
verdict. If the numbers differ wildly from CI, check the host load first — a busy machine
produces tens-of-percent deltas that the advisory band reports and does not block. To see the
gate fail on purpose, slow a scenario in a scratch copy (for example repeat its step a few
thousand times) and rerun: the `p95_ms` `slo_breach` turns the job red.

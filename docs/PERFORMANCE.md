# Performance profiles and query-plan gates

`dt profile run <scenario> --json` runs one Daythread Bench scenario in a
throwaway home (the same fixture runner as `dt bench --suite`) and reports what
that child process actually consumed:

| Field | Meaning |
| --- | --- |
| `wall_ms` | wall time for the whole child, from process start through exit (interpreter start, imports, scenario, teardown) |
| `scenario_ms` | the child's own scenario clock, after imports and before exit; kept separate from `wall_ms` |
| `cpu_ms` | child user + system CPU from `getrusage(RUSAGE_SELF)` |
| `rss_mb` | child peak RSS from `ru_maxrss`, normalised to MiB |
| `alloc_peak_mb` | `tracemalloc` peak while the scenario's steps execute, started after fixture seeding so fixture allocation is not counted |
| `query_plans` | `EXPLAIN QUERY PLAN` for every hot statement |
| `checks` | `scenario`, `query_plan`, and `rss` verdicts |

`wall_ms` and `scenario_ms` measure different windows on purpose. `wall_ms` is
the parent's clock around the child process, so it includes the interpreter
start and imports that `cpu_ms` also covers; `scenario_ms` starts later and is
only useful for comparing scenario work. `wall_ms` is never the scenario span.
`dt bench --suite` samples that same child span (`scenario_ms`), so a suite
percentile stays comparable with a baseline and interpreter start cannot be
read as a regression; a child that reports no scenario clock falls back to
its whole-child wall.

A scenario path or a scenario name from `bench/scenarios/` is accepted, for
example:

```sh
dt profile run bench/scenarios/memory/memory-smoke.json --json
dt profile run memory-smoke
```

## What fails the profile

`pass` is true only when the scenario itself passed **and** every hot statement
in `daythread/perf.py` used its required index. The statements mirror the read
paths in memory, connectors, scheduler, and commitments; each one names the
index it must use. Dropping that index (or changing the query so SQLite stops
choosing it) turns `checks.query_plan` false and the command exits non-zero.

The plan text is recorded; parameter values are not. Statements are module
constants with `?` placeholders, so a profile never contains a fact value, a
task id, or a query parameter.

## RSS on unsupported platforms

`ru_maxrss` is read through `resource`. On a platform without `resource`
(Windows), `rss_mb` is `null`, `rss_supported` is false, and `checks.rss` is
`null` — explicitly unsupported, never a silent pass. `cpu_ms` follows the
same rule because it also comes from `getrusage`.

`alloc_peak_mb` is different: it comes from `tracemalloc`, which is portable
and available on Windows too, so it is a number on every supported platform.
Only `cpu_ms`, `rss_mb`, `rss_supported`, and `checks.rss` change on Windows.

## Baselines and thresholds

`dt profile run <scenario> --repeat N --json` runs the profile N times
(default 3) and reports the median of `wall_ms`, `scenario_ms`, `cpu_ms`,
`rss_mb` and `alloc_peak_mb`, with every run's metrics kept in `runs`. `p95_ms`
is the nearest-rank p95 over the scenario's measured steps from all runs, so
interpreter start and imports do not dominate it. The samples travel from the
scenario child to the profile document in **`durations_ms`**, the list from the
last run — `runs` keeps metrics, not samples — so:
`null` means the child did not collect them (the profiling child did not run),
`[]` means it collected them and the scenario has no measured steps. Both block;
the verdict names which one it was (`unmeasured` or `no_steps`) so a red gate
can be read without guessing.

`bench/baselines/perf.json` records one entry per gated scenario:

| scenario | p95_ms | rss_mb |
| --- | --- | --- |
| `memory-smoke` | 465.6 | 31.87 |
| `runtime_writes` | 398.7 | 31.38 |
| `retrieval_recall` | 393.9 | 31.71 |

Record or refresh one entry, on an idle machine and a clean tree:

```bash
dt profile run memory-smoke --repeat 3 --update-baseline
```

It rewrites only that scenario, and refuses a dirty tree, a busy host or a
provenance mismatch (`seed`, `repeat`, `warmup`, Python, platform, CPU count and
model). It also refuses the profile itself when it is not a usable reference: a
failed `checks` entry (`scenario`, `query_plan`, `rss`), or a metric with no
measurement (`p95_ms` from a run with no sampled steps, `rss_mb` on a host where
RSS is unsupported), stops the command before anything is written, so
`perf.json` never gains a `null` the loader would then reject.

Record on `main` and commit the file. `perf-gate` refuses a pull request that
edits an existing `bench/baselines/perf.json`, so the recording run belongs on
`main`, not on the branch that is being reviewed.

`perf-gate` is its own workflow, so it is not part of the `ci-ok` aggregate in
`.github/workflows/ci.yml`; while the protected contexts do not name it, a red
`perf-gate` does not block a merge by itself. Treat a red run as a review
blocker anyway, and do not describe the gate as merge-blocking until the Lead
adds it to the protected contexts.

When an entry exists, a profile prints a verdict per metric and exits
non-zero if `p95_ms` is more than 10% above the baseline, `rss_mb` more than
15% above it, or a hot statement lost its index. A metric the run could not
measure (no step samples, or RSS unsupported) is `unsupported` and blocks; it
is never written as `0.0`, which would read as a pass.

The bands are compared like for like. `p95_ms` is a property of the machine
that recorded it, so on the recording host it blocks against the recorded
number, and on another host it blocks against a **runner ceiling** of
`baseline x (1 + band)`: the run's **environment** fingerprint (`python`,
`platform`, `cpu_count`, `cpu_model`) decides which comparison applies, and an
over-band p95 is never demoted to a warning just because the host differs — the
CI gate itself runs off-host. A different `--repeat`, `seed` or `warmup` is a
parameter, not a host: it is reported in `run_parameters` and never demotes a
p95 regression to a warning.

`rss_mb` is host-dependent too, for a different reason (interpreter build and
allocator), so it is judged two ways. On the recording host the 15% band
decides. On another host the band is not comparable, and the run is judged
against the absolute ceiling `thresholds.rss_absolute_mb` (200 MB): above it
blocks, below it warns, and a baseline that carries no ceiling is
`unsupported_off_host` and blocks. The recorder's laptop number is therefore
never a pass condition on a different machine.

The canonical recording is the CI image; `bench/baselines/perf.json` names the
host its numbers came from in `recorded_on`, and the checked-in values are the
recorded laptop until the runner re-records them. A missing baseline file fails
closed on a release branch and warns on a feature branch; a baseline that has no
entry for the scenario follows the same decision instead of announcing the
warning and then failing anyway.

### Recording the runner baseline

A baseline whose `environment.platform` is `darwin-x86_64` cannot gate the
`ubuntu-22.04` runner by its absolute numbers, so there the 10% p95 band is
enforced as a runner ceiling and `rss_mb` is judged against the absolute
ceiling. Recording the runner's own numbers on `main` makes both bands relative
again, which is tighter than the derived ceiling: it is the intended end state,
not a prerequisite for the gate to block. Replacing the laptop numbers is a
`main` operation, not a pull request, because the gate refuses any PR that
edits an already-recorded `perf.json` (a PR must not lower its own bar).

- Who: a maintainer with push rights on `main`.
- Where: a host matching `.github/workflows/perf-gate.yml` — `ubuntu-22.04`,
  Python 3.12, the same checkout of `main`.
- How: on a clean tree at the tip of `main`,
  `python -m daythread profile run <scenario> --repeat 3 --update-baseline` for
  each of `memory-smoke`, `runtime-writes` and `retrieval-recall`, then commit
  the resulting `bench/baselines/perf.json` straight to `main`. The command
  refuses a provenance mismatch, so it cannot silently blend two hosts.
- When: whenever a graded scenario changes shape, and after a runner image or
  Python bump. Until that happens the runner is graded by the p95 runner ceiling
  and the absolute RSS ceiling, never by the recorder's absolute numbers.

`.github/workflows/perf-gate.yml` profiles `memory-smoke`, `runtime-writes` and
`retrieval-recall` on every pull request, keeps every scenario's JSON for 14
days, and refuses a pull request that edits an already-recorded `perf.json`.

## Artifacts and retention

Profiles are printed to stdout and the CI gate uploads them as a `perf-gate`
artifact with `retention-days: 14`. They contain plan text and SQL, but not row
contents; the throwaway home and its database are deleted once the plans are
read, and are never referenced in the JSON. A failed profile reports a stable
error with the temp path replaced by `<temp-home>`, so the JSON can be shared
without leaking a host path.

Profiled children get a larger default timeout than plain bench runs (30 s
instead of 5 s), because tracing and interpreter start can overshoot the
normal budget on a slow filesystem without the scenario being unhealthy. A
scenario's own `timeout_ms` still wins.

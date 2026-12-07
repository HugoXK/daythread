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

This first slice measures and gates query plans; it does not yet compare
against a stored timing baseline. The intended gate from #126 is a median of
three runs with p95 regression >10%, RSS growth >15%, or a missing index
blocks. `bench/baselines/perf.json`, the endpoint latency harness, the CI
`perf-gate` job, and the nightly run remain open in that issue.

## Artifacts and retention

Profiles are stdout-only today. They contain plan text and SQL, but not row
contents; the throwaway home and its database are deleted once the plans are
read, and are never referenced in the JSON. A failed profile reports a stable
error with the temp path replaced by `<temp-home>`, so the JSON can be shared
without leaking a host path. A future cProfile/flamegraph artifact must be
uploaded with short retention and must not contain parameter values.

Profiled children get a larger default timeout than plain bench runs (30 s
instead of 5 s), because tracing and interpreter start can overshoot the
normal budget on a slow filesystem without the scenario being unhealthy. A
scenario's own `timeout_ms` still wins.

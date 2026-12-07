# Performance profiles and query-plan gates

`dt profile run <scenario> --json` runs one Daythread Bench scenario in a
throwaway home (the same fixture runner as `dt bench --suite`) and reports what
that child process actually consumed:

| Field | Meaning |
| --- | --- |
| `wall_ms` | wall time for the whole child, including interpreter start |
| `cpu_ms` | child user + system CPU from `getrusage(RUSAGE_SELF)` |
| `rss_mb` | child peak RSS from `ru_maxrss`, normalised to MiB |
| `alloc_peak_mb` | `tracemalloc` peak while the scenario executes |
| `query_plans` | `EXPLAIN QUERY PLAN` for every hot statement |
| `checks` | `scenario`, `query_plan`, and `rss` verdicts |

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
(Windows), `rss_mb` and `alloc_peak_mb` are `null`, `rss_supported` is false,
and `checks.rss` is `null` — explicitly unsupported, never a silent pass.
`cpu_ms` follows the same rule.

## Baselines and thresholds

This first slice measures and gates query plans; it does not yet compare
against a stored timing baseline. The intended gate from #126 is a median of
three runs with p95 regression >10%, RSS growth >15%, or a missing index
blocks. `bench/baselines/perf.json`, the endpoint latency harness, the CI
`perf-gate` job, and the nightly run remain open in that issue.

## Artifacts and retention

Profiles are stdout-only today. They contain plan text and SQL, but not row
contents; the temp home is removed by the operating system's temp cleanup and
is never referenced in the JSON. A future cProfile/flamegraph artifact must be
uploaded with short retention and must not contain parameter values.

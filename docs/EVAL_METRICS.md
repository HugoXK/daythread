# Evaluation metrics

This document describes observability for the offline evaluation scripts. It is
extended by the `area:bench` eval-observability cards; each section is owned by
the card that introduced it.

## Memory quality baseline drift

`scripts/evaluate_memory.py` can compare a run with a pinned baseline. The
feature is opt-in: without `--baseline`, the JSON result has no `drift` key, the
human output is unchanged, and the exit code is unchanged.

### Baseline schema

`bench/baselines/memory-quality.json` uses format
`daythread.memory_eval.baseline.v1`:

```json
{
  "format": "daythread.memory_eval.baseline.v1",
  "version": 1,
  "git_sha": "<visible base commit>",
  "seed": 0,
  "command": "PYTHONPATH=. python3 scripts/evaluate_memory.py --json --labels bench/labels/memory --seed 0",
  "families": {
    "extraction": {"precision": 1.0, "recall": 1.0, "f1": 1.0},
    "retrieval": {
      "mrr": 0.9199999999999999,
      "ndcg_at_10": 0.8866911666161255,
      "recall_at_10": 0.9
    },
    "conflicts": {"precision": 1.0, "recall": 1.0, "f1": 1.0},
    "deletion": {"deletion_recall": 1.0},
    "temporal": {"temporal_exactness": 1.0}
  }
}
```

The 11 tracked scalar quality metrics are:

- `extraction`: `precision`, `recall`, `f1`
- `retrieval`: `mrr`, `ndcg_at_10`, `recall_at_10`
- `conflicts`: `precision`, `recall`, `f1`
- `deletion`: `deletion_recall`
- `temporal`: `temporal_exactness`

Counts, `gate_failed`, and `host` are not tracked. The baseline stores full
JSON float precision. It is a pinned snapshot: the runner never writes or
auto-updates it. A change that intentionally moves a tracked metric requires a
reviewed baseline change.

### Running the drift gate

```sh
PYTHONPATH=. python3 scripts/evaluate_memory.py --json \
  --labels bench/labels/memory --seed 0 \
  --baseline bench/baselines/memory-quality.json --drift-tolerance 0.0
```

`--drift-tolerance FLOAT` defaults to `0.0` and must be non-negative and finite.
For each selected family (`--family` restricts the comparison to that subset)
and each tracked key, the result reports:

```json
"drift": {
  "tolerance": 0.0,
  "families": {
    "retrieval": {
      "mrr": {
        "baseline": 0.9199999999999999,
        "current": 0.9199999999999999,
        "delta": 0.0,
        "drifted": false
      }
    }
  }
}
```

`delta` is `round(current - baseline, 6)`. The drift rule is
`abs(current - baseline) > tolerance` at that reported precision: a delta equal
to the tolerance passes, and only a strictly greater delta drifts. If any
tracked key drifts, `"baseline_drift"` is appended to `gate.failures`,
`gate.passed` becomes `false`, and the process exits `1`. Otherwise the
existing gate failures decide the exit code.

In human mode (no `--json`), a run with a baseline ends with one extra line:

```text
drift: passed
```

or

```text
drift: failed: retrieval.mrr,extraction.f1
```

### Exit 2 input errors

These input errors print `baseline error: <message>` on stderr and exit `2`
without writing a JSON result to stdout:

- baseline file missing or unreadable, or malformed JSON;
- wrong `format` or `version`, or a non-mapping `families`;
- an unknown or missing family, or a missing family entry in a selected
  `--family` subset;
- a tracked metric missing, non-numeric, boolean, `None`, NaN, or infinite;
- a negative or non-finite `--drift-tolerance`.

Unknown extra keys inside a family mapping are ignored. A valid baseline exits
`0` when there are no gate failures (a baseline drift failure exits `1`).

## Flat metrics document (`daythread.eval.metrics.v1`)

`scripts/evaluate_memory.py` can export a flat metric document with
`--metrics-out PATH`. It is an opt-in report, not a gate: without the flag the
command's stdout, files, and exit code are unchanged, and the flag never changes
the eval exit code except when the export itself fails (see below).

```sh
PYTHONPATH=. python3 scripts/evaluate_memory.py --json \
  --labels bench/labels/memory --seed 0 \
  --metrics-out /tmp/memory-metrics.json
```

The file is UTF-8 JSON with sorted keys and a trailing newline:

```json
{
  "format": "daythread.eval.metrics.v1",
  "source": "memory",
  "metrics": {
    "memory.eval.conflicts.f1": 1.0,
    "memory.eval.conflicts.precision": 1.0,
    "memory.eval.conflicts.recall": 1.0,
    "memory.eval.deletion.deletion_recall": 1.0,
    "memory.eval.extraction.f1": 1.0,
    "memory.eval.extraction.precision": 1.0,
    "memory.eval.extraction.recall": 1.0,
    "memory.eval.retrieval.mrr": 0.9199999999999999,
    "memory.eval.retrieval.ndcg_at_10": 0.8866911666161255,
    "memory.eval.retrieval.recall_at_10": 0.9,
    "memory.eval.temporal.temporal_exactness": 1.0
  }
}
```

The closed name set is the same 11 tracked rate metrics as the baseline drift
section:

- `memory.eval.extraction.precision`, `.recall`, `.f1`
- `memory.eval.retrieval.mrr`, `.ndcg_at_10`, `.recall_at_10`
- `memory.eval.conflicts.precision`, `.recall`, `.f1`
- `memory.eval.deletion.deletion_recall`
- `memory.eval.temporal.temporal_exactness`

Every value is a finite JSON number; counts, booleans, and `host` are not
exported. `--family` limits the document to the selected families' names.

The document is written whenever metrics were produced, before the eval exit
code is returned, so a gate-failing run (`deletion_gate` or
`non_deterministic_replay`, exit `1`) still leaves the document for trend tools
and CI annotations. `--json` stdout is unchanged and the document goes only to
the file. A labels/input error (`labels error:`, exit `2`) writes no document. An
unwritable or invalid `--metrics-out` path prints `metrics error: <message>` on
stderr, exits `2` without a traceback, and takes precedence over an eval gate
failure.

## Trend report (`scripts/eval_trend.py`)

`scripts/eval_trend.py` compares two `daythread.eval.metrics.v1` documents. It
is report-only: no threshold, gate, or CI wiring. Both inputs are read-only.

```sh
PYTHONPATH=. python3 scripts/eval_trend.py --baseline /tmp/a.json --current /tmp/b.json --json
```

Both inputs must be UTF-8 JSON objects with `format`
`daythread.eval.metrics.v1`, the same non-empty `source`, a non-empty `metrics`
mapping of dotted names to finite JSON numbers, and equal metric-name sets.
Missing/unreadable files, malformed JSON, non-object roots, wrong `format`,
empty or mismatched `source`, missing/mismatched names, non-mapping or empty
`metrics`, booleans, strings, null, NaN, infinity, and non-dotted names print
`trend error: <message>` on stderr, exit `2`, and leave stdout empty.

For each name in sorted order, `delta` is `round(current - baseline, 6)` and
`direction` is `up` when `delta > 0`, `down` when `delta < 0`, and `flat` when
`delta == 0`. `--json` prints one sorted JSON object with a trailing newline:

```json
{
  "format": "daythread.eval.trend.v1",
  "source": "memory",
  "metrics": {
    "memory.eval.retrieval.mrr": {"baseline": 0.9199999999999999, "current": 0.9, "delta": -0.02, "direction": "down"}
  }
}
```

Without `--json`, each metric is one line:
`<name>: <baseline> -> <current> (delta <delta>, <direction>)`. Valid input
always exits `0`; there is no exit `1`.

## Chaos metrics writer (`tests.chaos.summary --metrics`)

The chaos summary command can write one `daythread.eval.metrics.v1` document:

```sh
python3 -m tests.chaos.summary --report /tmp/recovery-report.json --summary /tmp/summary.md --metrics /tmp/chaos-metrics.json
```

`format` is `daythread.eval.metrics.v1`, `source` is `chaos`, and `metrics`
contains exactly these nine finite JSON numbers, sorted by key:

- `chaos.scenarios.total`, `chaos.scenarios.pass`, `chaos.scenarios.fail`
- `chaos.scenarios.error`, `chaos.scenarios.unsupported`, `chaos.scenarios.quarantined`
- `chaos.non_pass.total`, `chaos.recovery_ms.max`, `chaos.recovery_ms.mean`

`chaos.non_pass.total` is total minus pass; `chaos.recovery_ms.mean` is rounded
to 3 places. The document is UTF-8 JSON with `indent=2`, sorted keys and a
trailing newline. Validation runs first: an invalid report prints
`report error: <message>` and exits `2` without a metrics file or summary
change. With a valid report, the metrics file is written before the summary is
appended; an unwritable metrics path prints `metrics error: <message>`, exits
`2`, and leaves the summary unchanged. Without `--metrics` the command's
stdout, summary and exit code are unchanged. This is report-only; the harness,
report format and workflow do not change.

## Proactivity CI annotations

`.github/workflows/proactivity-eval.yml` runs
`python3 scripts/eval_annotate.py --kind proactivity-quality --report "$RUNNER_TEMP/proactivity-eval-${MODE}.json"`
in an `if: always()` step after evaluation and before artifact upload. It adds no
action or permission and leaves the runner, gates, report format, artifact, and
exit codes unchanged.

The renderer accepts only `daythread.proactivity_quality.v1`: non-empty `stream`
and `strategies` with finite `precision_at_anchor` (nullable), `recall_must`, `fp_per_day`,
`interruption_cost`, `budget_violations`, and `coverage`, plus a `gate` with boolean
`passed` and `failures` mapping known strategies to lists of non-empty names; names
are unrestricted (including `baseline_drift`) and render unchanged. Invalid input
prints `annotation error: <message>` on stderr, exits `2`, and leaves stdout empty.

Output is deterministic: `::error title=proactivity-eval (<strategy>)::<failure>`
per failure (sorted strategy, report order), then
`::notice title=proactivity-eval (<stream> / <strategy>)::... gate=<passed|failed>`
per sorted strategy. Numbers use JSON number text; missing precision is `null`.
`%`, CR, and LF become `%25`, `%0D`, `%0A`; titles also escape `:` and `,`.
A valid report exits `0` even when `gate.passed` is false; annotations do not
replace the evaluation gate.

## Proactivity writer

`scripts/evaluate_proactivity_quality.py` can export the flat document with
`--metrics-out PATH`. It is opt-in: without the flag, the command's stdout,
files, and exit code are unchanged, and the flag never changes the eval exit
code except when the export itself fails.

```sh
PYTHONPATH=. python3 scripts/evaluate_proactivity_quality.py \
  --stream bench/streams/proactivity/stream-ci.json --strategy both --seed 0 \
  --json --metrics-out /tmp/proactivity-metrics.json
```

The file is UTF-8 JSON with sorted keys and a trailing newline:

```json
{
  "format": "daythread.eval.metrics.v1",
  "source": "proactivity",
  "metrics": {
    "proactivity.eval.stream-ci.bandit.budget_violations": 0,
    "proactivity.eval.stream-ci.bandit.coverage": 1.0,
    "proactivity.eval.stream-ci.bandit.fp_per_day": 0.0,
    "proactivity.eval.stream-ci.bandit.interruption_cost": 0.0,
    "proactivity.eval.stream-ci.bandit.precision_at_anchor": 1.0,
    "proactivity.eval.stream-ci.bandit.recall_must": 1.0,
    "proactivity.eval.stream-ci.static.budget_violations": 0,
    "proactivity.eval.stream-ci.static.coverage": 1.0,
    "proactivity.eval.stream-ci.static.fp_per_day": 0.0,
    "proactivity.eval.stream-ci.static.interruption_cost": 0.0,
    "proactivity.eval.stream-ci.static.precision_at_anchor": 1.0,
    "proactivity.eval.stream-ci.static.recall_must": 1.0
  }
}
```

The closed name set is, for each selected strategy, the six metrics
`precision_at_anchor`, `recall_must`, `fp_per_day`, `interruption_cost`,
`budget_violations`, and `coverage`, named
`proactivity.eval.<stream>.<strategy>.<metric>`; `<stream>` is the stream's
`name`. `--strategy static` and `--strategy bandit` export the six names for
that strategy only; `--strategy both` exports both sets (12 names). `counts` and
`comparison` are not exported.

`precision_at_anchor` is the only nullable metric. When it is `null` (no
labelled anchors), its name is omitted from the document entirely; no
placeholder or skipped list is emitted. Every other value is a finite JSON
number.

The document is written whenever metrics were produced, before the eval exit
code is returned, so a gate-failing run (including `baseline_drift`, exit `1`)
still leaves the document for trend tools and CI annotations. Input errors
(`stream error:`, `gate error:`, `baseline error:`, exit `2`) write no document.
`--json` stdout is unchanged and the document goes only to the file. An
unwritable or invalid `--metrics-out` path prints `metrics error: <message>` on
stderr, exits `2` without a traceback, and takes precedence over an eval gate
failure.

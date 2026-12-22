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

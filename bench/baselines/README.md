# Benchmark baselines

This directory holds pinned baseline JSON snapshots used by offline benchmark
runners. `proactivity-quality.json` is the reference snapshot for the
proactivity quality runner (`scripts/evaluate_proactivity_quality.py`). The
other baseline files are owned by their own runners and are unchanged here.

## Baseline schema

`bench/baselines/proactivity-quality.json` has:

- `format`: `daythread.proactivity_quality.baseline.v1`
- `version`: baseline schema version (`1`)
- `git.sha`: the commit the snapshot was recorded on
- `seed`: the runner seed used for the snapshot (`0`)
- `command`: the informational command that produced the snapshot
- `streams[stream][static|bandit]`: the six tracked metrics
  `precision_at_anchor`, `recall_must`, `fp_per_day`, `interruption_cost`,
  `budget_violations`, `coverage`
- `streams[stream]`: `delta`, `ci95`, `gate`, `replay_identical` at the same
  level as `static` and `bandit`

The tracked keys are `DRIFT_KEYS` in the runner. `counts` is not tracked,
because the pinned baseline does not carry it.

## Drift gate

Compare a live run against the baseline with:

```sh
PYTHONPATH=. python3 scripts/evaluate_proactivity_quality.py \
  --stream bench/streams/proactivity/stream-8weeks.json \
  --strategy both --seed 0 \
  --baseline bench/baselines/proactivity-quality.json \
  --drift-tolerance 0.0 --json
```

`--baseline PATH` and `--drift-tolerance FLOAT` (default `0.0`) are opt-in; without
`--baseline` the runner's output and exit codes are unchanged.

For every tracked key the JSON report carries `drift`:

```json
{
  "tolerance": 0.0,
  "strategies": {
    "static": {
      "precision_at_anchor": {
        "baseline": 1.0,
        "current": 1.0,
        "delta": 0.0,
        "drifted": false
      }
    }
  }
}
```

`delta` is `current - baseline` rounded to 6 decimal places. The drift check
uses that rounded delta: a metric drifts only when `abs(delta) > tolerance`;
a reported delta equal to the tolerance passes (`drifted: false`). When any
tracked key in a chosen strategy drifts,
`baseline_drift` is appended to `gate.failures[<strategy>]`, `gate.passed` is
`false`, the runner exits `1`, and stderr prints
`gate failure (<strategy>): ..., baseline_drift`.

Exit `2` is an input error: a negative or non-finite `--drift-tolerance`, a
missing or unreadable baseline file, malformed JSON, a wrong `format`, a
non-mapping `streams`, a stream or chosen strategy missing from the baseline, a
missing/boolean/non-numeric/non-finite tracked baseline metric, or a current
tracked metric that is undefined (for example precision with no deliveries) or
not a finite number. Each prints `baseline error: <message>` on stderr and no
report on stdout.

The baseline is a pinned snapshot and is never written or auto-updated by the
runner or its tests. Refresh it intentionally in its own change by re-recording
the `--json` output for the new `git.sha`.

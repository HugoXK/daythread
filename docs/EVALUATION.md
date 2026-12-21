# Evaluation workflows

Evaluation workflows are advisory: they do not replace `bench-gate` or any
required check, and they never block a merge on their own.

## Memory quality evaluation workflow

The memory quality runner is wired into `.github/workflows/memory-eval.yml`.
The workflow is advisory and read-only (`contents: read`), uses the SHA-pinned
checkout, setup-python and upload-artifact actions, and runs the documented
runner command without any install step.

| Trigger | Mode | Families | Notes |
| --- | --- | --- | --- |
| `pull_request` (`opened`, `synchronize`, `reopened`, `ready_for_review`) | `ci` | `extraction,retrieval,conflicts,deletion` | PR subset |
| `schedule` (`17 4 * * *` UTC) | `nightly` | `extraction,retrieval,conflicts,deletion,temporal` | full five-family run |
| `workflow_dispatch` | `nightly` | `extraction,retrieval,conflicts,deletion,temporal` | full five-family run |

The run step executes:

```sh
PYTHONPATH=. python3 scripts/evaluate_memory.py --json --labels bench/labels/memory --family "$FAMILIES" --seed 0
```

The runner's stdout JSON is redirected to `$RUNNER_TEMP/memory-eval-${MODE}.json`.
Exit codes are `0` when metrics are produced, the gate passed and
`replay_identical` is true, `1` on a metric exception, gate failure or
non-deterministic replay, and `2` on an invalid label file or empty `--family`.
The deletion hard gate runs in both modes; only `temporal` is nightly-only.
The report is uploaded as the `memory-eval-report` artifact from
`${{ runner.temp }}/memory-eval-*.json` with a 14-day retention and is never
committed to the repository.

See [docs/BENCH.md](BENCH.md) for the runner command, label schema, metrics and
exit codes.

# Testing

`make test` runs the suite with the standard library: everything except the
type-gate tests, which skip unless the `dev` extra (the pinned checker) is
installed, so a bare checkout stays green. `make ci` adds lint and a
byte-compile pass; `make coverage` writes the report. `make typecheck` runs the
incremental static type gate described below, and the `typecheck` CI job
installs the dev extra, so a missing checker fails the pipeline instead of
skipping there.

## Static type gate (`make typecheck`)

The six core modules — `memory`, `runtime`, `policy`, `ledger`, `server`, and
`models` — are checked by mypy; the rest of the repository is not, yet. The
checker is a dev-only dependency pinned to an exact version in `pyproject.toml`
(`.[dev]`), and `[tool.mypy]` grows strictness per module: `ledger` already
enforces `disallow_untyped_defs`, while the others start with
`check_untyped_defs` and a checked-in baseline.

```sh
python3 -m pip install -e ".[crypto,dev]"
make typecheck
```

`mypy-baseline.txt` records tolerated errors as
`<file>:<line>:<error-code>  # owner=<login> issue=<issue>`. The gate
(`scripts/type_gate.py`) fails in both directions: a reported error missing from
the baseline is new, and a baseline entry that mypy no longer reports is stale.
One known limitation: entries are unique per `(file, line, code)`, so two
genuinely identical errors on the same line cannot both be recorded — such a
pair must be fixed, or split by changing the code so the errors differ. The
gate's configuration failures exit 2; `tests/test_type_gate.py` pins the
baseline-parsing cases (missing file, missing owner/issue, malformed line,
duplicate entry), while the missing-checker and unparsable-output paths are
exercised by hand. Type checking never replaces behavioral tests.

To update the baseline:

1. Fix the error and delete its line, **or** review a genuinely accepted error
   and add `<file>:<line>:<error-code>  # owner=<login> issue=<issue>`.
2. Run `make typecheck`. Because entries carry line numbers, an edit that moves
   code can make an entry stale; move the line number in the same PR.
3. Do not regenerate the file blindly or change the pinned mypy version without
   reviewing the resulting diff — both would hide new errors.

## Seeded property tests (`tests/property/`)

Coverage answers "did this line run", not "would a wrong answer be caught". The
two riskiest core paths — the run ledger hash chain and policy precedence — are
exercised here as *properties* over generated cases rather than as hand-picked
examples.

No third-party dependency is involved: a case is derived from `random.Random`
seed numbers, and a run is a pure function of them.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PROPERTY_SEED` | `20261202` | Base seed of the run |
| `PROPERTY_CASES` | `120` | Cases per family |

A failure prints its label, `seed=<base> case=<index>`, so it replays exactly:

```sh
PROPERTY_SEED=20261202 PROPERTY_CASES=119 \
  python3 -m unittest tests.property.test_property_ledger -v
```

Families:

- `test_property_ledger.py` — `append_step`/`verify_run` over arbitrary
  sequences; tampering the payload, the hash, or the `prev_hash` of any index
  must be detected and named.
- `test_property_policy.py` — `evaluate` against the documented contract: deny
  wins, then specificity, priority and rule id; an `allow` for a destructive
  request needs an explicit destructive rule. A second test asserts the corpus
  reaches every branch, so the suite cannot silently go vacuous.

## Red-first recipe

Each family's guard is checked by weakening the code and re-running the suite;
the property must fail, and the failure must name the offending case.

```sh
# ledger: weaken the hash comparison in daythread/ledger.py
"        if expected != step[\"hash\"]:"  ->  "        if False and expected != step[\"hash\"]:"
# policy precedence: drop the deny branch in evaluate()
"    if denies:"                         ->  "    if False and denies:"
# policy ordering: swap specificity and priority in _order_key()
"    return (-rule_specificity(rule), -rule.priority, rule.id)"
                                     ->  "    return (-rule.priority, -rule_specificity(rule), rule.id)"
```

Every mutation above turns the matching module red; the PR body records the
command and the failure counts.

## Adding a case

Add a generator function to the family module, take the `rng` that
`support.cases()` yields, and assert a property of the *result*, not of the
implementation. Keep the module offline: `tempfile` homes and
`/tmp`-backed databases only, never the real `~/.daythread`.

## Evaluation workflows in CI

`.github/workflows/proactivity-eval.yml` is an advisory workflow (not a required
context). `pull_request` (`opened`, `synchronize`, `reopened`, `ready_for_review`)
runs the 2-week CI stream with `MODE=ci` and
`STREAM=bench/streams/proactivity/stream-ci.json`; the daily `41 4 * * *` UTC
schedule and `workflow_dispatch` run the 8-week stream with `MODE=nightly` and
`STREAM=bench/streams/proactivity/stream-8weeks.json`.

```sh
PYTHONPATH=. python3 scripts/evaluate_proactivity_quality.py --stream "$STREAM" --strategy both --seed 0 --json > "$RUNNER_TEMP/proactivity-eval-${MODE}.json"
```

Exit codes: `0` passed, `1` gate/non-determinism/metric error, `2` invalid stream
or thresholds. The JSON report is not committed; it is uploaded as artifact
`proactivity-eval-report` from `${{ runner.temp }}/proactivity-eval-*.json`
(`if: always()`, missing files fail the upload) and retained 14 days. See
[docs/BENCH.md](BENCH.md).

## Not in this slice

Mutation testing and any workflow change are deferred to `125b`: a mutation
gate needs a dev-dependency policy, a nightly job, and a checked-in baseline,
none of which belong in the PR that first introduces the property suite.

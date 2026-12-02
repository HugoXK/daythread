# Testing

`make test` runs the whole suite with the standard library. `make ci` adds lint
and a byte-compile pass; `make coverage` writes the report.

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

## Not in this slice

Mutation testing and any workflow change are deferred to `125b`: a mutation
gate needs a dev-dependency policy, a nightly job, and a checked-in baseline,
none of which belong in the PR that first introduces the property suite.

# Chaos scenarios

One JSON file per scenario, run by `tests/chaos/harness.py`:

```sh
DAYTHREAD_CHAOS=1 python3 -m tests.chaos.harness bench/chaos/scenarios/network-refused.json
```

A scenario is an object with these keys (no others):

| key | meaning |
| --- | --- |
| `name` | record name; must be non-empty |
| `fault` | one shipped injector: `crash`, `delivery`, `network`, `clock` |
| `point` | one seam that injector exposes (the runner lists them on a bad value) |
| `invariant` | one invariant name or a list; `home_isolated` always runs too |
| `expect` | `pass` (the run completes) or `fail` (the fault kills the run) |
| `quarantine` | optional bool; accepted but not enforced in this slice |

Available invariants: `ledger_preserved`, `no_duplicate_effect`,
`no_real_network`, `home_isolated`.

Exit codes: `0` pass, `1` crash or timeout (temp home kept), `2` bad input or
`DAYTHREAD_CHAOS` unset, `3` unsupported on this platform, `4` invariant
violated or `expect: fail` did not fail (temp home kept). The runner prints one
JSON record per attempt; `home` is the absolute temp-home path it kept.

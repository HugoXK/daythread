# Seat-claim allocation for the review lanes (`#399`)

**Artifact, not a live gate.** `check-verdict.sh` and `thread-audit` live
outside this repository, so the rule is packaged for review here: the parser,
its `check` entry point and its fixtures land as a standalone script, and this
page records the rule the tooling owner applies after the freeze window. The
same arrangement as `docs/322-seatcheck/`.

## The defect this answers

A seat was prose. On `#394`, `#395` and `#396` a reviewer line and the only
formal object at a head named different seats; every case needed a human
ruling. Nothing read the line, so an object that no allocation named could be
the only object on the head and pass.

## The rule

1. Only the dispatching Lead allocates. A reviewer may claim; a reviewer line
   never allocates.
2. An allocation is a comment whose **first line** is exactly
   `Seat-claim: <40-hex sha> seat=<n>/<m> reviewer=<Daythread Reviewer 1|2> by=<login> at=<UTC>`.
   The declared `by=` must be the login that actually authored the comment; a
   body that declares another login is refused, so a bot-authored line cannot
   make itself the Lead by text. The governing allocation at a head is the
   earliest Lead line at that full SHA; a later Lead line governs only when it
   carries `Supersedes: <comment-id>` naming the current one. Otherwise the
   earlier governs and the later is a surplus dispatch.
3. A reviewer claim is valid only when the Lead names that reviewer, or, with
   no Lead line, when it is the earliest seat line at the head. The fallback is
   provisional for the reviewer's first object or 15 minutes, whichever comes
   first; after that it is void and never binds an object posted before it.
4. A formal object binds only when its `Reviewer:` line matches the governing
   allocation. Every other non-dismissed object is surplus until dismissed with
   `Superseded by review <id> on <sha>`.
5. Timestamps order within a class only: the earliest Lead line and the
   provisional fallback. An earlier reviewer line is a claim, not an
   allocation.
6. The gate reads this in WARN mode for 72 hours after it lands, then FAILs;
   history is reported, never reopened.

## Verification

`seatclaim.py` is the single implementation. Its `selftest` prints
`18/18 fixture tests passed`, and `tests/test_seat_claim.py` (68 tests) pins one
named rejection per refusal (`empty comment`, first-line, quoted claim, short
or uppercase SHA, missing `at=`, malformed line, `1 <= n <= m <= 2`,
impossible or non-`Z` instant, malformed/non-Lead/self `Supersedes`, and a
`by=` that is not the comment author), the `#394`/`#395`/`#396` shapes, the
15-minute provisional window, the AC3/AC4 status lines printed by `check()`,
the AC5/AC6 surplus counts, and the AC7 rollout (WARN inside 72 hours, FAIL
after it, and a short SHA surfacing as one clean `FAIL comment <id>: <reason>`
line rather than a traceback). The rule text is in `PLAYBOOK-appendix-I.md`.

The gate entry point is the same file:

```sh
python3 seatclaim.py check --comments comments.json --head <40-hex> \
  [--objects objects.json] [--now <instant>] [--landed-at <instant>] \
  [--required N] [--fail-on-surplus]
```

It prints one verdict line (`PASS`/`WARN`/`FAIL`), one `valid`/`void`/
`provisional comment <id>: <reason>` line per non-Lead claim, `surplus_seat=<n>
ids=<object ids>` and `dispatched_not_landed=<n>`, and exits non-zero on
`FAIL`. `--required` is the declared `Seat: n of m` (default `0`), and
`--fail-on-surplus` is what `thread-audit` uses for its non-zero exit (it
prints `FAIL`, not `PASS`, when the surplus fails the gate). `--landed-at`
opens the 72-hour WARN window from that instant; without it the gate reads
strict `FAIL`. `comments.json` is an array of `{id, author, body}`; an item with no `author`
(or a blank one) is refused with `FAIL comment <id>: the author is missing`,
because `by=` cannot be verified without it. `objects.json` is an array of
`{id, at, reviewer | body, dismissed?}`; an item whose `Reviewer:` line names
no seat is refused with `FAIL object <id>: no Reviewer: line`, and if such an
object reaches the gate by another route, `--fail-on-surplus` still fails on
the listed `ids=` even when `surplus_seat` is zero. A comment whose `id` is not
a non-negative integer is refused with `FAIL comment id must be a non-negative
integer`; an object with no `id` or no `at` is refused with `FAIL an object
entry has no id` / `FAIL object <id>: 'at' is required`. Every one of these is
one `FAIL` line on stderr with exit 1 — no traceback.

## Wiring (out of scope by the split ruling)

The two tools call `seatclaim.py check` instead of re-implementing the rule,
so the wiring is one call each, not a second parser:

- `check-verdict`, with no governing line at the head: pass its own landing
  instant as `--landed-at`; `WARN` keeps `MERGE OK` during the 72 hours and
  `FAIL` (non-zero) refuses it after the cutoff, naming the sha.
- `thread-audit`: pass `--required <declared seats or 0>` and
  `--fail-on-surplus`, then print the `surplus_seat=` line; `need=0` still
  counts a rogue object because `--required` only sets the floor, never the
  whole check.

Those two edits live in `teams/bin/`, outside this repository. They are out of
scope here by the split ruling (`7672477844`) and are tracked as `#551` in the
Operator lane; this change delivers the engine and its tests only. Until the
wiring lands this artifact is inert for any PR without a `Seat-claim` line. The
`govern` subcommand follows the same `check` call.

## Risk and undo

**Risk tier declared: `T1`.** Documentation plus one standalone script; no
product import, no CI job, no gate behaviour. Undo: `git revert` or delete
`docs/399-seatclaim/`; nothing references it.

## What this does not fix

Every reviewer shares one login, so no text rule can prove account-level
independence. This makes a seat an explicit, quotable allocation and stops
accidental counting; `#319` closes the identity half.

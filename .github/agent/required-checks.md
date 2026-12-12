# Required checks

`main` requires a pull request and exactly these contexts. GitHub enforces the
list, not this file: branch protection supplies the first two rows, and ruleset
`28843013` (`chief-merge-fence-20261206`) supplies the third.

| Context | Kind | Producer | What it proves |
|---|---|---|---|
| `ci-ok` | job | `ci.yml` → `ci-ok` | lint, tests, coverage gate and bench smoke passed at the tip |
| `review-gate-runner` | job | `review-gate.yml` → `review-gate-runner` | the gate ran and published its own `review-gate` check at the pull request head |
| `chief-merge-authorization` | manual | ruleset `28843013`; no producer in this repository | Chief authorized the merge from the Chief lane, by hand |

`chief-merge-authorization` is **enforced but manual**: nothing in this tree emits
it, so `commits/<sha>/status` shows `total_count: 0` while the context is pending,
and without this row a blocked merge reads as a broken check. `#535` at `635f41c5`
was `mergeable: true`, `mergeable_state: blocked` with every in-repo check green,
for exactly this reason. If a producer is ever added, change the kind from `manual`
to `job`; the check derives it from `protection.checks[].app_id` and, where the
snapshot has no entry for a context, from whether a workflow job exists.

`review-gate` is **not** required: it is an advisory check the gate script posts, so
branch protection does not block on it, and it can be `BLOCKED` before a reviewer has
voted. The PASS judgement lives in that check, not in the `review-gate-runner` job
that publishes it: a non-passing evaluation publishes a check-run titled
`review-gate: BLOCKED` and prints `review-gate: <sha7> failure — <summary>`, then
exits 0, so the job's success says only that the gate ran and repainted its check at
the head. It is still fatal in practice — `check-verdict.sh:177-182` reads
`gh pr checks` (the latest run per context) and refuses `MERGE OK` on any red line,
and the ruleset's `chief-merge-authorization` gates the merge itself. Advisory to
protection is not advisory to the merge. It is listed below, never in the table.

## Advisory checks

- `review-gate` (`review-gate.yml` step) — the verdict comment and check the gate posts; informational, not required.

## Settings

The values GitHub currently enforces; all but the last two are branch protection, the last two are ruleset `28843013`.

```text
enforce_admins: true
strict: false
required_approving_review_count: 1
dismiss_stale_reviews: false
require_code_owner_reviews: false
required_conversation_resolution: true
ruleset_enforcement: active
ruleset_strict_required_status_checks_policy: false
```

With `strict: false` a green check-run at an older head still satisfies the
context, so "green" is not "green at this head". `review-gate-runner` can carry
`cancelled` check-runs beside successes while the list reads green; see `#533`.
Documents-only (T0) pull requests are never auto-merged: the policy's "auto-pass"
is a review object the gate posts, not a skipped review.

## Snapshot

`scripts/check_required_checks.py` runs as `ci.yml` job `required-checks`, which
`ci-ok` needs, so a divergence reddens the existing gate with no settings write. It
fails on a missing row, an extra row, a wrong kind, a wrong settings line, a
differing `docs/REVIEW.md` list, or an inactive or absent ruleset.

The `contexts`, `checks` and settings are a **capture, not a computation**: `main`
at `81f8ef6e`, verbatim protection output in issue comment
[`7644412233`](https://github.com/HugoXK/daythread/pull/541#issuecomment-7644412233),
recorded in the JSON as `captured_main` and `captured_in`, with
`protection.checks[].app_id` (15368 = the Actions app) anchoring a `job` row. The
doc and `docs/REVIEW.md` come from the pull-request tree while the snapshot comes
from the **base** branch (the `review-gate.yml` pattern), so one pull request cannot
weaken the doc and regenerate the snapshot together; the comparison code also
travels in the pull request, so a diff that weakens it is a workflow change a
reviewer must read. To refresh, run both commands against `main` and update
`captured_at`, `captured_main`, `captured_in`:

```sh
gh api repos/HugoXK/daythread/branches/main/protection
gh api repos/HugoXK/daythread/rulesets/28843013
```

The review gate reads the policy from the **base** branch. A pull request cannot
weaken its own gate. The reviewer is separate from the author; `HugoXK-bot` may
never PASS a tip authored by `HugoXK-bot`.

The policy's `authors` table names the identities a tip may be authored by, and
every entry is a name **with a lifetime**: `{"name": "Daythread Dev 1", "until":
"2027-03-31"}`. The gate decides from the tip commit's **email**, not its display
name: the name must be listed, the email must be that seat's own
`<seat>@daythread.invalid` address, and the UTC date must be on or before
`until`. The decision appears in the check summary as `tip author admitted:
<seat>` or `tip author unattributed: <author string> (<reason>)`, and can be
asked directly:

```sh
python3 .github/scripts/review_gate.py --attribute "Daythread Dev 1 <dev-1@daythread.invalid>"
```

Exit status is 0 for `admitted` and 1 for `unattributed`. A string entry (the old
form), a missing or unparseable `until`, an unknown key, or any version but `3`
fails closed to `unattributed` for the whole table; it never admits.

Admission is not liveness, and this file must not claim it is. The gate reads the
**base** branch, where no Bot tree exists, so it cannot ask whether a seat still
exists; `until` is the only liveness it can prove, and it bounds how long a
retired name keeps admitting. A lapsed entry is reported as `admission ended
<date>` so a human reads expiry rather than a typo. The residual risk is
accepted: a fabricated name added with a future `until` is admitted until that
date, and the only in-repo check on such an addition is human review of the
policy diff — the expiry makes that review periodic instead of one-off. A seat
that has retired leaves the table in the same pull request.

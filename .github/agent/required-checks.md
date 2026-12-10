# Required checks

`main` requires a pull request and these contexts:

| Context | Workflow | What it proves |
|---|---|---|
| `ci-ok` | `ci.yml` | lint, tests, coverage gate and bench smoke passed at the tip |
| `review-gate` | `review-gate.yml` | `HugoXK-bot` posted a PASS at the pull request head SHA |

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

Branch protection: require these contexts, `enforce_admins: true`, no direct
pushes, no force pushes, no deletions, conversation resolution required.
Documents-only (T0) pull requests may be auto-passed by policy.

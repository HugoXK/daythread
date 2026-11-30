# Required checks

`main` requires a pull request and these contexts:

| Context | Workflow | What it proves |
|---|---|---|
| `ci-ok` | `ci.yml` | lint, tests, coverage gate and bench smoke passed at the tip |
| `review-gate` | `review-gate.yml` | `HugoXK-bot` posted a PASS at the pull request head SHA |

The review gate reads the policy from the **base** branch. A pull request cannot
weaken its own gate. The reviewer is separate from the author; `HugoXK-bot` may
never PASS a tip authored by `HugoXK-bot`.

The policy's `authors` list names the identities a tip may be authored by. The
gate decides from the tip commit's **email**, not its display name: the name must
be in `authors`, and the email must be that seat's own
`<seat>@daythread.invalid` address. The decision appears in the check summary as
`tip author admitted: <seat>` or `tip author unattributed: <author string>
(<reason>)`, and can be asked directly:

```sh
python3 .github/scripts/review_gate.py --attribute "Daythread Dev 2 <dev-2@daythread.invalid>"
```

Exit status is 0 for `admitted` and 1 for `unattributed`. A missing, unparseable
or unknown-version policy fails closed to `unattributed`; it never admits.

Branch protection: require these contexts, `enforce_admins: true`, no direct
pushes, no force pushes, no deletions, conversation resolution required.
Documents-only (T0) pull requests may be auto-passed by policy.

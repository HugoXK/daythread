# Review workflow

`main` is protected. A pull request merges only when:

- `ci-ok` is green (lint, tests, coverage, bench smoke);
- `review-gate` is green, meaning **`HugoXK-bot` posted a PASS at the current
  head SHA**.

The reviewer identity is separate from the author. `HugoXK-bot` may not PASS a
tip authored by `HugoXK-bot`. A new commit moves the head and voids an older PASS.

## Where a PASS can be posted

1. A PR review by `HugoXK-bot` with `APPROVED`.
2. A `COMMENTED` review whose body contains `Verdict: PASS`.
3. A PR issue comment containing the head SHA and `Verdict: PASS`.
4. A commit comment on the head SHA containing `Verdict: PASS`.
5. T0 docs-only auto-pass when every changed file is documentation and the
   reviewer posted no verdict. An explicit `REQUEST_CHANGES` still blocks.

`REQUEST_CHANGES` always blocks, even if an earlier PASS exists. The newest
verdict wins.

## Security evidence on `risk:T3` pull requests

A pull request carrying the `risk:T3` label needs a Security line at its tip
before the gate can pass it. The line counts only when it is the first
non-empty line of a pull request comment and reads exactly
`Security: <40-hex sha> — CLEAR|BLOCK`, with the current head SHA. `CLEAR`
continues to the reviewer verdict; `BLOCK` makes the gate conclude `failure`
with "Security BLOCK at <head>" — it is never reported as a missing line. A
tip without an accepted line fails with a message naming the head SHA and the
missing `Security:` line. The check is tip-only: a new commit re-arms it, and a
line bound to an earlier SHA does not carry over.

`Security-clear: <sha>`, a SHA that is not 40 hex characters, a SHA other than
the tip, and relayed, proxied, quoted, fenced or indented lines are void. An
indented line cannot carry evidence: four or more leading spaces render it as a
code block on GitHub, so the parser requires the first line to start at the
margin. A body that carries a void form anywhere is rejected even when a
compliant line precedes it; the two never combine into an accept.

**Limit.** This check proves that a compliant line exists at the tip. It does
not prove that the Security seat wrote it — the API attributes every seat to
the same `HugoXK` login. It therefore does not close the authorship half of
`#202`; that half is routed to token and seat separation.

## What triggers the gate

`review-gate.yml` runs on PR open/update/reopen/review/comment, every 10 minutes
(commit comments do not trigger workflows), and manual dispatch. The script
checks out the **base** branch, reads `.github/agent/review-policy.json`, and
executes no PR code.

## Requesting review

`review-request.yml` assigns `HugoXK-bot` and posts a mention when an issue or PR
is opened. The bot accepts the invitation with write access and posts its review
from the bot account.

## Branch protection

Required contexts: `ci-ok`, `review-gate`. Enforce admins, no direct pushes, no
force pushes, no deletions, conversation resolution required.

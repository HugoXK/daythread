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
verdict wins. A new commit re-arms the requirement: the verdict binds to the
head SHA, never to the pull request.

## The gate never fails open

The gate never fails open on an exception. When the run raises, it publishes a
completed `review-gate` check at the evaluated head with `failure`, and that
summary says `gate could not evaluate` plus the exception type and message. It
does not inherit a previous `success`: a re-run that errors publishes `failure`
instead of inheriting a previous `success`. If neither the API nor the event
payload yields a head SHA there is nothing to publish against, so the job exits
non-zero and says in writing that no check was published — an unclosable case is
recorded, not glossed. The error summary never reuses the wording of a
substantive ruling (a missing `Security:` line, a `REQUEST_CHANGES`), so a red
context always says which of the two it is.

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
compliant line precedes it — outside single-line inline code spans, where a
quotation is not a claim; the two never combine into an accept.

A later line whose first word is `Security` voids the body once any leading
non-letter characters are ignored: `-`, `*`, `+`, digits, `#`, `|`, `~`, `_`,
`>` and spaces. Plain prose counts: `Security reviewed, all good` and a
prefixed `- Security reviewed, all good` both void a compliant body, because
this is the same rule with nothing in front of the word.

A later line also voids the body when it carries a decision-shaped `Security:`
claim anywhere, whatever precedes it: case-insensitive `security`, an optional
space, `:` or `(`, then a 40-hex SHA, a `—` or `-`, and `CLEAR` or `BLOCK`.
That reaches a relayed line (`Forwarding Security: …`), a list item
(`- Security: …`), emphasis (`**Security: …**`), a table row
(`| Security: … |`), a tilde (`~~ Security: … ~~`), underscore emphasis
(`__Security: …__`), a heading (`## Security: …`) and an ordered list
(`1. Security: …`), with no marker list to maintain.

Single-line inline code spans are dropped before those two rules run, so
``I verified `Security: <sha> — BLOCK` above`` stays accepted: a quotation is
not a claim. Fenced blocks get no exemption of their own — the drop applies
line by line, and a raw `Security:` line inside a fence still voids the body.

If you need to discuss the line in your evidence, do not paste a
decision-shaped claim below it — put it in backticks.

**Who may write the line.** A compliant line is evidence only when its author
is in `securityPosters` in `.github/agent/review-policy.json` — `["HugoXK"]`
today, read from the base branch like `requiredPass`, so a pull request cannot
widen the rule that admits its own clearance. A line from any other login is
not evidence in either direction: it cannot clear a tip and it cannot block
one, and the check summary names the login it ignored. The key fails closed —
absent, empty or not a list of logins makes every `risk:T3` gate red, naming the
key, rather than admitting every commenter. The comment read walks pages, so a
line after the hundredth comment is judged like any other.

**Limit.** This check proves that a compliant line exists at the tip and that
its author is in `securityPosters`. That closes the third-party half: an
account that can comment but holds no seat can no longer mint `CLEAR`, and the
check summary names the login it ignored. It does
not prove that the Security seat wrote it — the API attributes every seat to
the same `HugoXK` login, so the author of a `risk:T3` pull request can still
sign the clearance for their own tip. It therefore does not close the authorship half of
`#202`; that half is routed to token and seat separation (`#319`).

## What triggers the gate

`review-gate.yml` runs on PR open/update/reopen/review/comment, every 10 minutes
(commit comments do not trigger workflows), and manual dispatch. The script
checks out the **base** branch, reads `.github/agent/review-policy.json`, and
executes no PR code.

## What starts a `ci` run

`ci.yml` runs on a push to `main` or a tag, and on a pull request that is
opened, updated, reopened, edited or labelled. Both halves are deliberate
(`#314`):

- `pull_request.types` keeps `edited` and `labeled`: a body fixed after a red
  run, and a `risk:T3` label applied late, must re-run `security-review`,
  because its checklist reads the body and the label set from the event.
- `push:` names `main` and tags only, so pushing to a pull request branch no
  longer starts a second full ten-job run beside the `pull_request` run on the
  same SHA.

`concurrency.group` is the pull request number, or `github.ref` for a push, so
a newer push supersedes an older run of the same head. `cancel-in-progress`
stays `false`: the in-flight run finishes and GitHub drops the superseded
**pending** run, which reports no conclusion at all and is therefore invisible
to `gh pr checks` and to `check-verdict.sh`. A **cancelled** run is different —
it reports `cancelled`, which is red on that SHA until someone reruns it by
hand: the duplicate runs on `f820b239` (`47343147111`, `47344403728`) and
`68c177fd` (`47342332433`, `47342332179`, `47342333053`, `47343783459`) are why
`ci-ok` is not cancellation-neutral. Do not cancel runs to drain the queue.

`tests/test_ci_workflow.py` asserts this on the parsed workflow, and carries the
pre-change file as its negative control.

## Requesting review

`review-request.yml` assigns `HugoXK-bot` and posts a mention when an issue or PR
is opened. The bot accepts the invitation with write access and posts its review
from the bot account.

## Branch protection

Required contexts: `ci-ok`, `review-gate`. Enforce admins, no direct pushes, no
force pushes, no deletions, conversation resolution required.

## Security review checklist (risk:T3 and security-path changes)

Required for a PR labelled `risk:T3`, or whose diff touches a security-critical
path (`.github/workflows/`, `daythread/policy.py`, `sandbox.py`, `crypto.py`,
`server.py`, `oauth.py`, `sync.py`, `mcp_server.py`, `dlp.py`, `webhook.py`,
`migrations.py`, `scripts/release.py`). Fill the section in the PR body; the
checklist script fails the change when the section is missing, a box is left
unticked, an answer still carries placeholder text, or a waiver lacks an owner
or expiry. Boundary definitions, assets and residual-risk ids live in
`docs/THREAT-MODEL.md`.

Each item is answerable from the diff, a command, or a test — not from intent.
There is no grandfather window: the check applies to every pull request the
workflow evaluates.

1. **Boundary.** Which boundary (B1–B8) does this diff cross, and what enforces
   it at the crossing point? A new boundary must also update
   `docs/THREAT-MODEL.md` §2/§4 in the same PR.
2. **Taint.** Does any untrusted source (connector, webhook, MCP response,
   imported file, model output) reach this code? If yes, where is the label
   set, and can the value still be executed as trusted?
3. **Policy and approval.** Does the change add or widen an allow path
   (`force_approval`, a new default, a new rule source)? Show that an
   untrusted/external step still cannot execute without approval.
4. **Secrets.** Does the diff contain, log, or transmit a credential (token in
   URL/argv, secret in an audit payload, password in an error)? `--redact` must
   remove it from the same text the test asserts on.
5. **File and path handling.** New file creation uses `O_EXCL` (+ `O_NOFOLLOW`
   where available); paths resolve inside `DAYTHREAD_HOME` or the run workspace;
   no symlink following at create time.
6. **Failure mode.** On exception or missing backend, does the path fail closed?
   A skipped test is not evidence of an allowed path; name the skipped test ids.
7. **Logging and audit.** Every new security-relevant branch writes an audit
   event; the event carries ids and config values, not secrets or personal data.
   The ledger hash chain is unchanged.
8. **Tests.** A security behaviour change has a red-first test at the base
   commit; the assertion covers the failure mode, not just the happy path; no
   existing security test is deleted or loosened.
9. **Supply chain.** No new runtime dependency (the core is stdlib-only); new
   workflow `uses:` are acceptable only as declared in `docs/THREAT-MODEL.md` §6
   R1 (SHA pinning is a tracked gap); no secret can reach a log.
10. **Residual risk and waiver.** Any accepted gap names an owner and an expiry:
    `Waiver: owner=<name> expiry=YYYY-MM-DD`. A waiver without both fields is a
    failure, not a waiver.

Reviewer records the checklist result in the verdict; Security answers item 1–3
on `risk:T3` PRs with a `Security:` line, which stays tip-bound.

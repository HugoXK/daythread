# Review workflow

`main` is protected. A pull request merges only when:

- `ci-ok` is green (lint, tests, coverage, bench smoke);
- `review-gate` is green, meaning **`HugoXK-bot` posted an authored PASS bound
  to the current head SHA**. An `APPROVED` state alone is not a verdict: the
  body has to carry the three lines below, because two review seats share the
  one login and the body is the only authorship signal the API carries.

The reviewer identity is separate from the author. `HugoXK-bot` may not PASS a
tip authored by `HugoXK-bot`. A new commit moves the head and voids an older PASS.

## Where a PASS can be posted

1. A PR review by `HugoXK-bot` with `APPROVED` whose body passes the shape
   check below.
2. A `COMMENTED` review whose body contains `Verdict: PASS` and passes it.
3. A PR issue comment containing the head SHA and `Verdict: PASS`.
4. A commit comment on the head SHA containing `Verdict: PASS`.
5. T0 docs-only auto-pass when every changed file is documentation and the
   reviewer posted no verdict. An explicit `REQUEST_CHANGES` still blocks.

### What an authored verdict looks like

A review object (`APPROVED`, `CHANGES_REQUESTED`, or a `COMMENTED` body carrying
a verdict) has to pass three rules; a comment-style PASS needs rule 1 only,
because GitHub supplies its author.

1. The first non-empty line binds the head through the same adjacent-token rule
   every other parse uses: `Verdict: <PASS|REQUEST_CHANGES> at <sha>`, with at
   least a seven-hex prefix and no wrapper between `at` and the sha.
2. A `Reviewer:` line naming the seat. It may sit anywhere in the body.
3. A `Written-by: <identity>` line. It may sit anywhere in the body: appending
   findings after the attribution does not make the object unauthored, and
   `verdict-lint.sh` accepts the line in the same place, so the two agree.

Fenced code blocks and `>`-quoted lines are stripped before any of this, so a
quoted example never counts as a verdict or an attribution. An object that fails
a rule cannot become a PASS: it is named in the gate summary, and if no other
object survives, the context goes red with
`no object is an authored verdict: <rule>` rather than passing on state alone.

Blocking is decided by the review's **state**, never by its body. A
`CHANGES_REQUESTED` object that fails a body rule still blocks — the summary
names both the block and the rule it failed — and a `DISMISSED` review blocks
with no body rule at all, because a dismissed object has no verdict text to
read. Shape can only refuse to read a `PASS` as authored; it can never turn a
block into a non-event that a shaped PASS outranks.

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

## Owner-approval line on `risk:T3`

The owner line is a grammar, not two substrings. It counts only when a single
line, at the margin (an optional `-`/`*` bullet is allowed), reads exactly one
of:

```
Owner approval — <40-hex head sha> at <YYYY-MM-DDTHH:MM:SSZ>
Owner approval — <40-hex head sha> — by <author> — <YYYY-MM-DDTHH:MM:SSZ> — <reason>
```

The instant must be a real UTC time, not `<ISO>`. A line inside a fence, inside
an indented code block, inside a blockquote, or wrapped in inline code is a
quotation, not an approval. Do not write the literal line as a template, not
even to say it is missing: `scripts/owner_approval.py` refuses that, and the
shared merger should use the same predicate.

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

The evidence read walks every comment page, so a line after the hundredth
comment is judged like any other; the newest accepted line by `created_at`
decides the tip. The walk stops on a short page. A hard bound of
400 pages (40,000 comments) exists only so a looping API cannot read forever: if
the walk reaches it with a full page still in hand it fails closed with
`security evidence truncated at page <n>; a newer line may exist`, and a page
that cannot be read fails closed with `security evidence unreadable at page <n>
(<error>); a newer line may exist` (`(not a comment list)` when the payload is
not a list). Neither ever reports `CLEAR` from a partial read, because the
decisive line may be on a page that was never fetched.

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

**Who may post it.** An accepted line is evidence only when its author is in
the `securityPosters` list in `.github/agent/review-policy.json`, read from the
base branch. Today that list is `["HugoXK"]` — the login the Security seat
posts with. A line from any other login neither clears nor blocks, and the
check summary names that login so the attempt is visible: an allowlisted
`CLEAR` beside a stranger's `BLOCK` is still a `CLEAR`. The same-tip rule
applies inside the allowlist — the newest allowlisted line wins, and a later
stranger line cannot override it. A missing, empty or non-list
`securityPosters` is a failure that names the key, never a silent skip. Every
comment page is read, so an allowlisted line after the hundredth comment counts
like any other.

**Limit.** The author rule narrows who can issue the line; it does not prove
that the Security seat wrote it — the API attributes every seat to the same
`HugoXK` login, so the author of a `risk:T3` pull request can still post their
own clearance at their own tip. Third-party accounts are closed; the authorship
half of `#202` is routed to token and seat separation (`#319`).

### Seats on a `risk:T3` pull request

A `risk:T3` pull request is held to a seat floor by the team merge check, which reads `t3Seats` and
`seatLogins` from the base branch. The floor is two distinct PASS logins. This repository carries a
written deviation from it: `t3Seats` is `1` because `seatLogins` admits exactly one login
(`HugoXK-bot`), and the deviation, its ruling and the condition for returning to two are recorded in
the policy's `note`. Prose is not the only record: `t3Exemption` sits beside `t3Seats`, and its only
enumerated value is `ruling-c`, so "one seat by ruling" is a diff a machine can see rather than a
sentence a reader has to trust; that marker is removed in the same write that adds the second
review-only login. The reader is `teams/bin/check-verdict.sh`, and it behaves as follows: an explicit
positive integer `t3Seats` is used as-is, an absent key falls back to the floor of two and says so,
and a policy whose `need` exceeds the logins it admits (`need > nadm`) is refused rather than
satisfied by counting one login twice. The count rises to `2` only in the same write that adds a
distinct login per seat, never earlier, and the deviation note is what a reader re-checks when that
happens. A `risk:T3` merge under the deviation rests on three things: one seated object at the merge
head, a `Security: <sha> — CLEAR` line at that same sha, and the PLAYBOOK 11.16 owner row delegated
in writing by Chief for that sha.

A seat is one APPROVED review whose body binds `Verdict: PASS at <head sha>` and names an admitted
login on its `Written-by:` or `Reviewer:` line; a review that names no admitted login is not a
seat, and there is no anonymous fallback. The login must be bare on that line: the merge check
strips anything in parentheses before matching, so `Reviewer: Daythread Security (HugoXK)` names
nobody and only `Written-by: HugoXK` does. One login fills at most one seat, and the pull request's
own author fills none: the merge check drops a review whose login is the author before it reads the
body, so an author login may sit in `writers` but never in `seatLogins`. A repository with one
review login and one author login therefore cannot satisfy a floor of two by construction, and the
remedy is a second review-only login in `seatLogins`, not a second verdict from the same account.

Which control asserts which half is not the same for all three, and a reader must not infer more
than each one checks. The seat count is read by the team merge check (`t3Seats` / `seatLogins`). The
clearance line is not: it is parsed by the in-repo gate — `review_gate.py` reads `securityPosters`
from the base policy and reports a missing or foreign line under the `review-gate` check-run that
script publishes, while the required context is the workflow job `review-gate-runner` — and the
merge check only refuses the `security-block` label. The owner row is likewise not parsed by the
merge check: it is a required commit status at the merge sha that the team merge helper reads, so a
missing row fails there rather than in `check-verdict.sh`. Of the policy keys, `review_gate.py`
reads `version`, `requiredPass`, `securityPosters`, `authors` and `t0DocsAutoPass`; it ignores
`t3Seats` and `seatLogins`, which only the team merge check reads.

## What triggers the gate

`review-gate.yml` runs on `pull_request` (`opened`, `synchronize`, `reopened`,
`ready_for_review`, `labeled`, `unlabeled`), on `pull_request_review`
(`submitted`, `edited`, `dismissed`), on a `*/10` schedule, and on manual
dispatch. It does not listen to `issue_comment`; comment-triggered re-checks
belong to the separate `review-gate-comment.yml` workflow. The script checks
out the **base** branch, reads `.github/agent/review-policy.json`, and executes
no PR code.

A label-only transition (`labeled`/`unlabeled`) on an unchanged head is
therefore an ordinary event-driven run: the gate re-reads the live labels from
the API (for example `state:hold`) and repaints `review-gate` and the required
`review-gate-runner` context for that head. The schedule is only a backstop; in
practice GitHub delivers `event=schedule` far less often than the `*/10` cron
expression suggests (measured at ~1.8 runs/day, median gap 14.36h in `#575`), so
the gate never relies on it for prompt convergence.

### What starts a `ci` run, and what a superseded run looks like

`ci.yml` runs on `pull_request` (`opened`, `synchronize`, `reopened`,
`edited`) and on `push` to `main` or a tag. A push to a pull-request branch does
not start its own run: that commit is covered by the `pull_request` event, and
running both put two full ten-job runs on one head.

`labeled` is not a trigger for `ci.yml` (#538). Adding or removing a label — a
verdict, a risk, a size, an area — changes no byte of the head, so it must not
start a matrix on it. `#531` accumulated three `ci` runs on one unchanged head:
one never started, because the per-pull-request concurrency group superseded it
while it was still pending, and the other two ran the full matrix; `#533`
records the cost. The trade-off is deliberate and has a price: a label applied
after the matrix ran (a late `risk:T3`, say) does not re-run `security-review`
by itself, so the check standing at that sha is stale with respect to the new
label. Treat it as stale — request the repair through an event that still
triggers `ci` (a body edit runs only the repair jobs, `security-review` and
`ci-ok`, at the same head without a matrix; that is how `#532` was saved) or a
new push, and do not merge a `risk:T3` PR on a `security-review` that started
before the label existed. What a label flip *does* repaint is `review-gate.yml`,
which keeps `labeled` and `unlabeled` in its trigger list: the event-driven run
recomputes `review-gate-runner` and the advisory `review-gate` check at the same
head, and no matrix starts (#588).

`review-gate.yml` declares a PR-scoped `concurrency` group keyed on the
pull-request number (falling back to the issue number or `run_id` for events
without one), so a newer event for the same PR supersedes the run still
**pending**. `cancel-in-progress` is an expression: it is `true` for pushes and
reviews, so a newer head cancels the older head's run (#581 AC2), and `false`
for `pull_request` `labeled`/`unlabeled` actions, so a same-head label flip
queues behind a running same-head gate instead of cancelling its
`review-gate-runner` required context (#579, #580, #588).

`ci.yml` names its group on the pull-request number too, but a superseded
**pending** run never starts, so it never creates a check-run and `gh pr checks`
does not list it — that is why superseding is safe and cancelling is not.
`cancel-in-progress: true` is not an option for `ci.yml`: `ci-ok` is a
`needs:`-only aggregate with no cancellation handling, so a cancelled matrix
concludes `fail` and the aggregate with it (`47343147111` and `47344403728` on
`f820b239`, both `completed/cancelled` while the head's own code was green).
Never drain a queue by cancelling runs: rerun each cancelled run by hand, or
push a new head.

## Requesting review

`review-request.yml` assigns `HugoXK-bot` and posts a mention when an issue or PR
is opened. The bot accepts the invitation with write access and posts its review
from the bot account.

## Branch protection

Required contexts: `ci-ok`, `review-gate-runner`, `chief-merge-authorization`
(the table in `.github/agent/required-checks.md` is the authoritative list, and
`ci` job `required-checks` fails when the two drift). Enforce admins, no direct
pushes, no force pushes, no deletions, conversation resolution required.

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

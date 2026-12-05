# Seat counting for the T3 merge gate (`#322`)

**Artifact, not a live gate.** Nothing in this directory is imported by the
product, wired into CI, or referenced by `check-verdict.sh` as it exists in
this repository. It is the fix for `#322`, packaged so the owner of the team
tooling can apply it after the freeze window, with the parser and its fixtures
reviewable as ordinary code.

## The defect this answers

`check-verdict.sh` counted T3 seats by reading free text: every APPROVED review
whose body carried `Verdict: PASS at <head>` contributed its `Reviewer:` line as
a seat name, and a body with no `Reviewer:` line contributed a synthetic
`anon-<id>`. Two consequences, both measured on real lanes:

- one identity clears a two-seat rule by posting twice with no `Reviewer:` line;
- one identity clears it by varying the `Reviewer:` string.

A seat is a **declaration**, not a label. The parser here counts only a review
body that positively declares an ordinal seat.

## Files

| file | what it is |
| --- | --- |
| `seatcheck.py` | standalone checker: `seatcount <repo> <pr> <head>` prints the seat ledger and exits 0 only when two distinct declared seats are bound to the head; `selftest` runs the 12-case fixture suite |
| `check-verdict.patch` | the exact hunk that replaces the old counter in `teams/bin/check-verdict.sh:67-88` with a call to `seatcheck.py` |
| `PLAYBOOK-11.17.md` | the §11.17 prose to add to `teams/PLAYBOOK.md`, plus the one-line §11.16 cross-reference |

## Rules the parser enforces

1. A seat counts only when the body has exactly one line starting `Seat: <n> of <m>`,
   ASCII digits, `m == 2`, `n` in `{1, 2}`. Unparsable or duplicated `Seat:` lines
   are refused by review id.
2. A counted seat needs a non-empty `Reviewer:` line. There is no `anon-` fallback.
   A `Reviewer:` value equal to the review object's own `user.login` is the shared
   account, not a seat.
3. A body matching the negation pattern (says it is not a seat) never counts; if it
   also declares one, the run fails naming that id.
4. Duplicate seat number: the same `Reviewer:` string re-approving seat `n` counts
   once; two different strings claiming the same `n` is a contradiction and fails,
   naming both ids.
5. Two counted seats must carry distinct `Reviewer:` strings.
6. The body's own `Verdict: PASS at <sha>` must name the head under test; a seat
   whose verdict names another sha is refused by id.
7. Enumeration paginates to exhaustion (100 per page, 20-page cap) and a failed
   page fails closed with `cannot enumerate reviews`, never `0 seats`.

## Verification (run from the repository root)

    python3 docs/322-seatcheck/seatcheck.py selftest
    # -> "12/12 fixture tests passed", exit 0

    bash -n docs/322-seatcheck/seatcheck.py 2>/dev/null || true   # not a shell script
    python3 -m py_compile docs/322-seatcheck/seatcheck.py         # syntax

Against a live PR, on a review-less head, the checker must refuse rather than
report zero seats silently:

    GH_TOKEN=... python3 docs/322-seatcheck/seatcheck.py seatcount daythread 369 <head>
    # -> refusal line, exit 1

## Applying it after the freeze

The two target paths (`teams/PLAYBOOK.md`, `teams/bin/check-verdict.sh`) live
outside this repository, so they cannot be changed from a PR here.

1. `cp docs/322-seatcheck/seatcheck.py teams/bin/seatcheck.py` and `chmod 755` it.
2. `cd teams && patch -p0 < ../daythread/docs/322-seatcheck/check-verdict.patch`
   (the patch was cut against the host copy of `bin/check-verdict.sh` and keeps
   its `bin_dir` resolution, so the parser is found next to the checker).
3. Append `PLAYBOOK-11.17.md` to `teams/PLAYBOOK.md`, and the one cross-reference
   line to §11.16.
4. `bash teams/bin/tests/run.sh` (or the seat fixtures) plus one real T3 PR read.

## Risk and undo

**Risk tier declared: `T2`.** This PR adds documentation and one standalone
script; no production path imports it, no CI job calls it, and no existing gate
changes behaviour. The defect it answers is `T3`, but nothing in this diff can
admit or refuse a merge until step 2 above is applied by hand. If a reviewer
judges that shipping a gate checker is itself `T3`, that is a fair reading and
the PR should carry two seats — it should not merge on one.

**Undo:** `git revert` this PR, or delete `docs/322-seatcheck/`. Nothing else
references the directory, so removal leaves no dangling import, job or flag.
Post-application undo on the host: restore `teams/bin/check-verdict.sh` from
backup (the patch is one hunk, `:67-88`) and delete `teams/bin/seatcheck.py`.

## What this does not fix

Every reviewer on these lanes shares one GitHub login, so no text rule can prove
account-level independence. §11.17 makes each seat an explicit, quotable claim
and stops accidental counting; it does not close the identity half of the
problem. `#319` does.

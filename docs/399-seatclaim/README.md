# Seat-claim allocation for the review lanes (`#399`)

**Artifact, not a live gate.** `check-verdict.sh` and `thread-audit` live
outside this repository, so the rule is packaged for review here: the parser
and its fixtures land as a standalone script (see the follow-up PR), and this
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
   The governing allocation at a head is the earliest Lead line at that full
   SHA; a later Lead line governs only when it carries
   `Supersedes: <comment-id>` naming the current one. Otherwise the earlier
   governs and the later is a surplus dispatch.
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

The parser lands as `seatclaim.py` in this directory (follow-up PR); its
`selftest` prints `9/9 fixture tests passed`, and the fixtures cover the
`#394`/`#395`/`#396` shapes, the provisional window, the undeclared-seat
surplus and the WARN-to-FAIL cutoff. The rule text is in
`PLAYBOOK-appendix-I.md`.

## Wiring (follow-up)

The live `govern` subcommand and the two one-hunk patches (`check-verdict`
WARN-then-FAIL after the cutoff; `thread-audit`'s `surplus_seat`) are a
separate change. Until that lands this artifact is inert for any PR without a
`Seat-claim` line.

## Risk and undo

**Risk tier declared: `T1`.** Documentation plus one standalone script; no
product import, no CI job, no gate behaviour. Undo: `git revert` or delete
`docs/399-seatclaim/`; nothing references it.

## What this does not fix

Every reviewer shares one login, so no text rule can prove account-level
independence. This makes a seat an explicit, quotable allocation and stops
accidental counting; `#319` closes the identity half.

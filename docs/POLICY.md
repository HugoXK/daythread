# Policy engine contract (ADR-lite for `#50`)

Status: accepted by the writer as the contract slices a–d are tested against; a Security seat may
still amend it. Scope: how a capability request becomes `allow`, `ask` or `deny`, and what must
happen when anything involved is broken. This is the short form: it fixes the order and the failure
behaviour, not the implementation.

## 1. Decisions are produced by one evaluator

`daythread.policy.evaluate(rules, request, legacy=…)` is the only place a verdict is computed.
`runtime._decisions()` calls it; CLI and API read the same function. No caller may re-implement a
subset of the order below, and no caller may widen a verdict after it returns (a standing consent may
narrow `ask` to `allow`, never touch `deny`).

## 2. Precedence, in this exact order

1. **Deny wins.** If any enabled matching rule decides `deny`, the verdict is `deny`, whatever the
   other matches say. There is no specificity, priority, id, context or consent argument that
   overrides a matched deny.
2. **Specificity.** Among the remaining matches, the rule that pins the most pattern units wins.
   Units are literal characters and narrow (`≤2`-character, non-negated) classes; `*`, `?`, wide and
   negated classes pin nothing. This makes `mail.send` outrank `mail.*`, which outranks `*`.
3. **Priority.** Equal specificity → higher `priority` wins.
4. **Rule id.** Equal priority → lexicographically smallest `id` wins. This is what makes the order
   total: two rules can never both win, so replaying a decision always selects the same rule.
5. **Ceiling.** A rule may not grant a decision above the capability's risk ceiling; the ceiling is
   applied after 1–4 and the explain chain names it as the reason.

The order is part of the contract, not of the implementation: reordering it is a breaking change that
needs its own review, because it silently changes which rule is recorded in the ledger.

## 3. Fail closed, at three distinct points

- **Invalid document.** A document that fails validation never activates; the previously active
  version stays active and unchanged.
- **Unknown dimension, non-glob pattern, empty `match`.** Rejected at validation, so `dt policy lint`
  and activation refuse the same documents. A rule with no constraint matches everything at
  specificity 0 — the shadowing shape this design exists to prevent — so a document may not carry one.
  A wildcard-only match such as `{"capability": "*"}` is still accepted: it pins no units, so it
  loses to any explicit rule and cannot outvote a matched deny.
- **Evaluation or load error.** If the active version cannot be read, or evaluation raises, the step
  decides `deny` and the failure is audited. A policy engine that cannot answer is not a permission.

## 4. Legacy settings compile; they are not special-cased

`policy.<risk>` settings become synthetic rules `legacy.<risk>` with `priority = -1000` and
`match = {"risk": <tier>}`. An install that never activates a document therefore evaluates exactly as
it did before this engine existed; that equivalence is a test, not a comment.

## 5. Versions, activation and rollback

- A document is the unit that is validated, stored, exported and rolled back to.
- Activation is one transaction over that version's rules, its stored document bytes and the
  `policy.active_version` setting: a crash leaves either the old version or the new one active, never
  a mixture.
- Stored versions are immutable. Activating identical bytes again reuses the existing version instead
  of growing history.
- Rollback re-activates a stored version from its stored bytes; it never re-parses the current
  document under the current code. A version whose materialized rules disagree with its stored
  document is refused rather than served.
- Evaluation caches the active version by version id. A cache entry is never served for a different
  active version.

## 6. Every mutation is audited

Activation and rollback each append an event (`policy.activated`, `policy.rollback`) carrying the
version, document digest and rule count, inside the activation transaction. The runtime policy step
records the winning rule id and the active version, so a ledger entry can be explained later without
re-running the engine.

## 7. Explain is a read, not a second mode

Explain walks the same evaluation and prints the ordered match chain, the winning rule, the ceiling
and any inert rules. Secret-shaped arguments are redacted before printing, in CLI, API and ledger
output alike. Nothing in explain may write.

## 8. Non-goals

No Cedar/Rego/OPA dependency, no remote policy server, no per-tenant hierarchy in the local core, and
no regex: patterns are globs (`*`, `?`, `[abc]`).

## Slice map

`a` rule model and evaluator (`#151`, merged) · `b` lint/set/show (`#152`, merged) · `d1` runtime
context (`#188`, merged) · `c1` storage and atomic activation · `c2` rollback, cache, fail-closed load
· `d2` runtime consumes the active version · `b2` explain/export/import (re-homed to the post-thaw
follow-up per `#50` comment `7325771381`).

Written-by: Daythread Dev Lead

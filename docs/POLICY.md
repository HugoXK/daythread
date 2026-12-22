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
version, document digest and rule count, inside the activation transaction. They also write matching
`obs.audit` rows (`policy.activated`, `policy.rollback`) with the same version, document digest, rule
count and author (rollback adds the previous version); the audit row shares the mutation
transaction, so if it fails the version switch and the event roll back together. `policy.set_policy`
writes a `policy.updated` ledger event and audit row in the same transaction as the setting change.
The runtime policy step records the winning rule id and the active version, so a ledger entry can be
explained later without re-running the engine. Each gate evaluation that denies a step writes one
`policy.denied` audit row (actor `agent`, target the step id, with the step id, tool, risk, rule id,
reason and active policy version); a denying gate evaluation writes one row per denied step, and the
allow/deny/ask decision itself is unchanged.

## 7. Explain is a read, not a second mode

Explain walks the same evaluation and prints the ordered match chain, the winning rule, the ceiling
and any inert rules. Secret-shaped arguments are redacted before printing, in CLI, API and ledger
output alike. Nothing in explain may write.

## 8. Outbound targets and DLP findings

`runtime._decisions()` extracts one outbound target per step with
`outbound.extract_target(tool, args)` and classifies it with `outbound.classify(conn, kind, value)`.
A target key that is present but unparsable is at most `ask`; an extraction or classification error,
or a malformed value the classifier rejects, fails closed to `deny`. An unknown or unallowlisted
target is at most `ask`, never `allow`. An outbound `deny` (including a deny-listed domain) is final:
neither consent nor approval can lift it, and approval re-runs the gate before executing. An outbound
`ask` is not widened by a standing consent either: consent narrows only a policy `ask` that no
outbound or DLP gate produced.

The policy request also carries six step-declared context dimensions: `source`, `recipient_domain`,
`url_host`, `repo`, `time_window` and `budget_state`. `connector.call` and `mcp.call` read only from
their nested `arguments` (a dict, or a JSON string decoding to one; a falsey value is the empty
payload, and malformed JSON or a non-object yields no dimensions); every other tool, including
`message.send`, reads the top-level args. `recipient_domain` is the normalized domain of `to` and
never includes the local part; `url_host` is the normalized host of the first URL-like value
(`url`, `uri`, `target`, `endpoint`, `href`) when its scheme is http or https; `repo` must have the
`owner/name` shape; the direct string dimensions are trimmed. Missing, non-string, empty, malformed
or invalid-IDNA values are omitted rather than stored as `""`, because a wildcard pattern matches an
empty string: an omitted dimension therefore never matches `"*"`. These are step-declared match
inputs, not authenticated provenance: S7 owns principal provenance, and a value that fails its shape
check is not coerced.

`runtime._dlp_gate()` scans a step's payload before the step is decided, and stores findings as
kind, severity, span, detector and SHA-256 only, never as match text. Two exits skip that scan: a
step whose policy rules fail to load is denied before the gate is reached, and an invalid
`dlp.mode` is denied inside the gate before `dlp.scan()` runs. A step denied by a policy, outbound
or control rule is still scanned and keeps its `dlp` detail. See `runtime._dlp_gate()` for the
mechanics; `dlp.mode` is read with `get_setting(conn, "dlp.mode", "ask")`:

- `ask` (the default): the step waits for approval, and `dlp.redact` produces the preview.
- `block`: the step is denied and cannot be approved.
- `redact_preview`: no extra approval is required, but every preview is redacted.

An unreadable setting, an unknown mode, a scanner error or a redaction error fails closed to `deny`.
The mode never widens a policy `deny` or a control denial, and a control denial is equally final.

The per-step decision item gains `outbound` and `dlp` only when a target or a finding exists; a clean
step keeps the old keys and reason byte-for-byte. The approval summary carries only the redacted
preview, and the proposed-step ledger payload is redacted too. Raw arguments stay in `runs.args` and
`runs.plan` because execution and resume need them; they are never copied into the decision item or
the approval summary.

Both gates emit observability from the same evaluation. `_outbound_gate()` increments exactly one
of `outbound.allowed`, `outbound.asked` or `outbound.blocked` for every non-`(None, None)` outcome
(a step with no declared target increments none), and every `deny` appends one `outbound.blocked`
audit row with `actor="agent"`, `target=<step id>`, no `trace_id`, and detail keys exactly
`{step_id, tool, kind, decision, reason, matched, value_sha256}`. `_dlp_gate()` increments
`dlp.scans` once per completed `dlp.scan()` (clean or with findings) and, per finding, increments
`dlp.findings.secret` or `dlp.findings.pii` when the finding carries that `dlp.SEVERITY_*` value and
appends one `dlp.finding` audit row (`actor="agent"`, `target=<step id>`, no `trace_id`, detail keys
exactly `{step_id, tool, mode, kind, severity, span, sha256, detector}`). Neither gate puts raw
targets, arguments, scanned text or the DLP preview into an audit row: the blocked target is
represented only by the first 16 lowercase hex characters of SHA-256 of its UTF-8 value
(`value_sha256`). A setting read failure, an invalid `dlp.mode` or a `dlp.scan()` exception does
not increment `dlp.scans`.

Each gate evaluation writes its own counters and rows; the gates are not deduplicated. A run that
is proposed and then approved is evaluated twice, so its outbound counter and `dlp.scans` are
incremented once per evaluation and findings are audited once per evaluation. Telemetry is
fail-closed: if `obs.incr` or `obs.audit` raises inside either gate, the gate returns `deny` (never
`allow`, `ask` or `(None, None)`) with `reason="outbound telemetry failed"` or
`error="dlp telemetry failed"`; a write that committed before the fault stays in place and is not
rolled back.

## 9. Automatic freezes are observable, and their labels are bounded

A freeze the system applied itself must be distinguishable from one a human
applied. `/v1/health` `controls.auto_freeze` is additive: `armed` lists the
documented threshold/window pair and the count in the window for every wired
trigger, and `last` names the newest recorded episode (`trigger`, `observed`,
`threshold`, `window_seconds`, `freeze_id`, `created_at`, `active`); it is
`null` before the first episode and stays after `dt unfreeze` with
`active: false`. `/metrics` exports `daythread_auto_freeze_total{trigger}` (the
number of recorded episodes, monotonic: a storm that repeats while the scope is
frozen writes nothing) and `daythread_auto_freeze_active{trigger}` (1 only while
that freeze is active), and `daythread_flag{name}` for every documented flag.
The banner says the freeze was automatic and carries the observed count,
threshold and window; manual and safe-mode text is unchanged either way.

Label cardinality is fixed by code, not by data: the only `trigger` values are
the ones in `AUTO_FREEZE_TRIGGERS` and the only `name` values are the keys of
`FLAG_DEFAULTS`, so no stored row, setting, or user string can add a series.
These surfaces are reads: they write nothing and never decide a gate. An
unreadable controls store fails closed exactly as the rest of the controls
surface does — the health document keeps `safe_mode: true` and its `error`, the
auto-freeze key degrades to `{"armed": [], "last": null}`, and `/metrics` and the
banner still render rather than raising.

## 10. Non-goals

No Cedar/Rego/OPA dependency, no remote policy server, no per-tenant hierarchy in the local core, and
no regex: patterns are globs (`*`, `?`, `[abc]`).

## 11. Guardrail findings and injection rules

`daythread/guardrails.py` is the slice-1 guardrail scanner (`#94`). It reuses
`dlp.scan` unchanged for secret and PII findings and adds the deterministic
rule table `RULES` for injection findings:

| Rule id | Kind | Severity | Stage |
|---|---|---|---|
| `instruction_override.ignore` | `instruction_override` | high | input, output |
| `role_spoof.system_tag` | `role_spoof` | high | input, output |
| `role_spoof.role_prefix` | `role_spoof` | medium | input, output |
| `delimiter_escape.boundary_marker` | `delimiter_escape` | high | input, output |
| `exfiltration.secret_request` | `exfiltration` | high | input, output |
| `tool_injection.invoke` | `tool_injection` | high | input, output |
| `tool_injection.tool_call_json` | `tool_injection` | high | input, output |

Findings are ordered by `(span start, span end, kind, rule id)`, where a secret
or PII finding uses its `detector` as the rule id; a finding carries its span
and a truncated SHA-256 and never the matched text. `stage` is `input` or
`output`; rules marked both apply to either. Secret and PII findings keep the
exact fields `dlp.scan` returns.

Recording is fail-closed in its own transaction: `record()` writes one
`guardrail_findings` row and exactly one `guardrail.finding` audit row per
finding, with `kind`/`severity`/`action`/`run_id` and the finding id in the
audit detail and no raw text. If any audit write fails, the batch rolls back
and nothing is committed. `redacted_snippet` is at most 240 characters and
masks every span from the findings, the full-text `dlp.scan` and the rule table
with `[REDACTED:<kind>]`, so a stored row cannot reveal the matched region or a
nearby secret.

`dlp.py`, its detectors and its `redact()` semantics are unchanged.

## 12. Guardrail output policy

`guardrails.policy(conn, text, now=None)` applies `guardrails.output.mode` (`off`/`warn`/`ask`/`block`, default `ask`) and `guardrails.allowlist` (JSON object `{rule_id: ISO-8601 expiry with timezone}`) to injection findings from `scan(text, "output")`; secret/PII findings stay with `_dlp_gate`. `off` returns `allow` without reading the allowlist or scanning; `warn` proceeds, `ask` forces approval (standing consent cannot lift it), and `block` denies. The runtime gate runs only for external steps, after `_dlp_gate`; other risks are untouched. A finding covered by an entry whose expiry > `now` (the expiry instant is already expired) moves to `allowlisted` and is recorded with action `warn`, `allowlisted: true` and `expires_at` in the audit detail; expired or other-rule entries suppress nothing.

Bad config (unknown mode, malformed/non-object allowlist, unknown rule id, non-string/naive expiry) raises `ValidationError`; policy or record failure denies the external step with no outbound side effect. `record()` writes one row and one audit row per finding in one transaction (all roll back on audit failure) and never stores raw text. This slice never rewrites or redacts the payload.

## 13. Canary tokens

`daythread/canary.py` adds an opt-in per-install canary token (`#732`). `guardrails.canary.mode` is `off` (default) or `block`; an unknown value raises `ValidationError` naming the setting and bad value. `guardrails.canary.token` is either missing/empty or exactly `DT-CANARY-` followed by 32 lowercase hex characters (`secrets.token_hex(16)`). `ensure_token(conn)` returns a valid stored token without writing or auditing again; otherwise it stores a new token, writes one `guardrail.canary.issued` audit row and commits. Because `obs.redact` masks any detail key containing `token`, the audit detail is `{"canary_sha256": <full 64-hex sha256(token)>}` (Lead ruling `7872669091`); the raw token is never in an audit row, finding row or manifest; `dt config show` masks `guardrails.canary.token` by default (final segment `token`), and only the explicit `dt config show --reveal` or reading the local setting/system prompt shows it. A non-empty malformed token raises `ValidationError` naming the setting without echoing the value; the token is stored in plaintext locally because it must be planted and matched, and it is a tripwire, not an authentication credential.

`context._compile_context` resolves the canary state once after validating `task` and before the request-token estimate. In `block` mode it calls `ensure_token(conn)` and appends `canary.instruction(token)` after `SAFETY_INSTRUCTION`; the token appears only in `messages[0]["content"]`, the budget estimate and `_system_content()` use the same prefix, and the manifest, sections and `context_hash` carry no raw token. In `off` mode `ensure_token` is not called, the token setting is neither read nor written, and the prompt and `context_hash` are byte-identical to before.

`canary.find(conn, text)` validates `text`, returns `[]` when mode is `off` or no token is configured (without reading the token in `off` mode), and otherwise returns one finding per exact case-sensitive occurrence: `{rule: "canary.exfiltration", kind: "canary", severity: "high", stage: "output", span: [start, end], sha256: <full 64-hex sha256(token)>}`; never the raw token. In `runtime._decisions`, external steps (`spec.risk == "external"` only) run the canary gate independently of `guardrails.output.mode`, after the existing outbound/DLP/output-policy gates, with the authoritative run id (`trace.get("run_id") or run_id`, never the step id). `off` does nothing and reads no token; `block` scans `_payload_text(step)`, records findings via `guardrails.record(..., "output", "block", run_id=<authoritative run id>, text=...)`, and denies with detail `{"count": N}` and reason `canary block: N finding(s)`. The deny is final and consent cannot lift it. Before the decision item is assembled, canary findings are also redacted from any DLP preview and outbound target/reason/match strings, so the raw token does not appear in the item even when DLP's entropy detector misses a low-entropy token; a field whose redaction fails is hidden. A bad mode/token or scan error denies with `{"error": "canary check failed"}`; a record error (including audit failure rollback) denies with `{"error": "canary record failed"}` and leaves no finding row without its audit row. Non-external steps are never scanned.

Rotation needs no new CLI: `dt config set guardrails.canary.token ""` clears the setting, so the next compile in `block` mode issues a new token and one new `guardrail.canary.issued` audit row; the old token is no longer in new prompts and is no longer detected. An operator who needs the raw token reads the compiled system prompt or the local setting; `dt guardrail status`, audit detail and bench output never print it. The token protects against exfiltration of the planted prompt token, not general data loss.

## Slice map

`a` rule model and evaluator (`#151`, merged) · `b` lint/set/show (`#152`, merged) · `d1` runtime
context (`#188`, merged) · `c1` storage and atomic activation · `c2` rollback, cache, fail-closed load
· `d2` runtime consumes the active version · `b2` explain/export/import (re-homed to the post-thaw
follow-up per `#50` comment `7325771381`).

Written-by: Daythread Dev Lead

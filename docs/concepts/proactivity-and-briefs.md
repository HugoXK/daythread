# Proactivity and briefs

[Concepts index](README.md)

**Signals** (calendar, tasks, commitments, inbox) become **candidates** for
proactive action; a per-day **interrupt budget** caps how many surface, and
**feedback** (dismiss/accept) tunes later ranking. A **brief** is the morning
or evening summary computed from local state only — what needs you now, what
is scheduled, which runs are waiting — and it never sends anything. `dt demo`
seeds a synthetic day for trying a brief offline.

Signals carry a structured envelope with a `status` of `pending`,
`processing`, `processed` or `dlq`; a bounded queue (`signal_queue_max`)
refuses ingest at the cap and webhook ingress maps that to HTTP 429. Subject
and object are linked to existing entities by alias lookup only (never create
or merge), unresolved values stay raw with `unresolved: true`, and a failed
link dead-letters the row with `entity-link-failed`. A dead-lettered row can be
retried once through the same normalization path, which audits
`signal.replayed`; `dt signal show` redacts payload output and never opens a
socket.

Candidate scoring uses persisted contextual-bandit arms keyed by
`(kind, UTC-hour bucket, channel)`, with buckets `morning` 06:00-11:59,
`afternoon` 12:00-17:59 and `evening` 18:00-05:59. Arms start at
`alpha = beta = 1` and are explored only when `pulls >=
proactivity.bandit.cold_start` (default 50); below cold start, and always for
a safety kind such as `approval` (`proactivity.bandit.safety_kinds`), scoring
is the fixed 0.35/0.30/0.20/0.15 formula with no arm update. Feedback maps
accept/ignore/mute to rewards 1/0/-1 with decay
`proactivity.bandit.decay` (default 0.98), clamped to `[1e-6, 1e6]`. Corrupt
arms reset to the uniform prior with audit `proactivity.arm_reset`. Weight
versions are persisted and `dt proactive weights --rollback <version>`
restores a prior version's JSON exactly, with audit
`proactivity.weights_rolled_back`; `dt proactive explain <id>` shows the
contributions, active weights version and any reset reason. Hard constraints
(quiet hours, daily budget, muted kinds) are applied after scoring and defer
delivery with `quiet`, `budget-full` or `muted` rather than violating a cap.

See [CLI](../CLI.md) for `dt brief`, and [RECIPES](../RECIPES.md) for a worked
morning brief.

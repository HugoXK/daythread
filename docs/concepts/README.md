# Concepts

The vocabulary Daythread uses, in the order a user meets it. Each entry is a
short, checkable summary with a pointer to the reference page that owns the
details.

## Facts and evidence

A **fact** is a typed, timestamped statement (`subject_type`/`subject_id`,
`predicate`, `object` — the value — `sensitivity`, `tags`) stored in `daythread.db`. Types are
`self`, `person`, `project`, `org`, `routine`, `goal`; sensitivity controls
whether a fact is redacted in listings and excluded from model context. Every
fact records **provenance**: ledger event ids and, since #71, evidence rows that
quote the source (a fact with no supplied evidence gets a synthetic `user` row,
never a fabricated quote). Facts are never overwritten in place: a new value
**supersedes** the old one, which stays in history, and deletes are tombstones.
Extracted candidates (the model is not trusted to write facts) wait in a review
queue until accepted or rejected. `dt fact why` shows the evidence behind a
fact.

See [Entities](../ENTITIES.md) for aliases, merge/split and restore, and
[Troubleshooting](../TROUBLESHOOTING.md) for error codes.

## Runs and steps

A **plan** is an ordered set of tool steps proposed by the planner or by a
caller (`runtime.propose_plan`). Steps are validated and normalised before they
become a **run**; the run stores the canonical plan text and its hash, plus
state, checkpoints and budget. **Steps** execute one at a time (or as a DAG with
parallel branches where independent), with retries, timeouts, per-step temp
directories and resume from a checkpoint. The run ledger records each step's
payload and hash. Execution is separated from proposal: nothing runs as a side
effect of proposing a plan.

See [CLI](../CLI.md) for `dt plan`, `dt show`, `dt runs` and `dt approve`, and
[REPLAY](../REPLAY.md) for inspect/dry-run replay.

## Policy, approval and consent

**Policy** answers one question per step: is this tool call `allow`, `ask`, or
`deny`? A request carries a risk tier (`read`, `write`, `external`,
`destructive`), tool, resource and context (including the step's taint).
Capability rules are glob-only; precedence is deny, then specificity, then
priority, then the lexicographically smallest rule id. Legacy
`policy.<risk>` settings compile into rules rather than bypassing them. An
evaluable failure refuses; it does not fall through to `allow`.

**Approval** is the user's decision on an `ask`. The approval row binds the
canonical plan text and its sha256 (`diff_hash`); if the plan changes after the
approver saw it, execution refuses and marks the approval stale. An approval is
consumed once.

**Consent** is a standing, scoped, expiring and revocable grant that lets a
capability reach a resource through a connector without asking each time. It
can only turn an `ask` into an `allow`: a `deny` always wins, an untrusted step
is never widened, and glob patterns are narrow (no bare `*`, no regex).

See [POLICY](../POLICY.md) for the full precedence and versioning contract,
and [CONNECTOR-SDK](../CONNECTOR-SDK.md) for OAuth and connector consent.

## Ledger

The **ledger** is the append-only audit record. It has two hash chains: a global
`events` chain for every state change and a per-run `run_steps` chain for each
step, both serialised so concurrent writers cannot fork a chain. Each row
carries `prev_hash` and `hash`; `ledger.verify_run` recomputes a run's chain and
`verify_run_detailed` adds checkpoint and anchor checks. The design goal is
**tamper-evidence** — edits outside the ledger, or a rewritten row, break
verification and are visible in `dt doctor` and `dt audit`. It is not
tamper-proof against a host root, which is the threat model's residual risk.

See [REPLAY](../REPLAY.md) and `docs/DESIGN.md` §5 for the schema.

## Memory lifecycle

A fact moves through **active → superseded** (a newer fact replaces it, with
the old row kept in history) or **deleted** (tombstone). Archive/decay settings
(`memory.archive_threshold`, `memory.archive_after_days`) move stale facts out
of recall without destroying them, and `archived_at` is tracked on the row.
Reclassification (sensitivity changes) applies the new sensitivity to search
and model context immediately; embeddings whose content hash no longer matches
the fact are skipped and counted. `dt memory reindex` rebuilds the local
embedding index; semantic search is optional and degrades to lexical search
when it is absent.

See [ENTITIES](../ENTITIES.md) for the entity graph, and [CLI](../CLI.md) for
`dt memory` commands.

## Sync, relay and backup

A **sync bundle** is a passphrase-encrypted (AES-GCM) record. There are two
formats, and they carry different things:

- **v2 delta sync** (`daythread.sync.v2.delta`, built by `sync.build_delta_bundle`
  and pushed by `dt sync push`) carries only the rows in `SYNCABLE_TABLES` —
  entities, facts, tasks and commitments. Device-local tables (runs, steps,
  events, audit, model usage, settings, sync state) are excluded from the
  change log (`syncops.LOCAL_ONLY_TABLES`), because the ledger is per-database
  by construction. It adds per-table monotonic versions, cursors and tombstones,
  with conflicts recorded and resolved explicitly.
- **v1 full bundle** (`daythread.sync.v1`, built by `sync.build_bundle` from
  `backup.build_payload`) is the whole-database snapshot used by
  `dt sync export` and by `dt sync push --full` (and by `dt backup` restore).
  Its table list is the full `backup.TABLES` set, which **does** include
  `settings`, `events`, `runs`, `run_steps`, `audit`, `model_usage` and other
  local tables, and does not include `commitments`. Full-bundle import follows
  the v1 rules in [SYNC.md](../SYNC.md) (`restore_payload`).

The relay only stores opaque encrypted bundles; it cannot read them. A
**backup** is a local checksummed snapshot with redaction applied before writing
and device-local secrets excluded; restore verifies the checksum and can be
checked with `dt restore FILE --verify`.

See [SYNC](../SYNC.md), [SYNC-STATE-MACHINE](../SYNC-STATE-MACHINE.md) and
[COMPLIANCE](../COMPLIANCE.md).

## Proactivity and briefs

**Signals** (calendar, tasks, commitments, inbox) become **candidates** for
proactive action; a per-day **interrupt budget** caps how many surface, and
**feedback** (dismiss/accept) tunes later ranking. A **brief** is the morning
or evening summary computed from local state only — what needs you now, what
is scheduled, which runs are waiting — and it never sends anything. `dt demo`
seeds a synthetic day for trying a brief offline.

See [CLI](../CLI.md) for `dt brief`, and [RECIPES](../RECIPES.md) for a worked
morning brief.

## Connectors and MCP

A **connector** is a versioned manifest plus an adapter (or a mock provider)
that maps an external source into Daythread entities; the SDK covers OAuth,
sync state, quotas and replay protection. Connector content is **untrusted**:
it taints the steps that read it, and outbound actions are classified by
`outbound.py` and dialled through `net.py`'s egress guard, which is
deny-by-default. **MCP** appears in two directions: Daythread can consume MCP
servers as connectors, and `dt mcp serve` exposes Daythread as a stdio MCP
server for other agents — read-only unless started with `--allow-write`, and
proposing a write still goes through policy and approval.

See [CONNECTOR-SDK](../CONNECTOR-SDK.md), [THREAT-MODEL](../THREAT-MODEL.md)
and [Architecture](../architecture.md) for where these boundaries sit in the
tree.

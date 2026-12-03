# Sync apply and evidence state machine

Status: **post-freeze design record for #77, not implemented by the head it
describes.** The branch head `277d82769d602f176481747978a92b924210013a` (tree
`ff5d1acef844731b7d4ae64b9dc90a134e96df4e`, parent `d6f48da5`, base
`09afe1c3`) implements the four-rule import split of #277; everything marked
*required* below is the contract the next code card has to meet, and every
"measured" line was produced on that tip and on `d6f48da5` with the probe
scripts named in `Acceptance tests`. This file is documentation only: it changes
no code, and it does not claim that the tip already satisfies it.

Every statement about the code carries a `file:line` from the tip. Line numbers
are frozen at that sha; anything I could not read there is marked *unverified*.

The subject is one question: **what evidence does a device keep for "I already
have this", what happens to that evidence when the value is erased, and which
ops count as rivals after the erase.** Sections 1–6 answer it; `Invariant`,
`Schema and upgrade`, `Acceptance tests` and `Out of scope` make it testable.

## 1. Reflected evidence, and what an erase does to it

### 1.1 What the tip stores

A device keeps four independent traces of an entity's sync history:

- `sync_versions(entity_table, entity_id, last_version, payload_hash)`
  (`daythread/migrations.py:1776-1782`) — the newest version, plus the digest of
  the payload reflected at that version. Written by `_set_entity_version`
  (`daythread/syncops.py:124-165`), which every local write (`record`,
  `:236-300`, call at `:290`) and every applied op (`apply_ops`, `:875-883`)
  reaches.
- `sync_reflected(entity_table, entity_id, version, payload_hash)`
  (`daythread/migrations.py:1788-1794`) — the per-version history of reflected
  digests, written at `daythread/syncops.py:156-165`. This is what answers
  "did I write or apply *these* bytes at *this* version" after `forget_peer`,
  which wipes `sync_applied` and `sync_cursors` but not these rows
  (`forget_peer`, `:489-496`).
- `sync_ops` — the local change log (`record`, `:236-300`; schema at
  `daythread/migrations.py:1740-1760`). `scrub_entity` rewrites it.
- `sync_conflicts` (`daythread/migrations.py:1795-1809`) — advisory records with
  a copy of the peer's payload (`:1804` is nullable; `_record_conflict` fills it
  at `daythread/syncops.py:652`).

Classification uses the first two: `_was_reflected`
(`daythread/syncops.py:179-195`) returns true only when the reflected digest for
`(entity, version)` equals the arriving op's `payload_hash`. `scrub_entity`
(`:986-1029`) deletes every reflected row for the entity (`:1014-1017`) and
re-inserts one per logged version carrying the scrubbed digest (`:1018-1026`),
then moves `sync_versions` to the same digest (`:1028`). The rewrite is
deliberate: after an erase the log must not carry the value, so the digests that
describe the log must describe the scrubbed bytes, or a replay of the rewritten
bundle would look like a brand-new rival and write a conflict row (comment at
`:1011-1013`, pinned by
`tests/test_sync_ops.py:792` `test_replaying_the_rewritten_bundle_after_an_erase_records_no_conflict`).

### 1.2 The gap this creates

Because the scrub rewrites the digests, a peer's **pre-erase** op can never
match `sync_reflected` again. At the tip it therefore falls through to rule 4
(`daythread/syncops.py:802-807`) and becomes a conflict whose `payload_json`
holds the value the user erased (`:652`). Measured on `277d8276` with
`/tmp/dl-replay-erase.py`: pull the bundle, hard-erase the subject,
`forget_peer`, replay the pre-erase bundle →

```
replay after forget_peer: applied {} stale 0 conflicts 1 skipped 0 | facts 0
conflicts rows: 1 | has secret: yes
full-db hits: [('sync_conflicts', 'payload_json', 1)]
```

So the current evidence chain is self-consistent for "replay of what I
reflected", and broken precisely where the bytes were promised gone.

### 1.3 Contract (required)

- **R1.** A `sync_reflected` row means: *this device wrote or applied exactly
  this digest at this version*. It is evidence about the local history, never a
  statement about what the peer holds.
- **R2.** An erase rewrites local history: after `scrub_entity`, every logged
  version of the entity reflects the scrubbed digest. A pre-erase op therefore
  no longer matches; that is expected, not corruption.
- **R3.** The erased entity is recorded durably and distinctly from "never
  seen" and from "soft-deleted" (section 3). While that record exists, an op for
  the entity is classified `erased`, counted once, and **skipped**: it is not
  applied, and it adds no conflict carrying the value (see Q1 for the optional
  typed audit row).
- **R4.** A genuine rival that arrives *after* the erase is indistinguishable
  from a pre-erase op without reading its payload bytes. Reading them is exactly
  what the erase forbids, so both are `erased` skips. This is a deliberate,
  lossy-by-design rule: after a hard erase the only remaining truth is the
  tombstone; recovery of the value is a backup restore, not a merge (section 5).
- **R5.** The skip is not silent: `apply_ops` returns `counts["erased"]` and the
  pull result (`daythread/sync.py:190-200`) and `dt sync status`/`pull --json`
  carry it, so a user can see "3 ops skipped: entity erased" instead of the
  current conflict row.
- **R6.** The arriving op is never copied anywhere: no payload bytes into
  `sync_ops`, none into `sync_conflicts` (section 2). The only ops that exist
  for an erased entity are the local scrubbed tombstones written by the erase
  itself (`scrub_entity`, `daythread/syncops.py:1006-1010`).

The distinction "pre-erase op vs post-erase rival" is therefore resolved by
**policy on the marker**, not by inspecting bytes: while the marker exists both
are skips; without it (a database whose marker was lost, see 3.4) both fall back
to the conservative conflict path, and that fallback must scrub the payload
before storing it.

### 1.4 Where the erased check sits in the order

The tip's order (`daythread/syncops.py:761-889`) is:

1. `is_applied(op.id)` → `skipped` (`:761-765`).
2. **required new:** `erased(table, entity_id)` → `erased` + skip, evaluated
   before every version comparison, because a marker outranks version
   arithmetic: an erased entity has no history left to compare against.
3. `local_version == 0` and a row is present, or `version > local_version` →
   apply path, with the base-0 bootstrap skip at `:812-817`, the missing-row
   split at `:823-844`, and the resurrect check at `:850-862` unchanged.
4. `version <= local_version` → reflected skip (`:783-791`), base-0 older-than
   catch-up (`:792-801`), else conflict (`:802-807`).

`_validate_op` (`:658-724`) runs before all of this and stays fail-closed: one
malformed op rolls the bundle back, cursor included.

Every terminal branch must end in `mark_applied` (`:513-517`) and the peer
cursor advance (`set_cursor`, `:469-479`); the tip already does that for all
three buckets (`:788-790`, `:798-800`, `:804-806`), and the new `erased` branch
must do the same. That is what makes the second pull of an identical op
`skipped` and the second pull after `forget_peer` an `erased` skip rather than a
second conflict (section 5).

## 2. Peer payload bytes in a conflict record

### 2.1 What the tip does

`_record_conflict` (`daythread/syncops.py:629-655`) inserts the peer's
`payload_json` verbatim at `:652`, deduplicated by op id (`:634-635`,
`_conflict_exists` `:622-627`). The table's column is nullable
(`daythread/migrations.py:1804`), but nothing writes NULL. The erase paths
delete these rows only for ids they can still reach at erase time: the scoped
delete inside `forget_subject(hard=True)` (`daythread/privacy.py:81-85`) and the
one in `purge_tombstones` (`:134-138`). Anything recorded *after* the erase is
never reached, because the facts row is gone (`:101`) and the purge selects from
`facts` (`:120-124`). Measured: `full-db hits: [('sync_conflicts',
'payload_json', 1)]` after a later peer edit (section `Acceptance tests`).

### 2.2 Contract (required)

- **C1.** For an entity with no erased-marker: yes, the record keeps the peer
  payload — the S02 merge workflow needs the rival bytes to show a human what
  collided, and the existing whole-database scan test
  (`tests/test_sync_ops.py:608-653`) proves the erase removes them.
- **C2.** For an entity with an erased-marker: **no peer bytes, ever.** An
  `erased` skip either records nothing (option B of Q1) or exactly one typed
  row with `payload_json = NULL` (option A); in both cases the payload never
  reaches the database, the bundle stays the only copy, and the peer's bytes
  are not written to any column.
- **C3.** The typed record, when one is written, carries exactly: `id`,
  `entity_table`, `entity_id`, `op_id` (the peer's random uuid, not derived from
  the value), `device_id`, `base_version`, `local_version`, `remote_version`,
  `reason` ∈ {`rival_live`, `missing_row`, `erased`}, `created_at`, `resolved_at`.
  That needs one new column, `reason TEXT` (`payload_hash TEXT` is optional for
  live rivals only).
- **C3a.** For `reason = 'erased'`, `payload_json` is NULL **and so is any
  digest of the payload**. A sha256 over the canonical payload is a
  confirmation oracle for a low-entropy value (an address, an email), so
  storing one would defeat the erase as effectively as storing the bytes. The
  versions and the random op id are the only per-event facts kept.
- **C4.** `dt sync conflicts` must render a no-bytes row as
  `payload: withheld (entity erased)` and `dt sync resolve` must accept it
  (there is nothing to merge; the only resolution is `dismissed`).
- **C5.** The marker is the proof of erasure; the row itself is the audit that
  an erasure collided with a peer write. The row must never become a way to
  reconstruct the value: no `resolution_json` copy, no merged value, no
  evidence snippet (`evidence.purge_facts` at `daythread/privacy.py:93` still
  applies).

## 3. The durable erased-entity set

### 3.1 Why neither current key reaches late arrivals

- `facts` is deleted at erase (`daythread/privacy.py:101`), so
  `purge_tombstones`' selection (`:120-124`) can never see the entity again.
- The scoped conflict delete (`:81-85`) runs inside the erase transaction and
  sees only rows that exist then; `purge_tombstones` re-runs it by fact id
  (`:134-138`), which is also gone.

Measured: `purge_tombstones(0)` after the late conflict returns
`{'facts': 0}` and leaves `sync_conflicts.payload_json` intact.

### 3.2 The marker table (required)

```
sync_erased(
  entity_table TEXT NOT NULL,
  entity_id    TEXT NOT NULL,
  erased_at    TEXT NOT NULL,
  erase_version INTEGER NOT NULL,   -- version of the tombstone written at erase
  tombstone_hash TEXT NOT NULL,     -- digest of the scrubbed payload
  reason       TEXT NOT NULL,       -- privacy.forget | undo.facts.delete | privacy.purge
  PRIMARY KEY (entity_table, entity_id)
)
```

Write points — all inside the caller's existing transaction, never a second
commit:

- `privacy.forget_subject(hard=True)`, next to the tombstone/scrub loop
  (`daythread/privacy.py:98-101`).
- `privacy.purge_tombstones`, in the per-id scrub loop (`:141-142`).
- `tools.apply_undo` for `facts.delete` (`daythread/tools.py:861-868`), which
  already calls `record_tombstone` + `scrub_entity` (`:865-866`).
- Any future erase path; the helper lives in `syncops` and the erase paths call
  it, so there is exactly one writer.

Read points:

- `apply_ops`, as step 2 of the classification order (section 1.4).
- `privacy.purge_tombstones`, as the second selection source (3.3).
- `dt sync conflicts`/`dt sync status`, to label rows and count them.

Lifetime: from the erase transaction until a v1 full-restore import
(`sync.import_bundle`, `daythread/sync.py:248-272`, which calls
`syncops.reset_cursors` at `:264`) — see 3.4. Pull, push, `pull --full`,
conflict resolution, and any later erase do **not** delete it. It is not
garbage: it is the only lasting record that a value must never come back, and
compaction of `sync_ops` (deferred, `docs/SYNC.md` section *Compaction
(deliberately deferred)*) must not remove it.

### 3.3 Purge semantics (required)

`purge_tombstones` gains the marker as a second source of ids:

1. soft-deleted facts older than the cutoff (existing query, `:120-124`);
2. `SELECT entity_table, entity_id FROM sync_erased` whose latest conflict rows
   are older than the cutoff (proposed: conflict `created_at < cutoff`).

For every such id: delete `sync_conflicts` scoped by `(entity_table,
entity_id)` (still never table-wide, keeping
`test_erase_keeps_other_entities_conflict_rows`, `tests/test_sync_ops.py:655`),
re-scrub `sync_ops` via `scrub_entity` (idempotent, `:1006-1010`), and keep the
marker. The return value gains `{"erased": n}`; `facts`/`history` counts keep
their current meaning.

### 3.4 The one sanctioned resurrection

A v1 `dt backup import` replaces table contents and calls `reset_cursors`
(`daythread/sync.py:264`), which clears `sync_cursors`, `sync_applied` and
`sync_versions` (`daythread/syncops.py:499-505`). Two consequences the state
machine must state explicitly:

- `sync_reflected` must be cleared there as well (it is not today, `:499-505`).
  Otherwise the restored database claims to reflect bytes it no longer holds,
  and the first pull of a peer op at a reflected version is skipped as `stale`
  instead of applied.
- The marker must be cleared there as well, because a restore is the documented
  way to bring a value back; a stale marker would skip every op for that entity
  forever. Both deletes belong in the same v1-import transaction, and the
  existing `sync.imported` audit (`daythread/sync.py:266-271`) reports the
  counts alongside them.

## 4. Counter reconciliation and the status surface

The counters are part of the contract because they are what the seats and the
user read:

- `counts` in `apply_ops` (`daythread/syncops.py:743-752`) gains `erased`;
  `apply_delta` passes counts through an explicit whitelist
  (`daythread/sync.py:190-200`), so `erased` must be added there or it silently
  disappears from the CLI JSON.
- `status()` (`daythread/syncops.py:957-984`) reports `conflicts` as the count
  of unresolved rows (`:917-928`); erased skips are not conflicts and must not
  inflate it. A separate `erased` count belongs in the same object.
- `push_slot()`/`remember_push_slot()` (`:930-955`) are unchanged by this card;
  they were fixed for N1 in the tip.

## 5. Idempotency, replay, and undo

- **Second identical bundle, same peer, no `forget_peer`:** every op is already
  in `sync_applied`, so the pull reports `skipped == ops` and adds no conflict
  (`:761-765`). This is true today for all three buckets and must stay true for
  the `erased` bucket.
- **`pull --full`:** `forget_peer` wipes cursors and applied ids
  (`:489-496`), so every op is reclassified. For an erased entity each one is
  an `erased` skip: `applied {}`, `stale 0`, `conflicts 0`, `erased == ops`,
  cursor advanced to the bundle's vector. The whole-database scan stays empty.
- **Second `pull --full`:** same reading again; the marker is idempotent by
  primary key, and `mark_applied` (`:513-517`) plus `set_cursor` (`:469-479`)
  keep the counts from growing (one count per pull, never a duplicate row).
- **A genuinely newer op after the erase** (v3 on an entity erased at v2) is
  also an `erased` skip, not an apply: resurrection loses to the tombstone,
  which `docs/SYNC.md:141-145` already promises. When a person restores the
  value, it is a v1 backup restore (3.4) or a fresh local write under a new id.
- **Undo:** `tools.apply_undo` for `facts.delete` (`daythread/tools.py:851-869`)
  is an erase, so it writes the same marker; the undo of a *sync conflict* is
  `dt sync resolve`, not an undo record.

## 6. Deletion propagation and the receiving device

The invariant says what must not remain here. It does not say that a deletion
*travels*, and a device that keeps the value out of every table but never logs
the delete still fails the feature: the peer keeps a live copy, and only
omission separates the two.

### 6.1 A delete must be logged even when the entity has no prior op

`sync_ops` is the only description a delta bundle has of a deletion, so an
entity that was never logged has nothing to rewrite. Measured on `277d8276`
with `/tmp/dl-delete-unlogged.py` (raw fact row, no `sync_ops` row, then the
`facts.delete` undo path, `daythread/tools.py:851-866`):

```
tip     : sync_ops [(1, 'delete', 1)] | peer apply deleted {'facts': 1} | peer deleted_at <ts>
mutant  : sync_ops []                 | peer apply ops 0              | peer deleted_at NULL
```

The mutant deletes `syncops.record_tombstone` at `daythread/tools.py:865` (one
line, same sha). The peer's row stays live and no conflict is recorded, so the
divergence is silent.

`scrub_entity` is not a substitute (`daythread/syncops.py:986-1029`): it rewrites
ops that already exist and returns `0` when there are none. On the ordinary
remember path the `add` op exists, so the mutant is **masked** — `scrub_entity`
rewrites the add into a delete tombstone and the peer still deletes (`deleted
{'facts': 1}`, measured on the same mutant). A test built on the remember path
alone cannot pin this guard; the fixture has to be an entity with no logged op.

The hard-erase path is independent: `privacy.forget_subject(hard=True)` logs its
own tombstone (`daythread/privacy.py:99`), so the same raw-row probe yields
`[(1, 'delete', 1)]` and a peer tombstone on both the tip and the mutant.

### 6.2 What the receiving device keeps

`_apply_delete` (`daythread/syncops.py:587-599`) is a soft delete for facts: it
sets `deleted_at`/`updated_at` and leaves every value column. Measured: a peer
holding `object = "erase-me"` that applies the erase's delete op ends with
`deleted_at` set and `object` unchanged. That is the `Out of scope` decision
below — the erase binds the device that runs it — not a second contract; this
section pins only that the receiver gets a tombstone and never a resurrection.

### 6.3 Acceptance tests

- `test_delete_of_a_row_with_no_logged_op_reaches_the_peer` — raw fact row, undo
  path; assert one `delete` op for the entity, peer `deleted_at` set,
  `conflicts 0`. Must fail with the `daythread/tools.py:865` call removed.
- `test_hard_erase_of_a_row_with_no_logged_op_reaches_the_peer` — same fixture,
  `forget_subject(hard=True)`; assert one delete op and the peer tombstone. Green
  on the tip and on the mutant, because `privacy.py:99` logs independently; the
  test pins that independence.
- `test_receiving_device_tombstones_without_resurrecting` — peer applies the
  bundle twice: `deleted_at` set, `conflicts 0`, no live row, and the second
  pull reads `skipped`/`stale`, never an apply.

## Invariant

> After `forget_subject(hard=True)`: no command sequence — pre-erase bundle
> replay, `pull --full`, plain cursor pull, `purge_tombstones`, re-replay —
> leaves the value in `facts`, `fact_history`, `events`, `sync_ops`,
> `sync_reflected` or `sync_conflicts`; asserted by a full-database scan over
> every table and column, not per-table spot checks.

As a test assertion this is one helper, `dbfull_hits(conn, needle)` (proposed
`tests/_scan.py`), which iterates `sqlite_master` tables, `PRAGMA table_info`
columns and runs `SELECT COUNT(*) ... WHERE CAST(col AS TEXT) LIKE ?`; it
returns `[]` for the erased value and returns the offending `(table, column,
count)` otherwise. Every test in the acceptance list below calls it; a per-table
assertion does not satisfy the invariant.

## Schema and upgrade

The state machine adds objects (`sync_erased`, `sync_conflicts.reason`, and
optionally `sync_conflicts.payload_hash`). Where they go and what happens to databases
built by an earlier build of this branch is part of the contract, not a
footnote.

### S1. A new migration entry, never an edit to v25

The objects belong in a **new registry entry, v26**, registered in
`MIGRATIONS` (`daythread/migrations.py:1831`, and see the append-only rule at
`:1829-1830`). Editing `_migrate_v25` is refused because the registry stores
each entry's source checksum on first apply (`:295-311`), and a changed released
entry is exactly the drift this tip already triggers:

- A database created by the `d6f48da5` build and opened with the `277d8276`
  code raises `MigrationDriftError` at `migrations.py:747`:
  "refusing to migrate: migration v25 (entity delta sync op log, cursors, and
  conflicts) changed after it was applied; restore the pre-migration snapshot or
  re-baseline with `dt db migrate --accept-drift` after review".
- `migrate(conn, accept_drift=True)` returns `25`, leaves the database at
  `user_version 0`, still has no `sync_reflected`, re-stamps v25 with
  `legacy = 1` (`_rebaseline`, `:717-732`) and then the first
  `syncops.record_row` raises `sqlite3.OperationalError: no such table:
  sync_reflected`.

That is the branch's own recovery command moving a drifted database into a
schema the code cannot write; seat 1 measured the same table-missing failure
(review `6177089284`).

An idempotent start-up DDL path outside the registry is also refused: it would
be invisible to `dt db verify`/`schema_migrations`, absent from the migration
chain and its checksum, untested by the migration engine, and racy against a
concurrent open. The registry is the only place a schema change is recorded.

v26 is the only entry that may carry the state machine's schema, and it also
carries the **backfill**, because a database migrated by this branch before the
state machine existed can already hold conflict rows with erased bytes:

1. Add `sync_erased` with the columns from 3.2.
2. Add `sync_conflicts.reason TEXT`; backfill existing rows with
   `reason = 'legacy_rival'`. Do not add a payload digest: the rows that will
   be nulled in the next step must not gain a new value-derived fingerprint.
3. For every `(entity_table, entity_id)` that has a `sync_versions` row, no row
   in the entity table, and only `tombstone = 1` rows in `sync_ops`, insert a
   `sync_erased` row (`reason = 'privacy.forget'` is unknowable — use
   `'migrated_erase'`) and set `payload_json = NULL`, `reason = 'erased'` and
   `payload_hash = NULL` on its conflict rows.
   This is the same shape the erase paths leave (`daythread/privacy.py:98-101`,
   `daythread/syncops.py:1006-1010`), so the backfill cannot invent a state the
   runtime never produces.

The backfill is idempotent on re-run (marker by primary key; `UPDATE ... SET
payload_json = NULL` is a no-op when already NULL) and is pinned by
`test_v26_backfill_marks_entities_erased_before_the_migration` (S4).

### S2. What a drifted v25 database must do when opened by the new code

Expected: **open, reconcile, continue.** `init_db`
(`daythread/db.py:179-189`) calls `migrate(conn)` with default arguments
(`:189`); a checksum-only drift on an entry whose declared objects are missing
must be reconciled inside `migrations.apply` (`:735-755`) before it can reach
`:747`:

1. Detect the drift (existing `plan` output, `:295-311`).
2. Compute the objects the changed entry declares that are absent — for this
   card, `sync_reflected` and its columns; the check is `sqlite_master` /
   `PRAGMA table_info`, the same mechanism `missing_schema_tables` already uses
   for v1 (`_refuse_unrepaired_v1_drift`, `:690-714`).
3. Create them with the entry's own idempotent DDL (`CREATE TABLE IF NOT
   EXISTS`, `_add_column`), inside the migrate transaction, and only then
   re-stamp the checksum / mark `legacy = 1`.
4. Audit `schema.drift_reconciled` with the object names, and print one line:
   `schema drift reconciled: v25 created sync_reflected`.
5. If step 2 finds an object with the wrong shape (table exists, column
   missing), refuse with a typed `MigrationDriftError` naming table and column
   and leave the registry untouched.

Why reconcile instead of blanket-refuse: the drifted databases here are every
database created by an earlier build of this same branch, including the
reviewers' probe fixtures; refusing bricks them with no repair path, and
`--accept-drift` currently makes them unwritable (measured above). The
alternative, refuse-and-repair-only-by-restore, is refused for that reason, not
because re-stamping is safe.

### S3. `--accept-drift` may never leave a schema incomplete

Rule: `--accept-drift` may re-stamp a changed entry's checksum **only after**
every object that entry declares exists and matches; otherwise it raises
`MigrationDriftError` naming what is missing and does not write the registry.
The re-stamp path is `_rebaseline` (`:717-732`) reached from
`apply(..., accept_drift=True)` (`:735-754`); the CLI flag is
`daythread/cli.py:123-125`, gated at `:2659`, passed at `:2669`. The v1 special
case (`:700-714`) is the precedent: it already refuses to clear a drift alarm
whose objects are absent; v25 gets the same guarantee, generalised to any
changed entry.

### S4. Acceptance tests for the upgrade

- `test_drifted_v25_database_opens_and_writes` — build a database with the
  previous build's v25 DDL (v25 as applied, without `sync_reflected`; registry
  row checksum from that text), open with the new code: `init_db` returns
  without raising, `sync_reflected` exists, one local write succeeds
  (`syncops.record_row`), and `SELECT payload_json FROM sync_ops` contains the
  written value. Today red on both probes above.
- `test_accept_drift_reconciles_objects_added_by_a_changed_entry` — same
  fixture, `migrate(conn, accept_drift=True)`; afterwards the table exists, the
  baseline write succeeds, and `migrations.verify` reports no drift.
  Currently red: `migrate(...)` returns 25, table absent, write raises.
- `test_accept_drift_refuses_when_reconciliation_is_impossible` — fixture whose
  `sync_reflected` exists with a missing `payload_hash` column;
  `MigrationDriftError` names the column and `schema_migrations` keeps the old
  checksum.
- `test_migration_v25_checksum_matches_the_merged_tree` — guard against a
  future edit; red today only in the sense that v25 has already moved once in
  this branch, so the test must pin the merged text and fail on any later edit
  (`test_base_schema_edit_after_migrating_is_drift`,
  `tests/test_migration_engine.py:273`, is the model).
- `test_v26_backfill_marks_entities_erased_before_the_migration` — a database
  migrated to v25 that already holds a hard-erased entity with a conflict row
  carrying the value: after v26, `sync_erased` has the row, the conflict's
  `payload_json` is NULL, `reason = 'migrated_erase'`, and `dbfull_hits`
  returns `[]`. Red today (no v26, and the row keeps the value).

## Acceptance tests

Probe scripts, author lane, crypto venv, run from the worktree of the sha under
test with `PYTHONPATH=.`:

- `/tmp/dl-replay-erase.py` — pull a pre-erase bundle, hard erase, `forget_peer`,
  replay it, `purge_tombstones(0)`, full-database scan (probe **R**).
- `/tmp/dl-replay-erase2.py` — one later peer edit at v2, plain cursor pull,
  full-database scan (probe **P1**).
- `/tmp/dl-replay-erase3.py` — two later peer edits, plain cursor pull, scan
  (probe **P2**).
- `/tmp/mig-base.py` + `/tmp/mig-tip.py`, `/tmp/mig-accept.py` — migration
  probes (**M1**, **M2**).

Measured readings (my run; the dispatch quoted different numbers for
`d6f48da5`, see the note after the table):

| probe | 277d8276 | d6f48da5 |
| --- | --- | --- |
| R replay after `--full` | `applied {} stale 0 conflicts 1 skipped 0`; facts 0; scan `[('sync_conflicts','payload_json',1)]`; purge `{'facts': 0}` leaves the hit | `stale 1 conflicts 0`; scan `[]` |
| P1 one later peer write | `applied {} stale 0 conflicts 1`; facts 0; conflict payload holds the value; scan 1 hit | `conflicts 1`; scan 1 hit |
| P2 two later peer writes | `conflicts 2`; scan 2 hits | `conflicts 2`; scan 2 hits |
| M1 drifted DB opened | `MigrationDriftError` at `migrations.py:747`, message above | n/a (creates the DB) |
| M2 `accept_drift=True` then write | returns 25; `sync_reflected` absent; `OperationalError: no such table: sync_reflected`; v25 row `legacy = 1` | n/a |

Measurement note: the dispatch's `d6f48da5` baselines (`stale 3 conflicts 0` for
R, `stale 1 conflicts 0` for P1) did not reproduce here. The replay bundle in
`/tmp/dl-replay-erase.py` contains one op (`'ops': 1` in its own output), so
`stale 3` cannot arise from it; and at `d6f48da5` an equal-version rival with
different bytes falls through the old guard (`daythread/syncops.py:715-725` at
that sha) into the missing-row branch (`:743-760`), which records a conflict —
so P1 reads `conflicts 1` there too. The residual is therefore **not introduced
by this head for late arrivals**; what the tip adds is the replay-path PII row
(R), where `stale 1 conflicts 0` became `conflicts 1` with the value
attached. Both readings are red against the invariant.

Named tests, with the exact expected reading; the last column says whether the
tip already satisfies it:

| test | reading asserted | tip |
| --- | --- | --- |
| `test_hard_erase_leaves_the_value_nowhere_in_the_database` (`tests/test_sync_ops.py:608`) | `hits == []`, facts 0 | green |
| `test_pre_erase_bundle_replay_after_forget_peer_is_an_erased_skip` | `applied {} stale 0 conflicts 0 erased 1 skipped 0`; facts 0; conflict rows 0; scan `[]` | red (R: `conflicts 1`, 1 hit) |
| `test_pull_full_after_erase_keeps_the_value_out_of_sync_conflicts` | same reading through `sync.pull(full=True)`; scan `[]` | red (R) |
| `test_plain_cursor_pull_after_a_peer_write_on_an_erased_entity_records_a_typed_skip` | `conflicts 0 erased 1`; facts 0; conflict rows 0 with `payload_json` NULL; scan `[]` | red (P1: `conflicts 1`, payload holds the value) |
| `test_two_later_peer_writes_after_erase_report_two_skips` | `erased 2 conflicts 0`; scan `[]`; `purge_tombstones` keeps 0 | red (P2: `conflicts 2`, 2 hits) |
| `test_purge_tombstones_clears_late_arrivals_by_the_erased_set` | purge after P1 removes the row and the scan; `{'facts': 0, 'erased': 1}` | red (`{'facts': 0}`, hit remains) |
| `test_second_replay_counts_the_skip_once` | replay 1 `erased 1`; replay 2 without `forget_peer` `skipped 1`; rows 0 | red (conflicts appear instead) |
| `test_typed_conflict_for_a_live_rival_still_carries_no_reason_change` | `reason == 'rival_live'`, payload present | red (no columns yet) |
| `test_accept_drift_reconciles_objects_added_by_a_changed_entry` | table exists, write succeeds, verify clean | red (M2) |
| `test_drifted_v25_database_opens_and_writes` | `init_db` ok, one write ok | red (M1) |
| `test_accept_drift_refuses_when_reconciliation_is_impossible` | typed error names the column; checksum unchanged | red (no reconcile step) |
| `test_second_pull_full_is_idempotent_after_erase` | both pulls `erased == ops`, conflicts 0, scan `[]` | red |
| `test_delete_of_a_row_with_no_logged_op_reaches_the_peer` (D1) | one `delete` op, peer `deleted_at` set, `conflicts 0`; red on the `tools.py:865` mutant | green |
| `test_hard_erase_of_a_row_with_no_logged_op_reaches_the_peer` (D2) | one delete op, peer tombstone; green on the mutant too (the privacy path logs independently) | green |

An implementation card is done only when the rewrite of the guard keeps every
line of this table green **and** the four-rule pins of #277
(`tests/test_sync_ops.py`, `SyncEdgeTest`) unchanged.

## Out of scope

- **The bundle/import `updated_at` discriminator.** On the backup/import path
  there is no version column on `facts` (`daythread/db.py:33-47`); comparing
  bundles there must use `updated_at`, and that is a separate post-freeze card.
  Nothing in this spec adds version arithmetic to the import path.
- **A bundle format version column.** The v2 payload carries no per-op format
  version (`daythread/sync.py:140-149`); adding one, and the compatibility rules
  around it, is a separate card.
- **The `_row_live` rename** (`_row_exists`/`_row_present` consolidation,
  `daythread/syncops.py:601-620`). Dropped from #277: line churn costs both
  seats a re-derivation.
- **`MAX_PAYLOAD_BYTES` / metadata validation.** `record`'s size gate
  (`:259-261`) and any stricter metadata schema for payloads are not part of
  this state machine.
- **Reconciling the retained `sync_ops` log after a v1 restore.** `reset_cursors`
  (`daythread/syncops.py:499-505`) clears versions and cursors but keeps the op
  log, and `seed_baseline` only runs on an empty log (`:1032-1041`); a restore
  therefore leaves a log that describes rows the restore replaced. That is
  pre-existing v1-import behaviour (the restore is a bootstrap, `docs/SYNC.md`
  section *Operation and recovery*), and fixing it is its own card.
- Relay accumulation/ack protocol and bundle compaction are unchanged
  limitations (`docs/SYNC.md` section *Known limitations*). A peer that already
  pulled the value converges to a soft-deleted row (`_apply_delete` sets `deleted_at`,
  `daythread/syncops.py:587-599`) but keeps the bytes in `facts.object` on its
  own disk until that device erases them; the erase contract binds the device
  that runs it, not the peers that received the value earlier. Scrubbing a
  remote device's row on the next pull would require the bundle to be treated
  as an erase order, which is a merge-policy decision (S02), not this spec.

## Dev Lead addendum — Lead ruling `7390150741`, Security `7390069208`

Added by the Dev Lead lane after the Lead's §C ruling. The subsections map to the
ruling's requirements: §6 schema, §7 Security's clearance conditions, §C the
device-local ruling, §8 the raw-insert test (which is section 6 above). Where this
addendum and the ruling disagree, the ruling wins; it is quoted rather than
paraphrased.

### §6 Schema — v26, never an edit of v25

`Schema and upgrade` above is the detailed contract. In one line: the marker
table, `sync_conflicts.reason` and any optional digest column arrive in a **new
idempotent v26 entry with the backfill**; an applied entry is never edited; a
database built by any earlier v25 build must open, reconcile and continue; and
`--accept-drift` may never re-stamp a schema whose declared objects are missing.
Acceptance: previous-build database → new code → `init_db` succeeds,
`sync_reflected` exists, one local write lands
(`test_drifted_v25_database_opens_and_writes`), and
`test_accept_drift_refuses_when_reconciliation_is_impossible` keeps the refusal
path typed.

### §7 Security's clearance conditions (`7390069208`, rating S2)

The rating at `277d8276` is S2 and `CLEAR` stands as that head's review record.
Clearing S2 needs all four:

1. `_record_conflict` stores no payload for an entity that has no live row (only
   hash/metadata), or the scrubbed version's reflected evidence is kept so a
   replay is a stale skip;
2. unresolved conflicts are deduplicated per `(entity_table, entity_id)` or keep
   only a hash, closing the one-row-per-write growth;
3. `dt sync conflicts` carries no payload (or only a hash);
4. regression, in two halves, because they are not the same defect:
    - **4a replay path (this PR).** erase → `forget_peer` or `pull --full` →
      replay the peer's pre-erase bundle → full-database scan 0 hits, and still
      0 after `purge_tombstones`. At base `d6f48da5` this reads
      `stale 1 / 0 rows / 0 hits`; at `277d8276` it reads `conflicts 1` and one
      hit in `sync_conflicts.payload_json` (`syncops.py:629-655`).
    - **4b plain cursor path (pre-existing, already red at base).** erase → peer
      writes again → ordinary cursor pull → 0 hits. The mechanism at
      `d6f48da5` needs no reflected table: `sync_versions` keeps one
      `last_version`/`payload_hash` per entity (`syncops.py:123-188`), the
      erase's tombstone makes the entity v2 locally, the peer's v2 edit hits the
      equal-version branch (`syncops.py:715-720`), and `_record_conflict`
      (`syncops.py:585-612`) stores the payload. Condition 4 as originally
      written was therefore never satisfiable at base; 4b gets its own card
      after the freeze, not a line in this PR.

Security re-rates to S1 and sets `security-block` if any of these appears: the
erased value leaves the device through a bundle, a backup or the relay; the erased
entity becomes a live row again; or the same conflict rows can be produced on a
database without sync enabled.

Condition 3 is measured at the tip: `dt sync conflicts --json` prints the whole
row (`daythread/cli.py:3154-3157` over `SELECT *`, `daythread/syncops.py:917-924`),
so `payload_json` is emitted verbatim; two rows carried 2,019 bytes in Security's
probe. The JSON surface, not the human line, is the leak.

### §C The erase is device-local (ruling `7390150741`)

Quoted from the ruling:

> **The promise is local.** `forget_subject(hard=True)` erases this device's
> copies and its exports (ops, reflected, conflicts); it does not reach into
> another device's database, and the docs must say so in one plain sentence.

> **A delete op stays a tombstone.** No scrub instruction inside the op, no typed
> erase op in this PR.

A typed erase op is therefore not part of this state machine; it goes to Product
after the freeze with its own threat model (which device may force it, whether it
can be replayed, and what undo means when none exists).

Receiver-scan acceptance, quoted from the same ruling:

> on the receiving device after it applies the erase's delete op, the only
> permitted hits for the erased value are its own `facts` tombstoned row and
> `sync_ops`/history rows that predate the erase; `sync_conflicts` must be 0 for
> that entity, and a replay of the peer's later write must not resurrect it. On
> the erasing device the requirement is unchanged: 0 hits everywhere, before and
> after `purge_tombstones`.

The documentation sentence ships in this PR: `docs/SYNC.md` (Hard erase) and
`docs/COMPLIANCE.md` (Limitations) now say the erase is device-local and does not
reach a paired device's database.

### §8 Raw-insert test

Section 6 above is that requirement:
`test_delete_of_a_row_with_no_logged_op_reaches_the_peer` plus the mutation at
`daythread/tools.py:865`, which must fail it. The remember path cannot stand in
for it — `scrub_entity` rewrites the existing `add` op and masks the missing call.

## Open questions

- **Q1 — keep a typed row, or only count?** After an erase, a peer op can be
  recorded as a no-bytes `reason = 'erased'` conflict row (option A, recommended:
  the audit shows that an erasure collided with a peer write, and `dt sync
  conflicts` can explain it) or deleted immediately and reported only as a
  counter (option B, fewer moving parts, but `dt sync resolve` never sees the
  event). Option A needs the `reason` column from `Schema and upgrade` and a
  `dt sync resolve` that accepts a no-bytes row; option B needs neither.
  The S02 merge-policy owner should pick.
- **Q2 — marker lifetime across a v1 restore.** Option A (recommended): a v1
  import clears `sync_erased` together with `sync_versions` and
  `sync_reflected` (`daythread/syncops.py:499-505`, called from
  `daythread/sync.py:264`), because a restore is a whole-database replacement
  and the sanctioned resurrection. Option B: keep markers for entities absent
  from the restored payload, which requires diffing the restore payload against
  `sync_erased` and guarantees an erased value cannot return through an old
  backup. The difference is observable in one test: restore a pre-erase backup,
  then pull the erased entity's later op — A applies the peer op, B skips it.

# Entities and aliases

A fact is written against a `subject_id` string, but queries need one identity
per real thing. The entity graph bridges the two: `entities` is the canonical
object, `entity_aliases` maps a spelling to it, and every fact carries the
`entity_id` it resolved to at write time (`facts.entity_id`, nullable for rows
that predate the resolver).

## Resolution at write time

`memory.add_fact` resolves the subject inside the fact transaction through
`entities.resolve_or_create`:

1. normalize the spelling;
2. look for an `entity_aliases` row — a hit resolves, following `merged_into`
   to the canonical entity if the row points at a merged one;
3. otherwise look for an active entity of the same `type` whose `name_key`
   matches;
4. otherwise create the entity and record the spelling as its alias, with
   `source` naming the writer and confidence `1.0`.

Resolution is exact. There is no fuzzy match and no automatic merge: a new
spelling becomes a new entity that a human can merge later, because merging on
similarity silently moves one person's facts onto another's.

## Normalization

NFKC (so full-width and decomposed forms agree), zero-width characters deleted
(ZWSP, ZWNJ, ZWJ, WORD JOINER, BOM), whitespace runs collapsed, case-folded. An
email-shaped spelling splits at the last `@`, drops a trailing root dot from the
domain, and keeps a `+tag` suffix: aliases here are identifiers, not mailboxes.
Confusable lookalikes are **not** folded — that needs a confusables table and a
wrong entry merges unrelated people.

`entity_aliases.alias` is global in this schema, so one spelling holds one
entity across types. When a `person` fact reuses the spelling a `self` entity
claimed first, the second type gets its own entity found through `name_key`; the
alias stays where it was claimed.

## Integrity

Every alias must be stored in its normalized form. A row that is not (a
hand-run import that wrote `entity_aliases` directly) is invisible to lookups:
`resolve_alias` compares the normalized spelling, so such a row simply never
matches and cannot raise. `entities.audit_aliases` is the detector — it returns
those rows, `dt doctor` reports what it found, and the fix is to write through
`entities.add_alias`. They are never silently repaired or dropped.

## Restoring a backup

`restore_payload` accepts a payload at or below the current schema and inserts
only the columns that payload carries, so a backup taken before v24 restores
`entities` rows without `name_key`. A data migration cannot repair that after
the fact — it only runs while the schema is below its version — so the restore
path itself backfills the key for every `entities` row that is still NULL — the
rows it wrote, and any row an earlier restore left behind — using the same
normalization as the migration. Rows that already carry a key are untouched, so
a restore into an upgraded database (or a second restore) is idempotent.

## Merge and split

Two entities that are one person stay two rows until a human says otherwise.
`entities.merge(conn, from, to, *, actor, reason="", consent=False)` joins them;
`entities.split(conn, merge_id, *, actor)` reverses exactly what that merge
moved. Neither is automatic, and neither runs on similarity.

A merge refuses `from == to`, a `to` that already redirects (no chains and no
cycles), and a missing entity. It then moves every fact and alias row of `from`
onto `to`, points `from.merged_into` at `to` so lookups follow the redirect, and
writes one `entity_merges` row with the actor and reason. All of it is one
transaction: on any error nothing is written, including the audit row and the
ledger event.

The source's own spelling needs care. `create_entity` installs no alias row, so
after `A` merges into `B`, a write with `A`'s canonical spelling finds no alias,
skips the merged husk, and would create a **second** entity for `A` — silently
undoing the merge. So:

- spelling has no alias row → the merge installs it on the target with
  `source='merge'`, `confidence=1.0`;
- spelling already points at the target → reuse it, nothing new;
- spelling points at the source itself → no install; the alias-move step
  repoints that row, so it is not duplicated;
- spelling points at a **third** entity → the whole merge is refused as an alias
  collision, naming the spelling and the entity that owns it.

Facts whose sensitivity is `secret` or `health` do not move without
`consent=True` **and** a non-empty reason; the refusal names how many facts the
merge would move.

### The move log

`entity_merge_moves` (v29) records what a merge actually touched, one row per
fact repointed (`kind='fact'`) and per alias row (`kind='alias_moved'` for an
existing row, `kind='alias_installed'` for the spelling the merge created). A
merge that moved nothing — the target already owned the source spelling — writes
one `kind='noop'` sentinel row, so a v29 merge is distinguishable from a
pre-v29 merge that has no log at all. `entity_merge_splits` holds the split
record: when, by whom, and how many facts and aliases were restored or kept.
Its primary key on `merge_id` is the double-split guard.

Without the log a split could only infer from `entity_aliases` and `facts`, and
an alias the target already owned would be indistinguishable from one the merge
brought over. That is why the log is the authority, not a cache: a merge written
by an older build has no rows, and `split` refuses it rather than guessing. A
zero-move merge is not that shape: it has its `noop` row, so `split` clears the
redirect and leaves the alias with the target.

### What a split restores, and what it cannot

A split walks the move log of one merge and, for each row, checks where it is
now:

- a fact still on the target goes back to the source;
- an alias repointed by the merge still on the target goes back;
- an alias the merge installed is deleted again (the merge created it);
- anything that changed owner since — a fact later moved to a third entity, an
  alias claimed elsewhere — is left alone and counted `kept`, not restored.

Every repoint the split writes is conditional on the owner it just read
(`... AND entity_id = ?`). If the condition misses, that row is not the split's
to move: the split skips it, reports it in `kept`, clears the redirect anyway,
and stores it as kept rather than restored. The condition is the guard, not
just a check — the counts are the rows the split actually moved, and only a
genuinely inconsistent state raises.

A no-op merge splits like any other, and the split still records itself: a
second `split` of that merge is refused as already split, not as a merge with
no log.

The source entity keeps its id, gets `merged_into = NULL`, and becomes
reachable again; the merge row stays with `reversible = 0` as history, so
`dt entity show` still reports the pair. A second split of the same merge is
refused by the split record's primary key.

A split does **not** undo facts created on the target *after* the merge: they
were never in the log, so they stay on the target and are reported as `kept`,
not restored. It also leaves the redirects of later merges alone — splitting is
not a time machine, it reverses the one merge you named.

## Schema and backup

Both merge tables arrive in migration **v29**, so a backup payload carries the
move log and the split records along with the merge rows. `restore_payload`
writes every table in one deferred-foreign-key transaction: `entities.merged_into`
points at another row of the same payload, and a merged pair whose source row
comes first would otherwise trip the immediate check. Constraints are still
enforced, at the commit.

Not in this slice: alias expansion in retrieval, and confusable folding — those
are the remaining parts of `#69`.

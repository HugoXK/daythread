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

Not in this slice: merge/split (`entity_merges`), sensitivity consent on merge,
and alias expansion in retrieval — those are the next two slices of `#69`.

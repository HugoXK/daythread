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
hand-run import that wrote `entity_aliases` directly) is invisible to lookups,
so `dt doctor` runs `entities.audit_aliases`, which counts unnormalized aliases
and names the fix: write through `entities.add_alias`. A resolve by a normalized
spelling can never return such a row, so `resolve_alias` cannot report it; the
audit is the detector. They are never silently repaired or dropped.

Not in this slice: merge/split (`entity_merges`), sensitivity consent on merge,
and alias expansion in retrieval — those are the next two slices of `#69`.

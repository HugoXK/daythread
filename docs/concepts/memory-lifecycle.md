# Memory lifecycle

[Concepts index](README.md)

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

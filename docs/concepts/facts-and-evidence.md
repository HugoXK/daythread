# Facts and evidence

[Concepts index](README.md)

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

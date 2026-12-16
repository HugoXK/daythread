# Sync, relay and backup

[Concepts index](README.md)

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
  `dt sync export` and by `dt sync push --full`, and by `dt backup` / `dt restore`
  via the shared `backup.build_payload` tables. Its table list is the full
  `backup.TABLES` set, which **does** include
  `settings`, `events`, `runs`, `run_steps`, `audit`, `model_usage` and other
  local tables, and does not include `commitments`. Full-bundle import follows
  the v1 rules in [SYNC.md](../SYNC.md) (`restore_payload`).

`dt backup` writes a `daythread.backup.v1`/`daythread.backup.enc.v1` envelope;
restoring is `dt restore`.

The relay only stores opaque encrypted bundles; it cannot read them. A
**backup** is a local checksummed snapshot with redaction applied before writing
and device-local secrets excluded; restore verifies the checksum and can be
checked with `dt restore FILE --verify`.

See [SYNC](../SYNC.md), [SYNC-STATE-MACHINE](../SYNC-STATE-MACHINE.md) and
[COMPLIANCE](../COMPLIANCE.md).

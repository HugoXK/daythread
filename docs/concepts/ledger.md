# Ledger

[Concepts index](README.md)

The **ledger** is the append-only audit record. It has two hash chains: a global
`events` chain for every state change and a per-run `run_steps` chain for each
step, both serialised so concurrent writers cannot fork a chain. Each row
carries `prev_hash` and `hash`; `ledger.verify_run` recomputes a run's step
chain and `verify_run_detailed` recomputes it and localises the first bad step.
Checkpoints and anchors are verified separately through `ledger.verify_proof`
and `ledger.verify_anchor`. The design goal is
**tamper-evidence** — edits outside the ledger, or a rewritten row, break
verification and are visible in `dt doctor` and `dt audit`. It is not
tamper-proof against a host root, which is the threat model's residual risk.

## Sensitive event scan

`ledger.scan_sensitive_events(conn)` (format `daythread.ledger.sensitive-scan.v1`)
is a read-only `SELECT` scan of `fact.added` rows in `rowid` order that counts
raw `health`/`secret` values stored before forward redaction. It never writes,
re-hashes, commits or migrates, so the hash chain is unchanged. A value is
redacted only when it is exactly `[redacted: sensitivity=<sensitivity>]`; any
other or missing value is a plaintext finding. `normal`, `pii`, unknown or
missing sensitivities are not findings, and a payload that is not a JSON object
is counted as malformed. The result reports counts, `findings` (`event_id`,
`ts`, `sensitivity`) and `malformed_ids` (`event_id`, `ts`); `clean` is true
only when there are no plaintext or malformed rows. Output is ids-only: raw
fact values and payload text are never echoed.

The operator wrapper `scripts/scan_ledger_sensitive.py [--home PATH] [--json]`
opens `<home>/daythread.db` read-only: SQLite uses a `mode=ro` URI (with
`immutable=1` when no `-wal` file exists) and SQLCipher uses a keyed read-only
open, checking the `db.encryption` sidecar/settings mode. It never uses the
read-write open path, so opening writes no audit row, metric or database page.
It prints one summary line plus each finding/malformed id (or one JSON object)
and exits 0 clean, 1 findings/malformed, 2 on usage/missing-home errors.

Rewriting or backfilling historical rows remains parent issue `#114`'s open decision; this slice does not re-hash, delete or migrate anything.

See [REPLAY](../REPLAY.md) and `docs/DESIGN.md` §5 for the schema.

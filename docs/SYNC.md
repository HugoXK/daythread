# Delta sync: change log, cursors, tombstones (`daythread.sync.v2`)

This document is the contract for entity-level delta sync. It is the design
record for issue #77; the ADR-lite lives on the issue itself.

## What moves, and what stays local

`daythread/syncops.py` names the split explicitly:

- **Synced tables** — `entities`, `facts`, `tasks`, `commitments`, `blobs`.
  These are user state: a second device should converge to the same rows. A
  `blobs` row carries only the manifest and metadata; the ciphertext chunks
  live in `blob_chunks` and are transferred separately (see *Encrypted blobs and
  attachments* below).
- **Device-local tables** — `runs`, `run_steps`, `events`, `audit`,
  `model_usage`, `settings`, `blob_chunks`, and every `sync_*` table. These
  describe what one machine did; replaying another machine's ledger on top of
  this one would be a lie, and the audit chain is per-database by construction.

A test enumerates the synced tables and mutates each through its public API,
then asserts that exactly one op per write exists. Adding a synced table without
a writer therefore fails the suite instead of silently not syncing.

## The change log

Every write to a synced table appends one row to `sync_ops` **inside the same
transaction**:

| column | meaning |
| --- | --- |
| `id` | op id (uuid), the dedupe key |
| `entity_table`, `entity_id` | what changed |
| `op` | `add`, `update`, or `delete` |
| `version` | per-table monotonic version from `sync_state.last_version` |
| `base_version` | the version the writer saw before the write |
| `device_id` | device that wrote the row |
| `ts` | wall-clock stamp (ordering uses `version`, never `ts`) |
| `payload_hash` | sha256 of `payload_json` |
| `payload_json` | the row (adds) or the changed columns (updates) |
| `tombstone` | 1 for deletes |

There are **no triggers**. A trigger that fires on an unexpected path is
invisible until the data diverges, so the call sites are explicit:
`memory.add_fact/edit_fact/delete_fact/_record_lifecycle`,
`entities.create_entity/add_alias`, `tools.task_create/task_done/task_update`,
the connector task importer, and the `commitments` writers.

`version` is handed out by `sync_state` and never reused. Imported ops move the
counter forward (`MAX(last_version, op.version)`), so a device that just applied
version 5 writes version 6 next instead of colliding with an edit it already
has. `sync_versions` remembers the newest version per entity from both local
writes and imports; that is what `base_version` is compared against.

A recorded conflict is a version this device **saw** but did not apply. The next
local write for that entity — an edit, or a `keep_local`/`keep_remote`
resolution — bases on the higher rival version and mints above it, instead of
reusing a number the peer already published. Without that, the peer reads the
write as a stale branch and records a second conflict, so the user's decision
never lands.

Aliases travel inside the entity's payload as a set, and the applier replaces
the entity's alias rows with that set. `entity_aliases.alias` is globally
unique, so a spelling that already names a different entity on this device is
dropped silently by `INSERT OR IGNORE` rather than aborting the import: the
canonical row still syncs, the colliding spelling stays with its owner.

## Cursors

- `sync_state(entity_table, last_version)` — the version counter for writes
  made in this database.
- `sync_cursors(peer_device, entity_table, last_version)` — the highest version
  applied from (or uploaded to) one peer, per table. Cursors are per peer
  because two devices have independent version spaces; comparing them directly
  is how a delta sync loses a delete.
- `--since auto` on `push` resumes from the push cursor of the relay slot being
  written. An explicit `--since '{"facts": 12}'` sends exactly the ops after
  that vector.
- A cursor ahead of the bundle's own vector (restored backup, rolled-back relay)
  is clamped back and reported in `cursor_ahead` instead of stalling: the device
  re-reads the bundle from the peer's vector.

## Tombstones

A delete is an op (`op=delete`, `tombstone=1`) carrying enough metadata to
remove the row locally. "Missing from the payload" never means "deleted".

- Facts are soft-deleted: the row keeps `deleted_at` and the evidence snippets
  stay redacted.
- Entities drop their aliases with the row.
- A stale `add`/`update` whose `base_version` is not the local version is
  recorded as a conflict and skipped — it cannot resurrect a tombstone.

### The v1 full-bundle import

`dt sync push --full` / `pull --full` and `dt backup` restore write a v1 payload
through `backup.restore_payload`, which used to be `INSERT OR IGNORE`: a row the
target already held was dropped without a word, so a tombstone in a newer
payload lost to a live row at the target (#289). The facts arm now orders by
`updated_at` — the only ordering a v1 payload has — with these rules:

- a tombstone strictly newer than the target's row is applied over it, and the
  row counts as written plus one `deleted` entry in the report;
- an identical tombstone (same `updated_at`, target already deleted) is a no-op,
  so re-importing the same bundle neither resurrects nor double-counts;
- an older tombstone, or an equal-timestamp tombstone over a live row, is
  refused and nothing changes;
- a tombstone whose `updated_at` or `deleted_at` is not an aware UTC ISO-8601
  timestamp, or a target row whose `updated_at` is not, is refused as
  `malformed` and the row is untouched: the bundle is untrusted input, so the
  ordering is parsed, never a raw string compare;
- a live row that already exists keeps the old `INSERT OR IGNORE` policy (out of
  scope for #289), but is now reported as well.

`restore_payload(..., report=...)` (and `sync.import_bundle(..., report=...)`)
takes a `backup.new_report()` dict and fills `deleted` (per table) and `skipped`
(one entry per row not written: `table`, `id`/`key`, and a typed `reason` —
`exists`, `stale`, `not-newer` or `malformed`). `sync.imported`'s audit detail
carries the
same account, with the skipped list capped at 50 entries plus `skipped_total`.
A v1 payload carries no evidence rows (`evidence`/`fact_evidence` are not in
`backup.TABLES`), so a tombstone's snippet redaction is already local to the
source; this path has no target snippet to blank.

**Residual.** `updated_at` has one-second resolution, so a delete issued in the
same second as the last write of the row it deletes is refused as `not-newer`
rather than applied. That window is one second per row and it fails closed —
the row stays live and the refusal is typed — but it is a real gap until the
format carries a version (a separate format-change card; the v2 delta path
already has one).

### Hard erase

`privacy.forget_subject(hard=True)` and the `facts.delete` undo of a remember
are erases, not soft deletes, so they write a tombstone op for every affected
fact and then scrub that fact's logged payloads: the op ids and versions stay
(peers that already applied them are unaffected and validation still passes,
because `payload_hash` is recomputed with the new bytes), while `payload_json`
becomes an id-and-timestamp tombstone. An erase is device-local: it erases this
device's copies and its exports, and it does not reach another device's database.
What this does **not** remove: the
erased value may still exist in copies already pulled by another device, in a
bundle sitting on the relay, and in local backups taken before the erase. A
hard erase is "stops travelling from here on", not "recalls what already left".

## Bundle format

`daythread.sync.v2` is the same opaque shape the relay already stores: a
plaintext header plus an encrypted payload.

```json
{
  "format": "daythread.sync.v2",
  "kdf": "scrypt", "cipher": "aes-256-gcm",
  "device_id": "<device>",
  "created_at": "...",
  "checksum": "<sha256 of the canonical plaintext>",
  "op_count": 12,
  "salt": "...", "nonce": "...", "ciphertext": "..."
}
```
The header deliberately carries no per-table counts and no vector clock: the
relay sees the device name, an op count and a size, not which tables this device
edited or how much of each. Those fields live inside the ciphertext.

The plaintext carries `format: daythread.sync.v2.delta`, `device_id`, `since`,
`vector`, `ops`, `counts`, `schema_version`, and `created_at`.

Three checks run before anything is written:

1. AEAD tag — the ciphertext was not altered.
2. `checksum` — the header a relay can see matches what was encrypted.
3. Device binding — `bundle.device_id == payload.device_id`, and every op's
   `device_id` matches the bundle. A bundle cannot claim another device's id.

Then every op is validated (known table, known op, parsed JSON payload, payload
hash) before it is applied. A malformed op raises naming the op id and the whole
bundle rolls back: a cursor must never advance past an op that was skipped.

`daythread.sync.v1` keeps importing unchanged. A v1 import replaces table
contents, so all cursors and applied-op ids are cleared afterwards; a cursor that
outlives the rows it counted would skip ops forever.

## Conflicts

When an op's `base_version` is neither 0 nor the local version for that entity,
the op is not applied. It is recorded in `sync_conflicts` (with the payload) and
counted in the result. `dt sync conflicts` lists them. The merge policy is S02's
decision — this release never resolves a conflict by arrival order, and no
"last write wins" path exists in the import code.

`base_version == 0` on a row with no local history is a bootstrap, not a
conflict: two unknown histories cannot be compared. A base of 0 does **not**
recreate a row this database deleted — an upgraded peer's baseline and a stale
resurrect are indistinguishable, and resurrection loses to the tombstone until
a human resolves the recorded conflict.

**Erased entities.** A conflict record copies the peer's payload, which is the
wrong outcome for a value the user hard-erased: the erase has to win over an op
the peer wrote before it learned about the erase. The apply/evidence state
machine — the durable erased-entity marker, what a conflict record may carry,
and the full-database invariant — is specified in
[SYNC-STATE-MACHINE.md](SYNC-STATE-MACHINE.md). That file is a post-freeze
design record: this head implements the four-rule split it describes but not
yet the erased-entity rules.

## Resolving a recorded divergence

A recorded row is readable and resolvable instead of being a dead end
(`#82`). One row carries both sides: `local` (the live row's stored columns),
`remote` (`device_id`, `version` and `changed`, the fields the peer's op
carries), `sensitivity`, and `resolution` (`null` while open). Values are
reported exactly as stored, so a `facts` row shows the JSON-encoded `object`
(`"kept by A"`, quotes included); `memory.get_fact` / `dt fact show` decode it.
A row whose sensitivity is `pii`, `health` or `secret` renders `local` and
`remote` as `locked` until `--include-sensitive` (`include_sensitive=1` over
HTTP); `--show-payload` adds the raw recorded peer payload under the same rule.
An erased row (`reason = "erased"`) renders `withheld (entity erased)` in every
mode and is listed only with `--all` / `include_resolved=1`; a `missing_row`
row whose local row is gone reports `local: "missing"` instead of a dict.

Three actions:

- `keep_local` re-records the current local row as a new op on top of the
  conflicted version, so the peer converges on the local state on its next pull.
  When the local row is a soft-deleted `facts` row (present, with `deleted_at`
  set), the recorded op is a **delete** with `base_version = local_version`,
  not an update: a peer that never held the row applies the tombstone, while
  an update would be a row a fresh peer could not recreate — it refuses the
  pull or records a `rival_live` conflict neither mode can resolve.
- `keep_remote` applies the fields the peer's op carries over the local row
  (the same present-columns rule the applier uses — a column the op does not
  carry is left alone), then records the merged row as a new op. It is a choice
  of side, not a field merge: when the peer's op carries a whole-row rewrite, a
  column the peer never edited takes the peer's copy of it. On a deleted local
  row it is refused with `409 sync_conflict_tombstoned`: the row exists, so
  the conflict is not `gone`, but merging live bytes back would resurrect it.
  A soft-deleted fact cannot be resurrected — `memory.restore_fact` refuses a
  deleted fact and nothing clears `deleted_at` — so `keep_local` is the only way
  to close the row. If the peer's value must win, create the fact fresh.

`--expected-local-version` must equal the entity's current version; a write made
after the listing was fetched is refused with `409 sync_conflict_stale` and
nothing is written, so a stale viewer cannot silently discard a newer row. A
sensitive row without the unlock flag is `403 sync_conflict_locked`; a row whose
entity was erased since is `409 sync_conflict_gone` even when it is listed; a
`keep_remote` on a soft-deleted row is `409 sync_conflict_tombstoned`; a note
over 500 characters, a missing or negative version, or an unknown mode is
`400 validation_error`.

The decision is written once and to existing places only (no new core table):
`sync_conflicts.resolved_at` closes the row, `resolution` is read back from one
`sync.conflict.resolved` audit row naming the conflict id, and the losing bytes
stay identifiable by hash — `losing_payload_hash` is the peer payload's hash for
`keep_local` and the superseded local op's `reflected_hash` for `keep_remote` —
without copying those bytes anywhere. `sync status` counts only open rows, so
the count goes down when the choice is made.

The op collision and the fact cluster are two records, not one: `dt sync
conflicts` handles an op that was skipped, `dt fact conflicts` handles rival
values already in the local `facts` table, and resolving either does not close
the other. `dt sync conflicts resolve <id> --mode merge` merges the two sides of one
recorded `rival_live` conflict field by field; two-sided, never N-way, never applied on pull.

Per-column last-writer-wins uses `(op_ts, device_id, sha256(canonical(value)))`;
`facts.tags` is unioned as a sorted set, `entities` aliases union by `alias`, and
a tombstone on either side wins (a delete op is recorded, never a resurrection).
Unsupported reason/table, non-row payload, malformed tags or missing op metadata
fail closed with `400 validation_error` and write nothing; `resolution` adds
`fields` and `tombstone`, and `losing_payload_hash` is the superseded local op's `reflected_hash`.

`/ui/conflicts` shows the same rows in their own Sync section, with a
Keep local / Keep remote button pair per row (CSRF token and the response nonce
like every other form). A locked row renders the lock and no button; opening
the page with `include_sensitive=1` is the explicit opt-in that unlocks both the
values and the buttons.

HTTP: `GET /v1/sync/conflicts[?include_resolved=1&include_sensitive=1]`,
`GET /v1/sync/conflicts/{id}`, and
`POST /v1/sync/conflicts/{id}/resolve` with `{"mode", "expected_local_version",
"note", "include_sensitive": false}`; the CLI `--json` rows are the API rows.

## Compaction (deliberately deferred)

Acknowledged compaction — folding old ops into a snapshot after every known
device acks, with a retention window and a lock that serializes it against
pulls — is **not** implemented in this slice. `sync_devices.last_ack_version`
exists and is written, but nothing compacts on it yet. This is stated in the PR
body as a limitation, not faked with a timer: a timed compaction would drop ops
a slow device still needs.

## Device identity (key material and trust store)

Each database carries one identity: a `devices` row (migration v44) with the
Ed25519 public key, a 16-hex-character fingerprint of it, `key_version` and a
trust status (`pending`, `trusted`, `revoked`), plus the private seed in the
encrypted vault under `device:<device_id>:private`. The seed is the storage of
record: only `master.key` unlocks it, the row keeps the public half alone, and
`dt device list|show` never print it.

The identity is device-local and not part of the synced tables. Device pairing
(`dt device pair request|approve|accept`, migration v46) writes each side's
`devices` row with the copied, self-signed request code and approving token;
it uses no relay or network. Both sides store only a SHA-256 hash of the code,
the code is single-use and expires after 300 seconds by default, and the
approving device must be `trusted` while the new device must be `pending`. The
seed-to-row binding is checked on both `approve` and `accept` before any trust
is written.

Losing the seed means creating a new identity: `dt device forget` deletes the
vault entry first and the row second, and there is no export or reprint. The
vault keeps ciphertext under `master.key`; deleting an entry does not scrub
SQLite free pages, the WAL, or copies already taken.

## Relay v2 hardening (#81)

Self-hosted relays shipped in #80 with token-only auth. Slice #81 adds signed
writes, quotas, replay/freshness checks, acknowledgement-aware GC and metrics:

- **Signed requests.** Every signed write carries `X-Daythread-Device`,
  `X-Daythread-Nonce`, `X-Daythread-Timestamp`, `X-Daythread-Signature` and
  `X-Daythread-Body-SHA256`. The Ed25519 signature covers the prefix
  `daythread.relay.v1`, method, path, device id, nonce, timestamp and body
  SHA-256. A `daythread.sync.v2` bundle PUT and every blob chunk PUT require a
  valid signature from a device trusted in the relay's `devices.json` (an entry
  with `public_key` and status `trusted`); `v1` full bundles stay unsigned for
  compatibility. A bundle's `device_id` must equal the signer, a chunk signer
  must equal the device token's identity when a device token (not the admin
  token) is used. Missing verifier support (`cryptography` unavailable) fails
  closed with `503 verifier_unavailable`, a revoked device/token with `403`,
  an untrusted key with `403 untrusted_device`, and a cross-device claim with
  `403 device_mismatch`. Device tokens loaded from `devices.json` honour
  `expires_at` (an ISO-8601 timestamp with an explicit timezone; `dt relay
  devices add --expires-days N` sets it): expired, malformed or naive expiry
  answers `401 unauthorized` on both bundle and chunk paths, matching the
  explicit `device_tokens` map. The bundle slot `devices` is refused with
  `400 invalid device id` because `<relay dir>/devices.json` is the relay's
  device metadata. Local signing uses `identity.local_signing_key`: a
  pending identity may sign, a revoked identity refuses before any request,
  and a missing identity raises a `dt device init` hint.
- **Replay and freshness.** Nonces are single-use per device and persisted in
  `.relay_state/state.json` across restarts; a replay answers `409
  replay_detected` and increments `relay_replay_rejections_total`. A nonce
  expires at `max(received_at, signed_timestamp) + window`, so a future-dated
  timestamp cannot make its nonce expire while the request is still inside the
  freshness window. A timestamp outside the 300-second window is refused with
  `401 stale_request`. Every bundle PUT (`daythread.sync.v1` and
  `daythread.sync.v2`) must carry a timezone-aware ISO-8601 `created_at`
  (missing, non-string, naive or unparseable values answer `400
  validation_error` before anything is stored; `v1` bundles stay unsigned for
  compatibility but obey the same timestamp rule). A bundle older than the one
  already stored for that slot is refused with `409 stale_bundle` even with a
  fresh nonce, so a captured old request cannot roll a slot back; if the
  stored timestamp is missing, non-string, ambiguous or unparseable the PUT is
  refused with `400 validation_error` instead of dropping the connection or
  replacing the stored bundle.
- **Quotas.** `devices.json` entries may carry `quota: {bytes, bundles, rate}`
  (also set via `dt relay devices add --quota-bytes/--quota-bundles/--rate-limit`).
  `bytes` caps one bundle PUT's opaque size, `bundles` caps active + acked
  snapshot slots, and `rate` caps requests per 60-second window. Over quota
  answers `429 quota_exceeded` with `Retry-After` and increments
  `relay_quota_rejections_total`. Corrupt metadata (bad JSON, malformed key,
  negative quota, or a metadata file that vanishes after it was loaded) makes
  writes fail closed `503 metadata_corrupt` while reads serve the last good
  snapshot.
- **Acknowledgement and GC.** After a successful pull, `sync.pull` best-effort
  POSTs `/v1/bundles/<slot>/ack` with the canonical digest of the bundle it
  applied. The request body must carry `sha256` equal to the current stored
  digest: a missing or malformed digest answers `400 validation_error`, and a
  different digest answers `409 version_conflict` (a newer bundle landed in
  between) with no ack stored.
  The relay copies the current bundle to `acked/<slot>.json`, which GC never
  deletes. GC with `retention_days > 0` deletes expired bundles unless their
  digest equals the acked snapshot, deletes stale chunks, reports `bytes_freed`
  and persists `relay_gc_freed_bytes_total`. `dt relay gc --retention-days N`
  and `dt relay status [--json]` expose the same operation offline.
- **Observability.** `GET /metrics` renders Prometheus text counters/gauges:
  `relay_requests_total{method,status}`, `relay_bytes_stored`,
  `relay_quota_rejections_total`, `relay_gc_freed_bytes_total`,
  `relay_signature_failures_total`, `relay_replay_rejections_total`.
  `.relay_state/relay.log` holds structured JSON lines with a truncated
  SHA-256 device hash; bearer tokens, nonces, payloads and plaintext never
  appear in logs.
- **Benchmark.** `TMPDIR=/tmp python3 scripts/bench_relay.py` runs 1,000
  signed v2 bundle pushes and 1,000 pulls against a loopback relay, asserts
  push/pull p95 below 100 ms, replays the last signed PUT (expects
  `409 replay_detected`), checks exact byte, bundle-slot and request-rate
  quota boundaries, and GCs 10,000 expired bundles in under 5 seconds
  (measured separately from file creation). It prints a JSON report and exits
  non-zero if any budget or assertion fails.

## Encrypted blobs and attachments

Attachments, exports and other opaque files sync as content-addressed encrypted
chunks (`daythread.blobs`, schema v49). The manifest row in `blobs` is ordinary
synced state; only encrypted ciphertext chunks ever leave the device.

- **Identity and keys.** The blob id is
  `HMAC-SHA256(master_key, "daythread.blob.id.v1:" + chunk_size + ":" + plaintext)`.
  Binding `chunk_size` into the id keeps the same plaintext chunked two ways
  from deriving the same per-blob key and nonce for different chunk boundaries
  (which would reuse an AES-GCM nonce). Each blob gets a key derived from the
  master key and the blob id, and each chunk a deterministic nonce derived from
  the master key, blob id and chunk index. The relay therefore sees a stable
  blob id but cannot tell two uploads with the same content apart, and cannot
  derive keys.
- **Chunks.** Plaintext is split into `chunk_size` pieces (default 1 MiB,
  bounds 1 KiB..8 MiB, at most 4096 chunks per manifest). Each piece is
  AES-256-GCM encrypted with AAD `daythread.blob.v1:<blob_id>:<idx>`; the stored
  chunk is nonce || ciphertext, and its content address is
  `sha256(nonce || ciphertext)`. The local chunk store is
  `home/blobs/chunks/<hash>`.
- **Manifest.** `{format: "daythread.blob.v1", blob_id, path, size, chunk_size,
  chunks: [{idx, hash, size, plaintext_size}]}` is the row's `manifest_json`.
  Paths are normalized and validated: absolute paths, `..`, backslashes and
  control characters are rejected. Restoring writes under
  `home/blobs/files/<path>` (or `--root`); if that path already exists with
  different content, the restored copy is written as
  `<name>.conflict-<blob_id[:8]>` so neither file is lost.
- **Transfer.** `uploaded_at` records confirmed relay presence only: a
  successful HEAD probe, PUT, or relay GET sets it; local presence alone never
  does. `push` skips chunks already marked `uploaded_at`, probes the relay with
  HEAD for chunks that exist locally but are not marked uploaded (so an
  interrupted upload resumes), and PUTs only the missing ciphertext chunks,
  committing each chunk row as it lands. `pull` skips chunks already present
  locally (without marking them uploaded), fetches the rest, verifies
  `sha256(body) == hash`, discards a mismatched chunk and refetches up to 3
  attempts; exhaustion raises `BlobIntegrityError` (`blob_integrity`). The
  relay stores chunks as opaque files under `blobs/chunks/<hash>` and never
  sees the manifest or paths.
- **Relay access and retention.** Relay chunk reads and deletes require the
  admin token or a valid device token; a revoked device token is refused with
  403. A chunk PUT is a signed write (#81): it also requires a valid signature
  from a trusted device (and the signer must match a device token's identity
  when one is used). The relay verifies `sha256(body) == hash` on PUT,
  enforces an optional `blob_quota_bytes` (over quota: 429 `budget_exceeded`,
  surfaced as a `ProviderError` naming quota), and its retention cleanup removes
  stale chunk files like stale bundles, while keeping acknowledged bundle
  snapshots.
- **Conflicts and deletes.** Adding a new blob at a path that already has a
  live blob keeps both rows and records a `sync_conflicts` row
  (`entity_table = 'blobs'`, `reason = 'path_conflict'`, payload with the path
  and both blob ids); `blobs.conflicts` counts them. `delete` soft-deletes the
  row like a fact and records a `blob.deleted` audit entry. `gc` hard-deletes
  tombstones older than the retention window (default 30 days) and removes
  unreferenced local chunks, recording metric `blobs.gc`.
- **Errors.** Local disk exhaustion while storing a chunk raises
  `BlobStoreFull` (`blob_store_full`, 507) and never corrupts the manifest or
  leaves a `blobs` row behind; an interrupted upload can be resumed. Metrics
  `blobs.bytes`, `blobs.chunks`, `blobs.gc` and `blobs.upload_retries` expose
  volume and failure counts.

## Known limitations

- **One bundle per device on the relay.** The relay stores a single
  `<slot>.json` per device, so each push replaces the previous bundle. A device
  must pull a peer's bundle before that peer pushes again; a quiet push (no new
  ops) replaces the bundle with an empty one, and a device that then pulls gets
  nothing. After a missed push the peer's next bundle only carries the columns
  that changed, and this device fails closed with an explicit repair message
  (`dt sync push --full` on the source). Accumulating bundles and an ack
  protocol are the deliberate follow-up; nothing in this head pretends to solve
  them.
- **`dt sync pull --since` is rejected.** `--since` selects what a push sends;
  a pull applies the bundle the relay holds and cannot ask the peer for a
  vector. The command exits non-zero instead of ignoring the flag.
- `dt sync status` reports the push cursor of the relay slot this database last
  uploaded under; a device that never pushed reports the internal device id.

## Operation and recovery

- `dt sync status [--json]` — per-table version, op count, push cursor, device
  count, applied ops, conflicts.
- `dt sync conflicts [--all] [--json] [--include-sensitive] [--show-payload]`
  — conflicts recorded, never overwritten.
- `dt sync conflicts resolve <id> --mode keep_local|keep_remote|merge
  --expected-local-version N [--note TEXT] [--include-sensitive]` —
  record the choice, close the row, re-record so both devices converge.
- `dt sync push --full` — uploads the v1 full payload (bootstrap or recovery).
- `dt sync pull --full` — forgets this peer's cursors and applied ids, then
  re-reads its bundle. Ops this database already reflected are skipped as
  stale; only ops newer than the local version are applied (recovery after a
  restore, not a re-import).
- `dt sync blobs add FILE [--as PATH] [--chunk-size BYTES]` — store a local
  file as an encrypted, chunked blob; prints the manifest id (or manifest JSON
  with `--json`). `push` uploads ciphertext chunks to the relay, `pull` fetches
  missing chunks with hash verification, `status` reports blobs/chunks/bytes/
  conflicts, `restore BLOB_ID [--to PATH] [--root DIR]` decrypts, `delete
  BLOB_ID` records a tombstone, and `gc [--retention-days N]` drops expired
  tombstones and unreferenced local chunks.

**Undo recipe.** Sync writes are ordinary rows, so reverting is:

1. `dt backup` before the first pull if you want a point to return to.
2. To undo one import: `DELETE FROM sync_applied WHERE device_id = '<peer>';
   DELETE FROM sync_cursors WHERE peer_device = '<peer>';` then re-import the
   bundle — rows are upserted, not appended.
3. To stop syncing entirely: `dt sync status` records the cursors; deleting the
   `sync_cursors` rows makes the next pull a full re-read. `sync_ops` can be
   truncated only after every device has acked, or devices will miss deletes;
   the supported reset is `dt sync pull --full` on each device first.
4. Nothing in `sync_ops` or `sync_conflicts` is destroyed by a pull; a failed
   bundle leaves the database exactly as it was.

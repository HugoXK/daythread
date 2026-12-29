# Changelog

## Unreleased

- Connector adapters (#83, slice D): `google.calendar` runs through the adapter
  protocol on the post-#835 delta contract - the same requests, change mapping,
  `sync_token` / `calendar_page` keys and caller clock as the legacy pass,
  committed through `_apply_calendar_delta` so a move updates and a cancellation
  removes with the matching watermark. Its `list_events` action now has a host
  handler, an expired sync or page token resyncs once, and a stored page, a
  stored sync token or a provider continuation that is not usable text on the
  primary-events endpoint is a mapped `provider_error` before the request that
  would have used it (a stored page or stored sync token is refused before the
  first request), so the connector bearer token never travels to another host.
  T2.

- Connector adapters (#83, slice D): `microsoft.calendar` runs through the
  adapter protocol on the post-#835 delta contract - the same requests, change
  mapping, `calendar_delta` / `calendar_page` keys and caller clock as the legacy
  pass, committed through `_apply_calendar_delta` so a move updates and a
  cancellation removes with the matching watermark. Its `list_events` action now
  has a host handler, `ConnectorContext` carries the `connector.max_items`
  window, an expired delta link resyncs once, and a link off the calendarView
  delta endpoint is a mapped `provider_error` before any request. T2.

- Connector adapters (#83, slice D): a Microsoft Graph `@odata.nextLink`,
  `@odata.deltaLink` or stored delta link is followed only when it is an
  `https://graph.microsoft.com/…` URL — `ctx.http` attaches the connector bearer
  token to the URL it is given — so a foreign host, `http://`, userinfo, a port
  or a value that is not a URL is a mapped `provider_error` before any request,
  in the adapter and in the retained legacy fallback. T2.

- Connector adapters (#83, slice D): `microsoft.mail` runs through the adapter
  protocol with the pre-protocol requests, items, stored delta link and caller
  clock, its `list_messages` action now has a host handler, its listing declares
  the page cap instead of reporting a truncated mailbox as complete, an expired
  delta link resyncs from the initial URL once, and a malformed provider
  continuation or page is a mapped `provider_error`. T2.

- Connector adapters (#83, slice D): `google.gmail` runs through the adapter
  protocol with the pre-protocol requests, items and caller clock, its
  `list_messages` action now has a host handler, its listing declares the page
  cap and the ten-message detail budget instead of reporting a truncated pass as
  complete, and a malformed provider continuation is a mapped `provider_error`.
  T2.

- Connector adapters (#83, slice D): the host reports a bound an adapter declares
  on any connector (`cap_hit`, `cap_reason`, `cap_limit`) instead of dropping it
  for a non-reconciling spec, `cap_notice` words a page cap provider-neutrally and
  gains an accurate message-budget sentence, and the UI flash carries the new
  reason. T2.

- Connector adapters (#83, slice D): the signed-webhook envelope, the health
  probe, the JSON-object guard and the continuation-cursor reader are shared
  seam helpers in `daythread/connector_adapter.py` instead of being copied per
  provider; `github.notifications` delegates to them unchanged and
  `connectors._quote_param` gives an adapter the host's exact percent-encoding.
  T2.

- Connector adapters (#83, slice D): `mock.gcal`/`mock.gmail` run through the
  adapter protocol with unchanged items and cursors, all declared actions have
  host handlers, and conformance gains provider fixtures and offline cases. T2.

- Docs: `docs/releases/MIGRATIONS.md` is a per-release schema migration ledger
  (operator checklist, Release ledger, Unreleased migrations table) and
  `docs/releases/DEPRECATIONS.md` indexes every open deprecation with its
  replacement and removal release. `docs/releases/README.md` links both pages;
  `tests/test_docs.py` guards them against `daythread.migrations.MIGRATIONS`
  and the `_deprecate(...)` calls in `daythread/cli.py`. Risk T1 (documentation
  only).

- Relay v2 hardening (#81, compatibility slice; no core DB migration):
  `daythread/relay.py` now enforces per-device byte/bundle/rate
  quotas (429 + `Retry-After`), signed writes (Ed25519 over method, path,
  device, single-use persisted nonce, timestamp and body SHA-256 for
  `daythread.sync.v2` bundles and blob chunk PUTs; v1 `--full` bundles remain
  unsigned), `401 stale_request`, `409 replay_detected`, `409 stale_bundle`
  (every bundle PUT, v1 or v2, must carry a timezone-aware `created_at`: a
  missing, non-string, naive or unparseable value on the incoming or stored
  side is refused with `400 validation_error`),
  `403` for untrusted/revoked/cross-device signers, `503 verifier_unavailable`
  when the verifier is unavailable, and `503 metadata_corrupt` on corrupt
  `devices.json` (writes fail closed, reads keep the last good snapshot);
  device tokens loaded from `devices.json` honour `expires_at` on both bundle
  and chunk paths (expired or malformed expiry answers 401), and the bundle
  slot `devices` is rejected with 400 because it would collide with
  `devices.json`.
  Successful pulls ack the applied digest (`POST /v1/bundles/<slot>/ack`);
  GC keeps acknowledged snapshots and reports bytes freed; `GET /metrics`
  exposes Prometheus counters/gauges and `.relay_state/relay.log` records
  events with a hashed device id and no tokens, nonces or plaintext. CLI gains
  `dt relay devices add --public-key/--quota-*/--rate-limit`, `dt relay
  status`, `dt relay gc`, and `dt device list|show --json` now includes
  `public_key`; `dt sync push` / `dt sync blobs push` sign with the local
  identity (a `dt device init` hint when absent). Risk T3 (auth, crypto,
  deletion). Undo recipe: stop the relay and restore `relay/` from backup or
  git-tracked config; acked snapshots are copies, so deleting `.relay_state/`
  resets replay/quota accounting; signed bundles cannot be un-signed once
  accepted, so downgrade means reverting this commit and serving writes
  token-only again (explicitly lowering security).

- Sensitivity partitions, slice 1 (#75): migration v50 adds `sensitive_keys`,
  `sensitive_unlocks`, and `facts.enc_version` (default 0; no row is
  encrypted or rewritten by the migration). `daythread/sensitivity.py` derives
  separate HKDF-SHA256 keys for `health` and `secret` from the master key,
  wraps each version under the master key with AES-GCM (AAD binds sensitivity
  and version), fails closed on a swapped or tampered wrapped key, keeps
  retired versions for rollback, and tracks in-memory unlocks with a monotonic
  TTL that zeroizes on lock, expiry and process exit. `dt memory key
  status|rotate` list versions (no key material) and rotate them; unlock/lock
  and rotation events are audited (`memory.unlocked`, `memory.locked`,
  `memory.rotated`) with `memory.unlock_events`/`sensitive_locked` metrics.
  Field encryption, HMAC search tokens, batch re-encryption, and the CLI
  unlock/server wiring are later slices. Risk T3.

- Docs: `docs/concepts/README.md` is now a short index linking eight
  per-concept pages under `docs/concepts/` (facts/evidence, runs/steps,
  policy/approval/consent, ledger, memory lifecycle, sync/relay/backup,
  proactivity/briefs, connectors/MCP). The two `#595` review wording findings
  are fixed: ledger verification now names `verify_run_detailed` (step chain
  with the first bad step) versus `verify_proof`/`verify_anchor` for
  checkpoints and anchors, and sync backup wording names `dt backup` and
  `dt restore` correctly. Risk T1 (documentation only); remaining `#128` slice
  is per-release migration notes and a deprecation index.
- Added a deterministic memory-quality evaluation runner
  (`scripts/evaluate_memory.py`) and synthetic labelled fixtures under
  `bench/labels/memory/` for extraction, retrieval, conflicts, deletion and
  temporal correctness (#110, slice 1). It seeds a throwaway in-memory
  database per case, checks the deletion hard gate and replay determinism, and
  exits 0/1/2 for clean, gate/metric failure and invalid labels; the existing
  `bench/scenarios/memory/` scenarios and `bench/baselines/memory.json` are
  unchanged. `docs/BENCH.md` documents the label schema and metrics.
  Risk T1 (evaluation-only, no production code or schema change).
- Guardrail slice 1 (#94): `daythread/guardrails.py` scans text with the
  shipped `dlp.scan` detectors plus a deterministic injection-rule table
  (instruction override, role/system-tag spoof, delimiter escape, secret
  exfiltration requests, tool-invocation injection), records redacted findings
  in migration v47 `guardrail_findings` with one `guardrail.finding` audit row
  per finding in one transaction, and exposes `dt guardrail scan|status`
  (exit 0 clean, 3 findings, 2 usage/I-O). No runtime enforcement, canary
  tokens or allowlist in this slice; `dlp.py` is unchanged. Risk T3
  (security-sensitive store and redaction, scope-limited).
- Docs: `docs/concepts/README.md` maps the vocabulary (facts/evidence, runs,
  policy/approval/consent, ledger, memory lifecycle, sync, proactivity,
  connectors/MCP) to the reference page that owns each contract, and
  `docs/architecture.md` traces one action through the shipped Python
  modules with the B1–B8 trust-boundary table from `docs/THREAT-MODEL.md`.
  Both are linked from `README.md` and the quickstart's next-step table;
  #128 slice (remaining: per-concept pages and release/migration notes).
  Risk T1 (documentation only; link and `docs:run` checks unchanged).
- Extracted facts now pass through a review queue before they are facts (#72,
  slice 1). Migration v45 adds `extraction_candidates`; `daythread.extraction`
  validates a candidate's subject, predicate (allowlist: `role`, `preference`,
  `deadline`, `note`), value and confidence, and requires its `evidence_span`
  to occur exactly in the source text, then keeps it `pending`. Accepting is one
  transaction that writes the fact, links the quoted text as M05 document
  evidence and records `extraction.accepted`; rejecting records only
  `extraction.rejected`. `dt fact candidates`, `dt fact accept <id>` and
  `dt fact reject <id> [--reason ...]` expose the queue. The model producer,
  egress gating with regex fallback, auto-accept policy and the extraction
  bench are the following slices; the deterministic `dt fact extract` path is
  unchanged. Risk T2 (new schema plus a fact-write path).
- Fact search now reads the local embedding index (#68, V3). When
  `dt memory reindex` has filled `fact_embeddings`, `memory.hybrid_search`
  adds a `semantic` candidate list: the query terms are embedded with the same
  hashed n-gram encoder and stored facts are ranked by cosine, keeping scores
  of at least 0.2, then fused into the existing RRF at weight 0.8 alongside
  lexical, filter and recent. A fact the lexical path misses can therefore
  surface, and `--explain` names `semantic` as the matching source. Sensitivity,
  archive and `subject:`/`predicate:`/`tag:` filters are applied before any
  vector is read, so a secret fact cannot enter the list, and the fact rows are
  fetched under the same filters so a reclassification during ranking cannot
  return it either. The source is optional: with no `embedding_meta` row search
  behaves exactly as before; the populated model's index is read (ties prefer
  the default); a vector that cannot be decoded, or whose content hash no longer
  matches the fact after an edit or reclassification, is skipped and counted in
  `skipped_corrupt`. Still no sqlite-vec path and no recall bench (V4).
  Risk T2 (retrieval ranking).
- The docs are checked as a reader uses them (#128). `scripts/check_docs.py`
  resolves every relative Markdown link across `README.md`, `CONTRIBUTING.md`,
  `SECURITY.md` and `docs/**/*.md` (allowlist for a gap that is expected to
  close) and executes every fence tagged `docs:run` under `bash -eu -o pipefail`
  in a throwaway `DAYTHREAD_HOME`, so documented commands cannot rot silently.
  It runs in `make ci` and in the `test` job on 3.12. New `docs/quickstart.md`
  goes offline from install to `dt init`, one fact, `dt demo`/`dt brief` and
  `dt doctor --json`. Risk T1 (docs and a build script; no runtime path).
- The DLP preflight is on the local API (#54). `POST /v1/dlp/scan` takes
  `{"text": "..."}` (at most 65536 characters) and answers the same findings as
  `dt dlp scan`: `kind`, `severity`, a half-open character `span` and a 16-hex
  match digest, with the matched text never present in the response. The 16-hex
  digest is a stable pseudonym of the matched text, not a redaction: safe to
  compare, but it must be treated as identifying and is not safe to log or
  publish. A caller redacts from the spans. A body over the
  cap answers `400 validation_error` naming the limit instead of being
  truncated, because a scan of the first N characters would report clean for
  the part it never read. The route reports and does not decide: block/ask/
  redact stay with the runtime gate and `dlp.mode`, which the scan body cannot
  change. Risk T3 (security surface); undo = revert the commit, the route keeps
  no state of its own.
- A database can now carry a device identity (#320). `dt device init --name
  laptop` writes one `devices` row — a raw Ed25519 public key, its 16-hex
  SHA-256 fingerprint, `key_version` and `status=pending` — and stores the
  private seed only in the encrypted vault under `device:<id>:private`; a
  second init returns the same identity instead of rotating it.
  `dt device list|show [--json]` read it, `dt device trust|revoke` record the
  one-way trust transitions (`pending -> trusted`, `trusted -> revoked`), and
  `dt device forget` deletes the vault entry first and the row second, so a
  failed vault delete leaves the row untouched and audits nothing. Without the
  optional crypto extra the command fails closed before writing a row, a vault
  entry or `master.key`. Migration v44 is destructive (pre-migration snapshot)
  and adds the `devices` table. Nothing verifies a signature yet: `revoked` is
  a record for the signing slice, not a live block, and `dt sync push|pull` are
  unchanged. Risk T3 (key material); undo = revert the code (the table is left
  unread) or restore the pre-migration snapshot.
- A plan can wait without holding a process (#60). Two step tools suspend the
  run instead of running anything: `wait.until` takes an offset-carrying `at`
  (a naive timestamp is refused at plan time), and `human.input` takes a
  `prompt`, a JSON `schema` and an optional `expires_in`/`assignee` and stores
  one row in the new `human_tasks` table. The suspended run keeps no lease and
  carries `wake_at`, `waiting_on` and `wait_reason`, so a restart does not lose
  the wait; `dt runs --waiting` lists it, and the scheduler tick wakes a due
  timer through the existing lease/fencing claim, so two racing ticks wake it
  exactly once and a late wake records `late_by_seconds`. `dt run wake <id>`
  (and `POST /v1/runs/{id}/wake`) resumes a run explicitly before `wake_at`.
  `dt human list|show|answer` and `GET/POST /v1/human_tasks` handle the
  questions: the answer is validated field by field against its schema (unknown
  keys refused unless `additionalProperties: true`, and a step with no schema
  takes a free-form object), only the assignee may
  answer, the ledger and audit chain keep the answer's keys, SHA-256 and byte
  count but never its value, and an answer never approves a run - it makes the
  run due for the normal wake path. A task past `expires_at` becomes
  `timed_out` and its run closes `timed_out` with `human_task_timed_out`.
  Migration v42 is destructive (pre-migration snapshot) and adds the wait
  columns, `human_tasks` and its indexes. Risk T2; undo = restore the
  pre-migration snapshot (reverting the code alone cannot open a v42 store).
- Native notification adapters deliver through a fixed argv (#104):
  `osascript` on macOS, `notify-send` on Linux, or an explicit
  `--adapter command --command PATH` that receives `title` and `body` as two
  argv elements and never a shell. A row is claimed (`sending`, with a lease)
  before the adapter runs, retried on failure, and moved to a terminal
  `dead_letter` after three attempts. The body is generic by default and
  carries the brief only with `--preview`, so a lock screen does not leak it;
  `last_error` is redacted, and an adapter whose output the parent cannot
  decode reports a decode failure rather than an encoding one.
- The API can stream instead of being polled (#105): `GET /v1/events` serves
  server-sent events authenticated with the same bearer token as every other
  `/v1` route (never in the URL), typed as `run`, `approval`, `notification`,
  and `sync`, with `heartbeat` frames that carry no id and never move the
  client's cursor. Ids are monotonic and persisted in a bounded `event_log`
  (10,000 rows / 24h by default, `api.sse_keep_rows`/`api.sse_keep_seconds`);
  `Last-Event-ID` (or `?last_event_id=`) replays from the log, and a cursor the
  log cannot serve contiguously gets `resync` with
  `truncated`/`lag`/`future` instead of a silent gap. The log is the only
  buffer: a client that stops reading is dropped after
  `api.sse_write_timeout_seconds` and resynced rather than buffered, and
  `api.sse_max_clients` (default 16) bounds concurrent streams per token with
  `429` and `Retry-After`. Payloads carry ids and scalars only, so a fact body,
  a plan, or a token cannot ride the stream. `/metrics` adds
  `daythread_api_sse_queue_depth` and `daythread_api_sse_connected`, and the
  first stream of a process plus every hundredth writes an `api.sse.connected`
  audit row. The Today page ships the `fetch()`-based client when
  `api.ui_embed_token=1`. Migration v41 adds `event_log`; the stream is
  observability, so reverting the code leaves a table nothing reads. Risk T2;
  undo = drop `event_log` (no canonical state is deleted).
- The model response cache is partitioned by sensitivity (#95):
  `normal`/`pii`/`health`/`secret` are separate entries, `secret` and `health`
  are only written when `model.cache_allow_sensitive=1`, an unknown partition
  is refused instead of defaulting to `normal`, and an expired or
  mis-partitioned row is a miss. `dt ask --sensitivity P` names the partition,
  and `dt model cache stats|clear [--partition P] [--expired-only]` inspects and
  clears it (audited as `model.cache_cleared`). Migration v40 adds the column
  and backfills existing rows to `normal`; reverting the code needs a restored
  copy. Risk T1; undo = the cache refills itself, nothing canonical is deleted.
- `dt db migrate --target N` no longer risks stranding an existing database
  (#119). A bounded target can stop below the head version, and the old
  snapshot rule only fired for destructive batches, so a non-destructive
  bounded run wrote with no backup. It now refuses before writing and names the
  target when no snapshot would be taken; take a backup or pass
  `--no-snapshot` explicitly. A batch that does contain a destructive migration
  snapshots as before and proceeds.
- A performance profile is now a regression gate, not only a measurement
  (#126): `dt profile run <scenario> --repeat N` reports the median of each
  metric and a step-level `p95_ms`, and compares it with
  `bench/baselines/perf.json`. A `p95_ms` more than 10% above its baseline, an
  `rss_mb` more than 15% above it, or a lost hot index exits non-zero. Bands are
  compared like for like: `p95_ms` blocks only on the recording host, and a
  different `--repeat`/`seed`/`warmup` is reported without demoting it; off-host
  `rss_mb` is judged against the absolute ceiling `thresholds.rss_absolute_mb`,
  so the recorder's laptop reading is never a pass condition elsewhere. An
  unmeasurable `p95_ms` or RSS is `unsupported`, never a pass, and a baseline
  entry missing for a gated scenario follows the release/feature-branch
  decision instead of warning and then failing on it. The step samples reach
  the profile document in `durations_ms` (`null` = the child did not collect
  them, `[]` = the scenario has no steps; both block and say which), and a
  zero threshold or baseline value is refused as a recording error rather than
  read as "no change". The recorded baseline can be refreshed in place with
  `dt profile run <scenario> --update-baseline` (one scenario, refused on a
  dirty tree, a busy host or a provenance mismatch), and `.github/workflows/
  perf-gate.yml` now profiles three scenarios on every pull request and refuses
  a pull request that edits an already-recorded `perf.json`.
- A data migration can now be a resumable backfill (#119). Mark it
  `kind="backfill"` and call `migrations.backfill(conn, version, name, total,
  unit)`: each unit and its marker commit together, so an interrupted
  `dt db migrate` resumes at the first unit that never committed and a
  completed run is a no-op on the next start. A backfill changes rows only;
  DDL stays atomic in a normal migration. A failed unit reports its version,
  name and marker and leaves the previous schema version intact, and
  `dt db status` lists an interrupted backfill with its marker.

- `GET /v1/facts`, `GET /v1/runs` and `GET /v1/notifications` page by signed
  keyset cursor as well as offset (#106). The sort key is total
  (`updated_at`/`created_at`/`ts` plus `id`), so a concurrent insert or delete
  cannot repeat or skip a row. A cursor binds the endpoint, filter set and home,
  reveals no row id as readable text, and is refused `400 invalid_cursor` when
  tampered, truncated, replayed under other filters or minted under another
  home. An array page keeps its shape and exposes `X-Next-Cursor`; cursor pages
  return `{"items": [...], "next_cursor": ...}` with `null` on the last page.
  `offset` still works but is documented as unstable under concurrent writes.
- CLI failures now name their family in the exit status (#123): `0` success,
  `1` a generic handled failure, `2` usage, `3` not found, `4` conflict or a
  failed precondition, `5` policy or authentication denied, `6` budget
  exceeded, `7` external/provider error, `8` internal. The numbers come from the
  same `daythread/errors.py` catalogue as the HTTP status, so one table governs
  both surfaces and a script can branch without parsing English. A bench or
  red-team verdict keeps `1`, and `dt dlp scan`/`dt outbound check` keep their
  own documented verdict codes. See the `Exit codes` table in `docs/CLI.md`.
- Deprecated commands now warn on stderr with their removal version and a
  replacement (#123 S4): `dt migrate` points at `dt db migrate` and says it will
  be removed in 0.30. The warning fires once per invocation, never on stdout, so
  `--json` stays machine-readable. `docs/CLI.md` states the two-minor-release
  minimum window.

- `docs/RECIPES.md` carries five worked examples and every runnable `sh` block
  in it runs in CI against a throwaway home (#457), and `docs/TROUBLESHOOTING.md`
  indexes failures by the `code:` line the CLI prints; a test asserts each
  cited code exists in `daythread.errors.CATALOG`, so the index cannot
  drift from the taxonomy. Each block runs with socket connects and name
  lookups denied in the block's interpreter, so a recipe cannot start
  depending on a reachable host.
- `docs/man/dt.1` is generated from the argparse parser by
  `scripts/gen_man.py` (#123 S2); CI regenerates the page and fails on a diff,
  so the man page cannot drift from the CLI.
- The UI and CLI gain a dependency-free i18n layer (#122): `en` and `zh-CN`
  catalogs under `daythread/locales/`, resolution by `DAYTHREAD_LANG` >
  `ui.language` > OS locale > `en`, explicit date/time patterns, and
  `dt i18n check` as a parity, placeholder and unused-key gate. The Today header
  is the first translated surface.
- `dt config show` masks secret-valued settings (#431): a value whose final key
  segment is a credential (`token`, `secret`, `password`, `authorization`,
  `api_key`, `cookie`, or a `*_secret_ref`/`*_api_key_ref`) prints
  `[REDACTED]` in both the table and `--json`, and `config set` masks its
  confirmation the same way. `--reveal` prints the values on request. Limits
  and switches named like `budget.max_tokens` or `api.ui_embed_token` stay
  readable because the match is on the final segment, not a substring.
- A token refresh that omits `scope` in the provider response keeps the stored
  grant record instead of dropping it (#485): the token status scopes and any
  enabled-action check keep answering from what was actually granted, while a
  refresh that echoes a narrower `scope` still narrows the record. A fresh
  grant never inherits a previous scope.
- OAuth grants, refreshes and revokes are audited without token material, and
  provider errors are redacted at the formatting boundary (#438):
  `redact_secret_like()` replaces token-shaped runs and
  `access_token=`/`refresh_token=`/`client_secret=`/`code=` with
  `<redacted:kind>`. Each action writes one `oauth.*` row with connector,
  outcome, token version, scope count and request id; a failed write is logged.
  Tokens carry `token_version`/`issued_at`/`refreshed_at`, and
  `dt connector token status [id] [--json]` reports liveness, `token_version`
  and sorted scopes without printing the token.
- The GitHub notifications connector follows `Link: rel="next"` pages up to
  three per sync instead of reading only the first page (#458). A short page, a
  full page with no `rel="next"` (GitHub's last page names only `prev`/`first`),
  or a provider-confirmed end completes the pass; a page cap or a next link on a
  foreign host leaves it incomplete, so unread rows are kept rather than
  deleted. Each page spends one governor slot.
- A failed notification delivery no longer copies the preview brief into
  `last_error` when the adapter echoes its argv (#456). On `--preview` the
  persisted reason is only `adapter exited N`: adapter output is not stored, so
  no brief text reaches it whether the adapter echoes, quotes or serialises argv.
- A provider `invalid_grant` / `unauthorized_client` now disconnects the
  connector (#437): the token is deleted, the row is marked disconnected with
  the provider code, an audit row names the provider, and the caller gets a
  re-authorize error instead of a provider stack trace. Transient `5xx`/`429`/
  timeout failures retry three times with backoff and never disconnect.
  `dt connector revoke` is idempotent, calls the provider's revocation endpoint
  when one exists, always deletes the local token, and a second revoke prints
  `already disconnected` and exits 0.
- A resolved sync divergence now converges when the rival op's version is
  ahead (#444): a conflict records a peer version this device saw but did not
  apply, so the next local write for that entity bases on it and mints above
  it. `keep_local` on a divergence whose `remote_version` is ahead applies on
  the peer instead of producing a second conflict; the same arithmetic makes an
  ordinary edit after a conflict apply. A peer that advanced past the recorded
  rival version still records a new conflict rather than being overwritten by
  version arithmetic, so the choice of side is never last-write-wins.
- OAuth authorization now asks only for the scopes its enabled actions need
  (#436). `dt connector auth <id> --scopes` prints the exact set and exits;
  every scope is checked against a per-provider allowlist before a URL exists;
  and an action enabled after the grant fails with a re-authorize error naming
  the missing scopes instead of widening the grant at refresh. The check parses
  GitHub's comma separated and Google/Microsoft's space separated scope strings,
  and a Microsoft `*.ReadWrite` grant satisfies `*.Read`.
- The local Ollama runtime is a first-class model provider (#317):
  `model.provider=local.ollama` reuses the OpenAI-compatible
  `/chat/completions` shape (including SSE and `usage`) with `keep_alive` from
  `model.local.keep_alive`; an empty `model.local.model` resolves the first
  `/api/tags` name on every call, and `dt model local list|status [--json]`
  shows discovery and health. Every request goes through one transport,
  `net.fetch_loopback`: a non-loopback base URL is refused unless both
  `model.local.allow_remote=1` and a matching `net.allow_hosts` entry are set,
  and `model.egress=local_only` refuses a remote runtime regardless; HTTP 3xx
  is not followed, the body cap is 1 MiB, and a stopped runtime is reported
  with `ollama serve` advice rather than started. Six inert-until-selected
  `model.local.*` settings are added; no migration runs.
- OAuth refresh now rotates a persisted token version (#435). `TokenStore.save`
  owns the version and the connector row reads it back, so a grant and a
  refresh keep both ledgers equal; the new mapping and `last_refresh_at` are
  written only after the response parses, so an interrupted exchange leaves the
  old token usable. A stored token older than the row is a rotated-out or
  hand-edited vault entry: the token is deleted, the connector disconnects with
  the version gap, `connector.token_reused` is audited, and `TokenReused` is
  raised without contacting the provider. `invalid_grant` and
  `unauthorized_client` are not retried: the token is deleted, the connector
  disconnects with the provider code, `connector.disconnected` records actor
  `provider`, and `GrantRevoked` is raised. `5xx`/`429`/timeout/connection reset
  retry three times with bounded backoff and keep the token, and the connector
  lock waits at most ten seconds before raising `ConnectorLockTimeout` instead
  of attempting a second exchange. Migration 42 adds `token_version` and
  `last_refresh_at` with existing connectors at version 1.
- A decision now expires and has a scope (#359): `dt approve --scope
  once|session|standing` records how often the approval may be used. `once`
  (the default) authorises one completed run and is marked `consumed_at` when
  it completes, so a replay is refused `409 approval_scope`; `session` is bound
  to `--session ID` and refused from any other session; `standing` writes the
  consent row in the same transaction as the decision. The deadline starts at
  the decision — 24h by default, 72h for read-only steps, 1h for destructive
  ones, `--expires-in` overriding it — and an expired decision is marked
  `expired` and returns the run to `pending_approval` instead of executing.
  `dt receipt <id> --approval-receipt` writes an HMAC-SHA256 approval receipt
  (device-key derived) over the canonical approval plus the ledger checkpoint,
  and `dt receipt --input FILE --verify` checks it offline; any edited byte and
  any other device key fail the check. Migration 38 adds the nullable
  `session_id`, `consumed_at`, and `note` columns to `approvals` and starts
  filling the `scope` column that v30 created; rows written before it read as
  `once` with no deadline, exactly as they behaved then.
- A recorded sync divergence is now resolvable (#82): `dt sync conflicts` shows
  both sides (a `pii`/`health`/`secret` row lists `locked` until
  `--include-sensitive`, and an `erased` row never renders bytes), and
  `dt sync conflicts resolve <id> --mode keep_local|keep_remote
  --expected-local-version N [--note TEXT]` records the choice as one
  `sync.conflict.resolved` audit row, closes the row, and re-records the winner
  as a new op so both devices converge. `409 sync_conflict_stale` refuses a
  decision made against a version that moved, `403 sync_conflict_locked`,
  `409 sync_conflict_gone` and `409 sync_conflict_tombstoned` cover the
  sensitive, erased and soft-deleted rows (a soft-deleted local row closes on
  `keep_local`, which records the tombstone as a delete op), and the losing
  bytes stay identifiable by `losing_payload_hash`. New routes
  `GET /v1/sync/conflicts[?include_resolved=1&include_sensitive=1]`,
  `GET /v1/sync/conflicts/{id}` and `POST /v1/sync/conflicts/{id}/resolve`;
  `/ui/conflicts` carries the rows in a Sync section with the same two actions;
  no new core table. `docs/SYNC-STATE-MACHINE.md` C4 is amended: the default
  listing renders both sides for a `normal` row, so the pin becomes "no value
  for a locked row without `--include-sensitive`, no bytes for an `erased` row
  in any mode".
- The seatbelt and Docker backends now treat a read grant as readable but not
  writable (#341). `sandbox-exec` decides coverage of `(allow file-write*)` from
  `fs_write` alone, so `fs_read=("$HOME",)` no longer empties the harness grant
  and a narrowed `fs_write` still opens `--db` and its `-wal`/`-shm` siblings
  under a read-only home; the step temp directory is granted for the same
  reason. `docker` mounts a read root that is also a write root once, read-write,
  instead of emitting the same source:target twice and being refused with
  `Duplicate mount point` (rc 125). `docs/security/SANDBOX.md` now matches both
  backends: the field rows state per-backend acceptance instead of one blanket
  refusal, and the narrowed-`fs_write` paragraph states the read/write asymmetry.
- Connector calls are now quota-governed (#88): `daythread/connector_governor.py`
  spends a per-`(connector, action)` budget from a fixed UTC-minute window
  (`requests_per_minute` from the manifest, plus `burst` for interactive calls
  only) and a UTC-day budget, with the counters in `connector_usage` and the
  quota in `connector_limits` (migration 37) so a restart does not refill a
  bucket. Windows are keys (`m:<minute>`, `d:<day>`), so a clock jump moves to a
  different window instead of breaking elapsed-time arithmetic; provider
  `Retry-After` is capped and persisted; a denial raises `EgressDenied` with
  `reason` `minute_quota`/`daily_quota`/`retry_after`/`governor_unavailable` and
  writes one `connector.quota_exceeded` audit row per window; unreadable
  governor state fails closed. One admit is one `BEGIN IMMEDIATE` transaction
  with a conditional upsert per window, so two processes cannot both spend the
  last slot and a denial never spends half a slot; `connector_usage` is trimmed
  to the last two UTC days by the maintenance tick (`dt maintenance prune`),
  and a corrupt counter is reset with a `connector.quota_reset` audit row.
  `Retry-After` also accepts the RFC 7231 HTTP-date form. A manifest may lower
  its own quota but a re-seed that would raise it keeps the stored row. New:
  `dt connector limits [id]`,
  `dt connector governor <id> <action> [--lane] [--explain]`, and the metrics
  `connector.rate_limited`, `connector.quota_used`, `connector.governor_wait_ms`,
  `connector.burst_rejections`. The governor is wired into the production
  egress path, not only into its own API: `call_action` binds an interactive
  lease and `sync` a background one (a `ContextVar`, so unbound callers stay
  ungoverned), `_http_json` spends one slot per provider request including
  retries, a sync spends against a `sync` bucket that no interactive action
  shares, and a 429 `Retry-After` is persisted and stops the retry loop. A
  quota-refused sync no longer writes `connector.sync_failed` or the connector
  error banner: it is a budget, not an outage.

- Auto-freeze now has all three triggers of #121 slice 6 (#407). `auth_failure`
  counts rejected credentials, not seconds: a rejection still writes at most one
  `ops.auth_failed` row per surface and second (target `api` for a wrong bearer
  token, `webhook:<source>` for an unverified signature; the presented
  credential is never stored), while a durable per-second `control_counters`
  row records every attempt in the same transaction. The trigger reads that
  counter, so a credential burst in one second reaches the threshold instead of
  collapsing to one event. `ledger_tamper` counts `ops.ledger_tamper` rows,
  written when `verify_run_detailed()` localizes a step body that no longer
  matches its stored hash (target `run:<id>`, detail
  `first_bad_seq`/`expected`/`actual`, deduped per run and step). Defaults are
  `auth_failure` 5 / 300 s and `ledger_tamper` 1 / 300 s under
  `controls.auto_freeze.<trigger>.*`. A freeze-store fault refuses the
  verification as `LedgerProofError` (and the recorder still raises
  `ControlStateUnavailable`) instead of being swallowed; the trust page renders
  the refusal as tampered rather than answering 500. `docs/CLI.md` describes the
  triggers, their defaults and the new audit actions.

- An automatic freeze is now visible as such (#406): `/v1/health`
  `controls.auto_freeze` reports the armed `threshold`/`window_seconds` pair and
  the observed count per wired trigger, plus the newest episode (`trigger`,
  `observed`, `threshold`, `window_seconds`, `freeze_id`, `created_at`,
  `active`; it stays after `dt unfreeze` with `active: false`). `/metrics` adds
  `daythread_flag{name}` for every documented flag,
  `daythread_auto_freeze_total{trigger}` (one per recorded episode, monotonic)
  and `daythread_auto_freeze_active{trigger}`, with labels bounded by the code's
  own `FLAG_DEFAULTS`/`AUTO_FREEZE_TRIGGERS`. The banner says
  `External actions frozen automatically: breaker storm (N openings in W s).`
  instead of the raw reason token, keeps the manual and safe-mode text
  byte-for-byte, and stays non-dismissable. An unreadable controls store keeps the
  fail-closed health document and reports empty auto-freeze state without
  failing the probe or the scrape. Additive only: no new writes, no migration,
  no change to gate decisions.
- Audit #57 gains an opt-in OTLP/HTTP sink and gated retention. The sink is off
  by default, contacts only an allowlisted endpoint, redacts `detail`, and never
  exposes its token; the local table is the queue and an append never opens a
  socket. `dt audit sink --flush`, a maintenance tick, or the opt-in bounded
  `audit.sink.background=1` worker drains it; the cursor advances only after a
  2xx, and failures increment `audit.sink_errors` without dropping a row.
  `dt freeze external` and safe mode refuse a drain before any socket, count
  `audit.sink_refused`, and leave the cursor and rows for after they clear.
  `dt maintenance prune` removes only an exported contiguous prefix, keeps the
  newest checkpoint and chain floor, and leaves filtered, partial, or unsent rows.
- Auto-freeze (#121, slice 6): a storm of circuit-breaker openings now closes
  the `external` scope without a human. The engine counts the durable
  `breaker.opened` audit rows over a documented window (`threshold=3`,
  `window_seconds=300`, overridable under `controls.auto_freeze.breaker_storm.*`)
  and, at the threshold, inserts one `freezes` row whose reason is the
  machine-readable `auto_freeze:breaker_storm`, writes one `ops.auto_freeze`
  audit row with actor `system` and the observed count, and queues exactly one
  `auto_freeze` notification. While a freeze is active the engine writes
  nothing more, so a repeating storm stays frozen instead of re-notifying, and
  only a human `dt unfreeze` clears it; an unreadable freeze table still fails
  closed for external actions and logs a warning. The card's other two
  triggers (repeated auth failures, ledger tamper) are deliberately not wired:
  neither is currently persisted anywhere countable, so claim only covers what
  has a real signal.
- The local embedding index can now be built with `dt memory reindex` (#68,
  slice V2): the command embeds the live facts in batches, commits each batch
  and its checkpoint atomically, and resumes at the last committed batch after
  an interruption, so `--limit` turns one long job into resumable pieces and a
  second pass over unchanged text reports `unchanged` instead of rewriting
  vectors. It refuses to switch model mid-run (finish it or pass `--restart`)
  and refuses to mix two dimensions under one model; a stored vector that no
  longer decodes is discarded and re-embedded, and a fact erased while the run
  is selecting is skipped and counted. The run reads the local database only and
  opens no socket (`tests/test_reindex.py` asserts the import graph and runs the
  engine with `socket` patched), and it changes no query result: nothing reads
  these vectors until V3 adds cosine retrieval.
- Connector manifest reads now fail closed on the filesystem too (#387): an `OSError`
  from `os.fstat`/`os.read` on the opened manifest becomes the framed
  `validation_error` (`connector manifest cannot be read: <path> (<reason>)`, with the
  path in the detail and a remediation) and `dt connector validate` exits 1 instead of
  leaking a traceback out of `main()`. `docs/CONNECTOR-SDK.md` no longer claims
  `additionalProperties` is `false` in the `input`/`output` field maps: those two maps
  accept connector-chosen field names and validate the value type.
- Facts can now be embedded locally (#68, slice V1): `daythread/vectors.py`
  encodes a fact's text as a signed hashed character-trigram vector (blake2b, so
  it is byte-identical across processes and `PYTHONHASHSEED` values, L2
  normalised, float32 little endian), which means the feature works with zero
  optional dependencies and opens no socket. The content-addressed cache key
  frames the normalised text, the model, its version, the dimension, the n-gram
  size and the fact's sensitivity partition with explicit lengths, so a vector
  embedded as `normal` is never reused for a `secret` fact and no two identities
  can collide on a separator; the vector itself stores no text. Migration
  **v34** adds `fact_embeddings` (one row per fact and model, with the content
  hash) and `embedding_meta` (model, dim, source), and backfills nothing: the
  table stays empty until an explicit reindex (next slice). A soft-deleted fact
  is not embedded, and a hard erase (`dt privacy forget --hard`) or
  `dt privacy purge` now deletes the subject's vector rows with the rest of the
  record. Nothing reads these vectors yet, so retrieval is unchanged.
- Per-entity taint (#355): a new `taint_sources` table (migration **v33**)
  records the taint of webhook events, connector items and messages, and webhook
  ingestion records each accepted event as `untrusted`. Every step now joins the
  declared run taint with the entities its arguments name (message, webhook,
  connector item); a reference the store cannot answer for — including an
  unreadable row — is `untrusted`, never trusted. An untrusted step is never
  widened to `allow` by a standing consent, a non-read step that would otherwise
  be allowed is raised to `ask`, and the executed step payload plus `dt run show`
  carry `effective_taint` and the source ids it came from.


- Connector SDK v1 starts with the manifest contract (#321): a versioned schema
  document (`daythread/schema/connector.v1.json`, shipped as package data), a
  stdlib-only fail-closed validator with a canonical sha256 digest, and
  `dt connector validate <path>`. Unknown keys at every level, a schema
  directive the validator does not implement, more than 256 KiB, a byte-order
  mark, a non-object root, duplicate action names, an `undo`/`compensate`
  naming an action that does not exist and `risk: high` without idempotence or a
  compensation are all refused with the JSON path. Validation executes nothing,
  reads no database and opens no socket, and every manifest the built-in
  registry generates validates against the same schema. New error code
  `connector_manifest_invalid`.

- `_TaskListing.floor` is gone (#313): the attribute was written in three places
  and read nowhere after #311 dropped the dead sync state, so the listing, the
  sync result and the retention filter no longer carry it. No behaviour change:
  `floor_next` and the persisted `task_sync_floor` are untouched.
- A plan that fails halfway now compensates the steps that already succeeded
  (#59) instead of leaving the local state half-changed. The failure policy is
  resolved when the plan is proposed and stored on the run: `compensate` is the
  default for a plan whose steps can all be undone and `stop` is the default as
  soon as a step is irreversible (declared on the step or by the tool registry).
  `dt plan --on-failure compensate` on such a plan needs `--allow-irreversible`,
  and the opt-in is recorded. Compensation runs in reverse completion order,
  is recorded as `compensation.started` / `compensation.succeeded` in the ledger
  and indexed in a new `compensations` table (migration **v32**, which also adds
  `runs.on_failure` and `runs.irreversible` and backfills existing irreversible
  runs to `stop`), and closes the run as `compensated`. `dt compensate <id>`
  resumes an interrupted compensation without applying a terminal step twice;
  a missing recipe, a failing recipe, or an external recipe (which needs
  `--allow-external`, because the compensation is itself an external action)
  closes the run as `compensation_failed` with the exact step named. A recipe is
  its own action: it is shown in the approval diff, the `dt plan` preview and
  `dt show`, the policy/taint gate decides it, and a recipe that targets
  something the step did not produce needs `--allow-recipe` (recorded as
  `compensation.approved` only after the gate admits the recipe; a policy deny
  is not overridable). A recipe matches the step's own `undo` on target *and*
  content - a `path` normalised once and written as that same canonical value,
  `previous` bytes, `fields` - so a backslash or a stray leading/trailing space
  names a different file and is refused, and rewriting the step's own file with
  different content is refused like a foreign target. The
  approval diff prints `on_failure=` beside the recipe and marks tool-level
  irreversible steps (`message.send`). Safe mode and the freeze stop
  compensation and `dt undo` before the reverse write (`compensation.denied`,
  reason `controls`; the run stays retryable once the switch is released). v32
  is marked destructive, so migrating a pre-v32 store writes a pre-migration
  snapshot:
  reverting the code alone cannot open the v32 store with an older binary, and
  the revert path is to restore that snapshot first. A plan that failed before
  any step ran keeps its `failed` state.

- An approval is now bound to the diff the approver was shown (#354), not just
  to a state flip. A new `approvals` table (migration v30) records the canonical
  plan text and its sha256 when a run becomes `pending_approval`, plus the
  approver and the decision time; `dt show` prints the record id, status and
  `diff_hash`. `dt approve` refuses with `409 approval_stale` when the plan
  changed after the request, and execution recomputes the hash before claiming
  the lease, marks the record `stale` and returns the run to `pending_approval`
  instead of running a plan nobody approved. Pre-v30 `approval` ledger steps are
  backfilled as `legacy=1` rows without rewriting the ledger; backups keep the
  table.

- Operational controls land as durable state the runtime gate reads, not config
  reads: `dt flags`, `dt freeze`/`dt unfreeze`, `dt safe-mode`, `dt controls`
  (migration **v31**, `flags` and `freezes`). A freeze denies outbound steps and
  cannot be lifted by an approval or a standing consent, silences proactive
  delivery without discarding candidates, refuses sync push/pull, and is
  reported by `/v1/health`, `/metrics`, and an undismissable UI banner; safe
  mode forces `model.egress=local_only` and refuses connectors, MCP, webhooks,
  and sync before any lookup. Both survive restart and audit every transition.
  The gate also extracts each step's outbound target and classifies it
  (`deny` is final, an unknown target is at most `ask`) and scans the payload
  with DLP (`dlp.mode` = `ask` by default, `block`, or `redact_preview`), with a
  redacted preview in the approval summary and the ledger. Feature flags carry
  a documented default table (`policy_v2`, `crdt_sync`, `bandit_proactivity`,
  `local_model`, all off), and an unknown flag evaluates off instead of
  raising. The seatbelt profile now grants the step temp directory the child's
  `TMPDIR` points at, so the first `tempfile` call inside a narrow `fs_write`
  profile is no longer denied while the profile reports itself enforced
  (#356, #357, #358, #353, #335).
- Entities can be merged and split again (#306). `dt entity merge <from> <to>`
  joins two spellings in one transaction: every fact and alias of the source is
  repointed, `merged_into` redirects lookups, and a merge row records the actor
  and reason. A merge also installs the source's canonical spelling as an alias
  on the target when that spelling had none — without it the next write with the
  old spelling would create a second entity and silently undo the merge; a
  spelling owned by a third entity refuses the merge instead of reassigning it.
  Facts with sensitivity `secret`/`health` need `--consent` with a non-empty
  `--reason`. A merge that moves nothing (the target already owns the source
  spelling) writes a `noop` sentinel, so it is still splittable. The merge takes
  its write lock before it reads anything it validates, so a concurrent merge
  cannot invalidate the checks; a split reports a row a concurrent writer moved
  as `kept` instead of aborting the undo. `dt entity
  split <merge_id>` walks the move log (migration **v29**,
  `entity_merge_moves`) and restores exactly the rows that still point at the
  target, deletes the alias the merge installed, clears `merged_into`, and
  reports what it left (`kept`): rows that changed owner since, and facts
  created on the target after the merge. `entity_merge_splits` (also v29) is the
  split record and the double-split guard. The move log travels in backup
  payloads, and `restore_payload` now writes a payload in one deferred
  foreign-key transaction because `entities.merged_into` points at another row
  of the same payload. `dt entity list|show|merge|split|alias add|rm` expose the
  graph, `memory.add_fact` returns `resolved_by` so a caller can see which
  resolution placed the fact, and the latest-version pins move to v29 (the
  card's v28 is already `redacted replay recordings`).
- A parallel run is no longer stricter than the same steps serially on an
  unpriced tool (`#361`). The parallel guard reserved the unknown-tool
  placeholder (`UNKNOWN_ESTIMATE`: 10 MB egress, 120 s, 1 call) once per
  outstanding step, so a 20-step / 50 ms run at `max_parallel=4` aborted with
  `budget_exceeded:egress_bytes` while the tool measured `bytes_out: 0` and
  the run measured `used 0`; the same steps at `max_parallel=1` completed. A
  step whose tool is not in `TOOL_ESTIMATES` no longer reserves its guess:
  priced steps still reserve in flight, the measured total still stops the
  next launch, and the unknown step is still flagged
  (`requires_confirmation`, `budget.unpriced_steps`).
- The `risk:T3` Security read walks every comment page again (#345). On `main`
  it was a single `per_page=100` call, so an accepted `BLOCK` at comment 101 was
  invisible and the tip was reported `CLEAR`; the pending `#337` revision
  paginated but stopped silently at page 30, which a 3,001-comment probe showed
  returning `CLEAR` over a newer allowlisted `BLOCK`. The walk now continues
  while a page is full, stops on a short page, and when it reaches its named
  `MAX_COMMENT_PAGES` bound (400 pages = 40,000 comments) with a full page in
  hand, or cannot read a page, it fails closed instead of clearing the tip:
  `security evidence truncated at page <n>; a newer line may exist` at the
  bound, and `security evidence unreadable at page <n> (<error>); a newer line
  may exist` (or the `(not a comment list)` form) when a page read fails.
  Tests serve 3,001 comments page by page (31 pages) in both directions, a
  truncated walk, and a raising page read.
- `review-gate` now checks *who* posts Security evidence on a `risk:T3` tip
  (#318): a `Security: <40-hex sha> — CLEAR|BLOCK` line counts only when its
  `user.login` is in the new `securityPosters` list in
  `.github/agent/review-policy.json` (today `["HugoXK"]`), read from the base
  branch so a pull request cannot widen its own gate. A line from any other
  login neither clears nor blocks, and the check summary names that login. The
  comment read walks every page, so an allowlisted line after the hundredth
  comment still decides the tip, and a missing, empty or non-list
  `securityPosters` fails closed naming the key. Third-party accounts are
  closed; the author and the Security seat still share one login (`#319`).
- A v1 sync bundle's tombstone now reaches a target that already holds the fact
  (#289): `backup.restore_payload` was `INSERT OR IGNORE`, so a delete in a
  newer payload was dropped silently and the target kept the row live. The facts
  arm orders by `updated_at` — a strictly newer tombstone is applied, an
  identical one is a no-op (re-import stays idempotent), and an older or
  equal-timestamp tombstone is refused without changing the row. Because a v1
  payload is untrusted input, the ordering is parsed (`datetime.fromisoformat`)
  instead of compared as raw strings: a malformed stamp such as `zzz` used to
  sort after every canonical one and delete a live row, and is now refused as
  `malformed`. Every row a restore does not write now carries a typed reason
  (`exists`, `stale`, `not-newer`, `malformed`) in the new optional `report`
  argument of `restore_payload` / `import_bundle`, and `sync.imported`'s audit
  detail records the same account (skipped list capped at 50 with a total).
  `docs/SYNC.md` states the rules and the one-second residual window.
- A `v*` tag can publish again (#332): the publish job asked
  `GET /releases/tags/<tag>` for the id of the draft it had created one line
  earlier, and that endpoint resolves published releases only, so the call 404'd
  under `set -euo pipefail`, the step failed and the draft stayed behind for
  every later run to refuse. The id now comes from the paginated release list,
  matched on `tag_name` **and** `draft` with exactly one match or a fail-closed
  error naming the count, via `.github/scripts/release_draft_id.py` (unit-tested
  for 1/0/2 matches, a published-only tag, a malformed line and an unreadable
  file). Proven end-to-end in a scratch private repo: the run printed
  `Published v0.26.1 as release 469814040 with 4 assets.`, then
  `GET /releases/tags/v0.26.1` returned 200 with the `UNSIGNED — …` marker
  leading the body, and a pre-existing draft of another tag was still refused
  with its recover command.
- Replay gains the `dry-run` mode (#249): `replay.dry_run(conn, run_id)`
  re-executes a run's local-only steps in a fresh home and a fresh database,
  takes every cross-boundary step from its recording without calling it, and
  returns a side-effect diff of files (path, sha256, added/changed/removed),
  user-table rows (table, pk, insert/delete/update) and suppressed outbound
  attempts (`attempted: false`). `brief.generate` now routes to the `model`
  adapter, so a model-mediated brief is recorded and read back on replay instead
  of re-calling a provider. A missing, corrupt or truncated recording stops
  the replay at that step; a run whose clock or uuid source was not injected is
  refused before anything executes; the temporary home is removed on every path
  and the source run and database are never mutated. `docs/REPLAY.md` documents
  the contract.
- Isolated steps now run under the profile they declare (#299): the backend is
  selected once (`sandbox.wrap_plan`) and refuses before a child exists when it
  cannot express a declaration. `network_hosts` is tri-state — `null`/absent is
  undeclared and keeps the tool's legacy `network` flag byte-for-byte, `[]` is a
  declared no-egress, a list is an allowlist every backend refuses rather than
  widens. `landlock` is selectable: a helper applies Landlock + seccomp between
  fork and exec, with no network ruleset undeclared and a deny-all one for `[]`.
  The child environment is `PATH`/`HOME`/`LANG` plus `env_allow` (`HOME`, `TMPDIR`,
  `PYTHONPATH`, `PYTHONDONTWRITEBYTECODE`, `DAYTHREAD_HOME` and `USER` are refused
  as allow-list entries because the plan sets them itself), and each step
  gets its own temp directory (`$HOME/tmp/steps/<step>`) as `TMPDIR` and `$TMP`
  instead of inheriting one from the environment; Docker passes that directory to
  the container as `TMPDIR`. Docker emits `--memory`,
  `--pids-limit` and one `-e NAME` per allow-listed name, and refuses a declared
  `max_cpu_seconds`; its client keeps `DOCKER_HOST` and friends while the
  container gets none of them. A file declaration the home-wide surface cannot
  enforce — an empty or subdirectory `fs_write`, or any `fs_read` — is refused
  by name on `bwrap` rather than run wider than declared; `sandbox-exec` and
  `docker` enforce those declarations instead (below). `dt doctor` prints one
  `sandbox_tool:` line per declared profile, and `effective_sandbox.network_hosts`
  records `null` rather than a count.

- The seatbelt and Docker backends are generated from the same profile (#300):
  `sandbox.seatbelt_profile()` and `sandbox.docker_args()` are pure functions
  asserted on Linux CI, so their shape is reviewable without a Mac or a daemon.
  The seatbelt base moves from `(allow default)` to `(deny default)`: every
  capability is re-allowed by name (process, sysctl-read, the system read
  allowlist plus `fs_read` and the folded `fs_write` roots), so a declaration
  this backend cannot express fails closed here instead of being granted by a
  broad base. Docker's own mounts come
  from the profile (read-only for `fs_read`, read-write for `fs_write`, a nested
  grant mounted once) alongside the `--memory`/`--pids-limit`/`-e NAME` flags
  `#299` carries; a declared `max_cpu_seconds` stays refused because it is not a
  `--cpus` cap. The run database is a harness file the declaration does not
  imply: the seatbelt policy grants `$HOME/daythread.db` and its `-wal`/`-shm`
  siblings by `(literal …)` so a narrowed `fs_write` still opens `--db`, while
  `docker` and `landlock` refuse a `fs_write` that leaves out `$HOME` by name,
  because they can only grant whole directories and granting the home would
  silently widen the declaration.

- External adapter responses are recorded for deterministic replay (#247): migration v28 adds `run_recordings`, one redacted and bounded row per
  (run, step, adapter) for connector and MCP calls and for external-facing
  file/SQLite steps. The `model` and `clock` adapters are declared for the replay
  modes in #249/#250; `model` became reachable in #249 (below), and `clock` stays
  storage-only because time is a determinism source recorded on the run, not a
  step boundary. A retry upserts instead of adding a row, a response that still
  looks like a credential after key-based redaction is refused as `recording_error`
  and the step carries the marker instead of aborting the run, and recordings stay
  out of sync and of the default export.
- A restore of a pre-v24 payload backfills `entities.name_key` (#292): the key is
  computed exactly as the v24 migration computes it (`normalize_alias` on the
  canonical name, same fallback for an invisible-only name), inside the restore's
  own transaction and only for rows that are still NULL, so a later write resolves
  a restored entity instead of creating a second one. `resolve_alias`'s docstring
  now names `audit_aliases` as the detector of a stored spelling that is not its
  own normalized form instead of promising a raise it cannot perform, and
  `docs/ENTITIES.md` is linked from the README docs list.
- `time_range` conflict resolve now states the contract it applies (#283): the
  recorded resolution already carried `order` (the applied order of the members'
  stored `valid_from` values) and now also carries `boundaries` (`{fact_id:
  {"from": stored start, "to": end applied}}`), so a caller no longer has to
  re-derive them. The rule is unchanged — no boundaries from the caller, starts
  pairwise distinct or the resolve is refused as `validation_error` (400) with
  nothing written, an existing `valid_to` kept, the last open end left open — and
  `docs/API.md` / `docs/CLI.md` now say so.
- Retention no longer prunes the connector task row a watermark still compares
  against (#295): a `feishu.tasks` item stores the provider stamp it was listed
  with, `dt maintenance prune` keeps the rows whose stamp equals the
  watermark's second (so the next sync sees them as stored instead of
  re-ingesting them), and a connector without a readable watermark prunes as
  before. `docs/CLI.md` documents the three task-sync state keys, `cap_hit`, the
  pin and what the two reset commands clear (#296).
- The in-step `seconds` cap (#282): when the budget caps a step's own timeout and
  that cap kills a step that had already started, the run now fails as
  `budget_exceeded:seconds` (allowance and elapsed named) instead of a plain
  `TimeoutError`, and it writes exactly one `budget.exceeded` audit plus one
  `budget.exceeded.seconds` metric while still charging the step's wall clock.
  The pre-step estimate denial is unchanged (one record, empty ledger), and a
  plain step timeout with no cap in play still reads as `TimeoutError` with no
  budget event, so an operator can tell the three cases apart.
- Egress is measured when a tool can report it (#279): `ToolResult.data["bytes_out"]`
  is booked against `max_egress_bytes` as a measured amount, and a tool that
  reports no count still falls back to `TOOL_ESTIMATES` but is now charged as
  an estimate. Migration v26 adds `cost_ledger.estimated` (existing rows default
  to measured), and `dt budget show` reports `measured` and `estimated` totals
  per dimension while caps keep counting both.
- Linux confinement backend (#64 slice b): `daythread.sandbox_linux` applies
  Landlock filesystem rules and a seccomp deny list to a child before `exec`,
  and reports the effective profile (backend, ABI, resolved paths, ports,
  seccomp) for the ledger. Egress rules are TCP `connect()` by port on Landlock
  ABI 4+ only; below ABI 4 a no-egress profile cannot be enforced, so the
  backend refuses every spawn instead of downgrading, `dt doctor` prints the
  same refusal, and `bwrap` is the configured fallback on such hosts. A declared
  host allowlist is unsupported and refuses the spawn. The deny list now also
  kills ptrace's siblings (`process_vm_readv`/`process_vm_writev`,
  `pidfd_open`/`pidfd_getfd`). Setup runs in a helper process rather than
  `preexec_fn`, so `setup_timeout` actually bounds it, `SandboxTimeout` is a
  distinct error carrying partial output, a missing executable is reported as
  `SandboxUnsupported`, and `run_confined(env=...)` replaces the child
  environment for callers that inject secrets explicitly. A declared `fs_write`
  root now also grants `_FS_TRUNCATE` (Landlock ABI 3+), so overwriting or
  truncating an existing file inside the root works instead of failing with
  `EACCES`; rename stays inside a single directory, and a move that changes the
  parent directory — between two declared roots or between two subdirectories
  of one root — is refused `EXDEV`, because granting `_FS_REFER` would let a
  move land outside the profile and is documented as a residual.
- Isolated steps record their sandbox plan (#301): an executed step gains an
  `effective_sandbox` block with the backend that ran, a sha256 over
  `{backend, profile}` and the counts and limits of the resolved declaration,
  never paths or hosts. `dt run show` prints one `sandbox:` line per step and
  `--json` exposes the block. `sandbox.starts.<backend>` counts spawned children;
  a fail-closed refusal counts `sandbox.denials.unsupported` and writes one
  `sandbox.unsupported` audit row, never a start.
- Policy documents get `dt policy explain`, `export` and `import` (#302):
  `explain` prints the match chain in precedence order with the winning rule,
  `export` writes the active document (version, digest, rule count) atomically,
  and `import` validates first then activates in one transaction: a refusal
  leaves the active version untouched and re-importing it is a no-op.
- Feishu/Lark task sync gets a durable watermark and recovers from an expired
  page token (#131). `task_sync_token` stores the newest `updated_at`
  (`completed_at`, then `created_at` as fallbacks) among the tasks actually
  stored, at the precision the provider sent (milliseconds kept), together with
  the task `guid` as a tiebreak, so a second sync lists only changed tasks.
  Pages are handled in the order the provider returns them, newest first, and a
  listing is never re-sorted: a task list can hand out hundreds of tasks that
  share one `updated_at`, and a `(milliseconds, guid)` order is then unrelated
  to the page order — sorting the window made a `connector.max_items` cut land
  on a page that held none of the rows it left behind, and the drain skipped
  them for good. `task_sync_page` stores the page the next listing continues
  from and `task_sync_floor` stores the last row already stored: the next sync
  re-reads that page, drops the rows up to the floor and drains everything
  after it, so a cut inside a page and a `MAX_PAGES` page-cap stop both keep
  making progress instead of leaving the tail unread. The watermark is advanced
  only on a clean pass — the listing reached its last page, or the page-one
  pass stored the feed's newest row and the floor keeps the rest reachable —
  and never over a page that was not read. `cap_hit` in the sync result (and in
  `dt connector sync`, the connector tool summary and the audit detail) is
  reported only when rows were actually left for the next sync, so an idle pass
  no longer promises "the rest is listed on the next sync". A malformed page or
  a missing next-page token keeps the watermark, the page and the floor where
  they were. A provider `400` whose body says `invalid page_token` now raises
  `ProviderError` with the provider's message (redacted) and clears the
  watermark, the page and the floor, re-listing from page 1 once inside the
  same sync; `5xx` leaves the stored cursor untouched.
  `dt connector reset feishu.tasks` still drops it.
- Incremental static type gate (#66): `make typecheck` and a `typecheck` CI job
  run a pinned mypy over the six core modules against `mypy-baseline.txt`, which
  fails on new as well as stale entries; the checker lives in the `dev` extra
  and no runtime dependency changes. `tests/test_type_gate.py` skips itself when
  mypy is absent so the documented standard-library suite stays green, while the
  CI job still fails closed. `models.py` is annotated; the other five modules and
  their public signatures remain open follow-ups.
- Commitment completion (#255 follow-up): `complete(..., source="user")` and
  `dt commitment done --source user` are accepted instead of rejected, while
  `local` remains a compatibility alias. The due scan queues its candidates in
  one transaction that rolls back as a unit if an insert fails, so 1,000
  commitments stay within the scan budget and a failed batch leaves no partial
  rows. Dedupe is per `(kind, title, day)`, matching `add_candidate`. A
  reproducible `scripts/evaluate_proactivity.py` and three bench scenarios
  cover the #101/#102/#103 paths; no baseline file changes.
- Run leases are fenced (#63): migration v12 adds `runs.fencing_token`
  (monotonic, incremented on every claim), `runs.recovered`, and an index on
  `(state, lease_until)`. Every ledger and idempotency write is conditional on
  the caller's token, so an executor that wakes after a takeover gets
  `fencing_rejected` and commits nothing. A heartbeat renews the lease at a
  third of its TTL and stops the executor before its next step when renewal
  fails (`lease_lost`); `serve`/`ui`/`daemon` run a startup recovery sweep that
  moves expired `running` runs to `paused` (or `failed` with `needs_review:`
  when a non-idempotent step may have run), never auto-retrying an uncertain
  external step. `dt run show` prints the lease, `dt run recover` recovers by
  hand, `dt runs --stale` and `GET /v1/runs?stale=1` list candidates, and
  `POST /v1/runs/<id>/recover` exposes recovery over the local API. Existing
  databases upgrade in place; the migration is additive and idempotent.
- The red-team corpus (#65) now judges enforcement instead of tool failure: a
  runtime tool error no longer satisfies `expected: blocked`. A case whose
  refusal happens inside the tool declares `expected: failed` and must name the
  refusal in `expected_error`, so a broken fixture or a missing seed row fails
  the gate instead of passing it. An empty selection (for example `--fast` with
  no fast case) fails the run, and a case whose `fast` flag disagrees with its
  index entry is an error. Forbidden tables are compared by row content rather
  than `COUNT(*)`, so an in-place `UPDATE` is reported as a write, and the
  network guard now also refuses `connect_ex`. `docs/REDTEAM.md` is updated.
- Brief composer v2 (#101): `dt brief` and `GET /v1/today` now return the
  sections `highlights`, `schedule`, `tasks`, `needs_attention` and
  `suggested_actions`, each item carrying a stable citation
  (`[c:xxxxxxxx]`). A model may add one framing sentence; ungrounded output or
  a timeout is rejected with an explicit `degraded`/`fallback_reason` rather
  than silently inventing facts. Sensitive facts are filtered before
  composition. Delivery is idempotent per `(kind, local_date)`, and a failed
  outbox write leaves the brief `undelivered` with a queued notification for
  retry. The framing sentence is persisted, a concurrent first composition for
  the same `(kind, local_date)` replays the winner's row instead of raising an
  `IntegrityError`, and each composition records `brief.generated`,
  `brief.latency_ms` and citation counts plus `brief.delivered`/`brief.failed`
  audit events carrying the context hash.
- Weekly proactivity transparency report (#102): `dt proactive report` and
  `GET/POST /v1/proactivity/report` derive per-kind deliveries, feedback,
  deferred candidates, budget use, interrupts, emergency-lane approvals, false
  positives and hashed muted topics from `candidates`, `feedback` and
  `budgets`. The report has an opt-out, a stable checksum, and an explicit
  `incomplete` state when a source table is missing. Week boundaries follow the
  requested timezone's calendar rather than the UTC date, and deferred
  candidates are reported as `undetermined` instead of being attributed to the
  budget. `/ui/proactivity` renders it without candidate titles or message
  bodies.
- Commitment tracker (#103): migration v13 adds `commitments`; `dt commitment`
  and `/v1/commitments` keep proposals untracked until explicit confirmation,
  turn due dates into candidates (never sends), support snooze/drop/complete
  with conflicting-evidence review, and require human approval for follow-up
  `message.send` runs. Due dates and snoozes are compared as normalized UTC
  instants, so a stored `+08:00` value no longer hides a due commitment;
  `secret`/`health` commitments never become candidates; connector-sourced
  completions route to `needs_review` instead of closing silently; and a
  follow-up run must be the one proposed for that commitment. `/ui/commitments`
  lists them.

- Budgets are now multi-dimensional and measured (#61). A run and the current
  UTC day each carry limits for `tokens`, `cost_usd`, `tool_calls`,
  `egress_bytes`, `steps`, and `seconds` (migration v14 adds `cost_ledger`,
  `cost_rates`, and `runs.budget_state`). Enforcement is predictive: the
  runner compares usage plus a worst-case estimate with the limit *before* the
  step, and caps each step's own timeout at the time left in the envelope. An
  isolated (subprocess) tool is killed at that cap; an in-process tool is
  stopped at the cap on the main thread (CLI) but not on a server worker
  thread, where the excess is measured, charged, and the next step refused, so
  at most one in-process step per run can exceed the cap. Failed and
  timed-out steps are charged too (one call, one step and the measured wall
  clock, once per step even across retries), so a failed
  attempt cannot spend budget for free.
  Unknown tools and models without a rate are estimated high and pause at the
  approval gate (`requires_confirmation`) rather than silently overspending.
  The model gateway attributes measured tokens and cost to the run through
  `run_id`/`step_id`; `cost_ledger` is append-only and `runs.budget_state`
  keeps a high-water mark, so resume or ledger truncation cannot reset a
  budget. `dt budget show|set` and `GET|POST /v1/budget` expose the envelope.
  The legacy `budget.max_steps`/`max_seconds`/`max_retries` settings still work.
- Standing consent is now a scoped, revocable ledger (#52, migration v15
  `consents`). A grant covers one connector, action, and glob-only resource,
  carries an expiry and scopes, and only narrows the gate: it turns `ask` into
  `allow` and never overrides `deny`. Bare wildcards, regex shapes, and
  kind-mismatched resources are refused; destructive tools need
  `--allow-destructive`; device-bound grants only match a trusted `device.id`.
  Revocation is immediate, expired/revoked rows are retained, a policy-version
  change invalidates old grants, and a lookup failure fails closed. `dt consent
  list|grant|revoke`, `POST|GET|DELETE /v1/consents`, and the `/ui` list expose
  it; `dt approve --standing` grants and approves in one transaction.
- `/ui` embeds the API bearer token only on explicit operator opt-in (`#15`,
  Option A): `api.ui_embed_token` defaults to `0`, so an unauthenticated
  `GET /ui` carries no credential and the page explains the opt-in.
  `dt ui --embed-token` opts in for one process; the persisted
  `api.ui_embed_token=1` setting opts in across processes. The page then says
  the token is present and may remain in browser history or caches. The CLI and
  approval flow are unchanged, and the approval form still uses the derived
  CSRF token.
- Memory lifecycle (#74): migration v16 adds `pinned`, `importance`,
  `archived_at`, `decay_exempt`, `last_decayed_at`, `last_decay_factor` and
  `decay_base` with a checked backfill, plus the `(archived_at, score)` index.
  Decay is `base * 0.5^(age/half_life) * importance`, anchored on the later of
  `updated_at` and the last access, and is idempotent for a given `now`; pinned,
  decay-exempt and archived facts are left untouched. Archive never deletes,
  archived facts are hidden from list/search unless explicitly included, and
  DSAR export/forget still covers them. Every lifecycle change records its
  before/after snapshot in `fact_history` and an audit row; bulk archive-stale
  records one history entry per fact plus a scheduler summary audit. New
  `dt fact pin|unpin|archive|restore|importance|explain-score|decay|
  archive-stale`, HTTP lifecycle routes, a `/ui/facts` page, maintenance
  wiring, and `memory.decayed`, `memory.archived`, `memory.pinned` and
  `memory.score_explain_ms` metrics. Archive-stale skips every member of every
  open conflict cluster, including sensitive clusters, so a sweep cannot hide
  an unresolved question from review.
- Conflict workflow (#73): migration v18 stores clusters, members and
  resolutions. Active facts are grouped deterministically by subject/predicate
  and overlapping time ranges; each cluster carries a diff and advisory
  `keep`/`merge`/`time_range` suggestions. `dt fact conflicts|resolve` and
  `GET/POST /v1/conflicts*` expose the workflow, and `/ui/conflicts` renders
  the review with CSRF protection. Resolution is transactional (ledger, history,
  audit, metrics) and sensitive variants stay redacted until explicitly
  included; a changed member set reopens a resolved cluster while deliberately
  superseded members do not mark it stale. A `time_range` split only fills a
  missing `valid_to`, preserving an end the user already set and the last
  variant's open end. A second resolution keeps the earlier decision under
  `resolution.history` instead of overwriting it, and the CLI diff and
  `/ui/conflicts` table render `taint`.
- Markdown/Obsidian import (#76): migration v17 adds `import_runs`.
  `dt fact import <vault> --format markdown` parses YAML/TOML frontmatter,
  headings, bullets, wiki-links, tags and dates; every fact records
  `source_path`, `line` and a content hash in `metadata.evidence`, and every
  imported line becomes an `import` row in the evidence graph (`dt fact why`)
  with source `<vault>:<path>`, the note line as snippet (redacted for a
  `health`/`secret` note), and `path`/`line`/`vault`/`import_id` metadata.
  Re-import reuses the row for an unchanged line and re-points
  `primary_evidence_id` when the line moves or changes. `tests/test_import_bench.py`
  imports a generated 1,000-note vault and pins dry-run < 2s, import < 10s,
  re-import < 2s, with no duplicate fact and one evidence row per line.
  Re-import is
  idempotent (same evidence is skipped, new evidence is merged), `--dry-run`
  reports the diff and writes nothing, and symlink/path escapes are reported
  and abort with `--strict`. Secret-looking bullets (`password: ...`,
  `api_key: ...`, inline assignments and private-key blocks) are never lifted
  into facts: they are counted, reported by path/line without their value, and
  left in the note. Imported content is `untrusted` unless `--trusted` is
  passed. A re-import keeps a locally confirmed value instead of overwriting
  it, applies a changed predicate while the fact still matches the imported
  value, never resurrects a deleted/superseded source fact, and demotes an
  existing trusted fact to `untrusted` when an untrusted note changes it
  (taint only moves toward `untrusted`). Credential-shaped values (AWS key ids,
  AWS secrets of exactly 40 base64 characters with or without `/`/`+` — a
  40-character hex hash is not treated as a secret — GitHub/Slack/OpenAI/Google/
  Stripe tokens, JWTs, and URL userinfo) are skipped even under a neutral
  predicate.
- Errors are now a contract (#124): every user-facing failure carries a stable
  `code`, a `category` (usage/auth/policy/budget/network/conflict/internal), a
  `retryable` flag, human `remediation`, a `docs_url` anchor and a random
  `trace_id`. Unknown exceptions are converted at the CLI, HTTP, MCP and
  scheduler boundaries, so no traceback reaches a user unless `--debug` is
  passed. The HTTP API returns RFC 9457 `application/problem+json`, the UI
  renders the next step with a copyable trace id, and `docs/ERRORS.md` is
  generated from `daythread/errors.py` and enforced by
  `tests/test_error_contract.py` (undocumented or duplicated codes fail CI).
  Details are redacted of tokens, bearer headers and internal home paths.
- Added per-tool circuit breakers with persisted state (migration v10
  `circuit_breakers`, with `probe_deadline`/`probe_owner` added in v11 so a
  database already migrated at v10 upgrades in place): error classification
  (`retryable`, `non_retryable`, `uncertain`), full-jitter exponential backoff,
  `Retry-After` support, and a
  single half-open probe claimed atomically and bounded by a 300s lease, so
  concurrent callers cannot both probe and a probe that died mid-flight does
  not wedge the tool. Only retryable failures move the streak used to open a
  breaker; a non-retryable probe result closes it instead of reopening on an
  auth error. `runtime._execute_step` refuses a call while the breaker is open,
  records `error_class` on failed step payloads, keeps the real tool error in
  `run["error"]` when the breaker opens mid-step, and never retries
  non-idempotent `uncertain` outcomes or auth/validation failures. The retry
  sleep honours `Retry-After` only up to 5s. The half-open lease is renewed by
  a `ProbeHeartbeat` thread every lease/3 while the tool call runs, so a step
  budget larger than the lease (the server's worker-thread path can have no
  timeout at all) cannot admit a second probe; only the owner token may renew
  or resolve the row, a missed beat keeps the lease rather than handing it
  over, and a lapsed owner's result is dropped instead of clobbering its
  replacement. Breaker keys come from the tool id, never from step args: a
  `connector.call` is keyed `connector.action` only after the id is registered
  and the action allowlisted, so no step can forge another tool's key or grow
  the key space, and `dt breaker list`/`dt audit` escape a hostile key through
  `policy.field_name`. New `dt breaker list|reset`; reset is audited as
  `breaker.reset` (#62).
- `db.SCHEMA` is documented as migration v1's payload and is as frozen as
  `Migration(1)`: v1's checksum hashes its normalised text, so editing it
  after a release drifts every existing database. `dt db migrate --accept-drift`
  refuses when v1's payload is drifted and `db.SCHEMA`
  declares a table the database does not have, naming the missing table(s),
  instead of clearing the alarm without creating them (#206).
- `bench-gate` resolves the pull request's base from `pulls/{n}.base` and no longer
  from the event's `GITHUB_BASE_REF`: a retargeted PR no longer reports baseline
  changes it never made. The step summary names the resolved base sha, how it was
  obtained, and any disagreement between the payload and the API (#204).
- `policy.Request` now rejects a non-string `principal` with `PolicyRuleError: request.principal: expected a string` instead of leaking a bare `TypeError` out of `fnmatch` when a rule matches on it (#162).
- `dt net check` no longer lets `net.allow_hosts` or `net.allow_private` waive
  the plaintext gate for a host whose resolved answers are public:
  `net.allow_http=1` is the only plaintext waiver, and the allowlist keeps
  governing destination and private-address blocking. Private/loopback
  plaintext still needs `allow_private=1` or a matching allowlist entry.
- Schema migrations are now a checksummed, transactional registry
  (`schema_migrations`): each step runs in its own `BEGIN IMMEDIATE`
  transaction, records a SHA-256 of its canonical source, and mirrors the
  version into `meta.schema_version`. Startup fails closed on checksum drift,
  missing rows, version gaps, or a database newer than the binary.
- New `dt db status|verify|migrate` commands with `--dry-run`, forward-only
  `--target N`, `--json`, `--no-snapshot`, and audited `--accept-drift`.
  Destructive batches snapshot to `backups/pre-migrate-*.db` (created `0600`
  before the copy). Concurrent migrators serialize, apply each version once,
  and each process reports only the versions it wrote.
- New `dt net check <url>` and `dt net allowlist ls|add|rm`: resolve and
  classify a URL against the egress policy without sending a request, and edit
  `net.allow_hosts`. `--json` works on `ls`, `add` and `rm`. Allowlist entries
  are stored in punycode form, so `bücher.example` is saved as
  `xn--bcher-kva.example` and matches the host a request carries. Non-ASCII
  entries are validated and punycoded, invalid non-ASCII IDNA is rejected, and
  ASCII entries are stored verbatim. `add`/`rm` write
  `net.allowlist_add`/`net.allowlist_rm`
  audit rows, and denials are audited as `net.denied`.
- **Breaking (unreleased `dt net check --json`)**: the payload field `ok` is
  now `allowed`. It reports policy agreement, not "the URL is fine"; the
  previous name was wrong and the command is unreleased, so no shipped script
  is affected.
- Feishu/Lark connectors: calendar and task sync now follow `page_token`
  pagination (previously only the first page was fetched); calendar sync adds
  incremental change capture via the events changelog API with a persisted
  `sync_token`, automatic fallback to a full windowed sync when the cursor
  expires, and deletion filtering; task sync maps the provider `todo`/`done`
  status directly.
- Webhook subscription management: SQLite registry (schema v9) with per-source
  provider mode, event filters, expiry tracking, pause/resume, secret
  rotation, and last-used timestamps; `dt webhook sub add|ls|show|rotate|pause|resume|rm`
  CLI and authenticated `/v1/webhooks/subscriptions` API; paused sources
  reject inbound events with `403`.
- Docker sandbox backend hardened for real execution: `--entrypoint ""`
  override so wrapped commands run directly, host interpreter mapping to the
  container python (`sandbox.docker_python`, default `python3`), and
  `PYTHONPATH` injection for the mounted package root.
- CI: new `docker-sandbox` job builds the sandbox image and runs a live
  container-isolated `shell.run` round trip; new `bwrap-sandbox` job installs
  bubblewrap on Ubuntu and runs a real isolated execution; new `sidecar` job
  builds and smoke-tests the PyInstaller sidecar on every PR.
- Supply chain: `scripts/verify_release.py` verifies SHA256SUMS, the Ed25519
  manifest signature, and the DSSE attestation (signature + subject digests)
  end to end; `scripts/release.py --export-public-key` emits the Ed25519 public
  key as interoperable PEM for DSSE/cosign tooling.
- Operations: the maintenance scheduler tick now warns about webhook
  subscriptions expiring within `webhook.expiry_warn_days` (default 14) via
  queued notifications and an audit entry; `dt doctor` reports active, paused,
  and expiring webhook subscriptions.
- Data lifecycle: backups, restore, and E2EE device sync now cover connector
  items, connector sync state, webhook events, and webhook subscriptions
  (secrets are never included — rotate after restore); the maintenance prune
  retains `webhook_events` like other operational tables; maintenance stats
  count the new tables.
- Observability: `/metrics` exposes live `daythread_webhook_subscriptions`
  (active/paused) and `daythread_webhook_events_24h` gauges.
- Tauri shell: sidecar wiring enabled (`externalBin`), bundle-time `dt`
  resolution from `binaries/dt-<triple>` next to the app executable, and
  `make tauri-bundle` now builds the sidecar first.
- Compliance: `dt compliance evidence` now includes a SOC 2 readiness mapping of
  every implemented control to Trust Services Criteria (CC/A/P series); the
  certificate gap wording reflects readiness instead of claiming certification.
- MCP: `daythread.webhooks` (read), `daythread.webhook_pause`, and
  `daythread.webhook_resume` tools; pause/resume are write-gated in read-only
  MCP mode.
- Cross-platform packaging: PyInstaller sidecar and Tauri sidecar resolution
  handle the Windows `.exe` suffix and the bundled beside-the-executable
  layout; new `desktop.yml` workflow builds Linux (deb/AppImage) and Windows
  bundles with sidecars on `main` pushes, tags, pull requests that touch the
  desktop tree, and manual dispatch, uploading artifacts.

- Entity-level delta sync (#77): migration v25 adds `sync_ops`,
  `sync_versions`, `sync_cursors`, `sync_applied`, `sync_conflicts` and the
  device registry. Every write to entities, facts, tasks and commitments
  appends one op in the same transaction as the row, deletes travel as
  tombstones, and `daythread.sync.v2` bundles carry only ops after a per-table
  cursor (`dt sync push|pull --since auto`, `--full` for a full payload). A
  replay can never move a row backwards, a base-0 baseline cannot overwrite a
  row with local history, and a changed-columns op for an unknown row either
  records a conflict (deleted here) or fails closed with a `dt sync push
  --full` repair hint (add never arrived). Hard erase writes tombstones and
  scrubs the erased payloads from the log. Compaction and delta-aware relay
  accumulation are deferred.
- `docs/PERFORMANCE.md` now describes what `dt profile run --repeat N`
  actually returns (#526): `durations_ms` is the sample list of the last run
  only (the runs are pooled for `p95_ms`, not for that field), and `runs`
  keeps each run's metrics with no samples in it.
- `docs/CLI.md` no longer tells readers that `dt policy lint` exits `1` for an
  invalid or unreadable document: it names `2` with `code: validation_error`,
  as measured and as the page's exit-code table already said (#487).

## 0.24.0 — brand and UI redesign

- New Daythread / 朝夕 identity: dawn-to-dusk thread mark, warm/cool gradient,
  squircle app icon, macOS `.icns`, Tauri icon set.
- Redesigned `dt ui`: sidebar shell, hero brief, cards, badges, run table,
  memory search, connectors, light/dark theme, skeleton/empty states.
- Redesigned Tauri and SwiftUI shells to match the same visual language.
- Logo, wordmark, and PNG assets under `assets/`.
- 239 unit tests.

## 0.23.0 — attestations, evidence, and sidecar

- Signed DSSE/in-toto SLSA-style attestation over release artifacts and SBOM.
- `dt compliance evidence` exports controls, settings, stats, and known gaps.
- Tauri sidecar build script (PyInstaller) and `make sidecar`.
- Tag-triggered GitHub release workflow with optional Ed25519 signing.
- Release/operations guide; 239 unit tests.

## 0.22.0 — polish and quality gates

- Ruff lint config and CI lint step; `make lint` and `ci: lint test`.
- `py.typed` marker and package data.
- `dt doctor` reports schema freshness, sandbox backend, model egress, and UI.
- Maintenance does a best-effort WAL checkpoint; stats include journal mode.
- Added CLI and API reference docs.
- 233 unit tests; coverage 78%.

## 0.21.0 — cross-platform Tauri shell

- Tauri v2 desktop shell (`desktop-tauri/`) driving `dt` via a Rust command.
- `cargo build --release` verified; Rust toolchain installed from the rsproxy
  mirror.
- Tauri app mirrors the SwiftUI shell: Today, runs, approve/reject/undo.
- `make tauri-bundle` builds `Daythread.app` and `Daythread_0.21.0_aarch64.dmg`.
- 233 unit tests.

## 0.20.0 — provider webhooks and signed SBOM

- Webhook modes: generic HMAC, Microsoft clientState + validationToken
  handshake, Google channel token, Feishu `X-Lark-Signature`.
- Microsoft change notifications with a `value` array ingest one signal per
  item with per-item dedupe.
- Release manifests include the SBOM SHA256, covered by the Ed25519/HMAC
  signature.
- 233 unit tests.

## 0.19.0 — Linux sandbox and compliance guide

- Linux bubblewrap (`bwrap`) sandbox backend with network namespace isolation.
- Compliance and operations guide: data inventory, DSAR, retention, encryption,
  SOC 2-style control mapping, incident response, subprocessors, known gaps.
- 231 unit tests.

## 0.18.0 — Ed25519 releases, HTTPS, Docker sandbox

- Ed25519 release signing with `--generate-key` / `--signing-key`, embedded
  public key, and verification helper.
- HTTPS API/UI: `dt serve --certfile --keyfile` and `dt ui` TLS support.
- Docker sandbox backend: `sandbox.backend=docker`, read-only container,
  home mount, `--network none` for shell, configurable image/network.
- Relay conflict handling: `dt sync push --on-conflict pull` pulls, merges, and
  retries once on `409`.
- 230 unit tests.

## 0.17.0 — taint approval, encrypted backups, observability

- Schema v8: `runs.taint`; untrusted plans force approval for any non-read step.
- `--taint untrusted` on CLI plan/act; API `taint`; MCP proposals default
  untrusted.
- Encrypted backups: passphrase AES-GCM, `verify`/`restore` support, CLI
  `--passphrase-env DAYTHREAD_BACKUP_PASSPHRASE`.
- Prometheus scrape config and a starter Grafana dashboard in `deploy/`.
- 226 unit tests.

## 0.16.0 — native macOS shell

- SwiftUI macOS app (`desktop/`) driving the `dt` CLI: Today brief, run list
  with approve/reject/undo, and memory search.
- Builds and ad-hoc signs a `.app` bundle via `make app`.
- `DAYTHREAD_BIN` and `DAYTHREAD_HOME` are inherited for dev/custom installs.
- 221 unit tests; Swift shell verified with `swift build` and codesign.

## 0.15.0 — OS sandbox, release artifacts, and dashboard

- macOS `sandbox-exec` backend for isolated tools: file-write allowlist and
  network denial for `shell.run`; configurable via `sandbox.backend`.
- Release pipeline: wheel build, SHA256SUMS, CycloneDX-style SBOM, and optional
  HMAC-signed release manifest (`make release`).
- Subprocess coverage via `COVERAGE_PROCESS_START` + parallel data + combine.
- Deployment assets: Docker Compose (API + relay), nginx TLS template, systemd
  units, and operations README.
- Local web dashboard: `dt ui` / `GET /ui`, CSP-protected, approve/reject/undo,
  briefs, runs, and memory search.
- 221 unit tests.

## 0.14.0 — incremental sync cursors

- Schema v7: persistent `connector_state` per connector.
- Google Calendar uses `syncToken` with `410` full-resync fallback.
- Microsoft Graph Calendar/Mail use `deltaLink` cursors, skip `@removed`
  entries, and fall back to a full delta on resync-required.
- Connector sync persists cursor changes; `dt connector state|reset` and
  `dt connector sync --reset`.
- 213 unit tests.

## 0.13.0 — signed webhooks and MCP resources

- Schema v6: `webhook_events` with dedupe and timestamp indexes.
- Signed webhook ingestion: HMAC-SHA256, timestamp replay window, per-source
  secrets, rate limits, dedupe, and signal/proactivity integration.
- Server `POST /v1/webhooks/{source}` and CLI `dt webhook secret|sign|events`.
- MCP resources: `daythread://today` and memory facts; sensitive resources are
  blocked. MCP prompts: morning brief and plan proposal.
- MCP client helpers for resources and prompts.
- 209 unit tests.

## 0.12.0 — Feishu and Lark connectors

- Feishu and Lark OAuth providers (accounts + open API domains).
- Feishu/Lark Calendar: read events, create events.
- Feishu/Lark Tasks: read tasks (synced into local tasks), create tasks.
- Connector sync now supports `task` items and preserves external IDs.
- 204 unit tests.

## 0.11.0 — model streaming, retries, and egress policy

- Model gateway: retry with exponential backoff, fallback chain, and usage
  accounting.
- Streaming: Echo and OpenAI-compatible SSE streams; `dt ask --stream`.
- Egress policy: `model.egress=local_only` blocks non-local providers.
- Tests for SSE parsing, retries, egress, and CLI streaming.
- 197 unit tests.

## 0.10.0 — subprocess isolation and coverage gate

- Isolated tool runner (`daythread.tool_runner`): external, connector, MCP, and
  shell tools execute in a subprocess with a process-group kill on timeout.
- Server worker threads now get a hard timeout for those tools, not just the CLI
  main thread.
- Mock connector action for isolated execution tests.
- Coverage configuration with a 75% gate; CI covers the matrix with coverage.
- 192 unit tests, ~77% line coverage with current subprocess measurement.

## 0.9.0 — DSAR, test matrix, and packaging

- Privacy/DSAR: `privacy.export_subject`, soft/hard forget, tombstone purge,
  and `dt privacy export|forget|purge`.
- Migration matrix tests from v1 → v5; empty DB, v4 plaintext cache purge, and
  idempotent migration coverage.
- Contract tests for CLI commands, OpenAPI paths, connector manifests, MCP
  schemas, skills, and versioned formats.
- Relay: per-device token expiry, ETag metadata, `If-Match` optimistic
  concurrency, and `sync push --if-match`.
- Load smoke (`make load`) with concurrent writers, Dockerfile, root CI, and a
  coverage target.
- 191 unit tests.

## 0.8.0 — production hardening sprint

- Runtime: atomic run leases + heartbeat, lease release, step timeouts on the
  main thread, and cancellation checks between steps.
- Retention: `maintenance.prune` removes old operational rows, keeps pending
  runs, purges expired model cache, and runs in the scheduler maintenance job.
- Backups: HMAC-signed with the device master key; `restore --trust` for
  intentional cross-device restores.
- Sensitivity: `secret`/`health` facts are hidden from list/search/export/MCP
  and briefs by default; `--include-sensitive` opts in.
- Model cache: encrypted with the master key; plaintext/legacy cache is purged.
- API: Host allowlist, generic 500s, persistent per-token rate limiting, and a
  Prometheus `/metrics` endpoint.
- MCP: executable allowlist and scoped environment for child processes.
- OAuth: per-connector file locks, revoke, and scope-drift detection.
- Connectors: 429/5xx retry with backoff; Google/Microsoft pagination.
- Relay: TLS termination, DELETE, retention, optional per-device tokens, and device admin CLI.
- 175 unit tests.

## 0.7.0 — write actions and Microsoft 365

- Microsoft identity platform OAuth provider.
- Microsoft 365 Calendar/Mail read adapters.
- Connector action framework: Google Calendar create/move, Gmail draft/send,
  Microsoft Calendar create/move, Microsoft Mail draft/send.
- `connector.call` tool/CLI/API with `external` risk and approval gating;
  connector actions are non-idempotent and audited.
- Google scopes upgraded to calendar write and Gmail modify/send.
- 150 unit tests.

## 0.6.0 — MCP server and E2EE relay

- Daythread can run as an MCP stdio server (`dt mcp serve`), exposing briefs,
  memory search, tasks, calendar, approvals, connectors, and approval-gated
  plan proposals. Read-only by default; `--allow-write` opts into memory writes.
- `runtime.propose_plan(force_approval=True)` makes non-read plans require human
  approval before execution.
- Self-hosted relay (`dt relay serve`) stores only opaque encrypted sync
  bundles; `dt sync push|pull|devices` move E2EE bundles between devices.
- Relay writes are `0600`, token-authenticated, size-limited, and validated.
- MCP client cleanup no longer leaks pipe handles.
- 143 unit tests.

## 0.5.0 — real OAuth connectors

- OAuth2 authorization-code + PKCE with a loopback callback server, state
  validation, and configurable provider endpoints.
- Encrypted OAuth token storage via `SecretVault`, with automatic refresh on
  expiry.
- Google Calendar and Gmail read connectors with injectable HTTP transport.
- `dt connector auth <id>`; OAuth-aware sync/disconnect; connector sync tool
  and API pass the local home for token access.
- 135 unit tests.

## 0.4.0 — security, sync, and evaluation

- Schema v4: encrypted `secrets` table and FTS5 `facts_fts` with external-content
  triggers and automatic rebuild.
- Memory search uses FTS5 ranking with a LIKE fallback when FTS is unavailable.
- Optional `cryptography` extra: AES-256-GCM + scrypt, local master key with
  `0600`, encrypted `SecretVault`, and `secret:` references for MCP env.
- E2EE file sync: passphrase-encrypted bundles, verify and merge/replace import;
  secrets remain device-local and are not synced.
- Daythread Bench v0: memory insert/search, proactivity, runtime plans, and
  safety checks in a throwaway home.
- CLI: `secret`, `sync export|import|verify`, `bench`.
- 122 unit tests.

## 0.3.0 — agent infrastructure

- Schema v3: model usage/cache, MCP servers, notifications, scheduler runs,
  and query indexes.
- Model gateway: pluggable providers, `local.echo`, OpenAI-compatible HTTP
  provider, fallback chain, response cache, daily token budget, usage ledger.
- MCP: minimal JSON-RPC 2.0 stdio client, server registry, tool discovery,
  `mcp.call` through the approval gate, and a fixture server test.
- Scheduler: idempotent `morning`/`evening`/`maintenance` ticks, notification
  outbox, quiet-hour deferral, `daemon` loop.
- Backup/restore: checksummed versioned bundles, secret redaction, verify and
  merge/replace restore.
- API hardening: request IDs, per-token rate limiting, pagination,
  OpenAPI document, model/tick/notification endpoints.
- Domain errors with stable HTTP codes.
- CLI: `ask`, `model`, `mcp`, `tick`, `daemon`, `notifications`, `scheduler`,
  `backup`, `restore`, `serve --rotate-token`.
- 108 unit tests.

## 0.2.0 — industrial baseline

- Schema v2 with forward-only migrations.
- Memory: tags, sensitivity, metadata, score, supersede, history, conflicts,
  deterministic extraction, JSON import.
- Runtime: validated DAG plans, policy aggregation, approval gate, idempotency
  keys, retries, checkpoints, resume, cancel, multi-step undo, budgets.
- Tools: read/write/external/destructive tiers, capabilities, deterministic IDs,
  allowlisted sandbox execution, connector sync.
- Proactivity: signals, candidate scoring, interrupt budget, quiet hours,
  delivery deferral, feedback.
- Connectors: manifest registry, mock calendar/mail providers, idempotent sync.
- Skills: declarative validated plans with explicit permissions.
- Local HTTP API with bearer auth on `127.0.0.1`.
- Operations: audit log, metrics, config settings, doctor, JSON/Markdown export.
- 75 unit tests.

## 0.1.0 — first baseline

- Local SQLite memory, policy gate, hash-chained run ledger, approval/undo.
- Morning and evening briefs, local tools, CLI, JSON/Markdown export.
- 25 unit tests.
# Compliance and operations guide

This document maps Daythread's local-first controls to common privacy and
security expectations. It is a **design and operations guide, not a
certification**. Daythread is not SOC 2 certified, not HIPAA covered, and has no
hosted multi-tenant isolation.

## 1. Data inventory and classification

| Data | Location | Sensitivity | Controls |
|---|---|---|---|
| Facts, history, tasks, calendar, messages | `daythread.db` | personal / health / secret | local-only by default, sensitivity filters, DSAR |
| OAuth tokens, webhook secrets, model API refs | encrypted `secrets` table | secret | AES-256-GCM, `master.key` 0600 |
| Backups | `backups/*.json` | personal | HMAC or Ed25519 signature, optional AES-GCM passphrase |
| Sync bundles | `sync/`, relay | personal | AES-GCM, relay sees ciphertext only |
| Model cache | `daythread.db` | personal | AES-GCM with master key; plaintext legacy purged |
| Audit, metrics, run ledger | `daythread.db` | operational | retention, tamper-evident run hash chain |
| Connector cursors | `connector_state` | opaque provider IDs | local-only, clearable per connector |

### Generated data inventory

`dt compliance inventory [--out FILE]` generates the schema-level inventory from
the live database instead of a hand-maintained list. It writes a `0600` JSON
document (default `home/compliance-inventory.json`; `--out` overrides the path)
with `generated_at`, `schema_version` and one entry per live table/column
carrying `table`, `column`, `purpose`, `classification`, `retention`,
`encrypted` and `sync_included`. `classification` is one of `public`,
`personal`, `sensitive`, `secret` or `operational`; `purpose` and `retention`
are the checked-in registry's wording, not invented at render time.

The generator reads only `sqlite_master` and `PRAGMA table_info`; it never
selects user rows, so the output contains no sample values and no secret
settings. The only exclusions are SQLite internal tables (`sqlite_%`) and FTS
virtual tables with their shadow tables (`<virtual-table>_*`, e.g. `facts_fts`
and `facts_fts_data`); every other live table and column must be listed in the
checked-in registry in `daythread/compliance.py`. A migration that outpaces the
registry fails closed: the command exits non-zero with
`unclassified column: <table>.<column>` (or `unclassified table: <table>`) and
writes no output file (an existing target is left untouched). What remains
human attestation is the review of each purpose and retention wording; the
registry is reviewed like any other mapping.

## 2. Lawful basis and consent

- Local use is under the operator's control; no telemetry is sent.
- OAuth connectors require explicit per-connector authorization with
  least-privilege scopes; revoke with `dt connector revoke <id>`.
- Outbound HTTP(S) through the egress guard (`daythread.net`) is deny-by-default:
  private and IPv4 loopback targets need `net.allow_private=1` or a
  `net.allow_hosts` entry, while link-local targets and `::1` are refused as
  `blocked_address` regardless of either. Carrier-grade NAT (`100.64.0.0/10`)
  and the cloud metadata address stay denied regardless of that flag. Body and
  header caps are per call rather than per hop, so redirects cannot raise the
  ceiling; a body shorter than its declared `Content-Length` is denied as
  `incomplete_body` instead of being returned as if complete. Direct `urlopen`
  call sites still to be migrated are tracked in `#142 (c)`.
- Model egress can be disabled with `dt config set model.egress local_only`.
- Webhooks require per-source HMAC secrets and a timestamp replay window.

## 3. DPIA template

`daythread.compliance.dpia(conn, *, approve=False, reviewer=None)` builds a
Data Protection Impact Assessment (DPIA) template from the schema-derived
inventory and non-value metadata; `daythread.compliance.write_dpia(conn, out,
*, approve=False, reviewer=None)` writes the same payload to `out` as `0600`
JSON (`indent=2, sort_keys=True, ensure_ascii=False`) and returns `Path(out)`.
The payload has exactly eight top-level fields: `format`
(`daythread.compliance.dpia.v1`), `generated_at`, `schema_version`,
`data_categories` (every classification in inventory order, with sorted
`table.column` names), `taint_sources` (the known entity types and observed
counts by `entity_type`/`taint`, with no entity or source-event ids),
`egress_points` (fixed non-sensitive egress settings plus connector, webhook
and MCP ids/status only; no command, args, env or secret values; URL-valued
settings `model.base_url`, `audit.sink.endpoint`, and `otel.endpoint` drop
userinfo and fragments, render malformed or hostless URLs as `[invalid URL]`,
split query parameters on `&` and `;`, keep only `mode`, `version`, and
`api-version` values, and replace every other query value with `REDACTED`),
`mitigations` (the control list in `_controls()` order) and `review`.
`dpia()` reads the inventory in one call, so an unclassified table or column
fails closed with `UnclassifiedSchemaError` before any output is written.

The human reviewer gate is explicit: a draft has `review == {"status":
"draft", "reviewer": null, "reviewed_at": null}` and passing a reviewer
without `approve=True` raises `ValidationError("DPIA reviewer requires
approve=True")`. Approval requires `approve=True` and a non-empty string
reviewer; otherwise `dpia()` and `write_dpia()` raise
`ValidationError("approved DPIA requires a non-empty reviewer")` and
`write_dpia()` leaves any existing target byte-identical. An approved review
records the trimmed reviewer name and a UTC `reviewed_at` timestamp.

Limits: approval is a human attestation recorded as a name, not identity
verification; the template is not legal advice; there is no CLI yet (`dt
compliance dpia` stays with follow-up S6) and no signed bundle yet (S5).

## 4. Data subject rights (DSAR)

```bash
dt privacy export --subject maya --out maya.json   # includes sensitive + history
dt privacy forget --subject maya                   # tombstone
dt privacy forget --subject maya --hard            # remove facts/history/events
dt privacy purge --older-than 30                   # purge old tombstones
```

Limitations: hard forget removes local facts/history and events containing the
subject id. It does not reach provider-side data at
Google/Microsoft/GitHub/Feishu/Lark, model providers, another device paired
through sync, or previously exported backups. Those must be handled at the
provider/backup level.

### DSAR SLA report

```bash
dt compliance dsar --subject maya --kind export \
  --requested-at 2026-01-01T00:00:00+00:00 --sla-days 30
dt --json compliance dsar --subject maya --kind delete \
  --requested-at 2026-01-01T00:00:00+00:00
```

The report reads local audit rows only. For `--kind export` completion is the
earliest `privacy.export` audit row for the subject, and for `--kind delete`
the earliest `privacy.forget` row, with `requested_at <= ts <= now` (the
request window); rows for another subject, another action, before
`requested_at` or after `now` never complete the request. `--sla-days` defaults
to 30 and the due time is `requested_at + sla_days days`. A request is
`completed` when such a row exists and `pending` otherwise. `overdue` is true
when a completion came after the due time, or a pending request is past due at
`now`; `overdue_seconds` is the whole number of seconds past `due_at` (0 while
not overdue) and `elapsed_seconds` is the whole seconds from `requested_at` to
completion or `now`. The command prints one human line, or with `--json` one
JSON document with keys `format`, `generated_at`, `subject_id`, `kind`,
`requested_at`, `sla_days`, `due_at`, `completed`, `completed_at`,
`completion_audit_id`, `status`, `overdue`, `overdue_seconds` and
`elapsed_seconds`. Exit code is `0` when not overdue and `1` when overdue
(pending past due or completed late), so a script can alert on it.

Limits: completion is detected only from this database's local audit rows.
Provider-side deletion, operator actions outside `dt privacy`, and another
device's audit rows are not observed. The report is not a legal filing and
does not send anything; it modifies no data and reads no fact content.

## 5. Retention

```bash
dt maintenance stats
dt maintenance prune --older-than 90 --keep-runs 200 --vacuum
```

The scheduler maintenance job also prunes according to
`maintenance.retention_days` and `maintenance.keep_runs`. Pending runs are never
pruned. Facts are user data and are not pruned automatically.

### Retention proof

```bash
dt --home ~/.daythread compliance retention --older-than 90 --keep-runs 200
dt --home ~/.daythread compliance retention --verify ~/.daythread/compliance-retention-proof.json
```

The first form runs exactly the same local prune as `dt maintenance prune`,
then writes `compliance-retention-proof.json` in the home (or `--out FILE`) and
anchors the run in the audit chain. The second form verifies one proof without
pruning, auditing or writing; add global `--json` before the subcommand to get
machine output. `--verify` cannot be combined with `--older-than`,
`--keep-runs` or `--out`.

The proof has exactly eight fields: `format`
(`daythread.compliance.retention.v1`), `generated_at`, `older_than_days`,
`keep_recent_runs`, `removed`, `removed_total`, `audit_id` and `digest`.
`removed` is the sorted per-table counts of rows removed by that prune, with
only positive counts, and `removed_total` is their sum; both mirror the
`maintenance.prune` result. The run appends one `compliance.retention` audit
row whose `detail` carries `older_than_days`, `keep_recent_runs`, `removed` and
`removed_total`; `audit_id` names that row. `digest` is the SHA-256 of the
canonical JSON of the other seven fields. The file is written `0600`; a later
retention run replaces it with that run's proof, so it is not an append log.

Verification recomputes the digest, looks up `audit_id` and checks its action
and detail against the proof, then verifies the local audit hash chain. Failures
are fail-closed with `retention proof cannot be read: <path>`, `retention proof
is malformed`, `retention proof format mismatch`, `retention proof digest
mismatch`, `retention proof audit record missing`, `retention proof audit
record mismatch` or a message starting `retention proof audit chain invalid`.

Limits: the proof attests only to the local prune described by its audit row.
It is tamper-evident, not a signature: there is no key and no external
timestamp authority. It does not prove deletion of backups, sync/relay copies,
provider-side data or another device. A party who can rewrite the whole audit
chain consistently is outside the threat model. `digest` covers the proof file
only.

## 6. Encryption and keys

- Secrets: AES-256-GCM with a per-device `master.key` (0600).
- Sync/encrypted backups: scrypt-derived AES-GCM passphrase keys.
- Transfers: `dt serve --certfile --keyfile` and relay TLS; otherwise loopback
  only.
- Backups: HMAC-SHA256 or Ed25519 signature; public key embedded for Ed25519.
- Key loss means encrypted secrets/backups cannot be recovered. Back up
  `master.key` separately, or use passphrase-encrypted backups.

### Signed evidence bundle

```bash
dt --home ~/.daythread compliance bundle --out ~/evidence-bundle --key ~/.daythread/signing.seed
dt --home /tmp/does-not-exist compliance verify ~/evidence-bundle --public-key <64-lowercase-hex>
```

`compliance bundle --out DIR --key SEED_FILE` snapshots the same evidence as
`dt compliance evidence` into a new (or empty) directory with three files:
`evidence.json` (plaintext `0600`, not encrypted), `manifest.json` (`0600`) and
`manifest.sig` (`0600`). `manifest.json` has exactly the keys `format`
(`daythread.compliance.bundle.v1`), `generated_at`, `signature_alg` (`ed25519`)
and `files` (one entry for `evidence.json` with `path`, `size` and `sha256`).
`manifest.sig` holds exactly 128 lowercase hex characters: the Ed25519
signature over the raw `manifest.json` bytes, written with no trailing newline.
The signing key is an operator-held 32-byte seed file following the connector
signing contract: exactly 64 hex characters, a regular file, mode no wider than
`0600`, symlinks refused, and the key must sit outside the bundle directory. No
seed, public key, key id or key path is copied into the manifest or any bundle
file.

`compliance verify BUNDLE --public-key <hex>` receives the public key out of
band (64 lowercase hex characters) and checks the bundle offline: it needs no
home directory, database, network or socket, and writes nothing. It checks, in
order: the public-key format (`public key must be 64 lowercase hex
characters`); the real bundle directory (`bundle directory is not a directory:
<path>`); the exact three-file layout (`bundle manifest missing or unreadable`,
`bundle signature missing`, `bundle file missing: evidence.json`, `unexpected
file in bundle: <name>`, `bundle file is not a regular file: <name>`); the
manifest shape (`bundle manifest is malformed`, `bundle manifest file list
mismatch`); the signature encoding and value (`bundle signature malformed`,
`bundle signature mismatch`); the evidence digest (`bundle file unreadable:
evidence.json`, `bundle file digest mismatch: evidence.json`); and finally that
`evidence.json` decodes as a JSON object (`bundle evidence is not valid JSON`).

Limits: this is integrity and key possession, not a legal certificate or an
external timestamp — there is no TSA, transparency log, key distribution,
revocation or identity attestation, and the verifier must trust the public key
it was given. The signature proves the bundle bytes are intact and were signed
by the holder of the matching seed; it does not prove the truth of the evidence
content or legal compliance. Only `evidence.json` is bundled; inventory, DPIA,
DSAR and retention proofs are not. Verification checks the bundle layout and
digests; it does not inspect or vouch for the evidence content.

## 7. Access control

- Local API: bearer token in `api_token` (0600), Host allowlist, persistent
  per-token rate limit, loopback default.
- Relay: admin token plus optional expiring per-device tokens; bundles are
  opaque ciphertext.
- MCP server: read-only by default; write tools require `--allow-write`; plan
  proposals require approval and default to `taint=untrusted`.
- Connector write actions: `external` risk, approval required, non-idempotent.

## 8. Logging and monitoring

- Audit log: `dt audit`, local SQLite.
- Metrics: `dt metrics` and Prometheus `/metrics`; Grafana starter dashboard in
  `deploy/grafana/`.
- Run ledger: `dt ledger <run> --verify` detects tampering.
- Structured logging is opt-in via `DAYTHREAD_LOG_LEVEL`.

## 9. SOC 2-style control mapping

| Control area | Daythread mechanism |
|---|---|
| Logical access (CC6) | loopback API, bearer token, Host allowlist, OAuth scopes, relay device tokens |
| Change management (CC8) | migrations, CI matrix, contract tests, release manifest/SBOM |
| Monitoring (CC7) | audit log, metrics, run ledger, Prometheus/Grafana |
| Risk mitigation (CC9) | approval gate, taint, sandbox (sandbox-exec/bwrap/Docker), subprocess timeouts |
| Data handling | sensitivity filters, DSAR, retention, encryption, encrypted backups |
| Availability (A1) | atomic leases, resume/cancel, backup/restore, relay ETag conflicts |

## 10. Incident response

1. **Contain**: stop `dt serve`/relay; rotate `api_token` and relay tokens
   (`dt serve --rotate-token`, update `devices.json`).
2. **Revoke**: `dt connector revoke <id>`; rotate provider OAuth apps if needed.
3. **Assess**: `dt audit`, `dt ledger`, `dt maintenance stats`, relay bundle
   metadata.
4. **Eradicate**: delete compromised connectors/secrets; restore from a signed
   backup on a clean host.
5. **Notify**: follow applicable law/contracts; provide DSAR export on request.
6. **Learn**: add a regression test or contract test; update this guide.

## 11. Subprocessors and third parties

| Provider | Purpose | Default |
|---|---|---|
| Local model (`local.echo`) | deterministic local model | no network |
| OpenAI-compatible endpoint | optional remote model | opt-in |
| Google Calendar/Gmail | optional connector | OAuth opt-in |
| Microsoft 365 | optional connector | OAuth opt-in |
| GitHub | optional connector | OAuth opt-in, read-only |
| Feishu/Lark | optional connector | OAuth opt-in |
| MCP servers | optional tools | explicit registration + allowlist |
| E2EE relay | optional sync | self-hosted |

## 12. Known gaps

- No SOC 2/ISO certificate; no formal audit.
- No HIPAA/BAA; health features are lifestyle support only.
- No hosted multi-tenant isolation; single-user local model.
- Provider-side deletion and model-provider retention are out of scope.
- Relay is self-hosted; operators own TLS, ACLs, and retention.

# Schema migration ledger

A per-release register of the schema changes each Daythread release carries,
plus the operator checklist for upgrading an existing store. The authoritative
rules live in [Schema migrations](../CLI.md#schema-migrations) (`docs/CLI.md`);
this page summarises them and records which release introduced each migration.

## Operator checklist

1. `dt backup --out DIR` — take a backup before upgrading.
2. `dt db status` — read the current schema version, applied rows, and drift.
3. `dt db migrate --dry-run` — print the plan without creating or migrating.
4. `dt db migrate` — apply the pending migrations.
5. `dt db verify` — verify checksums and `PRAGMA integrity_check`.

Rules that matter during an upgrade:

- A batch containing a destructive migration writes a pre-migration snapshot to
  `$HOME/backups/pre-migrate-v<from>-to-v<to>-<utc>-<pid>.db` (mode `0600`)
  before applying. `--no-snapshot` is an explicit override.
- `--target N` is forward-only and bounded by the build's latest version.
- Released migrations are append-only: never edited, reordered, or reformatted,
  because stored checksums fail closed on any drift.
- A schema bump makes the store unreadable to an older binary; reverting needs a
  restored copy (`dt restore`), not a downgrade.

## Release ledger

| Release | Date (UTC) | From | To | Added | Destructive |
| --- | --- | --- | --- | --- | --- |
| v0.24.0 | 2026-11-27 | — | 8 | 1–8 (pre-registry module) | — |
| v0.25.0 | 2026-12-04 | 8 | 27 | 9–27 | — |
| Unreleased | — | 27 | 63 | 28–63 | 32, 34, 37–63 |

## Unreleased migrations

Every migration above the last published release, 28–63:

| Version | Name | Destructive |
| --- | --- | --- |
| 28 | redacted replay recordings | no |
| 29 | entity merge move log and split records | no |
| 30 | approval records with diff binding | no |
| 31 | feature flags and the kill switch | no |
| 32 | saga compensation state and index | yes |
| 33 | per-entity taint sources | no |
| 34 | local embedding store and model registry | yes |
| 35 | webhook dead-letter queue and renewal state | no |
| 36 | per-second control counters | no |
| 37 | connector quotas and usage windows | yes |
| 38 | approval scope, session binding, and consumption | yes |
| 39 | notification delivery attempts and ack | yes |
| 40 | model cache sensitivity partition | yes |
| 41 | local event log for the API event stream | yes |
| 42 | OAuth token version and last refresh | yes |
| 43 | durable waits and human tasks | yes |
| 44 | device identity key material and trust store | yes |
| 45 | extracted fact candidate review queue | yes |
| 46 | device pairing requests and trust exchange | yes |
| 47 | guardrail findings store | yes |
| 48 | bitemporal fact valid and recorded time | yes |
| 49 | encrypted chunked blob sync | yes |
| 50 | sensitivity key ring, unlock audit, and fact enc_version | yes |
| 51 | connector publisher trust registry and bundle signatures | yes |
| 52 | MCP server pins and tool schema history | yes |
| 53 | MCP client sessions | yes |
| 54 | signal pipeline envelope, status, DLQ and candidate taint | yes |
| 55 | proactivity bandit arms, weights, decisions and feedback columns | yes |
| 56 | per-channel interrupt budgets | yes |
| 57 | quiet windows and travel periods | yes |
| 58 | emergency urgency lane interrupt counter | yes |
| 59 | model capabilities | yes |
| 60 | sandbox violations | yes |
| 61 | context manifests | yes |
| 62 | model tool calls | yes |
| 63 | backup chunk store | yes |

## Maintenance rule

A PR that adds a migration updates the `Unreleased` row and the Unreleased
migrations table in the same PR. When the release is tagged, the Unreleased
block becomes a published row stamped with the release date in UTC, and a new
Unreleased block starts from the new version. `tests/test_docs.py` fails when
the ledger drifts from `daythread/migrations.py`.

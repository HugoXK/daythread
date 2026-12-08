# Connector SDK — manifest schema v1

A connector manifest is a JSON document a third party can write without
importing Daythread. Version 1 is shipped as data
(`daythread/schema/connector.v1.json`), validated by
`daythread/connector_schema.py`, and exercised by `dt connector validate <path>`.

Validation executes nothing, writes nothing and opens no socket: it reads one
file, applies the schema, applies the checks a schema cannot express, and prints
a canonical digest.

```bash
dt connector validate examples/connectors/echo/connector.json
dt connector validate examples/connectors/echo/connector.json --json
dt --json connector validate examples/connectors/echo/connector.json
```

`--json` is accepted both before `connector` (the global flag) and after
`validate`, so `dt connector validate <path> --json` is the documented form.

- Success is exit `0` and prints the schema version, the canonical digest and
  the manifest's id and version:
  `<path>: ok connector.v1 <digest> (<id> <version>)`.
- A refusal is exit `1` with every part of the answer in the message:
  `<path>: <json path>: expected <shape>`. In `--json` mode the RFC 9457 problem
  document goes to stderr with `code: connector_manifest_invalid`.
- An unreadable path is `not_found`, a symlink or a directory is a
  `validation_error`, and a manifest that does not match the schema is
  `connector_manifest_invalid`. An environmental read failure (EIO, a failing
  mount, a permission denial) is `connector_manifest_unreadable`: internal and
  retryable, because retrying once the file is reachable again is the remedy.

The digest is `sha256` of the *canonical parsed object*
(`json.dumps(obj, sort_keys=True, separators=(",", ":"))`), never of the file
bytes: key order and indentation do not change it, and a manifest the validator
refuses has no digest at all. It identifies the document a later install or
review would accept, which is why it is computed after validation.

## Fields

Required: `id`, `name`, `version`, `auth`, `scopes`, `actions`.

| Field | Shape | Notes |
|---|---|---|
| `id` | string | `^[a-z0-9]+(\.[a-z0-9-]+)*$`, at most 96 characters; the connector's stable name |
| `name` | string | 1–80 characters, display only |
| `description` | string | up to 500 characters, display only |
| `version` | string | `^\d+\.\d+\.\d+$` |
| `auth` | string | one of `mock`, `oauth2`, `local`, `none` |
| `local_path` | string | optional; `file` (the default) or `directory`. The shape of the local root a `local` connector reads: `connect` validates it before seeding the path, and the connection card labels itself from it |
| `oauth_provider` | string | optional; empty or a lower-case dotted token (`google`) |
| `scopes` | array of strings | unique, at most 64; the pattern allows provider scope URIs (`https://www.googleapis.com/auth/gmail.send`) and short tokens (`User.Read`) |
| `actions` | array of actions | at most 64 |
| `rate_limits` | object | optional; `requests_per_minute`, `burst` (integers 1–100000) and `per` (`connector`/`account`) |
| `data_classification` | string | optional; `public`, `internal`, `confidential` or `restricted` |
| `webhooks` | array of objects | optional, at most 32; each is `{name, event}` with dotted lower-case identifiers |
| `capabilities` | array of strings | optional, unique; the closed set is `sync`, `actions`, `webhooks`, `attachments` |

An action is an object with:

| Field | Shape | Notes |
|---|---|---|
| `name` | string | `^[a-z][a-z0-9_]*$`; unique inside the manifest |
| `risk` | string | one of `read`, `external`, `low`, `medium`, `high` |
| `idempotent` | boolean | optional |
| `input` / `output` | object | a field map: each value is one of `string`, `number`, `integer`, `boolean`, `object`, `array` |
| `undo` | object | optional; `{action, argument?, result_field?, verify?: {expect: absent\|present}}`; `action` must name an action declared here |
| `compensate` | string | optional; must name an action declared here |

`risk` deliberately accepts both vocabularies. The built-in registry already
emits `read` and `external` and the runtime gate keys its decisions on them;
mapping those onto `low`/`medium`/`high` would change gate behaviour, which this
slice does not do. A manifest may use either set, and `high` additionally
requires `idempotent: true` or a `compensate` action.

## Refusal rules

The validator refuses a manifest it does not fully understand; accepting an
unknown key would mean accepting an unenforced declaration.

- **Unknown keys are refused, except in the two field maps.**
  `additionalProperties` is `false` at the manifest root, in every action and in
  `rate_limits`, so an extra top-level key, an extra action key and an extra
  `rate_limits` key are all refused, each with the JSON path:
  `actions[1]: unexpected property 'x'`. `input` and `output` are the exceptions:
  their keys are the connector's own field names, so any name is accepted there
  and only the value must name one of the six field types
  (`actions[1].input['note']: expected one of string|number|integer|boolean|object|array`).
- **A pattern matches the whole string.** The validator runs each anchored
  pattern with `re.fullmatch`, so a trailing newline (`"1.0.0\n"`) is refused
  rather than slipping past `$` the way `re.search` would let it.
- **Types and patterns name the path.**
  `actions: expected array`, `actions[1].risk: expected one of read|external|low|medium|high`,
  `version: expected string matching ^\d+\.\d+\.\d+$`,
  `id: expected string matching ^[a-z0-9]+(\.[a-z0-9-]+)*$`.
- **Missing required fields are reported once**, naming every field that is
  missing, not one per run.
- **Semantic rules** the schema cannot express, all naming the action:
  duplicate action names (`actions[2].name`), an `undo`/`compensate` naming an
  action that does not exist, more than 64 actions, and `risk: high` without
  `idempotent: true` or a `compensate`.
- **File rules, checked before parsing.** At most 256 KiB; a UTF-8 byte-order
  mark is refused rather than silently stripped; non-UTF-8 bytes are refused; a
  JSON syntax error reports line and column; a root that is not an object is
  refused naming the type it got (`expected object at the root (got array)`).
- **Schema directives are closed too.** If the shipped schema document ever uses
  a keyword this validator does not implement, loading the schema raises
  `schema uses unsupported keyword '<keyword>'`. A directive is never ignored.

## Rate limits and the governor

A manifest's `rate_limits` is the connector's declaration; the governor
(`daythread/connector_governor.py`) is what spends it. `requests_per_minute`
is the per-action budget for a UTC minute and `burst` is the extra
slots an **interactive** call may use; a **background** call never touches the
burst lane, so a sync cannot starve a call the user just made. `per` is
recorded by the manifest but not used for keying yet — quotas are per
`(connector, action)`.

- **Windows are keys, not clocks.** A slot is counted under `m:<UTC minute>`
  (`m:2026-12-07T04:41`) and `d:<UTC day>` (`d:2026-12-07`). A clock that jumps
  backwards or forwards lands in a different key, so no arithmetic on elapsed
  time is involved and a jump can never refill or underflow a bucket.
- **State survives a restart.** Counters live in `connector_usage`, the
  effective quota in `connector_limits` (migration 37), so a restart inside a
  window does not refill it.
- **A connector cannot raise its own quota.** Re-seeding from a manifest that
  asks for a higher `rpm`, `daily` or `burst` keeps the stored row and logs a
  warning; a stricter manifest is applied. Raising is an operator action
  (`set_limits(..., actor=...)`, audited as `connector.quota_configured`).
- **Provider backoff is persisted.** `Retry-After` is parsed defensively —
  a digit string longer than nine characters is capped at one day instead of
  being converted, and negative, fractional or non-numeric values are ignored —
  and the deadline is stored so it also survives a restart.
- **Denials fail closed and are audited once.** An exhausted window raises
  `EgressDenied` (`code: egress_denied`, `reason` = `minute_quota`,
  `daily_quota`, `retry_after` or `governor_unavailable`) and writes one
  `connector.quota_exceeded` audit row per window, not one per refused call. If
  the governor's own tables are unreadable, external calls are refused instead
  of allowed.
- **One decision per window is atomic.** The read, the day charge and the
  minute charge run inside one `BEGIN IMMEDIATE` transaction, and each upsert
  carries `WHERE count + excluded.count <= cap`, so two processes cannot both
  spend the last slot: the second either waits for the write lock and sees the
  new count, or fails closed. A denial rolls both charges back, so a refused
  call never spends half a slot.
- **`burst` is extra on top of `rpm`, and the provider can see it.** An
  interactive call may use `rpm + burst` slots in a minute, so provider-visible
  request rate can exceed the manifest's `requests_per_minute` by up to
  `burst`; that is intended for calls the user just made and never applies to a
  background sync. Keep `burst` well below `rpm` for a provider that enforces
  the limit server-side.
- **Retention.** `connector_usage` gains two rows per (connector, action) per
  minute, so the maintenance tick trims it to the last two UTC days through
  `connector_governor.trim` (`dt maintenance prune` reports the count under
  `connector_usage`). Why two days and not one: a request just after midnight
  still reads the UTC day bucket it is about to spend against.
- **Corrupt counters are reset and audited.** A non-integer row is deleted with
  a warning and a `connector.quota_reset` audit row naming the connector,
  action and window, so a provider that sees a burst after the reset can be
  explained from the audit trail.
- **Counters:** `connector.rate_limited`, `connector.quota_used`,
  `connector.governor_wait_ms`, `connector.burst_rejections`.

### Where the governor is enforced

A quota that only the governor's own API enforces is not a quota. The two
dispatch points in `daythread/connectors.py` bind a lease and every provider
request spends from it:

- `call_action` binds an **interactive** lease around the token lookup and the
  handler; `sync` binds a **background** lease around the provider pass. The
  lease travels in a `ContextVar`, so code that is not dispatched through one of
  those two entry points (a unit test, an OAuth token refresh) makes its request
  ungoverned instead of silently spending a connector's budget.
- `_http_json` spends **one slot per provider request**, retries included: a
  request that reaches the provider is what a provider rate limit counts, so a
  paginated sync spends per page and a 1 rpm budget refuses the second page
  rather than letting one "call" make fifty requests.
- A sync pass spends against the `sync` pseudo-action, not against a declared
  action: a background drain and an action the user just ran never share a
  bucket. `dt connector limits <id>` lists the `sync` row after the first
  governed sync seeds it.
- A 429 that carries `Retry-After` stores the deadline and **stops the retry
  loop**: the next attempt is refused as `retry_after` instead of hammering the
  provider, and the deadline survives the process.
- A refused sync is not a provider failure. `EgressDenied` is re-raised before
  `_record_sync_failure`, so a quota refusal leaves the connector's error banner
  and the `connector.sync_failed` audit to real outages.
- An unreadable governor table makes `_http_json` raise `EgressDenied` with
  `reason: governor_unavailable` before the request is built, so the call fails
  closed rather than bypassing the budget.

```
dt connector limits mock.gmail
dt connector governor mock.gmail list_messages --explain --json
dt connector governor mock.gmail list_messages --lane interactive --json   # spends a slot
```

Defaults when a manifest declares nothing: `rpm=60`, `daily=10000`, `burst=10`,
overridable with `connectors.default_rpm`, `connectors.default_daily` and
`connectors.default_burst` settings. Corrupt counter rows are reset to zero with
a warning rather than trusted.

## Tests

`tests/test_connector_schema.py` covers the valid document and its digest, every
refusal rule above with its message, every registry manifest validating through
the same schema (so the schema and the generated manifests cannot drift), the
command's exit codes and both output modes, the absence of a database file and of
a socket on the validate path, and the schema loading from an installed
layout (a zip on `sys.path`, which is how a wheel behaves).

`tests/test_connectors.py::GovernorTest` covers the governor: exact pass/deny
counts at `rpm=10`, window reset, restart without refill, the interactive burst
lane, clock jumps, corrupt state (reset plus its audit row), a dropped usage
table (fails closed), one audit row per denied window, a stale read that cannot
over-admit, a denial that leaves no half-spent slot, the two-day trim (direct and
through `dt maintenance prune`), the HTTP-date `Retry-After` form, input
validation, the seed-raises refusal, and both CLI commands.

Out of scope for this slice: the adapter protocol, conformance and cassette
harnesses, the example third-party connector's code, `connector_versions`, and
any change to `connectors.py` behaviour. Those stay in `#83`.

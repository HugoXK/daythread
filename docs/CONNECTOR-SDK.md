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

## Adapter protocol

`daythread/connector_adapter.py` is the host-facing protocol a first-party or
third-party connector implements. It is synchronous and in-process (standard
library only, no async runtime). An adapter owns the provider request shape and
the mapping of provider answers; the host owns transport, egress policy, quota,
credentials and audit. Adapter code never opens a socket, never imports
`urllib` and never reads a token by itself.

The base class `ConnectorAdapter` exposes five entry points:

| Entry point | Contract |
|---|---|
| `manifest()` | Returns the connector's schema-v1 manifest dictionary. Its canonical digest must equal `connector_schema.validate(connectors.manifest(id))` and the adapter must not rewrite the manifest shape. |
| `sync(ctx, cursor)` | Runs one full sync pass and returns a `SyncResult` (a `list` of connector items carrying `complete`, `capped`, `pages`, `cap_reason`, `cap_limit`, `cursor` and `next_cursor`). `cursor` is the opaque `dict` the host persisted from the previous pass; the result's `cursor` is the final cursor the host saves next. Provider pagination is internal to the adapter: a provider continuation cursor is followed until the provider reports the end, and `next_cursor` is `None` once no page remains. A malformed provider cursor is a mapped `provider_error`, never a silent truncation. |
| `action(ctx, name, args)` | Runs one action declared by the manifest. An undeclared action (or an action with no handler) raises `validation_error` before any provider call; invalid arguments are refused with `validation_error`. |
| `verify_webhook(ctx, headers, body)` | Verifies a signed delivery with the injected clock and `ctx.webhook_secret`. A valid delivery returns the documented event `{connector, event, delivery_id, verified: true, payload}`; a tampered body or signature, or a malformed non-ASCII signature/timestamp header, raises `InvalidWebhookSignature` (catalogue code `invalid_signature`) and emits no event. |
| `health(ctx)` | Returns a structured status instead of raising: `{ok, connector, status, checked_at, error?}` where a provider failure is `{ok: false, status: "unhealthy", error: {code, retryable, message}}` (no traceback, no secret). |

`action_names()` is the adapter's honest list of implemented actions; the
conformance harness compares it two-way against `manifest().actions` so drift in
either direction fails closed.

The host injects `ConnectorContext`:

- `connector_id` — the registry id of the connector;
- `http` — the host-owned HTTP client callable. It has the same keyword
  arguments as `connectors._http_json` (`method`, `body`, `extra_headers`,
  `want_headers`) and closes over the credential, retries, quota accounting and
  provider-error mapping, so the adapter never handles a raw token or opener;
- `clock` — callable returning the current time (injectable like
  `ConnectorGovernor(conn, clock=...)`), so adapter work is deterministic in
  tests and in the harness;
- `conn`, `home`, `webhook_secret` — optional host storage (in-memory in the
  harness), home path and webhook secret for the entry points that need them.
- `max_items` — the host's `connector.max_items` window for this pass (default
  `100`). A calendar adapter bounds its own pages with it, because the host
  commits a calendar delta through `_apply_calendar_delta` instead of slicing
  the listing.

Adapters are trusted in-process code for this slice: `ctx.http` attaches the
connector's Bearer token to the URL the adapter supplies, and `ctx.conn`/`home`
expose host storage. Thirteen first-party adapters are registered today:
`github.notifications`, `google.gmail`, `google.calendar`, `microsoft.mail`,
`microsoft.calendar`,
the two deterministic mocks `mock.gcal` and `mock.gmail`, and the six local
adapters `local.ics`, `local.maildir`,
`local.files`, `local.rss`, `local.weather` and `local.git`. The GitHub adapter
calls hardcoded `api.github.com` URLs plus the
`_github_next_url` host check; the local adapters read only the absolute path
configured in `connector.<id>.path` and never call `ctx.http`. The calendar
adapters dereference only their own hardcoded endpoints: `google.calendar` the
single Calendar primary-events endpoint and its per-event path,
`microsoft.calendar` its four Graph endpoints (the calendarView delta,
`/me/calendar`, `/me/events` and `/me/events/{id}`), so a stored page or a
provider continuation off them is refused before the connector bearer token
travels anywhere. The mocks are a
pure function of the injected clock with a mirror-backed read action. Before
slice C loads third-party adapter code the seam needs a per-connector host
allowlist (or credentials stripped on foreign hosts); that is recorded as a
slice C follow-up on `#83`.

The built-in `github.notifications` is routed through the protocol end to end:
its manifest, sync items, action result (`list_notifications`) and pass flags
are byte-identical to the pre-protocol behaviour, and `connectors.sync` /
`connectors.call_action` dispatch through the registered adapter (so swapping in
a stub adapter is enough to observe the call). The local adapters follow the same
dispatch for `local.ics` (`list_events`), `local.maildir` (`list_messages`),
`local.files` (`list_documents`), `local.rss` (`list_entries`), `local.weather`
(`list_forecast`) and `local.git` (`list_commits`): their items,
`complete`/`capped`/`cap_reason`/`cap_limit` flags, path-preserving cursor,
action results and stored message taint are byte-identical to the pre-protocol
implementation. A local adapter refuses a configured path containing `..` before
any reader runs, and the existing connect/sync symlink and special-file checks
still run before a read. `mock.gcal` (`list_events`, `write_note`) and
`mock.gmail` (`list_messages`) follow the same dispatch with registry items and
an unchanged cursor; read actions answer from the mirror. `google.gmail`
(`list_messages`, `create_draft`, `send`) follows the same dispatch: the list
walk, the per-message metadata read, the item mapping and the caller's clock are
the ones the connector shipped, and its result declares the page cap and the
ten-message detail budget. The host propagates that declaration into
`cap_hit`/`cap_reason`/`cap_limit`, and `cap_notice` names the page cap or the
message detail budget. Its
`next_cursor` is reported for the protocol and the harness; the host neither
persists nor returns it, so a page-capped pass restarts at page one like
`github.notifications`. `microsoft.mail` (`list_messages`, `create_draft`,
`send`) follows the same dispatch on the Graph delta walk: the item mapping, the
stored `mail_delta` link and the caller's clock are the ones the connector
shipped, an expired delta link (410 Gone) resyncs from the initial URL once, and
its result declares the page cap instead of reporting a truncated mailbox as
complete. `microsoft.calendar` (`list_events`, `create_event`, `move_event`)
follows the same dispatch on the Graph calendarView delta walk: the `Prefer` UTC
header with `odata.maxpagesize`, the initial date window, the change mapping and
the stored `calendar_delta` / `calendar_page` keys are the ones the connector
shipped, an expired delta link (410 Gone) resyncs from the initial URL once, and
the host commits the pass through `_apply_calendar_delta` so a move updates and
a cancellation removes with the matching watermark. `google.calendar`
(`list_events`, `create_event`, `move_event`, `delete_event`) follows the same
dispatch on the Calendar events walk: the `singleEvents` / `showDeleted` window,
the caller's clock for the initial `timeMin`, the `sync_token` / `calendar_page`
keys and the change mapping (a `cancelled` event is a removal) are the ones the
connector shipped, an expired sync or page token (410 Gone) resyncs from the
initial URL once, and the host commits the pass through `_apply_calendar_delta`
with the matching watermark. A page token is rebuilt on the URL that produced
it, so the initial parameters stay on every page. Only the primary-events
endpoint is ever dereferenced: a stored page, a stored sync token or a provider
continuation that is not usable text on that endpoint is a mapped
`provider_error` before the request that would have used it (a stored page or a
stored sync token is refused before the first request), never a silently
truncated calendar.
`list_events` answers from the stored mirror on the adapter and on the retained
legacy seam, so the manifest's read action has a handler on both. The remaining
4 of 17 built-ins (`feishu.calendar`, `feishu.tasks`, `lark.calendar`,
`lark.tasks`) keep their current dispatch until later slices. Adapter lookup
happens at dispatch time and an adapter that cannot be loaded is refused before
any provider request.

### Shared seam helpers

Four provider-agnostic helpers live in `daythread/connector_adapter.py` so a
network adapter does not copy them per provider:

| Helper | Contract |
|---|---|
| `_verify_signed_delivery(connector_id, ctx, headers, body)` | Verifies the documented signed envelope and returns `{connector, event, delivery_id, verified, payload}`; only `connector` differs per provider, and a delivery that does not verify emits no event. |
| `_probe_health(connector_id, ctx, url, extra_headers=None)` | Probes one provider URL and returns the structured health status above; it never raises on a provider failure. |
| `_json_object(payload, what)` | Returns the payload when the provider answered with a JSON object and maps anything else to `provider_error`. |
| `_continuation(payload, field, connector_id)` | Returns the provider continuation token, `None` when the feed ended, and `provider_error` when the provider sent a field that is not a usable string token. |

`connectors._quote_param(value, safe="/")` gives an adapter the host's exact
`urllib.parse.quote` encoding, so an adapter builds byte-identical URLs without
importing `urllib` itself. `connectors._graph_url(value)` is the Microsoft Graph
counterpart of `_github_next_url`: `ctx.http` attaches the connector bearer token
to whatever URL it is given, so an `@odata.nextLink`, an `@odata.deltaLink` or a
stored delta link is followed only when it is an `https://graph.microsoft.com/…`
URL, and a foreign host, `http://`, userinfo, a port or a value that is not a URL
at all is a mapped `provider_error` before any request is made.
`github.notifications` delegates its webhook
verification and its health probe to these helpers with unchanged behaviour.

### Declared caps and the host result

`connectors.sync` reports a bound an adapter declares on its `SyncResult`
(`capped`, `cap_reason`, `cap_limit`) for every connector, not only for a
reconciling one: a page cap or a detail budget that hid rows must not leave the
mirror looking complete. The engine slice (`connector.max_items`) is a cap only
for a reconciling connector, whose deletions depend on it, and a pass that is
merely incomplete without declaring a bound (a malformed page, an unreadable
walk) stays uncapped. `cap_notice` words the bound provider-neutrally: a `pages`
cap names the page count and a `messages` cap names the detail budget, and
neither is described as a cut a later sync resumes.

## Conformance harness and `dt connector test`

`daythread/connector_conformance.py` is the offline harness behind
`dt connector test <id> [--json]`. It validates the registered manifest through
`connector_schema.validate`, compares its digest to the registry manifest, and
runs the adapter against an internal HTTP stub, a fixed clock and an in-memory
SQLite database initialised with the real schema. Local adapters never call the
HTTP stub; their sync case uses a temporary fixture and the same injected clock.
It opens no socket, creates no home and writes nothing under the user's home;
`--json` prints one machine-readable report (`{ok, id, schema, digest,
cases:[{name, ok, reason?, ...}]}`).

```bash
dt connector test github.notifications
dt connector test github.notifications --json
dt --json connector test github.notifications
```

Exit `0` only when every case passes; otherwise exit `1` and name each failed
case with its reason (a case that cannot run is a failure, never skipped). The
current cases are:

- `manifest` — schema validation, canonical digest and byte-equality of the
  adapter manifest with the registry manifest;
- `actions` — every manifest action is handled and the adapter declares no
  action the manifest omits (the failing action is named);
- `action_unknown` — an undeclared action is refused with `validation_error`
  and the HTTP stub records zero calls;
- `input_validation` — non-object arguments are refused with
  `validation_error`;
- `sync_local` — local adapters only: a minimal file, Maildir, notes, RSS,
  weather or one-commit Git fixture is written in a temporary directory, the
  adapter runs one pass with the injected clock and no HTTP call, and the result
  must carry items, the saved path cursor and (for Maildir) its unread ids; a
  missing `git` binary is a named failure here, never a pass or skip;
- `sync_offline` — mock adapters only: one deterministic pass with no HTTP call,
  items returned and the cursor handed back unchanged;
- `sync_pagination` — a two-page stub is walked, the second request carries the
  provider `next_cursor` value, all items are returned, `pages` is 2 and the
  final cursor is reported (`next_cursor` is `null`);
- `cursor_malformed` — a provider Link cursor that cannot be parsed surfaces as
  a mapped `provider_error` instead of truncating the feed;
- `provider_error` — a 5xx stub surfaces `provider_error`, `retryable: true`,
  and neither the stub credential nor a traceback in the error detail;
- `quota` — with the connector quota seeded to `rpm=1`, the second governed
  sync is refused with `egress_denied` before the HTTP stub is called (exactly
  one stub call recorded);
- `health` — a failing stub (or, for a local adapter without a usable
  configured path) returns the structured unhealthy status above and does not
  raise;
- `webhook_valid` and `webhook_tampered` — a valid stub signature returns the
  documented event; a tampered body and a tampered signature are both refused
  with `invalid_signature` and emit no event;
- `webhook_non_ascii_signature` and `webhook_non_ascii_timestamp` — attacker
  controlled non-ASCII signature/timestamp headers (for example `sha256=é` or
  non-ASCII decimal digits) are refused with the mapped `invalid_signature`,
  never a raw `TypeError`/`UnicodeEncodeError`.

`dt connector test` stays before the home/database/network boundary, like
`dt connector validate`: it requires no connected connector row and no home.
The local adapters omit the transport-only `sync_pagination`,
`cursor_malformed`, `provider_error`, `quota` and `webhook_*` cases and run the
`sync_local` case in their place; the mock adapters omit the same cases, run
`sync_offline` and report a healthy `health` status. A network adapter is
conformed against a registered provider fixture (`register_fixture` /
`get_fixture`): the stubs for the two-page walk, the single-pass quota probe,
the failing provider and the malformed continuation. Until the cassette harness
(slice C) lands, an id with no adapter or no registered fixture fails closed
with `adapter_load` — a transport case that cannot run is never a pass.

## Bundle signing, publisher trust and the verify gate

A connector **bundle** is a directory holding `connector.json` (a schema-v1
manifest) plus optional adapter source files. Slice 1 of #84 signs, verifies
and inspects bundles; it never imports, installs or executes them. The signer
needs the optional `crypto` extra (`pip install 'daythread[crypto]'`); with the
extra absent every signing or verification path fails closed with
`crypto_unavailable` (exit `5`), and `pyproject.toml` `dependencies` stays
empty.

### Signed payload and signature format

The payload is canonical UTF-8 text:

```
manifest <connector_schema.digest(manifest)>
<sha256 hex>  <relative POSIX path>
<sha256 hex>  <relative POSIX path>
...
```

The first line binds the manifest's canonical digest (so key order and
whitespace in `connector.json` do not change the signature). Every other
regular file in the bundle contributes one line, sorted by POSIX relative path,
with two spaces between the file's sha256 and its path. `connector.json` and
the signature file itself (`connector.sig` by default, or the `--out`/`--sig`
target when it is inside the bundle) are not hashed as files. Changing one
manifest field or one adapter byte changes the payload; replaying a signature
on another bundle fails because the payload binds the manifest digest and every
file hash. Symlinks, non-regular files, unreadable directories, control
characters (bytes below `0x20` and `0x7f`) in relative paths and unsafe paths
are refused with `validation_error`: a newline in a file name can never forge
another file's payload line, and a `chmod 000` subdirectory cannot silently
hide files from the payload. Each file is opened with `O_NOFOLLOW` and checked
through `fstat` against the entry that was listed, so the bytes hashed are the
bytes of the checked regular file; the seed loader and signature reader use the
same `O_NOFOLLOW` + `fstat` pattern.

The signature is a JSON document written atomically to `<bundle-dir>/connector.sig`
(or `--out`):

```json
{
  "format": "daythread.connector.signature.v1",
  "publisher": "<sha256 hex of the raw 32-byte Ed25519 public key>",
  "public_key": "<64 hex characters (32 bytes)>",
  "signature": "<128 hex characters (64 bytes)>"
}
```

Keys and signatures are strict-length hex: a truncated, prefixed or malformed key
is refused with `validation_error`, never prefix-matched. Private keys are raw
32-byte Ed25519 seeds read from a hex file whose mode is `0600` or stricter
(wider modes are refused with `policy_denied`); the seed is never stored in the
database, never printed and never written to an audit row. Ed25519 signing and
verification follow RFC 8032 and live in `daythread/crypto.py`
(`sign_ed25519`, `verify_ed25519`).

### Publisher trust states

Migration v51 adds `connector_publishers(fingerprint PRIMARY KEY, name, trust,
first_seen, revoked_at)` and `connector_signatures(connector_id, version,
manifest_hash, adapter_hash, signature, publisher, created_at)`. A publisher
fingerprint is the lowercase hex sha256 of the raw 32-byte Ed25519 public key.

- `pending`: seen through trust-on-first-use handling, not yet trusted.
- `trusted`: explicitly added with `dt connector trust add` or promoted by a
  successful `dt connector verify --trust-on-first-use`. Verify succeeds for a
  trusted publisher.
- `revoked`: one-way terminal state. `dt connector trust revoke <fingerprint>`
  sets `revoked_at` once and never clears it; `trust add` refuses to resurrect
  a revoked fingerprint (`policy_denied`), and `verify` re-checks the revocation
  row on every run (`policy_denied`, naming the fingerprint), even with
  `--trust-on-first-use`.

Audit rows: `connector.publisher_trusted` on `trust add` and on TOFU
promotion (detail records `via: trust_on_first_use`), `connector.publisher_revoked`
on revocation, and `connector.unsigned_allowed` with the stored reason when an
unsigned bundle is explicitly allowed.

### CLI and fail-closed rules

```bash
dt connector sign <bundle-dir> --key <seed-file> [--out <sig-file>]
dt connector verify <bundle-dir> [--sig <file>] [--trust-on-first-use] [--allow-unsigned --reason <text>] [--json]
dt connector inspect <bundle-dir> [--sig <file>] [--json]
dt connector trust add <name> --key <hex>
dt connector trust list [--json]
dt connector trust revoke <fingerprint>
```

- `sign` is offline: it reads the bundle and seed file, writes one signature
  file, and opens no home, database or socket.
- `verify` exits `0` only when (a) the signature verifies and its publisher is
  `trusted`, (b) `--trust-on-first-use` promotes unknown → `trusted` (or
  `pending` → `trusted`), or (c) the bundle is unsigned and `--allow-unsigned`
  carries a non-empty reason of at most 200 characters. It records the verified
  signature in `connector_signatures`.
- Every other path fails closed: invalid, malformed or missing signature, or
  unsigned without the flag → `invalid_signature` (exit `5`); unknown publisher
  without TOFU, revoked publisher, or pending publisher without TOFU →
  `policy_denied` (exit `5`); an empty or over-long `--allow-unsigned`
  `--reason` → `validation_error` (exit `2`). `inspect` reports state instead of
  gating: `signature.state` is `valid`, `unsigned` or `invalid`.
- `inspect` reports the manifest id, name, version and digest, actions, scopes,
  risk classes, data classes and publisher name/fingerprint/trust; it never
  prints public or private key bytes.
- `verify`, `inspect` and `trust` open no socket. `sign`, `inspect` and
  `trust list` create no home; a `verify` with no existing trust store and no
  flag that writes one runs against an in-memory schema, so its refusal leaves
  no home behind. Writing the trust store (`trust add`/`revoke`, TOFU or an
  audit row) is the only path that creates the home. If an existing trust store
  cannot be opened or read (for example a corrupt or unreadable database),
  `inspect` and `trust list` fail with `validation_error` instead of reporting
  an empty registry; an older database without the v51 tables is read as an
  empty registry without creating or migrating anything.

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

`tests/test_connector_adapter.py` covers the protocol and the harness: the CLI
in both output modes and both `--json` positions, unknown ids, no socket and no
home writes, every harness case's details, the manifest/action mutation
failures, manifest digest drift, sync/action parity through the adapter, host
dispatch through a swapped stub adapter, cursor persistence, quota refusal
before the stub, webhook clock/refusal, and unchanged `dt connector validate`
output. `tests/test_local_connector_adapters.py` covers the six local adapters:
manifest and action parity, mutation failures through the CLI, swap-observable
dispatch, offline items/cursor/actions/taint, legacy parity for RSS/weather/Git,
the files caps, symlink and `..` refusal before a read, and `dt connector test`
without a socket or a home write.
`tests/test_mock_connector_adapters.py` covers the two mock adapters: parity,
offline conformance, host dispatch, mirror actions, `write_note`, fail-closed
fixture loading and the multi-request quota fixture.
`tests/test_google_calendar_adapter.py` covers `google.calendar`: registration,
manifest/digest and declared-action parity, the missing `list_events` host
handler, request/item/state parity with the legacy pass (including a non-UTC
caller clock and a rebuilt page token), the `connector.max_items` window and the
page constant, the endpoint guard on a stored page, malformed provider answers
and the one-shot 410 resync, per-request quota, host dispatch through a swapped
stub adapter, the retained legacy fallback and `dt connector test
google.calendar` without a socket or a home write.

Out of scope for slice B: the cassette recording/replay harness, the example
third-party connector's code, install-from-path and `connector_versions`, and
the migration of the remaining built-ins. The six local built-ins
(`local.ics`, `local.maildir`, `local.files`, `local.rss`, `local.weather`,
`local.git`) moved in `#87` slices 1 and 2 and the two mocks in `#83` slice D,
and `google.gmail`, `microsoft.mail`, `microsoft.calendar` and
`google.calendar` moved in `#83` slice D; the remaining 4 of 17 registry
built-ins — `feishu.calendar`, `feishu.tasks`, `lark.calendar` and
`lark.tasks` — keep their current dispatch in `#83`.

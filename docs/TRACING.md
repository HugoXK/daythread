# Local tracing and opt-in OTLP export

Daythread can record local spans for runs, steps, tools, policy evaluations,
approval waits, model calls, connector sync/actions, webhook ingestion and
backup relay sync. Sampling can reduce which child spans are written while always
keeping run roots and error spans. Spans stay in the local `events` ledger until
an explicit, opt-in flush sends a bounded batch over OTLP/HTTP JSON. There is no
background exporter, automatic flush or third-party dependency. Span data uses
the existing `events` ledger, so there is no new table and no schema migration.

## Span model

Every span has these fields:

| Field | Meaning |
|---|---|
| `name` | `run`, `step`, `tool`, `policy.evaluate`, `approval.wait`, `model.chat`, `connector.sync`, `connector.action`, `webhook.ingest`, `sync.push` or `sync.pull`. |
| `trace_id` | 32 lowercase hex characters; the run's existing `runs.trace_id`. It is never regenerated inside a run. |
| `span_id` | 16 lowercase hex characters from `os.urandom`; no clock is used. |
| `parent_span_id` | 16 lowercase hex characters, or `None` for the run root. |
| `start_ns`, `end_ns` | Nanosecond timestamps. |
| `status` | `ok`, `error` or `cancelled`. |
| `error_class` | Short exception class name, never a message body. |
| `attributes` | Allowlisted, redacted key/value data. |

Parent links are carried by a `contextvars` context manager and
`current_span()`. The run span is the root; step spans are children of the run;
tool spans are children of their step; `policy.evaluate` spans are children of
the current step, or of the run when no step is active; `approval.wait` spans
are children of the run. Family spans nest under the current span when one is
active. With no active span, `family_span()` starts a standalone root: it
allocates a fresh 32-hex trace id, sets `parent_span_id` to `None`, and is
always recorded even when `otel.sample_ratio` is below 1. A span created
directly through `span()` with no active trace context is not recorded; when
tracing is enabled it is counted in `otel.spans_dropped`. Nested spans close
in LIFO order.

The original slice 1 families, plus the model, connector, webhook and relay
families, are:

- `run`: opened when the run is proposed and closed when it reaches a terminal
  state. Its `run.id` attribute identifies it.
- `step`: one per stored/executed step.
- `tool`: tool execution inside a step, with `tool.name`.
- `policy.evaluate`: each policy evaluation of a run, with `policy.risk`,
  `policy.decision` and `policy.rule_id`.
- `approval.wait`: the propose-to-approve/reject interval, with
  `approval.state`.
- `model.chat`: one per `ModelGateway.chat` call, with `model.provider` and the
  response's `tokens.in`/`tokens.out`; `run.id`/`step.id` are added when the call
  supplied them. `ask_structured` routes through `chat` and gets the same span;
  `stream` is not wrapped.
- `connector.sync`: one per `connectors.sync` call, with `connector.id`.
- `connector.action`: one per `connectors.call_action` call, with
  `connector.id` and `connector.action`; arguments and results are never
  attributes.
- `webhook.ingest`: one per accepted `webhook.ingest` call, with
  `webhook.source`; the span opens after source validation and the duplicate
  lookup, so an invalid source or a duplicate call writes no span row.
- `sync.push`/`sync.pull`: one per backup relay `sync.push` or `sync.pull`
  call, with `sync.direction` set to `push` or `pull`; relay URLs and tokens
  are never attributes. CLI calls normally run without an active span, so these
  are standalone roots.

## Attributes and redaction

Only these attribute keys can be recorded: `run.id`, `step.id`, `step.kind`,
`step.seq`, `tool.name`, `policy.risk`, `policy.decision`, `policy.rule_id`,
`approval.state`, `approval.required`, `taint`, `status`, `error.class`,
`duration_ms`, `tokens.in`, `tokens.out`, `cost.usd`, `model.provider`,
`connector.id`, `connector.action`, `webhook.source` and `sync.direction`.

Unknown keys are dropped and counted in `otel.attributes_dropped`. Free-text
keys such as `prompt`, `message`, `content`, `body`, `text`, `title`, `note`
and `value` are never allowlisted, so prompts, message bodies and tool
arguments cannot enter a span.

Values pass through `obs.redact` and the DLP helpers. Token/secret/password/
authorization/api_key/cookie-shaped values and DLP hits are redacted or dropped.
A value that cannot be serialized as JSON is dropped while the span is kept.
Values are truncated to `otel.max_attribute_value` (default 256) and each span
is capped at `otel.max_attributes` (default 32) entries. Span rows do not write
audit rows, which avoids recursion.

## Settings and disabled mode

The settings are `otel.enabled` (default `false`), `otel.service_name` (default
`daythread`), `otel.sample_ratio` (default `1.0`, a number from 0 to 1; other
values raise
`ValidationError("otel.sample_ratio must be a number between 0 and 1")`),
`otel.max_attributes` (default 32), `otel.max_attribute_value`
(default 256), `otel.endpoint` (default empty), `otel.allow_hosts` (default
empty), `otel.token` (default empty; `DAYTHREAD_OTEL_TOKEN` wins when set),
`otel.headers` (default empty; a JSON object of header names to string values),
`otel.batch_size` (default 100, 1..1000), `otel.buffer_max` (default 1000,
1..100000) and `otel.timeout` (default 5.0, 0.1..60 seconds). Invalid values
raise `ValidationError` when read. `otel.enabled` controls local span
recording only; export is enabled solely by a non-empty `otel.endpoint`.

`otel.headers` accepts at most 16 headers with names of 1-64 characters from
`[A-Za-z0-9-]`, case-insensitively distinct, and values up to 1024 characters.
The reserved names `authorization`, `content-type`, `content-length`, `host`,
`transfer-encoding` and `connection` are refused because bearer authentication
remains owned by `otel.token` and framing by the HTTP client. A value of the
form `secret:<vault-name>` is resolved from the encrypted vault at send time;
a missing entry or a secret reference without a home is a `ValidationError`,
and a missing crypto extra keeps `CryptoUnavailable`. Header names may appear
in `status`; no header value, resolved secret or bearer token is printed in
`config show`, `status`, compliance evidence, results, errors, logs or audit
rows. Backups omit the `otel.headers` setting, and full backup files are
created mode `0600`. `config show --reveal` is the explicit opt-in that prints stored settings
in clear.

When tracing is disabled, span creation is a single boolean/null check: no ids
are allocated, no context is pushed, no events or metrics are written and no
socket is opened. A run executes exactly as it did before tracing existed. The
executed step payload gains additive `trace_id` and `span_id` correlation keys
only when tracing is enabled. Toggling tracing writes the `otel.enabled` or
`otel.disabled` audit row with actor `user`.

## Sampling

`otel.sample_ratio` is a number in `[0, 1]` (default `1.0`). `0` records only
run roots and error spans; the default `1` records every span, reproducing the
pre-sampling behavior. For a given ratio, the decision depends only on the
trace id: the first eight bytes of
`SHA-256(trace_id)` are read as a 64-bit fraction and compared with the ratio.
All children of a trace therefore share the decision; the calculation does not
consult the clock, a random source, process state, SQLite rows or payload
fields. The setting is read per span, so changing it affects later spans.

Run roots are always recorded, and spans finished with `status="error"` are
always recorded even when sampled out. A sampled-out span still allocates its
ids, keeps the current context, updates its attributes/dropped bookkeeping and
writes the run's `trace_id`/`span_id` correlation keys into executed step
payloads, but it writes no event and changes no existing payload fields; it
adds one to `otel.spans_sampled_out` instead of `otel.spans_recorded`. Because
there is no event row, a sampled-out span is not exported. When tracing is
disabled the ratio is never read, so an invalid value does not affect the
disabled path. `otel status` reports the current ratio and the sampled-out
counter.

## OTLP/HTTP JSON export (slice 2a)

A non-empty `otel.endpoint` enables export. It must be an `http`/`https` URL
with a host; malformed URLs and other schemes raise `ValidationError`. The host
must match `otel.allow_hosts`, a comma-separated list that is trimmed,
lower-cased and stripped of trailing dots. Loopback hosts are not implicit;
name `127.0.0.1` or `localhost` to permit one. URLs embedding
`user:password@` credentials are refused with `EgressDenied`
(`credentials_in_url`); an unlisted host is refused with `EgressDenied` naming
the host and `otel.allow_hosts`. `validate` checks these rules and opens no
socket.

`otel.token`, or `DAYTHREAD_OTEL_TOKEN` when set, becomes
`Authorization: Bearer <token>` only when non-empty. The token never appears in
results, status, errors or logs. `export_headers(conn, home=None)` is the one
helper that validates and resolves `otel.headers`, then adds that bearer
header; it returns a fresh dict. `flush(conn, *, opener=None, home=None)` is
the only export entry point. With no endpoint it returns `enabled=false` and
opens nothing. Safe mode refuses with `refused="safe_mode"`; an external freeze
refuses with `"frozen"`. A refusal opens no socket, leaves the cursor and
counters unchanged and returns `export_ms=0.0`. Configuration failures are
caught, counted and returned as `error`; sockets and HTTP errors are isolated
the same way and are never raised. A header syntax or secret-resolution
failure is treated as a configuration failure: no socket is opened, the
cursor is unchanged, `otel.export_failures` increases, and the same rows are
retried by the next successful flush.

The existing `events` rows (`source='otel'`, `type='span'`) are the queue and
`otel.export_cursor` is the last exported rowid. Each successful flush exports
at most `otel.batch_size` pending rows in rowid order. If more than
`otel.buffer_max` are pending, the oldest excess is skipped before sending,
the cursor advances past it, and `otel.buffer_dropped` increases; skipped rows
stay in the local ledger. `otel.spans_exported` adds the sent span count,
`otel.export_failures` adds one per failed flush, and `otel.export_ms` records
the last send attempt in milliseconds (three decimals). A failed send records
`error` as the exception class and leaves the cursor before that batch, so a
later flush sends the same rows.

The payload follows OTLP/HTTP JSON: one `resourceSpans` entry with
`service.name`, scope `daythread.otel` version `1`, and one span per row with
`traceId`, `spanId`, optional `parentSpanId`, `name`, `kind: 1`,
`startTimeUnixNano`/`endTimeUnixNano` as decimal strings, attributes sorted by
key with `stringValue`, `intValue`, `doubleValue` or `boolValue` (other values
use canonical JSON as `stringValue`), and status code `1` for `ok`, otherwise
code `2` with `error_class`/status as `message`. The request is
`Content-Type: application/json`; the token is not part of the payload.

There is no background export thread, automatic export or CLI export command.
`dt otel test` is only a loopback self-test whose temporary collector stops when
it returns. `dt otel status` reports the export block, configured header names
and the export counters without the token or any header value.

## Testing export with dt otel test

`dt otel test [--json]` calls `otel.self_test(conn, *, home=None, timeout=None)`.
The self-test starts an in-process fake OTLP collector bound to `127.0.0.1` on
an ephemeral port, builds one synthetic `run` span with random 32-hex trace and
16-hex span ids, and POSTs the canonical OTLP JSON through the same payload
and header path to `/v1/traces`. It checks the collector received HTTP 2xx and
one span with matching ids, then stops the daemon thread in `finally`. It never
reads `otel.endpoint`, never uses `otel.enabled`, and writes no event, metric,
cursor, setting or audit row.

The result has exactly `ok`, `endpoint`, `status`, `bytes`, `spans`, `error`
and `refused`. `spans` is 1 only on a matching span; `error` is an exception
class name or `payload_mismatch`; `refused` is `safe_mode` or `frozen` with no
server started. The CLI prints the JSON document with `--json`; otherwise it
prints `otel test OK: <endpoint> (<spans> span, <bytes> bytes)` on success or
`otel test failed: <refused or error or status>` on stderr. Exit code 0 means
`ok` is true; every refusal or configuration, transport or payload failure
exits 1.

## Persistence and verification

Enabled spans are appended with
`ledger.append_event(conn, source="otel", type="span", payload={...})`. The
payload carries `trace_id`, `span_id`, `parent_span_id`, `name`, `start_ns`,
`end_ns`, `status`, `error_class` and `attributes`. The existing event hash
chain covers these rows, so tampering with a span payload is detectable by the
same chain recomputation as any other event. The existing run and checkpoint
verification is unchanged and continues to pass with span events present.

## CLI

```bash
dt otel status [--json]
dt otel enable
dt otel disable
dt otel trace <run_id> [--json]
dt otel test [--json]
```

`status` reports the enabled flag, service name, allowlist, caps, sample ratio,
configured header names (never values) and counters. `test` runs the loopback
self-test described above and exits non-zero when it fails.
`enable` and `disable` update the setting and write the audit row. `trace`
prints the run's span tree ordered by start time, with ids, names, durations,
status and allowlisted attributes; a run without spans exits 0 and prints
`no spans recorded`, while an unknown run id exits non-zero.

## Limits

- Spans stay local until an explicit `flush`; there is no automatic or
  background export.
- Rows skipped by the bounded queue leave export consideration but remain in
  the local ledger.
- Per-export headers and `dt otel test` are present; CLI export and
  background flush are not.
- The runtime's step execution path is instrumented for both sequential and
  parallel workers. A context does not automatically cross into threads that a
  tool starts itself.
- Model, connector, webhook and relay family spans do not create a run; with no
  active span they are standalone roots (see `## Span model`).
- Span ids use `os.urandom` and timestamps use `time.time_ns`; durations are
  non-negative.

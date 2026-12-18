# Local tracing (slice 1)

Daythread can record local spans for runs, steps, tools, policy evaluations and
approval waits. It is a local diagnostic: no span leaves the machine. Slice 1
has no exporter, endpoint, headers, sampling or network socket. Span data is
stored as ordinary rows in the existing `events` ledger, so there is no new
table and no schema migration.

## Span model

Every span has these fields:

| Field | Meaning |
|---|---|
| `name` | `run`, `step`, `tool`, `policy.evaluate` or `approval.wait`. |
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
are children of the run. Nested spans close in LIFO order. A span created with
no active trace context is not recorded; when tracing is enabled it is counted
in `otel.spans_dropped`.

Slice 1 emits only these families:

- `run`: opened when the run is proposed and closed when it reaches a terminal
  state. Its `run.id` attribute identifies it.
- `step`: one per stored/executed step.
- `tool`: tool execution inside a step, with `tool.name`.
- `policy.evaluate`: each policy evaluation of a run, with `policy.risk`,
  `policy.decision` and `policy.rule_id`.
- `approval.wait`: the propose-to-approve/reject interval, with
  `approval.state`.

`model.chat`, `connector.*`, `webhook.ingest` and `sync.*` spans are not part of
this slice.

## Attributes and redaction

Only these attribute keys can be recorded: `run.id`, `step.id`, `step.kind`,
`step.seq`, `tool.name`, `policy.risk`, `policy.decision`, `policy.rule_id`,
`approval.state`, `approval.required`, `taint`, `status`, `error.class`,
`duration_ms`, `tokens.in`, `tokens.out` and `cost.usd`.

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
`daythread`), `otel.max_attributes` (default 32) and `otel.max_attribute_value`
(default 256). Invalid values raise `ValidationError` when read; slice 1 has no
`otel.endpoint`, `otel.sample_ratio` or `otel.headers`.

When tracing is disabled, span creation is a single boolean/null check: no ids
are allocated, no context is pushed, no events or metrics are written and no
socket is opened. A run executes exactly as it did before tracing existed. The
executed step payload gains additive `trace_id` and `span_id` correlation keys
only when tracing is enabled. Toggling tracing writes the `otel.enabled` or
`otel.disabled` audit row with actor `user`.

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
```

`status` reports the enabled flag, service name, allowlist, caps and counters.
`enable` and `disable` update the setting and write the audit row. `trace`
prints the run's span tree ordered by start time, with ids, names, durations,
status and allowlisted attributes; a run without spans exits 0 and prints
`no spans recorded`, while an unknown run id exits non-zero.

## Limits

- Spans are local and are not exported.
- The runtime's step execution path is instrumented for both sequential and
  parallel workers. A context does not automatically cross into threads that a
  tool starts itself.
- Span ids use `os.urandom` and timestamps use `time.time_ns`; durations are
  non-negative.

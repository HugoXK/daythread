"""Local-only tracing core for Daythread.

Slice 1 of #113 records spans inside this process and stores them in the
ordinary event ledger.  There is deliberately no exporter, network client or
third-party dependency here: a span never leaves the machine.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional

from . import dlp, ledger, obs
from .db import canonical, get_setting, json_load, set_setting
from .errors import NotFoundError, ValidationError

# Keys a span may carry.  Free-text payload keys (prompt, message, body, ...)
# are intentionally absent: those belong in the run ledger, not in telemetry.
ATTRIBUTE_ALLOWLIST = frozenset(
    {
        "run.id",
        "step.id",
        "step.kind",
        "step.seq",
        "tool.name",
        "policy.risk",
        "policy.decision",
        "policy.rule_id",
        "approval.state",
        "approval.required",
        "taint",
        "status",
        "error.class",
        "duration_ms",
        "tokens.in",
        "tokens.out",
        "cost.usd",
    }
)
SPAN_NAMES = frozenset({"run", "step", "tool", "policy.evaluate", "approval.wait"})
DEFAULT_SERVICE_NAME = "daythread"
DEFAULT_MAX_ATTRIBUTES = 32
DEFAULT_MAX_ATTRIBUTE_VALUE = 256
SPANS_RECORDED = "otel.spans_recorded"
SPANS_DROPPED = "otel.spans_dropped"
ATTRIBUTES_DROPPED = "otel.attributes_dropped"

_CURRENT_SPAN: contextvars.ContextVar[Optional["Span"]] = contextvars.ContextVar(
    "daythread_otel_current_span", default=None
)
_UNSET = object()
_DROP = object()
_CANCELLED = (asyncio.CancelledError, GeneratorExit, KeyboardInterrupt)


def _enabled(conn: sqlite3.Connection) -> bool:
    raw = get_setting(conn, "otel.enabled")
    if raw is None:
        return False
    value = str(raw).strip().lower()
    if value in ("true", "1", "yes", "on"):
        return True
    if value in ("false", "0", "no", "off"):
        return False
    raise ValidationError(
        "otel.enabled must be true or false, got {!r}".format(raw)
    )


def _service_name(conn: sqlite3.Connection) -> str:
    raw = get_setting(conn, "otel.service_name")
    if raw is None:
        return DEFAULT_SERVICE_NAME
    value = str(raw).strip()
    if not value:
        raise ValidationError("otel.service_name must not be empty")
    return value


def _positive_int(conn: sqlite3.Connection, key: str, default: int) -> int:
    raw = get_setting(conn, key)
    if raw is None:
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValidationError("{} must be a positive integer".format(key))
    if value <= 0:
        raise ValidationError("{} must be a positive integer".format(key))
    return value


def _caps(conn: sqlite3.Connection) -> "tuple[int, int]":
    return (
        _positive_int(conn, "otel.max_attributes", DEFAULT_MAX_ATTRIBUTES),
        _positive_int(
            conn, "otel.max_attribute_value", DEFAULT_MAX_ATTRIBUTE_VALUE
        ),
    )


def _counters(conn: sqlite3.Connection) -> Dict[str, float]:
    snapshot = obs.snapshot(conn)
    return {
        name: snapshot.get(name, 0.0)
        for name in (SPANS_RECORDED, SPANS_DROPPED, ATTRIBUTES_DROPPED)
    }


def status(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Return the current tracing configuration and local counters."""
    max_attributes, max_attribute_value = _caps(conn)
    counters = _counters(conn)
    return {
        "enabled": _enabled(conn),
        "service_name": _service_name(conn),
        "allowlist": sorted(ATTRIBUTE_ALLOWLIST),
        "max_attributes": max_attributes,
        "max_attribute_value": max_attribute_value,
        "counters": counters,
        "otel.spans_recorded": counters[SPANS_RECORDED],
        "otel.spans_dropped": counters[SPANS_DROPPED],
        "otel.attributes_dropped": counters[ATTRIBUTES_DROPPED],
    }


def set_enabled(conn: sqlite3.Connection, enabled: bool) -> None:
    if not isinstance(enabled, bool):
        raise ValidationError("otel.enabled must be a boolean")
    set_setting(conn, "otel.enabled", "true" if enabled else "false")
    obs.audit(
        conn,
        "otel.enabled" if enabled else "otel.disabled",
        actor="user",
        detail={"enabled": enabled},
    )


def enable(conn: sqlite3.Connection) -> None:
    set_enabled(conn, True)


def disable(conn: sqlite3.Connection) -> None:
    set_enabled(conn, False)


def _bump(conn: sqlite3.Connection, name: str, amount: float = 1.0) -> None:
    """Increment a counter without letting telemetry break the caller."""
    try:
        obs.incr(conn, name, amount)
    except Exception:  # noqa: BLE001 - instrumentation must not fail the run
        pass


def _new_span_id() -> str:
    return os.urandom(8).hex()


def _valid_trace_id(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 32:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _valid_span_id(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 16:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _short_class_name(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    cleaned = "".join(ch for ch in text if ch.isalnum() or ch == "_")
    if not cleaned:
        return "Exception"
    if cleaned[0].isdigit():
        cleaned = "_" + cleaned
    return cleaned[:64]


def _redact_value(value: Any) -> Any:
    """Apply key-based redaction and the DLP detectors to a value."""
    value = obs.redact(value)
    if isinstance(value, str):
        return dlp.redact(value)
    if isinstance(value, dict):
        return {
            key: _redact_value(item) for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    return value


def _jsonable(value: Any) -> Any:
    """Return a JSON-serializable value, or ``_DROP`` when it is not."""
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError):
        return _DROP
    return encoded


def _clean_attribute(value: Any, max_length: int) -> Any:
    value = _redact_value(value)
    encoded = _jsonable(value)
    if encoded is _DROP:
        return _DROP

    if isinstance(value, str):
        return value[:max_length]

    # A nested/value secret that survived value-level redaction is still
    # caught when the JSON representation is scanned.  Store the redacted
    # representation as text rather than the original object in that case.
    if dlp.scan(encoded)["count"]:
        value = dlp.redact(encoded)
        return value[:max_length]

    if len(encoded) > max_length:
        return encoded[:max_length]
    return value


class Span:
    """One local span; it records itself when the context closes."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        name: str,
        trace_id: str,
        span_id: str,
        parent_span_id: Optional[str],
        start_ns: int,
        max_attributes: int,
        max_attribute_value: int,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.conn = conn
        self.name = name
        self.trace_id = trace_id
        self.span_id = span_id
        self.parent_span_id = parent_span_id
        self.start_ns = int(start_ns)
        self.end_ns: Optional[int] = None
        self.status = "ok"
        self.error_class: Optional[str] = None
        self.attributes: Dict[str, Any] = {}
        self._max_attributes = int(max_attributes)
        self._max_attribute_value = int(max_attribute_value)
        self._dropped = 0
        self._finished = False
        self._token: Optional[contextvars.Token] = None
        self._add_initial(attributes)

    def _add_initial(self, attributes: Optional[Dict[str, Any]]) -> None:
        if attributes is None:
            return
        if not isinstance(attributes, dict):
            raise ValidationError("span attributes must be an object")
        for key, value in attributes.items():
            self._add_attribute(key, value)

    def _add_attribute(self, key: Any, value: Any) -> None:
        name = str(key)
        if name not in ATTRIBUTE_ALLOWLIST:
            self._dropped += 1
            return
        if name in self.attributes:
            # Re-setting an existing allowlisted key replaces it without
            # consuming another slot.
            self.attributes.pop(name)
        elif len(self.attributes) >= self._max_attributes:
            self._dropped += 1
            return
        cleaned = _clean_attribute(value, self._max_attribute_value)
        if cleaned is _DROP:
            self._dropped += 1
            return
        self.attributes[name] = cleaned

    def set_attribute(self, key: Any, value: Any) -> None:
        if self._finished:
            return
        self._add_attribute(key, value)

    def __enter__(self) -> "Span":
        self._token = _CURRENT_SPAN.set(self)
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        try:
            if exc_type is not None:
                if issubclass(exc_type, _CANCELLED):
                    self.finish(status="cancelled", error_class=exc_type.__name__)
                else:
                    self.finish(status="error", error_class=exc_type.__name__)
            else:
                self.finish()
        finally:
            if self._token is not None:
                _CURRENT_SPAN.reset(self._token)
                self._token = None
        return False

    def finish(
        self,
        status: Optional[str] = None,
        error_class: Optional[str] = None,
    ) -> None:
        if self._finished:
            return
        self._finished = True
        if status is not None:
            self.status = str(status)
        if self.status not in ("ok", "error", "cancelled"):
            self.status = "error"
        self.error_class = _short_class_name(error_class)
        self.end_ns = max(time.time_ns(), self.start_ns)
        duration_ms = round((self.end_ns - self.start_ns) / 1_000_000.0, 3)

        self._add_attribute("status", self.status)
        self._add_attribute("duration_ms", duration_ms)
        if self.error_class:
            self._add_attribute("error.class", self.error_class)

        if self._dropped:
            _bump(self.conn, ATTRIBUTES_DROPPED, self._dropped)

        payload = {
            "name": self.name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "start_ns": self.start_ns,
            "end_ns": self.end_ns,
            "status": self.status,
            "error_class": self.error_class,
            "attributes": self.attributes,
        }
        try:
            ledger.append_event(self.conn, "otel", "span", payload)
        except Exception:  # noqa: BLE001 - telemetry must not mask the run
            _bump(self.conn, SPANS_DROPPED, 1.0)
            return
        _bump(self.conn, SPANS_RECORDED, 1.0)


class _SpanScope:
    def __init__(self, span: Span) -> None:
        self._span = span

    def __enter__(self) -> Span:
        return self._span.__enter__()

    def __exit__(self, exc_type, exc, tb) -> bool:
        return self._span.__exit__(exc_type, exc, tb)


class _NullScope:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


_NULL_SCOPE = _NullScope()


def current_span() -> Optional[Span]:
    return _CURRENT_SPAN.get()


def span(
    conn: sqlite3.Connection,
    name: str,
    *,
    trace_id: Optional[str] = None,
    parent_span_id: Any = _UNSET,
    attributes: Optional[Dict[str, Any]] = None,
    start_ns: Optional[int] = None,
) -> Any:
    """Open a span as a context manager, or a null scope when not traced.

    The enabled check happens before any id, context or ledger work, which is
    what makes the disabled path a no-op for callers.
    """
    if not _enabled(conn):
        return _NULL_SCOPE
    max_attributes, max_attribute_value = _caps(conn)
    span_name = str(name)
    if span_name not in SPAN_NAMES:
        _bump(conn, SPANS_DROPPED, 1.0)
        return _NULL_SCOPE

    current = _CURRENT_SPAN.get()
    if trace_id is None:
        trace_id = current.trace_id if current is not None else None
    if parent_span_id is _UNSET:
        parent_span_id = current.span_id if current is not None else None
    if trace_id is None:
        _bump(conn, SPANS_DROPPED, 1.0)
        return _NULL_SCOPE
    if not _valid_trace_id(trace_id):
        _bump(conn, SPANS_DROPPED, 1.0)
        return _NULL_SCOPE
    if parent_span_id is not None and not _valid_span_id(parent_span_id):
        _bump(conn, SPANS_DROPPED, 1.0)
        return _NULL_SCOPE

    started = time.time_ns() if start_ns is None else int(start_ns)
    created = Span(
        conn,
        span_name,
        trace_id,
        _new_span_id(),
        parent_span_id,
        started,
        max_attributes,
        max_attribute_value,
        attributes,
    )
    return _SpanScope(created)


def _new_run_meta(conn: sqlite3.Connection, trace_id: Any) -> Optional[Dict[str, Any]]:
    if not _enabled(conn):
        return None
    if not _valid_trace_id(trace_id):
        _bump(conn, SPANS_DROPPED, 1.0)
        return None
    return {
        "trace_id": trace_id,
        "span_id": _new_span_id(),
        "start_ns": time.time_ns(),
    }


def begin_run(conn: sqlite3.Connection, trace_id: Any) -> Optional[Dict[str, Any]]:
    """Allocate the run root span ids at propose time.

    The ids are persisted with the proposed plan and the span itself is
    emitted when the run reaches a terminal state.
    """
    return _new_run_meta(conn, trace_id)


def run_meta(conn: sqlite3.Connection, run_id: str) -> Optional[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT payload FROM run_steps "
        "WHERE run_id = ? AND kind IN ('proposed', 'plan') "
        "ORDER BY seq ASC",
        (run_id,),
    ).fetchall()
    for row in rows:
        try:
            payload = json_load(row["payload"])
        except Exception:  # noqa: BLE001 - a damaged row is simply not usable
            continue
        meta = payload.get("otel") if isinstance(payload, dict) else None
        if not isinstance(meta, dict):
            continue
        trace_id = meta.get("trace_id")
        span_id = meta.get("span_id")
        start_ns = meta.get("start_ns")
        if not _valid_trace_id(trace_id) or not _valid_span_id(span_id):
            continue
        try:
            started = int(start_ns)
        except (TypeError, ValueError):
            continue
        return {"trace_id": trace_id, "span_id": span_id, "start_ns": started}
    return None


def trace_for_run(
    conn: sqlite3.Connection, run_id: str
) -> Optional[Dict[str, Any]]:
    if not _enabled(conn):
        return None
    meta = run_meta(conn, run_id)
    if meta is None:
        return None
    return {
        "trace_id": meta["trace_id"],
        "parent_span_id": meta["span_id"],
        "run_id": run_id,
    }


def trace_from_meta(
    meta: Optional[Dict[str, Any]], run_id: str
) -> Optional[Dict[str, Any]]:
    if meta is None:
        return None
    return {
        "trace_id": meta["trace_id"],
        "parent_span_id": meta["span_id"],
        "run_id": run_id,
    }


def step_scope(
    conn: sqlite3.Connection,
    run: Dict[str, Any],
    step: Dict[str, Any],
    single: bool,
) -> Any:
    """Context manager for one executed step, parented to the run root."""
    if not _enabled(conn):
        return _NULL_SCOPE
    meta = run_meta(conn, str(run.get("id") or ""))
    if meta is None:
        return _NULL_SCOPE
    plan = run.get("plan") or {}
    plan_steps = plan.get("steps") if isinstance(plan, dict) else None
    seq = 0
    if isinstance(plan_steps, list):
        for index, candidate in enumerate(plan_steps):
            if isinstance(candidate, dict) and candidate.get("id") == step.get("id"):
                seq = index
                break
    attributes: Dict[str, Any] = {
        "run.id": str(run.get("id") or ""),
        "step.id": str(step.get("id") or ""),
        "step.kind": "executed" if single else "step.succeeded",
        "step.seq": seq,
    }
    taint = run.get("taint")
    if taint in ("trusted", "untrusted"):
        attributes["taint"] = taint
    return span(
        conn,
        "step",
        trace_id=meta["trace_id"],
        parent_span_id=meta["span_id"],
        attributes=attributes,
    )


def step_correlation() -> Dict[str, str]:
    """The ids an executed step payload should carry, if it is traced."""
    current = _CURRENT_SPAN.get()
    if current is None or current.name != "step":
        return {}
    return {"trace_id": current.trace_id, "span_id": current.span_id}


def finish_run(
    conn: sqlite3.Connection,
    run_id: str,
    state: str,
    error: Optional[str] = None,
) -> None:
    if not _enabled(conn):
        return
    meta = run_meta(conn, run_id)
    if meta is None:
        return
    # A run can pass through several terminal-looking transitions (completed
    # then undone, failed then compensated).  Only the first closes the root.
    already = conn.execute(
        "SELECT 1 FROM events WHERE source = 'otel' AND type = 'span' "
        "AND payload LIKE ? LIMIT 1",
        ('%"span_id":"' + meta["span_id"] + '"%',),
    ).fetchone()
    if already is not None:
        return

    status_by_state = {
        "completed": "ok",
        "undone": "ok",
        "compensated": "ok",
        "failed": "error",
        "denied": "error",
        "undo_failed": "error",
        "compensation_failed": "error",
        "timed_out": "error",
        "cancelled": "cancelled",
        "rejected": "cancelled",
    }
    status = status_by_state.get(state, "error")
    error_class = None
    if status == "error":
        error_class = "Run" + "".join(
            part.capitalize() for part in str(state).split("_")
        )
    max_attributes, max_attribute_value = _caps(conn)
    root = Span(
        conn,
        "run",
        meta["trace_id"],
        meta["span_id"],
        None,
        meta["start_ns"],
        max_attributes,
        max_attribute_value,
        {"run.id": run_id},
    )
    root.finish(status=status, error_class=error_class)


def record_approval_wait(
    conn: sqlite3.Connection, run_id: str, state: str
) -> None:
    if not _enabled(conn):
        return
    meta = run_meta(conn, run_id)
    if meta is None:
        return
    with span(
        conn,
        "approval.wait",
        trace_id=meta["trace_id"],
        parent_span_id=meta["span_id"],
        start_ns=meta["start_ns"],
        attributes={"run.id": run_id, "approval.state": state},
    ):
        pass


def canonical_payload(payload: Dict[str, Any]) -> str:
    """Canonical encoding helper for callers that need the stored shape."""
    return canonical(payload)


def trace(conn: sqlite3.Connection, run_id: str) -> Dict[str, Any]:
    """Return the span tree for one run, ordered by start time."""
    row = conn.execute(
        "SELECT id, trace_id FROM runs WHERE id = ?", (run_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("run {} not found".format(run_id))
    trace_id = row["trace_id"]
    spans: List[Dict[str, Any]] = []
    rows = conn.execute(
        "SELECT payload FROM events WHERE source = 'otel' AND type = 'span' "
        "ORDER BY id ASC"
    ).fetchall()
    for event_row in rows:
        try:
            payload = json_load(event_row["payload"])
        except Exception:  # noqa: BLE001 - skip a damaged event
            continue
        if not isinstance(payload, dict) or payload.get("trace_id") != trace_id:
            continue
        spans.append(payload)

    by_id: Dict[str, Dict[str, Any]] = {}
    for payload in spans:
        span_id = payload.get("span_id")
        if not _valid_span_id(span_id):
            continue
        start_ns = payload.get("start_ns")
        end_ns = payload.get("end_ns")
        duration_ms = None
        if isinstance(start_ns, int) and isinstance(end_ns, int):
            duration_ms = round(max(0, end_ns - start_ns) / 1_000_000.0, 3)
        by_id[span_id] = {
            "name": payload.get("name"),
            "span_id": span_id,
            "parent_span_id": payload.get("parent_span_id"),
            "start_ns": start_ns,
            "end_ns": end_ns,
            "duration_ms": duration_ms,
            "status": payload.get("status"),
            "error_class": payload.get("error_class"),
            "attributes": payload.get("attributes") or {},
            "children": [],
        }
    roots: List[Dict[str, Any]] = []
    for node in by_id.values():
        parent = by_id.get(node["parent_span_id"])
        if parent is None:
            roots.append(node)
        else:
            parent["children"].append(node)

    def order(node: Dict[str, Any]) -> None:
        node["children"].sort(
            key=lambda item: (item.get("start_ns") or 0, item["span_id"])
        )
        for child in node["children"]:
            order(child)

    roots.sort(key=lambda item: (item.get("start_ns") or 0, item["span_id"]))
    for root in roots:
        order(root)
    return {
        "run_id": run_id,
        "trace_id": trace_id,
        "count": sum(1 for _ in by_id),
        "spans": roots,
    }

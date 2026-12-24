"""Local tracing core and explicit, bounded OTLP/HTTP JSON span export.

Local spans live in the ordinary event ledger.  Export is opt-in through
``otel.endpoint`` and ``otel.allow_hosts``; it opens a socket only when
``flush`` is called and never runs in a background thread.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import http.server
import json
import math
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import controls, dlp, ledger, net, obs
from .db import canonical, get_setting, json_load, set_setting
from .errors import EgressDenied, NotFoundError, ValidationError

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
        "model.provider",
        "connector.id",
        "connector.action",
        "webhook.source",
        "sync.direction",
    }
)
SPAN_NAMES = frozenset(
    {
        "run",
        "step",
        "tool",
        "policy.evaluate",
        "approval.wait",
        "model.chat",
        "connector.sync",
        "connector.action",
        "webhook.ingest",
        "sync.push",
        "sync.pull",
    }
)
DEFAULT_SERVICE_NAME = "daythread"
DEFAULT_SAMPLE_RATIO = 1.0
DEFAULT_MAX_ATTRIBUTES = 32
DEFAULT_MAX_ATTRIBUTE_VALUE = 256
SPANS_RECORDED = "otel.spans_recorded"
SPANS_DROPPED = "otel.spans_dropped"
SPANS_SAMPLED_OUT = "otel.spans_sampled_out"
ATTRIBUTES_DROPPED = "otel.attributes_dropped"
DEFAULT_BATCH_SIZE = 100
DEFAULT_BUFFER_MAX = 1000
DEFAULT_TIMEOUT = 5.0
TOKEN_ENV = "DAYTHREAD_OTEL_TOKEN"
EXPORT_CURSOR = "otel.export_cursor"
SPANS_EXPORTED = "otel.spans_exported"
EXPORT_FAILURES = "otel.export_failures"
BUFFER_DROPPED = "otel.buffer_dropped"
EXPORT_MS = "otel.export_ms"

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


def _sample_ratio(conn: sqlite3.Connection) -> float:
    raw = get_setting(conn, "otel.sample_ratio")
    if raw is None:
        return DEFAULT_SAMPLE_RATIO
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        raise ValidationError(
            "otel.sample_ratio must be a number between 0 and 1"
        )
    if not math.isfinite(value) or value < 0.0 or value > 1.0:
        raise ValidationError(
            "otel.sample_ratio must be a number between 0 and 1"
        )
    return value


def sampled(trace_id: str, ratio: float) -> bool:
    if ratio >= 1.0:
        return True
    if ratio <= 0.0:
        return False
    digest = hashlib.sha256(trace_id.encode("ascii")).digest()
    return int.from_bytes(digest[:8], "big") / float(2 ** 64) < ratio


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
        for name in (
            SPANS_RECORDED, SPANS_DROPPED, SPANS_SAMPLED_OUT,
            ATTRIBUTES_DROPPED, SPANS_EXPORTED, EXPORT_FAILURES,
            BUFFER_DROPPED, EXPORT_MS,
        )
    }


def status(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Return the current tracing configuration and local counters."""
    max_attributes, max_attribute_value = _caps(conn)
    sample_ratio = _sample_ratio(conn)
    counters = _counters(conn)
    return {
        "enabled": _enabled(conn),
        "service_name": _service_name(conn),
        "allowlist": sorted(ATTRIBUTE_ALLOWLIST),
        "max_attributes": max_attributes,
        "max_attribute_value": max_attribute_value,
        "sample_ratio": sample_ratio,
        "counters": counters,
        "otel.spans_recorded": counters[SPANS_RECORDED],
        "otel.spans_dropped": counters[SPANS_DROPPED],
        "otel.spans_sampled_out": counters[SPANS_SAMPLED_OUT],
        "otel.attributes_dropped": counters[ATTRIBUTES_DROPPED],
        "otel.spans_exported": counters[SPANS_EXPORTED],
        "otel.export_failures": counters[EXPORT_FAILURES],
        "otel.buffer_dropped": counters[BUFFER_DROPPED],
        "otel.export_ms": counters[EXPORT_MS],
        "headers": _headers_summary(conn),
        "export": _export_status(conn),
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


def _endpoint_setting(conn: sqlite3.Connection) -> str:
    return (get_setting(conn, "otel.endpoint", "") or "").strip()


def _public_endpoint(endpoint: str) -> str:
    """Return ``endpoint`` without embedded credentials for display."""
    try:
        parts = urllib.parse.urlsplit(endpoint)
        if parts.username is None and parts.password is None:
            return endpoint
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = "[{}]".format(host)
        netloc = host
        if parts.port is not None:
            netloc = "{}:{}".format(netloc, parts.port)
        return urllib.parse.urlunsplit(
            (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
        )
    except ValueError:
        return ""


def _allowed_hosts(conn: sqlite3.Connection) -> "tuple[str, ...]":
    raw = (get_setting(conn, "otel.allow_hosts", "") or "").strip()
    return tuple(
        item.strip().lower().rstrip(".")
        for item in raw.split(",")
        if item.strip()
    )


def _token(conn: sqlite3.Connection) -> str:
    env = (os.environ.get(TOKEN_ENV) or "").strip()
    if env:
        return env
    return (get_setting(conn, "otel.token", "") or "").strip()


HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
RESERVED_HEADERS = frozenset(
    {
        "authorization",
        "content-type",
        "content-length",
        "host",
        "transfer-encoding",
        "connection",
    }
)


def _header_specs(conn: sqlite3.Connection) -> List[tuple[str, str]]:
    """Parse and validate otel.headers without resolving vault references."""
    raw = get_setting(conn, "otel.headers", "")
    if raw is None or not str(raw).strip():
        return []
    message = "otel.headers is invalid"
    try:
        parsed = json.loads(str(raw))
    except (TypeError, ValueError):
        raise ValidationError(
            "otel.headers must be a JSON object of header names to string values"
        ) from None
    if not isinstance(parsed, dict):
        raise ValidationError(
            "otel.headers must be a JSON object of header names to string values"
        )
    if len(parsed) > 16:
        raise ValidationError("otel.headers has too many entries")
    specs: List[tuple[str, str]] = []
    seen = set()
    for name, value in parsed.items():
        if not isinstance(name, str) or not HEADER_NAME_RE.fullmatch(name):
            raise ValidationError(message)
        if not isinstance(value, str):
            raise ValidationError(
                "otel.headers must be a JSON object of header names to string values"
            )
        if len(value) > 1024:
            raise ValidationError(message)
        lowered = name.lower()
        if lowered in seen:
            raise ValidationError(message)
        if lowered in RESERVED_HEADERS:
            raise ValidationError(
                "otel.headers may not set reserved header {}".format(lowered)
            )
        seen.add(lowered)
        specs.append((name, value))
    return specs


def _headers_summary(conn: sqlite3.Connection) -> Dict[str, Any]:
    raw = get_setting(conn, "otel.headers", "")
    if raw is None or not str(raw).strip():
        return {"configured": False, "names": []}
    try:
        specs = _header_specs(conn)
    except ValidationError:
        return {"configured": True, "names": []}
    return {"configured": True, "names": sorted(name for name, _ in specs)}


def export_headers(
    conn: sqlite3.Connection, home: Optional[Path] = None
) -> Dict[str, str]:
    """Build the extra request headers, resolving vault references at send time."""
    headers: Dict[str, str] = {}
    for name, value in _header_specs(conn):
        if value.startswith("secret:"):
            if home is None:
                raise ValidationError(
                    "otel.headers secret reference requires a home directory"
                )
            vault_name = value[len("secret:") :]
            from .crypto import SecretVault

            try:
                resolved = SecretVault(conn, Path(home)).get(vault_name)
            except KeyError:
                raise ValidationError(
                    "otel.headers secret is missing: {}".format(vault_name)
                ) from None
            if resolved is None:
                raise ValidationError(
                    "otel.headers secret is missing: {}".format(vault_name)
                )
            headers[name] = resolved
        else:
            headers[name] = value
    token = _token(conn)
    if token:
        headers["Authorization"] = "Bearer {}".format(token)
    return headers


def _bounded_int(conn: sqlite3.Connection, key: str, default: int, low: int, high: int) -> int:
    raw = get_setting(conn, key)
    if raw is None:
        return default
    message = "{} must be an integer between {} and {}".format(key, low, high)
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValidationError(message) from None
    if not low <= value <= high:
        raise ValidationError(message)
    return value


def _export_timeout(conn: sqlite3.Connection) -> float:
    raw = get_setting(conn, "otel.timeout")
    if raw is None:
        return DEFAULT_TIMEOUT
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        raise ValidationError("otel.timeout must be 0.1..60 seconds") from None
    if not 0.1 <= value <= 60:
        raise ValidationError("otel.timeout must be 0.1..60 seconds")
    return value


def config(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Return the secret-free export configuration (no URL validation)."""
    endpoint = _endpoint_setting(conn)
    return {
        "enabled": bool(endpoint),
        "endpoint": _public_endpoint(endpoint),
        "allow_hosts": list(_allowed_hosts(conn)),
        "batch_size": _bounded_int(conn, "otel.batch_size", DEFAULT_BATCH_SIZE, 1, 1000),
        "buffer_max": _bounded_int(conn, "otel.buffer_max", DEFAULT_BUFFER_MAX, 1, 100000),
        "timeout": _export_timeout(conn),
        "has_token": bool(_token(conn)),
    }


def _endpoint(conn: sqlite3.Connection) -> str:
    endpoint = _endpoint_setting(conn)
    try:
        target = net.parse_url(endpoint, _policy(conn))
    except EgressDenied as exc:
        if exc.reason in ("invalid_url", "invalid_scheme"):
            raise ValidationError(str(exc)) from None
        if exc.reason == "plaintext_http" and not any(
            net.host_matches(exc.host or "", item) for item in _allowed_hosts(conn)
        ):
            raise EgressDenied(
                "otel endpoint host {!r} is not in otel.allow_hosts".format(exc.host),
                reason="endpoint_not_allowlisted",
                host=exc.host,
            ) from None
        raise
    if not any(net.host_matches(target.host, item) for item in _allowed_hosts(conn)):
        raise EgressDenied(
            "otel endpoint host {!r} is not in otel.allow_hosts".format(target.host),
            reason="endpoint_not_allowlisted",
            host=target.host,
        )
    return endpoint


def _policy(conn: sqlite3.Connection):
    base = net.policy_from(conn)
    return replace(
        base,
        allow_hosts=base.allow_hosts | frozenset(_allowed_hosts(conn)),
    )


def validate(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Validate settings and URL policy without opening a socket."""
    cfg = config(conn)
    _header_specs(conn)
    if cfg["enabled"]:
        _endpoint(conn)
    return cfg


def _refuse_reason(conn: sqlite3.Connection) -> Optional[str]:
    if controls.safe_mode_enabled(conn):
        return "safe_mode"
    if controls.frozen(conn, "external"):
        return "frozen"
    return None


def _cursor(conn: sqlite3.Connection) -> int:
    return int(obs.snapshot(conn).get(EXPORT_CURSOR, 0.0))


def _pending_count(conn: sqlite3.Connection, cursor: float) -> int:
    return int(
        conn.execute(
            "SELECT COUNT(*) FROM events WHERE source = 'otel' "
            "AND type = 'span' AND rowid > ?",
            (cursor,),
        ).fetchone()[0]
    )


def _export_rows(
    conn: sqlite3.Connection, cursor: int, batch_size: int
) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT rowid, payload FROM events WHERE source = 'otel' "
        "AND type = 'span' AND rowid > ? ORDER BY rowid ASC LIMIT ?",
        (cursor, batch_size),
    ).fetchall()
    return [{"rowid": row["rowid"], "payload": row["payload"]} for row in rows]


def _advance_cursor(conn: sqlite3.Connection, cursor: int, skip: int) -> int:
    row = conn.execute(
        "SELECT rowid FROM events WHERE source = 'otel' AND type = 'span' "
        "AND rowid > ? ORDER BY rowid ASC LIMIT 1 OFFSET ?",
        (cursor, max(0, skip - 1)),
    ).fetchone()
    if row is None:
        return cursor
    new_cursor = int(row["rowid"])
    obs.set_metric(conn, EXPORT_CURSOR, float(new_cursor))
    return new_cursor


def _record_failure(conn: sqlite3.Connection, exc: BaseException) -> None:
    try:
        obs.incr(conn, EXPORT_FAILURES, 1.0)
    except Exception:  # noqa: BLE001 - telemetry must not break a flush
        pass
    try:
        obs.get_logger(__name__).warning(
            "otel export failed: %s", exc.__class__.__name__
        )
    except Exception:  # noqa: BLE001 - logging must not break a flush
        pass


def _any_value(value: Any) -> Dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": canonical(value)}


def _otlp_status(span: Dict[str, Any]) -> Dict[str, Any]:
    status = span.get("status")
    if status == "ok":
        return {"code": 1}
    return {
        "code": 2,
        "message": span.get("error_class") or status or "error",
    }


def otlp_payload(
    conn: sqlite3.Connection, spans: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Map stored span payloads to the OTLP/HTTP JSON trace shape."""
    records = []
    for span in spans:
        attributes = span.get("attributes")
        if not isinstance(attributes, dict):
            attributes = {}
        record = {
            "traceId": span.get("trace_id"),
            "spanId": span.get("span_id"),
            "name": span.get("name"),
            "kind": 1,
            "startTimeUnixNano": str(int(span.get("start_ns") or 0)),
            "endTimeUnixNano": str(int(span.get("end_ns") or 0)),
            "attributes": [
                {"key": key, "value": _any_value(value)}
                for key, value in sorted(attributes.items())
            ],
            "status": _otlp_status(span),
        }
        parent = span.get("parent_span_id")
        if parent is not None:
            record["parentSpanId"] = parent
        records.append(record)
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": {"stringValue": _service_name(conn)},
                        }
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "daythread.otel", "version": "1"},
                        "spans": records,
                    }
                ],
            }
        ]
    }


def _send(
    conn: sqlite3.Connection,
    rows: List[Dict[str, Any]],
    cfg: Dict[str, Any],
    opener,
    home: Optional[Path] = None,
) -> None:
    spans = [json_load(row["payload"]) for row in rows]
    body = json.dumps(
        otlp_payload(conn, spans), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    headers = export_headers(conn, home)
    headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        cfg["endpoint"], data=body, headers=headers, method="POST"
    )
    response = (
        opener(request)
        if opener is not None
        else net.open(request, timeout=cfg["timeout"], policy=_policy(conn))
    )
    status = int(getattr(response, "status", 200))
    try:
        if status >= 400:
            raise urllib.error.HTTPError(
                request.full_url, status, "HTTP {}".format(status), None, None
            )
        if hasattr(response, "read"):
            response.read()
    finally:
        if hasattr(response, "close"):
            response.close()


def flush(
    conn: sqlite3.Connection, *, opener=None, home: Optional[Path] = None
) -> Dict[str, Any]:
    """Export the next bounded batch; failures and refusals never raise."""
    result: Dict[str, Any] = {
        "enabled": False,
        "exported": 0,
        "dropped": 0,
        "cursor": _cursor(conn),
        "error": None,
        "refused": None,
        "export_ms": 0.0,
    }
    if not _endpoint_setting(conn):
        return result
    result["enabled"] = True
    try:
        cfg = validate(conn)
    except Exception as exc:  # noqa: BLE001 - config failures are reported
        result["error"] = exc.__class__.__name__
        _record_failure(conn, exc)
        return result
    refused = _refuse_reason(conn)
    if refused is not None:
        result["refused"] = refused
        return result
    cursor = result["cursor"]
    try:
        pending = _pending_count(conn, cursor)
        if pending > cfg["buffer_max"]:
            skip = pending - cfg["buffer_max"]
            cursor = _advance_cursor(conn, cursor, skip)
            result["cursor"] = cursor
            result["dropped"] = skip
            obs.incr(conn, BUFFER_DROPPED, float(skip))
        rows = _export_rows(conn, cursor, cfg["batch_size"])
        if not rows:
            return result
        started = time.perf_counter()
        try:
            _send(conn, rows, cfg, opener, home)
        except Exception as exc:  # noqa: BLE001 - one failed send is isolated
            elapsed = round((time.perf_counter() - started) * 1000.0, 3)
            result["export_ms"] = elapsed
            result["error"] = exc.__class__.__name__
            _record_failure(conn, exc)
            try:
                obs.set_metric(conn, EXPORT_MS, float(elapsed))
            except Exception:  # noqa: BLE001 - telemetry must not break a flush
                pass
            return result
        elapsed = round((time.perf_counter() - started) * 1000.0, 3)
        new_cursor = int(rows[-1]["rowid"])
        obs.set_metric(conn, EXPORT_CURSOR, float(new_cursor))
        obs.incr(conn, SPANS_EXPORTED, float(len(rows)))
        obs.set_metric(conn, EXPORT_MS, float(elapsed))
        result["cursor"] = new_cursor
        result["exported"] = len(rows)
        result["export_ms"] = elapsed
    except Exception as exc:  # noqa: BLE001 - a flush must not break the caller
        result["error"] = exc.__class__.__name__
        _record_failure(conn, exc)
    return result


def _self_test_behavior() -> str:
    """Collector behavior hook used by the loopback self-test tests."""
    return "ok"


class _SelfTestHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - http.server uses the name
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        body = self.rfile.read(length)
        behavior = getattr(self.server, "behavior", "ok")
        if behavior == "mismatch":
            self.server.received.append(b'{"resourceSpans": []}')
        else:
            self.server.received.append(body)
        status = 500 if behavior == "500" else 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def self_test(
    conn: sqlite3.Connection,
    *,
    home: Optional[Path] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """Prove the payload/header transport against a loopback fake collector."""
    result: Dict[str, Any] = {
        "ok": False,
        "endpoint": None,
        "status": None,
        "bytes": 0,
        "spans": 0,
        "error": None,
        "refused": None,
    }
    refused = _refuse_reason(conn)
    if refused is not None:
        result["refused"] = refused
        return result
    server = None
    thread = None
    try:
        if timeout is None:
            timeout = _export_timeout(conn)
        headers = export_headers(conn, home)
        start_ns = time.time_ns()
        end_ns = time.time_ns()
        if end_ns < start_ns:
            end_ns = start_ns
        probe = {
            "trace_id": os.urandom(16).hex(),
            "span_id": os.urandom(8).hex(),
            "parent_span_id": None,
            "name": "run",
            "start_ns": start_ns,
            "end_ns": end_ns,
            "status": "ok",
            "error_class": None,
            "attributes": {"run.id": "otel-test"},
        }
        body = json.dumps(
            otlp_payload(conn, [probe]),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        result["bytes"] = len(body)
        server = http.server.HTTPServer(("127.0.0.1", 0), _SelfTestHandler)
        server.behavior = _self_test_behavior()
        server.received = []
        port = server.server_address[1]
        endpoint = "http://127.0.0.1:{}/v1/traces".format(port)
        result["endpoint"] = endpoint
        worker = threading.Thread(
            target=server.serve_forever, name="otel-self-test", daemon=True
        )
        worker.start()
        thread = worker
        request = urllib.request.Request(
            endpoint,
            data=body,
            headers=dict(headers, **{"Content-Type": "application/json"}),
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(request, timeout=float(timeout))
        except urllib.error.HTTPError as exc:
            result["status"] = int(exc.code)
            result["error"] = exc.__class__.__name__
            if hasattr(exc, "close"):
                exc.close()
            return result
        status = int(getattr(response, "status", 200))
        result["status"] = status
        try:
            if hasattr(response, "read"):
                response.read()
        finally:
            if hasattr(response, "close"):
                response.close()
        if status >= 400:
            result["error"] = "HTTPError"
            return result
        if not server.received:
            result["error"] = "payload_mismatch"
            return result
        try:
            document = json.loads(server.received[-1])
            spans = document["resourceSpans"][0]["scopeSpans"][0]["spans"]
        except (KeyError, IndexError, TypeError, ValueError):
            result["error"] = "payload_mismatch"
            return result
        if (
            isinstance(spans, list)
            and len(spans) == 1
            and isinstance(spans[0], dict)
            and spans[0].get("spanId") == probe["span_id"]
            and spans[0].get("traceId") == probe["trace_id"]
        ):
            result["spans"] = 1
            result["ok"] = True
        else:
            result["error"] = "payload_mismatch"
    except Exception as exc:  # noqa: BLE001 - self-test reports, never raises
        result["error"] = exc.__class__.__name__
    finally:
        if server is not None:
            if thread is not None:
                server.shutdown()
                thread.join(timeout=1.0)
            server.server_close()
    return result


def _fallback_export_config(conn: sqlite3.Connection) -> Dict[str, Any]:
    endpoint = _endpoint_setting(conn)
    return {
        "enabled": bool(endpoint),
        "endpoint": _public_endpoint(endpoint),
        "allow_hosts": list(_allowed_hosts(conn)),
        "batch_size": DEFAULT_BATCH_SIZE,
        "buffer_max": DEFAULT_BUFFER_MAX,
        "timeout": DEFAULT_TIMEOUT,
        "has_token": bool(_token(conn)),
    }


def _export_status(conn: sqlite3.Connection) -> Dict[str, Any]:
    cursor = float(obs.snapshot(conn).get(EXPORT_CURSOR, 0.0))
    try:
        cfg = validate(conn)
        error = None
        refused = _refuse_reason(conn) if cfg["enabled"] else None
    except Exception as exc:  # noqa: BLE001 - status reports, it does not raise
        cfg = _fallback_export_config(conn)
        error = (
            str(exc)
            if isinstance(exc, ValidationError)
            else exc.__class__.__name__
        )
        refused = None
    cfg.update(
        {
            "pending": _pending_count(conn, cursor),
            "export_cursor": cursor,
            "refused": refused,
            "error": error,
        }
    )
    return cfg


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
        sample_ratio: float = 1.0,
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
        self._sample_ratio = float(sample_ratio)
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

        if not (
            self.status == "error"
            or self.parent_span_id is None
            or sampled(self.trace_id, self._sample_ratio)
        ):
            _bump(self.conn, SPANS_SAMPLED_OUT, 1.0)
            return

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
    sample_ratio = _sample_ratio(conn)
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
        sample_ratio=sample_ratio,
    )
    return _SpanScope(created)


def family_span(
    conn: sqlite3.Connection,
    name: str,
    attributes: Optional[Dict[str, Any]] = None,
) -> Any:
    """Open a family span, nesting when a span is current or starting a root.

    A family span with no active parent gets a fresh trace id and no parent, so
    the sampling rule records it as a root.  Telemetry creation failures are
    contained here: they count one dropped span and yield a null scope, never a
    failure of the wrapped call.
    """
    try:
        if not _enabled(conn):
            return _NULL_SCOPE
        if current_span() is not None:
            return span(conn, name, attributes=attributes)
        return span(
            conn,
            name,
            trace_id=os.urandom(16).hex(),
            parent_span_id=None,
            attributes=attributes,
        )
    except Exception:  # noqa: BLE001 - telemetry must not break the wrapped call
        _bump(conn, SPANS_DROPPED, 1.0)
        return _NULL_SCOPE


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
    sample_ratio = _sample_ratio(conn)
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
        sample_ratio=sample_ratio,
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

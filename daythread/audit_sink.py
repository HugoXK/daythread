"""Optional OTLP/HTTP audit sink.

Off unless ``audit.sink.enabled=1``. The local row commits first and the
database is the queue: an audit append never opens a socket. Draining happens
through ``dt audit sink --flush``, a maintenance tick, or the opt-in
``audit.sink.background=1`` worker; failures only increment metrics.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from . import controls, net, obs
from .db import canonical, get_setting, json_load
from .errors import EgressDenied, ValidationError

DEFAULT_BATCH_SIZE = 100
DEFAULT_TIMEOUT = 5.0
LAST_SEQ_METRIC = "audit.sink.last_seq"
SENT_METRIC = "audit.sink_sent"
ERROR_METRIC = "audit.sink_errors"
REFUSED_METRIC = "audit.sink_refused"
TOKEN_ENV = "DAYTHREAD_AUDIT_SINK_TOKEN"
BACKGROUND_MAX_BATCHES = 10

_BACKGROUND_LOCK = threading.Lock()
_BACKGROUND_WAKE = threading.Event()
_BACKGROUND_DB: Optional[str] = None
_BACKGROUND_THREAD: Optional[threading.Thread] = None


def _flag(value: Optional[str], default: bool = False) -> bool:
    return default if value is None else str(value).strip().lower() in (
        "1", "true", "yes", "on"
    )


def _positive_int(value: Optional[str], default: int, name: str) -> int:
    try:
        parsed = int(str(value).strip()) if value is not None else default
    except (TypeError, ValueError):
        raise ValidationError("{} must be an integer".format(name))
    if not 1 <= parsed <= 1000:
        raise ValidationError("{} must be between 1 and 1000".format(name))
    return parsed


def _timeout(value: Optional[str]) -> float:
    try:
        parsed = float(str(value).strip()) if value is not None else DEFAULT_TIMEOUT
    except (TypeError, ValueError):
        raise ValidationError("audit.sink.timeout must be a number")
    if not 0.1 <= parsed <= 60:
        raise ValidationError("audit.sink.timeout must be between 0.1 and 60 seconds")
    return parsed


def _allowed_hosts(conn: sqlite3.Connection) -> Tuple[str, ...]:
    raw = (get_setting(conn, "audit.sink.allow_hosts", "") or "").strip()
    return tuple(i.strip().lower().rstrip(".") for i in raw.split(",") if i.strip())


def _endpoint(conn: sqlite3.Connection) -> str:
    endpoint = (get_setting(conn, "audit.sink.endpoint", "") or "").strip()
    if not endpoint:
        raise ValidationError("audit.sink.enabled=1 requires audit.sink.endpoint")
    try:
        parts = urllib.parse.urlsplit(endpoint)
        host = parts.hostname
        username, password = parts.username, parts.password
    except ValueError as exc:
        raise ValidationError("audit.sink.endpoint is malformed: {}".format(exc))
    if parts.scheme not in ("http", "https") or not host:
        raise ValidationError("audit.sink.endpoint must be an http(s) URL with a host")
    if username is not None or password is not None:
        raise EgressDenied(
            "audit sink endpoint must not embed credentials",
            reason="credentials_in_url",
            host=host,
        )
    host = host.lower().rstrip(".")
    if not any(net.host_matches(host, item) for item in _allowed_hosts(conn)):
        raise EgressDenied(
            "audit sink host {!r} is not in audit.sink.allow_hosts".format(host),
            reason="sink_not_allowlisted",
            host=host,
        )
    return endpoint


def _token(conn: sqlite3.Connection) -> str:
    return (
        os.environ.get(TOKEN_ENV)
        or get_setting(conn, "audit.sink.token", "")
        or ""
    ).strip()


def config(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Resolved, secret-free config: ``has_token``, never the token."""
    return {
        "enabled": _flag(get_setting(conn, "audit.sink.enabled", "0")),
        "background": _flag(get_setting(conn, "audit.sink.background", "0")),
        "endpoint": get_setting(conn, "audit.sink.endpoint", "") or "",
        "allow_hosts": list(_allowed_hosts(conn)),
        "batch_size": _positive_int(
            get_setting(conn, "audit.sink.batch_size"), DEFAULT_BATCH_SIZE,
            "audit.sink.batch_size",
        ),
        "timeout": _timeout(get_setting(conn, "audit.sink.timeout")),
        "has_token": bool(_token(conn)),
    }


def _policy(conn: sqlite3.Connection) -> net.EgressPolicy:
    policy = net.policy_from(conn)
    return replace(
        policy, allow_hosts=policy.allow_hosts | frozenset(_allowed_hosts(conn))
    )


def validate(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Resolve and validate the configuration; it never opens a socket.

    The egress decision itself is :func:`refuse_reason`, consulted by
    :func:`flush` before it reads the queue or calls :func:`_send`.
    """
    cfg = config(conn)
    if cfg["enabled"]:
        net.parse_url(_endpoint(conn), _policy(conn))
    return cfg


def refuse_reason(conn: sqlite3.Connection) -> Optional[str]:
    """Why the sink may not send right now, or ``None`` when it may.

    ``dt freeze external`` and local-only safe mode are the product's emergency
    egress stops; the sink is an external send like any other, so it must not
    open a socket while either is active.  Both helpers fail closed, so an
    unreadable controls store refuses here instead of silently restoring egress.
    """
    if controls.safe_mode_enabled(conn):
        return "safe_mode"
    if controls.frozen(conn, "external"):
        return "frozen"
    return None


def _timestamp_nanos(value: Any) -> str:
    text = str(value or "")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return "0"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return str(int(parsed.timestamp() * 1_000_000_000))


def _detail(row: Dict[str, Any]) -> Any:
    raw = row.get("detail")
    value = json_load(raw) if isinstance(raw, str) else raw
    return obs.redact({} if value is None else value)


def otlp_payload(rows: list) -> Dict[str, Any]:
    """OTLP/HTTP JSON logs request holding one log record per audit row."""
    records = []
    for row in rows:
        body = {
            key: row[key]
            for key in (
                "ts", "actor", "action", "target", "trace_id", "prev_hash", "hash"
            )
        }
        body["seq"] = int(row["seq"])
        body["detail"] = _detail(row)
        records.append({
            "timeUnixNano": _timestamp_nanos(row["ts"]),
            "severityText": "INFO",
            "body": {"stringValue": canonical(body)},
            "attributes": [
                {"key": "daythread.audit.seq", "value": {"intValue": str(row["seq"])}},
                {"key": "daythread.audit.action", "value": {"stringValue": str(row["action"])}},
                {"key": "daythread.audit.hash", "value": {"stringValue": str(row["hash"])}},
            ],
        })
    return {"resourceLogs": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "daythread"}}
        ]},
        "scopeLogs": [{
            "scope": {"name": "daythread.audit", "version": "1"},
            "logRecords": records,
        }],
    }]}


def _rows(conn: sqlite3.Connection, last_seq: int, batch_size: int) -> list:
    rows = conn.execute(
        "SELECT rowid AS _rowid, * FROM audit WHERE seq > ? ORDER BY seq ASC LIMIT ?",
        (last_seq, batch_size),
    ).fetchall()
    return [dict(row) for row in rows]


def _send(conn: sqlite3.Connection, rows: list, cfg: Dict[str, Any], opener) -> None:
    payload = json.dumps(
        otlp_payload(rows), sort_keys=True, separators=(",", ":")
    )
    headers = {"Content-Type": "application/json"}
    token = _token(conn)
    if token:
        headers["Authorization"] = "Bearer {}".format(token)
    request = urllib.request.Request(
        _endpoint(conn), data=payload.encode("utf-8"), headers=headers, method="POST"
    )
    response = (
        opener(request) if opener is not None
        else net.open(request, timeout=cfg["timeout"], policy=_policy(conn))
    )
    status = int(getattr(response, "status", 200))
    if status >= 400:
        raise urllib.error.HTTPError(
            request.full_url, status, "HTTP {}".format(status), None, None
        )
    if hasattr(response, "read"):
        response.read()
    if hasattr(response, "close"):
        response.close()


def flush(conn: sqlite3.Connection, *, opener=None) -> Dict[str, Any]:
    """Send the next batch; a failure or refusal is counted, never raised."""
    result = {
        "enabled": False, "sent": 0, "last_seq": -1, "error": None, "refused": None
    }
    try:
        cfg = validate(conn)
        result["enabled"] = cfg["enabled"]
        if not cfg["enabled"]:
            return result
        refused = refuse_reason(conn)
        if refused is not None:
            # A refusal is a skip, not a delivery failure: the rows stay queued
            # and the cursor stays put, so they drain once the control clears.
            result["last_seq"] = int(obs.snapshot(conn).get(LAST_SEQ_METRIC, -1.0))
            result["refused"] = refused
            obs.incr(conn, REFUSED_METRIC, 1.0)
            return result
        last_seq = int(obs.snapshot(conn).get(LAST_SEQ_METRIC, -1.0))
        result["last_seq"] = last_seq
        rows = _rows(conn, last_seq, int(cfg["batch_size"]))
        if not rows:
            return result
        _send(conn, rows, cfg, opener)
        new_last = int(rows[-1]["seq"])
        obs.set_metric(conn, LAST_SEQ_METRIC, float(new_last))
        obs.incr(conn, SENT_METRIC, float(len(rows)))
        result["sent"] = len(rows)
        result["last_seq"] = new_last
    except Exception as exc:  # noqa: BLE001 - the sink must never break local audit
        try:
            obs.incr(conn, ERROR_METRIC, 1.0)
        except sqlite3.Error:
            pass
        result["error"] = exc.__class__.__name__
        obs.get_logger(__name__).warning(
            "audit sink flush failed: %s", exc.__class__.__name__
        )
    return result


def flush_all(conn: sqlite3.Connection, *, opener=None, max_batches: int = 100):
    """Drain the queue, stopping on the first refusal, failure or empty batch."""
    sent = batches = 0
    error = None
    refused = None
    enabled = False
    last_seq = int(obs.snapshot(conn).get(LAST_SEQ_METRIC, -1.0))
    for _ in range(max(1, int(max_batches))):
        result = flush(conn, opener=opener)
        enabled, last_seq = bool(result["enabled"]), int(result["last_seq"])
        if (
            not result["enabled"]
            or result["refused"]
            or result["error"]
            or not result["sent"]
        ):
            error = result["error"]
            refused = result["refused"]
            break
        sent += int(result["sent"])
        batches += 1
    return {"enabled": enabled, "sent": sent, "batches": batches,
            "last_seq": last_seq, "error": error, "refused": refused}


def status(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Secret-free config, cursor and pending count."""
    cfg = config(conn)
    try:
        cfg = validate(conn)
        if cfg.get("enabled"):
            cfg["refused"] = refuse_reason(conn)
    except Exception as exc:  # noqa: BLE001 - status reports, it does not raise
        cfg["error"] = str(exc)
    last_seq = int(obs.snapshot(conn).get(LAST_SEQ_METRIC, -1.0))
    cfg["last_seq"] = last_seq
    cfg["pending"] = int(conn.execute(
        "SELECT COUNT(*) FROM audit WHERE seq IS NOT NULL AND seq > ?",
        (last_seq,),
    ).fetchone()[0])
    return cfg


def _db_path(conn: sqlite3.Connection) -> Optional[str]:
    try:
        rows = conn.execute("PRAGMA database_list").fetchall()
    except sqlite3.Error:
        return None
    for row in rows:
        if row["name"] == "main":
            return str(row["file"] or "") or None
    return None


def _background_enabled(conn: sqlite3.Connection) -> bool:
    return _flag(get_setting(conn, "audit.sink.enabled", "0")) and _flag(
        get_setting(conn, "audit.sink.background", "0")
    )


def notify(conn: sqlite3.Connection) -> None:
    """Record pending work for the opt-in background flusher.

    This is the only sink hook on the append path and it never opens a socket:
    the database row is the queue. When ``audit.sink.background=1`` a daemon
    thread owns its own connection and performs the bounded flush; otherwise
    the row waits for ``dt audit sink --flush`` or a maintenance tick.
    """
    try:
        if not _background_enabled(conn):
            return
        path = _db_path(conn)
        if not path:
            return
        global _BACKGROUND_DB, _BACKGROUND_THREAD
        with _BACKGROUND_LOCK:
            _BACKGROUND_DB = path
            thread = _BACKGROUND_THREAD
            if thread is None or not thread.is_alive():
                thread = threading.Thread(
                    target=_background_loop,
                    name="daythread-audit-sink",
                    daemon=True,
                )
                _BACKGROUND_THREAD = thread
                thread.start()
        _BACKGROUND_WAKE.set()
    except Exception:  # noqa: BLE001 - notification cannot replace a local row
        obs.get_logger(__name__).warning("audit sink notification skipped")


def _background_loop() -> None:
    while True:
        _BACKGROUND_WAKE.wait()
        _BACKGROUND_WAKE.clear()
        with _BACKGROUND_LOCK:
            path = _BACKGROUND_DB
        if not path:
            continue
        conn: Optional[sqlite3.Connection] = None
        try:
            from .db import connect

            conn = connect(path)
            if not _background_enabled(conn):
                continue
            # flush_all -> flush consults the freeze/safe-mode gate before any
            # socket, so the opt-in worker obeys the same egress controls.
            flush_all(conn, max_batches=BACKGROUND_MAX_BATCHES)
        except Exception:  # noqa: BLE001 - the worker must survive any sink fault
            obs.get_logger(__name__).warning("audit sink background flush skipped")
        finally:
            if conn is not None:
                conn.close()


def publish(conn: sqlite3.Connection) -> None:
    """Compatibility hook; it only wakes the opt-in worker and sends nothing."""
    notify(conn)

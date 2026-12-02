"""Per-tool circuit breakers with error classification and jittered retries.

State lives in ``circuit_breakers`` (migration v10) so a crash cannot forget an
open breaker. The registry is keyed by tool (or provider + action for connector
calls) and moves ``closed -> open -> half_open -> closed``. Only ``retryable``
errors may open a breaker or be retried; ``non_retryable`` (auth, validation)
surface immediately so a breaker can never hide an auth failure; ``uncertain``
outcomes are never retried for non-idempotent steps.
"""

from __future__ import annotations

import random
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from . import obs
from .db import get_setting, utc_now

CLOSED = "closed"
OPEN = "open"
HALF_OPEN = "half_open"
STATES = (CLOSED, OPEN, HALF_OPEN)

RETRYABLE = "retryable"
NON_RETRYABLE = "non_retryable"
UNCERTAIN = "uncertain"
ERROR_CLASSES = (RETRYABLE, NON_RETRYABLE, UNCERTAIN)

DEFAULT_THRESHOLD = 3
DEFAULT_COOLDOWN_SECONDS = 30.0
DEFAULT_MAX_COOLDOWN_SECONDS = 900.0
DEFAULT_BACKOFF_BASE_SECONDS = 0.05
DEFAULT_BACKOFF_CAP_SECONDS = 2.0

_AUTH_MARKERS = (
    "auth",
    "unauthor",
    "forbidden",
    "invalid api key",
    "permission",
    "credential",
    "validation",
    "bad request",
    "not found",
)
_UNCERTAIN_MARKERS = (
    "connection reset",
    "connection aborted",
    "broken pipe",
    "unexpected eof",
    "after send",
    "uncertain",
)
_RETRYABLE_MARKERS = (
    "timeout",
    "timed out",
    "rate limit",
    "too many requests",
    "temporarily",
    "unavailable",
    "transient",
    "connection refused",
    "connection error",
)


class BreakerOpenError(RuntimeError):
    """A breaker is open (or its single half-open probe is in flight)."""

    code = "breaker_open"
    status = 503

    def __init__(self, key: str, next_probe_at: Optional[str] = None) -> None:
        self.key = key
        self.next_probe_at = next_probe_at
        if next_probe_at:
            message = "circuit breaker open for {}; next probe at {}".format(
                key, next_probe_at
            )
        else:
            message = "circuit breaker open for {}; probe already in flight".format(key)
        super().__init__(message)


def _float_setting(conn: sqlite3.Connection, key: str, default: float) -> float:
    raw = get_setting(conn, key)
    if raw is None:
        return default
    try:
        return float(raw)
    except (TypeError, ValueError):
        return default


def threshold(conn: sqlite3.Connection) -> int:
    return max(1, int(_float_setting(conn, "runtime.breaker_threshold", DEFAULT_THRESHOLD)))


def cooldown_seconds(conn: sqlite3.Connection) -> float:
    return max(
        0.0,
        _float_setting(conn, "runtime.breaker_cooldown_seconds", DEFAULT_COOLDOWN_SECONDS),
    )


def max_cooldown_seconds(conn: sqlite3.Connection) -> float:
    return max(
        0.0,
        _float_setting(
            conn,
            "runtime.breaker_max_cooldown_seconds",
            DEFAULT_MAX_COOLDOWN_SECONDS,
        ),
    )


def key_for(tool: str, args: Optional[Dict[str, Any]] = None) -> str:
    """Return the breaker key: provider+action for connectors, else the tool."""
    args = args or {}
    provider = args.get("provider") or args.get("connector")
    action = args.get("action") or args.get("op")
    if provider and action:
        return "{}.{}".format(provider, action)
    if action:
        return "{}.{}".format(tool, action)
    return tool


def classify(exc: BaseException) -> str:
    """Map an error to ``retryable``, ``non_retryable`` or ``uncertain``.

    Auth and validation errors must never be retried or counted toward an open
    breaker: they surface immediately. A network reset after a request may have
    reached the provider, so it is ``uncertain`` rather than retryable.
    """
    status = getattr(exc, "status_code", None) or getattr(exc, "status", None)
    if isinstance(status, int):
        if status == 429 or status >= 500:
            return RETRYABLE
        if 400 <= status < 500:
            return NON_RETRYABLE
    text = "{} {}".format(type(exc).__name__, exc).lower()
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return UNCERTAIN
    if any(marker in text for marker in _AUTH_MARKERS):
        return NON_RETRYABLE
    if any(marker in text for marker in _UNCERTAIN_MARKERS):
        return UNCERTAIN
    if any(marker in text for marker in _RETRYABLE_MARKERS):
        return RETRYABLE
    if isinstance(exc, TimeoutError):
        return RETRYABLE
    if isinstance(exc, ConnectionError):
        return RETRYABLE
    return NON_RETRYABLE


def retry_after(exc: BaseException) -> Optional[float]:
    """Read ``Retry-After`` from the exception, its response, or its headers."""
    raw = getattr(exc, "retry_after", None)
    if raw is None:
        response = getattr(exc, "response", None)
        for holder in (exc, response):
            headers = getattr(holder, "headers", None)
            if not headers:
                continue
            try:
                raw = headers.get("Retry-After") or headers.get("retry-after")
            except AttributeError:
                raw = None
            if raw is not None:
                break
    if raw is None:
        return None
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return None


def backoff_delay(
    attempt: int,
    base: float = DEFAULT_BACKOFF_BASE_SECONDS,
    cap: float = DEFAULT_BACKOFF_CAP_SECONDS,
    rng: Optional[Any] = None,
) -> float:
    """Full-jitter exponential backoff: ``random() * min(cap, base * 2**n)``."""
    ceiling = min(max(0.0, cap), max(0.0, base) * (2 ** max(0, attempt - 1)))
    if ceiling <= 0:
        return 0.0
    draw = rng.random() if rng is not None else random.random()
    return draw * ceiling


def _parse(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _write(
    conn: sqlite3.Connection,
    key: str,
    state: str,
    failures: int,
    opened_at: Optional[str],
    next_probe_at: Optional[str],
) -> None:
    conn.execute(
        "INSERT INTO circuit_breakers"
        "(key, state, failures, opened_at, next_probe_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET state = excluded.state, "
        "failures = excluded.failures, opened_at = excluded.opened_at, "
        "next_probe_at = excluded.next_probe_at, updated_at = excluded.updated_at",
        (key, state, failures, opened_at, next_probe_at, utc_now()),
    )


def get(conn: sqlite3.Connection, key: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM circuit_breakers WHERE key = ?", (key,)
    ).fetchone()


def list_rows(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    return list(
        conn.execute("SELECT * FROM circuit_breakers ORDER BY key").fetchall()
    )


def allow(conn: sqlite3.Connection, key: str, now: Optional[datetime] = None) -> str:
    """Admit or refuse one call; returns the state the call runs under.

    A closed breaker admits. An open breaker admits exactly one probe once its
    cooldown has elapsed, moving to ``half_open`` so concurrent callers fail
    fast instead of stampeding the provider.
    """
    row = get(conn, key)
    if row is None or row["state"] == CLOSED:
        return CLOSED
    moment = now or datetime.now(timezone.utc)
    if row["state"] == OPEN:
        probe_at = _parse(row["next_probe_at"])
        if probe_at is not None and moment >= probe_at:
            _write(conn, key, HALF_OPEN, row["failures"], row["opened_at"], row["next_probe_at"])
            conn.commit()
            obs.incr(conn, "breaker.probes")
            return HALF_OPEN
        raise BreakerOpenError(key, row["next_probe_at"])
    raise BreakerOpenError(key, None)


def record_success(conn: sqlite3.Connection, key: str) -> None:
    """Close the breaker; a success in any state proves the provider is back."""
    row = get(conn, key)
    if row is None:
        _write(conn, key, CLOSED, 0, None, None)
        conn.commit()
        return
    if row["state"] != CLOSED or row["failures"]:
        _write(conn, key, CLOSED, 0, None, None)
        conn.commit()


def record_failure(
    conn: sqlite3.Connection,
    key: str,
    error_class: str,
    retry_after_seconds: Optional[float] = None,
    now: Optional[datetime] = None,
) -> str:
    """Count a failure and return the resulting breaker state.

    ``non_retryable`` errors are recorded but never open a breaker: auth and
    validation failures must surface, not be hidden behind a cooldown.
    """
    row = get(conn, key)
    moment = now or datetime.now(timezone.utc)
    failures = (row["failures"] if row else 0) + 1
    prior_state = row["state"] if row else CLOSED
    opened_at = row["opened_at"] if row else None
    next_probe_at = row["next_probe_at"] if row else None

    cooldown = cooldown_seconds(conn)
    ceiling = max_cooldown_seconds(conn)
    if prior_state == HALF_OPEN:
        # The single probe failed: reopen and double the previous cooldown.
        previous = _parse(next_probe_at)
        started = _parse(opened_at)
        if previous is not None and started is not None:
            cooldown = max(cooldown, (previous - started).total_seconds() * 2)
        cooldown = min(cooldown, ceiling)
        state = OPEN
    elif error_class == RETRYABLE and failures >= threshold(conn):
        state = OPEN
    elif prior_state == OPEN:
        state = OPEN
    else:
        state = prior_state

    if state == OPEN:
        if retry_after_seconds:
            cooldown = max(cooldown, retry_after_seconds)
        cooldown = min(cooldown, ceiling)
        opened_at = _stamp(moment)
        next_probe_at = _stamp(moment + timedelta(seconds=cooldown))
        if prior_state != OPEN:
            obs.incr(conn, "breaker.opened")
            obs.audit(
                conn,
                "breaker.opened",
                actor="agent",
                target=key,
                detail={
                    "error_class": error_class,
                    "failures": failures,
                    "next_probe_at": next_probe_at,
                },
            )
    _write(conn, key, state, failures, opened_at, next_probe_at)
    conn.commit()
    return state


def reset(conn: sqlite3.Connection, key: str, actor: str = "operator") -> bool:
    """Close one breaker explicitly. Returns False when the key is unknown."""
    row = get(conn, key)
    if row is None:
        return False
    _write(conn, key, CLOSED, 0, None, None)
    conn.commit()
    obs.audit(conn, "breaker.reset", actor=actor, target=key, detail={})
    return True

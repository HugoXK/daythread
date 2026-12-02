"""Per-tool circuit breakers with error classification and jittered retries.

State is persisted in ``circuit_breakers`` (migration v10) so a crash cannot
forget an open breaker. Only ``retryable`` errors may open a breaker or retry;
``non_retryable`` errors (auth, validation) surface immediately, and
``uncertain`` outcomes never retry a non-idempotent step.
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

# How long the single half-open probe may hold its lease before another caller
# may reclaim it.  A process killed between admission and its result would
# otherwise wedge the tool until an operator ran `dt breaker reset`; the lease
# bounds that refusal to one window instead.
PROBE_LEASE_SECONDS = 300.0

_AUTH_MARKERS = (
    "auth", "unauthor", "forbidden", "invalid api key", "permission",
    "credential", "validation", "bad request", "not found",
)
_UNCERTAIN_MARKERS = (
    "connection reset", "connection aborted", "broken pipe", "unexpected eof",
    "after send", "uncertain",
)
_RETRYABLE_MARKERS = (
    "timeout", "timed out", "rate limit", "too many requests", "temporarily",
    "unavailable", "transient", "connection refused", "connection error",
)


class BreakerOpenError(RuntimeError):
    """A breaker is open, or its single half-open probe is in flight."""

    code = "breaker_open"
    status = 503

    def __init__(
        self,
        key: str,
        next_probe_at: Optional[str] = None,
        underlying: Optional[str] = None,
    ) -> None:
        self.key = key
        self.next_probe_at = next_probe_at
        if next_probe_at:
            message = "circuit breaker open for {}; next probe at {}".format(
                key, next_probe_at
            )
        else:
            message = "circuit breaker open for {}; probe already in flight".format(key)
        if underlying:
            message = "{}; last error was {}".format(message, underlying)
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
    return max(0.0, _float_setting(
        conn, "runtime.breaker_cooldown_seconds", DEFAULT_COOLDOWN_SECONDS))


def max_cooldown_seconds(conn: sqlite3.Connection) -> float:
    return max(0.0, _float_setting(
        conn, "runtime.breaker_max_cooldown_seconds", DEFAULT_MAX_COOLDOWN_SECONDS))


def key_for(tool: str, args: Optional[Dict[str, Any]] = None) -> str:
    """Breaker key: provider+action for connectors, else the tool name."""
    args = args or {}
    provider = args.get("provider") or args.get("connector")
    action = args.get("action") or args.get("op")
    if provider and action:
        return "{}.{}".format(provider, action)
    return "{}.{}".format(tool, action) if action else tool


def classify(exc: BaseException) -> str:
    """Map an error to ``retryable``, ``non_retryable`` or ``uncertain``.

    Auth and validation errors are never retried nor counted toward an open
    breaker: they must surface. A reset after a request may have reached the
    provider, so it is ``uncertain`` rather than retryable.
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
        for holder in (exc, getattr(exc, "response", None)):
            headers = getattr(holder, "headers", None)
            if headers:
                raw = headers.get("Retry-After") or headers.get("retry-after")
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
    return (rng.random() if rng is not None else random.random()) * ceiling


def _parse(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _write(
    conn, key, state, failures, opened_at, next_probe_at, probe_deadline=None
) -> None:
    conn.execute(
        "INSERT INTO circuit_breakers"
        "(key, state, failures, opened_at, next_probe_at, probe_deadline, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET state = excluded.state, "
        "failures = excluded.failures, opened_at = excluded.opened_at, "
        "next_probe_at = excluded.next_probe_at, "
        "probe_deadline = excluded.probe_deadline, updated_at = excluded.updated_at",
        (key, state, failures, opened_at, next_probe_at, probe_deadline, utc_now()),
    )


def get(conn: sqlite3.Connection, key: str) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM circuit_breakers WHERE key = ?", (key,)).fetchone()


def list_rows(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM circuit_breakers ORDER BY key").fetchall())


def _claim_probe(
    conn: sqlite3.Connection, key: str, expected_state: str, moment: datetime
) -> bool:
    """Atomically take the probe lease; False when another caller won it.

    The read in :func:`allow` is only a fast path.  This conditional ``UPDATE``
    re-checks the state and the expired deadline inside the write lock, so two
    callers that both saw an expired row cannot both be admitted.
    """
    deadline = _stamp(moment + timedelta(seconds=PROBE_LEASE_SECONDS))
    if expected_state == OPEN:
        expiry = "next_probe_at <= ?"
    else:
        expiry = "(probe_deadline IS NULL OR probe_deadline <= ?)"
    cursor = conn.execute(
        "UPDATE circuit_breakers SET state = ?, probe_deadline = ?, updated_at = ? "
        "WHERE key = ? AND state = ? AND " + expiry,
        (HALF_OPEN, deadline, utc_now(), key, expected_state, _stamp(moment)),
    )
    conn.commit()
    return cursor.rowcount == 1


def allow(conn: sqlite3.Connection, key: str, now: Optional[datetime] = None) -> str:
    """Admit or refuse one call; returns the state the call runs under.

    ``next_probe_at`` is the next attempt time while ``open`` and the lease
    deadline of the single probe while ``half_open`` is ``probe_deadline``.
    Both transitions are claimed atomically, so at most one caller probes at a
    time and a probe whose process vanished is reclaimable once its lease
    expires instead of refusing the tool forever.
    """
    row = get(conn, key)
    if row is None or row["state"] == CLOSED:
        return CLOSED
    moment = now or datetime.now(timezone.utc)
    if row["state"] == OPEN:
        probe_at = _parse(row["next_probe_at"])
        if probe_at is not None and moment >= probe_at and _claim_probe(
            conn, key, OPEN, moment
        ):
            obs.incr(conn, "breaker.probes")
            return HALF_OPEN
        raise BreakerOpenError(key, row["next_probe_at"])
    deadline = _parse(row["probe_deadline"])
    if (deadline is None or moment >= deadline) and _claim_probe(
        conn, key, HALF_OPEN, moment
    ):
        obs.incr(conn, "breaker.probes.reclaimed")
        return HALF_OPEN
    raise BreakerOpenError(key, None)


def record_success(conn: sqlite3.Connection, key: str) -> None:
    """Close the breaker; a success in any state proves the provider is back."""
    row = get(conn, key)
    if row is None:
        _write(conn, key, CLOSED, 0, None, None)
    elif row["state"] != CLOSED or row["failures"]:
        _write(conn, key, CLOSED, 0, None, None)
    conn.commit()


def record_failure(
    conn: sqlite3.Connection,
    key: str,
    error_class: str,
    retry_after_seconds: Optional[float] = None,
    now: Optional[datetime] = None,
) -> str:
    """Count a failure and return the resulting state.

    Only ``retryable`` failures move the streak: a ``non_retryable`` error
    (auth, validation) is recorded nowhere the retry path would read it, so two
    auth failures followed by one 503 cannot open a breaker.  Such an error also
    never opens or holds one - if it arrives as the half-open probe's answer the
    provider is demonstrably up, so the breaker closes and the real error
    surfaces instead of hiding behind a cooldown.
    """
    row = get(conn, key)
    moment = now or datetime.now(timezone.utc)
    prior_state = row["state"] if row else CLOSED
    previous = row["failures"] if row else 0
    opened_at = row["opened_at"] if row else None
    next_probe_at = row["next_probe_at"] if row else None
    retryable = error_class == RETRYABLE

    if prior_state == CLOSED and not retryable:
        # No streak to move and no entry worth creating: an auth failure must
        # not leave state that a later transient error could inherit.
        return CLOSED

    failures = previous + 1 if retryable else previous

    if prior_state == HALF_OPEN and not retryable:
        _write(conn, key, CLOSED, 0, None, None)
        conn.commit()
        return CLOSED

    cooldown = cooldown_seconds(conn)
    ceiling = max_cooldown_seconds(conn)
    reopen = prior_state == HALF_OPEN or (retryable and failures >= threshold(conn))

    if not reopen:
        if prior_state == OPEN:
            # Already open and this is not a new retryable failure: keep the
            # window instead of pushing the next probe further out.
            _write(conn, key, OPEN, failures, opened_at, next_probe_at)
            conn.commit()
            return OPEN
        _write(conn, key, CLOSED, failures, opened_at, next_probe_at)
        conn.commit()
        return CLOSED

    if prior_state == HALF_OPEN:
        # The single probe failed: double the window that produced it.
        previous_probe, started = _parse(next_probe_at), _parse(opened_at)
        if previous_probe is not None and started is not None:
            cooldown = max(cooldown, (previous_probe - started).total_seconds() * 2)
    if retry_after_seconds is not None:
        cooldown = max(cooldown, retry_after_seconds)
    cooldown = min(cooldown, ceiling)
    opened_at = _stamp(moment)
    next_probe_at = _stamp(moment + timedelta(seconds=cooldown))
    if prior_state != OPEN:
        obs.incr(conn, "breaker.opened")
        obs.audit(
            conn, "breaker.opened", actor="agent", target=key,
            detail={"error_class": error_class, "failures": failures,
                    "next_probe_at": next_probe_at},
        )
    _write(conn, key, OPEN, failures, opened_at, next_probe_at)
    conn.commit()
    return OPEN


def reset(conn: sqlite3.Connection, key: str, actor: str = "operator") -> bool:
    """Close one breaker explicitly. Returns False when the key is unknown.

    The supported path is ``dt breaker reset``; there is no auth layer here
    because a caller that already holds the connection can import this module.
    """
    if get(conn, key) is None:
        return False
    _write(conn, key, CLOSED, 0, None, None)
    conn.commit()
    obs.audit(conn, "breaker.reset", actor=actor, target=key, detail={})
    return True

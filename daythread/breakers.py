"""Per-tool circuit breakers with error classification and jittered retries.

State is persisted in ``circuit_breakers`` (migration v10; the probe-lease
columns arrive in v11) so a crash cannot forget an open breaker. Only
``retryable`` errors may open a breaker or retry; ``non_retryable`` errors
(auth, validation) surface immediately, and ``uncertain`` outcomes never retry
a non-idempotent step.
"""

from __future__ import annotations

import random
import secrets
import sqlite3
import sys
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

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


CONNECTOR_TOOL = "connector.call"


def key_for(tool: str, args: Optional[Dict[str, Any]] = None) -> str:
    """Breaker key for one step, derived only from validated identity.

    A local tool is keyed by its tool id: step args are attacker-controlled, so
    a step that puts ``provider``/``action`` in them must not be able to forge
    (and open or refuse) another tool's breaker.  ``connector.call`` is keyed
    by connector id and action only after the id is a registered connector and
    the action is in that connector's allowlist, which also keeps the key space
    bounded to the registry; anything unrecognised falls back to the tool id
    and the handler still reports the real validation error.
    """
    if tool != CONNECTOR_TOOL:
        return tool
    from . import connectors

    args = args or {}
    connector_id = str(args.get("connector") or "").strip()
    action = str(args.get("action") or "").strip()
    try:
        spec = connectors.get_connector(connector_id)
    except KeyError:
        return tool
    if action not in spec.action_handlers:
        return tool
    return "{}.{}".format(connector_id, action)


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
    conn, key, state, failures, opened_at, next_probe_at, probe_deadline=None,
    probe_owner=None,
) -> None:
    conn.execute(
        "INSERT INTO circuit_breakers"
        "(key, state, failures, opened_at, next_probe_at, probe_deadline, "
        "probe_owner, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET state = excluded.state, "
        "failures = excluded.failures, opened_at = excluded.opened_at, "
        "next_probe_at = excluded.next_probe_at, "
        "probe_deadline = excluded.probe_deadline, "
        "probe_owner = excluded.probe_owner, updated_at = excluded.updated_at",
        (key, state, failures, opened_at, next_probe_at, probe_deadline,
         probe_owner, utc_now()),
    )


def get(conn: sqlite3.Connection, key: str) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM circuit_breakers WHERE key = ?", (key,)).fetchone()


def list_rows(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    return list(conn.execute("SELECT * FROM circuit_breakers ORDER BY key").fetchall())


def _claim_probe(
    conn: sqlite3.Connection, key: str, expected_state: str, moment: datetime
) -> Optional[str]:
    """Atomically take the probe lease; None when another caller won it.

    The read in :func:`allow` is only a fast path.  This conditional ``UPDATE``
    re-checks the state and the expired deadline inside the write lock, so two
    callers that both saw an expired row cannot both be admitted.
    """
    deadline = _stamp(moment + timedelta(seconds=PROBE_LEASE_SECONDS))
    owner = secrets.token_hex(8)
    if expected_state == OPEN:
        expiry = "next_probe_at <= ?"
    else:
        expiry = "(probe_deadline IS NULL OR probe_deadline <= ?)"
    cursor = conn.execute(
        "UPDATE circuit_breakers SET state = ?, probe_owner = ?, probe_deadline = ?, "
        "updated_at = ? WHERE key = ? AND state = ? AND " + expiry,
        (HALF_OPEN, owner, deadline, utc_now(), key, expected_state, _stamp(moment)),
    )
    conn.commit()
    return owner if cursor.rowcount == 1 else None


def admit(
    conn: sqlite3.Connection, key: str, now: Optional[datetime] = None
) -> Tuple[str, Optional[str]]:
    """Admit or refuse one call; returns the state the call runs under.

    ``next_probe_at`` is the next attempt time while ``open`` and the lease
    deadline of the single probe while ``half_open`` is ``probe_deadline``.
    Both transitions are claimed atomically, so at most one caller probes at a
    time and a probe whose process vanished is reclaimable once its lease
    expires instead of refusing the tool forever.
    """
    row = get(conn, key)
    if row is None or row["state"] == CLOSED:
        return CLOSED, None
    moment = now or datetime.now(timezone.utc)
    if row["state"] == OPEN:
        probe_at = _parse(row["next_probe_at"])
        if probe_at is not None and moment >= probe_at:
            owner = _claim_probe(conn, key, OPEN, moment)
            if owner is not None:
                obs.incr(conn, "breaker.probes")
                return HALF_OPEN, owner
        raise BreakerOpenError(key, row["next_probe_at"])
    deadline = _parse(row["probe_deadline"])
    if deadline is None or moment >= deadline:
        owner = _claim_probe(conn, key, HALF_OPEN, moment)
        if owner is not None:
            obs.incr(conn, "breaker.probes.reclaimed")
            return HALF_OPEN, owner
    raise BreakerOpenError(key, None)


def allow(conn: sqlite3.Connection, key: str, now: Optional[datetime] = None) -> str:
    """Admit or refuse one call; returns the state the call runs under."""
    return admit(conn, key, now)[0]


def renew_probe(
    conn: sqlite3.Connection, key: str, owner: str,
    now: Optional[datetime] = None,
) -> bool:
    """Extend a live probe's lease.

    Returns False only when the row no longer carries this owner's token, i.e.
    the lease is genuinely gone.  A renewal that cannot reach the database
    raises ``sqlite3.Error`` instead: that is a missed beat, not a handover,
    and the caller must keep the lease rather than yield it.
    """
    moment = now or datetime.now(timezone.utc)
    cursor = conn.execute(
        "UPDATE circuit_breakers SET probe_deadline = ?, updated_at = ? "
        "WHERE key = ? AND state = ? AND probe_owner = ?",
        (
            _stamp(moment + timedelta(seconds=PROBE_LEASE_SECONDS)),
            utc_now(),
            key,
            HALF_OPEN,
            owner,
        ),
    )
    conn.commit()
    return cursor.rowcount == 1


def _lease_lost(conn: sqlite3.Connection, key: str, owner: Optional[str]) -> bool:
    """True when a late writer no longer owns the half-open probe.

    A probe whose lease lapsed may already have been replaced by a new one; its
    result must not clear or re-open the row the new holder is working on.
    """
    if owner is None:
        return False
    row = get(conn, key)
    return (
        row is not None
        and row["state"] == HALF_OPEN
        and row["probe_owner"] != owner
    )


def record_success(
    conn: sqlite3.Connection, key: str, owner: Optional[str] = None
) -> bool:
    """Close the breaker; a success in any state proves the provider is back."""
    if _lease_lost(conn, key, owner):
        return False
    row = get(conn, key)
    if row is None:
        _write(conn, key, CLOSED, 0, None, None)
    elif row["state"] != CLOSED or row["failures"]:
        _write(conn, key, CLOSED, 0, None, None)
    conn.commit()
    return True


def _auto_freeze_on_storm(conn: sqlite3.Connection) -> None:
    """Feed this breaker opening to the auto-freeze engine (#121 slice 6).

    A storm is counted from the durable ``breaker.opened`` audit rows, which is
    already the record of every opening; the threshold pair lives in
    ``controls.auto_freeze.breaker_storm``.  A fault here must not turn an
    already-recorded opening into an exception for the caller: the runtime
    gate reads the freeze store fail-closed on its own.
    """
    from . import controls

    try:
        settings = controls.auto_freeze_settings(conn, "breaker_storm")
        observed = controls.recent_event_count(
            conn, "breaker.opened", settings["window_seconds"]
        )
        controls.maybe_auto_freeze(conn, "breaker_storm", observed)
    except (sqlite3.Error, controls.ControlStateUnavailable) as exc:
        # ControlStateUnavailable is the control layer's own read-fault signal
        # and is not a sqlite3.Error; letting it through would turn an opening
        # that is already recorded into an exception for the caller and lose
        # the OPEN write.  The gate reads the freeze store fail-closed itself.
        obs.get_logger(__name__).warning(
            "auto-freeze skipped after breaker.opened; freeze state unreadable: %s",
            exc,
        )
        return


def record_failure(
    conn: sqlite3.Connection,
    key: str,
    error_class: str,
    retry_after_seconds: Optional[float] = None,
    now: Optional[datetime] = None,
    owner: Optional[str] = None,
) -> Optional[str]:
    """Count a failure and return the resulting state, or ``None`` if lost.

    Only ``retryable`` failures move the streak: a ``non_retryable`` error
    (auth, validation) is recorded nowhere the retry path would read it, so two
    auth failures followed by one 503 cannot open a breaker.  Such an error also
    never opens or holds one - if it arrives as the half-open probe's answer the
    provider is demonstrably up, so the breaker closes and the real error
    surfaces instead of hiding behind a cooldown.
    """
    if _lease_lost(conn, key, owner):
        # The lease lapsed and someone else may own the probe now: report that
        # nothing was recorded rather than a state transition we never made.
        return None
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
        _auto_freeze_on_storm(conn)
    _write(conn, key, OPEN, failures, opened_at, next_probe_at)
    conn.commit()
    return OPEN


class ProbeHeartbeat:
    """Renew a half-open probe's lease while its tool call is still running.

    The lease alone bounds a *crashed* probe badly when the tool call outlives
    it: the reclaim would admit a second caller while the first still runs.  A
    live holder therefore renews its lease, and only the owner token can renew
    or resolve the row, so a lapsed holder cannot clobber its replacement.

    The thread opens its own short-lived connection (``connect`` is a
    zero-argument factory, e.g. ``lambda: db.connect(home / "db.sqlite")``) so
    it never touches the caller's connection across threads; SQLite connections
    are thread-affine, which is why the factory is per probe rather than shared.
    If the process dies, renewals stop and the lease lapses exactly as before.
    """

    def __init__(self, connect, key: str, owner: str, interval=None, now=None):
        self._connect = connect
        self._key = key
        self._owner = owner
        # Renew at lease/3, so one missed beat still lands a renewal before the
        # deadline; the cadence is fixed here, not by step timeouts.
        self._interval = PROBE_LEASE_SECONDS / 3.0 if interval is None else interval
        self._now = now
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, daemon=True, name="breaker-probe-lease"
        )

    def __enter__(self) -> "ProbeHeartbeat":
        self._thread.start()
        return self

    def __exit__(self, *exc_info) -> bool:
        self.stop()
        return False

    def _run(self) -> None:
        conn: Optional[sqlite3.Connection] = None
        reported = False
        first = True  # open and renew once immediately, then beat every interval
        try:
            while first or not self._stop.wait(self._interval):
                first = False
                try:
                    if conn is None:
                        conn = self._connect()
                    alive = renew_probe(conn, self._key, self._owner, self._now)
                except Exception as exc:  # noqa: BLE001 - the thread must not die
                    # A missed beat is not a lost lease, and a failed side
                    # connection is not a reason to hand the probe over either:
                    # keep the beat going and record the failure once, loudly
                    # enough that a wrong path is not silently swallowed (that
                    # silence is how the wrong-file bug survived two rounds).
                    if not reported:
                        reported = True
                        print(
                            "warning: probe heartbeat for {!r} could not renew "
                            "its lease: {}: {}".format(
                                self._key, type(exc).__name__, exc
                            ),
                            file=sys.stderr,
                        )
                    if conn is not None:
                        conn.close()
                        conn = None
                    continue
                if not alive:
                    return
        finally:
            if conn is not None:
                conn.close()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=max(self._interval, 0.1) * 2)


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

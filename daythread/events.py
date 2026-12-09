"""Bounded, persisted event log for the local API event stream (#105).

The API used to be polling-only, so a page that wanted to stay current had to
choose between polling hard and looking stale. This module is the durable half
of the answer: one small typed row per event, ids that only move forward, and a
retention window that is stated instead of implied.

Two rules keep the stream safe to expose:

* A payload carries ids and scalars only. A fact body, a plan, a prompt, or a
  token never fits the shape, so it cannot leak through the stream by accident.
* The log is the only buffer. A client reads the log from its cursor; a client
  whose cursor fell outside the window is told to ``resync`` instead of being
  handed a backlog nobody bounded.

The in-process subscriptions here only wake a blocked reader; the rows still
come from the log, so a reconnect and a live reader take the same path.
"""

from __future__ import annotations

import json
import queue
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from .db import utc_now
from .errors import ValidationError

EVENT_TYPES = ("run", "approval", "notification", "sync")
# Default retention: 10k rows or 24h, whichever binds first. Both are settings
# (``api.sse_keep_rows`` / ``api.sse_keep_seconds``) so a test and a long-lived
# install can state different bounds.
KEEP_ROWS = 10000
KEEP_SECONDS = 24 * 3600
MAX_PAYLOAD_KEYS = 8
MAX_PAYLOAD_BYTES = 512
TRIM_EVERY = 512

_SCALARS = (str, int, float, bool, type(None))

_counters_lock = threading.Lock()
_counters = {
    "events": 0,
    "resync": 0,
    "heartbeats": 0,
    "dropped": 0,
    "connected": 0,
}


def _canonical_payload(payload: Dict[str, Any]) -> str:
    """Validate one payload and return its canonical JSON text."""
    if not isinstance(payload, dict):
        raise ValidationError("an event payload is a JSON object of ids and scalars")
    if len(payload) > MAX_PAYLOAD_KEYS:
        raise ValidationError(
            "an event payload carries at most {} keys; got {}".format(
                MAX_PAYLOAD_KEYS, len(payload)
            )
        )
    for key, value in payload.items():
        if not isinstance(key, str) or not key:
            raise ValidationError("event payload keys are non-empty strings")
        if isinstance(value, (dict, list, tuple, set)):
            raise ValidationError(
                "event payload {!r} is not a scalar; the stream carries ids and "
                "flags, never a body".format(key)
            )
        if not isinstance(value, _SCALARS):
            raise ValidationError("event payload {!r} is not JSON scalar".format(key))
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValidationError(
            "event payload is {} bytes; the stream bound is {}".format(
                len(encoded.encode("utf-8")), MAX_PAYLOAD_BYTES
            )
        )
    return encoded


def emit(
    conn: sqlite3.Connection,
    event_type: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    commit: bool = True,
    now: Optional[str] = None,
) -> int:
    """Append one event and wake every live stream.

    ``commit=False`` is for a caller that already holds a transaction — the
    insert then commits or rolls back with the caller's write. A state flip and
    its event therefore never disagree.
    """
    if event_type not in EVENT_TYPES:
        raise ValidationError(
            "unknown event type {!r}; use one of {}".format(
                event_type, ", ".join(EVENT_TYPES)
            )
        )
    encoded = _canonical_payload(payload or {})
    created = now or utc_now()
    cursor = conn.execute(
        "INSERT INTO event_log(type, payload_json, created_at) VALUES(?, ?, ?)",
        (event_type, encoded, created),
    )
    event_id = int(cursor.lastrowid)
    if commit:
        conn.commit()
    _wake()
    if event_id % TRIM_EVERY == 0:
        trim(conn, commit=commit)
    return event_id


def emit_safely(
    conn: sqlite3.Connection,
    event_type: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    commit: bool = True,
) -> Optional[int]:
    """Emit for a producer the stream must never break.

    The event log is observability: a state flip, a delivery, or a push that
    already succeeded must not fail because the stream table is unreadable
    (a database opened before the migration, for instance).
    """
    try:
        return emit(conn, event_type, payload, commit=commit)
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            return None
        raise


def last_id(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT MAX(id) AS id FROM event_log").fetchone()
    return int(row["id"] or 0)


def first_id(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT MIN(id) AS id FROM event_log").fetchone()
    return int(row["id"] or 0)


def replay(
    conn: sqlite3.Connection, after_id: int, limit: int = 500
) -> List[Dict[str, Any]]:
    """Rows with an id greater than ``after_id``, oldest first, bounded."""
    rows = conn.execute(
        "SELECT id, type, payload_json, created_at FROM event_log"
        " WHERE id > ? ORDER BY id LIMIT ?",
        (int(after_id), max(1, int(limit))),
    ).fetchall()
    return [
        {
            "id": int(row["id"]),
            "type": row["type"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def needs_resync(conn: sqlite3.Connection, after_id: int) -> bool:
    """True when the log cannot serve a contiguous replay after ``after_id``."""
    latest = last_id(conn)
    if latest == 0:
        return False
    after = int(after_id)
    if after > latest:
        return True
    earliest = first_id(conn)
    return after < earliest - 1


def trim(
    conn: sqlite3.Connection,
    keep_rows: Optional[int] = None,
    keep_seconds: Optional[int] = None,
    now: Optional[str] = None,
    *,
    commit: bool = True,
) -> int:
    """Drop rows outside the retention bounds; return how many were removed."""
    rows = KEEP_ROWS if keep_rows is None else max(0, int(keep_rows))
    seconds = KEEP_SECONDS if keep_seconds is None else max(0, int(keep_seconds))
    removed = 0
    if rows:
        cutoff = conn.execute(
            "SELECT id FROM event_log ORDER BY id DESC LIMIT 1 OFFSET ?", (rows,)
        ).fetchone()
        if cutoff is not None:
            removed += conn.execute(
                "DELETE FROM event_log WHERE id <= ?", (int(cutoff["id"]),)
            ).rowcount
    if seconds:
        boundary = _boundary(now or utc_now(), seconds)
        removed += conn.execute(
            "DELETE FROM event_log WHERE created_at < ?", (boundary,)
        ).rowcount
    if commit:
        conn.commit()
    return removed


def _boundary(stamp: str, seconds: int) -> str:
    try:
        moment = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        moment = datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return (moment - timedelta(seconds=int(seconds))).replace(
        microsecond=0
    ).isoformat()


class Subscription:
    """One live stream's wake-up flag. The rows are still read from the log."""

    def __init__(self) -> None:
        self._queue: "queue.Queue[bool]" = queue.Queue(maxsize=1)
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def pending(self) -> bool:
        """True while a wake this stream has not drained is queued."""
        return not self._queue.empty()

    def wake(self) -> None:
        try:
            self._queue.put_nowait(True)
        except queue.Full:
            pass

    def wait(self, timeout: float) -> bool:
        if self._closed:
            return False
        try:
            self._queue.get(timeout=max(0.0, float(timeout)))
        except queue.Empty:
            return False
        return not self._closed

    def close(self) -> None:
        self._closed = True
        self.wake()


_subscribers_lock = threading.Lock()
_subscribers: Set[Subscription] = set()


def subscribe() -> Subscription:
    subscription = Subscription()
    with _subscribers_lock:
        _subscribers.add(subscription)
    return subscription


def unsubscribe(subscription: Subscription) -> None:
    with _subscribers_lock:
        _subscribers.discard(subscription)
    subscription.close()


def _wake() -> None:
    with _subscribers_lock:
        live = list(_subscribers)
    for subscription in live:
        subscription.wake()


def close_all() -> None:
    """Wake every stream so shutdown does not wait on a client socket."""
    with _subscribers_lock:
        live = list(_subscribers)
        _subscribers.clear()
    for subscription in live:
        subscription.close()


def active_clients() -> int:
    with _subscribers_lock:
        return len(_subscribers)


def queue_depth() -> int:
    """Streams with a wake queued but not yet drained.

    The per-stream queue is one coalescing slot, so this gauge is bounded by
    ``active_clients()`` by construction: a reader that keeps up shows 0, and a
    reader that falls behind shows 1 and is resynced by its lag bound rather
    than buffered.
    """
    with _subscribers_lock:
        live = list(_subscribers)
    return sum(1 for subscription in live if subscription.pending)


def note(counter: str, value: int = 1) -> None:
    with _counters_lock:
        _counters[counter] = _counters.get(counter, 0) + value


def counters() -> Dict[str, int]:
    with _counters_lock:
        return dict(_counters)

"""Per-connector, per-action rate governor backed by SQLite (#88).

A connector call spends a slot in a fixed window.  Windows are **keys derived
from the clock**, not elapsed time: ``m:2026-12-07T04:41`` is one UTC minute and
``d:2026-12-07`` one UTC day.  A backwards or forwards clock jump therefore
lands in a different key instead of producing a negative elapsed time or a
bucket that refills because the wall clock moved.

The counters live in ``connector_usage`` and the effective quota in
``connector_limits``, so a restart does not refill a bucket and an operator can
change a quota without a code change.  ``connector_limits.retry_after`` holds a
provider backoff deadline, which also has to survive the process.

Failure policy: a governor that cannot read its own state fails closed —
``EgressDenied(reason="governor_unavailable")`` — because an external call that
bypasses the quota is exactly the case this module exists to stop.  A connector
may lower its own quota by publishing a stricter manifest but never raise it:
raising requires an operator, so a re-seed that would raise keeps the stored row.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional

from . import obs
from .db import get_setting
from .errors import EgressDenied, ValidationError

DEFAULT_RPM = 60
DEFAULT_DAILY = 10_000
DEFAULT_BURST = 10
MAX_QUOTA = 100_000
MAX_RETRY_AFTER = 86_400

INTERACTIVE = "interactive"
BACKGROUND = "background"
LANES = (INTERACTIVE, BACKGROUND)

AUDIT_ACTION = "connector.quota_exceeded"

logger = obs.get_logger("daythread.connector_governor")

_HINTS = {
    "": "within quota; a real call would consume one slot",
    "minute_quota": "this window is full: wait for the next minute or use a provider Retry-After",
    "daily_quota": "the day budget is spent: wait for the next UTC day or an operator raise",
    "retry_after": "the provider asked for a backoff: wait for retry_after_ms",
    "governor_unavailable": "quota state is unreadable: external calls are refused until it is restored",
}


def _utc(stamp: datetime) -> datetime:
    if stamp.tzinfo is None:
        return stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def _from_iso(text: Any) -> Optional[datetime]:
    if not text:
        return None
    try:
        return _utc(datetime.fromisoformat(str(text)))
    except (TypeError, ValueError):
        return None


def minute_key(stamp: datetime) -> str:
    return "m:{}".format(_utc(stamp).strftime("%Y-%m-%dT%H:%M"))


def day_key(stamp: datetime) -> str:
    return "d:{}".format(_utc(stamp).strftime("%Y-%m-%d"))


def parse_retry_after(value: Any) -> Optional[int]:
    """Seconds to wait from a ``Retry-After`` value, or ``None`` when garbage.

    Integers are capped at :data:`MAX_RETRY_AFTER`, and a digit string longer
    than nine characters is capped without being converted: a provider must not
    be able to make the governor allocate a huge integer, and a negative,
    fractional, or non-numeric value is rejected rather than guessed.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        seconds = value
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        seconds = int(value)
    else:
        text = str(value).strip()
        if not text.isdigit():
            return None
        if len(text.lstrip("0") or "0") > 9:
            return MAX_RETRY_AFTER
        seconds = int(text)
    if seconds < 0:
        return None
    return min(seconds, MAX_RETRY_AFTER)


def _bounded_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if number < 0 or number > MAX_QUOTA:
        return None
    return number


@dataclass
class Decision:
    allowed: bool
    connector: str
    action: str
    lane: str
    rpm: int
    burst: int
    daily: int
    minute_count: int
    daily_count: int
    window: str
    day_window: str
    reason: str = ""
    retry_after_ms: int = 0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "connector": self.connector,
            "action": self.action,
            "lane": self.lane,
            "rpm": self.rpm,
            "burst": self.burst,
            "daily": self.daily,
            "minute_count": self.minute_count,
            "daily_count": self.daily_count,
            "window": self.window,
            "day_window": self.day_window,
            "reason": self.reason,
            "retry_after_ms": self.retry_after_ms,
        }


class ConnectorGovernor:
    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        clock: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.conn = conn
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    # -- clock and windows -------------------------------------------------

    def now(self) -> datetime:
        return _utc(self._clock())

    def window_keys(self, now: Optional[datetime] = None) -> tuple:
        stamp = self.now() if now is None else _utc(now)
        return minute_key(stamp), day_key(stamp)

    # -- quotas ------------------------------------------------------------

    def _setting_int(self, key: str) -> Optional[int]:
        raw = get_setting(self.conn, key)
        if raw is None:
            return None
        try:
            value = int(raw)
        except (TypeError, ValueError):
            logger.warning(
                "connector governor: ignoring non-integer setting %s=%r", key, raw
            )
            return None
        if value <= 0 or value > MAX_QUOTA:
            logger.warning(
                "connector governor: ignoring out-of-range setting %s=%r", key, raw
            )
            return None
        return value

    def defaults(self) -> Dict[str, int]:
        rpm = self._setting_int("connectors.default_rpm") or DEFAULT_RPM
        daily = self._setting_int("connectors.default_daily") or DEFAULT_DAILY
        burst = self._setting_int("connectors.default_burst") or DEFAULT_BURST
        return self._validated(
            "connector governor defaults", rpm, daily, min(burst, rpm)
        )

    @staticmethod
    def _validated(label: str, rpm: Any, daily: Any, burst: Any) -> Dict[str, int]:
        values = {"rpm": rpm, "daily": daily, "burst": burst}
        for name, value in values.items():
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError("{}: {} must be an integer".format(label, name))
            if value <= 0:
                raise ValidationError("{}: {} must be positive".format(label, name))
            if value > MAX_QUOTA:
                raise ValidationError(
                    "{}: {} must be at most {}".format(label, name, MAX_QUOTA)
                )
        if values["burst"] > values["rpm"]:
            raise ValidationError(
                "{}: burst ({}) must not exceed rpm ({})".format(
                    label, values["burst"], values["rpm"]
                )
            )
        return values

    @staticmethod
    def _names(connector: Any, action: Any) -> tuple:
        if not isinstance(connector, str) or not connector.strip():
            raise ValidationError("connector governor: a connector id is required")
        if not isinstance(action, str) or not action.strip():
            raise ValidationError("connector governor: an action name is required")
        return connector.strip(), action.strip()

    def _row(self, connector: str, action: str):
        return self.conn.execute(
            "SELECT rpm, daily, burst, retry_after FROM connector_limits"
            " WHERE connector = ? AND action = ?",
            (connector, action),
        ).fetchone()

    def limits(self, connector: str, action: str) -> Dict[str, Any]:
        connector, action = self._names(connector, action)
        row = self._row(connector, action)
        if row is None:
            self._seed_default(connector, action)
            row = self._row(connector, action)
        return {
            "connector": connector,
            "action": action,
            "rpm": int(row["rpm"]),
            "daily": int(row["daily"]),
            "burst": int(row["burst"]),
            "retry_after": row["retry_after"] or "",
        }

    def _seed_default(self, connector: str, action: str) -> None:
        from . import connectors as connector_registry

        try:
            spec = connector_registry.get_connector(connector)
        except KeyError:
            raise ValidationError(
                "connector governor: no limits for {}/{}; seed a manifest first".format(
                    connector, action
                )
            ) from None
        known = {item.get("name") for item in spec.actions}
        if action not in known:
            raise ValidationError(
                "connector governor: {} has no action {!r}".format(connector, action)
            )
        defaults = self.defaults()
        self.conn.execute(
            "INSERT OR IGNORE INTO connector_limits"
            "(connector, action, rpm, daily, burst, retry_after, updated_at)"
            " VALUES(?, ?, ?, ?, ?, '', ?)",
            (
                connector,
                action,
                defaults["rpm"],
                defaults["daily"],
                defaults["burst"],
                self.now().isoformat(),
            ),
        )
        self.conn.commit()

    def set_limits(
        self,
        connector: str,
        action: str,
        *,
        rpm: int,
        daily: int,
        burst: int,
        actor: str = "user",
    ) -> Dict[str, Any]:
        """Operator entry point: the only way a quota may be raised."""
        connector, action = self._names(connector, action)
        if actor == "connector":
            raise ValidationError(
                "connector governor: a connector cannot raise its own quota"
            )
        values = self._validated(
            "connector governor: {}/{}".format(connector, action), rpm, daily, burst
        )
        self.conn.execute(
            "INSERT INTO connector_limits"
            "(connector, action, rpm, daily, burst, retry_after, updated_at)"
            " VALUES(?, ?, ?, ?, ?, '', ?)"
            " ON CONFLICT(connector, action) DO UPDATE SET"
            " rpm = excluded.rpm, daily = excluded.daily, burst = excluded.burst,"
            " updated_at = excluded.updated_at",
            (
                connector,
                action,
                values["rpm"],
                values["daily"],
                values["burst"],
                self.now().isoformat(),
            ),
        )
        self.conn.commit()
        obs.audit(
            self.conn,
            "connector.quota_configured",
            actor=actor,
            target="{}:{}".format(connector, action),
            detail=dict(values),
        )
        return self.limits(connector, action)

    def seed_from_manifest(
        self,
        manifest: Dict[str, Any],
        *,
        actions: Optional[Iterable[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Seed quotas from a connector manifest; a raise is refused, not applied."""
        if not isinstance(manifest, dict):
            raise ValidationError("connector governor: a manifest mapping is required")
        connector = manifest.get("id")
        if not isinstance(connector, str) or not connector.strip():
            raise ValidationError("connector governor: manifest has no id")
        connector = connector.strip()
        declared = [
            item.get("name")
            for item in manifest.get("actions") or []
            if isinstance(item, dict) and item.get("name")
        ]
        names = [str(name) for name in (declared if actions is None else actions)]
        if not names:
            raise ValidationError(
                "connector governor: {} declares no actions".format(connector)
            )
        for name in names:
            if name not in declared:
                raise ValidationError(
                    "connector governor: {} has no action {!r}".format(connector, name)
                )
        limits = manifest.get("rate_limits")
        if limits is not None and not isinstance(limits, dict):
            raise ValidationError(
                "connector governor: {} rate_limits must be a mapping".format(connector)
            )
        limits = limits or {}
        defaults = self.defaults()
        rpm = limits.get("requests_per_minute", defaults["rpm"])
        daily = limits.get("requests_per_day", defaults["daily"])
        if "burst" in limits:
            burst = limits["burst"]
        else:
            burst = DEFAULT_BURST
            if isinstance(rpm, int) and not isinstance(rpm, bool) and rpm < burst:
                burst = rpm
        values = self._validated(
            "connector governor: {} rate_limits".format(connector),
            rpm,
            daily,
            burst,
        )
        now = self.now().isoformat()
        results: List[Dict[str, Any]] = []
        for name in names:
            row = self._row(connector, name)
            if row is None:
                self.conn.execute(
                    "INSERT INTO connector_limits"
                    "(connector, action, rpm, daily, burst, retry_after, updated_at)"
                    " VALUES(?, ?, ?, ?, ?, '', ?)",
                    (
                        connector,
                        name,
                        values["rpm"],
                        values["daily"],
                        values["burst"],
                        now,
                    ),
                )
                effective = dict(values)
                kept = False
            else:
                stored = {
                    "rpm": int(row["rpm"]),
                    "daily": int(row["daily"]),
                    "burst": int(row["burst"]),
                }
                raises = any(values[key] > stored[key] for key in stored)
                if raises:
                    logger.warning(
                        "connector governor: %s/%s tried to raise its own quota;"
                        " stored limits kept",
                        connector,
                        name,
                    )
                    effective = stored
                    kept = True
                else:
                    self.conn.execute(
                        "UPDATE connector_limits SET rpm = ?, daily = ?, burst = ?,"
                        " updated_at = ? WHERE connector = ? AND action = ?",
                        (
                            values["rpm"],
                            values["daily"],
                            values["burst"],
                            now,
                            connector,
                            name,
                        ),
                    )
                    effective = dict(values)
                    kept = False
            entry: Dict[str, Any] = {"connector": connector, "action": name}
            entry.update(effective)
            entry["kept"] = kept
            results.append(entry)
        self.conn.commit()
        return results

    # -- decisions ---------------------------------------------------------

    def acquire(
        self,
        connector: str,
        action: str,
        *,
        lane: str = BACKGROUND,
        count: int = 1,
        dry_run: bool = False,
    ) -> Decision:
        connector, action = self._names(connector, action)
        if lane not in LANES:
            raise ValidationError(
                "connector governor: unknown lane {!r}; expected {} or {}".format(
                    lane, INTERACTIVE, BACKGROUND
                )
            )
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValidationError(
                "connector governor: count must be a positive integer"
            )
        limits = self.limits(connector, action)
        try:
            return self._decide(
                connector, action, lane=lane, count=count, dry_run=dry_run, limits=limits
            )
        except sqlite3.Error as exc:
            logger.warning(
                "connector governor unavailable for %s/%s: %s", connector, action, exc
            )
            raise EgressDenied(
                "connector governor unavailable for {}/{}: {}".format(
                    connector, action, exc
                ),
                reason="governor_unavailable",
            ) from exc

    def _decide(
        self,
        connector: str,
        action: str,
        *,
        lane: str,
        count: int,
        dry_run: bool,
        limits: Dict[str, Any],
    ) -> Decision:
        now = self.now()
        window, day_window = self.window_keys(now)
        minute_count = self._read_count(connector, action, window)
        daily_count = self._read_count(connector, action, day_window)
        decision = Decision(
            allowed=False,
            connector=connector,
            action=action,
            lane=lane,
            rpm=limits["rpm"],
            burst=limits["burst"],
            daily=limits["daily"],
            minute_count=minute_count,
            daily_count=daily_count,
            window=window,
            day_window=day_window,
        )
        deadline = _from_iso(limits.get("retry_after", ""))
        if deadline is not None and now < deadline:
            decision.reason = "retry_after"
            decision.retry_after_ms = int((deadline - now).total_seconds() * 1000)
            return self._deny(decision)
        if daily_count + count > limits["daily"]:
            decision.reason = "daily_quota"
            return self._deny(decision)
        cap = limits["rpm"] + (limits["burst"] if lane == INTERACTIVE else 0)
        if minute_count + count > cap:
            decision.reason = "minute_quota"
            return self._deny(decision)
        if not dry_run:
            self._charge(connector, action, window, day_window, count)
            obs.incr(self.conn, "connector.quota_used", count)
        decision.allowed = True
        if not dry_run:
            # A dry run reports the window as it stands: `--explain` must not
            # claim that a slot was spent.
            decision.minute_count = minute_count + count
            decision.daily_count = daily_count + count
        return decision

    def _read_count(self, connector: str, action: str, key: str) -> int:
        row = self.conn.execute(
            "SELECT count FROM connector_usage"
            " WHERE connector = ? AND action = ? AND window_start = ?",
            (connector, action, key),
        ).fetchone()
        if row is None:
            return 0
        try:
            value = int(row["count"])
        except (TypeError, ValueError):
            value = -1
        if value < 0:
            logger.warning(
                "connector governor: corrupt usage state for %s/%s at %s;"
                " resetting this window",
                connector,
                action,
                key,
            )
            self.conn.execute(
                "DELETE FROM connector_usage"
                " WHERE connector = ? AND action = ? AND window_start = ?",
                (connector, action, key),
            )
            self.conn.commit()
            return 0
        return value

    def _charge(
        self,
        connector: str,
        action: str,
        window: str,
        day_window: str,
        count: int,
    ) -> None:
        for key in (window, day_window):
            self.conn.execute(
                "INSERT INTO connector_usage(connector, action, window_start, count)"
                " VALUES(?, ?, ?, ?)"
                " ON CONFLICT(connector, action, window_start)"
                " DO UPDATE SET count = count + excluded.count",
                (connector, action, key, count),
            )
        self.conn.commit()

    def _deny(self, decision: Decision) -> Decision:
        obs.incr(self.conn, "connector.rate_limited")
        if decision.reason == "minute_quota" and decision.lane == INTERACTIVE:
            obs.incr(self.conn, "connector.burst_rejections")
        if decision.reason == "retry_after" and decision.retry_after_ms:
            obs.incr(self.conn, "connector.governor_wait_ms", decision.retry_after_ms)
        self._audit_once(decision)
        return decision

    def _audit_once(self, decision: Decision) -> None:
        marker = "a:{}:{}:{}".format(
            decision.reason, decision.window, decision.action
        )
        try:
            cursor = self.conn.execute(
                "INSERT OR IGNORE INTO connector_usage"
                "(connector, action, window_start, count) VALUES(?, ?, ?, 1)",
                (decision.connector, decision.action, marker),
            )
            inserted = cursor.rowcount > 0
            self.conn.commit()
        except sqlite3.Error:
            inserted = False
        if not inserted:
            return
        obs.audit(
            self.conn,
            AUDIT_ACTION,
            actor="connector",
            target="{}:{}".format(decision.connector, decision.action),
            detail={
                "reason": decision.reason,
                "lane": decision.lane,
                "rpm": decision.rpm,
                "daily": decision.daily,
                "burst": decision.burst,
                "minute_count": decision.minute_count,
                "daily_count": decision.daily_count,
                "window": decision.window,
            },
        )

    def require(
        self,
        connector: str,
        action: str,
        *,
        lane: str = BACKGROUND,
        count: int = 1,
    ) -> Decision:
        decision = self.acquire(connector, action, lane=lane, count=count)
        if not decision.allowed:
            raise EgressDenied(
                "connector rate limit: {}/{} {} (reason {}, window {})".format(
                    connector, action, decision.lane, decision.reason, decision.window
                ),
                reason=decision.reason,
            )
        return decision

    def explain(
        self,
        connector: str,
        action: str,
        *,
        lane: str = BACKGROUND,
    ) -> Dict[str, Any]:
        decision = self.acquire(connector, action, lane=lane, dry_run=True)
        document = decision.as_dict()
        document["hint"] = _HINTS.get(decision.reason, _HINTS[""])
        return document

    def observe_headers(
        self,
        connector: str,
        action: str,
        headers: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Persist a provider backoff and report the parsed rate-limit headers."""
        connector, action = self._names(connector, action)
        if not isinstance(headers, dict):
            raise ValidationError("connector governor: headers must be a mapping")
        lowered = {str(key).lower(): value for key, value in headers.items()}
        retry_after = parse_retry_after(lowered.get("retry-after"))
        remaining = _bounded_int(lowered.get("x-ratelimit-remaining"))
        limit = _bounded_int(lowered.get("x-ratelimit-limit"))
        self.limits(connector, action)
        deadline = ""
        if retry_after:
            deadline = (self.now() + timedelta(seconds=retry_after)).isoformat()
        self.conn.execute(
            "UPDATE connector_limits SET retry_after = ?, updated_at = ?"
            " WHERE connector = ? AND action = ?",
            (deadline, self.now().isoformat(), connector, action),
        )
        self.conn.commit()
        return {
            "connector": connector,
            "action": action,
            "retry_after": retry_after,
            "remaining": remaining,
            "limit": limit,
        }


def list_limits(
    conn: sqlite3.Connection, connector: Optional[str] = None
) -> List[Dict[str, Any]]:
    governor = ConnectorGovernor(conn)
    if connector:
        from . import connectors as connector_registry

        spec = connector_registry.get_connector(connector)
        return [governor.limits(connector, item["name"]) for item in spec.actions]
    rows = conn.execute(
        "SELECT connector, action FROM connector_limits ORDER BY connector, action"
    ).fetchall()
    return [governor.limits(row["connector"], row["action"]) for row in rows]


def explain(
    conn: sqlite3.Connection,
    connector: str,
    action: str,
    *,
    lane: str = BACKGROUND,
) -> Dict[str, Any]:
    return ConnectorGovernor(conn).explain(connector, action, lane=lane)

"""Operational controls: feature flags, the kill switch, and safe mode.

Three sibling slices of ``#121`` (G03) share one property: the state is
durable, audited, and read by the runtime gate instead of by ad-hoc
``settings`` reads scattered through the code.  Folding them into one module
keeps the read path for the gate short enough to audit at a glance:

* ``flag_enabled`` -- a documented default table; an unknown name is off and
  never raises, so a typo cannot gate a feature *on*.
* ``frozen`` -- the kill switch.  ``all`` subsumes every scope; enforcement
  happens in the runtime gate, the scheduler, sync, and the connector/MCP
  entry points, not in the CLI that flips it.
* ``safe_mode_enabled`` -- local-only mode.  It forces ``model.egress`` to
  ``local_only`` and refuses connectors, webhooks, MCP, and partial sync.

Every transition writes one ``obs.audit`` row naming the actor and the old and
new value; nothing here needs network access.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from . import obs
from .db import get_setting, set_setting
from .errors import PolicyDeniedError, ValidationError

# Documented defaults.  A flag whose owning issue has not landed evaluates to
# its default (off) and its row is only written when someone changes it.
FLAG_DEFAULTS: Dict[str, bool] = {
    "policy_v2": False,
    "crdt_sync": False,
    "bandit_proactivity": False,
    "local_model": False,
}

FREEZE_SCOPES = ("external", "proactivity", "sync", "all")

SAFE_MODE_SETTING = "safe_mode"
SAFE_MODE_EGRESS_BEFORE = "safe_mode.egress_before"
SAFE_MODE_ON = "1"
SAFE_MODE_OFF = "0"

# Auto-freeze (#121 slice 6).  A trigger is armed by a documented threshold pair
# in ``settings``: ``controls.auto_freeze.<trigger>.threshold`` and ``.window_seconds``.
# All three triggers the slice names are wired: ``breaker_storm`` counts the
# durable ``breaker.opened`` rows, while repeated auth failures and ledger tamper
# are counted from the rows the recorders below persist (#407).
AUTO_FREEZE_PREFIX = "controls.auto_freeze"
AUTO_FREEZE_TRIGGERS = ("breaker_storm", "auth_failure", "ledger_tamper")
AUTO_FREEZE_DEFAULTS: Dict[str, Dict[str, int]] = {
    "breaker_storm": {"threshold": 3, "window_seconds": 300},
    "auth_failure": {"threshold": 5, "window_seconds": 300},
    # One detected tamper is already an incident: there is no benign rate of a
    # run body that no longer matches its stored hash.
    "ledger_tamper": {"threshold": 1, "window_seconds": 300},
}
AUTO_FREEZE_REASON_PREFIX = "auto_freeze:"
AUTO_FREEZE_SCOPE = "external"
# The audit action each trigger counts (#407).  Declared before the recorder
# functions below so ``auto_freeze_status``/``/metrics`` read one fixed map.
AUTH_FAILED_ACTION = "ops.auth_failed"
LEDGER_TAMPER_ACTION = "ops.ledger_tamper"
# The deduped audit row above is one row per (surface, second), so it cannot
# count a credential spray.  ``control_counters`` carries the attempt total per
# second instead; the auth trigger reads this key (#407 finding 1).
AUTH_FAILURE_COUNTER = "auth_failure.attempts"
# The operator-facing name and the audit action each wired trigger counts.  Both
# maps are fixed by code, never by settings or rows: a metric label or a banner
# line must not be able to grow a new value from stored data (#406).
AUTO_FREEZE_TRIGGER_LABELS: Dict[str, str] = {
    "breaker_storm": "breaker storm",
    "auth_failure": "repeated auth failures",
    "ledger_tamper": "ledger tamper",
}
AUTO_FREEZE_TRIGGER_ACTIONS: Dict[str, str] = {
    "breaker_storm": "breaker.opened",
    "auth_failure": AUTH_FAILED_ACTION,
    "ledger_tamper": LEDGER_TAMPER_ACTION,
}


def _now() -> str:
    from .ledger import utc_now

    return utc_now()


class ControlStateUnavailable(RuntimeError):
    """The controls state could not be read, so "off" would be a guess.

    A missing table on a pre-controls schema is "off by design"; every other
    read fault — a lock, an I/O error, a corrupt file — is unknown state, and
    the gate must treat an unknown kill switch as engaged.
    """


def _missing_controls_table(exc: sqlite3.Error) -> bool:
    return "no such table" in str(exc).lower()


# The controls tables arrive with migration v31. Below it a missing table is the
# documented pre-controls "off"; at or above it the table is part of the schema,
# so its absence is corrupt state and must fail closed.
CONTROLS_SCHEMA_VERSION = 31


def _schema_has_controls(conn: sqlite3.Connection) -> bool:
    """True when the store is new enough that the controls tables must exist.

    A schema-version read that itself faults cannot prove the pre-controls case,
    so it counts as "must exist": unreadable is never permission.
    """
    from . import migrations

    try:
        return migrations.current_version(conn) >= CONTROLS_SCHEMA_VERSION
    except sqlite3.Error:
        return True


def _truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def _enabled(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return _truthy(str(value))


# --------------------------------------------------------------------------- flags


def flag_default(name: str) -> bool:
    """The documented default of ``name``; unknown names are off."""
    return FLAG_DEFAULTS.get(name, False)


def list_flags(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Every documented flag plus stored rows, with the effective value."""
    stored = {
        row["name"]: row
        for row in conn.execute("SELECT name, enabled, scope, updated_at, updated_by FROM flags")
    }
    names = sorted(set(FLAG_DEFAULTS) | set(stored))
    items = []
    for name in names:
        row = stored.get(name)
        items.append(
            {
                "name": name,
                "enabled": _enabled(row["enabled"]) if row is not None else flag_default(name),
                "default": flag_default(name),
                "scope": row["scope"] if row is not None else None,
                "updated_at": row["updated_at"] if row is not None else None,
                "updated_by": row["updated_by"] if row is not None else None,
            }
        )
    return items


def flag_enabled(conn: sqlite3.Connection, name: str) -> bool:
    """Evaluate ``name``; an unknown flag is off and never raises.

    A missing ``flags`` table (a CLI that runs before the base schema) is also
    "off": the gate must not fail *open* because the schema is older than this
    module, and it must not crash the caller either.
    """
    if not isinstance(name, str) or not name:
        return False
    try:
        row = conn.execute("SELECT enabled FROM flags WHERE name = ?", (name,)).fetchone()
    except sqlite3.OperationalError:
        return flag_default(name)
    if row is None:
        return flag_default(name)
    return _enabled(row["enabled"])


def _previous_flag(conn: sqlite3.Connection, name: str) -> Optional[Dict[str, Any]]:
    try:
        row = conn.execute(
            "SELECT enabled, scope FROM flags WHERE name = ?", (name,)
        ).fetchone()
    except sqlite3.OperationalError:
        return None
    if row is None:
        return None
    return {"enabled": _enabled(row["enabled"]), "scope": row["scope"], "stored": True}


def set_flag(
    conn: sqlite3.Connection,
    name: str,
    enabled: bool,
    actor: str = "user",
    scope: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist one flag and audit the old/new value.  Any name is accepted."""
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("flag name must be a non-empty string")
    name = name.strip()
    before = _previous_flag(conn, name)
    old = before["enabled"] if before is not None else flag_default(name)
    conn.execute(
        """
        INSERT INTO flags(name, enabled, scope, updated_at, updated_by)
        VALUES(?, ?, ?, ?, ?)
        ON CONFLICT(name) DO UPDATE SET
            enabled = excluded.enabled,
            scope = excluded.scope,
            updated_at = excluded.updated_at,
            updated_by = excluded.updated_by
        """,
        (name, 1 if enabled else 0, scope, _now(), actor),
    )
    obs.audit(
        conn,
        "flag.set",
        actor=actor,
        target=name,
        detail={"old": old, "new": bool(enabled), "scope": scope},
    )
    return {"name": name, "enabled": bool(enabled), "was": old, "scope": scope}


def reset_flag(conn: sqlite3.Connection, name: str, actor: str = "user") -> Dict[str, Any]:
    """Return ``name`` to its documented default, dropping the stored row."""
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("flag name must be a non-empty string")
    name = name.strip()
    before = _previous_flag(conn, name)
    if before is not None:
        conn.execute("DELETE FROM flags WHERE name = ?", (name,))
    old = before["enabled"] if before is not None else flag_default(name)
    observed = _now()
    obs.audit(
        conn,
        "flag.reset",
        actor=actor,
        target=name,
        detail={
            "old": old,
            "new": flag_default(name),
            "stored_before": bool(before),
            "observed_at": observed,
        },
    )
    _touch_flags_metric(conn)
    return {
        "name": name,
        "enabled": flag_default(name),
        "was": old,
        "default": flag_default(name),
    }


def _touch_flags_metric(conn: sqlite3.Connection) -> None:
    try:
        obs.set_metric(conn, "flags.enabled", float(sum(1 for item in list_flags(conn) if item["enabled"])))
    except sqlite3.OperationalError:
        # Metrics are a courtesy on the read path; a schema that predates the
        # metrics table must not turn a flag reset into an error.
        pass


# -------------------------------------------------------------------------- freeze


def _active_freezes(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    try:
        rows = conn.execute(
            "SELECT id, scope, reason, created_at, cleared_at, cleared_by FROM freezes "
            "WHERE cleared_at IS NULL ORDER BY created_at"
        ).fetchall()
    except sqlite3.Error as exc:
        if _missing_controls_table(exc) and not _schema_has_controls(conn):
            # Pre-controls schema: no freezes table is documented "not frozen".
            # On a v31 store the table must exist, so absence is corrupt state.
            return []
        raise ControlStateUnavailable("freeze state unreadable: {}".format(exc)) from exc
    return [dict(row) for row in rows]


def freeze(
    conn: sqlite3.Connection,
    scope: str,
    reason: str,
    actor: str = "user",
) -> Dict[str, Any]:
    """Set the kill switch for ``scope``; a reason is required."""
    if scope not in FREEZE_SCOPES:
        raise ValidationError(
            "unknown freeze scope {!r} (choose: {})".format(scope, ", ".join(FREEZE_SCOPES))
        )
    reason = (reason or "").strip()
    if not reason:
        raise ValidationError("a freeze needs a reason")
    existing = [item for item in _active_freezes(conn) if item["scope"] == scope]
    if existing:
        return {"scope": scope, "state": "already_frozen", "freeze": existing[0]}
    from uuid import uuid4

    freeze_id = uuid4().hex
    created = _now()
    conn.execute(
        "INSERT INTO freezes(id, scope, reason, created_at) VALUES(?, ?, ?, ?)",
        (freeze_id, scope, reason, created),
    )
    obs.audit(
        conn,
        "freeze.set",
        actor=actor,
        target=scope,
        detail={"reason": reason, "freeze_id": freeze_id},
    )
    _touch_freeze_metrics(conn)
    return {"scope": scope, "state": "frozen", "freeze_id": freeze_id, "reason": reason}


def unfreeze(conn: sqlite3.Connection, scope: str = "all", actor: str = "user") -> Dict[str, Any]:
    """Clear one scope, or every scope when ``scope='all'``."""
    if scope not in FREEZE_SCOPES:
        raise ValidationError(
            "unknown freeze scope {!r} (choose: {})".format(scope, ", ".join(FREEZE_SCOPES))
        )
    active = _active_freezes(conn)
    targets = active if scope == "all" else [item for item in active if item["scope"] == scope]
    cleared_at = _now()
    for item in targets:
        conn.execute(
            "UPDATE freezes SET cleared_at = ?, cleared_by = ? WHERE id = ? AND cleared_at IS NULL",
            (cleared_at, actor, item["id"]),
        )
    obs.audit(
        conn,
        "freeze.clear",
        actor=actor,
        target=scope,
        detail={"cleared": [item["scope"] for item in targets]},
    )
    _touch_freeze_metrics(conn)
    return {"scope": scope, "cleared": [item["scope"] for item in targets], "cleared_at": cleared_at}


def active_freezes(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    return _active_freezes(conn)


def frozen(conn: sqlite3.Connection, scope: str = "external") -> bool:
    """True when ``scope`` (or ``all``) is frozen.  Never raises.

    A read that faults is reported frozen, not unfrozen: the kill switch fails
    closed, so a lock or a corrupt table cannot open a scope it cannot see.
    """
    try:
        freezes = _active_freezes(conn)
    except (ControlStateUnavailable, sqlite3.Error) as exc:
        obs.get_logger(__name__).warning(
            "controls unreadable; treating %s as frozen: %s", scope, exc
        )
        return True
    if scope == "all":
        return bool(freezes)
    return any(item["scope"] in (scope, "all") for item in freezes)


def _touch_freeze_metrics(conn: sqlite3.Connection) -> None:
    try:
        obs.set_metric(conn, "freeze.active_scopes", float(len(_active_freezes(conn))))
    except (ControlStateUnavailable, sqlite3.Error):
        pass


# ---------------------------------------------------------------- auto-freeze


def auto_freeze_settings(conn: sqlite3.Connection, trigger: str) -> Dict[str, int]:
    """The documented ``threshold``/``window_seconds`` pair for ``trigger``.

    Both come from ``settings`` and both fall back to the table below when the
    row is missing, unparseable, or below one: a typo arms the documented
    threshold, never an accidental zero that would freeze on the first event.
    """
    if trigger not in AUTO_FREEZE_TRIGGERS:
        raise ValidationError(
            "unknown auto-freeze trigger {!r} (choose: {})".format(
                trigger, ", ".join(AUTO_FREEZE_TRIGGERS)
            )
        )
    resolved = dict(AUTO_FREEZE_DEFAULTS[trigger])
    for name in ("threshold", "window_seconds"):
        raw = get_setting(conn, "{}.{}.{}".format(AUTO_FREEZE_PREFIX, trigger, name))
        if raw is None:
            continue
        try:
            value = int(str(raw).strip())
        except (TypeError, ValueError):
            continue
        if value >= 1:
            resolved[name] = value
    return resolved


def recent_event_count(
    conn: sqlite3.Connection,
    action: str,
    window_seconds: int,
    now: Optional[str] = None,
) -> int:
    """How many ``action`` audit rows landed in the last ``window_seconds``."""
    reference = now or _now()
    cutoff = (
        datetime.fromisoformat(reference) - timedelta(seconds=int(window_seconds))
    ).isoformat()
    row = conn.execute(
        "SELECT COUNT(*) FROM audit WHERE action = ? AND ts >= ?", (action, cutoff)
    ).fetchone()
    return int(row[0])


def _counter_second(now: Optional[str]) -> str:
    """The whole second a counter bucket and the deduped row share (no offset)."""
    return (now or _now())[:19]


def _counter_cutoff(window_seconds: int, now: Optional[str]) -> str:
    reference = _counter_second(now)
    return (
        datetime.fromisoformat(reference) - timedelta(seconds=int(window_seconds))
    ).isoformat()


def record_counter(
    conn: sqlite3.Connection,
    name: str,
    now: Optional[str] = None,
    amount: int = 1,
) -> int:
    """Add ``amount`` to the durable per-second counter ``name``.

    The row is ``(name, bucket, value)`` and the upsert is atomic, so a burst
    of rejected credentials in one second is one row with the full total.  The
    caller owns the transaction: the counter and the deduped audit row commit
    together, and a fault rolls both back.
    """
    bucket = _counter_second(now)
    conn.execute(
        "INSERT INTO control_counters(name, bucket, value) VALUES(?, ?, ?) "
        "ON CONFLICT(name, bucket) DO UPDATE SET value = value + excluded.value",
        (name, bucket, int(amount)),
    )
    row = conn.execute(
        "SELECT value FROM control_counters WHERE name = ? AND bucket = ?",
        (name, bucket),
    ).fetchone()
    return int(row[0])


def prune_counter(
    conn: sqlite3.Connection,
    name: str,
    window_seconds: int,
    now: Optional[str] = None,
) -> None:
    """Drop buckets that can no longer contribute to the window.

    Bounds the table to one row per second inside the window instead of one row
    per second forever.  The caller owns the transaction.
    """
    conn.execute(
        "DELETE FROM control_counters WHERE name = ? AND bucket < ?",
        (name, _counter_cutoff(window_seconds, now)),
    )


def recent_counter_total(
    conn: sqlite3.Connection,
    name: str,
    window_seconds: int,
    now: Optional[str] = None,
) -> int:
    """The durable attempt total for ``name`` inside ``window_seconds``."""
    row = conn.execute(
        "SELECT COALESCE(SUM(value), 0) FROM control_counters "
        "WHERE name = ? AND bucket >= ?",
        (name, _counter_cutoff(window_seconds, now)),
    ).fetchone()
    return int(row[0])


def auto_freeze_observed(
    conn: sqlite3.Connection,
    trigger: str,
    window_seconds: int,
    now: Optional[str] = None,
) -> int:
    """What a trigger counts in the window.

    The auth trigger counts rejected credentials, not deduped rows: the audit
    row is one per second for the chain, while the counter sees every attempt.
    ``max`` keeps counts written before the counter existed visible.  The other
    triggers still count their audit rows.
    """
    rows = recent_event_count(
        conn, AUTO_FREEZE_TRIGGER_ACTIONS[trigger], window_seconds, now=now
    )
    if trigger != "auth_failure":
        return rows
    return max(rows, recent_counter_total(conn, AUTH_FAILURE_COUNTER, window_seconds, now=now))


def auto_freeze_trigger(reason: Optional[str]) -> Optional[str]:
    """The trigger named by an auto-freeze reason, or ``None`` for prose."""
    if not isinstance(reason, str) or not reason.startswith(AUTO_FREEZE_REASON_PREFIX):
        return None
    trigger = reason[len(AUTO_FREEZE_REASON_PREFIX) :]
    return trigger if trigger in AUTO_FREEZE_TRIGGERS else None


def auto_freeze(
    conn: sqlite3.Connection,
    trigger: str,
    observed: int,
) -> Dict[str, Any]:
    """Freeze ``external`` for ``trigger`` and tell a human once.

    While any freeze is active nothing new is written: the scopes are already
    closed, a second row would duplicate the record, and the single
    notification is the "notify once, stay frozen" promise.  Clearing is a
    human action (``unfreeze``); the next episode freezes again.
    """
    if trigger not in AUTO_FREEZE_TRIGGERS:
        raise ValidationError(
            "unknown auto-freeze trigger {!r} (choose: {})".format(
                trigger, ", ".join(AUTO_FREEZE_TRIGGERS)
            )
        )
    settings = auto_freeze_settings(conn, trigger)
    observed = int(observed)
    existing = _active_freezes(conn)
    if existing:
        return {
            "scope": AUTO_FREEZE_SCOPE,
            "state": "already_frozen",
            "trigger": trigger,
            "freeze": existing[0],
        }
    from uuid import uuid4

    freeze_id = uuid4().hex
    created = _now()
    reason = "{}{}".format(AUTO_FREEZE_REASON_PREFIX, trigger)
    # One unit: the freeze row, its audit row, and the notification.  The audit
    # insert must not commit on its own, or a rejected notification leaves a
    # freeze that no record explains; a failure rolls the freeze row back with
    # it instead.  A savepoint keeps any transaction the caller already opened.
    conn.execute("SAVEPOINT auto_freeze")
    try:
        conn.execute(
            "INSERT INTO freezes(id, scope, reason, created_at) VALUES(?, ?, ?, ?)",
            (freeze_id, AUTO_FREEZE_SCOPE, reason, created),
        )
        obs.audit(
            conn,
            "ops.auto_freeze",
            actor="system",
            target=AUTO_FREEZE_SCOPE,
            detail={
                "trigger": trigger,
                "observed": observed,
                "threshold": settings["threshold"],
                "window_seconds": settings["window_seconds"],
                "freeze_id": freeze_id,
            },
            commit=False,
        )
        conn.execute(
            "INSERT INTO notifications(id, ts, kind, title, body, status) "
            "VALUES(?, ?, ?, ?, ?, ?)",
            (
                uuid4().hex,
                created,
                "auto_freeze",
                "Auto-freeze: {}".format(trigger),
                "{} events crossed the threshold of {} in {}s; {} scope is frozen "
                "until you clear it with `dt unfreeze`".format(
                    observed,
                    settings["threshold"],
                    settings["window_seconds"],
                    AUTO_FREEZE_SCOPE,
                ),
                "queued",
            ),
        )
    except BaseException:
        conn.execute("ROLLBACK TO SAVEPOINT auto_freeze")
        conn.execute("RELEASE SAVEPOINT auto_freeze")
        raise
    conn.execute("RELEASE SAVEPOINT auto_freeze")
    obs.incr(conn, "ops.auto_freeze")
    _touch_freeze_metrics(conn)
    return {
        "scope": AUTO_FREEZE_SCOPE,
        "state": "frozen",
        "trigger": trigger,
        "freeze_id": freeze_id,
        "reason": reason,
    }


def maybe_auto_freeze(
    conn: sqlite3.Connection, trigger: str, observed: int
) -> Optional[Dict[str, Any]]:
    """Freeze only once ``observed`` reaches the documented threshold."""
    settings = auto_freeze_settings(conn, trigger)
    if int(observed) < settings["threshold"]:
        return None
    return auto_freeze(conn, trigger, observed)


def auto_freeze_label(trigger: str) -> str:
    """The fixed operator-facing name of ``trigger`` (never stored data)."""
    return AUTO_FREEZE_TRIGGER_LABELS.get(trigger, trigger)


def record_auth_failure(
    conn: sqlite3.Connection,
    target: str,
    reason: str,
    now: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Persist one rejected credential check and feed the auto-freeze counter.

    ``target`` is the surface that rejected the credential (``api`` or
    ``webhook:<source>``) and ``reason`` is the error code; the presented token
    or secret is never part of the row.  Rejections inside the same second on
    the same surface collapse into the row already written for that second: the
    audit chain is append-only, so a credential spray must not append one row
    per attempt.  The durable ``control_counters`` row for that second carries
    the attempt total instead, and the auth trigger reads it, so a burst of
    *credentials* (not a burst of seconds) reaches the threshold (#407).

    A freeze-state fault is not swallowed: it propagates so the caller refuses
    the operation instead of pretending the counter was fed (#407 AC8).
    """
    moment = _counter_second(now)
    settings = auto_freeze_settings(conn, "auth_failure")
    # One unit: the attempt counter and the deduped chain row commit together.
    # A burst increments the counter every time while the audit row stays one
    # per (surface, second), so the freeze sees attempts and the chain stays
    # append-only.  A savepoint keeps any transaction the caller already opened.
    conn.execute("SAVEPOINT record_auth_failure")
    try:
        record_counter(conn, AUTH_FAILURE_COUNTER, now=moment)
        existing = conn.execute(
            "SELECT 1 FROM audit WHERE action = ? AND target = ? "
            "AND substr(ts, 1, 19) = ? LIMIT 1",
            (AUTH_FAILED_ACTION, target, moment),
        ).fetchone()
        if existing is None:
            obs.audit(
                conn,
                AUTH_FAILED_ACTION,
                actor="system",
                target=target,
                detail={
                    "reason": reason,
                    "counter": AUTH_FAILURE_COUNTER,
                    "bucket": moment,
                },
                ts=moment,
                commit=False,
            )
        prune_counter(
            conn, AUTH_FAILURE_COUNTER, settings["window_seconds"], now=moment
        )
    except BaseException:
        conn.execute("ROLLBACK TO SAVEPOINT record_auth_failure")
        conn.execute("RELEASE SAVEPOINT record_auth_failure")
        raise
    conn.execute("RELEASE SAVEPOINT record_auth_failure")
    observed = auto_freeze_observed(
        conn, "auth_failure", settings["window_seconds"], now=moment
    )
    return maybe_auto_freeze(conn, "auth_failure", observed)


def record_ledger_tamper(
    conn: sqlite3.Connection,
    run_id: str,
    first_bad: Dict[str, Any],
    now: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Persist one detected ledger tamper and feed the auto-freeze counter.

    Deduped per ``(run_id, first_bad_seq)``: verifying the same damaged run
    again is the same detection, not a second one, so it adds no row and no
    count.  A tamper at a different step is a new detection.

    A caller that hands over a ``first_bad`` without a numeric ``seq`` gets a
    ``ValidationError`` naming the value: the alternative is a ``TypeError``
    escaping a verification path without saying which row was wrong.
    """
    raw_seq = first_bad.get("seq") if isinstance(first_bad, dict) else None
    try:
        seq = int(raw_seq)
    except (TypeError, ValueError):
        raise ValidationError(
            "ledger tamper detail has no numeric seq: {!r}".format(raw_seq)
        )
    target = "run:{}".format(run_id)
    recorded = False
    for row in conn.execute(
        "SELECT detail FROM audit WHERE action = ? AND target = ?",
        (LEDGER_TAMPER_ACTION, target),
    ).fetchall():
        raw = row[0]
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                continue
        if (
            isinstance(raw, dict)
            and raw.get("run_id") == run_id
            and raw.get("first_bad_seq") == seq
        ):
            recorded = True
            break
    if not recorded:
        obs.audit(
            conn,
            LEDGER_TAMPER_ACTION,
            actor="system",
            target=target,
            detail={
                "run_id": run_id,
                "first_bad_seq": seq,
                "kind": first_bad.get("kind"),
                "expected": first_bad.get("expected"),
                "actual": first_bad.get("actual"),
            },
            ts=(now or _now())[:19],
        )
    settings = auto_freeze_settings(conn, "ledger_tamper")
    observed = recent_event_count(
        conn, LEDGER_TAMPER_ACTION, settings["window_seconds"]
    )
    return maybe_auto_freeze(conn, "ledger_tamper", observed)


def _auto_freeze_details(conn: sqlite3.Connection) -> Dict[str, Dict[str, Any]]:
    """The ``ops.auto_freeze`` audit details, keyed by ``freeze_id``.

    The row is the durable episode record; the detail carries the numbers the
    freeze saw.  A malformed or missing detail is skipped, not raised: this is a
    read surface, and the health probe must not fail because one row is odd.
    """
    details: Dict[str, Dict[str, Any]] = {}
    try:
        rows = conn.execute(
            "SELECT detail FROM audit WHERE action = ? ORDER BY ts DESC",
            ("ops.auto_freeze",),
        ).fetchall()
    except sqlite3.Error as exc:
        raise ControlStateUnavailable(
            "auto-freeze audit unreadable: {}".format(exc)
        ) from exc
    for row in rows:
        raw = row["detail"] if not isinstance(row, tuple) else row[0]
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                continue
        if not isinstance(raw, dict):
            continue
        freeze_id = raw.get("freeze_id")
        if isinstance(freeze_id, str) and freeze_id not in details:
            details[freeze_id] = raw
    return details


def auto_freeze_totals(conn: sqlite3.Connection) -> Dict[str, int]:
    """How many recorded auto-freeze episodes each wired trigger has.

    Monotonic because the audit row is immutable: a repeating storm while the
    scope is frozen writes nothing, so the count moves once per episode.
    """
    counts = {trigger: 0 for trigger in AUTO_FREEZE_TRIGGERS}
    try:
        rows = conn.execute(
            "SELECT detail FROM audit WHERE action = ?", ("ops.auto_freeze",)
        ).fetchall()
    except sqlite3.Error:
        return counts
    for row in rows:
        raw = row["detail"] if not isinstance(row, tuple) else row[0]
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                continue
        if isinstance(raw, dict):
            trigger = raw.get("trigger")
            if trigger in counts:
                counts[trigger] += 1
    return counts


def auto_freeze_status(conn: sqlite3.Connection) -> Dict[str, Any]:
    """The auto-freeze document behind ``/v1/health`` and the banner (#406).

    ``armed`` is the documented threshold pair plus the count in the window for
    every wired trigger; ``last`` is the newest recorded episode, active or
    cleared.  An unreadable store reads as empty instead of raising: the health
    probe keeps its own fail-closed document and this key must not fail it.
    """
    try:
        armed = []
        for trigger in AUTO_FREEZE_TRIGGERS:
            settings = auto_freeze_settings(conn, trigger)
            armed.append(
                {
                    "trigger": trigger,
                    "threshold": settings["threshold"],
                    "window_seconds": settings["window_seconds"],
                    "observed": auto_freeze_observed(
                        conn, trigger, settings["window_seconds"]
                    ),
                }
            )
        last = _last_auto_freeze(conn)
    except (ControlStateUnavailable, sqlite3.Error):
        return {"armed": [], "last": None}
    return {"armed": armed, "last": last}


def _detail_int(detail: Dict[str, Any], key: str) -> Optional[int]:
    """The detail's ``key`` when it is a real int, else ``None``.

    The rows are stored data: a key present with a string, a list, ``None`` or
    a bool is malformed, not a reason to raise out of the health probe (#406
    F1).  ``None`` tells the caller to fall back to the current settings pair.
    """
    value = detail.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _last_auto_freeze(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
    """The newest freeze row whose reason is a known auto-freeze trigger."""
    rows = conn.execute(
        "SELECT id, scope, reason, created_at, cleared_at, cleared_by FROM freezes "
        "ORDER BY created_at DESC, id DESC"
    ).fetchall()
    if not rows:
        return None
    details = _auto_freeze_details(conn)
    for row in rows:
        item = dict(row)
        trigger = auto_freeze_trigger(item["reason"])
        if trigger is None:
            continue
        detail = details.get(item["id"], {})
        settings = auto_freeze_settings(conn, trigger)
        observed = _detail_int(detail, "observed")
        threshold = _detail_int(detail, "threshold")
        window_seconds = _detail_int(detail, "window_seconds")
        return {
            "trigger": trigger,
            "observed": observed if observed is not None else 0,
            "threshold": threshold if threshold is not None else settings["threshold"],
            "window_seconds": (
                window_seconds
                if window_seconds is not None
                else settings["window_seconds"]
            ),
            "freeze_id": item["id"],
            "created_at": item["created_at"],
            "active": item["cleared_at"] is None,
        }
    return None


# ----------------------------------------------------------------------- safe mode


def _safe_mode_state(conn: sqlite3.Connection) -> bool:
    """The stored safe-mode flag, or ``ControlStateUnavailable`` on a read fault."""
    try:
        return _truthy(get_setting(conn, SAFE_MODE_SETTING, SAFE_MODE_OFF))
    except sqlite3.Error as exc:
        if _missing_controls_table(exc):
            return False
        raise ControlStateUnavailable("safe mode state unreadable: {}".format(exc)) from exc


def safe_mode_enabled(conn: sqlite3.Connection) -> bool:
    """True when local-only safe mode is on.  Never raises.

    An unreadable setting reads as on: the mode fails closed, so a fault cannot
    silently restore egress.
    """
    try:
        return _safe_mode_state(conn)
    except (ControlStateUnavailable, sqlite3.Error):
        return True


def safe_mode_egress_before(conn: sqlite3.Connection) -> Optional[str]:
    try:
        return get_setting(conn, SAFE_MODE_EGRESS_BEFORE, None)
    except sqlite3.OperationalError:
        return None


def enter_safe_mode(conn: sqlite3.Connection, actor: str = "user") -> Dict[str, Any]:
    """Force ``model.egress=local_only`` and remember what it was."""
    was_on = safe_mode_enabled(conn)
    egress_before = get_setting(conn, "model.egress", None)
    if not was_on:
        set_setting(conn, SAFE_MODE_EGRESS_BEFORE, egress_before or "")
        set_setting(conn, "model.egress", "local_only")
    set_setting(conn, SAFE_MODE_SETTING, SAFE_MODE_ON)
    obs.audit(
        conn,
        "safe_mode.enter",
        actor=actor,
        target="safe_mode",
        detail={"was_on": was_on, "egress_before": egress_before},
    )
    _touch_safe_mode_metric(conn)
    return {"safe_mode": True, "was_on": was_on, "egress_before": egress_before}


def leave_safe_mode(conn: sqlite3.Connection, actor: str = "user", confirm: bool = False) -> Dict[str, Any]:
    """Leave safe mode; ``confirm`` is required, and the old egress is restored."""
    if not confirm:
        raise ValidationError("leaving safe mode requires confirmation")
    was_on = safe_mode_enabled(conn)
    previous = safe_mode_egress_before(conn)
    if previous:
        set_setting(conn, "model.egress", previous)
    elif was_on:
        # A mode entered before this module stored the old value has no restore
        # target: drop the forced value rather than leave `local_only` behind.
        set_setting(conn, "model.egress", "allow")
    set_setting(conn, SAFE_MODE_SETTING, SAFE_MODE_OFF)
    set_setting(conn, SAFE_MODE_EGRESS_BEFORE, "")
    obs.audit(
        conn,
        "safe_mode.leave",
        actor=actor,
        target="safe_mode",
        detail={"was_on": was_on, "egress_restored": previous or "allow"},
    )
    _touch_safe_mode_metric(conn)
    return {"safe_mode": False, "was_on": was_on, "egress_restored": previous or "allow"}


def _touch_safe_mode_metric(conn: sqlite3.Connection) -> None:
    try:
        obs.set_metric(conn, "safe_mode.active", 1.0 if safe_mode_enabled(conn) else 0.0)
    except (ControlStateUnavailable, sqlite3.Error):
        pass


# ------------------------------------------------------------------- enforcement


def _matching_freezes(
    freezes: List[Dict[str, Any]], scope: str
) -> List[Dict[str, Any]]:
    if scope == "all":
        return list(freezes)
    return [item for item in freezes if item["scope"] in (scope, "all")]


def refuse_if_frozen(conn: sqlite3.Connection, scope: str, what: str) -> None:
    """Raise ``PolicyDeniedError`` when ``scope`` (or ``all``) is frozen.

    An unreadable freeze state refuses too: the caller cannot prove the scope is
    open, so the kill switch stays closed.
    """
    try:
        freezes = _active_freezes(conn)
    except (ControlStateUnavailable, sqlite3.Error) as exc:
        raise PolicyDeniedError(
            "{} is refused: the {} scope is frozen (controls unreadable: {})".format(
                what, scope, exc
            )
        ) from exc
    matching = _matching_freezes(freezes, scope)
    if not matching:
        return
    raise PolicyDeniedError(
        "{} is refused: the {} scope is frozen ({})".format(
            what, scope, matching[0]["reason"] or "no reason recorded"
        )
    )


def refuse_if_safe_mode(conn: sqlite3.Connection, what: str) -> None:
    """Raise ``PolicyDeniedError`` when local-only safe mode is on.

    An unreadable flag refuses as well: safe mode fails closed.
    """
    try:
        enabled = _safe_mode_state(conn)
    except (ControlStateUnavailable, sqlite3.Error) as exc:
        raise PolicyDeniedError(
            "{} is refused: safe mode is on (controls unreadable: {})".format(what, exc)
        ) from exc
    if enabled:
        raise PolicyDeniedError("{} is refused: safe mode is on".format(what))


def gate_denial(conn: sqlite3.Connection, scope: str = "external") -> Optional[str]:
    """The reason string the runtime gate should deny with, or ``None``.

    Kept as a string-returning helper so the gate can put the same sentence in
    its decision item that the refusal exception would carry.  A read that
    faults returns a denial here rather than ``None``: unknown controls state is
    a freeze, never an absence of one.
    """
    try:
        safe_mode = _safe_mode_state(conn)
        freezes = _active_freezes(conn)
    except (ControlStateUnavailable, sqlite3.Error) as exc:
        return "controls unreadable: {}".format(exc)
    if safe_mode:
        return "safe mode: local-only, external actions denied"
    matching = _matching_freezes(freezes, scope)
    if matching:
        return "frozen: {} scope ({})".format(
            scope, matching[0]["reason"] or "no reason recorded"
        )
    return None


def status(conn: sqlite3.Connection) -> Dict[str, Any]:
    """One document for ``/v1/health``, ``/v1/metrics`` and the CLI.

    A controls store that cannot be read reports safe mode on and names the
    error instead of failing the health probe: the display stays fail-closed and
    the caller still sees why the numbers are missing.
    """
    try:
        freezes = _active_freezes(conn)
        safe_mode = _safe_mode_state(conn)
        flags = list_flags(conn)
    except (ControlStateUnavailable, sqlite3.Error) as exc:
        return {
            "safe_mode": True,
            "frozen": [],
            "freezes": [],
            "flags": {},
            "error": "controls unreadable: {}".format(exc),
        }
    return {
        "safe_mode": safe_mode,
        "frozen": [item["scope"] for item in freezes],
        "freezes": freezes,
        "flags": {item["name"]: item["enabled"] for item in flags if item["enabled"]},
    }

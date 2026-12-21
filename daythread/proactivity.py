"""Signals, candidates, interrupt budget, and feedback."""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import sqlite3
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import controls, entities, obs
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import NotFoundError, PolicyDeniedError, ValidationError

DEFAULTS = {
    "proactivity.max_per_day": "3",
    "proactivity.min_score": "0.35",
    "proactivity.quiet_start": "22",
    "proactivity.quiet_end": "7",
    "proactivity.timezone": "UTC",
    "proactivity.bandit.cold_start": "50",
    "proactivity.bandit.safety_kinds": "approval",
    "proactivity.bandit.decay": "0.98",
    "proactivity.signal_max_payload_bytes": "65536",
    "proactivity.signal_queue_max": "1000",
    "proactivity.signal_batch": "50",
    "proactivity.signal_max_attempts": "3",
    "proactivity.signal_lease_seconds": "300",
    "proactivity.emergency.allowlist": "approval",
    "proactivity.emergency.max_per_day": "1",
}

CHANNELS = ("desktop", "email", "im")
LANES = ("normal", "high", "emergency")
BUCKETS = ("morning", "afternoon", "evening")
WEIGHTS_V1 = {
    "relevance": 0.35,
    "urgency": 0.30,
    "actionability": 0.20,
    "novelty": 0.15,
}
WEIGHT_KEYS = ("relevance", "urgency", "actionability", "novelty")
FEEDBACK_REWARDS = {"accept": 1.0, "ignore": 0.0, "mute": -1.0}


class SignalQueueFullError(PolicyDeniedError):
    """Transient signal backpressure, distinct from policy refusals."""


def ensure_signal_capacity(conn: sqlite3.Connection, count: int = 1) -> None:
    queue_max = _int_setting(conn, "proactivity.signal_queue_max", 0)
    pending = conn.execute(
        "SELECT COUNT(*) AS n FROM signals WHERE status = 'pending'"
    ).fetchone()["n"]
    if pending + max(int(count), 0) > queue_max:
        raise SignalQueueFullError("signal queue is full; retry after drain")


SIGNAL_STATUSES = ("pending", "processing", "processed", "dlq")
CANDIDATE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ARM_BOUNDS = (1e-6, 1e6)


def _now(now: Optional[datetime]) -> datetime:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _setting(conn: sqlite3.Connection, key: str) -> str:
    return str(get_setting(conn, key, DEFAULTS[key]))


def _int_setting(conn: sqlite3.Connection, key: str, minimum: Optional[int] = None) -> int:
    raw = _setting(conn, key)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValidationError("setting {} must be an integer, got {!r}".format(key, raw))
    if minimum is not None and value < minimum:
        raise ValidationError("setting {} must be >= {}, got {!r}".format(key, minimum, raw))
    return value


def _float_setting(conn: sqlite3.Connection, key: str) -> float:
    raw = _setting(conn, key)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise ValidationError("setting {} must be a number, got {!r}".format(key, raw))
    if math.isnan(value) or math.isinf(value):
        raise ValidationError("setting {} must be finite, got {!r}".format(key, raw))
    return value


def _validate_channel(channel: str) -> str:
    if channel not in CHANNELS:
        raise ValidationError(
            "unknown channel {!r}; allowed channels: {}".format(channel, ", ".join(CHANNELS))
        )
    return channel


def _validate_lane(lane: str) -> str:
    if lane not in LANES:
        raise ValidationError(
            "unknown lane {!r}; allowed lanes: {}".format(lane, ", ".join(LANES))
        )
    return lane


def _emergency_allowlist(conn: sqlite3.Connection) -> set:
    key = "proactivity.emergency.allowlist"
    raw = _setting(conn, key)
    items = [item.strip() for item in raw.split(",")]
    if not raw.strip() or any(not item for item in items) or len(set(items)) != len(items):
        raise ValidationError(
            "setting {} must be a comma-separated list of unique candidate kinds, "
            "got {!r}".format(key, raw)
        )
    return set(items)


def _emergency_cap(conn: sqlite3.Connection) -> int:
    return _int_setting(conn, "proactivity.emergency.max_per_day", 0)


def _emergency_sent(conn: sqlite3.Connection, day: str) -> int:
    row = conn.execute(
        "SELECT sent FROM emergency_interrupts WHERE date = ?", (day,)
    ).fetchone()
    return int(row["sent"]) if row is not None else 0


def _validate_bucket(bucket: str) -> str:
    if bucket not in BUCKETS:
        raise ValidationError(
            "unknown bucket {!r}; allowed buckets: {}".format(bucket, ", ".join(BUCKETS))
        )
    return bucket


def _bucket_for(moment: datetime) -> str:
    hour = _now(moment).hour
    if 6 <= hour < 12:
        return "morning"
    if 12 <= hour < 18:
        return "afternoon"
    return "evening"


def _safety_kinds(conn: sqlite3.Connection) -> set:
    raw = str(get_setting(conn, "proactivity.bandit.safety_kinds", DEFAULTS["proactivity.bandit.safety_kinds"]))
    return {item.strip() for item in raw.split(",") if item.strip()}


def _decay(conn: sqlite3.Connection) -> float:
    raw = _setting(conn, "proactivity.bandit.decay")
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise ValidationError("setting proactivity.bandit.decay must be in (0, 1], got {!r}".format(raw))
    if math.isnan(value) or value <= 0 or value > 1:
        raise ValidationError("setting proactivity.bandit.decay must be in (0, 1], got {!r}".format(raw))
    return value


def _zone_or_validation(name: str, setting: Optional[str] = None) -> Any:
    if name == "UTC":
        return timezone.utc
    if not isinstance(name, str):
        if setting is not None:
            raise ValidationError(
                "setting {} has unknown timezone {!r}".format(setting, name)
            )
        raise ValidationError("unknown timezone: {!r}".format(name))
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        if setting is not None:
            raise ValidationError("setting {} has unknown timezone {!r}".format(setting, name)) from exc
        raise ValidationError("unknown timezone: {!r}".format(name)) from exc


def _utc_stored(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_utc_stored(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _local_instant(
    raw: Any, zone: Any, zone_name: str, field: str
) -> datetime:
    if not isinstance(raw, str):
        raise ValidationError("{} must be a local ISO-8601 datetime, got {!r}".format(field, raw))
    try:
        local = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValidationError(
            "{} must be a local ISO-8601 datetime, got {!r}".format(field, raw)
        ) from exc
    if local.tzinfo is not None:
        raise ValidationError(
            "{} must be a local ISO-8601 datetime, got {!r}".format(field, raw)
        )
    # fold=0 is the default, so an ambiguous wall time resolves to the earlier
    # instant; a nonexistent wall time fails the round-trip check.
    utc = local.replace(tzinfo=zone).astimezone(timezone.utc)
    if utc.astimezone(zone).replace(tzinfo=None) != local:
        raise ValidationError(
            "{} does not exist in {}: {!r}".format(field, zone_name, raw)
        )
    return utc


def _date_or_validation(raw: Any, field: str) -> date:
    if not isinstance(raw, str):
        raise ValidationError("{} must be YYYY-MM-DD, got {!r}".format(field, raw))
    try:
        parsed = date.fromisoformat(raw)
    except ValueError as exc:
        raise ValidationError(
            "{} must be YYYY-MM-DD, got {!r}".format(field, raw)
        ) from exc
    if parsed.isoformat() != raw:
        raise ValidationError("{} must be YYYY-MM-DD, got {!r}".format(field, raw))
    return parsed


def add_quiet_window(
    conn: sqlite3.Connection,
    local_start: str,
    local_end: str,
    timezone: str,
    reason: str,
) -> Dict[str, Any]:
    zone = _zone_or_validation(timezone)
    if not isinstance(reason, str) or not reason.strip():
        raise ValidationError("quiet window reason must be non-empty, got {!r}".format(reason))
    if len(reason) > 500:
        raise ValidationError("quiet window reason must be at most 500 characters")
    start = _local_instant(local_start, zone, timezone, "local_start")
    end = _local_instant(local_end, zone, timezone, "local_end")
    if end <= start:
        raise ValidationError(
            "quiet window end must be after start: local_start={!r} "
            "local_end={!r}".format(local_start, local_end)
        )
    item = {
        "id": uuid4().hex,
        "start_utc": _utc_stored(start),
        "end_utc": _utc_stored(end),
        "timezone": timezone,
        "reason": reason,
    }
    conn.execute(
        "INSERT INTO quiet_windows(id, start_utc, end_utc, timezone, reason) "
        "VALUES(?, ?, ?, ?, ?)",
        (
            item["id"],
            item["start_utc"],
            item["end_utc"],
            item["timezone"],
            item["reason"],
        ),
    )
    conn.commit()
    return item


def list_quiet_windows(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM quiet_windows ORDER BY start_utc, id"
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def remove_quiet_window(conn: sqlite3.Connection, window_id: Any) -> Dict[str, Any]:
    if not isinstance(window_id, str) or not window_id:
        raise ValidationError("no quiet window with id {!r}".format(window_id))
    row = conn.execute(
        "SELECT * FROM quiet_windows WHERE id = ?", (window_id,)
    ).fetchone()
    if row is None:
        raise ValidationError("no quiet window with id {!r}".format(window_id))
    item = row_to_dict(row)
    conn.execute("DELETE FROM quiet_windows WHERE id = ?", (window_id,))
    conn.commit()
    return item


def add_travel_period(
    conn: sqlite3.Connection,
    start_date: str,
    end_date: str,
    timezone: str,
) -> Dict[str, Any]:
    _zone_or_validation(timezone)
    start = _date_or_validation(start_date, "start_date")
    end = _date_or_validation(end_date, "end_date")
    if end < start:
        raise ValidationError(
            "travel period end_date must be on or after start_date: "
            "start_date={!r} end_date={!r}".format(start_date, end_date)
        )
    item = {
        "id": uuid4().hex,
        "start_date": start_date,
        "end_date": end_date,
        "timezone": timezone,
    }
    conn.execute(
        "INSERT INTO travel_periods(id, start_date, end_date, timezone) "
        "VALUES(?, ?, ?, ?)",
        (item["id"], item["start_date"], item["end_date"], item["timezone"]),
    )
    conn.commit()
    return item


def list_travel_periods(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM travel_periods ORDER BY start_date, id"
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def remove_travel_period(conn: sqlite3.Connection, period_id: Any) -> Dict[str, Any]:
    if not isinstance(period_id, str) or not period_id:
        raise ValidationError("no travel period with id {!r}".format(period_id))
    row = conn.execute(
        "SELECT * FROM travel_periods WHERE id = ?", (period_id,)
    ).fetchone()
    if row is None:
        raise ValidationError("no travel period with id {!r}".format(period_id))
    item = row_to_dict(row)
    conn.execute("DELETE FROM travel_periods WHERE id = ?", (period_id,))
    conn.commit()
    return item


def _is_quiet(conn: sqlite3.Connection, moment: datetime) -> bool:
    instant = _now(moment)
    for row in conn.execute(
        "SELECT start_utc, end_utc FROM quiet_windows"
    ).fetchall():
        if (
            _parse_utc_stored(row["start_utc"])
            <= instant
            < _parse_utc_stored(row["end_utc"])
        ):
            return True
    # A travel period applies by the local date in its own zone; the most
    # recently started matching row wins, and equal start dates fall back to
    # insertion order (rowid) so the tie-break is deterministic.
    zone = None
    candidates = []
    for row in conn.execute("SELECT rowid AS seq, * FROM travel_periods").fetchall():
        travel_zone = _zone_or_validation(row["timezone"])
        local_day = instant.astimezone(travel_zone).date()
        start_day = _date_or_validation(row["start_date"], "start_date")
        end_day = _date_or_validation(row["end_date"], "end_date")
        if start_day <= local_day <= end_day:
            candidates.append((row["start_date"], row["seq"], travel_zone))
    if candidates:
        candidates.sort(key=lambda item: (item[0], item[1]))
        zone = candidates[-1][2]
    if zone is None:
        zone_name = _setting(conn, "proactivity.timezone")
        zone = _zone_or_validation(zone_name, setting="proactivity.timezone")
    start = _int_setting(conn, "proactivity.quiet_start")
    end = _int_setting(conn, "proactivity.quiet_end")
    hour = instant.astimezone(zone).hour
    if start == end:
        return False
    if start > end:
        return hour >= start or hour < end
    return start <= hour < end


def _initial_links(subject: Any, object: Any, links: Any) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    if isinstance(links, dict):
        result.update(links)
    for field, value in (("subject", subject), ("object", object)):
        if value is not None:
            result[field] = {
                "value": value,
                "raw": value,
                "unresolved": True,
                "confidence": 0.0,
            }
    return result


def _signal_envelope(row: Any) -> Dict[str, Any]:
    item = row_to_dict(row)
    item["payload"] = json_load(item["payload"])
    raw_links = item.pop("links_json", None)
    links = json_load(raw_links) if raw_links else {}
    if not isinstance(links, dict):
        links = {}
    item["links"] = links
    item["processed"] = int(item.get("processed") or 0)
    return item


def ingest_signal(
    conn: sqlite3.Connection,
    source: str,
    kind: str,
    payload: Dict[str, Any],
    dedupe_key: Optional[str] = None,
    taint: str = "trusted",
    now: Optional[datetime] = None,
    subject: Optional[str] = None,
    object: Optional[str] = None,
    urgency: Optional[float] = None,
    links: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    moment = _now(now)
    if not isinstance(source, str) or not source.strip():
        raise ValidationError("signal source must be a non-empty string")
    if not isinstance(kind, str) or not kind.strip():
        raise ValidationError("signal kind must be a non-empty string")
    if not isinstance(payload, dict):
        raise ValidationError("signal payload must be a JSON object")
    try:
        encoded = canonical(payload)
    except (TypeError, ValueError):
        raise ValidationError("signal payload must be JSON-serializable")
    max_bytes = _int_setting(conn, "proactivity.signal_max_payload_bytes", 1)
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValidationError("signal payload exceeds {} bytes".format(max_bytes))
    if dedupe_key is not None:
        if not isinstance(dedupe_key, str):
            raise ValidationError("dedupe_key must be a string")
        if len(dedupe_key) > 128:
            raise ValidationError("dedupe_key must be at most 128 characters")
    if urgency is not None:
        if isinstance(urgency, bool) or not isinstance(urgency, (int, float)):
            raise ValidationError("signal urgency must be a number in [0, 1]")
        if math.isnan(urgency) or urgency < 0 or urgency > 1:
            raise ValidationError("signal urgency must be in [0, 1]")
    if links is not None and not isinstance(links, dict):
        raise ValidationError("signal links must be an object")
    ts = moment.isoformat()
    if dedupe_key:
        window = (moment - timedelta(hours=24)).isoformat()
        existing = conn.execute(
            "SELECT * FROM signals WHERE source = ? AND kind = ? AND dedupe_key = ? AND taint = ? AND ts >= ? ORDER BY ts DESC LIMIT 1",
            (source, kind, dedupe_key, taint, window),
        ).fetchone()
        if existing is not None:
            obs.incr(conn, "signals.duplicates")
            return _signal_envelope(existing)
    ensure_signal_capacity(conn, 1)
    signal_id = uuid4().hex
    link_doc = _initial_links(subject, object, links)
    conn.execute(
        """
        INSERT INTO signals(id, source, kind, payload, ts, taint, dedupe_key, processed,
            subject, object, urgency, links_json, status, error, attempts, claimed_at)
        VALUES(?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 'pending', NULL, 0, NULL)
        """,
        (
            signal_id,
            source,
            kind,
            encoded,
            ts,
            taint,
            dedupe_key,
            subject,
            object,
            urgency,
            canonical(link_doc) if link_doc else None,
        ),
    )
    conn.commit()
    obs.incr(conn, "signals.ingested")
    row = conn.execute("SELECT * FROM signals WHERE id = ?", (signal_id,)).fetchone()
    return _signal_envelope(row)


def get_signal(conn: sqlite3.Connection, signal_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM signals WHERE id = ?", (signal_id,)).fetchone()
    if row is None:
        raise NotFoundError("signal {} not found".format(signal_id))
    return _signal_envelope(row)


def list_signals(
    conn: sqlite3.Connection,
    unprocessed: bool = False,
    limit: int = 50,
    status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if status is not None and status not in SIGNAL_STATUSES:
        raise ValidationError(
            "signal status must be one of {}".format(", ".join(SIGNAL_STATUSES))
        )
    clauses = []
    params: List[Any] = []
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    if unprocessed:
        clauses.append("processed = 0")
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(int(limit), 0))
    rows = conn.execute(
        "SELECT * FROM signals{} ORDER BY ts DESC LIMIT ?".format(where), params
    ).fetchall()
    return [_signal_envelope(row) for row in rows]


def _channel_max_sent(conn: sqlite3.Connection, channel: str) -> int:
    _validate_channel(channel)
    key = "proactivity.max_per_day.{}".format(channel)
    raw = get_setting(conn, key, None)
    if raw is None:
        key = "proactivity.max_per_day"
        raw = _setting(conn, key)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValidationError(
            "setting {} must be an integer, got {!r}".format(key, raw)
        )
    if value < 0:
        raise ValidationError(
            "setting {} must be >= 0, got {!r}".format(key, raw)
        )
    return value


def ensure_budget(
    conn: sqlite3.Connection,
    now: Optional[datetime] = None,
    channel: str = "desktop",
) -> Dict[str, Any]:
    _validate_channel(channel)
    day = _now(now).date().isoformat()
    max_sent = _channel_max_sent(conn, channel)
    conn.execute(
        "INSERT OR IGNORE INTO budgets(date, channel, sent, max_sent) VALUES(?, ?, 0, ?)",
        (day, channel, max_sent),
    )
    conn.commit()
    row = conn.execute(
        "SELECT * FROM budgets WHERE date = ? AND channel = ?", (day, channel)
    ).fetchone()
    return dict(row)


def record_interrupt(
    conn: sqlite3.Connection,
    now: Optional[datetime] = None,
    channel: str = "desktop",
) -> Dict[str, Any]:
    _validate_channel(channel)
    budget = ensure_budget(conn, now, channel=channel)
    if budget["sent"] >= budget["max_sent"]:
        raise ValidationError(
            "budget exhausted for channel {!r}: {}/{} today".format(
                channel, budget["sent"], budget["max_sent"]
            )
        )
    day = _now(now).date().isoformat()
    conn.execute(
        "UPDATE budgets SET sent = sent + 1 WHERE date = ? AND channel = ?",
        (day, channel),
    )
    conn.commit()
    obs.incr(conn, "proactivity.interrupts")
    row = conn.execute(
        "SELECT * FROM budgets WHERE date = ? AND channel = ?", (day, channel)
    ).fetchone()
    return dict(row)


def can_interrupt(
    conn: sqlite3.Connection,
    now: Optional[datetime] = None,
    channel: str = "desktop",
) -> bool:
    _validate_channel(channel)
    moment = _now(now)
    budget = ensure_budget(conn, moment, channel=channel)
    if budget["sent"] >= budget["max_sent"]:
        return False
    return not _is_quiet(conn, moment)


def _arm_id(kind: str, bucket: str, channel: str) -> str:
    _validate_bucket(bucket)
    _validate_channel(channel)
    return "{}|{}|{}".format(kind, bucket, channel)


def _ensure_arm(
    conn: sqlite3.Connection, kind: str, bucket: str, channel: str
) -> Dict[str, Any]:
    arm_id = _arm_id(kind, bucket, channel)
    row = conn.execute(
        "SELECT * FROM proactivity_arms WHERE arm_id = ?", (arm_id,)
    ).fetchone()
    if row is None:
        conn.execute(
            """
            INSERT OR IGNORE INTO proactivity_arms(
                arm_id, kind, bucket, channel, alpha, beta, mean, variance, pulls, updated_at
            ) VALUES(?, ?, ?, ?, 1.0, 1.0, 0.5, 0.08333333333333333, 0, ?)
            """,
            (arm_id, kind, bucket, channel, utc_now()),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM proactivity_arms WHERE arm_id = ?", (arm_id,)
        ).fetchone()
    return row_to_dict(row)


def _check_arm(
    conn: sqlite3.Connection, arm: Dict[str, Any], arm_id: str
) -> tuple:
    reason = None
    try:
        alpha = float(arm["alpha"])
        beta = float(arm["beta"])
        pulls = int(arm["pulls"])
    except (TypeError, ValueError):
        reason = "non-numeric arm"
    else:
        if math.isnan(alpha) or math.isnan(beta) or math.isinf(alpha) or math.isinf(beta):
            reason = "non-finite prior"
        elif alpha <= 0 or beta <= 0:
            reason = "non-positive prior"
        elif pulls < 0:
            reason = "negative pulls"
    if reason is None:
        return dict(arm), None
    conn.execute(
        """
        UPDATE proactivity_arms
        SET alpha = 1.0, beta = 1.0, mean = 0.5, variance = 0.08333333333333333,
            pulls = 0, updated_at = ?
        WHERE arm_id = ?
        """,
        (utc_now(), arm_id),
    )
    conn.commit()
    obs.audit(
        conn,
        "proactivity.arm_reset",
        actor="system",
        target=arm_id,
        detail={"arm_id": arm_id, "reason": reason},
    )
    row = conn.execute(
        "SELECT * FROM proactivity_arms WHERE arm_id = ?", (arm_id,)
    ).fetchone()
    return row_to_dict(row), reason


def _active_weight_row(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT * FROM proactivity_weights WHERE active = 1 ORDER BY version DESC LIMIT 1"
    ).fetchone()
    if row is None:
        row = conn.execute(
            "SELECT * FROM proactivity_weights ORDER BY version DESC LIMIT 1"
        ).fetchone()
    return row_to_dict(row) if row is not None else None


def _load_weights(row: Optional[Dict[str, Any]]) -> Dict[str, float]:
    if not row:
        return dict(WEIGHTS_V1)
    data = json_load(row.get("weights_json"))
    if not isinstance(data, dict):
        return dict(WEIGHTS_V1)
    weights: Dict[str, float] = {}
    for key in WEIGHT_KEYS:
        try:
            weights[key] = float(data.get(key, WEIGHTS_V1[key]))
        except (TypeError, ValueError):
            weights[key] = WEIGHTS_V1[key]
    return weights


def _normalize_score(contributions: Dict[str, float]):
    """Scale contributions into [0, 1] so score and sum always agree.

    Positive overflow scales every contribution by 1/raw; negative raw
    clamps the total to 0 by zeroing the contributions instead of leaving
    a negative sum under a 0.0 score.
    """
    raw = sum(contributions.values())
    if raw > 1.0:
        scale = 1.0 / raw
        contributions = {key: value * scale for key, value in contributions.items()}
        raw = 1.0
    elif raw < 0.0:
        contributions = {key: 0.0 for key in contributions}
        raw = 0.0
    return round(min(1.0, max(0.0, raw)), 3), contributions


def _score_context(
    conn: sqlite3.Connection,
    kind: str,
    features: Dict[str, float],
    moment: datetime,
    channel: str = "desktop",
) -> Dict[str, Any]:
    _validate_channel(channel)
    bucket = _validate_bucket(_bucket_for(moment))
    active = _active_weight_row(conn)
    version = int(active["version"]) if active else 1
    weights = _load_weights(active) if active else dict(WEIGHTS_V1)
    arm_id = _arm_id(kind, bucket, channel)
    cold_start = _int_setting(conn, "proactivity.bandit.cold_start", 0)
    if kind in _safety_kinds(conn):
        contributions = {key: WEIGHTS_V1[key] * features[key] for key in WEIGHT_KEYS}
        score, contributions = _normalize_score(contributions)
        return {
            "score": score,
            "contributions": contributions,
            "weights_version": version,
            "arm_id": arm_id,
            "prior_mean": 0.5,
            "sampled_value": None,
            "formula": "cold-start",
            "fallback_reason": "safety-kind",
            "reset_reason": None,
            "bucket": bucket,
        }
    arm = _ensure_arm(conn, kind, bucket, channel)
    arm, reset_reason = _check_arm(conn, arm, arm_id)
    alpha = float(arm["alpha"])
    beta = float(arm["beta"])
    pulls = int(arm["pulls"])
    prior_mean = alpha / (alpha + beta)
    if reset_reason is None and pulls >= cold_start:
        sampled = random.betavariate(alpha, beta)
        factor = 0.5 + 0.5 * sampled
        contributions = {
            key: weights[key] * features[key] * factor for key in WEIGHT_KEYS
        }
        score, contributions = _normalize_score(contributions)
        conn.execute(
            "UPDATE proactivity_arms SET pulls = pulls + 1, updated_at = ? WHERE arm_id = ?",
            (utc_now(), arm_id),
        )
        conn.commit()
        return {
            "score": score,
            "contributions": contributions,
            "weights_version": version,
            "arm_id": arm_id,
            "prior_mean": prior_mean,
            "sampled_value": sampled,
            "formula": "bandit",
            "fallback_reason": None,
            "reset_reason": None,
            "bucket": bucket,
        }
    contributions = {key: WEIGHTS_V1[key] * features[key] for key in WEIGHT_KEYS}
    score, contributions = _normalize_score(contributions)
    return {
        "score": score,
        "contributions": contributions,
        "weights_version": version,
        "arm_id": arm_id,
        "prior_mean": prior_mean,
        "sampled_value": None,
        "formula": "cold-start",
        "fallback_reason": "arm-reset" if reset_reason else "cold-start",
        "reset_reason": reset_reason,
        "bucket": bucket,
    }


def _record_decision(
    conn: sqlite3.Connection,
    candidate_id: str,
    kind: str,
    info: Dict[str, Any],
    moment: datetime,
    channel: str,
) -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO proactivity_decisions(
            candidate_id, arm_id, kind, bucket, channel, weights_version,
            contributions_json, prior_mean, sampled_value, formula, fallback_reason,
            reset_reason, created_at
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            candidate_id,
            info.get("arm_id"),
            kind,
            info["bucket"],
            channel,
            info["weights_version"],
            canonical(info["contributions"]),
            info.get("prior_mean"),
            info.get("sampled_value"),
            info.get("formula", "cold-start"),
            info.get("fallback_reason"),
            info.get("reset_reason"),
            moment.isoformat(),
        ),
    )


class _SignalFailure(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _link_signal(conn: sqlite3.Connection, signal: Dict[str, Any]) -> Dict[str, Any]:
    raw_links = signal.get("links_json")
    links = json_load(raw_links) if raw_links else {}
    if not isinstance(links, dict):
        links = {}
    for field in ("subject", "object"):
        value = signal.get(field)
        if value is None:
            continue
        try:
            hit = entities.resolve_alias(conn, str(value))
        except Exception:
            raise _SignalFailure("entity-link-failed")
        if hit is None:
            links[field] = {
                "value": value,
                "raw": value,
                "unresolved": True,
                "confidence": 0.0,
            }
        else:
            try:
                confidence = float(hit.get("confidence", 0.0))
            except (TypeError, ValueError):
                confidence = 0.0
            if math.isnan(confidence) or confidence < 0:
                confidence = 0.0
            if confidence > 1:
                confidence = 1.0
            links[field] = {
                "value": value,
                "raw": value,
                "unresolved": False,
                "entity_id": hit.get("id"),
                "type": hit.get("type"),
                "confidence": confidence,
            }
    return links


def _parse_ts(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _process_signal_row(
    conn: sqlite3.Connection,
    signal: Dict[str, Any],
    moment: datetime,
    retry: bool = False,
) -> Optional[Dict[str, Any]]:
    signal_id = signal["id"]
    attempts = int(signal.get("attempts") or 0)

    def fail(code: str) -> None:
        conn.execute(
            "UPDATE signals SET status = 'dlq', error = ?, attempts = ?, processed = 0, claimed_at = NULL WHERE id = ?",
            (code, attempts + 1, signal_id),
        )
        conn.commit()
        obs.incr(conn, "signals.dlq")
        return None

    if _parse_ts(signal.get("ts")) is None:
        return fail("bad-ts")
    raw_payload = signal.get("payload")
    encoded = raw_payload if isinstance(raw_payload, str) else canonical(raw_payload)
    max_bytes = _int_setting(conn, "proactivity.signal_max_payload_bytes", 1)
    if len(encoded.encode("utf-8")) > max_bytes:
        return fail("payload-too-large")
    payload = json_load(raw_payload) if isinstance(raw_payload, str) else raw_payload
    if not isinstance(payload, dict):
        return fail("bad-payload")
    try:
        links = _link_signal(conn, signal)
    except _SignalFailure:
        return fail("entity-link-failed")
    kind = signal.get("kind") or ""
    title = str(payload.get("title") or kind)
    candidate = _candidate(
        conn,
        kind="signal:{}".format(kind),
        title=title,
        body={"signal_id": signal_id, "payload": payload},
        relevance=0.6,
        urgency=0.5,
        actionability=0.4,
        novelty=0.8,
        now=moment,
        commit=False,
        channel="desktop",
        taint=signal.get("taint"),
    )
    links_json = canonical(links) if links else signal.get("links_json")
    conn.execute(
        """
        UPDATE signals
        SET status = 'processed', processed = 1, attempts = ?, error = NULL,
            claimed_at = NULL, links_json = ?
        WHERE id = ?
        """,
        (attempts + 1, links_json, signal_id),
    )
    conn.commit()
    if retry:
        obs.incr(conn, "signals.replayed")
        obs.audit(
            conn,
            "signal.replayed",
            actor="system",
            target=signal_id,
            detail={"signal_id": signal_id},
        )
    return candidate


def retry_signal(conn: sqlite3.Connection, signal_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM signals WHERE id = ?", (signal_id,)).fetchone()
    if row is None or row["status"] != "dlq":
        raise NotFoundError("signal {} is not in the dead-letter queue".format(signal_id))
    signal = row_to_dict(row)
    moment = _now(None)
    conn.execute(
        "UPDATE signals SET status = 'processing', claimed_at = ?, error = NULL WHERE id = ?",
        (moment.isoformat(), signal_id),
    )
    conn.commit()
    _process_signal_row(conn, signal, moment, retry=True)
    updated = conn.execute("SELECT * FROM signals WHERE id = ?", (signal_id,)).fetchone()
    if updated["status"] != "processed":
        raise ValidationError(
            "signal {} retry failed: {}".format(signal_id, updated["error"] or "unknown")
        )
    return _signal_envelope(updated)


def generate_candidates(
    conn: sqlite3.Connection, now: Optional[datetime] = None
) -> List[Dict[str, Any]]:
    moment = _now(now)
    day = moment.date().isoformat()
    created: List[Dict[str, Any]] = []

    for run in conn.execute(
        "SELECT * FROM runs WHERE state = 'pending_approval' ORDER BY created_at"
    ).fetchall():
        run_dict = dict(run)
        created.append(
            _candidate(
                conn,
                kind="approval",
                title="Approval needed: {}".format(run_dict["tool"]),
                body={"run_id": run_dict["id"], "risk": run_dict["risk"]},
                relevance=1.0,
                urgency=1.0,
                actionability=0.8,
                novelty=0.9,
                now=moment,
                channel="desktop",
            )
        )

    for task in conn.execute(
        "SELECT * FROM tasks WHERE status = 'open' AND due IS NOT NULL AND date(due) <= ?",
        (day,),
    ).fetchall():
        task_dict = dict(task)
        created.append(
            _candidate(
                conn,
                kind="task",
                title="Task due: {}".format(task_dict["title"]),
                body={"task_id": task_dict["id"], "due": task_dict["due"]},
                relevance=0.9,
                urgency=0.8,
                actionability=0.7,
                novelty=0.6,
                now=moment,
                channel="desktop",
            )
        )

    for fact in conn.execute(
        """
        SELECT * FROM facts
        WHERE deleted_at IS NULL AND superseded_by IS NULL
          AND predicate IN ('commitment', 'promise', 'deadline')
        ORDER BY updated_at DESC LIMIT 10
        """
    ).fetchall():
        fact_dict = dict(fact)
        created.append(
            _candidate(
                conn,
                kind="commitment",
                title="Commitment: {} · {}".format(fact_dict["subject_id"], fact_dict["predicate"]),
                body={"fact_id": fact_dict["id"], "value": json_load(fact_dict["object"])},
                relevance=0.8,
                urgency=0.6,
                actionability=0.5,
                novelty=0.6,
                now=moment,
                channel="desktop",
            )
        )

    batch = _int_setting(conn, "proactivity.signal_batch", 1)
    max_attempts = _int_setting(conn, "proactivity.signal_max_attempts", 1)
    lease = _int_setting(conn, "proactivity.signal_lease_seconds", 0)
    cutoff = (moment - timedelta(seconds=lease)).isoformat()
    rows = conn.execute(
        """
        SELECT * FROM signals
        WHERE status = 'pending'
           OR (status = 'processing' AND claimed_at IS NOT NULL AND claimed_at < ?)
        ORDER BY ts ASC LIMIT ?
        """,
        (cutoff, batch),
    ).fetchall()
    for raw_signal in rows:
        signal_dict = dict(raw_signal)
        attempts = int(signal_dict.get("attempts") or 0)
        if attempts >= max_attempts:
            conn.execute(
                "UPDATE signals SET status = 'dlq', error = COALESCE(error, 'max-attempts'), processed = 0, claimed_at = NULL WHERE id = ?",
                (signal_dict["id"],),
            )
            conn.commit()
            obs.incr(conn, "signals.dlq")
            continue
        conn.execute(
            "UPDATE signals SET status = 'processing', claimed_at = ?, processed = 0 WHERE id = ?",
            (moment.isoformat(), signal_dict["id"]),
        )
        conn.commit()
        candidate = _process_signal_row(conn, signal_dict, moment)
        if candidate is not None:
            created.append(candidate)
    conn.commit()

    from . import commitments

    created.extend(commitments.scan_due(conn, now=moment))
    return [item for item in created if item]


def add_candidate(
    conn: sqlite3.Connection,
    kind: str,
    title: str,
    body: Dict[str, Any],
    relevance: float = 0.5,
    urgency: float = 0.5,
    actionability: float = 0.5,
    novelty: float = 0.5,
    now: Optional[datetime] = None,
    commit: bool = True,
    check_existing: bool = True,
) -> Optional[Dict[str, Any]]:
    """Public candidate insertion used by other proactive features.

    Idempotent per (kind, title, day): a repeat returns the existing candidate
    instead of creating a second queue item.
    """
    moment = _now(now)
    item = _candidate(
        conn,
        kind=kind,
        title=title,
        body=body,
        relevance=relevance,
        urgency=urgency,
        actionability=actionability,
        novelty=novelty,
        now=moment,
        commit=commit,
        check_existing=check_existing,
        channel="desktop",
    )
    if item:
        return item
    row = conn.execute(
        """
        SELECT * FROM candidates
        WHERE kind = ? AND title = ? AND date(created_at) = ?
          AND status IN ('new', 'delivered', 'accepted')
        ORDER BY created_at DESC LIMIT 1
        """,
        (kind, title, moment.date().isoformat()),
    ).fetchone()
    if row is None:
        return None
    existing = row_to_dict(row)
    existing["body"] = json_load(existing["body"])
    return existing


def add_candidates(
    conn: sqlite3.Connection,
    entries: List[Dict[str, Any]],
    now: Optional[datetime] = None,
    commit: bool = True,
) -> List[Dict[str, Any]]:
    """Insert a batch of candidates in one transaction.

    Used by the due-commitment scan: a thousand due items must not cost a
    thousand fsyncs. Idempotency is checked per (kind, title, day) in one
    query, exactly like :func:`add_candidate`. A failed insert rolls the whole
    batch back, so a caller never observes a prefix of the rows.
    """
    moment = _now(now)
    day = moment.date().isoformat()
    existing = {
        (row["kind"], row["title"])
        for row in conn.execute(
            """
            SELECT kind, title FROM candidates
            WHERE date(created_at) = ?
              AND status IN ('new', 'delivered', 'accepted')
            """,
            (day,),
        ).fetchall()
    }
    created: List[Dict[str, Any]] = []
    rows = []
    decisions = []
    for entry in entries:
        title = entry["title"]
        key = (entry["kind"], title)
        if key in existing:
            continue
        urgency = float(entry.get("urgency", 0.5))
        actionability = float(entry.get("actionability", 0.5))
        novelty = float(entry.get("novelty", 0.5))
        relevance = float(entry.get("relevance", 0.5))
        candidate_id = uuid4().hex
        info = _score_context(
            conn,
            entry["kind"],
            {
                "relevance": relevance,
                "urgency": urgency,
                "actionability": actionability,
                "novelty": novelty,
            },
            moment,
            channel="desktop",
        )
        candidate = {
            "id": candidate_id,
            "kind": entry["kind"],
            "title": title,
            "body": entry["body"],
            "score": info["score"],
            "urgency": urgency,
            "actionability": actionability,
            "novelty": novelty,
            "status": "new",
            "created_at": moment.isoformat(),
        }
        rows.append(
            (
                candidate_id,
                candidate["body"].get("signal_id"),
                candidate["kind"],
                title,
                canonical(candidate["body"]),
                candidate["score"],
                urgency,
                actionability,
                novelty,
                candidate["created_at"],
            )
        )
        decisions.append((candidate_id, entry["kind"], info))
        existing.add(key)
        created.append(candidate)
    if rows:
        try:
            if commit:
                with conn:
                    conn.executemany(
                        """
                        INSERT INTO candidates(id, signal_id, kind, title, body, score,
                            urgency, actionability, novelty, status, created_at)
                        VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)
                        """,
                        rows,
                    )
                    for candidate_id, kind, info in decisions:
                        _record_decision(conn, candidate_id, kind, info, moment, "desktop")
            else:
                conn.executemany(
                    """
                    INSERT INTO candidates(id, signal_id, kind, title, body, score,
                        urgency, actionability, novelty, status, created_at)
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)
                    """,
                    rows,
                )
                for candidate_id, kind, info in decisions:
                    _record_decision(conn, candidate_id, kind, info, moment, "desktop")
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
    return created


def list_candidates(
    conn: sqlite3.Connection, status: str = "new", limit: int = 20, offset: int = 0
) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM candidates WHERE status = ? ORDER BY score DESC LIMIT ? OFFSET ?",
        (status, max(int(limit), 0), max(int(offset), 0)),
    ).fetchall()
    items = []
    for row in rows:
        item = row_to_dict(row)
        item["body"] = json_load(item["body"])
        items.append(item)
    return items


def _muted_kinds(conn: sqlite3.Connection) -> set:
    rows = conn.execute(
        """
        SELECT DISTINCT c.kind FROM feedback f
        JOIN candidates c ON c.id = f.target
        WHERE f.action = 'mute'
        """
    ).fetchall()
    return {row["kind"] for row in rows}


def proactive(
    conn: sqlite3.Connection,
    now: Optional[datetime] = None,
    deliver: bool = False,
    channel: str = "desktop",
    lane: str = "normal",
) -> Dict[str, Any]:
    _validate_lane(lane)
    _validate_channel(channel)
    moment = _now(now)
    emergency_allowlist = None
    emergency_cap = None
    if lane == "emergency":
        emergency_allowlist = _emergency_allowlist(conn)
        emergency_cap = _emergency_cap(conn)
    generate_candidates(conn, now=moment)
    min_score = float(_setting(conn, "proactivity.min_score"))
    budget = None
    remaining = 0
    if lane != "emergency":
        budget = ensure_budget(conn, moment, channel=channel)
        remaining = max(budget["max_sent"] - budget["sent"], 0)
    candidates = list_candidates(conn, status="new", limit=50)
    eligible = [item for item in candidates if item["score"] >= min_score]
    muted = _muted_kinds(conn)
    safe = [item for item in eligible if item["kind"] not in muted]
    selected = list(safe) if lane == "emergency" else safe[:remaining]
    emergency_sent = None
    if lane == "emergency":
        emergency_sent = _emergency_sent(conn, moment.date().isoformat())
    deferred = False
    deferred_reason = None
    digest_id = None
    if deliver:
        if controls.frozen(conn, "proactivity"):
            # The kill switch silences delivery; candidates stay `new` and are
            # offered again once the scope is cleared, so nothing is lost.
            selected = []
            deferred = True
            deferred_reason = "frozen"
        elif lane == "emergency":
            day = moment.date().isoformat()
            if emergency_sent >= emergency_cap:
                raise ValidationError(
                    "emergency lane cap reached for {}: sent={} cap={}; "
                    "raise proactivity.emergency.max_per_day to deliver more".format(
                        day, emergency_sent, emergency_cap
                    )
                )
            bad_kinds = sorted(
                {
                    item["kind"]
                    for item in selected
                    if item["kind"] not in emergency_allowlist
                }
            )
            if bad_kinds:
                raise ValidationError(
                    "emergency lane allowlist {!r} refuses candidate kind(s): {}".format(
                        ", ".join(sorted(emergency_allowlist)), ", ".join(bad_kinds)
                    )
                )
            if emergency_sent + len(selected) > emergency_cap:
                raise ValidationError(
                    "emergency lane cap {} exceeded: sent={} selected={}".format(
                        emergency_cap, emergency_sent, len(selected)
                    )
                )
            if not selected and eligible and not safe:
                selected = []
                deferred = True
                deferred_reason = "muted"
        elif _is_quiet(conn, moment):
            selected = []
            deferred = True
            deferred_reason = "quiet"
        elif remaining <= 0:
            selected = []
            deferred = True
            deferred_reason = "budget-full"
        elif eligible and not safe:
            selected = []
            deferred = True
            deferred_reason = "muted"

    if budget is None:
        budget = ensure_budget(conn, moment, channel=channel)

    if deliver and not deferred:
        if lane == "emergency" and selected:
            day = moment.date().isoformat()
            conn.execute(
                "INSERT INTO emergency_interrupts(date, sent) VALUES(?, ?) "
                "ON CONFLICT(date) DO UPDATE SET sent = sent + ?",
                (day, len(selected), len(selected)),
            )
            emergency_sent += len(selected)
        for item in selected:
            conn.execute(
                "UPDATE candidates SET status = 'delivered' WHERE id = ?", (item["id"],)
            )
            if lane == "emergency":
                # Emergency delivery is bounded by its own hard cap; the
                # normal channel budget is recorded but never blocks it.
                conn.execute(
                    "UPDATE budgets SET sent = sent + 1 WHERE date = ? AND channel = ?",
                    (moment.date().isoformat(), channel),
                )
                obs.incr(conn, "proactivity.interrupts")
            else:
                record_interrupt(conn, moment, channel=channel)
        if selected:
            briefing_id = uuid4().hex
            digest_id = uuid4().hex
            conn.execute(
                "INSERT INTO notifications(id, ts, kind, title, body, status, delivered_at) VALUES(?, ?, 'proactive_digest', ?, ?, 'queued', NULL)",
                (
                    digest_id,
                    moment.isoformat(),
                    "Proactive digest ({})".format(len(selected)),
                    "\n".join(item["id"] for item in selected),
                ),
            )
            conn.execute(
                "INSERT INTO briefings(id, kind, date, payload, delivered_at, created_at) VALUES(?, 'proactive', ?, ?, ?, ?)",
                (
                    briefing_id,
                    moment.date().isoformat(),
                    canonical(selected),
                    utc_now(),
                    utc_now(),
                ),
            )
            conn.commit()
            obs.incr(conn, "proactivity.delivered", len(selected))
        budget = ensure_budget(conn, moment, channel=channel)

    result = {
        "budget": budget,
        "candidates": candidates,
        "selected": selected,
        "can_interrupt": can_interrupt(conn, moment, channel=channel),
        "deferred": deferred,
        "deferred_reason": deferred_reason,
        "digest_id": digest_id,
        "lane": lane,
    }
    if lane == "emergency":
        result["emergency_remaining"] = max(emergency_cap - emergency_sent, 0)
    return result

def _num(row: Dict[str, Any], key: str, default: float = 0.0) -> float:
    try:
        return float(row.get(key))
    except (TypeError, ValueError):
        return default


def _update_arm_feedback(
    conn: sqlite3.Connection, arm_id: str, reward: float
) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT * FROM proactivity_arms WHERE arm_id = ?", (arm_id,)
    ).fetchone()
    if row is None:
        parts = arm_id.rsplit("|", 2)
        if len(parts) != 3:
            return None
        kind, bucket, channel = parts
        if channel not in CHANNELS or bucket not in BUCKETS:
            return None
        arm = _ensure_arm(conn, kind, bucket, channel)
    else:
        arm = row_to_dict(row)
    arm, _ = _check_arm(conn, arm, arm_id)
    decay = _decay(conn)
    alpha = _num(arm, "alpha", 1.0)
    beta = _num(arm, "beta", 1.0)
    low, high = ARM_BOUNDS
    new_alpha = min(high, max(low, alpha * decay + max(reward, 0.0)))
    new_beta = min(high, max(low, beta * decay + max(-reward, 0.0)))
    total = new_alpha + new_beta
    mean = new_alpha / total
    variance = (new_alpha * new_beta) / (total * total * (total + 1.0))
    pulls = int(arm.get("pulls") or 0) + 1
    conn.execute(
        """
        UPDATE proactivity_arms
        SET alpha = ?, beta = ?, mean = ?, variance = ?, pulls = ?, updated_at = ?
        WHERE arm_id = ?
        """,
        (new_alpha, new_beta, mean, variance, pulls, utc_now(), arm_id),
    )
    conn.commit()
    return {
        "arm_id": arm_id,
        "alpha": new_alpha,
        "beta": new_beta,
        "mean": mean,
        "variance": variance,
        "pulls": pulls,
        "reward": reward,
    }


def feedback(conn: sqlite3.Connection, target: str, action: str) -> Dict[str, Any]:
    if action not in FEEDBACK_REWARDS:
        raise ValidationError("feedback action must be accept, ignore, or mute")
    reward = FEEDBACK_REWARDS[action]
    feedback_id = uuid4().hex
    decision = conn.execute(
        "SELECT * FROM proactivity_decisions WHERE candidate_id = ?", (target,)
    ).fetchone()
    arm_id = decision["arm_id"] if decision is not None else None
    if decision is not None and decision["kind"] in _safety_kinds(conn):
        arm_id = None
    conn.execute(
        "INSERT INTO feedback(id, target, action, ts, arm_id, reward) VALUES(?, ?, ?, ?, ?, ?)",
        (feedback_id, target, action, utc_now(), arm_id, reward),
    )
    status_map = {"accept": "accepted", "ignore": "ignored", "mute": "muted"}
    conn.execute(
        "UPDATE candidates SET status = ? WHERE id = ?", (status_map[action], target)
    )
    conn.commit()
    if arm_id:
        _update_arm_feedback(conn, arm_id, reward)
    obs.incr(conn, "proactivity.feedback.{}".format(action))
    return {
        "id": feedback_id,
        "target": target,
        "action": action,
        "arm_id": arm_id,
        "reward": reward,
    }


def explain(conn: sqlite3.Connection, candidate_id: str) -> Dict[str, Any]:
    if not isinstance(candidate_id, str) or not CANDIDATE_ID_RE.match(candidate_id):
        raise NotFoundError("candidate {!r} not found".format(candidate_id))
    row = conn.execute(
        "SELECT * FROM candidates WHERE id = ?", (candidate_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("candidate {} not found".format(candidate_id))
    candidate = row_to_dict(row)
    decision = conn.execute(
        "SELECT * FROM proactivity_decisions WHERE candidate_id = ?", (candidate_id,)
    ).fetchone()
    active = _active_weight_row(conn)
    active_version = int(active["version"]) if active else 1
    if decision is None:
        weights = _load_weights(active)
        urgency = _num(candidate, "urgency", 0.0)
        actionability = _num(candidate, "actionability", 0.0)
        novelty = _num(candidate, "novelty", 0.0)
        contributions = {
            "urgency": weights["urgency"] * urgency,
            "actionability": weights["actionability"] * actionability,
            "novelty": weights["novelty"] * novelty,
        }
        contributions["relevance"] = (
            float(candidate["score"]) - sum(contributions.values())
        )
        return {
            "candidate_id": candidate_id,
            "score": candidate["score"],
            "weights_version": active_version,
            "formula": "legacy",
            "contributions": contributions,
            "feature_sum": sum(contributions.values()),
            "arm": {
                "arm_id": None,
                "prior_mean": None,
                "sampled_value": None,
                "alpha": None,
                "beta": None,
                "pulls": 0,
                "reset_reason": None,
            },
            "arm_id": None,
            "prior_mean": None,
            "sampled_value": None,
            "fallback_reason": "legacy",
            "reset_reason": None,
            "decision_reason": "legacy",
        }
    decision_dict = row_to_dict(decision)
    contributions = json_load(decision_dict["contributions_json"])
    if not isinstance(contributions, dict):
        contributions = {}
    reset_reason = decision_dict["reset_reason"]
    arm_row = conn.execute(
        "SELECT * FROM proactivity_arms WHERE arm_id = ?", (decision_dict["arm_id"],)
    ).fetchone()
    arm: Dict[str, Any] = {
        "arm_id": decision_dict["arm_id"],
        "prior_mean": decision_dict["prior_mean"],
        "sampled_value": decision_dict["sampled_value"],
        "alpha": None,
        "beta": None,
        "pulls": 0,
        "mean": None,
        "reset_reason": reset_reason,
    }
    if arm_row is not None:
        arm_dict = row_to_dict(arm_row)
        if decision_dict["kind"] not in _safety_kinds(conn):
            arm_dict, reason = _check_arm(conn, arm_dict, decision_dict["arm_id"])
            if reason:
                reset_reason = reason
        arm.update(
            {
                "kind": arm_dict["kind"],
                "bucket": arm_dict["bucket"],
                "channel": arm_dict["channel"],
                "alpha": _num(arm_dict, "alpha", 0.0),
                "beta": _num(arm_dict, "beta", 0.0),
                "pulls": int(arm_dict.get("pulls") or 0),
                "mean": _num(arm_dict, "mean", 0.0),
                "reset_reason": reset_reason,
            }
        )
    return {
        "candidate_id": candidate_id,
        "score": candidate["score"],
        "weights_version": int(decision_dict["weights_version"]),
        "formula": decision_dict["formula"],
        "contributions": contributions,
        "feature_sum": sum(float(value) for value in contributions.values()),
        "arm": arm,
        "arm_id": decision_dict["arm_id"],
        "prior_mean": decision_dict["prior_mean"],
        "sampled_value": decision_dict["sampled_value"],
        "fallback_reason": decision_dict["fallback_reason"],
        "reset_reason": reset_reason,
        "decision_reason": decision_dict["fallback_reason"],
    }


def list_weights(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM proactivity_weights ORDER BY version ASC"
    ).fetchall()
    return [
        {
            "version": int(row["version"]),
            "weights": _load_weights(row_to_dict(row)),
            "weights_json": row["weights_json"],
            "created_at": row["created_at"],
            "active": bool(row["active"]),
        }
        for row in rows
    ]


def active_weights(conn: sqlite3.Connection) -> Dict[str, Any]:
    row = _active_weight_row(conn)
    if row is None:
        return {
            "version": None,
            "weights": dict(WEIGHTS_V1),
            "weights_json": canonical(WEIGHTS_V1),
            "created_at": None,
            "active": False,
        }
    return {
        "version": int(row["version"]),
        "weights": _load_weights(row),
        "weights_json": row["weights_json"],
        "created_at": row["created_at"],
        "active": True,
    }


def _validate_weight_version(version: Any) -> int:
    if isinstance(version, bool) or not isinstance(version, int) or version < 0:
        raise ValidationError(
            "weights version must be a non-negative integer, got {!r}".format(version)
        )
    return version


def update_weights(
    conn: sqlite3.Connection,
    weights: Dict[str, Any],
    version: Optional[int] = None,
) -> Dict[str, Any]:
    if not isinstance(weights, dict):
        raise ValidationError("weights must be an object")
    clean: Dict[str, float] = {}
    for key in WEIGHT_KEYS:
        if key not in weights:
            raise ValidationError("weights missing key {}".format(key))
        value = weights[key]
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or math.isnan(value)
            or math.isinf(value)
        ):
            raise ValidationError("weight {} must be a finite number".format(key))
        clean[key] = float(value)
    if version is None:
        row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS m FROM proactivity_weights"
        ).fetchone()
        version = int(row["m"]) + 1
    else:
        version = _validate_weight_version(version)
    existing = conn.execute(
        "SELECT 1 FROM proactivity_weights WHERE version = ?", (version,)
    ).fetchone()
    if existing is not None:
        raise ValidationError("weights version {} already exists".format(version))
    weights_json = canonical(clean)
    created_at = utc_now()
    conn.execute(
        "INSERT INTO proactivity_weights(version, weights_json, created_at, active) VALUES(?, ?, ?, 0)",
        (version, weights_json, created_at),
    )
    conn.execute("UPDATE proactivity_weights SET active = 0 WHERE active = 1")
    conn.execute(
        "UPDATE proactivity_weights SET active = 1 WHERE version = ?", (version,)
    )
    conn.commit()
    obs.audit(
        conn,
        "proactivity.weights_updated",
        actor="system",
        target=str(version),
        detail={"version": version},
    )
    return {
        "version": version,
        "weights": clean,
        "weights_json": weights_json,
        "created_at": created_at,
        "active": True,
    }


def rollback_weights(conn: sqlite3.Connection, version: int) -> Dict[str, Any]:
    version = _validate_weight_version(version)
    row = conn.execute(
        "SELECT * FROM proactivity_weights WHERE version = ?", (version,)
    ).fetchone()
    if row is None:
        raise NotFoundError("weights version {} not found".format(version))
    if row["active"]:
        raise ValidationError(
            "weights version {} is already active".format(version)
        )
    conn.execute("UPDATE proactivity_weights SET active = 0 WHERE active = 1")
    conn.execute(
        "UPDATE proactivity_weights SET active = 1 WHERE version = ?", (version,)
    )
    conn.commit()
    obs.audit(
        conn,
        "proactivity.weights_rolled_back",
        actor="system",
        target=str(version),
        detail={"version": version},
    )
    data = row_to_dict(row)
    return {
        "version": int(data["version"]),
        "weights": _load_weights(data),
        "weights_json": data["weights_json"],
        "created_at": data["created_at"],
        "active": True,
        "rolled_back": True,
    }


def list_feedback(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    return [dict(row) for row in conn.execute(
        "SELECT * FROM feedback ORDER BY ts DESC LIMIT ?", (limit,)
    ).fetchall()]


def _candidate(
    conn: sqlite3.Connection,
    kind: str,
    title: str,
    body: Dict[str, Any],
    relevance: float,
    urgency: float,
    actionability: float,
    novelty: float,
    now: datetime,
    commit: bool = True,
    check_existing: bool = True,
    channel: str = "desktop",
    taint: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    moment = _now(now)
    day = moment.date().isoformat()
    if check_existing:
        existing = conn.execute(
            """
            SELECT id FROM candidates
            WHERE kind = ? AND title = ? AND date(created_at) = ?
              AND status IN ('new', 'delivered', 'accepted')
            LIMIT 1
            """,
            (kind, title, day),
        ).fetchone()
        if existing:
            return None
    info = _score_context(
        conn,
        kind,
        {
            "relevance": relevance,
            "urgency": urgency,
            "actionability": actionability,
            "novelty": novelty,
        },
        moment,
        channel,
    )
    candidate = {
        "id": uuid4().hex,
        "kind": kind,
        "title": title,
        "body": body,
        "score": info["score"],
        "urgency": urgency,
        "actionability": actionability,
        "novelty": novelty,
        "status": "new",
        "created_at": moment.isoformat(),
    }
    if taint is not None:
        candidate["taint"] = taint
    conn.execute(
        """
        INSERT INTO candidates(id, signal_id, kind, title, body, score, urgency, actionability, novelty, status, created_at, taint)
        VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)
        """,
        (
            candidate["id"],
            body.get("signal_id"),
            kind,
            title,
            canonical(body),
            candidate["score"],
            urgency,
            actionability,
            novelty,
            candidate["created_at"],
            taint,
        ),
    )
    _record_decision(conn, candidate["id"], kind, info, moment, channel)
    if commit:
        conn.commit()
    return candidate


def _as_utc(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _week_bounds(week: str, now: datetime, zone: ZoneInfo) -> tuple:
    local = now.astimezone(zone)
    if week in ("current", "this"):
        start = local.date() - timedelta(days=local.weekday())
    elif week in ("last", "previous"):
        start = local.date() - timedelta(days=local.weekday() + 7)
    else:
        match = re.fullmatch(r"(\d{4})-W(\d{2})", str(week or ""))
        if not match:
            raise ValidationError("week must be current, last, or YYYY-Www")
        try:
            start = date.fromisocalendar(int(match.group(1)), int(match.group(2)), 1)
        except ValueError as exc:
            raise ValidationError("invalid ISO week: {}".format(week)) from exc
    return start, start + timedelta(days=6)


def _muted_topics(candidates: Dict[str, Dict[str, Any]], feedback: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    for item in feedback:
        if item["action"] != "mute":
            continue
        candidate = candidates.get(item["target"])
        if not candidate:
            continue
        topic = hashlib.sha256(str(candidate.get("title", "")).encode("utf-8")).hexdigest()[:12]
        counts[topic] = counts.get(topic, 0) + 1
    return [
        {"topic_hash": topic, "count": count}
        for topic, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:5]
    ]


def _report_counts(conn: sqlite3.Connection, start: datetime, end: datetime) -> Dict[str, Any]:
    candidates: Dict[str, Dict[str, Any]] = {}
    delivered: Dict[str, int] = {}
    deferred = 0
    emergency = 0
    for row in conn.execute("SELECT * FROM candidates").fetchall():
        item = row_to_dict(row)
        created = _as_utc(item.get("created_at"))
        if created is None or not (start <= created < end):
            continue
        candidates[item["id"]] = item
        if item["status"] == "new":
            deferred += 1
            continue
        delivered[item["kind"]] = delivered.get(item["kind"], 0) + 1
        if item["kind"] == "approval" and item["status"] in ("delivered", "accepted"):
            emergency += 1

    feedback_rows = []
    feedback_counts = {"accept": 0, "ignore": 0, "mute": 0}
    for row in conn.execute("SELECT * FROM feedback").fetchall():
        item = row_to_dict(row)
        stamp = _as_utc(item.get("ts"))
        if stamp is None or not (start <= stamp < end):
            continue
        feedback_rows.append(item)
        if item["action"] in feedback_counts:
            feedback_counts[item["action"]] += 1

    budget = []
    interrupts = 0
    for row in conn.execute("SELECT * FROM budgets ORDER BY date").fetchall():
        item = row_to_dict(row)
        try:
            day = date.fromisoformat(str(item["date"]))
        except ValueError:
            continue
        if start.date() <= day <= end.date():
            budget.append(
                {
                    "date": item["date"],
                    "channel": item.get("channel", "desktop"),
                    "sent": int(item["sent"]),
                    "max_sent": int(item["max_sent"]),
                }
            )
            interrupts += int(item["sent"])

    return {
        "window": {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "timezone": str(start.tzinfo),
        },
        "delivered_by_kind": delivered,
        "feedback": feedback_counts,
        # The reason is not known here: suppression happens in the dispatcher
        # (budget, quiet hours, score threshold), so name it undetermined
        # instead of inventing a cause.
        "deferred": {"total": deferred, "reasons": {"undetermined": deferred}},
        "budget": budget,
        "interrupts": interrupts,
        "emergency_lane": emergency,
        "false_positives": feedback_counts["mute"],
        "top_muted_topics": _muted_topics(candidates, feedback_rows),
    }


def _empty_counts(start: datetime, end: datetime) -> Dict[str, Any]:
    return {
        "window": {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "timezone": str(start.tzinfo),
        },
        "delivered_by_kind": {},
        "feedback": {"accept": 0, "ignore": 0, "mute": 0},
        "deferred": {"total": 0, "reasons": {}},
        "budget": [],
        "interrupts": 0,
        "emergency_lane": 0,
        "false_positives": 0,
        "top_muted_topics": [],
    }


def _checksum(week_start: str, week_end: str, timezone_name: str, counts: Dict[str, Any]) -> str:
    payload = {
        "week_start": week_start,
        "week_end": week_end,
        "timezone": timezone_name,
        "counts": counts,
    }
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def render_report(report: Dict[str, Any]) -> str:
    counts = report["counts"]
    lines = [
        "Weekly proactivity report — {} to {}".format(
            report["week_start"], report["week_end"]
        ),
        "Timezone: {} · checksum: {}…".format(report["timezone"], report["checksum"][:12]),
    ]
    if report.get("incomplete"):
        lines.append("INCOMPLETE: {}".format(report.get("incomplete_reason", "unknown")))
    lines.append("")
    lines.append("Interrupts: {} · deferred: {}".format(
        counts["interrupts"], counts["deferred"]["total"]
    ))
    lines.append("")
    lines.append("Delivered by kind")
    if counts["delivered_by_kind"]:
        for kind, count in sorted(counts["delivered_by_kind"].items()):
            lines.append("  {}: {}".format(kind, count))
    else:
        lines.append("  nothing delivered")
    lines.append("")
    lines.append("Feedback")
    for action in ("accept", "ignore", "mute"):
        lines.append("  {}: {}".format(action, counts["feedback"][action]))
    lines.append("")
    lines.append("Budget")
    if counts["budget"]:
        for row in counts["budget"]:
            width = int(round(10 * row["sent"] / row["max_sent"])) if row["max_sent"] else 0
            lines.append(
                "  {} {}{} {}/{}".format(
                    row["date"], "#" * width, "." * (10 - width), row["sent"], row["max_sent"]
                )
            )
    else:
        lines.append("  no interrupts recorded")
    lines.append("")
    lines.append("False positives flagged: {}".format(counts["false_positives"]))
    lines.append("Emergency lane (approval-path): {}".format(counts["emergency_lane"]))
    lines.append("")
    lines.append("Top muted topics (hashed)")
    if counts["top_muted_topics"]:
        for topic in counts["top_muted_topics"]:
            lines.append("  {} ×{}".format(topic["topic_hash"], topic["count"]))
    else:
        lines.append("  none")
    if report.get("incomplete"):
        lines.append("")
        lines.append("This report is incomplete; it is not a zero week.")
    return "\n".join(lines)


def _deliver_report(
    conn: sqlite3.Connection,
    home: Path,
    report: Dict[str, Any],
    delivered: bool,
) -> Dict[str, Any]:
    moment = _now(None)
    notification_id = report.get("notification_id") or uuid4().hex
    body = render_report(report)
    status = "generated"
    delivered_at = None
    if delivered:
        try:
            outbox = Path(home) / "outbox" / "notifications.jsonl"
            outbox.parent.mkdir(parents=True, exist_ok=True)
            with outbox.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {
                            "id": notification_id,
                            "ts": moment.isoformat(),
                            "kind": "proactivity_report",
                            "title": "Weekly proactivity report",
                            "body": body,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        except OSError:
            delivered = False
        else:
            status = "delivered"
            delivered_at = utc_now()
    row = conn.execute(
        "SELECT * FROM notifications WHERE id = ?", (notification_id,)
    ).fetchone()
    if row is None:
        conn.execute(
            """
            INSERT INTO notifications(id, ts, kind, title, body, status, delivered_at)
            VALUES(?, ?, 'proactivity_report', 'Weekly proactivity report', ?, ?, ?)
            """,
            (
                notification_id,
                moment.isoformat(),
                body,
                status if delivered else "queued",
                delivered_at,
            ),
        )
    else:
        conn.execute(
            "UPDATE notifications SET body = ?, status = ?, delivered_at = ? WHERE id = ?",
            (body, status if delivered else "queued", delivered_at, notification_id),
        )
    conn.execute(
        "UPDATE proactivity_reports SET status = ?, delivered_at = ?, notification_id = ? WHERE id = ?",
        (status if delivered else "undelivered", delivered_at, notification_id, report["id"]),
    )
    conn.commit()
    report["status"] = status if delivered else "undelivered"
    report["delivered_at"] = delivered_at
    report["notification_id"] = notification_id
    obs.incr(conn, "proactivity.report.{}".format(report["status"]))
    return report


def weekly_report(
    conn: sqlite3.Connection,
    week: str = "current",
    timezone_name: str = "UTC",
    now: Optional[datetime] = None,
    home: Optional[Path] = None,
    deliver: bool = True,
    persist: bool = True,
) -> Dict[str, Any]:
    """Build the weekly transparency report from candidates/feedback/budgets."""
    moment = _now(now)
    if timezone_name == "UTC":
        # UTC is a fixed offset. Using the built-in avoids a tzdata file read,
        # which the bench scenario sandbox denies outside its temp home.
        zone = timezone.utc
    else:
        try:
            zone = ZoneInfo(timezone_name)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValidationError("unknown timezone: {}".format(timezone_name)) from exc
    # Week boundaries follow the user's own calendar: a Monday 01:00 local
    # moment is still Sunday in UTC and must not report last week.
    start_date, end_date = _week_bounds(week, moment, zone)
    start = datetime.combine(start_date, time.min, tzinfo=zone)
    end = start + timedelta(days=7)
    required = ("candidates", "feedback", "budgets", "proactivity_reports")
    missing = [
        table
        for table in required
        if conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,),
        ).fetchone()
        is None
    ]
    counts = _empty_counts(start, end) if missing else _report_counts(conn, start, end)
    checksum = _checksum(start_date.isoformat(), end_date.isoformat(), timezone_name, counts)
    incomplete = bool(missing)
    incomplete_reason = (
        "missing tables: {}".format(", ".join(missing)) if missing else None
    )

    existing = None
    if not missing:
        existing = conn.execute(
            "SELECT * FROM proactivity_reports WHERE week_start = ? AND timezone = ?",
            (start_date.isoformat(), timezone_name),
        ).fetchone()
    if existing:
        report = row_to_dict(existing)
        report["counts"] = json_load(report.pop("counts_json")) or {}
        report["incomplete"] = bool(report.get("incomplete"))
        report["replayed"] = True
        optout = str(get_setting(conn, "proactivity.report.optout", "0")) == "1"
        if deliver and not optout and report["status"] != "delivered" and home is not None:
            report = _deliver_report(conn, Path(home), report, delivered=True)
        report["text"] = render_report(report)
        return report

    report = {
        "id": uuid4().hex,
        "week_start": start_date.isoformat(),
        "week_end": end_date.isoformat(),
        "timezone": timezone_name,
        "generated_at": utc_now(),
        "counts": counts,
        "checksum": checksum,
        "status": "generated",
        "incomplete": incomplete,
        "incomplete_reason": incomplete_reason,
        "delivered_at": None,
        "notification_id": None,
        "replayed": False,
    }
    optout = str(get_setting(conn, "proactivity.report.optout", "0")) == "1"
    if optout:
        report["status"] = "suppressed"
    if persist and not missing:
        conn.execute(
            """
            INSERT INTO proactivity_reports(
                id, week_start, week_end, timezone, generated_at, counts_json,
                checksum, status, incomplete, incomplete_reason, delivered_at,
                notification_id
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
            """,
            (
                report["id"],
                report["week_start"],
                report["week_end"],
                report["timezone"],
                report["generated_at"],
                canonical(counts),
                checksum,
                report["status"],
                int(incomplete),
            ),
        )
        conn.commit()
        obs.audit(
            conn,
            "proactivity.report",
            target=report["id"],
            detail={
                "week_start": report["week_start"],
                "week_end": report["week_end"],
                "checksum": checksum,
                "incomplete": incomplete,
            },
        )
    if deliver and not optout and home is not None and not missing:
        report = _deliver_report(conn, Path(home), report, delivered=True)
    report["text"] = render_report(report)
    return report

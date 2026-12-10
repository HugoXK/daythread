"""Signals, candidates, interrupt budget, and feedback."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import controls, obs
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import ValidationError

DEFAULTS = {
    "proactivity.max_per_day": "3",
    "proactivity.min_score": "0.35",
    "proactivity.quiet_start": "22",
    "proactivity.quiet_end": "7",
}


def _now(now: Optional[datetime]) -> datetime:
    return now or datetime.now(timezone.utc)


def _setting(conn: sqlite3.Connection, key: str) -> str:
    return str(get_setting(conn, key, DEFAULTS[key]))


def ingest_signal(
    conn: sqlite3.Connection,
    source: str,
    kind: str,
    payload: Dict[str, Any],
    dedupe_key: Optional[str] = None,
    taint: str = "trusted",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    moment = _now(now)
    if dedupe_key:
        window = (moment - timedelta(hours=24)).isoformat()
        existing = conn.execute(
            "SELECT * FROM signals WHERE source = ? AND kind = ? AND dedupe_key = ? AND taint = ? AND ts >= ? ORDER BY ts DESC LIMIT 1",
            (source, kind, dedupe_key, taint, window),
        ).fetchone()
        if existing:
            item = row_to_dict(existing)
            item["payload"] = json_load(item["payload"])
            return item
    signal_id = uuid4().hex
    conn.execute(
        "INSERT INTO signals(id, source, kind, payload, ts, taint, dedupe_key, processed) VALUES(?, ?, ?, ?, ?, ?, ?, 0)",
        (signal_id, source, kind, canonical(payload), moment.isoformat(), taint, dedupe_key),
    )
    conn.commit()
    obs.incr(conn, "signals.ingested")
    return {
        "id": signal_id,
        "source": source,
        "kind": kind,
        "payload": payload,
        "ts": moment.isoformat(),
        "taint": taint,
        "dedupe_key": dedupe_key,
        "processed": 0,
    }


def list_signals(conn: sqlite3.Connection, unprocessed: bool = False, limit: int = 50) -> List[Dict[str, Any]]:
    where = " WHERE processed = 0" if unprocessed else ""
    rows = conn.execute(
        "SELECT * FROM signals{} ORDER BY ts DESC LIMIT ?".format(where), (limit,)
    ).fetchall()
    items = []
    for row in rows:
        item = row_to_dict(row)
        item["payload"] = json_load(item["payload"])
        items.append(item)
    return items


def ensure_budget(conn: sqlite3.Connection, now: Optional[datetime] = None) -> Dict[str, Any]:
    day = _now(now).date().isoformat()
    max_sent = int(_setting(conn, "proactivity.max_per_day"))
    conn.execute(
        "INSERT OR IGNORE INTO budgets(date, sent, max_sent) VALUES(?, 0, ?)",
        (day, max_sent),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM budgets WHERE date = ?", (day,)).fetchone()
    return dict(row)


def record_interrupt(conn: sqlite3.Connection, now: Optional[datetime] = None) -> Dict[str, Any]:
    ensure_budget(conn, now)
    day = _now(now).date().isoformat()
    conn.execute("UPDATE budgets SET sent = sent + 1 WHERE date = ?", (day,))
    conn.commit()
    obs.incr(conn, "proactivity.interrupts")
    row = conn.execute("SELECT * FROM budgets WHERE date = ?", (day,)).fetchone()
    return dict(row)


def can_interrupt(conn: sqlite3.Connection, now: Optional[datetime] = None) -> bool:
    moment = _now(now)
    budget = ensure_budget(conn, moment)
    if budget["sent"] >= budget["max_sent"]:
        return False
    start = int(_setting(conn, "proactivity.quiet_start"))
    end = int(_setting(conn, "proactivity.quiet_end"))
    hour = moment.hour
    if start != end:
        if start > end:
            quiet = hour >= start or hour < end
        else:
            quiet = start <= hour < end
        if quiet:
            return False
    return True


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
            )
        )

    for signal in conn.execute(
        "SELECT * FROM signals WHERE processed = 0 ORDER BY ts ASC"
    ).fetchall():
        signal_dict = dict(signal)
        payload = json_load(signal_dict["payload"]) or {}
        created.append(
            _candidate(
                conn,
                kind="signal:{}".format(signal_dict["kind"]),
                title=str(payload.get("title") or signal_dict["kind"]),
                body={"signal_id": signal_dict["id"], "payload": payload},
                relevance=0.6,
                urgency=0.5,
                actionability=0.4,
                novelty=0.8,
                now=moment,
            )
        )
        conn.execute("UPDATE signals SET processed = 1 WHERE id = ?", (signal_dict["id"],))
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
    for entry in entries:
        title = entry["title"]
        key = (entry["kind"], title)
        if key in existing:
            continue
        urgency = float(entry.get("urgency", 0.5))
        actionability = float(entry.get("actionability", 0.5))
        novelty = float(entry.get("novelty", 0.5))
        relevance = float(entry.get("relevance", 0.5))
        score = round(
            0.35 * relevance
            + 0.30 * urgency
            + 0.20 * actionability
            + 0.15 * novelty,
            3,
        )
        candidate = {
            "id": uuid4().hex,
            "kind": entry["kind"],
            "title": title,
            "body": entry["body"],
            "score": score,
            "urgency": urgency,
            "actionability": actionability,
            "novelty": novelty,
            "status": "new",
            "created_at": moment.isoformat(),
        }
        rows.append(
            (
                candidate["id"],
                candidate["body"].get("signal_id"),
                candidate["kind"],
                title,
                canonical(candidate["body"]),
                score,
                urgency,
                actionability,
                novelty,
                candidate["created_at"],
            )
        )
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
            else:
                conn.executemany(
                    """
                    INSERT INTO candidates(id, signal_id, kind, title, body, score,
                        urgency, actionability, novelty, status, created_at)
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)
                    """,
                    rows,
                )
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


def proactive(
    conn: sqlite3.Connection,
    now: Optional[datetime] = None,
    deliver: bool = False,
) -> Dict[str, Any]:
    moment = _now(now)
    generate_candidates(conn, now=moment)
    budget = ensure_budget(conn, moment)
    min_score = float(_setting(conn, "proactivity.min_score"))
    remaining = max(budget["max_sent"] - budget["sent"], 0)
    candidates = list_candidates(conn, status="new", limit=50)
    selected = [item for item in candidates if item["score"] >= min_score][:remaining]

    deferred = False
    if deliver and controls.frozen(conn, "proactivity"):
        # The kill switch silences delivery; candidates stay `new` and are
        # offered again once the scope is cleared, so nothing is lost.
        selected = []
        deferred = True
    if deliver and not can_interrupt(conn, moment):
        selected = []
        deferred = True

    if deliver and not deferred:
        for item in selected:
            conn.execute(
                "UPDATE candidates SET status = 'delivered' WHERE id = ?", (item["id"],)
            )
            record_interrupt(conn, moment)
        if selected:
            briefing_id = uuid4().hex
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
        budget = ensure_budget(conn, moment)

    return {
        "budget": budget,
        "candidates": candidates,
        "selected": selected,
        "can_interrupt": can_interrupt(conn, moment),
        "deferred": deferred,
    }


def feedback(conn: sqlite3.Connection, target: str, action: str) -> Dict[str, Any]:
    if action not in ("accept", "ignore", "mute"):
        raise ValueError("feedback action must be accept, ignore, or mute")
    feedback_id = uuid4().hex
    conn.execute(
        "INSERT INTO feedback(id, target, action, ts) VALUES(?, ?, ?, ?)",
        (feedback_id, target, action, utc_now()),
    )
    status_map = {"accept": "accepted", "ignore": "ignored", "mute": "muted"}
    conn.execute(
        "UPDATE candidates SET status = ? WHERE id = ?", (status_map[action], target)
    )
    conn.commit()
    obs.incr(conn, "proactivity.feedback.{}".format(action))
    return {"id": feedback_id, "target": target, "action": action}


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
) -> Optional[Dict[str, Any]]:
    day = now.date().isoformat()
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
    score = (
        0.35 * relevance
        + 0.30 * urgency
        + 0.20 * actionability
        + 0.15 * novelty
    )
    candidate = {
        "id": uuid4().hex,
        "kind": kind,
        "title": title,
        "body": body,
        "score": round(score, 3),
        "urgency": urgency,
        "actionability": actionability,
        "novelty": novelty,
        "status": "new",
        "created_at": now.isoformat(),
    }
    conn.execute(
        """
        INSERT INTO candidates(id, signal_id, kind, title, body, score, urgency, actionability, novelty, status, created_at)
        VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)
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
        ),
    )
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

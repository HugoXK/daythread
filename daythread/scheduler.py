"""Anchored scheduler: morning/evening briefs, notifications, maintenance."""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from . import brief, human, maintenance, memory, obs, proactivity, timers, webhook
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import ValidationError, coerce_error

JOBS = ("morning", "evening", "maintenance")


def tick(
    conn: sqlite3.Connection,
    home: Path,
    job: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    moment = now or datetime.now(timezone.utc)
    # #60: every tick is a chance to catch up.  A process that was down while a
    # timer came due wakes it here, before the job runs, so a scheduled brief
    # never delays a run the user is waiting on.
    expired = human.expire(conn, now=moment)
    woken = timers.wake_due(conn, home, now=moment)
    wake_info = {"wakeups": len(woken), "human_tasks_expired": len(expired)}
    selected_job = job or ("morning" if moment.hour < 12 else "evening")
    if selected_job not in JOBS:
        raise ValidationError("unknown job: {} (expected {})".format(selected_job, ", ".join(JOBS)))
    scheduled_for = "{}:{}".format(moment.date().isoformat(), selected_job)
    existing = conn.execute(
        "SELECT * FROM scheduler_runs WHERE job = ? AND scheduled_for = ?",
        (selected_job, scheduled_for),
    ).fetchone()
    if existing:
        result = row_to_dict(existing)
        result["detail"] = json_load(result["detail"])
        result["already_ran"] = True
        result["wakeups"] = wake_info["wakeups"]
        result["human_tasks_expired"] = wake_info["human_tasks_expired"]
        return result

    run_id = uuid4().hex
    started = utc_now()
    conn.execute(
        """
        INSERT INTO scheduler_runs(id, job, scheduled_for, started_at, status, detail)
        VALUES(?, ?, ?, ?, 'running', '{}')
        """,
        (run_id, selected_job, scheduled_for, started),
    )
    conn.commit()

    try:
        if selected_job == "maintenance":
            decayed = memory.decay(conn, now=moment)
            archived = memory.archive_stale(conn, now=moment)
            lifecycle = memory.lifecycle_stats(conn)
            obs.set_metric(conn, "memory.pinned", float(lifecycle["pinned"]))
            obs.set_metric(conn, "memory.archived", float(lifecycle["archived"]))
            pruned = maintenance.prune(
                conn,
                older_than_days=int(get_setting(conn, "maintenance.retention_days", "90") or 90),
                keep_recent_runs=int(get_setting(conn, "maintenance.keep_runs", "200") or 200),
            )
            warn_days = int(get_setting(conn, "webhook.expiry_warn_days", "14") or 14)
            renewals = webhook.scan_renewals(
                conn, home, now=moment, warn_days=warn_days
            )
            expiring_sources = sorted(
                item["source"]
                for item in renewals
                if item["action"] in ("reminded", "already_reminded")
            )
            if expiring_sources:
                obs.audit(
                    conn,
                    "webhook.expiry.warned",
                    actor="scheduler",
                    target=",".join(expiring_sources),
                    detail={"days": warn_days, "count": len(expiring_sources)},
                )
            detail = {
                "decayed_facts": decayed,
                "archived_facts": archived,
                "pinned_facts": lifecycle["pinned"],
                "pruned": pruned,
                "webhook_expiry_warnings": len(expiring_sources),
            }
            status = "ok"
        else:
            proactive = proactivity.proactive(conn, now=moment, deliver=True)
            data = (
                brief.morning_brief(conn, now=moment)
                if selected_job == "morning"
                else brief.evening_brief(conn, now=moment)
            )
            delivered = bool(proactive["selected"]) and not proactive["deferred"]
            record = brief.compose(
                conn,
                selected_job,
                now=moment,
                home=home,
                data=data,
                notify=True,
                delivered=delivered,
            )
            notification_id = record.get("notification_id")
            status = "delivered" if record.get("status") == "delivered" else "queued"
            detail = {
                "notification_id": notification_id,
                "brief_id": record["id"],
                "degraded": record.get("degraded", 0),
                "fallback_reason": record.get("fallback_reason"),
                "candidates": len(proactive["candidates"]),
                "selected": len(proactive["selected"]),
                "deferred": proactive["deferred"],
                "budget": proactive["budget"],
            }
            conn.execute(
                """
                INSERT INTO briefings(id, kind, date, payload, delivered_at, created_at)
                VALUES(?, ?, ?, ?, ?, ?)
                """,
                (
                    uuid4().hex,
                    selected_job,
                    moment.date().isoformat(),
                    canonical(data),
                    utc_now() if delivered else None,
                    utc_now(),
                ),
            )
            conn.commit()

        detail.update(wake_info)
        conn.execute(
            """
            UPDATE scheduler_runs SET finished_at = ?, status = ?, detail = ?
            WHERE id = ?
            """,
            (utc_now(), status, canonical(detail), run_id),
        )
        conn.commit()
        obs.incr(conn, "scheduler.{}".format(selected_job))
        obs.audit(
            conn,
            "scheduler.tick",
            actor="scheduler",
            target=selected_job,
            detail={"scheduled_for": scheduled_for, "status": status},
        )
    except Exception as exc:  # noqa: BLE001 - record the failure and keep the daemon alive
        error = coerce_error(exc)
        detail = {
            "error": error.message,
            "code": error.code,
            "trace_id": error.trace_id,
            "type": type(exc).__name__,
        }
        conn.execute(
            "UPDATE scheduler_runs SET finished_at = ?, status = 'error', detail = ? WHERE id = ?",
            (utc_now(), canonical(detail), run_id),
        )
        conn.commit()
        obs.incr(conn, "scheduler.errors")
        obs.get_logger().warning(
            "scheduler job %s failed: %s (trace %s)", selected_job, error.code, error.trace_id
        )
        return {
            "id": run_id,
            "job": selected_job,
            "scheduled_for": scheduled_for,
            "status": "error",
            "error": error.message,
            "error_code": error.code,
            "trace_id": error.trace_id,
            "already_ran": False,
        }

    row = conn.execute("SELECT * FROM scheduler_runs WHERE id = ?", (run_id,)).fetchone()
    result = row_to_dict(row)
    result["detail"] = json_load(result["detail"])
    result["already_ran"] = False
    result["wakeups"] = wake_info["wakeups"]
    result["human_tasks_expired"] = wake_info["human_tasks_expired"]
    return result


def run_due(
    conn: sqlite3.Connection,
    home: Path,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    moment = now or datetime.now(timezone.utc)
    results = []
    hour = moment.hour
    if 6 <= hour < 12:
        results.append(tick(conn, home, "morning", now=moment))
    elif 18 <= hour < 23:
        results.append(tick(conn, home, "evening", now=moment))
    elif hour == 3:
        results.append(tick(conn, home, "maintenance", now=moment))
    return results


def daemon(
    home: Path,
    db_path: Path,
    interval: int = 60,
    max_ticks: Optional[int] = None,
) -> None:
    from .db import connect, init_db

    ticks = 0
    while True:
        conn = connect(db_path)
        try:
            init_db(conn)
            run_due(conn, home)
        finally:
            conn.close()
        ticks += 1
        if max_ticks is not None and ticks >= max_ticks:
            return
        time.sleep(max(interval, 1))


def list_notifications(
    conn: sqlite3.Connection,
    limit: int = 50,
    before: Optional[Tuple[str, str]] = None,
) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM notifications"
    params: List[Any] = []
    if before is not None:
        sql += " WHERE (ts < ? OR (ts = ? AND id < ?))"
        params.extend([before[0], before[0], before[1]])
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"
    params.append(limit)
    return [dict(row) for row in conn.execute(sql, params).fetchall()]


def list_scheduler_runs(conn: sqlite3.Connection, limit: int = 20) -> List[Dict[str, Any]]:
    items = []
    for row in conn.execute(
        "SELECT * FROM scheduler_runs ORDER BY started_at DESC LIMIT ?", (limit,)
    ).fetchall():
        item = dict(row)
        item["detail"] = json_load(item["detail"])
        items.append(item)
    return items


def _has_queued_notification(conn: sqlite3.Connection, kind: str, title: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM notifications
        WHERE kind = ? AND title = ? AND status = 'queued'
        LIMIT 1
        """,
        (kind, title),
    ).fetchone()
    return row is not None


def _notify(
    conn: sqlite3.Connection,
    home: Path,
    kind: str,
    title: str,
    body: str,
    delivered: bool,
    moment: datetime,
) -> str:
    notification_id = uuid4().hex
    conn.execute(
        """
        INSERT INTO notifications(id, ts, kind, title, body, status, delivered_at)
        VALUES(?, ?, ?, ?, ?, ?, ?)
        """,
        (
            notification_id,
            moment.isoformat(),
            kind,
            title,
            body,
            "delivered" if delivered else "queued",
            utc_now() if delivered else None,
        ),
    )
    conn.commit()
    if delivered:
        outbox = Path(home) / "outbox" / "notifications.jsonl"
        outbox.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "id": notification_id,
            "ts": moment.isoformat(),
            "kind": kind,
            "title": title,
            "body": body,
        }
        with outbox.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        obs.incr(conn, "notifications.delivered")
    else:
        obs.incr(conn, "notifications.queued")
    return notification_id

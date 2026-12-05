"""Morning and evening briefs from local state."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from uuid import uuid4

from . import ledger, obs, proactivity
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import ValidationError


def _today(now: Optional[datetime]) -> datetime:
    return now or datetime.now(timezone.utc)


def _row(row: sqlite3.Row) -> Dict[str, Any]:
    return row_to_dict(row)


def _fact(row: sqlite3.Row) -> Dict[str, Any]:
    item = _row(row)
    item["object"] = json_load(item["object"])
    return item


def _run(row: sqlite3.Row) -> Dict[str, Any]:
    item = _row(row)
    item["args"] = json_load(item["args"])
    return item


def _display_runs(runs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The brief carries run rows, so a reader gets the display copy.

    `runtime.display_run` returns copies and leaves SQLite untouched, so
    execution still reads the raw row. Imported lazily so `brief` stays
    importable without pulling the executor in at module load.
    """
    from . import runtime

    return [runtime.display_run(item) for item in runs]


def _facts(conn: sqlite3.Connection, sql: str, params: tuple) -> List[Dict[str, Any]]:
    return [_fact(row) for row in conn.execute(sql, params).fetchall()]


def morning_brief(
    conn: sqlite3.Connection, now: Optional[datetime] = None
) -> Dict[str, Any]:
    day = _today(now).date().isoformat()
    events = [
        _row(row)
        for row in conn.execute(
            "SELECT * FROM calendar_events WHERE date(start) = ? ORDER BY start",
            (day,),
        ).fetchall()
    ]
    tasks = [
        _row(row)
        for row in conn.execute(
            """
            SELECT * FROM tasks
            WHERE status = 'open' AND (due IS NULL OR date(due) <= ?)
            ORDER BY CASE WHEN due IS NULL THEN 1 ELSE 0 END, due
            """,
            (day,),
        ).fetchall()
    ]
    commitments = _facts(
        conn,
        """
        SELECT * FROM facts
        WHERE deleted_at IS NULL
          AND sensitivity NOT IN ('secret', 'health')
          AND (predicate IN ('commitment', 'promise', 'due') OR subject_type = 'goal')
        ORDER BY updated_at DESC LIMIT 5
        """,
        (),
    )
    pending = [
        _run(row)
        for row in conn.execute(
            "SELECT * FROM runs WHERE state = 'pending_approval' ORDER BY created_at"
        ).fetchall()
    ]
    messages = _messages(conn)
    candidates = proactivity.list_candidates(conn, status="new", limit=5)
    return {
        "kind": "morning",
        "date": day,
        "calendar": events,
        "tasks": tasks,
        "commitments": commitments,
        "messages": messages,
        "candidates": candidates,
        "pending_approvals": _display_runs(pending),
    }


def evening_brief(
    conn: sqlite3.Connection, now: Optional[datetime] = None
) -> Dict[str, Any]:
    base = _today(now)
    today = base.date().isoformat()
    tomorrow = (base + timedelta(days=1)).date().isoformat()
    events = [
        _row(row)
        for row in conn.execute(
            "SELECT * FROM calendar_events WHERE date(start) = ? ORDER BY start",
            (tomorrow,),
        ).fetchall()
    ]
    open_tasks = [
        _row(row)
        for row in conn.execute(
            "SELECT * FROM tasks WHERE status = 'open' ORDER BY due"
        ).fetchall()
    ]
    done_today = [
        _row(row)
        for row in conn.execute(
            "SELECT * FROM tasks WHERE status = 'done' AND date(updated_at) = ?",
            (today,),
        ).fetchall()
    ]
    pending = [
        _run(row)
        for row in conn.execute(
            "SELECT * FROM runs WHERE state = 'pending_approval' ORDER BY created_at"
        ).fetchall()
    ]
    recent = _facts(
        conn,
        "SELECT * FROM facts WHERE deleted_at IS NULL AND sensitivity NOT IN ('secret', 'health') ORDER BY updated_at DESC LIMIT 5",
        (),
    )
    messages = _messages(conn)
    candidates = proactivity.list_candidates(conn, status="new", limit=5)
    return {
        "kind": "evening",
        "date": today,
        "tomorrow": tomorrow,
        "calendar": events,
        "tasks": open_tasks,
        "completed_today": done_today,
        "messages": messages,
        "candidates": candidates,
        "pending_approvals": _display_runs(pending),
        "recent_facts": recent,
    }


SECTION_KEYS = ("highlights", "schedule", "tasks", "needs_attention", "suggested_actions")
KINDS = ("morning", "evening")
LENGTHS = ("short", "standard", "long")
_LIMITS = {
    "short": {"highlights": 2, "schedule": 3, "tasks": 3, "needs_attention": 3, "suggested_actions": 2},
    "standard": {"highlights": 3, "schedule": 5, "tasks": 5, "needs_attention": 5, "suggested_actions": 4},
    "long": {"highlights": 5, "schedule": 10, "tasks": 10, "needs_attention": 10, "suggested_actions": 8},
}

# Framing may connect the facts, not introduce new ones. These tokens carry no
# factual content, so they do not have to appear in the selected state.
_FRAMING_WORDS = frozenset(
    """
    a about above after again all also an and any are around as at be because
    before being below between both but by can could day did do does doing down
    during each early either else enough even ever every few first for from
    further get give go good had has have having he her here hers him his how
    i if in into is it its itself just keep last later least less let like
    likely little long made make many may me might more most much must my near
    need next no nor not now of off on once one only or other our out over own
    perhaps please plus put rather really same say see seem she should since so
    some start still such take than that the their them then there these they
    thing think this those though through thus time to too toward two under
    until up upon us very via was way we well were what when where whether which
    while who whom why will with within without would yet you your yours
    morning evening brief today tomorrow focus note plan review schedule status
    summary update action actions attention highlight highlights priority
    priorities suggested task tasks calendar reminder reminders clear all
    """.split()
)


def _citation(kind: str, item_id: str, label: str, fact_id: Optional[str] = None) -> Dict[str, Any]:
    citation = {
        "id": "{}:{}".format(kind, item_id),
        "kind": kind,
        "label": str(label)[:80],
    }
    if fact_id:
        citation["fact_id"] = fact_id
    return citation


def _text_item(
    text: str,
    evidence_id: str,
    kind: str,
    **extra: Any,
) -> Dict[str, Any]:
    item = {"text": text, "evidence_id": evidence_id, "kind": kind}
    item.update(extra)
    return item


def _sections(
    data: Dict[str, Any], length: str, include_sensitive: bool = False
) -> tuple:
    limits = _LIMITS[length]
    citations: Dict[str, Dict[str, Any]] = {}

    def add_citation(citation: Dict[str, Any]) -> str:
        citations.setdefault(citation["id"], citation)
        return citation["id"]

    highlights: List[Dict[str, Any]] = []
    for candidate in data.get("candidates", []):
        if len(highlights) >= limits["highlights"]:
            break
        if candidate.get("sensitivity") in ("secret", "health"):
            continue
        evidence = add_citation(
            _citation("candidate", candidate["id"], candidate.get("title", "candidate"))
        )
        highlights.append(
            _text_item(
                "{} (score {:.2f})".format(
                    candidate.get("title", "Candidate"),
                    float(candidate.get("score", 0.0)),
                ),
                evidence,
                "candidate",
                confidence=float(candidate.get("score", 0.0)),
            )
        )
    if not highlights:
        for task in data.get("tasks", [])[: limits["highlights"]]:
            evidence = add_citation(_citation("task", task["id"], task.get("title", "task")))
            highlights.append(
                _text_item(
                    "Finish {}".format(task.get("title", "task")),
                    evidence,
                    "task",
                    confidence=1.0,
                )
            )

    schedule: List[Dict[str, Any]] = []
    for event in data.get("calendar", [])[: limits["schedule"]]:
        evidence = add_citation(
            _citation("event", event["id"], event.get("title", "event"))
        )
        schedule.append(
            _text_item(
                "{}  {}".format(event.get("start", ""), event.get("title", "")),
                evidence,
                "event",
                confidence=1.0,
            )
        )

    tasks: List[Dict[str, Any]] = []
    for task in data.get("tasks", [])[: limits["tasks"]]:
        evidence = add_citation(_citation("task", task["id"], task.get("title", "task")))
        due = task.get("due")
        tasks.append(
            _text_item(
                "{}{}".format(task.get("title", ""), " (due {})".format(due) if due else ""),
                evidence,
                "task",
                confidence=1.0,
            )
        )

    needs: List[Dict[str, Any]] = []
    for fact in data.get("commitments", data.get("recent_facts", [])):
        if len(needs) >= limits["needs_attention"]:
            break
        if not include_sensitive and fact.get("sensitivity") in ("secret", "health"):
            continue
        value = fact.get("object")
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False)
        evidence = add_citation(
            _citation(
                "fact",
                fact["id"],
                "{} {}".format(fact.get("predicate", ""), value),
                fact_id=fact["id"],
            )
        )
        needs.append(
            _text_item(
                "{} · {} · {}".format(
                    fact.get("subject_id", ""), fact.get("predicate", ""), value
                ),
                evidence,
                "fact",
                fact_id=fact["id"],
                confidence=float(fact.get("confidence", 1.0)),
            )
        )
    for run in data.get("pending_approvals", []):
        if len(needs) >= limits["needs_attention"]:
            break
        evidence = add_citation(
            _citation("run", run["id"], "{} approval".format(run.get("tool", "run")))
        )
        needs.append(
            _text_item(
                "Approval needed: {} {}".format(
                    run.get("tool", ""), _args_hint(run.get("args", {}))
                ).strip(),
                evidence,
                "run",
                confidence=1.0,
            )
        )

    actions: List[Dict[str, Any]] = []
    for run in data.get("pending_approvals", [])[: limits["suggested_actions"]]:
        evidence = add_citation(
            _citation("run", run["id"], "{} approval".format(run.get("tool", "run")))
        )
        actions.append(
            _text_item(
                "Review and approve {} ({}).".format(run.get("tool", "run"), run["id"][:8]),
                evidence,
                "run",
                confidence=1.0,
            )
        )
    for task in data.get("tasks", []):
        if len(actions) >= limits["suggested_actions"]:
            break
        evidence = add_citation(_citation("task", task["id"], task.get("title", "task")))
        actions.append(
            _text_item(
                "Finish or reschedule {}.".format(task.get("title", "task")),
                evidence,
                "task",
                confidence=1.0,
            )
        )

    sections = {
        "highlights": highlights,
        "schedule": schedule,
        "tasks": tasks,
        "needs_attention": needs,
        "suggested_actions": actions,
    }
    return sections, list(citations.values())


def _prompt(kind: str, sections: Dict[str, List[Dict[str, Any]]]) -> str:
    facts = []
    for key in SECTION_KEYS:
        for item in sections[key]:
            facts.append("- {}".format(item["text"]))
    return (
        "Write one short framing sentence for a {} brief. Use only these facts; "
        "do not add names, numbers, or claims.\n{}".format(kind, "\n".join(facts))
    )


def _grounded(text: str, sections: Dict[str, List[Dict[str, Any]]]) -> Optional[str]:
    corpus = " ".join(
        item["text"] for key in SECTION_KEYS for item in sections[key]
    ).lower()
    tokens = re.findall(r"[a-z0-9']+", text.lower())
    unknown = sorted(
        {
            token
            for token in tokens
            if (len(token) >= 4 or any(char.isdigit() for char in token))
            and token not in _FRAMING_WORDS
            and token not in corpus
        }
    )
    if unknown:
        # Do not echo the model's invented tokens back to the user.
        return "synthesis rejected: content not grounded in selected facts"
    return None


def _synthesize(
    conn: sqlite3.Connection,
    kind: str,
    sections: Dict[str, List[Dict[str, Any]]],
    synthesize: Optional[Callable[[str], str]],
) -> tuple:
    if synthesize is None:
        if str(get_setting(conn, "model.provider", "local.echo")) == "local.echo":
            return None, None

        def synthesize(prompt: str) -> str:
            from . import models

            return models.ask(conn, prompt, task="brief").text

    try:
        text = str(synthesize(_prompt(kind, sections)) or "").strip()
    except Exception as exc:  # noqa: BLE001 - degradation is part of the contract
        reason = (
            "timeout"
            if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower()
            else type(exc).__name__
        )
        # Never echo exception text: it can contain the prompt or local paths.
        return None, "model {}: framing unavailable".format(reason)
    if not text:
        return None, "model returned an empty framing"
    problem = _grounded(text, sections)
    if problem:
        return None, problem
    return text[:240], None


def _render_sections(record: Dict[str, Any]) -> str:
    kind = record.get("kind", "morning")
    title = "Morning brief" if kind == "morning" else "Evening brief"
    lines = ["{} — {}".format(title, record.get("date", ""))]
    if record.get("framing"):
        lines.append(record["framing"])
    if record.get("degraded"):
        lines.append("(degraded: {})".format(record.get("fallback_reason", "fallback")))
    labels = (
        ("highlights", "Highlights"),
        ("schedule", "Tomorrow" if kind == "evening" else "Schedule"),
        ("tasks", "Tasks"),
        ("needs_attention", "Needs attention"),
        ("suggested_actions", "Suggested actions"),
    )
    for key, label in labels:
        items = record["sections"].get(key, [])
        lines.append("")
        if not items:
            lines.append("{}: nothing.".format(label))
            continue
        lines.append("{} ({})".format(label, len(items)))
        for item in items:
            short = item["evidence_id"].split(":", 1)[-1][:8]
            lines.append("  - {} [c:{}]".format(item["text"], short))
    return "\n".join(lines)


def _record(row: sqlite3.Row, replayed: bool = False) -> Dict[str, Any]:
    record = row_to_dict(row)
    record["sections"] = json_load(record.pop("sections_json")) or {}
    record["citations"] = json_load(record.pop("citations_json")) or []
    record["degraded"] = int(record.get("degraded") or 0)
    record["text"] = _render_sections(record)
    record["replayed"] = replayed
    return record


def compose(
    conn: sqlite3.Connection,
    kind: str = "morning",
    length: str = "standard",
    now: Optional[datetime] = None,
    home: Optional[Path] = None,
    data: Optional[Dict[str, Any]] = None,
    notify: bool = False,
    delivered: bool = True,
    synthesize: Optional[Callable[[str], str]] = None,
    include_sensitive: bool = False,
    persist: bool = True,
) -> Dict[str, Any]:
    """Compose, persist and (optionally) deliver one idempotent daily brief."""
    if kind not in KINDS:
        raise ValidationError("brief kind must be morning or evening")
    if length not in LENGTHS:
        raise ValidationError("brief length must be short, standard, or long")
    started = time.perf_counter()
    moment = _today(now)
    local_date = moment.date().isoformat()
    existing = conn.execute(
        "SELECT * FROM briefs WHERE kind = ? AND local_date = ?", (kind, local_date)
    ).fetchone()
    if existing:
        record = _record(existing, replayed=True)
        if notify and record.get("status") != "delivered":
            record = _deliver(conn, record, home, delivered)
        return record

    if data is None:
        data = morning_brief(conn, now=moment) if kind == "morning" else evening_brief(conn, now=moment)
    sections, citations = _sections(data, length, include_sensitive=include_sensitive)
    framing, fallback_reason = _synthesize(conn, kind, sections, synthesize)
    record = {
        "id": uuid4().hex,
        "kind": kind,
        "date": local_date,
        "local_date": local_date,
        "generated_at": utc_now(),
        "model": str(get_setting(conn, "model.provider", "local.echo")),
        "context_hash": hashlib.sha256(canonical(sections).encode("utf-8")).hexdigest(),
        "sections": sections,
        "citations": citations,
        "length": length,
        "status": "generated",
        "degraded": 1 if fallback_reason else 0,
        "fallback_reason": fallback_reason,
        "framing": framing,
        "delivered_at": None,
        "notification_id": uuid4().hex if notify else None,
    }
    if persist:
        try:
            conn.execute(
                """
                INSERT INTO briefs(
                    id, kind, local_date, generated_at, model, context_hash,
                    sections_json, citations_json, framing, status, degraded,
                    fallback_reason, delivered_at, notification_id, length
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    record["id"],
                    kind,
                    local_date,
                    record["generated_at"],
                    record["model"],
                    record["context_hash"],
                    canonical(sections),
                    canonical(citations),
                    framing,
                    record["status"],
                    record["degraded"],
                    record["fallback_reason"],
                    record["notification_id"],
                    length,
                ),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            # Another scheduler won the unique (kind, local_date) race.  Its
            # row is canonical; replay it instead of leaking a traceback or
            # inserting a second brief.  The winner owns delivery.
            conn.rollback()
            row = conn.execute(
                "SELECT * FROM briefs WHERE kind = ? AND local_date = ?",
                (kind, local_date),
            ).fetchone()
            if row is None:
                raise
            return _record(row, replayed=True)

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        obs.set_metric(conn, "brief.latency_ms", elapsed_ms)
        obs.incr(conn, "brief.generated")
        obs.incr(conn, "brief.generated.{}".format(kind))
        obs.incr(conn, "brief.citations", len(citations))
        detail = {
            "kind": kind,
            "length": length,
            "context_hash": record["context_hash"],
            "citations": [item.get("id") or item.get("evidence_id") for item in citations],
            "degraded": record["degraded"],
        }
        obs.audit(conn, "brief.generated", target=record["id"], detail=detail)
        ledger.append_event(conn, "brief", "brief.generated", dict(detail))

    record["text"] = _render_sections(record)
    if notify:
        record = _deliver(conn, record, home, delivered)
    return record


def _deliver(
    conn: sqlite3.Connection,
    record: Dict[str, Any],
    home: Optional[Path],
    delivered: bool,
) -> Dict[str, Any]:
    moment = datetime.now(timezone.utc)
    notification_id = record.get("notification_id") or uuid4().hex
    title = "Morning brief" if record["kind"] == "morning" else "Evening brief"
    body = record["text"]
    row = conn.execute(
        "SELECT * FROM notifications WHERE id = ?", (notification_id,)
    ).fetchone()
    status = "generated"
    delivered_at = None
    failed = False
    if delivered and home is not None:
        try:
            outbox = Path(home) / "outbox" / "notifications.jsonl"
            outbox.parent.mkdir(parents=True, exist_ok=True)
            with outbox.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {
                            "id": notification_id,
                            "ts": moment.isoformat(),
                            "kind": record["kind"],
                            "title": title,
                            "body": body,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
        except OSError:
            delivered = False
            failed = True
        else:
            status = "delivered"
            delivered_at = utc_now()
    if row is None:
        conn.execute(
            """
            INSERT INTO notifications(id, ts, kind, title, body, status, delivered_at)
            VALUES(?, ?, ?, ?, ?, ?, ?)
            """,
            (
                notification_id,
                moment.isoformat(),
                record["kind"],
                title,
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
        "UPDATE briefs SET status = ?, delivered_at = ?, notification_id = ?, fallback_reason = ?, degraded = ? WHERE id = ?",
        (
            status if delivered else "undelivered",
            delivered_at,
            notification_id,
            record.get("fallback_reason"),
            int(record.get("degraded") or 0),
            record["id"],
        ),
    )
    conn.commit()
    record["notification_id"] = notification_id
    record["status"] = status if delivered else "undelivered"
    record["delivered_at"] = delivered_at
    if failed:
        obs.incr(conn, "brief.delivery_failures")
        obs.audit(
            conn,
            "brief.failed",
            target=record["id"],
            detail={"kind": record["kind"], "reason": "outbox write failed"},
        )
    elif delivered:
        obs.incr(conn, "brief.delivered")
        obs.audit(
            conn,
            "brief.delivered",
            target=record["id"],
            detail={
                "kind": record["kind"],
                "context_hash": record.get("context_hash"),
                "citations": len(record.get("citations") or []),
            },
        )
    else:
        obs.incr(conn, "brief.queued")
        obs.audit(
            conn,
            "brief.queued",
            target=record["id"],
            detail={"kind": record["kind"], "reason": "delivery deferred"},
        )
    return record

def render(brief: Dict[str, Any]) -> str:
    if brief.get("sections"):
        return _render_sections(brief)
    kind = brief.get("kind", "morning")
    title = "Morning brief" if kind == "morning" else "Evening brief"
    lines = ["{} — {}".format(title, brief.get("date", ""))]

    if kind == "morning":
        _section(lines, "Calendar", brief.get("calendar", []), _event_line)
        _section(lines, "Tasks", brief.get("tasks", []), _task_line)
        _section(lines, "Commitments", brief.get("commitments", []), _fact_line)
        _section(lines, "Messages", brief.get("messages", []), _message_line)
    else:
        _section(lines, "Tomorrow", brief.get("calendar", []), _event_line)
        _section(lines, "Open tasks", brief.get("tasks", []), _task_line)
        _section(
            lines, "Completed today", brief.get("completed_today", []), _task_line
        )
        _section(lines, "Recently remembered", brief.get("recent_facts", []), _fact_line)
        _section(lines, "Messages", brief.get("messages", []), _message_line)

    _section(lines, "Needs attention", brief.get("candidates", []), _candidate_line)

    approvals = brief.get("pending_approvals", [])
    if approvals:
        lines.append("")
        lines.append("Waiting for your approval ({})".format(len(approvals)))
        for run in approvals:
            lines.append(
                "  - {}  {}  →  {}".format(
                    run["id"][:8],
                    run["tool"],
                    _args_hint(run.get("args", {})),
                )
            )
    else:
        lines.append("")
        lines.append("Nothing is waiting for your approval.")

    return "\n".join(lines)


def _section(
    lines: List[str],
    title: str,
    items: List[Dict[str, Any]],
    formatter,
) -> None:
    lines.append("")
    if not items:
        lines.append("{}: nothing.".format(title))
        return
    lines.append("{} ({})".format(title, len(items)))
    for item in items:
        lines.append("  - {}".format(formatter(item)))


def _event_line(event: Dict[str, Any]) -> str:
    return "{}  {}".format(event.get("start", ""), event.get("title", ""))


def _task_line(task: Dict[str, Any]) -> str:
    due = task.get("due")
    suffix = " (due {})".format(due) if due else ""
    return "{}{}".format(task.get("title", ""), suffix)


def _message_line(message: Dict[str, Any]) -> str:
    return "{} — {}".format(message.get("sender", ""), message.get("subject", ""))


def _candidate_line(candidate: Dict[str, Any]) -> str:
    return "{} (score {:.2f})".format(candidate.get("title", ""), float(candidate.get("score", 0.0)))


def _fact_line(fact: Dict[str, Any]) -> str:
    value = fact.get("object")
    if not isinstance(value, str):
        import json

        value = json.dumps(value, ensure_ascii=False)
    return "{} · {} · {}".format(
        fact.get("subject_id", ""), fact.get("predicate", ""), value
    )


def _messages(conn: sqlite3.Connection, limit: int = 5) -> List[Dict[str, Any]]:
    return [dict(row) for row in conn.execute(
        "SELECT * FROM messages ORDER BY ts DESC LIMIT ?", (limit,)
    ).fetchall()]


def _args_hint(args: Dict[str, Any]) -> str:
    for key in ("to", "title", "path", "name"):
        if key in args:
            return "{}={}".format(key, args[key])
    return ""

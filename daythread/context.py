"""Deterministic context compiler for ``dt ask`` (#662, slice A of #93).

Reads existing tables through their public helpers, renders a fixed-priority
prompt within a token budget and records exactly what was left out.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from . import memory, models, obs, tasks
from .db import canonical, get_setting
from .errors import ValidationError

SYSTEM_HEADER = "You are Daythread. Use the context below."
DEFAULT_CONTEXT_WINDOW = 8192
DEFAULT_MAX_TOKENS = 1024
MIN_CONTEXT_WINDOW = 256
SECTION_ORDER = (("request", 0), ("task", 1), ("facts", 2), ("tasks", 3), ("calendar", 4), ("runs", 5))
DROP_SECTION_ORDER = ("runs", "calendar", "tasks", "facts")
# error-taxonomy scan reads `"error": "..."` dict literals as error codes.
UNAVAILABLE_ERROR = "unavailable"

def estimate_tokens(text: str) -> int:
    """Conservative heuristic shared with ``models._estimate_tokens``."""
    return max(1, len(text) // 4) if text else 0


def _int_setting(conn: sqlite3.Connection, key: str, default: str) -> int:
    raw = get_setting(conn, key, default)
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValidationError("{} must be an integer, got {!r}".format(key, raw)) from None


def _resolve_budget(conn: sqlite3.Connection, budget_tokens: Optional[int]) -> int:
    window = _int_setting(conn, "model.context_window", str(DEFAULT_CONTEXT_WINDOW))
    if window < MIN_CONTEXT_WINDOW:
        raise ValidationError(
            "model.context_window must be an integer >= {} (got {})".format(MIN_CONTEXT_WINDOW, window)
        )
    max_tokens = _int_setting(conn, "model.max_tokens", str(DEFAULT_MAX_TOKENS))
    if max_tokens < 0:
        raise ValidationError("model.max_tokens must be a non-negative integer (got {})".format(max_tokens))
    if budget_tokens is None:
        budget = window - max_tokens
        if budget <= 0:
            raise ValidationError(
                "model.context_window ({}) must be greater than model.max_tokens ({})".format(
                    window, max_tokens
                )
            )
        return budget
    if isinstance(budget_tokens, bool) or not isinstance(budget_tokens, int) or budget_tokens <= 0:
        raise ValidationError("context budget must be a positive integer")
    return budget_tokens


def _utc(now: Any) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, str):
        raw = now.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            now = datetime.fromisoformat(raw)
        except ValueError:
            raise ValidationError("now must be a datetime or an ISO timestamp") from None
    if not isinstance(now, datetime):
        raise ValidationError("now must be a datetime or an ISO timestamp")
    return now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now.astimezone(timezone.utc)


def _calendar_rows(conn: sqlite3.Connection, now: datetime) -> List[Dict[str, Any]]:
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    rows = conn.execute(
        "SELECT id, title, start FROM calendar_events WHERE start >= ? AND start < ? ORDER BY start, id",
        (day_start.isoformat(), (day_start + timedelta(days=2)).isoformat()),
    ).fetchall()
    return [{"id": row["id"], "title": row["title"], "start": row["start"]} for row in rows]


def _run_rows(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, tool, state, created_at FROM runs ORDER BY created_at DESC, id DESC LIMIT 5"
    ).fetchall()
    return [
        {"id": row["id"], "tool": row["tool"], "state": row["state"], "created_at": row["created_at"]}
        for row in rows
    ]


def _fact_line(fact: Dict[str, Any]) -> str:
    rendered = json.dumps(fact["object"], sort_keys=True, ensure_ascii=False)
    return "- [fact:{}] {}:{} {} = {}".format(
        fact["id"], fact["subject_type"], fact["subject_id"], fact["predicate"], rendered
    )


def _task_line(row: Dict[str, Any]) -> str:
    return "- [task:{}] {} (due: {})".format(row["id"], row["title"], row.get("due") or "none")


def _event_line(row: Dict[str, Any]) -> str:
    return "- [event:{}] {} {}".format(row["id"], row["start"], row["title"])


def _run_line(row: Dict[str, Any]) -> str:
    return "- [run:{}] {} {} {}".format(row["id"], row["tool"], row["state"], row["created_at"])


def compile_context(
    conn: sqlite3.Connection,
    text: str,
    *,
    task: str = "chat",
    now: Optional[Any] = None,
    budget_tokens: Optional[int] = None,
    include_sensitive: bool = False,
) -> Dict[str, Any]:
    """Compile a deterministic, budgeted context for one request.

    Validation runs before any content table is read.  A retrieval failure in
    one section degrades the compile instead of raising.
    """
    budget = _resolve_budget(conn, budget_tokens)
    if not isinstance(task, str) or not task.strip():
        raise ValidationError("task must be a non-empty string")
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    current = _utc(now)
    request_tokens = estimate_tokens(SYSTEM_HEADER) + estimate_tokens(text)
    if request_tokens > budget:
        raise ValidationError("request exceeds context budget ({} > {})".format(request_tokens, budget))

    errors: List[Dict[str, str]] = []
    degraded = False

    def retrieve(name: str, fetch: Any) -> Optional[List[Dict[str, Any]]]:
        nonlocal degraded
        try:
            return fetch()
        except sqlite3.Error:
            degraded = True
            errors.append({"section": name, "error": UNAVAILABLE_ERROR})
            return None

    def _state(header: str, rows: Optional[List[Dict[str, Any]]], builder: Any) -> Dict[str, Any]:
        available = rows is not None
        return {
            "header": header,
            "available": available,
            "header_included": available,
            "items": [{"id": row["id"], "line": builder(row)} for row in rows or []],
            "dropped_ids": [],
        }

    state = {
        "facts": _state(
            "facts:",
            retrieve("facts", lambda: memory.list_facts(conn, include_sensitive=include_sensitive, limit=50)),
            _fact_line,
        ),
        "tasks": _state("tasks:", retrieve("tasks", lambda: tasks.list_tasks(conn, limit=50)), _task_line),
        "calendar": _state(
            "calendar:", retrieve("calendar", lambda: _calendar_rows(conn, current)), _event_line
        ),
        "runs": _state("runs:", retrieve("runs", lambda: _run_rows(conn)), _run_line),
    }
    task_text = "task: {}".format(task)
    task_included = True
    task_dropped_ids: List[Optional[str]] = []

    def _section_text(name: str) -> str:
        data = state[name]
        if not data["available"] or not data["header_included"]:
            return ""
        if data["items"]:
            return data["header"] + "\n" + "\n".join(item["line"] for item in data["items"])
        return data["header"]

    def _system_content() -> str:
        parts: List[str] = []
        if task_included:
            parts.append(task_text)
        for name in ("facts", "tasks", "calendar", "runs"):
            rendered = _section_text(name)
            if rendered:
                parts.append(rendered)
        return SYSTEM_HEADER if not parts else SYSTEM_HEADER + "\n\n" + "\n".join(parts)

    def _total_tokens() -> int:
        return estimate_tokens(_system_content()) + estimate_tokens(text)

    dropped: List[Dict[str, Optional[str]]] = []
    for name in DROP_SECTION_ORDER:
        data = state[name]
        if not data["available"]:
            continue
        while _total_tokens() > budget and data["items"]:
            item = data["items"].pop()
            dropped.append({"section": name, "id": item["id"]})
            data["dropped_ids"].append(item["id"])
        if _total_tokens() > budget and data["header_included"]:
            data["header_included"] = False
            dropped.append({"section": name, "id": None})
            data["dropped_ids"].append(None)
    if _total_tokens() > budget and task_included:
        task_included = False
        dropped.append({"section": "task", "id": None})
        task_dropped_ids.append(None)
    if _total_tokens() > budget:
        raise ValidationError("request exceeds context budget ({} > {})".format(_total_tokens(), budget))

    system_content = _system_content()
    tokens = estimate_tokens(system_content) + estimate_tokens(text)
    sections: List[Dict[str, Any]] = [
        {
            "name": "request",
            "priority": 0,
            "tokens": request_tokens,
            "included": True,
            "items": 1,
            "dropped_ids": [],
        },
        {
            "name": "task",
            "priority": 1,
            "tokens": estimate_tokens(task_text) if task_included else 0,
            "included": task_included,
            "items": 1 if task_included else 0,
            "dropped_ids": list(task_dropped_ids),
        },
    ]
    for name, priority in SECTION_ORDER[2:]:
        data = state[name]
        rendered = _section_text(name)
        sections.append(
            {
                "name": name,
                "priority": priority,
                "tokens": estimate_tokens(rendered),
                "included": bool(rendered),
                "items": len(data["items"]),
                "dropped_ids": list(data["dropped_ids"]),
            }
        )

    messages = [{"role": "system", "content": system_content}, {"role": "user", "content": text}]
    context_hash = hashlib.sha256(canonical({"messages": messages}).encode("utf-8")).hexdigest()
    detail = {
        "sections": [section["name"] for section in sections if section["included"]],
        "tokens": tokens,
        "budget": budget,
        "dropped": len(dropped),
        "degraded": degraded,
        "context_hash": context_hash,
    }
    obs.incr(conn, "context.compiled")
    obs.incr(conn, "context.tokens", tokens)
    obs.incr(conn, "context.dropped", len(dropped))
    obs.audit(conn, "context.compiled", actor="agent", target=task, detail=detail)
    return {
        "messages": messages,
        "sections": sections,
        "dropped": dropped,
        "tokens": tokens,
        "budget": budget,
        "context_hash": context_hash,
        "degraded": degraded,
        "errors": errors,
    }


def answer_with_context(
    conn: sqlite3.Connection,
    home: Optional[Any],
    text: str,
    *,
    task: str = "chat",
    sensitivity: str = "normal",
    now: Optional[Any] = None,
    budget_tokens: Optional[int] = None,
) -> Dict[str, Any]:
    """Compile context and answer through the gateway without response cache."""
    compiled = compile_context(conn, text, task=task, now=now, budget_tokens=budget_tokens)
    response = models.ModelGateway(conn, home=home).chat(
        compiled["messages"], task=task, use_cache=False, sensitivity=sensitivity
    )
    result = {"text": response.text, "provider": response.provider, "model": response.model}
    for key in ("sections", "dropped", "tokens", "budget", "context_hash", "degraded", "errors"):
        result[key] = compiled[key]
    return result

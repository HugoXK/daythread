"""One queue for everything that is waiting on the person, not the agent.

The product has four separate stores for "needs a decision": pending runs,
memory conflicts, commitments and tasks.  Each keeps its own lifecycle and
approval rules, so this module deliberately does **not** merge or mutate them.
It projects a stable, redacted list of pointers and counts; the owning page
still performs the action.
"""

# Answer cards link directly to the inbox question page; see collect().

from __future__ import annotations

import sqlite3
from datetime import date, datetime
from typing import Any, Dict, List, Optional

from . import commitments, human, memory, runtime, tasks


def _due_day(value: Any) -> Optional[date]:
    """The local day a task is due; ``tasks.due_date`` owns the rule (#576)."""
    return tasks.due_date(value)


def _risk_tone(risk: Any) -> str:
    return "bad" if str(risk or "") in ("destructive", "external") else "warn"


def collect(
    conn: sqlite3.Connection, today: Optional[date] = None, limit: int = 80
) -> List[Dict[str, Any]]:
    moment = today or datetime.now().astimezone().date()
    items: List[Dict[str, Any]] = []

    for raw in runtime.pending_runs(conn):
        run = runtime.display_run(raw)
        items.append(
            {
                "kind": "approval",
                "id": str(run.get("id") or ""),
                "title": runtime.redact_for_display(
                    run.get("intent") or run.get("tool") or "run"
                ),
                "meta": "{} · {}".format(
                    run.get("tool") or "tool", run.get("risk") or "risk"
                ),
                "badge": "approval",
                "tone": _risk_tone(run.get("risk")),
                "href": "/ui/approvals",
                "cta": "Review",
                "rank": 0,
                "due": None,
            }
        )

    for task in human.pending(conn):
        expires = str(task.get("expires_at") or "")
        items.append(
            {
                "kind": "human_task",
                "id": str(task.get("id") or ""),
                "title": task.get("prompt") or "A run is waiting for your input",
                "meta": "waiting since {} · expires {}".format(
                    str(task.get("created_at") or "")[:16].replace("T", " "),
                    expires[:16].replace("T", " ") if expires else "never",
                ),
                "badge": "answer",
                "tone": "warn",
                "href": "/ui/questions/" + task["id"],
                "cta": "Answer" if task["assignee"] in ("user", "any") else "View",
                "rank": 1,
                "due": None,
            }
        )

    for cluster in memory.list_conflict_clusters(conn, include_resolved=False):
        variants = cluster.get("variants") or []
        items.append(
            {
                "kind": "conflict",
                "id": str(cluster.get("id") or ""),
                "title": "{} · {}".format(
                    cluster.get("subject_id") or "memory",
                    cluster.get("predicate") or "fact",
                ),
                "meta": "{} variant{} need a decision".format(
                    len(variants), "" if len(variants) == 1 else "s"
                ),
                "badge": "conflict",
                "tone": "warn",
                "href": "/ui/conflicts",
                "cta": "Resolve",
                "rank": 1,
                "due": None,
            }
        )

    for item in commitments.list_commitments(conn):
        status = str(item.get("status") or "")
        if status not in ("proposed", "active", "needs_review", "snoozed"):
            continue
        due = _due_day(item.get("due_at") or item.get("due_raw"))
        overdue = bool(due and due < moment)
        if status == "snoozed" and not overdue:
            continue
        if status == "active" and due and due > moment:
            continue
        if status == "snoozed":
            action = "Wake"
            cta = "Open"
            tone = "warn"
        elif status == "proposed":
            action = "Confirm"
            cta = "Confirm"
            tone = "warn"
        elif status == "needs_review":
            action = "Resolve"
            cta = "Review"
            tone = "bad"
        else:
            action = "Complete"
            cta = "Complete"
            tone = "bad" if overdue else "warn"
        meta_bits = [item.get("counterparty") or "no counterparty"]
        if due:
            meta_bits.append(
                "overdue since {}".format(due.isoformat())
                if overdue
                else "due {}".format(due.isoformat())
            )
        items.append(
            {
                "kind": "commitment",
                "id": str(item.get("id") or ""),
                "title": item.get("description") or "Commitment",
                "meta": " · ".join(meta_bits),
                "badge": action.lower(),
                "tone": tone,
                "href": "/ui/commitments",
                "cta": cta,
                "rank": 2 if overdue else 3,
                "due": due.isoformat() if due else None,
            }
        )

    for task in tasks.list_tasks(conn):
        due = _due_day(task.get("due"))
        if due is None or due > moment:
            continue
        overdue = due < moment
        items.append(
            {
                "kind": "task",
                "id": str(task.get("id") or ""),
                "title": task.get("title") or "Task",
                "meta": "overdue since {}".format(due.isoformat())
                if overdue
                else "due today",
                "badge": "overdue" if overdue else "today",
                "tone": "bad" if overdue else "warn",
                "href": "/ui/tasks",
                "cta": "Complete",
                "rank": 2 if overdue else 4,
                "due": due.isoformat(),
            }
        )

    items.sort(key=lambda item: (item["rank"], item.get("due") or "~", item["title"]))
    return items[: max(0, int(limit))]


def summary(
    conn: sqlite3.Connection, today: Optional[date] = None
) -> Dict[str, Any]:
    items = collect(conn, today=today, limit=500)
    by_kind: Dict[str, int] = {}
    for item in items:
        by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
    return {"total": len(items), "by_kind": by_kind, "items": items}

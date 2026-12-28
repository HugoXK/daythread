"""Export memory and local state so nothing is locked in."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional

from . import memory, obs
from .db import json_load, row_to_dict


def _at_or_before(value: Any, target) -> bool:
    parsed = memory._parse_ts(value)
    return parsed is not None and parsed <= target


def export_json(
    conn: sqlite3.Connection,
    include_sensitive: bool = False,
    include_recordings: bool = False,
    as_of: Optional[str] = None,
    timeline: str = "valid",
) -> Dict[str, Any]:
    target = memory.parse_as_of(as_of) if as_of is not None else None
    facts = []
    if target is not None:
        # Time-travel exports produce one consistent snapshot and always
        # redact secret/health content, even when include_sensitive is asked.
        facts = memory.as_of(
            conn,
            target.isoformat(),
            timeline=timeline,
            include_sensitive=include_sensitive,
        )
        for item in facts:
            if item.get("sensitivity") in ("secret", "health"):
                item["object"] = "[redacted: sensitivity={}]".format(
                    item.get("sensitivity")
                )
                item["tags"] = []
                item["metadata"] = {}
    else:
        where = "" if include_sensitive else " WHERE sensitivity NOT IN ('secret', 'health')"
        for row in conn.execute(
            "SELECT * FROM facts{} ORDER BY updated_at DESC".format(where)
        ).fetchall():
            item = row_to_dict(row)
            memory.decrypt_fact_columns(conn, item)
            item["object"] = json_load(item["object"])
            item["provenance"] = json_load(item["provenance"])
            facts.append(item)
    tasks = [row_to_dict(row) for row in conn.execute("SELECT * FROM tasks").fetchall()]
    events = [
        row_to_dict(row)
        for row in conn.execute("SELECT * FROM calendar_events").fetchall()
    ]
    runs = []
    for row in conn.execute("SELECT * FROM runs ORDER BY created_at DESC").fetchall():
        item = row_to_dict(row)
        item["args"] = json_load(item["args"])
        runs.append(item)
    if target is not None:
        tasks = [row for row in tasks if _at_or_before(row.get("created_at"), target)]
        events = [row for row in events if _at_or_before(row.get("created_at"), target)]
        runs = [row for row in runs if _at_or_before(row.get("created_at"), target)]
    document = {
        "schema_version": "1",
        "facts": facts,
        "tasks": tasks,
        "calendar_events": events,
        "runs": runs,
    }
    if target is not None:
        document["as_of"] = target.isoformat()
        document["timeline"] = timeline
        document["redacted"] = True
        document["history_incomplete"] = sorted(
            item["id"] for item in facts if item.get("history_incomplete")
        )
        row = conn.execute(
            "SELECT value FROM metrics WHERE name = ?",
            ("memory.time_travel_exports",),
        ).fetchone()
        exports = (float(row["value"]) if row is not None else 0.0) + 1.0
        obs.set_metrics(conn, {"memory.time_travel_exports": exports})
        obs.audit(
            conn,
            "memory.exported_as_of",
            actor="user",
            target=None,
            detail={
                "as_of": target.isoformat(),
                "timeline": timeline,
                "facts": len(facts),
                "redacted": True,
            },
        )
    if include_recordings:
        # Replay evidence travels only on an explicit request: a recording
        # describes what an external adapter returned to one device, so it is
        # not part of the default export surface (#247).
        entries = []
        for row in conn.execute(
            "SELECT * FROM run_recordings ORDER BY run_id, step_id, adapter"
        ).fetchall():
            try:
                response = json.loads(row["response_json"])
                corrupt = False
            except (TypeError, ValueError):
                # Same shape as ``get_recording``: a row whose JSON no longer
                # parses exports as ``corrupt`` instead of a bare string (#247).
                response, corrupt = None, True
            entries.append(
                {
                    "run_id": row["run_id"],
                    "step_id": row["step_id"],
                    "adapter": row["adapter"],
                    "request_hash": row["request_hash"],
                    "response": response,
                    "corrupt": corrupt,
                    "created_at": row["created_at"],
                }
            )
        document["run_recordings"] = entries
    return document


def export_markdown(
    conn: sqlite3.Connection,
    include_sensitive: bool = False,
    as_of: Optional[str] = None,
    timeline: str = "valid",
) -> str:
    data = export_json(
        conn,
        include_sensitive=include_sensitive,
        as_of=as_of,
        timeline=timeline,
    )
    lines: List[str] = ["# Daythread memory export", ""]
    if data.get("as_of"):
        lines.append(
            "As of {} ({} time); secret and health values are redacted.".format(
                data["as_of"], data.get("timeline", timeline)
            )
        )
        lines.append("")

    lines.append("## Facts")
    lines.append("")
    if not data["facts"]:
        lines.append("_No facts._")
    for fact in data["facts"]:
        status = " (deleted)" if fact.get("deleted_at") else ""
        lines.append(
            "- **{}** · {} · {}{}".format(
                fact["subject_id"],
                fact["predicate"],
                _value(fact["object"]),
                status,
            )
        )
        lines.append(
            "  - type: {}, confidence: {:.2f}, provenance: {}".format(
                fact["subject_type"],
                fact["confidence"],
                ", ".join(fact["provenance"]) or "none",
            )
        )

    lines.append("")
    lines.append("## Tasks")
    lines.append("")
    if not data["tasks"]:
        lines.append("_No tasks._")
    for task in data["tasks"]:
        due = " (due {})".format(task["due"]) if task["due"] else ""
        lines.append("- [{}] {}{}".format(task["status"], task["title"], due))

    lines.append("")
    lines.append("## Calendar")
    lines.append("")
    if not data["calendar_events"]:
        lines.append("_No events._")
    for event in data["calendar_events"]:
        lines.append("- {}  {}".format(event["start"], event["title"]))

    lines.append("")
    lines.append("## Runs")
    lines.append("")
    if not data["runs"]:
        lines.append("_No runs._")
    for run in data["runs"]:
        lines.append("- {}  {}  {}  risk={}".format(run["id"], run["state"], run["tool"], run["risk"]))

    return "\n".join(lines) + "\n"


def _value(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)

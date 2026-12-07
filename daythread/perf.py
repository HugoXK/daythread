"""Performance profiles: wall/CPU/RSS/allocations plus hot-query plan gates (#126).

The scenario itself runs through ``bench.run_scenario`` in a child process, so a
profile is measured on a throwaway home and never on the caller's database. The
child reports its own ``ru_maxrss`` and tracemalloc peak; the parent only reads
the finished SQLite file to explain the hot statements.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import bench
from .db import connect

PROFILE_FORMAT = "daythread.perf.profile.v1"


@dataclass(frozen=True)
class HotStatement:
    name: str
    sql: str
    index: str
    params: Tuple[Any, ...] = ()


# The statements every profile explains. They mirror the actual read paths in
# memory, connectors, scheduler, and commitments; each must be served by its
# index, and a dropped or bypassed index turns the profile red.
HOT_STATEMENTS: Tuple[HotStatement, ...] = (
    HotStatement(
        "facts.active",
        "SELECT * FROM facts WHERE deleted_at IS NULL AND superseded_by IS NULL"
        " ORDER BY updated_at DESC LIMIT 20",
        "idx_facts_active",
    ),
    HotStatement(
        "messages.recent",
        "SELECT * FROM messages ORDER BY ts DESC LIMIT 20",
        "idx_messages_ts",
    ),
    HotStatement(
        "runs.paused",
        "SELECT * FROM runs WHERE state = ? ORDER BY created_at DESC LIMIT 20",
        "idx_runs_state",
        ("paused",),
    ),
    HotStatement(
        "connector_items.kind",
        "SELECT * FROM connector_items WHERE connector = ? AND kind = ?"
        " ORDER BY ts DESC LIMIT 20",
        "sqlite_autoindex_connector_items_2",
        ("github.notifications", "message"),
    ),
    HotStatement(
        "commitments.open",
        "SELECT * FROM commitments WHERE status = ? ORDER BY created_at DESC",
        "idx_commitments_due",
        ("open",),
    ),
)


def query_plan_report(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Explain each hot statement and say whether its required index is used.

    Only the plan text is kept. Parameter values are never interpolated into
    the SQL or recorded, so a profile cannot leak a fact value or an id.
    """
    report: List[Dict[str, Any]] = []
    for statement in HOT_STATEMENTS:
        try:
            rows = conn.execute(
                "EXPLAIN QUERY PLAN " + statement.sql, statement.params
            ).fetchall()
        except sqlite3.Error as exc:
            report.append(
                {
                    "name": statement.name,
                    "index": statement.index,
                    "ok": False,
                    "detail": "{}: {}".format(type(exc).__name__, exc),
                }
            )
            continue
        detail = " | ".join(str(row[3]) for row in rows)
        report.append(
            {
                "name": statement.name,
                "index": statement.index,
                "ok": statement.index in detail,
                "detail": detail,
            }
        )
    return report


def _scenario_argument(scenario: Any) -> Any:
    """Accept a dict, a path, or a bare scenario name from ``bench/scenarios``."""
    if isinstance(scenario, dict) or Path(str(scenario)).is_file():
        return scenario
    matches = [
        path for path in bench.SCENARIO_ROOT.glob("*/*.json")
        if path.stem == str(scenario)
    ]
    return str(matches[0]) if len(matches) == 1 else scenario


def run_profile(
    scenario: Any, python: Optional[str] = None
) -> Dict[str, Any]:
    """Run one scenario in a fresh home and measure it."""
    record = bench.run_scenario(
        _scenario_argument(scenario), python=python, profile=True
    )
    profile: Dict[str, Any] = {
        "format": PROFILE_FORMAT,
        "scenario": record.get("name"),
        "pass": False,
        "error": record.get("error"),
        "wall_ms": record.get("ms"),
        "cpu_ms": record.get("cpu_ms"),
        "rss_mb": record.get("rss_mb"),
        "alloc_peak_mb": record.get("alloc_peak_mb"),
        "rss_supported": record.get("rss_mb") is not None,
        "query_plans": [],
        "checks": {},
    }
    plans: List[Dict[str, Any]] = []
    db_path = Path(str(record.get("home") or "")) / "daythread.db"
    if db_path.is_file():
        conn = connect(db_path)
        try:
            plans = query_plan_report(conn)
        finally:
            conn.close()
    profile["query_plans"] = plans
    scenario_ok = bool(record.get("pass"))
    plan_ok = bool(plans) and all(item["ok"] for item in plans)
    profile["checks"] = {
        "scenario": scenario_ok,
        "query_plan": plan_ok,
        # None means the platform has no RSS counter; it is not a pass.
        "rss": True if profile["rss_supported"] else None,
    }
    profile["pass"] = scenario_ok and plan_ok
    return profile


def dumps(profile: Dict[str, Any]) -> str:
    return json.dumps(profile, indent=2, sort_keys=True)

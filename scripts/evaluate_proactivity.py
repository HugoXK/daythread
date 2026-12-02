#!/usr/bin/env python3
"""Reproducible evaluation for the three proactivity issues (#101/#102/#103).

The unit suite proves behaviour; this script measures the acceptance budgets on
a throwaway database and prints one JSON object. It is intentionally not part of
`unittest discover` because wall-clock thresholds are machine dependent.
"""
import argparse
import json
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import brief, commitments, memory, proactivity
from daythread.db import connect, init_db


def _p95(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(len(ordered) * 0.95)) - 1)
    return ordered[index]


def _db():
    home = Path(tempfile.mkdtemp(prefix="daythread-eval-"))
    conn = connect(home / "daythread.db")
    init_db(conn)
    return conn, home


def evaluate_brief(days=200):
    conn, home = _db()
    now = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
    for index in range(20):
        memory.add_fact(conn, "self", "u", "commitment", "item {}".format(index))
    secret = memory.add_fact(
        conn,
        "self",
        "u",
        "condition",
        "Project Bluebird acquisition",
        sensitivity="health",
    )
    latencies, fallbacks, citations, leaks = [], [], 0, 0
    for offset in range(days):
        started = time.perf_counter()
        record = brief.compose(conn, "morning", now=now + timedelta(days=offset), persist=False)
        latencies.append((time.perf_counter() - started) * 1000.0)
        if record["degraded"]:
            fallbacks.append(latencies[-1])
        cited = {item["id"] for item in record["citations"]}
        items = (
            record["sections"]["schedule"]
            + record["sections"]["tasks"]
            + record["sections"]["needs_attention"]
        )
        for item in items:
            citations += 1
            if item["evidence_id"] not in cited:
                citations -= 1
        if "Project Bluebird" in record["text"]:
            leaks += 1
    total = max(1, citations)
    result = {
        "days": days,
        "p95_ms": round(_p95(latencies), 2),
        "citation_coverage": round(citations / total, 4),
        "leaks": leaks,
        "fallback_p95_ms": round(_p95(fallbacks), 2),
        "secret_fact": secret["id"],
        "home": str(home),
    }
    conn.close()
    return result


def evaluate_report(rows=10000):
    conn, home = _db()
    now = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
    values = [
        (
            uuid.uuid4().hex,
            None,
            "task",
            "title {}".format(index),
            "{}",
            0.5,
            0.5,
            0.5,
            0.5,
            "delivered",
            "2026-12-01T10:00:00+00:00",
        )
        for index in range(rows)
    ]
    conn.executemany(
        "INSERT INTO candidates(id, signal_id, kind, title, body, score, urgency, "
        "actionability, novelty, status, created_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        values,
    )
    conn.commit()
    latencies = []
    for _ in range(5):
        started = time.perf_counter()
        report = proactivity.weekly_report(
            conn, now=now, home=home, deliver=False, persist=False
        )
        latencies.append((time.perf_counter() - started) * 1000.0)
    result = {
        "rows": rows,
        "p95_ms": round(_p95(latencies), 2),
        "delivered_by_kind": report["counts"]["delivered_by_kind"],
        "incomplete": report["incomplete"],
        "home": str(home),
    }
    conn.close()
    return result


def evaluate_commitments(count=1000, due=20):
    conn, home = _db()
    now = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
    values = []
    for index in range(count):
        due_at = (
            "2026-12-01T00:00:00+00:00"
            if index < due
            else "2027-01-01T00:00:00+00:00"
        )
        values.append(
            (
                uuid.uuid4().hex,
                "commitment {}".format(index),
                None,
                "outbound",
                due_at,
                due_at,
                "active",
                0,
                "normal",
                "user",
                '{"on_due": true, "followup_days": [1]}',
                "2026-11-01T00:00:00+00:00",
                "2026-11-01T00:00:00+00:00",
                "2026-11-01T00:00:00+00:00",
            )
        )
    conn.executemany(
        "INSERT INTO commitments(id, description, counterparty, direction, due_at, "
        "due_raw, status, needs_clarification, sensitivity, source, reminder_policy, "
        "created_at, updated_at, confirmed_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        values,
    )
    conn.commit()
    latencies = []
    for _ in range(5):
        started = time.perf_counter()
        candidates = commitments.scan_due(conn, now=now)
        latencies.append((time.perf_counter() - started) * 1000.0)
    result = {
        "commitments": count,
        "due": due,
        "p95_ms": round(_p95(latencies), 2),
        "candidates": len(candidates),
        "home": str(home),
    }
    conn.close()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = {
        "brief": evaluate_brief(),
        "report": evaluate_report(),
        "commitments": evaluate_commitments(),
    }
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else result)


if __name__ == "__main__":
    main()

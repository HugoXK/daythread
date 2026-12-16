#!/usr/bin/env python3
"""Benchmark bitemporal as-of queries and time-travel export (#70).

Seeds 10,000 facts plus 1,000 supersedes (11,000 fact rows) and spreads valid
and recorded time across 1,000 buckets. Historical as-of queries are timed at
buckets across the dataset, then a full 10,000-fact time-travel export is timed.

Run: TMPDIR=/tmp python3 scripts/bench_bitemporal.py
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import export, memory  # noqa: E402
from daythread.db import connect, init_db, utc_now  # noqa: E402


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, int((pct / 100.0) * len(ordered) + 0.999999))
    return ordered[min(rank, len(ordered)) - 1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--facts", type=int, default=10_000)
    parser.add_argument("--supersedes", type=int, default=1_000)
    parser.add_argument("--queries", type=int, default=40)
    parser.add_argument("--buckets", type=int, default=1_000)
    args = parser.parse_args()
    base = datetime(2020, 1, 1, tzinfo=timezone.utc)
    buckets = [
        (base + timedelta(days=2 * index)).isoformat() for index in range(args.buckets)
    ]
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "bench.db"
        conn = connect(db_path)
        init_db(conn)
        started = time.perf_counter()
        base_facts = []
        for index in range(args.facts):
            fact = memory.add_fact(
                conn,
                "person",
                "person{}".format(index),
                "role",
                "value{}".format(index),
            )
            base_facts.append((fact["id"], buckets[index % len(buckets)]))
        base_done = time.perf_counter()
        pairs = []
        for index in range(args.supersedes):
            when = buckets[index % len(buckets)]
            later = (datetime.fromisoformat(when) + timedelta(days=1)).isoformat()
            old = memory.add_fact(
                conn,
                "person",
                "sup{}".format(index),
                "role",
                "old{}".format(index),
            )
            new = memory.supersede_fact(conn, old["id"], "new{}".format(index))
            pairs.append((old["id"], new["id"], when, later))
        seed_done = time.perf_counter()
        fact_updates = [
            (when, None, when, when, fact_id) for fact_id, when in base_facts
        ]
        hist_updates = [
            (when, when, fact_id, "add") for fact_id, when in base_facts
        ]
        for old_id, new_id, when, later in pairs:
            fact_updates.append((when, later, when, later, old_id))
            fact_updates.append((later, None, later, later, new_id))
            hist_updates.append((when, when, old_id, "add"))
            hist_updates.append((later, later, old_id, "supersede"))
            hist_updates.append((later, later, new_id, "add"))
        conn.executemany(
            "UPDATE facts SET valid_from = ?, valid_to = ?, recorded_at = ?, "
            "updated_at = ? WHERE id = ?",
            fact_updates,
        )
        conn.executemany(
            "UPDATE fact_history SET recorded_at = ?, ts = ? "
            "WHERE fact_id = ? AND action = ?",
            hist_updates,
        )
        conn.commit()
        samples = []
        visible_counts = []
        for index in range(args.queries):
            if index % 2 == 0:
                bucket = index % 20
                timeline = "recorded"
            else:
                bucket = index % len(buckets)
                timeline = "valid"
            stamp = (
                datetime.fromisoformat(buckets[bucket]) + timedelta(hours=12)
            ).isoformat()
            begin = time.perf_counter()
            facts = memory.as_of(conn, stamp, timeline)
            samples.append((time.perf_counter() - begin) * 1000.0)
            visible_counts.append(len(facts))
        export_begin = time.perf_counter()
        document = export.export_json(conn, as_of=utc_now(), timeline="recorded")
        export_seconds = time.perf_counter() - export_begin
        p95 = percentile(samples, 95)
        report = {
            "facts_seeded": args.facts,
            "supersedes_seeded": args.supersedes,
            "total_fact_rows": conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0],
            "time_buckets": args.buckets,
            "seed_seconds": round(seed_done - started, 3),
            "base_seed_seconds": round(base_done - started, 3),
            "as_of_queries": args.queries,
            "as_of_visible_facts_avg": round(statistics.mean(visible_counts), 1),
            "as_of_p50_ms": round(statistics.median(samples), 3),
            "as_of_p95_ms": round(p95, 3),
            "as_of_max_ms": round(max(samples), 3),
            "as_of_p95_budget_ms": 50.0,
            "export_facts": len(document["facts"]),
            "export_seconds": round(export_seconds, 3),
            "export_seconds_budget": 2.0,
            "pass": p95 < 50.0 and export_seconds < 2.0,
        }
        print(json.dumps(report, indent=2, sort_keys=True))
        conn.close()
        return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Reproducible retrieval evaluation for #67 (hybrid ranking).

The unit suite proves behaviour; this script measures ranking quality and
latency on a throwaway home and prints one JSON object. It is intentionally not
part of `unittest discover` because wall-clock thresholds are machine dependent.

The corpus is deterministic: fact ``i`` carries ``keyword-{i % queries}`` and
belongs to ``project-{i % 500}``. A query for one keyword is graded 2 when the
fact's predicate is ``status`` (the headline fact for that project) and 1
otherwise, so nDCG@10 prefers the status row but still rewards every match.
"""
import argparse
import json
import math
import os
import platform
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from daythread import memory
from daythread.db import connect, init_db

PREDICATES = ("status", "owner", "deadline", "note")
SUBJECT_TYPES = ("project", "person", "org")


def _loadavg():
    """1/5/15-minute load, so a latency number carries its host pressure."""
    try:
        return [round(value, 2) for value in os.getloadavg()]
    except (OSError, AttributeError):
        return None


def _no_metrics(*args, **kwargs):
    """Paired measurement: run the same corpus without the metric write."""
    return None


def _p95(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round(len(ordered) * 0.95)) - 1)
    return ordered[index]


def _db():
    home = Path(tempfile.mkdtemp(prefix="daythread-retrieval-"))
    conn = connect(home / "daythread.db")
    # FTS5 segment merges use a temp file; keep the measurement independent of
    # whether the caller's TMPDIR is writable.
    conn.execute("PRAGMA temp_store = MEMORY")
    init_db(conn)
    return conn, home


def build_corpus(conn, facts, keywords):
    """Seed ``facts`` rows; return (id -> keyword, id -> grade-by-predicate).

    Predicate, confidence and subject are spread with strides that are coprime
    with the keyword cycle, so one keyword's matches are not all the same grade
    or the same subject (which would make nDCG trivially 1.0).
    """
    corpus = {}
    for index in range(facts):
        keyword = "keyword-{}".format(index % keywords)
        predicate = PREDICATES[(index // 37) % len(PREDICATES)]
        fact = memory.add_fact(
            conn,
            SUBJECT_TYPES[index % len(SUBJECT_TYPES)],
            "project-{}".format(index % 500),
            predicate,
            "{} entry {}".format(keyword, index),
            confidence=round(0.5 + ((index * 17) % 50) / 100.0, 2),
            source="eval",
        )
        corpus[fact["id"]] = (keyword, 2 if predicate == "status" else 1)
    return corpus


def judgments(keyword, corpus):
    return {
        fact_id: grade
        for fact_id, (fact_keyword, grade) in corpus.items()
        if fact_keyword == keyword
    }


def ndcg_at_k(ranked_ids, grades, k=10):
    """Graded nDCG@k; relies on `math.log2` so results are identical everywhere."""
    dcg = 0.0
    for position, fact_id in enumerate(ranked_ids[:k], start=1):
        gain = (2 ** grades.get(fact_id, 0)) - 1
        dcg += gain / math.log2(position + 1)
    ideal = sorted(grades.values(), reverse=True)[:k]
    idcg = sum(((2 ** grade) - 1) / math.log2(position + 1)
               for position, grade in enumerate(ideal, start=1))
    return round(dcg / idcg, 6) if idcg else 0.0


def mrr(ranked_ids, grades):
    for position, fact_id in enumerate(ranked_ids, start=1):
        if grades.get(fact_id, 0) > 0:
            return round(1.0 / position, 6)
    return 0.0


def baseline_ranked(conn, keyword, limit=10):
    """Pre-#67 behaviour: bm25 order from FTS5, no fusion or ranking signals."""
    rows = conn.execute(
        "SELECT f.id FROM facts f JOIN facts_fts ON facts_fts.rowid = f.rowid"
        " WHERE facts_fts MATCH ? AND f.deleted_at IS NULL AND f.superseded_by IS NULL"
        " AND f.archived_at IS NULL AND f.sensitivity NOT IN ('secret', 'health')"
        " ORDER BY bm25(facts_fts), f.updated_at DESC LIMIT ?",
        ('"{}"'.format(keyword.replace('"', '""')), limit),
    ).fetchall()
    return [row["id"] for row in rows]


def evaluate(facts=10000, queries=200, limit=10, metrics=True):
    conn, _home = _db()
    record = memory._record_search_metrics
    if not metrics:
        memory._record_search_metrics = _no_metrics
    try:
        started = time.perf_counter()
        corpus = build_corpus(conn, facts, queries)
        seed_seconds = round(time.perf_counter() - started, 3)
        sensitive = memory.add_fact(
            conn, "person", "subject-0", "note", "passport-99887766",
            sensitivity="health", source="eval",
        )
        ndcgs, baselines, reciprocal, latencies, degraded, capped, leaks = (
            [], [], [], [], 0, 0, 0
        )
        for index in range(queries):
            keyword = "keyword-{}".format(index)
            grades = judgments(keyword, corpus)
            started = time.perf_counter()
            payload = memory.hybrid_search(conn, keyword, limit=limit)
            latencies.append((time.perf_counter() - started) * 1000.0)
            ranked = [entry["fact_id"] for entry in payload["candidates"] if entry["included"]]
            ndcgs.append(ndcg_at_k(ranked, grades, limit))
            baselines.append(ndcg_at_k(baseline_ranked(conn, keyword, limit), grades, limit))
            reciprocal.append(mrr(ranked, grades))
            degraded += 1 if payload["degraded"] else 0
            capped += sum(
                1 for entry in payload["candidates"]
                if not entry["included"] and entry["reason"].startswith("diversity")
            )
            if sensitive["id"] in ranked:
                leaks += 1
        hybrid = sum(ndcgs) / len(ndcgs)
        baseline = sum(baselines) / len(baselines)
        result = {
            "format": "daythread.retrieval_eval.v1",
            "facts": facts,
            "queries": queries,
            "seed_seconds": seed_seconds,
            "ndcg_at_10": round(hybrid, 6),
            "ndcg_at_10_lexical_baseline": round(baseline, 6),
            "ndcg_lift": round((hybrid - baseline) / baseline, 6) if baseline else None,
            "mrr": round(sum(reciprocal) / len(reciprocal), 6),
            "search_ms_mean": round(sum(latencies) / len(latencies), 3),
            "search_ms_p95": round(_p95(latencies), 3),
            "degraded_queries": degraded,
            "subject_cap_exclusions": capped,
            "sensitive_leaks": leaks,
            "metrics": metrics,
            "loadavg": _loadavg(),
            "host": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "cpu_count": os.cpu_count(),
            },
        }
    finally:
        memory._record_search_metrics = record
        conn.close()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="measure hybrid retrieval quality")
    parser.add_argument("--facts", type=int, default=10000)
    parser.add_argument("--queries", type=int, default=200)
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument(
        "--no-metrics",
        action="store_true",
        help="run with the search metric write stubbed (paired latency number)",
    )
    args = parser.parse_args(argv)
    facts = max(args.facts, 1)
    queries = max(min(args.queries, facts), 1)
    result = evaluate(
        facts=facts,
        queries=queries,
        limit=max(args.limit, 1),
        metrics=not args.no_metrics,
    )
    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for key in ("ndcg_at_10", "ndcg_at_10_lexical_baseline", "ndcg_lift", "mrr",
                    "search_ms_mean", "search_ms_p95", "degraded_queries",
                    "subject_cap_exclusions", "sensitive_leaks"):
            print("{}: {}".format(key, result[key]))
        print("loadavg: {}".format(result["loadavg"]))
        print("metrics: {}".format(result["metrics"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

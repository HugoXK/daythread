#!/usr/bin/env python3
"""Proactivity signal ingest offline bench (#725, slice 2 of #99).

Drives the real ``proactivity.ingest_signal`` path over temporary SQLite DBs
and a temporary home (never ``$HOME``, zero network, no direct SQL seed):
10,000 unique ingests, a deterministic 1,000-row dedupe replay at ``now + 1 s``
and the default 1,000-row bounded-queue refusal in a separate fresh DB. Gates:
ingest p95 < 20 ms, dedupe rate == 1.0, queue refusal with no lost rows. The
harness stays outside bench-gate (no baseline, scenario or workflow change);
two runs with the same seed agree on every field except host-dependent
``ingest_ms``. Run: ``python3 scripts/bench_signals.py [--seed 0] [--count
10000] [--json] [--self-test-fail {latency,dedupe,queue}]``. Exit codes: 0 all
gates pass, 1 gate failure or forced self-test failure, 2 argparse errors.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import obs, proactivity  # noqa: E402
from daythread.db import connect, init_db, set_setting  # noqa: E402

FORMAT = "daythread.bench.signals.v1"
DEFAULT_SEED, DEFAULT_COUNT = 0, 10000
DEDUPE_SAMPLE, QUEUE_CAP = 1000, 1000
LATENCY_LIMIT_MS = 20.0
NOW = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
SOURCES = ("bench-mail", "bench-calendar", "bench-chat")
KINDS = ("note", "message", "event")
FULL_MESSAGE = "signal queue is full; retry after drain"


def percentile(values, pct):
    """Nearest-rank percentile, matching scripts/bench_context.py."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, int((pct / 100.0) * len(ordered) + 0.999999))
    return ordered[min(rank, len(ordered)) - 1]


def _positive_int(raw):
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError("count must be a positive integer")
    if value < 1:
        raise argparse.ArgumentTypeError("count must be a positive integer")
    return value


def _specs(seed, count):
    rng = random.Random(seed)
    return [{
        "source": rng.choice(SOURCES),
        "kind": rng.choice(KINDS),
        "payload": {"marker": "SIG-{:05d}-{:04x}".format(index, rng.getrandbits(16))},
        "dedupe_key": "sig-{}-{:05d}".format(seed, index),
        "taint": "trusted",
    } for index in range(count)]


def _timed_ingest(conn, specs, now):
    samples, ids = [], []
    for spec in specs:
        started = time.perf_counter()
        envelope = proactivity.ingest_signal(
            conn, spec["source"], spec["kind"], spec["payload"],
            dedupe_key=spec["dedupe_key"], taint=spec["taint"], now=now)
        samples.append((time.perf_counter() - started) * 1000.0)
        ids.append(envelope["id"])
    return ids, samples


def _reingest_sample(conn, specs, ids, seed, sample_size, now):
    rng = random.Random(seed)
    picked = sorted(rng.sample(range(len(specs)), min(sample_size, len(specs))))
    matched = 0
    for index in picked:
        spec = specs[index]
        envelope = proactivity.ingest_signal(
            conn, spec["source"], spec["kind"], spec["payload"],
            dedupe_key=spec["dedupe_key"], taint=spec["taint"], now=now)
        matched += envelope["id"] == ids[index]
    return len(picked), matched


def _pending(conn):
    return conn.execute("SELECT COUNT(*) AS n FROM signals WHERE status = 'pending'").fetchone()["n"]


def _total(conn):
    return conn.execute("SELECT COUNT(*) AS n FROM signals").fetchone()["n"]


def _queue_probe(conn):
    for index in range(QUEUE_CAP):
        proactivity.ingest_signal(
            conn, "bench-queue", "note", {"marker": "QUEUE-{:04d}".format(index)},
            dedupe_key="queue-{:04d}".format(index), now=NOW)
    pending_before, listed, total_before = _pending(conn), len(
        proactivity.list_signals(conn, status="pending", limit=QUEUE_CAP + 10)), _total(conn)
    refused, message = False, ""
    try:
        proactivity.ingest_signal(conn, "bench-queue", "note", {"marker": "QUEUE-overflow"},
                                  dedupe_key="queue-overflow", now=NOW)
    except proactivity.SignalQueueFullError as exc:
        refused, message = True, str(exc)
    pending_after, total_after = _pending(conn), _total(conn)
    ok = (
        pending_before == QUEUE_CAP and listed == QUEUE_CAP and total_before == QUEUE_CAP
        and refused and message == FULL_MESSAGE
        and pending_after == QUEUE_CAP and total_after == QUEUE_CAP)
    return {
        "cap": QUEUE_CAP, "full_after": QUEUE_CAP, "refused": refused,
        "pending_before": pending_before, "pending_after": pending_after,
        "listed": listed, "total_before": total_before, "total_after": total_after,
        "message": message, "ok": ok,
    }


def _counts(conn):
    snap = obs.snapshot(conn)
    return (_total(conn), int(snap.get("signals.ingested", 0)),
            int(snap.get("signals.duplicates", 0)))


def run_bench(seed=DEFAULT_SEED, count=DEFAULT_COUNT):
    """Run the seeded signal bench and return the report dict."""
    specs = _specs(seed, count)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        timed = connect(home / "signals-timed.db")
        queue_conn = connect(home / "signals-queue.db")
        try:
            init_db(timed)
            set_setting(timed, "proactivity.signal_queue_max", str(count + 10))
            init_db(queue_conn)
            ids, samples = _timed_ingest(timed, specs, NOW)
            rows_before, ingested_before, duplicates_before = _counts(timed)
            sample_size = min(DEDUPE_SAMPLE, count)
            sampled, matched = _reingest_sample(
                timed, specs, ids, seed, sample_size, NOW + timedelta(seconds=1))
            rows_after, ingested_after, duplicates_after = _counts(timed)
            queue_detail = _queue_probe(queue_conn)
        finally:
            timed.close()
            queue_conn.close()
    p50, p95 = percentile(samples, 50), percentile(samples, 95)
    maximum = max(samples) if samples else 0.0
    rate = matched / float(sampled) if sampled else 0.0
    dedupe_ok = (
        sampled == sample_size and matched == sampled and rate == 1.0
        and rows_before == count and rows_after == count
        and ingested_before == count and ingested_after == count
        and duplicates_before == 0 and duplicates_after == duplicates_before + sampled)
    gates = {"latency": p95 < LATENCY_LIMIT_MS, "dedupe": dedupe_ok,
             "queue": bool(queue_detail["ok"])}
    return {
        "format": FORMAT, "seed": seed, "count": count, "host": platform.platform(),
        "ingest_ms": {"p50": round(p50, 3), "p95": round(p95, 3), "max": round(maximum, 3)},
        "dedupe": {"sampled": sampled, "matched": matched, "rate": round(rate, 6)},
        "queue": {"cap": queue_detail["cap"], "full_after": queue_detail["full_after"],
                  "refused": queue_detail["refused"]},
        "gates": gates, "passed": all(gates.values()),
    }


def _print_plain(report):
    print("format={} seed={} count={} host={}".format(
        report["format"], report["seed"], report["count"], report["host"]))
    ms = report["ingest_ms"]
    print("ingest_ms.p50={} p95={} max={}".format(ms["p50"], ms["p95"], ms["max"]))
    dedupe, queue = report["dedupe"], report["queue"]
    print("dedupe.sampled={} matched={} rate={}".format(
        dedupe["sampled"], dedupe["matched"], dedupe["rate"]))
    print("queue.cap={} full_after={} refused={}".format(
        queue["cap"], queue["full_after"], str(queue["refused"]).lower()))
    for name in ("latency", "dedupe", "queue"):
        print("gate.{}={}".format(name, str(report["gates"][name]).lower()))
    print("passed={}".format(str(report["passed"]).lower()))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Daythread offline signal ingest bench")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="deterministic workload seed")
    parser.add_argument("--count", type=_positive_int, default=DEFAULT_COUNT,
                        help="number of unique signals to ingest")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    parser.add_argument("--self-test-fail", choices=("latency", "dedupe", "queue"),
                        help="harness self-test hook: flip one gate verdict after measurement")
    args = parser.parse_args(argv)
    report = run_bench(seed=args.seed, count=args.count)
    if args.self_test_fail:
        report["gates"][args.self_test_fail] = False
        report["passed"] = False
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        _print_plain(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

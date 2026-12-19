#!/usr/bin/env python3
"""Offline 1k-request routing bench (#669, slice 3 of #96); zero network."""
from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import models  # noqa: E402
from daythread.db import connect, init_db, set_setting  # noqa: E402

LOCAL, REMOTE_A, REMOTE_B = ("local.a", "a-1"), ("remote.a", "a-1"), ("remote.b", "b-1")
PRICES = {"remote.a|a-1": {"input_per_1k": 0.1, "output_per_1k": 0.2},
          "remote.b|b-1": {"input_per_1k": 1.0, "output_per_1k": 2.0}}
BASELINE_PRICE = (1.0, 2.0)


def percentile(values, pct):
    ordered = sorted(values)
    return 0.0 if not ordered else ordered[min(len(ordered), max(1, int(pct / 100.0 * len(ordered) + 0.999999))) - 1]


class ScriptedProvider:
    def __init__(self, name, local, seed, offset):
        self.name, self.local, self.rng = name, local, random.Random(seed + offset)

    def complete(self, model, messages, temperature, max_tokens):
        return models.ModelResponse(
            "{}:{}".format(self.name, model), self.name, model,
            prompt_tokens=self.rng.randint(45, 55), completion_tokens=self.rng.randint(45, 55), latency_ms=1.0,
        )


def _configure(conn, requests):
    rows = [{"task": "chat", "provider": p, "model": m, "priority": prio, "local_only": False, "max_cost": 0.0, "max_latency_ms": 500, "weight": w} for (p, m), prio, w in ((LOCAL, 2, 0.5), (REMOTE_A, 1, 1.0), (REMOTE_B, 0, 0.0))]
    settings = {"model.provider": REMOTE_B[0], "model.model": REMOTE_B[1], "model.routes": json.dumps({"routes": rows}),
                "model.prices": json.dumps(PRICES, sort_keys=True), "model.route_cost.weight": "0.5", "model.degrade_at_pct": "75",
                "model.daily_token_budget": str(max(1, requests) * 115), "model.retry_attempts": "1",
                "model.retry_backoff": "0", "model.cache_ttl_hours": "0"}
    for key, value in settings.items():
        set_setting(conn, key, value)


def run_bench(seed=0, requests=1000):
    samples, degraded_calls, fallback_calls = [], 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        conn = connect(Path(tmp) / "route-bench.db")
        try:
            init_db(conn)
            _configure(conn, requests)
            providers = {name: ScriptedProvider(name, name == LOCAL[0], seed, offset)
                         for offset, name in enumerate((LOCAL[0], REMOTE_A[0], REMOTE_B[0]), 1)}
            gateway = models.ModelGateway(conn, providers)
            gateway.route("chat")  # warm-up keeps first-call setup out of timing
            for index in range(requests):
                started = time.perf_counter()
                decision = gateway.route("chat")
                samples.append((time.perf_counter() - started) * 1000.0)
                degraded_calls += bool(decision["degraded"])
                fallback_calls += bool(decision["fallback"])
                gateway.chat([{"role": "user", "content": "bench route request {:04d}".format(index)}],
                             task="chat", use_cache=False)
            rows = conn.execute("SELECT provider, model, prompt_tokens, completion_tokens FROM model_usage WHERE cached = 0").fetchall()
        finally:
            conn.close()
    routed = static = 0.0
    for row in rows:
        prompt, completion = int(row["prompt_tokens"] or 0), int(row["completion_tokens"] or 0)
        static += (prompt * BASELINE_PRICE[0] + completion * BASELINE_PRICE[1]) / 1000.0
        price = PRICES.get("{}|{}".format(row["provider"], row["model"]))
        if price is not None:
            routed += (prompt * price["input_per_1k"] + completion * price["output_per_1k"]) / 1000.0
    reduction = round((1.0 - routed / static) * 100.0, 2) if static else 0.0
    p50, p95 = percentile(samples, 50), percentile(samples, 95)
    gates = {"cost_reduction": reduction >= 20.0, "route_p95": p95 < 5.0}
    gates["passed"] = all(gates.values())
    return {
        "requests": int(requests), "seed": seed,
        "routed_cost_usd": round(routed, 9), "static_cost_usd": round(static, 9),
        "cost_reduction_pct": reduction,
        "route_ms": {"p50": round(p50, 3), "p95": round(p95, 3),
                     "max": round(max(samples) if samples else 0.0, 3)},
        "degraded_calls": degraded_calls, "fallback_calls": fallback_calls, "gate": gates,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Daythread offline routing bench")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--self-test-fail", choices=("cost", "latency"))
    args = parser.parse_args(argv)
    report = run_bench(seed=args.seed, requests=args.requests)
    if args.self_test_fail:
        report["gate"]["cost_reduction" if args.self_test_fail == "cost" else "route_p95"] = False
        report["gate"]["passed"] = False
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        for key in ("requests", "seed", "routed_cost_usd", "static_cost_usd",
                    "cost_reduction_pct", "degraded_calls", "fallback_calls"):
            print("{}={}".format(key, report[key]))
        for key in ("p50", "p95", "max"):
            print("route_ms.{}={}".format(key, report["route_ms"][key]))
        for key in ("cost_reduction", "route_p95", "passed"):
            print("gate.{}={}".format(key, str(bool(report["gate"][key])).lower()))
    return 0 if report["gate"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Policy engine offline bench (#776, slice S8 of #50).

Measures the shipped ``daythread.policy.evaluate`` / ``policy.explain`` on a seeded
1,000-rule / 200-request synthetic corpus plus a fixed shadow-deny scenario. Writes
nothing, opens no socket, outside bench-gate. Gates: evaluate p99 < 1.0 ms, explain
p99 < 5.0 ms, shadow-deny. Run ``python3 scripts/bench_policy.py [--seed 0] [--rules
1000] [--samples 200] [--json] [--self-test-fail {eval-latency,explain-latency,
shadow-deny}]``; exit 0 all gates pass, 1 gate or self-test failure, 2 argparse errors.
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import policy  # noqa: E402

FORMAT = "daythread.bench.policy.v1"
DEFAULT_SEED, RULES, SAMPLES = 0, 1000, 200
EVAL_P99_MS_MAX, EXPLAIN_P99_MS_MAX, WARMUP = 1.0, 5.0, 20
GATES = ("eval_latency", "explain_latency", "shadow_deny")
SELF_TEST_FLAGS = {"eval-latency": "eval_latency", "explain-latency": "explain_latency",
                   "shadow-deny": "shadow_deny"}
_PATTERN = {
    "principal": "user:bench{k}*", "capability": "cap.{k}.*", "tool": "tool.{k}*",
    "resource": "resource:bench{k}*", "source": "source.{k}*",
    "recipient_domain": "domain{k}.example.invalid", "url_host": "host{k}.example.invalid",
    "repo": "repo-{k}*", "time_window": "window-{k}*", "budget_state": "state-{k}*",
}


def _rule_pattern(dimension, index, seed):
    """Synthetic glob per dimension; only the first four rules per dimension can match."""
    if index >= 4 * len(policy.MATCH_DIMENSIONS):
        return "synthetic-{}-{}*".format(dimension, index)
    k = (index // len(policy.MATCH_DIMENSIONS) + seed) % 64
    if dimension == "risk":
        return policy.RISKS[(index + seed) % len(policy.RISKS)]
    if dimension == "taint":
        return ("trusted", "untrusted")[(index + seed) % 2]
    return _PATTERN[dimension].format(k=k)


def percentile(values, pct):
    """Nearest-rank percentile: max(0, ceil(pct/100 * n) - 1); empty is 0.0."""
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[max(0, math.ceil((pct / 100.0) * len(ordered)) - 1)]


def _build_rules(seed, count):
    """Deterministic synthetic corpus: unique ids, all enabled, all 12 dimensions."""
    rng, rules = random.Random(seed), []
    for index in range(count):
        dimension = policy.MATCH_DIMENSIONS[index % len(policy.MATCH_DIMENSIONS)]
        decision = "deny" if index % 17 == 0 else ("deny", "allow", "ask")[index % 3]
        rules.append(policy.Rule(
            id="bench.rule.{:04d}".format(index), decision=decision,
            match={dimension: _rule_pattern(dimension, index, seed)},
            priority=rng.randint(-3, 3), reason="synthetic policy bench rule",
        ))
    return tuple(rules)


def _build_requests(seed, count):
    """Deterministic synthetic requests covering all 12 dimensions; no addresses."""
    requests = []
    for index in range(count):
        base = seed + index
        k = base % 64
        requests.append(policy.Request(
            principal="user:bench{}".format(k), capability="cap.{}.{}".format(k, ("read", "write", "send")[base % 3]),
            tool="tool.{}".format(k), risk=policy.RISKS[base % len(policy.RISKS)], resource="resource:bench{}".format(k),
            context={
                "taint": ("trusted", "untrusted")[base % 2], "source": "source.{}".format(k),
                "recipient_domain": "domain{}.example.invalid".format(k), "url_host": "host{}.example.invalid".format(k),
                "repo": "repo-{}".format(k), "time_window": "window-{}".format(k), "budget_state": "state-{}".format(k),
            },
        ))
    return tuple(requests)


def _shadow_deny():
    """Fixed shadow-deny scenario: narrow deny beats broad allow."""
    rules = (
        policy.Rule(id="allow.broad", decision="allow", match={"capability": "messages.*"}),
        policy.Rule(id="deny.blocked", decision="deny",
                    match={"capability": "messages.*", "recipient_domain": "blocked.example"}),
    )
    blocked = policy.Request(principal="user:u", capability="messages.send", tool="message.send",
                             risk="external", resource="mailto:user@blocked.example",
                             context={"recipient_domain": "blocked.example", "taint": "trusted"})
    control = policy.Request(principal="user:u", capability="messages.send", tool="message.send",
                             risk="external", resource="mailto:user@allowed.example",
                             context={"recipient_domain": "allowed.example", "taint": "trusted"})
    verdict = policy.evaluate(rules, blocked)
    chain_result = policy.explain(rules, blocked)
    control_verdict = policy.evaluate(rules, control)
    chain = [{"rule_id": row["rule_id"], "decision": row["decision"], "selected": row["selected"]}
             for row in chain_result["chain"]]
    selected = {row["rule_id"]: row["selected"] for row in chain}
    passed = (
        verdict.decision == "deny" and verdict.rule_id == "deny.blocked"
        and set(selected) == {"deny.blocked", "allow.broad"}
        and selected["deny.blocked"] is True and selected["allow.broad"] is False
        and control_verdict.decision == "allow" and control_verdict.rule_id == "allow.broad"
    )
    return {"decision": verdict.decision, "rule_id": verdict.rule_id,
            "control_decision": control_verdict.decision, "control_rule_id": control_verdict.rule_id,
            "chain": chain, "passed": passed}


def run_bench(seed=DEFAULT_SEED, rules=RULES, samples=SAMPLES):
    """Run the policy bench and return the stable report dict."""
    corpus, requests = _build_rules(seed, rules), _build_requests(seed, samples)
    for index in range(WARMUP):
        request = requests[index % len(requests)]
        policy.evaluate(corpus, request)
        policy.explain(corpus, request)
    eval_ms, explain_ms = [], []
    for request in requests:
        started = time.perf_counter()
        policy.evaluate(corpus, request)
        eval_ms.append((time.perf_counter() - started) * 1000.0)
        started = time.perf_counter()
        policy.explain(corpus, request)
        explain_ms.append((time.perf_counter() - started) * 1000.0)
    latency = {name: {"p50": round(percentile(ms, 50), 3), "p99": round(percentile(ms, 99), 3),
                      "max": round(max(ms) if ms else 0.0, 3)}
               for name, ms in (("evaluate", eval_ms), ("explain", explain_ms))}
    shadow = _shadow_deny()
    gates = {"eval_latency": percentile(eval_ms, 99) < EVAL_P99_MS_MAX,
             "explain_latency": percentile(explain_ms, 99) < EXPLAIN_P99_MS_MAX, "shadow_deny": shadow["passed"]}
    return {"format": FORMAT, "seed": seed, "rules": len(corpus), "samples": len(requests),
            "host": platform.platform(), "latency_ms": latency, "shadow_deny": shadow,
            "gates": gates, "passed": all(gates.values()), "self_test_fail": None}


def _print_plain(report):
    print("format={} seed={} rules={} samples={} host={}".format(
        report["format"], report["seed"], report["rules"], report["samples"], report["host"]))
    for name in ("evaluate", "explain"):
        ms = report["latency_ms"][name]
        print("latency_ms.{}.p50={} latency_ms.{}.p99={} latency_ms.{}.max={}".format(
            name, ms["p50"], name, ms["p99"], name, ms["max"]))
    print("shadow_deny.passed={}".format(str(report["shadow_deny"]["passed"]).lower()))
    print(" ".join("gate.{}={}".format(name, str(report["gates"][name]).lower()) for name in GATES))
    print("passed={}".format(str(report["passed"]).lower()))


def _positive_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a positive integer")
    if number <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Daythread offline policy evaluate/explain bench")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="deterministic corpus seed")
    parser.add_argument("--rules", type=_positive_int, default=RULES, help="synthetic rule count")
    parser.add_argument("--samples", type=_positive_int, default=SAMPLES, help="timed request count")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    parser.add_argument("--self-test-fail", choices=tuple(SELF_TEST_FLAGS),
                        help="harness self-test hook: flip one gate verdict after measurement")
    args = parser.parse_args(argv)
    report = run_bench(seed=args.seed, rules=args.rules, samples=args.samples)
    if args.self_test_fail:
        report["gates"][SELF_TEST_FLAGS[args.self_test_fail]] = False
        report["self_test_fail"] = args.self_test_fail
        report["passed"] = False
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        _print_plain(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

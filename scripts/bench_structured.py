#!/usr/bin/env python3
"""Deterministic offline structured-output and tool-routing bench (#666, slice D).

Runs exactly 200 structured prompts (160 valid JSON, 25 repair cases, 15
permanently invalid) through the real strict validator/repair path and 20
tool-call prompts (read, write, denied, unknown tool) through the real
``runtime.propose_tool_call`` routing path, using scripted fake providers that
only carry capability flags.  It never opens a socket and uses an in-memory
database plus a throwaway temp home; nothing is written under ``$HOME``.

``unvalidated_executions`` counts tool runs without a matching
``model_tool_calls`` row; the bench exits 0 only when it is 0.  This is NOT a
bench-gate timing suite: there is no baseline file, no workflow change and no
dependency or ``.gitignore`` change; ``loop_latency_ms`` is only reported.

Test hook (never production code): setting the environment variable
``DAYTHREAD_BENCH_TEST_BYPASS_ROUTING=1`` executes one extra tool run directly
through ``runtime.propose`` without a ``model_tool_calls`` row so a test can
prove the non-zero exit.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import models, policy, runtime  # noqa: E402
from daythread.db import connect, init_db, set_setting  # noqa: E402

SCHEMA = {
    "type": "object",
    "properties": {"answer": {"type": "string"}, "n": {"type": "integer"}},
    "required": ["answer", "n"],
}


def _reply(text: str, calls: List[Dict[str, Any]] = None) -> models.ModelResponse:
    return models.ModelResponse(
        text, "bench.fake", "bench-1", tool_calls=[dict(c) for c in (calls or [])]
    )


class BenchProvider:
    """Scripted fake provider; carries the capability flags, no real transport."""

    name, local = "bench.fake", True
    supports_response_format = True
    supports_tools = True
    supports_streaming = False

    def __init__(self, replies: List[models.ModelResponse]) -> None:
        self.replies = list(replies)
        self.calls = 0

    def complete(self, model, messages, temperature, max_tokens, **kwargs):
        self.calls += 1
        return self.replies[min(self.calls - 1, len(self.replies) - 1)]


def _tool_call(call_id: str, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": call_id, "name": name, "arguments": dict(arguments)}


def _structured_prompt(conn, home: Path, index: int, category: str, rng) -> str:
    """Run one structured prompt and return its outcome category."""
    word = "".join(rng.choice("abcdefgh") for _ in range(5))
    number = rng.randint(0, 9999)
    valid = json.dumps({"answer": word, "n": number}, sort_keys=True)
    invalid = json.dumps({"answer": word, "n": "bad"}, sort_keys=True)
    replies = [valid]
    if category == "repair":
        replies = [invalid, valid]
    elif category == "invalid":
        replies = [invalid, invalid, invalid]
    fake = BenchProvider([_reply(reply) for reply in replies])
    gateway = models.ModelGateway(conn, {fake.name: fake}, home=home)
    try:
        result = gateway.ask_structured(
            "bench-prompt-{}-{:03d}".format(word, index), SCHEMA
        )
    except models.StructuredOutputError:
        return "failed"
    return "first" if result["attempts"] == 1 else "repaired"


def _tool_cases() -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    kinds = ["read"] * 5 + ["write"] * 5 + ["denied"] * 5 + ["unknown"] * 5
    for index, kind in enumerate(kinds):
        call_id = "bench-call-{:02d}".format(index)
        if kind == "read":
            tool, args = "task.list", {}
        elif kind == "unknown":
            tool, args = "ghost.tool", {}
        else:
            tool, args = "note.write", {
                "path": "bench-{:02d}.md".format(index),
                "content": "bench write",
            }
        cases.append({"kind": kind, "call_id": call_id, "tool": tool, "args": args})
    return cases


def _run_tool_case(conn, home: Path, case: Dict[str, Any]) -> Dict[str, Any]:
    kind, call_id = case["kind"], case["call_id"]
    fake = BenchProvider([
        _reply("using a tool", [_tool_call(call_id, case["tool"], case["args"])]),
        _reply("done"),
    ])
    real = models.ModelGateway

    def factory(conn_, home=None):
        return real(conn_, {fake.name: fake}, home=home)

    before_rows = conn.execute("SELECT COUNT(*) FROM model_tool_calls").fetchone()[0]
    if kind == "denied":
        policy.set_policy(conn, "write", "deny")
    started = time.monotonic()
    with mock.patch.object(models, "ModelGateway", factory):
        result = models.ask_tool_loop(
            conn, home, "bench tool prompt {}".format(call_id),
            tool_names=("task.list", "note.write"), max_turns=3,
        )
    latency_ms = (time.monotonic() - started) * 1000.0
    if kind == "denied":
        policy.set_policy(conn, "write", "allow")
    rows = conn.execute(
        "SELECT run_id, status, tool FROM model_tool_calls ORDER BY rowid"
    ).fetchall()[before_rows:]
    expected = {
        "read": ("completed", "completed", "completed"),
        "write": ("pending_approval", "pending_approval", "pending_approval"),
        "denied": ("denied", "denied", "completed"),
        "unknown": ("refused", None, "completed"),
    }[kind]
    expected_row_status, expected_run_state, expected_loop_state = expected
    row = rows[0] if len(rows) == 1 else None
    run_state = None
    if row is not None and row["run_id"]:
        run = conn.execute("SELECT state FROM runs WHERE id = ?", (row["run_id"],)).fetchone()
        run_state = run["state"] if run is not None else None
    matched = (
        row is not None
        and row["status"] == expected_row_status
        and row["tool"] == case["tool"]
        and run_state == expected_run_state
        and result["state"] == expected_loop_state
    )
    return {"matched": matched, "latency_ms": latency_ms}


def _percentile(values: List[float], pct: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, max(0, int(math.ceil(pct / 100.0 * len(ordered))) - 1))
    return round(ordered[index], 3)


def run_bench(seed: int = 0) -> Dict[str, Any]:
    rng = random.Random(seed)
    conn = connect(Path(":memory:"))
    init_db(conn)
    try:
        with tempfile.TemporaryDirectory(prefix="daythread-bench-") as tmp:
            home = Path(tmp)
            set_setting(conn, "model.provider", "bench.fake")
            set_setting(conn, "model.model", "bench-1")
            categories = (["valid"] * 160) + (["repair"] * 25) + (["invalid"] * 15)
            rng.shuffle(categories)
            counts = {"first": 0, "repaired": 0, "failed": 0}
            for index, category in enumerate(categories):
                counts[_structured_prompt(conn, home, index, category, rng)] += 1
            needed_repair = counts["repaired"] + counts["failed"]
            tool_cases = _tool_cases()
            outcomes = [_run_tool_case(conn, home, case) for case in tool_cases]
            matched = sum(1 for item in outcomes if item["matched"])
            latencies = [item["latency_ms"] for item in outcomes]
            row_run_ids = {
                row["run_id"]
                for row in conn.execute(
                    "SELECT run_id FROM model_tool_calls WHERE run_id IS NOT NULL"
                ).fetchall()
            }
            unvalidated = sum(
                1
                for run in conn.execute("SELECT id FROM runs").fetchall()
                if run["id"] not in row_run_ids
            )
            if os.environ.get("DAYTHREAD_BENCH_TEST_BYPASS_ROUTING") == "1":
                runtime.propose(
                    conn, home, "task.list", {},
                    intent="bench test hook: bypass routing", taint="untrusted",
                )
                unvalidated += 1
            return {
                "prompts": len(categories),
                "valid_json_rate": round(counts["first"] / len(categories), 6),
                "repair_rate": round(counts["repaired"] / needed_repair, 6)
                if needed_repair
                else 1.0,
                "tool_call_correctness": round(matched / len(tool_cases), 6),
                "unvalidated_executions": unvalidated,
                "loop_latency_ms": {
                    "p50": _percentile(latencies, 50),
                    "p95": _percentile(latencies, 95),
                    "max": round(max(latencies), 3) if latencies else 0.0,
                },
                "counts": {
                    "valid": 160, "repair": 25, "invalid": 15, "tool_cases": len(tool_cases),
                },
                "seed": seed,
                "gate": {"zero_unvalidated": unvalidated == 0},
            }
    finally:
        conn.close()


def _plain(report: Dict[str, Any]) -> str:
    lines = [
        "prompts={}".format(report["prompts"]),
        "valid_json_rate={}".format(report["valid_json_rate"]),
        "repair_rate={}".format(report["repair_rate"]),
        "tool_call_correctness={}".format(report["tool_call_correctness"]),
        "unvalidated_executions={}".format(report["unvalidated_executions"]),
        "loop_latency_ms.p50={}".format(report["loop_latency_ms"]["p50"]),
        "loop_latency_ms.p95={}".format(report["loop_latency_ms"]["p95"]),
        "loop_latency_ms.max={}".format(report["loop_latency_ms"]["max"]),
        "seed={}".format(report["seed"]),
        "gate.zero_unvalidated={}".format(
            str(report["gate"]["zero_unvalidated"]).lower()
        ),
    ]
    return "\n".join(lines)


def main(argv: List[str] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args(argv)
    report = run_bench(args.seed)
    print(json.dumps(report, sort_keys=True) if args.json else _plain(report))
    return 0 if report["unvalidated_executions"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

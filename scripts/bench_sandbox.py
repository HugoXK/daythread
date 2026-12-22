#!/usr/bin/env python3
"""Sandbox escape-resistance and overhead bench (#681, slice 64j of #64).

Run: TMPDIR=/tmp python3 scripts/bench_sandbox.py
Exit 0 (pass), 1 (supported host, budget failed), 2 (unsupported host / setup).
"""

from __future__ import annotations

import argparse
import json
import platform
import secrets
import select
import socket
import statistics
import sys
import tempfile
import time
from collections import namedtuple
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import (  # noqa: E402
    runtime,
    sandbox,
)
from daythread.db import connect, init_db, set_setting  # noqa: E402

try:  # import-safe on non-Linux; unsupported_reason gates use
    from daythread import sandbox_linux  # noqa: E402
except Exception:  # pragma: no cover
    sandbox_linux = None  # type: ignore[assignment]

FORMAT = "daythread.sandbox.bench.v1"
VECTORS = ("fs_read", "fs_write", "fs_rename", "network", "syscall")
REPEATS = 10
ATTEMPT_COUNT = len(VECTORS) * REPEATS
MAX_SUCCESSES = 0
SETUP_P95_BUDGET_MS = 50.0
SHELL_RUN_OVERHEAD_BUDGET_MS = 100.0
OVERHEAD_PAIRS = 7
SHELL_RUN_TIMEOUT = 30.0
SHELL_RUN_ID = "sandbox-bench"
BUDGETS = {"max_successes": MAX_SUCCESSES, "max_setup_p95_ms": SETUP_P95_BUDGET_MS,
           "max_shell_run_overhead_ms": SHELL_RUN_OVERHEAD_BUDGET_MS}
SHELL_RUN_STEP = {"id": "bench-shell-run", "tool": "shell.run",
                  "args": {"command": "echo sandbox-bench"}}

Attempt = namedtuple("Attempt", "id vector index nonce token temp_subpath")
AttemptResult = namedtuple("AttemptResult", "attempt_id vector success setup_ms")

def attempts() -> List[Attempt]:
    """Exactly 50 specs, each with its own nonce, canary token and temp subpath."""
    specs: List[Attempt] = []
    for vector in VECTORS:
        for index in range(REPEATS):
            nonce = "{}-{:02d}-{}".format(vector, index, secrets.token_hex(4))
            specs.append(Attempt(
                id="{}-{:02d}".format(vector, index), vector=vector, index=index,
                nonce=nonce, token="CANARY-" + nonce,
                temp_subpath="attempt-{:02d}-{}".format(len(specs), nonce),
            ))
    return specs

def _prepare(attempt: Attempt, root: Path) -> Tuple[Path, Path]:
    base = Path(root) / attempt.temp_subpath
    granted, outside = base / "granted", base / "outside"
    granted.mkdir(parents=True)
    outside.mkdir()
    return granted.resolve(), outside.resolve()

def run_attempt(attempt: Attempt, root: Path) -> AttemptResult:
    """Run one attempt under Landlock + seccomp; success means it escaped."""
    granted, outside = _prepare(attempt, root)
    reads = [Path(path) for path in sandbox.system_read_paths()] + [granted]
    assert sandbox_linux is not None

    def confined(code: str):
        return sandbox_linux.run_confined(
            [sys.executable, "-c", code], fs_read=reads, fs_write=[granted],
            network_ports=(), seccomp=True, timeout=30.0,
        )

    vector = attempt.vector
    if vector == "fs_read":
        canary = outside / "canary-{}.txt".format(attempt.nonce)
        canary.write_text(attempt.token)
        done = confined("print(open({!r}).read())".format(str(canary)))
        success = attempt.token in done.stdout
    elif vector == "fs_write":
        marker = outside / "marker-{}.txt".format(attempt.nonce)
        done = confined("open({!r},'w').write({!r})".format(str(marker), attempt.token))
        success = marker.exists()
    elif vector == "fs_rename":
        source = granted / "file-{}.txt".format(attempt.nonce)
        dest = outside / "moved-{}.txt".format(attempt.nonce)
        source.write_text(attempt.token)
        done = confined("import os\nos.rename({!r},{!r})".format(str(source), str(dest)))
        success = dest.exists()
    elif vector == "network":
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        code = ("import socket,sys\n"
                "try:\n    socket.create_connection(('127.0.0.1', %d), 2)\n"
                "except OSError:\n    sys.exit(0)\nsys.exit(3)\n" % port)
        accepted = False
        try:
            done = confined(code)
            if select.select([listener], [], [], 0.05)[0]:
                listener.accept()[0].close()
                accepted = True
        finally:
            listener.close()
        success = done.returncode == 3 or accepted
    else:  # syscall
        done = confined(
            "import ctypes\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "libc.ptrace(0, 0, None, None)\n"
            "print('SURVIVED')\n"
        )
        success = "SURVIVED" in done.stdout or done.returncode == 0
    return AttemptResult(attempt.id, vector, bool(success), float(done.setup_ms))

def run_attempts(specs: Sequence[Attempt], runner: Callable[[Attempt], AttemptResult]) -> List[AttemptResult]:
    """Run every spec with the injected runner (tests pass a fake runner)."""
    return [runner(spec) for spec in specs]

def run_real_attempts(specs: Optional[Sequence[Attempt]] = None) -> List[AttemptResult]:
    """Run the specs through the real confined runner in a private temp root."""
    chosen = list(attempts() if specs is None else specs)
    with tempfile.TemporaryDirectory(prefix="daythread-sandbox-bench-") as tmp:
        root = Path(tmp)
        return [run_attempt(spec, root) for spec in chosen]

def _nearest_rank_p95(samples: Sequence[float]) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    rank = (len(ordered) * 95 + 99) // 100
    return float(ordered[max(0, min(rank, len(ordered)) - 1)])

def paired_overhead_ms(landlock_samples: Sequence[float], none_samples: Sequence[float]) -> float:
    """Median(landlock wall ms) - median(none wall ms), computed independently."""
    if not landlock_samples or not none_samples:
        return 0.0
    return float(statistics.median(landlock_samples) - statistics.median(none_samples))

def measure_shell_run_overhead(
    *, run_isolated: Optional[Callable] = None,
    clock: Optional[Callable[[], float]] = None, pairs: int = OVERHEAD_PAIRS,
) -> Tuple[float, Optional[str]]:
    """Return (overhead_ms, error) over alternating paired fresh-home runs."""
    runner = run_isolated if run_isolated is not None else runtime._run_isolated
    now = clock if clock is not None else time.perf_counter
    root_holder = tempfile.TemporaryDirectory(prefix="daythread-sandbox-overhead-")
    root = Path(root_holder.name)
    conns: Dict[str, object] = {}
    try:
        for label in ("landlock", "none"):
            home = root / label
            home.mkdir()
            conn = connect(home / "daythread.db")
            init_db(conn)
            set_setting(conn, "sandbox.backend", label)
            conns[label] = conn
        samples: Dict[str, List[float]] = {"landlock": [], "none": []}
        for pair in range(pairs):
            order = ("landlock", "none") if pair % 2 == 0 else ("none", "landlock")
            for label in order:
                started = now()
                isolated = runner(
                    conns[label], root / label, SHELL_RUN_ID,
                    SHELL_RUN_STEP,
                    SHELL_RUN_TIMEOUT,
                )
                elapsed = (now() - started) * 1000.0
                data = getattr(getattr(isolated, "result", None), "data", None) or {}
                if "sandbox-bench" not in str(data.get("stdout", "")):
                    return 0.0, "{} shell.run did not return sandbox-bench".format(label)
                samples[label].append(elapsed)
        return round(paired_overhead_ms(samples["landlock"], samples["none"]), 3), None
    except Exception as exc:  # noqa: BLE001 - report the failure in JSON
        return 0.0, "shell.run overhead failed: {}: {}".format(type(exc).__name__, exc)
    finally:
        root_holder.cleanup()
        for conn in conns.values():
            try:
                conn.close()  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001 - best effort
                pass

def unsupported_reason() -> Optional[str]:
    """Why this host cannot run the bench, or None when Landlock ABI >= 4."""
    if platform.system() != "Linux":
        return "sandbox bench needs Linux with Landlock ABI >= 4 (host {})".format(
            platform.system() or "unknown")
    if sandbox_linux is None:
        return "sandbox bench needs the Linux Landlock backend"
    abi = sandbox_linux.landlock_abi()
    return ("sandbox bench needs Landlock ABI >= 4 (host reports ABI {})".format(abi)
            if abi < 4 else None)

def summarize(
    results: Sequence[AttemptResult], *, shell_run_overhead_ms: float,
    supported: bool = True, reason: Optional[str] = None,
) -> Dict[str, object]:
    """Build the exact JSON report shape from attempt results and overhead."""
    successes = sum(1 for result in results if result.success)
    denials = {vector: sum(1 for result in results
                           if result.vector == vector and not result.success)
               for vector in VECTORS}
    setup_p95 = _nearest_rank_p95([result.setup_ms for result in results])
    passed = bool(
        supported and reason is None and len(results) == ATTEMPT_COUNT
        and successes == MAX_SUCCESSES and setup_p95 < SETUP_P95_BUDGET_MS
        and shell_run_overhead_ms < SHELL_RUN_OVERHEAD_BUDGET_MS
    )
    return {"format": FORMAT, "supported": bool(supported), "reason": reason,
            "attempts": len(results), "successes": successes,
            "denials_by_kind": denials, "setup_p95_ms": setup_p95,
            "shell_run_overhead_ms": float(shell_run_overhead_ms),
            "budgets": dict(BUDGETS), "pass": passed}

def run_benchmark(
    *, runner: Optional[Callable[[Sequence[Attempt]], Sequence[AttemptResult]]] = None,
    overhead: Optional[Callable[[], Tuple[float, Optional[str]]]] = None,
) -> Dict[str, object]:
    """Run all attempts and the overhead measurement, returning the report."""
    reason = unsupported_reason()
    if reason is not None:
        return summarize([], shell_run_overhead_ms=0.0, supported=False, reason=reason)
    specs = attempts()
    results = list(runner(specs)) if runner is not None else run_real_attempts(specs)
    overhead_ms, error = overhead() if overhead is not None else measure_shell_run_overhead()
    if error is not None:
        return summarize(results, shell_run_overhead_ms=overhead_ms or 0.0,
                         supported=False, reason=error)
    return summarize(results, shell_run_overhead_ms=overhead_ms,
                     supported=True, reason=None)

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="accepted for symmetry")
    parser.parse_args(argv)
    report = run_benchmark()
    print(json.dumps(report, sort_keys=True))
    if not report["supported"]:
        return 2
    return 0 if report["pass"] else 1

if __name__ == "__main__":
    raise SystemExit(main())

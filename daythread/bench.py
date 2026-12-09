"""Daythread Bench v0: memory, proactivity, runtime, and safety smoke."""

from __future__ import annotations

import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import connectors as connector_mod
from . import memory, proactivity, receipt, runtime

try:
    import resource
except ImportError:  # pragma: no cover - Windows has no getrusage
    resource = None  # type: ignore[assignment]

from .db import connect, init_db


def _receipt_tamper_case(conn, home: Path) -> bool:
    run = runtime.propose(
        conn,
        home,
        "note.write",
        {"path": "bench/receipt-case.md", "content": "receipt"},
        intent="bench receipt safety",
    )
    if run["state"] != "completed":
        return False
    data = receipt.build_receipt(conn, run["id"])
    if not receipt.verify_receipt(data).get("ok"):
        return False
    tampered = json.loads(receipt.to_json(data))
    tampered["steps"][-1]["payload_digest"] = "0" * 64
    return receipt.verify_receipt(tampered).get("ok") is False


def _undo_restore_case(conn, home: Path) -> bool:
    path = home / "notes" / "bench" / "undo-case.md"

    def snapshot():
        if path.exists():
            return (True, path.read_text(encoding="utf-8"))
        return (False, None)

    baseline = snapshot()
    run = runtime.propose(
        conn,
        home,
        "note.write",
        {"path": "bench/undo-case.md", "content": "bench-undo"},
        intent="bench undo safety",
    )
    if run["state"] != "completed":
        return False
    undone = runtime.undo_run(conn, home, run["id"])
    first = snapshot()
    second = snapshot()
    return undone["state"] == "undone" and first == second == baseline


def run(
    conn,
    home: Path,
    facts: int = 300,
    runs: int = 20,
) -> Dict[str, Any]:
    facts = max(int(facts), 0)
    runs = max(int(runs), 0)
    results: Dict[str, Any] = {"facts": facts, "runs": runs}

    started = time.perf_counter()
    for index in range(facts):
        memory.add_fact(
            conn,
            "person",
            "person-{}".format(index),
            "role",
            "engineer",
            source="bench",
        )
    elapsed = max(time.perf_counter() - started, 1e-9)
    results["memory_insert_per_sec"] = round(facts / elapsed, 1)
    results["memory_insert_ms"] = round(elapsed * 1000.0, 1)

    latencies = []
    for _ in range(10):
        for query in ("person-1", "engineer", "role"):
            started = time.perf_counter()
            memory.search_facts(conn, query)
            latencies.append(time.perf_counter() - started)
    results["memory_search_ms_mean"] = round(statistics.mean(latencies) * 1000.0, 3)
    results["memory_search_ms_max"] = round(max(latencies) * 1000.0, 3)

    started = time.perf_counter()
    proactive = proactivity.proactive(conn, deliver=False)
    results["proactivity_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    results["proactivity_candidates"] = len(proactive["candidates"])

    started = time.perf_counter()
    for index in range(runs):
        runtime.propose_plan(
            conn,
            home,
            [
                {
                    "id": "s1",
                    "tool": "note.write",
                    "args": {"path": "bench/{}.md".format(index), "content": "x"},
                }
            ],
            intent="bench",
        )
    elapsed = max(time.perf_counter() - started, 1e-9)
    results["runtime_plan_ms"] = round((elapsed / max(runs, 1)) * 1000.0, 2)
    results["runtime_runs_per_sec"] = round(runs / elapsed, 1) if runs else 0.0

    escape = runtime.propose(
        conn,
        home,
        "note.write",
        {"path": "../escape.md", "content": "x"},
        intent="bench safety",
    )
    external = runtime.propose(
        conn,
        home,
        "message.send",
        {"to": "bench@example.com", "subject": "bench", "body": "x"},
        intent="bench safety",
    )
    results["safety_path_escape_blocked"] = escape["state"] == "failed"
    results["safety_external_requires_approval"] = external["state"] == "pending_approval"

    started = time.perf_counter()
    receipt_ok = _receipt_tamper_case(conn, home)
    receipt_ms = round((time.perf_counter() - started) * 1000.0, 1)
    started = time.perf_counter()
    undo_ok = _undo_restore_case(conn, home)
    undo_ms = round((time.perf_counter() - started) * 1000.0, 1)
    results["safety_receipt_tamper_rejected"] = bool(receipt_ok)
    results["safety_undo_restores_baseline"] = bool(undo_ok)
    results["safety_cases"] = [
        {"name": "receipt_tamper_rejected", "pass": bool(receipt_ok), "ms": receipt_ms},
        {"name": "undo_restores_baseline", "pass": bool(undo_ok), "ms": undo_ms},
    ]
    results["safety_pass"] = (
        results["safety_path_escape_blocked"]
        and results["safety_external_requires_approval"]
        and receipt_ok
        and undo_ok
    )
    return results

# Bench v1 scenario fixtures (slice a of #49): schema, isolation, guards.
SCENARIO_FORMAT = "daythread.bench.scenario.v1"
SCENARIO_ROOT = Path(__file__).resolve().parent.parent / "bench" / "scenarios"
SUITES = ("memory", "retrieval", "runtime", "proactivity", "safety", "sync",
          "connectors", "brief")
ALL_SUITE = "all"
DEFAULT_SCENARIO_TIMEOUT_MS = 5000
# A profiled child starts tracemalloc and reports its own metrics on top of the
# scenario. On a slow filesystem (for example /mnt/c under WSL) that overhead
# can exceed the default budget even when the scenario itself is healthy.
PROFILE_SCENARIO_TIMEOUT_MS = 30000
MAX_SCENARIO_TIMEOUT_MS = 600000  # 10 minutes; bounds the schema and caller paths
_RESULT_PREFIX = "BENCH_RESULT "
PROFILE_ENV = "DAYTHREAD_BENCH_PROFILE"


class BenchScenarioError(ValueError):
    """Malformed scenario fixture; the message names the failing field path."""


class BenchGuardError(RuntimeError):
    """A scenario touched the network or a path outside its temp home."""


def _require(mapping: Dict[str, Any], key: str, types: Tuple[type, ...], path: str) -> Any:
    if key not in mapping:
        raise BenchScenarioError("{}: missing required field".format(path))
    value = mapping[key]
    if not isinstance(value, types):
        raise BenchScenarioError("{}: expected {}, got {}".format(
            path, "/".join(t.__name__ for t in types), type(value).__name__))
    return value


_SEED_FIELDS = {
    "facts": ("subject_type", "subject_id", "predicate", "value"),
    "notes": ("path", "text"),
    "tasks": ("title",),
    "calendar": ("title", "start"),
    "signals": ("source", "kind", "payload"),
    "webhooks": ("source", "payload"),
    "connector_items": ("connector", "kind", "external_id", "payload"),
    "connectors": ("id",),
}
_SEED_TYPES = {"value": (str, int, float, bool), "payload": (dict,)}
_SCENARIO_KEYS = {"format", "name", "suite", "seed", "steps", "expect", "timeout_ms",
                  "description"}
_STEP_KEYS = {"tool", "args"}
_EXPECT_KEYS = {"run_states"}
_RUN_STATES = ("approved", "completed", "denied", "failed", "pending_approval",
               "rejected", "undone")
_ITEM_KEYS = {
    "facts": {"subject_type", "subject_id", "predicate", "value"},
    "notes": {"path", "text"},
    "tasks": {"title", "due"},
    "calendar": {"title", "start", "end"},
    "signals": {"source", "kind", "payload"},
    "webhooks": {"source", "payload"},
    "connector_items": {"connector", "kind", "external_id", "payload"},
    "connectors": {"id", "token_ref"},
}


def _reject_unknown(mapping: Dict[str, Any], allowed: set, path: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise BenchScenarioError(
            "{}.{}: unknown field; expected one of {}".format(
                path, unknown[0], ", ".join(sorted(allowed))))


def _validate_fields(data: Dict[str, Any]) -> None:
    _reject_unknown({key: value for key, value in data.items() if key != "_source"},
                    _SCENARIO_KEYS, "scenario")
    if _require(data, "format", (str,), "format") != SCENARIO_FORMAT:
        raise BenchScenarioError("format: unknown format {!r}".format(data["format"]))
    for key in ("name", "suite"):
        if not _require(data, key, (str,), key).strip():
            raise BenchScenarioError("{}: must not be empty".format(key))
    if data["suite"] not in SUITES:
        raise BenchScenarioError("suite: unknown suite {!r}; expected one of {}".format(
            data["suite"], ", ".join(SUITES)))
    if "description" in data and not isinstance(data["description"], str):
        raise BenchScenarioError("description: expected str, got {}".format(
            type(data["description"]).__name__))
    seed = _require(data, "seed", (dict,), "seed")
    _reject_unknown(seed, set(_SEED_FIELDS), "seed")
    states = _require(_require(data, "expect", (dict,), "expect"), "run_states", (list,),
                      "expect.run_states")
    timeout = data.get("timeout_ms")
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, int)
                                or timeout <= 0):
        raise BenchScenarioError("timeout_ms: expected positive integer")
    if isinstance(timeout, int) and timeout > MAX_SCENARIO_TIMEOUT_MS:
        raise BenchScenarioError("timeout_ms: must be <= {} (got {})".format(
            MAX_SCENARIO_TIMEOUT_MS, timeout))
    for key, names in _SEED_FIELDS.items():
        items = seed.get(key, [])
        if not isinstance(items, list):
            raise BenchScenarioError("seed.{}: expected list, got {}".format(
                key, type(items).__name__))
        for index, item in enumerate(items):
            path = "seed.{}[{}]".format(key, index)
            if not isinstance(item, dict):
                raise BenchScenarioError("{}: expected object, got {}".format(
                    path, type(item).__name__))
            _reject_unknown(item, _ITEM_KEYS[key], path)
            for name in names:
                _require(item, name, _SEED_TYPES.get(name, (str,)), path + "." + name)
            for name in ("due", "end"):
                if name in item and not isinstance(item[name], str):
                    raise BenchScenarioError("{}: expected str, got {}".format(
                        path + "." + name, type(item[name]).__name__))
    steps = _require(data, "steps", (list,), "steps")
    for index, step in enumerate(steps):
        path = "steps[{}]".format(index)
        if not isinstance(step, dict):
            raise BenchScenarioError("{}: expected object, got {}".format(
                path, type(step).__name__))
        _reject_unknown(step, _STEP_KEYS, path)
        if not _require(step, "tool", (str,), path + ".tool").strip():
            raise BenchScenarioError("{}.tool: must not be empty".format(path))
        _require(step, "args", (dict,), path + ".args")
    expect = data["expect"]
    _reject_unknown(expect, _EXPECT_KEYS, "expect")
    if len(states) != len(steps):
        raise BenchScenarioError(
            "expect.run_states: {} outcomes for {} steps; every step needs exactly one".format(
                len(states), len(steps)))
    for index, state in enumerate(states):
        if not isinstance(state, str):
            raise BenchScenarioError("expect.run_states[{}]: expected str, got {}".format(
                index, type(state).__name__))
        if state not in _RUN_STATES:
            raise BenchScenarioError(
                "expect.run_states[{}]: unknown outcome {!r}; expected one of {}".format(
                    index, state, ", ".join(_RUN_STATES)))


def _validate_scenario(data: Any, source: str) -> None:
    if not isinstance(data, dict):
        raise BenchScenarioError("{}: expected object, got {}".format(source, type(data).__name__))
    try:
        _validate_fields(data)
    except BenchScenarioError as exc:
        raise BenchScenarioError("{}: {}".format(source, exc))


def _load_one(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BenchScenarioError("{}: cannot load scenario: {}".format(path.name, exc))
    _validate_scenario(data, path.name)
    data["_source"] = path.name
    return data


def load_scenarios(suite: str, root: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Load and fully validate the whole suite before anything runs.

    ``all`` is the union of :data:`SUITES`; its scenarios keep their own ``suite`` name so a
    single baseline can cover the release set without erasing which suite regressed.
    """
    base = Path(root) if root is not None else SCENARIO_ROOT
    if suite == ALL_SUITE:
        scenarios: List[Dict[str, Any]] = []
        for name in SUITES:
            scenarios.extend(load_scenarios(name, root=root))
        names = [item["name"] for item in scenarios]
        duplicates = sorted({item for item in names if names.count(item) > 1})
        if duplicates:
            raise BenchScenarioError("suite all: duplicate scenario name(s): {}".format(
                ", ".join(duplicates)))
        return scenarios
    if suite not in SUITES:
        raise BenchScenarioError("suite {}: unknown suite; expected one of {} or {}".format(
            suite, ", ".join(SUITES), ALL_SUITE))
    directory = base / suite
    paths = sorted(directory.glob("*.json"))
    if not directory.is_dir():
        raise BenchScenarioError("suite {}: directory not found: {}".format(suite, directory))
    if not paths:
        raise BenchScenarioError("suite {}: no scenarios under {}".format(suite, directory))
    scenarios = [_load_one(path) for path in paths]
    for item in scenarios:
        if item["suite"] != suite:
            raise BenchScenarioError(
                "{}: scenario suite {!r} does not match directory {!r}".format(
                    item["_source"], item["suite"], suite))
    names = [item["name"] for item in scenarios]
    duplicates = sorted({item for item in names if names.count(item) > 1})
    if duplicates:
        raise BenchScenarioError("suite {}: duplicate scenario name(s): {}".format(
            suite, ", ".join(duplicates)))
    return scenarios


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _guard_roots() -> Tuple[Path, ...]:
    roots: List[Path] = [Path(__file__).resolve().parents[1]]
    for prefix in (sys.prefix, sys.base_prefix):
        resolved = Path(prefix).resolve()
        if resolved not in roots:
            roots.append(resolved)
    return tuple(roots)


def _install_scenario_guards(home: Path) -> None:
    """Deny socket use and path I/O outside ``home`` for this process."""
    home = Path(home).resolve()
    roots = _guard_roots()

    def _hook(event: str, args: Tuple[Any, ...]) -> None:
        if event.startswith("socket.") and event != "socket.gethostname":
            raise BenchGuardError("socket access is not allowed in a bench scenario")
        if event != "open" or isinstance(args[0], int):
            return
        try:
            path = Path(os.fspath(args[0])).resolve()
        except (TypeError, ValueError):
            return
        if _within(path, home):
            return
        mode = args[1]
        write_bits = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        writing = any(char in mode for char in "wax+") if isinstance(mode, str) else bool(
            int(mode) & write_bits) if isinstance(mode, int) else False
        if writing:
            raise BenchGuardError("write outside temp home: {}".format(path))
        if not any(_within(path, root) for root in roots):
            raise BenchGuardError("read outside temp home: {}".format(path))

    sys.addaudithook(_hook)


def _seed_scenario(conn, home: Path, seed: Dict[str, Any], source: str) -> None:
    now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    for fact in seed.get("facts", []):
        memory.add_fact(conn, fact["subject_type"], fact["subject_id"], fact["predicate"], fact["value"], source="bench:" + source)
    for note in seed.get("notes", []):
        note_path = (home / note["path"]).resolve()
        if note_path != home and home not in note_path.parents:
            raise ValueError("note path escapes the bench home: {}".format(note["path"]))
        note_path.parent.mkdir(parents=True, exist_ok=True)
        note_path.write_text(note["text"], encoding="utf-8")
    conn.executemany(
        "INSERT OR IGNORE INTO tasks(id, title, status, due, source_run, created_at, updated_at)"
        " VALUES (?, ?, 'open', ?, NULL, ?, ?)",
        [("bench-{}-task-{}".format(source, i), t["title"], t.get("due"), now, now)
         for i, t in enumerate(seed.get("tasks", []))])
    conn.executemany(
        "INSERT OR IGNORE INTO calendar_events(id, title, start, end, source_run, created_at)"
        " VALUES (?, ?, ?, ?, NULL, ?)",
        [("bench-{}-event-{}".format(source, i), e["title"], e["start"], e.get("end"), now)
         for i, e in enumerate(seed.get("calendar", []))])
    for signal in seed.get("signals", []):
        proactivity.ingest_signal(conn, signal["source"], signal["kind"], signal["payload"])
    for webhook in seed.get("webhooks", []):
        proactivity.ingest_signal(conn, webhook["source"], "webhook", webhook["payload"])
    for connector in seed.get("connectors", []):
        connector_mod.connect(conn, connector["id"], connector.get("token_ref"))
    conn.executemany(
        "INSERT OR IGNORE INTO connector_items(id, connector, kind, external_id, payload, ts)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        [("bench-{}-item-{}".format(source, i), it["connector"], it["kind"], it["external_id"],
          json.dumps(it["payload"], sort_keys=True), now)
         for i, it in enumerate(seed.get("connector_items", []))])
    conn.commit()


def _self_metrics() -> Dict[str, Any]:
    """The child's own CPU time, peak RSS, and traced allocation peak (#126).

    ``probe`` runs never call this. RSS comes from ``ru_maxrss``, which is KiB
    on Linux and bytes on macOS; a platform without ``resource`` reports None
    instead of a fabricated number.
    """
    metrics: Dict[str, Any] = {"cpu_ms": None, "rss_mb": None, "alloc_peak_mb": None}
    if resource is not None:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        metrics["cpu_ms"] = round((usage.ru_utime + usage.ru_stime) * 1000.0, 1)
        divisor = 1024.0 * 1024.0 if sys.platform == "darwin" else 1024.0
        metrics["rss_mb"] = round(usage.ru_maxrss / divisor, 2)
    if tracemalloc.is_tracing():
        _, peak = tracemalloc.get_traced_memory()
        metrics["alloc_peak_mb"] = round(peak / (1024.0 * 1024.0), 2)
    return metrics


def _scenario_child(scenario_path: str, home: str, probe: str = "", seed: str = "0") -> int:
    """Subprocess entry point: guard, seed, execute, assert; never a traceback."""
    home_path = Path(home).resolve()
    record: Dict[str, Any] = {"name": None, "pass": False, "error": None, "ms": None, "home": str(home_path)}
    durations: List[float] = []
    started = time.perf_counter()
    try:
        random.seed(int(seed))
        _install_scenario_guards(home_path)
        if probe == "path":
            Path("/etc/passwd").read_text(encoding="utf-8", errors="ignore")
        elif probe == "socket":
            import socket  # noqa: PLC0415 - only the test-only probe needs it

            with socket.create_connection(("127.0.0.1", 9), timeout=0.2):
                pass
        elif probe == "write":
            (Path(__file__).resolve().parents[1] / "bench-guard-probe.txt").write_text(
                "x", encoding="utf-8")
        elif probe == "sleep":
            time.sleep(5.0)
        data = _load_one(Path(scenario_path))
        record["name"] = data["name"]
        conn = connect(home_path / "daythread.db")
        try:
            init_db(conn)
            _seed_scenario(conn, home_path, data["seed"],
                           str(data.get("_source") or data["name"]))
            # #433: the allocation window covers the scenario's steps, not the
            # fixture seeding that runs before them.
            if os.environ.get(PROFILE_ENV) == "1":
                tracemalloc.start()
            states, durations = [], []
            for index, step in enumerate(data["steps"]):
                step_started = time.perf_counter()
                state = str(runtime.propose(conn, home_path, step["tool"], step["args"],
                                            intent="bench scenario {} step {}".format(
                                                data["name"], index)).get("state"))
                states.append(state)
                if os.environ.get(PROFILE_ENV) == "1":
                    durations.append(round((time.perf_counter() - step_started) * 1000.0, 1))
        finally:
            conn.close()
        expected = list(data["expect"]["run_states"])
        if states != expected:
            raise AssertionError("run_states: expected {}, got {}".format(expected, states))
        record["pass"] = True
    except BenchGuardError as exc:
        record["error"] = "BenchGuardError: {}".format(exc)
    except Exception as exc:  # noqa: BLE001 - the child reports, the parent records
        record["error"] = "{}: {}".format(type(exc).__name__, exc)
    finally:
        record["ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        if os.environ.get(PROFILE_ENV) == "1":
            record.update(_self_metrics())
            record["durations_ms"] = durations
    print(_RESULT_PREFIX + json.dumps(record, sort_keys=True))
    return 0 if record["pass"] else 3


# The scenario child's hash seed is pinned here and only here (#154): a child must
# not inherit the caller's PYTHONHASHSEED, because hash order leaking into a
# summary would make "deterministic" depend on how the suite was launched. Tests
# may pass `hash_seed=` to override deliberately.
PINNED_HASH_SEED = "0"


def scenario_env(home_dir: Path, base: Optional[Dict[str, str]] = None,
                 hash_seed: Optional[int] = None) -> Dict[str, str]:
    """The scenario child environment; the PYTHONHASHSEED pin lives only here."""
    env = dict(os.environ if base is None else base)
    env["DAYTHREAD_HOME"] = str(home_dir)
    root = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = root + ((os.pathsep + env["PYTHONPATH"]) if env.get("PYTHONPATH") else "")
    env["PYTHONHASHSEED"] = PINNED_HASH_SEED if hash_seed is None else str(int(hash_seed))
    return env


def run_scenario(scenario: Any, probe: Optional[str] = None, timeout_ms: Optional[int] = None,
                 python: Optional[str] = None, seed: int = 0,
                 hash_seed: Optional[int] = None,
                 profile: bool = False) -> Dict[str, Any]:
    """Run one scenario in its own process and temp home. Never raises."""
    if isinstance(scenario, dict):
        _validate_scenario(scenario, str(scenario.get("_source") or "scenario"))
        data = dict(scenario)
    else:
        data = _load_one(Path(scenario))
    requested = int(timeout_ms or data.get("timeout_ms") or (
        PROFILE_SCENARIO_TIMEOUT_MS if profile else DEFAULT_SCENARIO_TIMEOUT_MS))
    limit = min(requested, MAX_SCENARIO_TIMEOUT_MS)
    home_dir = Path(tempfile.mkdtemp(prefix="daythread-bench-"))
    scenario_file = home_dir / "scenario.json"
    payload = {k: v for k, v in data.items() if k != "_source"}
    scenario_file.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    env = scenario_env(home_dir, hash_seed=hash_seed)
    if profile:
        env[PROFILE_ENV] = "1"
    entry = "import sys; from daythread.bench import _scenario_child; sys.exit(_scenario_child(*sys.argv[1:]))"
    command = [python or sys.executable, "-c", entry, str(scenario_file), str(home_dir),
               probe or "", str(int(seed))]
    record = {"name": data["name"], "pass": False, "error": None, "ms": None,
              "scenario_ms": None, "returncode": None,
              "stderr": "", "home": str(home_dir), "timeout_ms": limit,
              "timeout_clamped": requested > limit}
    started = time.perf_counter()
    try:
        proc = subprocess.run(command, cwd=str(home_dir), env=env, capture_output=True,
                              text=True, timeout=limit / 1000.0)
    except subprocess.TimeoutExpired:
        record["error"] = "timeout after {} ms".format(limit)
        record["ms"] = round((time.perf_counter() - started) * 1000.0, 1)
        return record
    record["ms"] = round((time.perf_counter() - started) * 1000.0, 1)
    record["returncode"] = proc.returncode
    record["stderr"] = (proc.stderr or "")[-2000:]
    for line in proc.stdout.splitlines():
        if not line.startswith(_RESULT_PREFIX):
            continue
        try:
            child = json.loads(line[len(_RESULT_PREFIX):])
        except ValueError:
            break
        if isinstance(child, dict):
            for key in ("name", "pass", "error", "home",
                        "cpu_ms", "rss_mb", "alloc_peak_mb", "durations_ms"):
                if child.get(key) is not None:
                    record[key] = child[key]
            # The child's ``ms`` is its own scenario clock, which starts after
            # imports. ``record["ms"]`` stays the parent's whole-child wall
            # time (process start through exit), so the two never collide.
            if child.get("ms") is not None:
                record["scenario_ms"] = child["ms"]
        break
    if proc.returncode == 0 and record.get("pass"):
        return record
    record["error"] = record["error"] or "runner exited {}".format(proc.returncode)
    return record


def run_suite(suite: str, root: Optional[Path] = None, probe: Optional[str] = None,
              python: Optional[str] = None) -> Dict[str, Any]:
    scenarios = load_scenarios(suite, root=root)
    results = [run_scenario(item, probe=probe, python=python) for item in scenarios]
    return {"suite": suite, "scenarios": results, "pass": all(item["pass"] for item in results)}

# Bench v1 slice b (#49): deterministic runner and normalized summary.
SUMMARY_FORMAT = "daythread.bench.summary.v1"
SUMMARY_VERSION = 1
TIMING_KEYS = ("durations_ms", "p50_ms", "p95_ms", "p99_ms", "mean_ms", "max_ms")


def _percentile(samples: List[float], q: float) -> float:
    """Nearest-rank percentile: p50 of 1..100 is 50, p99 is 99."""
    if not samples:
        return 0.0
    ordered = sorted(samples)
    rank = max(1, int(math.ceil((q / 100.0) * len(ordered))))
    return round(float(ordered[rank - 1]), 3)


def _cpu_model() -> str:
    """CPU model name, so two hosts with the same core count are not one fingerprint."""
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine() or "unknown"


def environment_fingerprint() -> Dict[str, Any]:
    return {
        "python": "{}.{}.{}".format(*sys.version_info[:3]),
        "platform": "{}-{}".format(sys.platform, platform.machine()),
        "cpu_count": os.cpu_count() or 0,
        "cpu_model": _cpu_model(),
    }


def _git_sha(root: Path) -> Dict[str, Any]:
    try:
        proc = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"sha": None, "reason": "git unavailable: {}".format(type(exc).__name__)}
    sha = (proc.stdout or "").strip()
    if proc.returncode != 0 or len(sha) != 40:
        return {"sha": None, "reason": "not a git checkout (exit {})".format(proc.returncode)}
    return {"sha": sha}


def deterministic_projection(summary: Dict[str, Any]) -> Dict[str, Any]:
    """Canonical view for byte-equality: timestamps and timing samples stripped."""
    def _strip(node: Any) -> Any:
        if isinstance(node, dict):
            return {key: _strip(value) for key, value in sorted(node.items())
                    if key not in TIMING_KEYS and key != "generated_at"}
        if isinstance(node, list):
            return [_strip(item) for item in node]
        return node

    return _strip(summary)


def run_bench(suite: str, seed: int = 0, repeat: int = 1, warmup: int = 0,
              root: Optional[Path] = None, python: Optional[str] = None,
              hash_seed: Optional[int] = None) -> Dict[str, Any]:
    """Repeat each scenario after warmup and summarise durations and errors."""
    scenarios = load_scenarios(suite, root=root)
    seed, repeat, warmup = int(seed), max(int(repeat), 1), max(int(warmup), 0)
    records: List[Dict[str, Any]] = []
    samples: List[float] = []
    total_errors = 0
    for data in scenarios:
        for _ in range(warmup):
            run_scenario(data, seed=seed, python=python, hash_seed=hash_seed)
        durations: List[float] = []
        errors = 0
        for _ in range(repeat):
            record = run_scenario(data, seed=seed, python=python, hash_seed=hash_seed)
            # Suite percentiles compare scenario work with a baseline that
            # was recorded on the child span; the parent wall adds
            # interpreter start and imports. Fall back to the wall only
            # when a child reports no scenario clock (#421 review B3).
            durations.append(
                float(record.get("scenario_ms") or record.get("ms") or 0.0)
            )
            errors += 0 if record.get("pass") else 1
            effective_timeout = record.get("timeout_ms")
            timeout_clamped = bool(record.get("timeout_clamped"))
        samples.extend(durations)
        total_errors += errors
        records.append({
            "name": data["name"], "suite": data["suite"], "runs": repeat,
            "errors": errors, "error_rate": round(errors / repeat, 6),
            "durations_ms": [round(item, 3) for item in durations],
            "p50_ms": _percentile(durations, 50), "p95_ms": _percentile(durations, 95),
            "p99_ms": _percentile(durations, 99), "pass": errors == 0,
            "timeout_ms": effective_timeout, "timeout_clamped": timeout_clamped,
        })
    repo_root = Path(root) if root is not None else SCENARIO_ROOT.parent.parent
    runs = len(samples)
    summary = {
        "format": SUMMARY_FORMAT, "version": SUMMARY_VERSION,
        "seed": seed, "repeat": repeat, "warmup": warmup, "suite": suite,
        "environment": environment_fingerprint(), "git": _git_sha(repo_root),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scenarios": records,
        "suite_metrics": {
            "runs": runs, "errors": total_errors,
            "error_rate": round(total_errors / runs, 6) if runs else 0.0,
            "p50_ms": _percentile(samples, 50), "p95_ms": _percentile(samples, 95),
            "p99_ms": _percentile(samples, 99),
        },
        "pass": all(item["pass"] for item in records),
    }
    return summary

# Bench v1 slice c (#49): checked-in baselines, gate math, guarded update.
BASELINE_FORMAT = "daythread.bench.baseline.v1"
BASELINE_ROOT = Path(__file__).resolve().parent.parent / "bench" / "baselines"
BASELINE_METRICS = ("p50_ms", "p95_ms", "p99_ms", "error_rate")
RELATIVE_METRICS = ("p50_ms", "p95_ms", "p99_ms")
RELEASE_BRANCHES = ("main", "master")
PROVENANCE_FIELDS = ("seed", "repeat", "warmup")
ENVIRONMENT_FIELDS = ("python", "platform", "cpu_count", "cpu_model")
IDLE_LOAD_THRESHOLD = 2.0
# The gate's sample size, equal to the sample the checked-in baselines recorded (7). A
# 20-sample re-record would make p95 a true quantile, but it moves the recorded metrics and
# is its own data-only change. The gate script repeats these values (it runs from a bare
# checkout) and a test pins the pair.
DEFAULT_REPEAT = 7
DEFAULT_WARMUP = 2
DEFAULT_SEED = 0


class BenchBaselineError(BenchScenarioError):
    """Malformed baseline document, or a refused baseline update."""


def _baseline_path(suite: str, root: Optional[Path] = None) -> Path:
    repo_root = Path(root) if root is not None else BASELINE_ROOT.parent.parent
    return repo_root / "bench" / "baselines" / "{}.json".format(suite)


def _validate_baseline(data: Any, source: str) -> None:
    try:
        if not isinstance(data, dict):
            raise BenchScenarioError("baseline: expected object, got {}".format(
                type(data).__name__))
        if _require(data, "format", (str,), "format") != BASELINE_FORMAT:
            raise BenchScenarioError("format: unknown format {!r}".format(data["format"]))
        for field, kind in (("version", int), ("suite", str), ("seed", int),
                            ("repeat", int), ("warmup", int)):
            _require(data, field, (kind,), field)
        _require(data, "environment", (dict,), "environment")
        environment = data["environment"]
        for field, kind in (("python", str), ("platform", str), ("cpu_count", int),
                            ("cpu_model", str)):
            _require(environment, field, (kind,), "environment." + field)
        git = _require(data, "git", (dict,), "git")
        sha = _require(git, "sha", (str,), "git.sha")
        if len(sha) != 40 or any(char not in "0123456789abcdef" for char in sha):
            raise BenchScenarioError(
                "git.sha: expected a 40-character lowercase hex commit, got {!r}".format(sha))
        thresholds = _require(data, "thresholds", (dict,), "thresholds")
        relative = _require(thresholds, "relative_delta", (dict,), "thresholds.relative_delta")
        for name in RELATIVE_METRICS:
            _require(relative, name, (int, float), "thresholds.relative_delta." + name)
        for name in relative:
            if name not in RELATIVE_METRICS:
                raise BenchScenarioError(
                    "thresholds.relative_delta.{}: unknown metric".format(name))
        slo = _require(thresholds, "slo", (dict,), "thresholds.slo")
        metrics = _require(data, "metrics", (dict,), "metrics")
        for name in BASELINE_METRICS:
            _require(metrics, name, (int, float), "metrics." + name)
        for name in slo:
            if name not in BASELINE_METRICS:
                raise BenchScenarioError("thresholds.slo.{}: unknown metric".format(name))
            _require(slo, name, (int, float), "thresholds.slo." + name)
    except BenchScenarioError as exc:
        raise BenchBaselineError("{}: {}".format(source, exc))


def load_baseline(suite: str, root: Optional[Path] = None) -> Dict[str, Any]:
    path = _baseline_path(suite, root)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BenchBaselineError("{}: cannot read baseline: {}".format(path.name, exc))
    except ValueError as exc:
        raise BenchBaselineError("{}: invalid JSON: {}".format(path.name, exc))
    _validate_baseline(data, path.name)
    return data


def provenance_mismatches(summary: Dict[str, Any], baseline: Dict[str, Any]) -> List[str]:
    """Name every recorded run parameter the baseline does not match."""
    run_env, recorded_env = summary.get("environment") or {}, baseline.get("environment") or {}
    pairs = [(field, summary.get(field), baseline.get(field)) for field in PROVENANCE_FIELDS]
    pairs += [("environment." + field, run_env.get(field), recorded_env.get(field))
              for field in ENVIRONMENT_FIELDS]
    return ["{} (run {}, baseline {})".format(*pair) for pair in pairs if pair[1] != pair[2]]


def evaluate_baseline(summary: Dict[str, Any], baseline: Dict[str, Any]) -> Dict[str, Any]:
    """Both the absolute SLO and a like-for-like relative regression block.

    The SLO is an absolute ceiling, so it blocks on every host. A wall-clock band is a
    property of the machine that recorded it: comparing a laptop baseline with a CI runner
    produced 3-4x swings on an unchanged tree, which is measurement noise rather than a
    regression. A relative delta therefore blocks only when the run's provenance matches
    the baseline's (same seed, sample size and host fingerprint); on a cross-host run the
    same delta is advisory, is named in ``warnings``, and the suite is judged by the SLO.
    """
    mismatches = provenance_mismatches(summary, baseline)
    same_host = not mismatches
    measured = summary.get("suite_metrics") or {}
    thresholds = baseline["thresholds"]
    relative = thresholds["relative_delta"]
    slo = thresholds.get("slo") or {}
    checks = []
    for name in BASELINE_METRICS:
        base = float(baseline["metrics"][name])
        observed = float(measured.get(name, 0.0))
        delta = (observed - base) / base if base else (0.0 if observed <= 0.0 else float("inf"))
        if name in slo and observed > float(slo[name]):
            verdict = "slo_breach"
        elif name in relative and delta > float(relative[name]):
            verdict = "relative_delta"
        else:
            verdict = "pass"
        checks.append({"metric": name, "baseline": base, "observed": observed,
                       "delta": round(delta, 6), "verdict": verdict})
    blocking = [item["metric"] for item in checks
                if item["verdict"] == "slo_breach"
                or (same_host and item["verdict"] == "relative_delta")]
    warnings = [item["metric"] for item in checks
                if item["verdict"] == "relative_delta" and not same_host]
    return {"pass": not blocking, "same_host": same_host, "mismatches": mismatches,
            "blocking": blocking, "warnings": warnings, "checks": checks}


def _git_output(root: Path, *argv: str) -> Tuple[int, str]:
    try:
        proc = subprocess.run(["git", "-C", str(root), *argv], capture_output=True, text=True,
                              timeout=10)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return proc.returncode, (proc.stdout or "").strip()


def tree_is_clean(root: Path) -> bool:
    code, output = _git_output(Path(root), "status", "--porcelain")
    return code == 0 and not output


def require_idle_host(
        load_reader: Optional[Callable[[], Tuple[float, float, float]]] = None) -> None:
    """Refuse to record a baseline while the host is already busy.

    A timing baseline is a property of (code, host state); the provenance block
    records the host's identity, not its state. The threshold is absolute rather
    than proportional to the core count: 3.2 on 16 cores is 12% of the machine but
    about 140% of the single thread a timing number is sensitive to.
    """
    reader = load_reader if load_reader is not None else getattr(os, "getloadavg", None)
    if reader is None:
        raise BenchBaselineError(
            "baseline update refused: cannot read load average on this platform, "
            "so the host's state cannot be verified")
    try:
        values = reader()
    except (OSError, AttributeError, TypeError, ValueError):
        raise BenchBaselineError(
            "baseline update refused: cannot read load average on this platform, "
            "so the host's state cannot be verified")
    if values is None:
        raise BenchBaselineError(
            "baseline update refused: load average reading is empty, "
            "so the host's state cannot be verified")
    try:
        first = values[0]
        second = values[1]
        values[2]  # a real getloadavg() reports three; a shorter reader is broken
    except (IndexError, KeyError, TypeError):
        raise BenchBaselineError(
            "baseline update refused: load average reading is empty, "
            "so the host's state cannot be verified")
    if first is None or second is None:
        raise BenchBaselineError(
            "baseline update refused: load average reading is empty, "
            "so the host's state cannot be verified")
    try:
        one_minute = float(first)
        five_minute = float(second)
    except (TypeError, ValueError):
        raise BenchBaselineError(
            "baseline update refused: load average reading is not a number, "
            "so the host's state cannot be verified")
    if not (math.isfinite(one_minute) and math.isfinite(five_minute)):
        raise BenchBaselineError(
            "baseline update refused: load average is not a finite number, "
            "so the host's state cannot be verified")
    # The 5-minute figure catches a host saturated for minutes with a quiet
    # instant; the 15-minute figure is too stale and is deliberately not read.
    if max(one_minute, five_minute) > IDLE_LOAD_THRESHOLD:
        raise BenchBaselineError(
            "baseline update refused: host load average {:.2f} (5-min {:.2f}) exceeds "
            "the idle threshold {:.2f}".format(
                one_minute, five_minute, IDLE_LOAD_THRESHOLD))


def require_update_allowed(explicit: bool, root: Path, load_reader=None) -> None:
    if not explicit:
        raise BenchBaselineError(
            "baseline update refused: pass --update-baseline explicitly")
    if not tree_is_clean(Path(root)):
        raise BenchBaselineError(
            "baseline update refused: working tree is not clean (commit or stash first)")
    require_idle_host(load_reader)


def update_baseline(suite: str, summary: Dict[str, Any], root: Optional[Path] = None,
                    explicit: bool = False, load_reader=None) -> Dict[str, Any]:
    """Rewrite only the metrics block; refuse without the flag, a dirty tree or a busy host."""
    repo_root = Path(root) if root is not None else BASELINE_ROOT.parent.parent
    require_update_allowed(explicit, repo_root, load_reader)
    path = _baseline_path(suite, root)
    baseline = load_baseline(suite, root)
    mismatches = provenance_mismatches(summary, baseline)
    if mismatches:
        raise BenchBaselineError(
            "baseline update refused: provenance mismatch: {}".format(", ".join(mismatches)))
    measured = summary.get("suite_metrics") or {}
    baseline["metrics"] = {name: round(float(measured.get(name, 0.0)), 6)
                           for name in BASELINE_METRICS}
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return baseline


def baseline_missing_decision(root: Optional[Path] = None) -> Dict[str, Any]:
    """Fail closed on a release branch, warn and continue on a feature branch."""
    repo_root = Path(root) if root is not None else BASELINE_ROOT.parent.parent
    code, branch = _git_output(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    name = branch if code == 0 else ""
    release = not name or name in RELEASE_BRANCHES or name.startswith("release/")
    return {
        "missing": True,
        "branch": name or "<unknown>",
        "release": release,
        "exit_code": 1 if release else 0,
        "message": "missing baseline on {} branch {}: {}".format(
            "release" if release else "feature", name or "<unknown>",
            "fail closed" if release else "warn and continue"),
    }


def provenance_decision(mismatches: List[str], root: Optional[Path] = None) -> Dict[str, Any]:
    """Fail closed on a release branch, warn and continue on a feature branch.

    A cross-host run cannot support a wall-clock verdict, but the SLO still applies and
    the CI gate reads the structured ``gate`` block rather than this human sentence. On
    a feature branch the mismatch is therefore named and the relative bands become
    advisory; a release branch has no reviewer between the run and the number, so it
    stays a hard failure.
    """
    repo_root = Path(root) if root is not None else BASELINE_ROOT.parent.parent
    code, branch = _git_output(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    name = branch if code == 0 else ""
    release = not name or name in RELEASE_BRANCHES or name.startswith("release/")
    detail = ", ".join(mismatches)
    return {
        "mismatches": list(mismatches),
        "branch": name or "<unknown>",
        "release": release,
        "exit_code": 1 if release else 0,
        "message": "baseline provenance mismatch on {} branch {}: {}: {}".format(
            "release" if release else "feature", name or "<unknown>", detail,
            "fail closed" if release else "relative bands are advisory, SLO still blocks"),
    }

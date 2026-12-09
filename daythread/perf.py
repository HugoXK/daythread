"""Performance profiles: wall/CPU/RSS/allocations plus hot-query plan gates (#126).

The scenario itself runs through ``bench.run_scenario`` in a child process, so a
profile is measured on a throwaway home and never on the caller's database. The
child reports its own ``ru_maxrss`` and tracemalloc peak; the parent only reads
the finished SQLite file to explain the hot statements.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import tempfile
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


def _redacted_error(record: Dict[str, Any]) -> Optional[str]:
    """The child error with every throwaway-home path replaced by a label.

    The profile JSON is an artifact an operator may paste into an issue, so it
    must not contain a host path. Replacing the varying temp root with a fixed
    label keeps the message stable across runs while preserving the exception
    type and reason for a human.
    """
    raw = record.get("error")
    if not raw:
        return None
    text = str(raw)
    prefixes: List[Tuple[str, str]] = []
    home = str(record.get("home") or "")
    if home:
        prefixes.append((home, "<temp-home>"))
        try:
            prefixes.append((os.path.realpath(home), "<temp-home>"))
        except OSError:  # pragma: no cover - realpath only raises for odd input
            pass
    prefixes.append((tempfile.gettempdir(), "<temp>"))
    for prefix, label in prefixes:
        if not prefix:
            continue
        variants = {prefix, prefix.replace(os.sep, "/"), prefix.replace("/", os.sep)}
        for variant in variants:
            text = re.sub(re.escape(variant), label, text, flags=re.IGNORECASE)
    return text


def _remove_temp_home(home: Path) -> None:
    """Delete the throwaway home once the plans are read; never the caller's."""
    if not str(home) or not home.name.startswith("daythread-bench-"):
        return
    shutil.rmtree(home, ignore_errors=True)


def run_profile(
    scenario: Any, python: Optional[str] = None
) -> Dict[str, Any]:
    """Run one scenario in a fresh home and measure it."""
    record = bench.run_scenario(
        _scenario_argument(scenario), python=python, profile=True
    )
    home = Path(str(record.get("home") or ""))
    profile: Dict[str, Any] = {
        "format": PROFILE_FORMAT,
        "scenario": record.get("name"),
        "pass": False,
        "error": _redacted_error(record),
        # Whole child, from process start through exit: interpreter start,
        # imports, scenario, and teardown all count.
        "wall_ms": record.get("ms"),
        # The child's own clock, which starts after imports. Kept separately so
        # ``wall_ms`` can never silently mean only part of the process.
        "scenario_ms": record.get("scenario_ms"),
        "cpu_ms": record.get("cpu_ms"),
        "rss_mb": record.get("rss_mb"),
        "alloc_peak_mb": record.get("alloc_peak_mb"),
        "durations_ms": record.get("durations_ms") or [],
        "rss_supported": record.get("rss_mb") is not None,
        "query_plans": [],
        "checks": {},
    }
    plans: List[Dict[str, Any]] = []
    try:
        db_path = home / "daythread.db"
        if db_path.is_file():
            conn = connect(db_path)
            try:
                plans = query_plan_report(conn)
            finally:
                conn.close()
    finally:
        _remove_temp_home(home)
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


# Regression half of #126: compare a repeated profile with a checked-in baseline.
PERF_BASELINE_FORMAT = "daythread.perf.baseline.v1"
PERF_METRICS = ("p95_ms", "rss_mb")
PERF_THRESHOLDS = {"p95_ms": 0.10, "rss_mb": 0.15}
PROFILE_METRICS = ("wall_ms", "scenario_ms", "cpu_ms", "rss_mb", "alloc_peak_mb")


def _repo_root(root: Optional[Path] = None) -> Path:
    return Path(root) if root is not None else bench.SCENARIO_ROOT.parent.parent


def _perf_baseline_path(root: Optional[Path] = None) -> Path:
    return _repo_root(root) / "bench" / "baselines" / "perf.json"


def run_profile_repeated(
    scenario: Any, repeat: int = 3, python: Optional[str] = None
) -> Dict[str, Any]:
    """Median of each metric over ``repeat`` runs; p95 over measured steps."""
    count = max(int(repeat), 1)
    runs = [run_profile(scenario, python=python) for _ in range(count)]
    merged = dict(runs[-1])
    for key in PROFILE_METRICS:
        values = [float(v) for v in (run.get(key) for run in runs) if v is not None]
        merged[key] = bench._percentile(values, 50) if values else None
    samples = [v for run in runs for v in (run.get("durations_ms") or [])]
    if not samples:
        samples = [float(run["wall_ms"]) for run in runs if run.get("wall_ms")]
    merged["p95_ms"] = bench._percentile(samples, 95)
    merged["repeat"] = count
    merged["runs"] = [
        {key: run.get(key) for key in PROFILE_METRICS + ("pass",)} for run in runs
    ]
    merged["query_plans"] = next(
        (run["query_plans"] for run in runs
         if not all(item["ok"] for item in run["query_plans"])),
        runs[-1]["query_plans"],
    )
    merged["checks"] = {
        "scenario": all(run["checks"]["scenario"] for run in runs),
        "query_plan": all(run["checks"]["query_plan"] for run in runs),
        "rss": True if all(run["rss_supported"] for run in runs) else None,
    }
    merged["pass"] = merged["checks"]["scenario"] and merged["checks"]["query_plan"]
    merged["environment"] = bench.environment_fingerprint()
    merged["git"] = bench._git_sha(_repo_root())
    merged["seed"] = 0
    merged["warmup"] = 0
    return merged


def _validate_perf_baseline(data: Any, source: str) -> None:
    """Fail closed on a malformed baseline, naming the file and the entry."""

    def fail(message: str) -> None:
        raise bench.BenchBaselineError("{}: {}".format(source, message))

    if not isinstance(data, dict):
        fail("expected object, got {}".format(type(data).__name__))
    if data.get("format") != PERF_BASELINE_FORMAT:
        fail("format: unknown format {!r}".format(data.get("format")))
    for field, kind in (
        ("version", int), ("seed", int), ("repeat", int), ("warmup", int),
        ("environment", dict), ("git", dict), ("thresholds", dict),
        ("scenarios", dict),
    ):
        if not isinstance(data.get(field), kind):
            fail("{}: expected {}".format(field, kind.__name__))
    environment = data["environment"]
    for env_field, env_kind in (
        ("python", str), ("platform", str), ("cpu_count", int),
        ("cpu_model", str),
    ):
        if not isinstance(environment.get(env_field), env_kind):
            fail("environment.{}: expected {}".format(env_field, env_kind.__name__))
    sha = (data["git"] or {}).get("sha")
    if (not isinstance(sha, str) or len(sha) != 40
            or any(char not in "0123456789abcdef" for char in sha)):
        fail("git.sha: expected a 40-character lowercase hex commit")
    for name in PERF_METRICS:
        value = data["thresholds"].get(name)
        if not isinstance(value, (int, float)) or value < 0:
            fail("thresholds.{}: expected a non-negative number".format(name))
    for name, entry in data["scenarios"].items():
        if not isinstance(name, str) or not name:
            fail("scenarios: expected a non-empty scenario name")
        if not isinstance(entry, dict):
            fail("scenarios.{}: expected object".format(name))
        for metric in PERF_METRICS:
            if not isinstance(entry.get(metric), (int, float)):
                fail("scenarios.{}: {}: expected a number".format(name, metric))


def load_perf_baseline(root: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    path = _perf_baseline_path(root)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise bench.BenchBaselineError(
            "{}: cannot read baseline: {}".format(path.name, exc)
        )
    except ValueError as exc:
        raise bench.BenchBaselineError(
            "{}: invalid JSON: {}".format(path.name, exc)
        )
    _validate_perf_baseline(data, path.name)
    return data


def evaluate_profile(
    profile: Dict[str, Any], baseline: Dict[str, Any]
) -> Dict[str, Any]:
    """Verdict for one repeated profile against its baseline entry.

    The p95 band is a host property, so it blocks only when the profile and the
    baseline share a provenance fingerprint; on another host it is named as a
    warning and RSS plus the query-plan check still decide. An unmeasurable RSS
    is ``unsupported`` and never a pass.
    """
    entry = (baseline.get("scenarios") or {}).get(profile.get("scenario"))
    mismatches = bench.provenance_mismatches(profile, baseline)
    same_host = not mismatches
    if entry is None:
        return {
            "missing_entry": True, "scenario": profile.get("scenario"),
            "same_host": same_host, "mismatches": mismatches, "pass": False,
            "blocking": ["missing_entry"], "warnings": [], "checks": [],
        }
    thresholds = baseline.get("thresholds") or PERF_THRESHOLDS
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    warnings: List[str] = []
    for metric in PERF_METRICS:
        base = float(entry[metric])
        observed = profile.get(metric)
        if observed is None:
            checks.append({
                "metric": metric, "baseline": base, "observed": None,
                "delta": None, "verdict": "unsupported",
            })
            blocking.append(metric)
            continue
        observed = float(observed)
        delta = (observed - base) / base if base else 0.0
        verdict = "relative_delta" if delta > float(thresholds[metric]) else "pass"
        checks.append({
            "metric": metric, "baseline": base, "observed": observed,
            "delta": round(delta, 6), "verdict": verdict,
        })
        if verdict == "relative_delta":
            if metric == "p95_ms" and not same_host:
                warnings.append(metric)
            else:
                blocking.append(metric)
    if not (profile.get("checks") or {}).get("query_plan"):
        checks.append({
            "metric": "query_plan", "baseline": True, "observed": False,
            "delta": None, "verdict": "missing_index",
        })
        blocking.append("query_plan")
    return {
        "missing_entry": False,
        "scenario": profile.get("scenario"),
        "same_host": same_host,
        "mismatches": mismatches,
        "pass": not blocking,
        "blocking": blocking,
        "warnings": warnings,
        "checks": checks,
    }

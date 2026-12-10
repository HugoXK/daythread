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
        # ``None`` means the child never collected step samples (profile off or
        # an older child); ``[]`` means it collected them and the scenario has
        # no steps. The two are different failures and must not collapse (#126).
        "durations_ms": record.get("durations_ms"),
        # Whether the child reported samples at all; ``durations_ms is None``
        # plus this True means the scenario itself has no steps (#126).
        "steps_measured": record.get("durations_ms") is not None,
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
    # No measured step is not a fast step: a wall-clock reading is a different
    # quantity from a step-level baseline, and 0.0 would read as a pass.
    merged["p95_ms"] = bench._percentile(samples, 95) if samples else None
    # True when every run reported its samples at all (so ``None`` above means
    # "the scenario has no steps", not "nobody measured").
    merged["steps_measured"] = all(
        run.get("durations_ms") is not None for run in runs
    )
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
        # Zero is not "no tolerance": a recorded band of 0 would turn a real
        # measurement into a guaranteed failure, and it is always a recording
        # error (#126).
        if not isinstance(value, (int, float)) or value <= 0:
            fail("thresholds.{}: expected a positive number".format(name))
    ceiling = data["thresholds"].get("rss_absolute_mb")
    if ceiling is not None and (
            not isinstance(ceiling, (int, float)) or ceiling <= 0):
        fail("thresholds.rss_absolute_mb: expected a positive number")
    for name, entry in data["scenarios"].items():
        if not isinstance(name, str) or not name:
            fail("scenarios: expected a non-empty scenario name")
        if not isinstance(entry, dict):
            fail("scenarios.{}: expected object".format(name))
        for metric in PERF_METRICS:
            value = entry.get(metric)
            if not isinstance(value, (int, float)):
                fail("scenarios.{}: {}: expected a number".format(name, metric))
            if value <= 0:
                fail("scenarios.{}: {}: expected a positive number".format(name, metric))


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


def host_mismatches(
    profile: Dict[str, Any], baseline: Dict[str, Any]
) -> List[str]:
    """Environment fields only: a run parameter is not a different machine."""
    run_env = profile.get("environment") or {}
    baseline_env = baseline.get("environment") or {}
    return [
        "environment.{} (run {}, baseline {})".format(
            field, run_env.get(field), baseline_env.get(field))
        for field in bench.ENVIRONMENT_FIELDS
        if run_env.get(field) != baseline_env.get(field)
    ]


def run_parameter_mismatches(
    profile: Dict[str, Any], baseline: Dict[str, Any]
) -> List[str]:
    """Recorded run parameters, reported but never a reason to stop blocking."""
    return [
        "{} (run {}, baseline {})".format(
            field, profile.get(field), baseline.get(field))
        for field in bench.PROVENANCE_FIELDS
        if profile.get(field) != baseline.get(field)
    ]


def evaluate_profile(
    profile: Dict[str, Any], baseline: Dict[str, Any]
) -> Dict[str, Any]:
    """Verdict for one repeated profile against its baseline entry.

    The p95 band is a host property: when the run's environment matches the
    baseline's it blocks against the recorded number; on another host it blocks
    against a runner ceiling of ``baseline x (1 + band)`` instead of lapsing to a
    warning, because the CI gate runs on a different machine than the recorder and
    a demoted breach there would let a real regression through. A different
    ``repeat``, ``seed`` or ``warmup`` is a parameter, not a host, so it never
    demotes a real p95 regression to a warning — comparing another sample size
    does not make the slowdown go away.

    RSS is host-dependent too, for a different reason (interpreter build and
    allocator). Off-host it is judged against an absolute ceiling
    (``thresholds.rss_absolute_mb``) instead of the recorder's number, and a
    baseline without a ceiling is ``unsupported_off_host`` and blocks: the
    recorder's laptop reading must never be a pass condition on another machine.

    An unmeasurable metric is ``unsupported`` and never a pass.
    """
    entry = (baseline.get("scenarios") or {}).get(profile.get("scenario"))
    mismatches = bench.provenance_mismatches(profile, baseline)
    host_differences = host_mismatches(profile, baseline)
    parameters = run_parameter_mismatches(profile, baseline)
    same_host = not host_differences
    thresholds = baseline.get("thresholds") or PERF_THRESHOLDS
    rss_ceiling = thresholds.get("rss_absolute_mb")
    if entry is None:
        return {
            "missing_entry": True, "scenario": profile.get("scenario"),
            "same_host": same_host, "mismatches": mismatches,
            "host_mismatches": host_differences, "run_parameters": parameters,
            "pass": False, "blocking": ["missing_entry"], "warnings": [],
            "checks": [],
        }
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    warnings: List[str] = []
    for metric in PERF_METRICS:
        base = float(entry[metric])
        observed = profile.get(metric)
        if observed is None:
            record_none: Dict[str, Any] = {
                "metric": metric, "baseline": base, "observed": None,
                "delta": None, "verdict": "unsupported",
            }
            if metric == "p95_ms":
                # Two different failures, one verdict, different names: a child
                # that never collected samples is a wiring bug, a scenario with
                # no steps is a recording choice (#126).
                record_none["reason"] = (
                    "no_steps" if profile.get("steps_measured") else "unmeasured"
                )
            checks.append(record_none)
            blocking.append(metric)
            continue
        observed = float(observed)
        delta = (observed - base) / base if base else 0.0
        over_band = delta > float(thresholds[metric])
        record: Dict[str, Any] = {
            "metric": metric, "baseline": base, "observed": observed,
            "delta": round(delta, 6),
            "verdict": "relative_delta" if over_band else "pass",
        }
        if over_band and metric == "p95_ms" and not same_host:
            # The recorder's absolute number is not comparable here, but the band
            # still is: enforce it as the runner ceiling baseline x (1 + band).
            # Demoting it to a warning made a real p95 regression green on the
            # ubuntu runner, which is exactly where the gate runs (#126 review).
            record["verdict"] = "runner_ceiling"
            record["ceiling"] = round(base * (1.0 + float(thresholds[metric])), 3)
            blocking.append(metric)
        elif over_band and metric == "rss_mb" and not same_host:
            if rss_ceiling is None:
                record["verdict"] = "unsupported_off_host"
                blocking.append(metric)
            elif observed > float(rss_ceiling):
                record["verdict"] = "absolute_ceiling"
                record["ceiling"] = float(rss_ceiling)
                blocking.append(metric)
            else:
                record["verdict"] = "absolute_ceiling"
                record["ceiling"] = float(rss_ceiling)
                warnings.append(metric)
        elif over_band:
            blocking.append(metric)
        checks.append(record)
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
        "host_mismatches": host_differences,
        "run_parameters": parameters,
        "rss_absolute_mb": rss_ceiling,
        "pass": not blocking,
        "blocking": blocking,
        "warnings": warnings,
        "checks": checks,
    }


def describe_breaches(scenario: str, verdict: Dict[str, Any]) -> List[str]:
    """Name every blocking metric with its baseline and observed value.

    The line the gate raises today says only which metrics failed, and the
    workflow captures the run's stdout into an artifact, so a red check used to
    require opening the JSON to learn what moved (#126 AC5). These lines go to
    stderr before the exception, which the step log keeps.
    """
    blocking = list(verdict.get("blocking") or [])
    if not blocking:
        return []
    checks = verdict.get("checks") or []
    lines = ["profile {} baseline breach".format(scenario)]
    named = set()
    for item in checks:
        metric = item.get("metric")
        if metric not in blocking:
            continue
        named.add(metric)
        lines.append(
            "  {}: baseline {} -> observed {}".format(
                metric, item.get("baseline"), item.get("observed")
            )
        )
    for name in blocking:
        if name not in named:
            lines.append("  {}: no comparable baseline value".format(name))
    return lines


def update_refusals(profile: Dict[str, Any]) -> List[str]:
    """Why this profile must not become the recorded baseline, if it must not.

    The recorder writes the gate's own input, so a profile the gate would reject
    cannot reach the file. Two ways that happens today: a metric with no
    measurement (`p95_ms` from a scenario with no sampled steps, `rss_mb` on a
    host where RSS is unsupported) is written as ``null``, and
    `_validate_perf_baseline` then refuses the whole file; and a profile whose
    own ``checks`` say the scenario or the query plan failed would be recorded
    as the reference the next run is measured against.
    """
    refusals = []
    for name, ok in sorted((profile.get("checks") or {}).items()):
        if ok is False:
            refusals.append("check {} failed".format(name))
    for metric in PERF_METRICS:
        value = profile.get(metric)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            refusals.append(
                "{} is {}: a baseline needs a measured number".format(
                    metric, "unsupported on this host" if value is None else repr(value)
                )
            )
        elif value <= 0:
            refusals.append(
                "{} is {}: a baseline needs a positive number".format(metric, value)
            )
    return refusals


def update_perf_baseline(
    profile: Dict[str, Any],
    root: Optional[Path] = None,
    explicit: bool = False,
    load_reader=None,
) -> Dict[str, Any]:
    """Record one scenario's metrics; every other entry is left byte-identical."""
    # Refuse before anything else: an unusable profile is a bug in the caller,
    # not a machine-state problem, and no write may happen on that path.
    refusals = update_refusals(profile)
    if refusals:
        raise bench.BenchBaselineError(
            "baseline update refused: {}".format("; ".join(refusals))
        )
    repo_root = _repo_root(root)
    bench.require_update_allowed(explicit, repo_root, load_reader)
    path = _perf_baseline_path(root)
    existing = load_perf_baseline(root)
    if existing is None:
        existing = {
            "format": PERF_BASELINE_FORMAT,
            "version": 1,
            "seed": int(profile.get("seed") or 0),
            "repeat": int(profile.get("repeat") or 1),
            "warmup": int(profile.get("warmup") or 0),
            "environment": profile["environment"],
            "git": profile.get("git") or {},
            "thresholds": dict(PERF_THRESHOLDS),
            "scenarios": {},
        }
    else:
        mismatches = bench.provenance_mismatches(profile, existing)
        if mismatches:
            raise bench.BenchBaselineError(
                "baseline update refused: provenance mismatch: {}".format(
                    ", ".join(mismatches)
                )
            )
    name = profile.get("scenario")
    if not name:
        raise bench.BenchBaselineError("profile has no scenario name")
    existing["scenarios"][str(name)] = {
        "p95_ms": profile["p95_ms"],
        "rss_mb": profile["rss_mb"],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(existing, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)
    return existing


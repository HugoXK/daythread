"""Multi-dimensional budgets and the auditable cost ledger (#61).

A budget envelope bounds a run and a UTC day across seven dimensions. The
enforcement is *predictive*: before a step runs, its worst case is estimated
(tool table + model rate card) and checked against the usage already in the
ledger, so exhaustion stops the run before the next step rather than after it.

Usage is written by the component that measured it, never by the tool: the
runtime charges tool calls, steps and seconds, the model gateway charges tokens
and cost from the rate card, and egress bytes are measured when a tool reports
them in ``data["bytes_out"]`` (#279). A figure nobody measured -- a tool that
reports no byte count -- is charged from ``TOOL_ESTIMATES`` and the ledger row is
marked ``estimated``, so a report can separate what was measured from what was
guessed. A tool's own ``data["usage"]`` is ignored. The ledger is append-only;
``runs.budget_state`` keeps a per-dimension high-water mark so a truncated
ledger on resume cannot lower what was already spent.

Unknown tools and unknown model rates estimate *high* and are flagged
``requires_confirmation``; the run therefore pauses at the approval gate.
"""

from __future__ import annotations

import math
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from . import obs
from .db import canonical, get_setting, json_load, utc_now
from .errors import BudgetExceededError, ValidationError

COST_TABLE_VERSION = 1

# limit name -> ledger dimension
LIMIT_FOR_DIMENSION = {
    "max_tokens": "tokens",
    "max_cost_usd": "cost_usd",
    "max_tool_calls": "tool_calls",
    "max_egress_bytes": "egress_bytes",
    "max_steps": "steps",
    "max_seconds": "seconds",
    "max_retries": "retries",
}
LIMITS = tuple(LIMIT_FOR_DIMENSION)
COUNT_LIMITS = frozenset(
    {"max_tokens", "max_tool_calls", "max_egress_bytes", "max_steps", "max_retries"}
)
UNITS = {
    "tokens": "token",
    "cost_usd": "usd",
    "tool_calls": "call",
    "egress_bytes": "byte",
    "steps": "step",
    "seconds": "second",
}
# Dimensions that the run loop already enforced before #61; the predictive
# check skips their run scope so their established messages do not change.
LEGACY_RUN_DIMENSIONS = frozenset({"steps", "seconds", "retries"})

RUN_DEFAULTS: Dict[str, Any] = {
    "max_tokens": 100_000,
    "max_cost_usd": 5.0,
    "max_tool_calls": 100,
    "max_egress_bytes": 50_000_000,
    "max_steps": 20,
    "max_seconds": 120,
    "max_retries": 1,
}
DAY_DEFAULTS: Dict[str, Any] = {
    "max_tokens": 1_000_000,
    "max_cost_usd": 25.0,
    "max_tool_calls": 1000,
    "max_egress_bytes": 500_000_000,
    "max_steps": 1000,
    "max_seconds": 86_400,
    "max_retries": 20,
}

# Worst-case per-step estimates, versioned with COST_TABLE_VERSION. ``tokens``
# is zero for local tools: they do not call a model, so no token is reserved
# until the gateway records a real call.
TOOL_ESTIMATES: Dict[str, Dict[str, float]] = {
    "note.write": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "task.create": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "task.done": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "task.update": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "task.list": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "calendar.add": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "calendar.move": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "calendar.cancel": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "calendar.list": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "message.draft": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "message.send": {"tool_calls": 1, "egress_bytes": 0, "seconds": 10, "tokens": 0},
    "memory.remember": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "memory.search": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "memory.import": {"tool_calls": 1, "egress_bytes": 0, "seconds": 15, "tokens": 0},
    "memory.lifecycle": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "memory.conflicts": {"tool_calls": 1, "egress_bytes": 0, "seconds": 5, "tokens": 0},
    "brief.generate": {"tool_calls": 1, "egress_bytes": 0, "seconds": 10, "tokens": 0},
    "connector.sync": {"tool_calls": 1, "egress_bytes": 1_000_000, "seconds": 60, "tokens": 0},
    "connector.call": {"tool_calls": 1, "egress_bytes": 1_000_000, "seconds": 30, "tokens": 0},
    "mcp.call": {"tool_calls": 1, "egress_bytes": 1_000_000, "seconds": 30, "tokens": 0},
    "shell.run": {"tool_calls": 1, "egress_bytes": 0, "seconds": 60, "tokens": 0},
}
UNKNOWN_ESTIMATE: Dict[str, float] = {
    "tool_calls": 1,
    "egress_bytes": 10_000_000,
    "seconds": 120,
    "tokens": 100_000,
}

# Seed rate card: USD per 1k tokens. A provider/model with no row is estimated
# at the unknown rate below and flagged for confirmation.
DEFAULT_RATES = (
    ("local.echo", "echo-1", 0.0, 0.0),
    ("openai.compatible", "gpt-4o-mini", 0.00015, 0.0006),
    ("openai.compatible", "gpt-4o", 0.0025, 0.01),
)
UNKNOWN_RATE = (0.05, 0.15)


def _number(value: Any, field: str, *, integer: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        try:
            value = float(str(value))
        except (TypeError, ValueError):
            raise ValidationError("{}: expected a number, got {!r}".format(field, value))
    if integer:
        if float(value) != int(value):
            raise ValidationError("{}: expected a whole number, got {!r}".format(field, value))
        return int(value)
    if not math.isfinite(float(value)):
        raise ValidationError("{}: expected a finite number".format(field))
    return float(value)


def _setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    return str(get_setting(conn, key, default) or default)


def _day_start(now: Optional[datetime] = None) -> str:
    moment = now or datetime.now(timezone.utc)
    return moment.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()


def _limit_from_settings(
    conn: sqlite3.Connection, scope: str, name: str, default: Any
) -> Any:
    raw = get_setting(conn, "budget.{}.{}".format(scope, name))
    if raw is None and scope == "run":
        # The pre-#61 keys stay the fallback so an existing install keeps its
        # configured run budget.
        raw = get_setting(conn, "budget.{}".format(name))
    if raw in (None, ""):
        return default
    try:
        return int(raw) if name in COUNT_LIMITS else float(raw)
    except (TypeError, ValueError):
        return default


def run_limits(conn: sqlite3.Connection) -> Dict[str, Any]:
    """The run envelope: ``budget.run.*``, then the legacy ``budget.*`` keys."""
    return {
        name: _limit_from_settings(conn, "run", name, RUN_DEFAULTS[name])
        for name in LIMITS
    }


def day_limits(conn: sqlite3.Connection) -> Dict[str, Any]:
    return {
        name: _limit_from_settings(conn, "day", name, DAY_DEFAULTS[name])
        for name in LIMITS
    }


def envelope(conn: sqlite3.Connection, run: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """The limits in force for one run: settings, then the run's own override."""
    limits = run_limits(conn)
    override = run.get("budget") or {}
    for name in LIMITS:
        if name in override:
            limits[name] = override[name]
    return {"run": limits, "day": day_limits(conn)}


def set_limits(
    conn: sqlite3.Connection, scope: str, values: Mapping[str, Any]
) -> Dict[str, Any]:
    """Set or clear (``None``) envelope limits and return the stored values."""
    if scope not in ("run", "day"):
        raise ValidationError("scope must be run or day, got {!r}".format(scope))
    if not isinstance(values, Mapping) or not values:
        raise ValidationError("limits must be a non-empty mapping")
    for name, value in values.items():
        if name not in LIMITS:
            raise ValidationError(
                "unknown budget dimension {!r} (expected one of {})".format(
                    name, ", ".join(LIMITS)
                )
            )
        if value is None:
            conn.execute(
                "DELETE FROM settings WHERE key = ?", ("budget.{}.{}".format(scope, name),)
            )
            continue
        parsed = _number(value, name, integer=name in COUNT_LIMITS)
        if parsed < 0:
            raise ValidationError("{}: a budget cannot be negative".format(name))
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
            ("budget.{}.{}".format(scope, name), str(parsed)),
        )
    conn.commit()
    return run_limits(conn) if scope == "run" else day_limits(conn)


def rate_for(
    conn: sqlite3.Connection, provider: str, model: str
) -> Optional[tuple]:
    row = conn.execute(
        "SELECT input_per_1k, output_per_1k FROM cost_rates WHERE provider = ? AND model = ?",
        (str(provider), str(model)),
    ).fetchone()
    if row is None:
        return None
    return (float(row["input_per_1k"]), float(row["output_per_1k"]))


def cost_for(
    conn: sqlite3.Connection, provider: str, model: str,
    prompt_tokens: int, completion_tokens: int,
) -> Optional[float]:
    rate = rate_for(conn, provider, model)
    if rate is None:
        return None
    return (
        (max(int(prompt_tokens), 0) / 1000.0) * rate[0]
        + (max(int(completion_tokens), 0) / 1000.0) * rate[1]
    )


def estimate_model(
    conn: sqlite3.Connection,
    step: Optional[Mapping[str, Any]] = None,
    provider: Optional[str] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Worst-case token and cost estimate for one model call."""
    provider = provider or _setting(conn, "model.provider", "local.echo")
    model = model or _setting(conn, "model.model", "echo-1")
    try:
        max_out = int(_setting(conn, "model.max_tokens", "1024"))
        max_in = int(_setting(conn, "model.max_input_chars", "32000")) // 4
        timeout = float(_setting(conn, "model.timeout_seconds", "30"))
    except (TypeError, ValueError):
        max_out, max_in, timeout = 1024, 8000, 30.0
    rate = rate_for(conn, provider, model)
    requires_confirmation = rate is None
    if rate is None:
        rate = UNKNOWN_RATE
    cost = (max_in / 1000.0) * rate[0] + (max_out / 1000.0) * rate[1]
    return {
        "tokens": max_in + max_out,
        "cost_usd": cost,
        "seconds": timeout,
        "provider": provider,
        "model": model,
        "known": not requires_confirmation,
        "requires_confirmation": requires_confirmation,
    }


def estimate_step(
    conn: sqlite3.Connection, step: Mapping[str, Any]
) -> Dict[str, Any]:
    """The worst case for one step: tool table plus a model call when priced."""
    name = str(step.get("tool") or "")
    known = name in TOOL_ESTIMATES
    base = dict(TOOL_ESTIMATES.get(name, UNKNOWN_ESTIMATE))
    estimate: Dict[str, Any] = {
        "tool_calls": float(base["tool_calls"]),
        "egress_bytes": float(base["egress_bytes"]),
        "seconds": float(base["seconds"]),
        "tokens": float(base["tokens"]),
        "cost_usd": 0.0,
        "known": known,
        "requires_confirmation": not known,
    }
    if not known:
        priced = estimate_model(conn, step)
        estimate["tokens"] = float(max(estimate["tokens"], priced["tokens"]))
        estimate["cost_usd"] = float(priced["cost_usd"])
        estimate["requires_confirmation"] = True
    return estimate


# -- ledger -----------------------------------------------------------------


def record_usage(
    conn: sqlite3.Connection,
    run_id: Optional[str],
    step_id: Optional[str],
    dimension: str,
    amount: float,
    unit: Optional[str] = None,
    provider: Optional[str] = None,
    model: Optional[str] = None,
    estimated: bool = False,
) -> None:
    """Append one amount to the cost ledger.

    ``estimated`` marks a figure that came from the worst-case table rather
    than from a measurement (#279): the amount still counts against every cap,
    but a report can tell the two apart.
    """
    if dimension not in UNITS:
        raise ValidationError(
            "unknown cost dimension {!r} (expected one of {})".format(
                dimension, ", ".join(UNITS)
            )
        )
    value = _number(amount, dimension)
    if value < 0:
        raise ValidationError("{}: a usage amount cannot be negative".format(dimension))
    conn.execute(
        "INSERT INTO cost_ledger(id, run_id, step_id, dimension, amount, unit,"
        " provider, model, created_at, estimated)"
        " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            obs.new_trace_id(),
            run_id,
            step_id,
            dimension,
            value,
            unit or UNITS[dimension],
            provider,
            model,
            utc_now(),
            1 if estimated else 0,
        ),
    )
    conn.commit()


def record_model_usage(
    conn: sqlite3.Connection,
    run_id: Optional[str],
    step_id: Optional[str],
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
) -> None:
    """Attribute one gateway call to the run that caused it."""
    if not run_id:
        return
    total = max(int(prompt_tokens), 0) + max(int(completion_tokens), 0)
    record_usage(conn, run_id, step_id, "tokens", total, provider=provider, model=model)
    cost = cost_for(conn, provider, model, prompt_tokens, completion_tokens)
    if cost is not None:
        record_usage(conn, run_id, step_id, "cost_usd", cost, provider=provider, model=model)


def _ledger_totals(conn: sqlite3.Connection, run_id: Optional[str] = None) -> Dict[str, float]:
    if run_id is None:
        rows = conn.execute(
            "SELECT dimension, SUM(amount) AS total FROM cost_ledger GROUP BY dimension"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT dimension, SUM(amount) AS total FROM cost_ledger"
            " WHERE run_id = ? GROUP BY dimension",
            (run_id,),
        ).fetchall()
    return {row["dimension"]: float(row["total"] or 0.0) for row in rows}


def _ledger_split(
    conn: sqlite3.Connection,
    run_id: Optional[str] = None,
    since: Optional[str] = None,
) -> Tuple[Dict[str, float], Dict[str, float]]:
    """The ledger's per-dimension totals split into measured and estimated.

    ``used``/``daily_totals`` deliberately sum both kinds, because a cap has to
    stop on what was spent whatever the bookkeeping; this split is only for
    reporting, so an operator can see how much of a total is a guess (#279).

    ``since`` is the same window ``daily_totals`` uses. Passing it for the day
    scope is what keeps ``measured + estimated == used``: without it the day
    split summed every row ever written and could exceed ``day.used`` (#294).
    """
    sql = (
        "SELECT dimension, estimated, SUM(amount) AS total FROM cost_ledger"
    )
    clauses: List[str] = []
    params: List[Any] = []
    if run_id is not None:
        clauses.append("run_id = ?")
        params.append(run_id)
    if since is not None:
        clauses.append("created_at >= ?")
        params.append(since)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " GROUP BY dimension, estimated"
    measured: Dict[str, float] = {}
    estimated: Dict[str, float] = {}
    for row in conn.execute(sql, params).fetchall():
        target = estimated if int(row["estimated"]) else measured
        target[row["dimension"]] = target.get(row["dimension"], 0.0) + float(
            row["total"] or 0.0
        )
    return measured, estimated


def daily_totals(
    conn: sqlite3.Connection, now: Optional[datetime] = None
) -> Dict[str, float]:
    """Today's (UTC) aggregate, exactly the sum of the rows in the window."""
    rows = conn.execute(
        "SELECT dimension, SUM(amount) AS total FROM cost_ledger"
        " WHERE created_at >= ? GROUP BY dimension",
        (_day_start(now),),
    ).fetchall()
    return {row["dimension"]: float(row["total"] or 0.0) for row in rows}


def used(
    conn: sqlite3.Connection, run_id: Optional[str] = None
) -> Dict[str, float]:
    """Usage for a run, reconciled with the checkpoint high-water mark.

    The ledger is the source of truth, but a resume that finds fewer rows than
    the checkpoint recorded must not restore a spent budget, so the stored mark
    wins when it is higher.
    """
    totals = _ledger_totals(conn, run_id)
    if run_id is None:
        return totals
    row = conn.execute(
        "SELECT budget_state FROM runs WHERE id = ?", (run_id,)
    ).fetchone()
    stored = json_load(row["budget_state"] or "{}") if row is not None else {}
    mark = (stored or {}).get("used") or {}
    if not isinstance(mark, dict):
        return totals
    for dimension, amount in mark.items():
        try:
            totals[dimension] = max(totals.get(dimension, 0.0), float(amount))
        except (TypeError, ValueError):
            continue
    return totals


def persist_state(
    conn: sqlite3.Connection, run_id: str, used_state: Optional[Mapping[str, Any]] = None
) -> Dict[str, float]:
    """Store the per-dimension high-water mark in ``runs.budget_state``."""
    current = used(conn, run_id=run_id)
    if used_state:
        for dimension, amount in used_state.items():
            current[dimension] = max(
                current.get(dimension, 0.0), _number(amount, dimension)
            )
    payload = canonical({"version": COST_TABLE_VERSION, "used": current})
    conn.execute(
        "UPDATE runs SET budget_state = ? WHERE id = ?", (payload, run_id)
    )
    conn.commit()
    return current


# -- enforcement ------------------------------------------------------------


def check(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    step: Mapping[str, Any],
    reserved: Optional[Mapping[str, float]] = None,
) -> Dict[str, Any]:
    """Stop before ``step`` when its worst case would exceed an envelope.

    ``reserved`` is the worst case already committed by steps that are in
    flight or whose outcome is captured but not yet replayed.  A parallel run
    bills a step in ``charge_step`` when its ledger rows commit, not when it
    launches, so without this every launch decision inside one wave read the
    pre-wave total and the whole wave could pass a cap it was about to break by
    a multiple.  Serial runs pass nothing here: their previous step is already
    in the ledger.
    """
    limits = envelope(conn, run)
    estimate = estimate_step(conn, step)
    spent_run = used(conn, run_id=str(run["id"]))
    spent_day = daily_totals(conn)
    committed = dict(reserved or {})
    for scope, spent, caps in (
        ("run", spent_run, limits["run"]),
        ("day", spent_day, limits["day"]),
    ):
        for name, dimension in LIMIT_FOR_DIMENSION.items():
            if dimension in LEGACY_RUN_DIMENSIONS and scope == "run":
                continue
            cap = caps.get(name)
            if cap is None:
                continue
            current = float(spent.get(dimension, 0.0))
            in_flight = float(committed.get(dimension, 0.0))
            projected = current + in_flight + float(estimate.get(dimension, 0.0))
            if current + in_flight >= float(cap) or projected > float(cap):
                raise BudgetExceededError(
                    "budget exceeded: {} {} used {:.6g}, this step estimates "
                    "{:.6g}, limit {:.6g} ({} scope)".format(
                        dimension, scope, current, estimate.get(dimension, 0.0),
                        float(cap), scope,
                    ),
                    details={
                        "dimension": dimension,
                        "scope": scope,
                        "limit": float(cap),
                        "used": current,
                        "reserved": in_flight,
                        "estimate": float(estimate.get(dimension, 0.0)),
                    },
                )
    if estimate.get("requires_confirmation"):
        obs.incr(conn, "budget.unpriced_steps")
    return estimate


def remaining_seconds(
    conn: sqlite3.Connection, run: Mapping[str, Any]
) -> Optional[float]:
    """Seconds left in the tightest envelope, or ``None`` when no cap applies.

    The runner caps a step's own timeout at this allowance, so the ``seconds``
    dimension is enforced while the step runs instead of being discovered by
    the next one. Both scopes are considered: the run ledger (which also
    carries the persisted high-water mark) and the UTC-day aggregate.
    """
    limits = envelope(conn, run)
    spent_run = used(conn, run_id=str(run["id"]))
    spent_day = daily_totals(conn)
    left: List[float] = []
    for spent, caps in (
        (spent_run, limits["run"]),
        (spent_day, limits["day"]),
    ):
        cap = caps.get("max_seconds")
        if cap is None:
            continue
        left.append(max(float(cap) - float(spent.get("seconds", 0.0)), 0.0))
    if not left:
        return None
    return min(left)


def charge_step(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    step: Mapping[str, Any],
    seconds: float,
    egress_bytes: Optional[float] = None,
    seconds_estimated: bool = False,
) -> Dict[str, float]:
    """Charge what the runtime measured for one executed step.

    ``egress_bytes`` is the byte count the tool itself reported
    (``data["bytes_out"]``). When it is ``None`` the step sent an unknown
    amount and the ``TOOL_ESTIMATES`` figure is charged as an estimate: the cap
    stays conservative, and the ledger row says the number was not measured
    (#279).  ``seconds_estimated`` is the same distinction for the duration: a
    resumed step whose done row carries no measured duration is booked as an
    estimate instead of a silent zero (#280).
    """
    estimate = estimate_step(conn, step)
    run_id = str(run["id"])
    step_id = str(step.get("id") or "")
    record_usage(conn, run_id, step_id, "tool_calls", 1)
    record_usage(conn, run_id, step_id, "steps", 1)
    record_usage(
        conn, run_id, step_id, "seconds", max(float(seconds), 0.0),
        estimated=seconds_estimated,
    )
    if egress_bytes is None:
        record_usage(
            conn, run_id, step_id, "egress_bytes", estimate["egress_bytes"],
            estimated=True,
        )
    else:
        record_usage(
            conn, run_id, step_id, "egress_bytes", max(float(egress_bytes), 0.0)
        )
    return persist_state(conn, run_id)


def record_exceeded(
    conn: sqlite3.Connection, run: Mapping[str, Any], error: BudgetExceededError
) -> None:
    details = dict(error.details or {})
    dimension = str(details.get("dimension") or "unknown")
    obs.audit(
        conn,
        "budget.exceeded",
        actor="agent",
        target=str(run.get("id") or ""),
        detail=details,
        trace_id=run.get("trace_id"),
    )
    obs.incr(conn, "budget.exceeded.{}".format(dimension))
    persist_state(conn, str(run["id"]))


# -- reporting --------------------------------------------------------------


def state(conn: sqlite3.Connection, run_id: Optional[str] = None) -> Dict[str, Any]:
    """The ``dt budget show`` payload for a run and for the day."""
    limits = {"run": run_limits(conn), "day": day_limits(conn)}
    payload: Dict[str, Any] = {"table_version": COST_TABLE_VERSION}
    if run_id is not None:
        row = conn.execute(
            "SELECT id, budget_state FROM runs WHERE id = ?", (run_id,)
        ).fetchone()
        if row is None:
            raise ValidationError("unknown run: {}".format(run_id))
        spent = used(conn, run_id=run_id)
        measured, estimated = _ledger_split(conn, run_id=run_id)
        caps = limits["run"]
        payload["run"] = _scope_payload(spent, caps, measured, estimated)
        payload["run"]["id"] = run_id
    now = datetime.now(timezone.utc)
    spent_day = daily_totals(conn, now=now)
    # Same window as spent_day, so the split can never disagree with the total.
    measured_day, estimated_day = _ledger_split(conn, since=_day_start(now))
    payload["day"] = _scope_payload(spent_day, limits["day"], measured_day, estimated_day)
    return payload


def _scope_payload(
    spent: Mapping[str, Any],
    caps: Mapping[str, Any],
    measured: Optional[Mapping[str, Any]] = None,
    estimated: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    used_by_dimension = {
        dimension: float(spent.get(dimension, 0.0))
        for dimension in UNITS
    }
    measured_by_dimension = {
        dimension: float((measured or {}).get(dimension, 0.0))
        for dimension in UNITS
    }
    estimated_by_dimension = {
        dimension: float((estimated or {}).get(dimension, 0.0))
        for dimension in UNITS
    }
    limits_by_dimension = {}
    remaining = {}
    for name, dimension in LIMIT_FOR_DIMENSION.items():
        if dimension == "retries":
            continue
        cap = caps.get(name)
        limits_by_dimension[dimension] = None if cap is None else float(cap)
        if cap is None:
            remaining[dimension] = None
        else:
            remaining[dimension] = max(float(cap) - used_by_dimension[dimension], 0.0)
    return {
        "limits": limits_by_dimension,
        "used": used_by_dimension,
        "measured": measured_by_dimension,
        "estimated": estimated_by_dimension,
        "remaining": remaining,
    }


def ledger_rows(
    conn: sqlite3.Connection, run_id: Optional[str] = None, limit: int = 200
) -> list:
    sql = "SELECT * FROM cost_ledger"
    params: Iterable[Any] = ()
    if run_id is not None:
        sql += " WHERE run_id = ?"
        params = (run_id,)
    sql += " ORDER BY created_at DESC LIMIT ?"
    return [dict(row) for row in conn.execute(sql, tuple(params) + (max(int(limit), 1),))]

"""Deterministic plan construction, validation, and previews."""

from __future__ import annotations

import sqlite3
from collections import deque
from typing import Any, Dict, List

from . import policy
from .tools import get_tool

MAX_STEPS = 20
MAX_ATTEMPTS = 5
RISK_ORDER = {"read": 0, "write": 1, "external": 2, "destructive": 3}
# What a run does when a step fails after earlier steps succeeded (#59):
# compensate undoes them in reverse completion order, stop leaves the state for
# a human.  A plan with an irreversible step defaults to stop.
ON_FAILURE_MODES = ("compensate", "stop")


def normalize_steps(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(steps, list) or not steps:
        raise ValueError("a plan needs at least one step")
    if len(steps) > MAX_STEPS:
        raise ValueError("plan exceeds {} steps".format(MAX_STEPS))

    normalized: List[Dict[str, Any]] = []
    seen = set()
    for index, raw in enumerate(steps, start=1):
        if not isinstance(raw, dict):
            raise ValueError("step {} is not an object".format(index))
        step_id = str(raw.get("id") or "s{}".format(index))
        if step_id in seen:
            raise ValueError("duplicate step id: {}".format(step_id))
        seen.add(step_id)
        tool_name = str(raw.get("tool", "")).strip()
        if not tool_name:
            raise ValueError("step {} has no tool".format(step_id))
        get_tool(tool_name)
        args = raw.get("args") or {}
        if not isinstance(args, dict):
            raise ValueError("step {} args must be an object".format(step_id))
        depends_on = raw.get("depends_on") or []
        if not isinstance(depends_on, list):
            raise ValueError("step {} depends_on must be a list".format(step_id))
        depends_on = [str(item) for item in depends_on]
        if step_id in depends_on:
            raise ValueError("step {} depends on itself".format(step_id))
        try:
            max_attempts = int(raw.get("max_attempts", 2))
        except (TypeError, ValueError):
            raise ValueError("step {} max_attempts must be an integer".format(step_id))
        max_attempts = max(1, min(max_attempts, MAX_ATTEMPTS))
        irreversible = raw.get("irreversible", False)
        if not isinstance(irreversible, bool):
            raise ValueError("step {} irreversible must be a boolean".format(step_id))
        compensate = raw.get("compensate")
        if compensate is not None:
            if not isinstance(compensate, dict) or not isinstance(
                compensate.get("kind"), str
            ):
                raise ValueError(
                    "step {} compensate must be an object with a kind".format(step_id)
                )
            compensate = dict(compensate)
        entry = {
            "id": step_id,
            "tool": tool_name,
            "args": args,
            "depends_on": depends_on,
            "max_attempts": max_attempts,
        }
        if irreversible:
            entry["irreversible"] = True
        if compensate is not None:
            entry["compensate"] = compensate
        normalized.append(entry)

    ids = {step["id"] for step in normalized}
    for step in normalized:
        for dep in step["depends_on"]:
            if dep not in ids:
                raise ValueError(
                    "step {} depends on unknown step {}".format(step["id"], dep)
                )
    return normalized


def toposort(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_id = {step["id"]: step for step in steps}
    indegree = {step["id"]: len(step["depends_on"]) for step in steps}
    children: Dict[str, List[str]] = {step["id"]: [] for step in steps}
    for step in steps:
        for dep in step["depends_on"]:
            children[dep].append(step["id"])

    ready = deque(sorted([step_id for step_id, degree in indegree.items() if degree == 0]))
    order: List[str] = []
    while ready:
        step_id = ready.popleft()
        order.append(step_id)
        for child in sorted(children[step_id]):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)
    if len(order) != len(steps):
        raise ValueError("plan has a dependency cycle")
    return [by_id[step_id] for step_id in order]


def validate(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return toposort(normalize_steps(steps))


def irreversible_steps(steps: List[Dict[str, Any]]) -> List[str]:
    """Ids of steps that cannot be undone, declared on the step or the tool."""
    marked = []
    for step in steps:
        if step.get("irreversible"):
            marked.append(step["id"])
            continue
        try:
            spec = get_tool(step["tool"])
        except KeyError:
            continue
        if spec.irreversible:
            marked.append(step["id"])
    return marked


def resolve_on_failure(
    steps: List[Dict[str, Any]],
    declared: Any = None,
    allow_irreversible: bool = False,
) -> Dict[str, Any]:
    """Resolve the effective failure policy and refuse an unsafe opt-in.

    The default is ``compensate`` for a plan whose steps can all be undone and
    ``stop`` for a plan that contains an irreversible step: an irreversible
    effect cannot be compensated, so the run must not pretend it can be.  Ask
    for ``compensate`` explicitly on such a plan and the caller has to pass
    ``allow_irreversible``, which is the visible opt-in the CLI exposes as
    ``--allow-irreversible``.
    """
    if declared is not None and declared not in ON_FAILURE_MODES:
        raise ValueError(
            "on_failure must be one of {}, got {!r}".format(
                ", ".join(ON_FAILURE_MODES), declared
            )
        )
    marked = irreversible_steps(steps)
    effective = declared or ("stop" if marked else "compensate")
    if effective == "compensate" and marked and not allow_irreversible:
        raise ValueError(
            "plan has irreversible step(s) {}; pass allow_irreversible to run "
            "it with on_failure=compensate, or keep on_failure=stop".format(
                ", ".join(marked)
            )
        )
    return {"on_failure": effective, "irreversible": bool(marked), "irreversible_steps": marked}


def _one_line(value: Any, limit: int = 60) -> str:
    flat = " ".join(str(value).split())
    return flat if len(flat) <= limit else flat[:limit] + "..."


def recipe_summary(recipe: Any) -> str:
    """One line naming the reverse action a compensation recipe performs.

    Approval surfaces print this beside the step (#380): a recipe can target a
    file, row or fact the step never produced, so the person saying yes has to
    see it.  ``previous`` is content rather than a target, so only its shape is
    shown; callers displaying a stored recipe pass it through
    ``runtime.redact_for_display`` first.
    """
    if not isinstance(recipe, dict):
        return "compensate: invalid recipe"
    parts = ["kind={}".format(recipe.get("kind") or "?")]
    for key in (
        "path",
        "table",
        "id",
        "ids",
        "connector",
        "action",
        "field",
        "fields",
        "target",
    ):
        value = recipe.get(key)
        if value in (None, "", [], {}):
            continue
        if isinstance(value, (list, tuple)):
            text = ",".join(str(item) for item in value)
        elif isinstance(value, dict):
            text = ",".join(
                "{}:{}".format(name, value[name]) for name in sorted(value)
            )
        else:
            text = str(value)
        parts.append("{}={}".format(key, _one_line(text)))
    if "previous" in recipe:
        previous = recipe.get("previous")
        parts.append(
            "previous=null"
            if previous is None
            else "previous=<{} chars>".format(len(str(previous)))
        )
    return "compensate: " + " ".join(parts)


def preview(
    conn: sqlite3.Connection,
    steps: List[Dict[str, Any]],
    on_failure: Any = None,
    allow_irreversible: bool = False,
) -> Dict[str, Any]:
    normalized = validate(steps)
    policy_fields = resolve_on_failure(
        normalized, on_failure, allow_irreversible=allow_irreversible
    )
    items = []
    max_risk = "read"
    requires_approval = False
    denied = False
    irreversible = set(policy_fields["irreversible_steps"])
    for step in normalized:
        spec = get_tool(step["tool"])
        decision = policy.decide(conn, spec.risk)
        if RISK_ORDER[spec.risk] > RISK_ORDER[max_risk]:
            max_risk = spec.risk
        if decision == "ask":
            requires_approval = True
        if decision == "deny":
            denied = True
        items.append(
            {
                "id": step["id"],
                "tool": step["tool"],
                "risk": spec.risk,
                "capability": spec.capability,
                "decision": decision,
                "depends_on": step["depends_on"],
                "args": step["args"],
                "description": spec.description,
                "compensate": step.get("compensate"),
                "irreversible": step["id"] in irreversible,
            }
        )
    return {
        "steps": items,
        "risk": max_risk,
        "requires_approval": requires_approval,
        "denied": denied,
        "order": [step["id"] for step in normalized],
        "on_failure": policy_fields["on_failure"],
        "irreversible": policy_fields["irreversible"],
        "irreversible_steps": policy_fields["irreversible_steps"],
    }


def from_document(data: Any, allow_irreversible: bool = False) -> Dict[str, Any]:
    """Parse a plan document, keeping its ``on_failure`` declaration.

    A bare list is still accepted for callers that only carry steps; those get
    the default policy resolved against the steps they hold.
    """
    if isinstance(data, dict):
        steps = data.get("steps", [])
        on_failure = data.get("on_failure")
        allow_irreversible = allow_irreversible or bool(
            data.get("allow_irreversible", False)
        )
    elif isinstance(data, list):
        steps = data
        on_failure = None
        allow_irreversible = False
    else:
        raise ValueError("plan must be an object with steps or a list")
    normalized = validate(steps)
    policy_fields = resolve_on_failure(
        normalized, on_failure, allow_irreversible=allow_irreversible
    )
    return dict(policy_fields, steps=normalized)


def from_json(data: Any) -> List[Dict[str, Any]]:
    return from_document(data)["steps"]


def from_intent(intent: str) -> List[Dict[str, Any]]:
    text = intent.strip()
    lower = text.lower()
    if not text:
        raise ValueError("intent is empty")

    if lower in ("brief", "morning brief", "evening brief"):
        return validate(
            [{"id": "s1", "tool": "brief.generate", "args": {"evening": lower.startswith("evening")}}]
        )
    if lower.startswith("remember "):
        return validate(
            [{"id": "s1", "tool": "memory.remember", "args": {"text": text[len("remember "):]}}]
        )
    if lower.startswith("search "):
        return validate(
            [{"id": "s1", "tool": "memory.search", "args": {"q": text[len("search "):]}}]
        )
    if lower.startswith("note "):
        return validate(
            [
                {
                    "id": "s1",
                    "tool": "note.write",
                    "args": {"path": "inbox.md", "content": text[len("note "):]},
                }
            ]
        )
    if lower.startswith("send "):
        payload = text[len("send "):]
        parts = [part.strip() for part in payload.split("|")]
        to = parts[0] if parts else ""
        subject = parts[1] if len(parts) > 1 else "(no subject)"
        body = parts[2] if len(parts) > 2 else ""
        if not to:
            raise ValueError("send needs a recipient: send <to> | <subject> | <body>")
        return validate(
            [
                {
                    "id": "s1",
                    "tool": "message.draft",
                    "args": {"to": to, "subject": subject, "body": body},
                },
                {
                    "id": "s2",
                    "tool": "message.send",
                    "args": {"to": to, "subject": subject, "body": body},
                    "depends_on": ["s1"],
                },
            ]
        )
    raise ValueError(
        "no template for intent; try: brief, remember <text>, search <q>, "
        "note <text>, send <to> | <subject> | <body>"
    )

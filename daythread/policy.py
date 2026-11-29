"""Risk tiers and the allow / ask / deny policy gate."""

from __future__ import annotations

import fnmatch
import sqlite3
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

RISKS = ("read", "write", "external", "destructive")
DECISIONS = ("allow", "ask", "deny")

DEFAULTS: Dict[str, str] = {
    "read": "allow",
    "write": "allow",
    "external": "ask",
    "destructive": "ask",
}


def load_policy(conn: sqlite3.Connection) -> Dict[str, str]:
    policy = dict(DEFAULTS)
    rows = conn.execute(
        "SELECT key, value FROM settings WHERE key LIKE 'policy.%'"
    ).fetchall()
    for row in rows:
        risk = row["key"].split(".", 1)[1]
        if risk in policy and row["value"] in DECISIONS:
            policy[risk] = row["value"]
    return policy


def set_policy(conn: sqlite3.Connection, risk: str, decision: str) -> None:
    if risk not in RISKS:
        raise ValueError("unknown risk tier: {} (expected one of {})".format(risk, ", ".join(RISKS)))
    if decision not in DECISIONS:
        raise ValueError(
            "unknown decision: {} (expected one of {})".format(decision, ", ".join(DECISIONS))
        )
    conn.execute(
        "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
        ("policy.{}".format(risk), decision),
    )
    conn.commit()


def decide(conn: sqlite3.Connection, risk: str) -> str:
    if risk not in RISKS:
        raise ValueError("unknown risk tier: {}".format(risk))
    return load_policy(conn)[risk]


# --- Capability policy rules (slice a of #50) -------------------------------
#
# Precedence contract, in this exact order:
#   1. collect every enabled rule whose match dimensions all glob-match the request;
#   2. deny wins: if any matching rule says `deny`, the result is `deny` even when a
#      broader `allow` has a higher priority;
#   3. among the winning decision's rules, the highest specificity wins, where
#      specificity is the number of match dimensions constrained to something other
#      than `*`;
#   4. then the highest numeric priority;
#   5. then the lexicographically smallest rule id.
#
# Rules are glob-only (`fnmatch` style, no regex). Legacy `policy.<risk>` settings
# compile to `legacy.<risk>` rules at priority -1000 with `match={"risk": risk}`,
# so a legacy-only install keeps today's decisions while explicit rules outrank it.
#
# This module does not persist rules, call the runtime, or evaluate by itself:
# the slice is inert until the runtime passes a Request in.

MATCH_DIMENSIONS = (
    "principal",
    "capability",
    "tool",
    "risk",
    "resource",
    "taint",
    "source",
    "recipient_domain",
    "url_host",
    "repo",
    "time_window",
    "budget_state",
)

CONTEXT_DIMENSIONS = (
    "taint",
    "source",
    "recipient_domain",
    "url_host",
    "repo",
    "time_window",
    "budget_state",
)

LEGACY_PRIORITY = -1000
DEFAULT_DECISION = "ask"


class PolicyRuleError(ValueError):
    """A rule was malformed; ``str(error)`` starts with the failing field path."""


def _glob_is_valid(pattern: str) -> bool:
    depth = 0
    for character in pattern:
        if character == "[":
            depth += 1
        elif character == "]":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _validate_glob(value: object, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyRuleError("{}: expected a non-empty glob string".format(path))
    if not _glob_is_valid(value):
        raise PolicyRuleError("{}: malformed glob {!r}".format(path, value))
    return value


def _validate_match(match: object, path: str) -> Dict[str, str]:
    if not isinstance(match, dict):
        raise PolicyRuleError("{}: expected an object".format(path))
    cleaned: Dict[str, str] = {}
    for dimension, pattern in match.items():
        dimension_path = "{}.{}".format(path, dimension)
        if dimension not in MATCH_DIMENSIONS:
            raise PolicyRuleError(
                "{}: unknown match dimension (expected one of {})".format(
                    dimension_path, ", ".join(MATCH_DIMENSIONS)
                )
            )
        cleaned[dimension] = _validate_glob(pattern, dimension_path)
    return cleaned


@dataclass(frozen=True)
class Rule:
    id: str
    decision: str
    match: Dict[str, str] = field(default_factory=dict)
    version: int = 1
    priority: int = 0
    enabled: bool = True
    reason: str = ""

    @classmethod
    def from_mapping(cls, data: object, path: str = "rule") -> "Rule":
        if not isinstance(data, dict):
            raise PolicyRuleError("{}: expected an object".format(path))
        allowed = {"id", "version", "priority", "enabled", "match", "decision", "reason"}
        for key in data:
            if key not in allowed:
                raise PolicyRuleError("{}.{}: unknown rule field".format(path, key))
        rule_id = data.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise PolicyRuleError("{}.id: expected a non-empty string".format(path))
        decision = data.get("decision")
        if decision not in DECISIONS:
            raise PolicyRuleError(
                "{}.decision: expected one of {}".format(path, ", ".join(DECISIONS))
            )
        version = data.get("version", 1)
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise PolicyRuleError("{}.version: expected a positive integer".format(path))
        priority = data.get("priority", 0)
        if not isinstance(priority, int) or isinstance(priority, bool):
            raise PolicyRuleError("{}.priority: expected an integer".format(path))
        enabled = data.get("enabled", True)
        if not isinstance(enabled, bool):
            raise PolicyRuleError("{}.enabled: expected a boolean".format(path))
        reason = data.get("reason", "")
        if not isinstance(reason, str):
            raise PolicyRuleError("{}.reason: expected a string".format(path))
        return cls(
            id=rule_id,
            decision=decision,
            match=_validate_match(data.get("match", {}), "{}.match".format(path)),
            version=version,
            priority=priority,
            enabled=enabled,
            reason=reason,
        )


@dataclass(frozen=True)
class Request:
    principal: Optional[str] = None
    capability: Optional[str] = None
    tool: Optional[str] = None
    risk: Optional[str] = None
    resource: Optional[str] = None
    context: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Evaluation:
    decision: str
    rule_id: Optional[str]
    reason: str
    specificity: int = 0
    priority: int = 0


def _request_value(request: Request, dimension: str) -> Optional[str]:
    if dimension in CONTEXT_DIMENSIONS:
        return request.context.get(dimension)
    return getattr(request, dimension, None)


def _matches(rule: Rule, request: Request) -> bool:
    for dimension, pattern in rule.match.items():
        value = _request_value(request, dimension)
        if value is None or not fnmatch.fnmatchcase(value, pattern):
            return False
    return True


def rule_specificity(rule: Rule) -> int:
    return sum(1 for pattern in rule.match.values() if pattern != "*")


def _order_key(rule: Rule) -> Tuple[int, int, str]:
    # Highest specificity, highest priority, then lexicographically smallest id.
    return (-rule_specificity(rule), -rule.priority, rule.id)


def compile_legacy(values: Mapping[str, str]) -> Tuple[Rule, ...]:
    rules: List[Rule] = []
    for risk in RISKS:
        decision = values.get(risk, DEFAULTS[risk])
        if decision not in DECISIONS:
            continue
        rules.append(
            Rule(
                id="legacy.{}".format(risk),
                decision=decision,
                match={"risk": risk},
                priority=LEGACY_PRIORITY,
                reason="legacy policy.{}".format(risk),
            )
        )
    return tuple(rules)


def _explicit_destructive(rule: Rule) -> bool:
    pattern = rule.match.get("risk")
    return pattern is not None and pattern != "*" and fnmatch.fnmatchcase(
        "destructive", pattern
    )


def evaluate(
    rules: Iterable[Rule],
    request: Request,
    *,
    legacy: Optional[Mapping[str, str]] = None,
) -> Evaluation:
    compiled = list(rules)
    if legacy is not None:
        compiled.extend(compile_legacy(legacy))
    ids = [rule.id for rule in compiled]
    if len(set(ids)) != len(ids):
        raise PolicyRuleError("rule ids must be unique")
    matched = [rule for rule in compiled if rule.enabled and _matches(rule, request)]
    denies = [rule for rule in matched if rule.decision == "deny"]
    if denies:
        winner = min(denies, key=_order_key)
        return Evaluation(
            decision="deny",
            rule_id=winner.id,
            reason=winner.reason,
            specificity=rule_specificity(winner),
            priority=winner.priority,
        )
    if not matched:
        return Evaluation(
            decision=DEFAULT_DECISION,
            rule_id=None,
            reason="no matching rule",
        )
    winner = min(matched, key=_order_key)
    if winner.decision == "allow" and request.risk == "destructive":
        if not _explicit_destructive(winner):
            return Evaluation(
                decision=DEFAULT_DECISION,
                rule_id=winner.id,
                reason="destructive risk requires an explicit destructive rule",
                specificity=rule_specificity(winner),
                priority=winner.priority,
            )
    return Evaluation(
        decision=winner.decision,
        rule_id=winner.id,
        reason=winner.reason,
        specificity=rule_specificity(winner),
        priority=winner.priority,
    )

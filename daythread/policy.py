"""Risk tiers and the allow / ask / deny policy gate."""

from __future__ import annotations

import fnmatch
import sqlite3
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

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
# Precedence contract, in this exact order: collect enabled matching rules -> deny
# wins -> highest specificity (dimensions constrained to something other than `*`) ->
# highest priority -> lexicographically smallest rule id.
#
# Rules are glob-only (`fnmatch`, no regex). Legacy `policy.<risk>` settings compile
# to `legacy.<risk>` at priority -1000 with `match={"risk": risk}`, so a legacy-only
# install keeps today's decisions while explicit rules outrank it.
#
# This slice is inert until the runtime passes a Request in.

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


def _validate_glob(value: object, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyRuleError("{}: expected a non-empty glob string".format(path))
    depth = 0
    for character in value:
        depth += {"[": 1, "]": -1}.get(character, 0)
        if depth < 0:
            raise PolicyRuleError("{}: malformed glob {!r}".format(path, value))
    if depth:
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
                "{}: unknown match dimension (expected one of {})".format(dimension_path, ", ".join(MATCH_DIMENSIONS))
            )
        cleaned[dimension] = _validate_glob(pattern, dimension_path)
    return cleaned


def _validate_rule_fields(rule_id, decision, version, priority, enabled, reason, match, path) -> Dict[str, str]:
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise PolicyRuleError("{}.id: expected a non-empty string".format(path))
    if decision not in DECISIONS:
        raise PolicyRuleError(
            "{}.decision: expected one of {}".format(path, ", ".join(DECISIONS))
        )
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise PolicyRuleError("{}.version: expected a positive integer".format(path))
    if not isinstance(priority, int) or isinstance(priority, bool):
        raise PolicyRuleError("{}.priority: expected an integer".format(path))
    if not isinstance(enabled, bool):
        raise PolicyRuleError("{}.enabled: expected a boolean".format(path))
    if not isinstance(reason, str):
        raise PolicyRuleError("{}.reason: expected a string".format(path))
    return _validate_match(match, "{}.match".format(path))


class _RuleFields(NamedTuple):
    id: str
    decision: str
    match: Mapping[str, str] = MappingProxyType({})
    version: int = 1
    priority: int = 0
    enabled: bool = True
    reason: str = ""


class Rule(_RuleFields):
    __slots__ = ()

    def __new__(cls, id, decision="ask", match=None, version=1, priority=0, enabled=True, reason=""):
        if match is None:
            match = {}
        elif not isinstance(match, Mapping):
            raise PolicyRuleError("rule.match: expected an object")
        cleaned = _validate_rule_fields(
            id, decision, version, priority, enabled, reason, dict(match), "rule",
        )
        # Frozen at the tuple level: neither item assignment nor object.__setattr__
        # can re-tier a rule after construction.
        return tuple.__new__(
            cls, (id, decision, MappingProxyType(dict(cleaned)), version, priority, enabled, reason)
        )

    @classmethod
    def _make(cls, iterable):
        # Route copy APIs through validation instead of tuple.__new__.
        return cls(*iterable)

    def _replace(self, **kw):
        return Rule(**{**self._asdict(), **kw})

    @classmethod
    def from_mapping(cls, data: object, path: str = "rule") -> "Rule":
        if not isinstance(data, dict):
            raise PolicyRuleError("{}: expected an object".format(path))
        allowed = {"id", "version", "priority", "enabled", "match", "decision", "reason"}
        for key in data:
            if key not in allowed:
                raise PolicyRuleError("{}.{}: unknown rule field".format(path, key))
        fields = [data.get(key, default) for key, default in (
            ("id", None), ("decision", None), ("version", 1), ("priority", 0),
            ("enabled", True), ("reason", ""), ("match", {}),
        )]
        match = _validate_rule_fields(*fields, path)
        return cls(
            id=fields[0], decision=fields[1], version=fields[2], priority=fields[3],
            enabled=fields[4], reason=fields[5], match=match,
        )



def _validate_risk_value(value: Optional[str], path: str) -> None:
    if value is not None and value not in RISKS:
        raise PolicyRuleError(
            "{}: unknown risk tier {!r} (expected one of {})".format(
                path, value, ", ".join(RISKS)
            )
        )


@dataclass(frozen=True)
class Request:
    principal: Optional[str] = None
    capability: Optional[str] = None
    tool: Optional[str] = None
    risk: Optional[str] = None
    resource: Optional[str] = None
    context: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _validate_risk_value(self.risk, "request.risk")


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


def _is_broad_pattern(pattern: str) -> bool:
    """True when an unescaped * or ? appears outside a bracketed class.

    A bracket class consumes exactly one character, so `[a-z]*` is broad while
    `[*]`, `[.]` and `[a-z]` are not. This is a classifier, not a second glob
    parser: malformed classes are still rejected by validation.
    """
    in_class = False
    escaped = False
    for character in pattern:
        if escaped:
            escaped = False
            continue
        if character == "\\":
            escaped = True
            continue
        if in_class:
            if character == "]":
                in_class = False
            continue
        if character == "[":
            in_class = True
        elif character in "*?":
            return True
    return False


def rule_specificity(rule: Rule) -> int:
    return sum(1 for pattern in rule.match.values() if not _is_broad_pattern(pattern))


def _order_key(rule: Rule) -> Tuple[int, int, str]:
    # Highest specificity, highest priority, then lexicographically smallest id.
    return (-rule_specificity(rule), -rule.priority, rule.id)


def compile_legacy(values: Mapping[str, str]) -> Tuple[Rule, ...]:
    rules: List[Rule] = []
    for risk in RISKS:
        if risk in values:
            decision = values[risk]
            if decision not in DECISIONS:
                raise PolicyRuleError(
                    "legacy.{}: unknown decision {!r} (expected one of {})".format(
                        risk, decision, ", ".join(DECISIONS)
                    )
                )
        else:
            decision = DEFAULTS[risk]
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
    if pattern is None or not fnmatch.fnmatchcase("destructive", pattern):
        return False
    # An explicit destructive rule must not also select another risk tier.
    return not any(
        fnmatch.fnmatchcase(risk, pattern) for risk in RISKS if risk != "destructive"
    )


def evaluate(
    rules: Iterable[Rule],
    request: Request,
    *,
    legacy: Optional[Mapping[str, str]] = None,
) -> Evaluation:
    _validate_risk_value(request.risk, "request.risk")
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
    if winner.decision == "allow":
        if request.risk is None:
            return Evaluation(
                decision=DEFAULT_DECISION,
                rule_id=winner.id,
                reason="risk is required to allow",
                specificity=rule_specificity(winner),
                priority=winner.priority,
            )
        if request.risk == "destructive" and not _explicit_destructive(winner):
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

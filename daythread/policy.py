"""Risk tiers and the allow / ask / deny policy gate."""

from __future__ import annotations

import fnmatch
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple

from . import ledger, obs

RISKS = ("read", "write", "external", "destructive")
DECISIONS = ("allow", "ask", "deny")

_metrics_lock = threading.Lock()
_metrics: Dict[str, Any] = {
    "decisions": {"allow": 0, "ask": 0, "deny": 0},
    "denials": 0, "explain_count": 0, "explain_ms_sum": 0.0,
}


def metrics() -> Dict[str, Any]:
    """Return a copy of this process's policy counters."""
    with _metrics_lock:
        return {
            "decisions": dict(_metrics["decisions"]),
            "denials": _metrics["denials"], "explain_count": _metrics["explain_count"],
            "explain_ms_sum": _metrics["explain_ms_sum"],
        }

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
    try:
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)",
            ("policy.{}".format(risk), decision),
        )
        ledger.append_event(
            conn,
            "policy",
            "policy.updated",
            {"risk": risk, "decision": decision},
            commit=False,
        )
        obs.audit(
            conn,
            "policy.updated",
            actor="user",
            target="policy.{}".format(risk),
            detail={"risk": risk, "decision": decision},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def decide(conn: sqlite3.Connection, risk: str) -> str:
    if risk not in RISKS:
        raise ValueError("unknown risk tier: {}".format(risk))
    return load_policy(conn)[risk]


# --- Capability policy rules (slice a of #50) -------------------------------
#
# Precedence contract, in this exact order: collect enabled matching rules -> deny
# wins -> highest specificity (pinned units: literal characters and narrow classes;
# see `_pinned_units`) -> highest priority -> lexicographically smallest rule id.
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


_FIELD_NAME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."
)


def field_name(name: object) -> str:
    """Render an untrusted field name for an error line.

    A plain field name is printed as-is, so non-hostile documents keep the
    text main printed (and the examples in ``docs/CLI.md``).  Anything else —
    control characters, ANSI escapes, whitespace, quotes — is ``repr``-escaped,
    so a name can only ever reach the terminal as text.
    """
    if isinstance(name, str) and name and set(name) <= _FIELD_NAME_CHARS:
        return name
    return repr(name)


def _validate_match(match: object, path: str) -> Dict[str, str]:
    if not isinstance(match, dict):
        raise PolicyRuleError("{}: expected an object".format(path))
    cleaned: Dict[str, str] = {}
    for dimension, pattern in match.items():
        dimension_path = "{}.{}".format(path, dimension)
        if dimension not in MATCH_DIMENSIONS:
            raise PolicyRuleError(
                "{}.{}: unknown match dimension (expected one of {})".format(
                    path, field_name(dimension), ", ".join(MATCH_DIMENSIONS)
                )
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
        if self.principal is not None and not isinstance(self.principal, str):
            raise PolicyRuleError("request.principal: expected a string")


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


# A bracket class counts as one pinned unit only when it names at most this many
# characters: such a class is nearly a literal, while a range or a negated set is a
# search space. Two is the smallest width that keeps `[mn]` specific.
NARROW_CLASS_WIDTH = 2


def _class_end(pattern: str, start: int) -> int:
    """Index of the `]` closing the class opened at `start`, or -1 when unclosed."""
    index = start + 1
    if index < len(pattern) and pattern[index] == "!":
        index += 1
    if index < len(pattern) and pattern[index] == "]":
        index += 1
    while index < len(pattern) and pattern[index] != "]":
        index += 1
    return index if index < len(pattern) else -1


def _class_width(body: str) -> Optional[int]:
    """Characters this class body can match, or None when negated or malformed."""
    if body.startswith("!"):
        return None
    width = 0
    index = 0
    while index < len(body):
        if index + 2 < len(body) and body[index + 1] == "-":
            low, high = ord(body[index]), ord(body[index + 2])
            if high < low:
                return None
            width += high - low + 1
            index += 3
        else:
            width += 1
            index += 1
    return width


def _pinned_units(pattern: str) -> Tuple[int, int]:
    """(pinned units, pinned prefix length) for one glob pattern.

    A unit is pinned when it narrows a match to one literal character or to a narrow
    class; `*`, `?`, wide classes and negated classes pin nothing. Specificity is
    graded, not classified: `mail.send` pins 9 units, `mail.*` pins 5, `*` pins 0,
    and `[a-z]` pins nothing per position, so a run of wide classes pins nothing
    even though it is long and contains no wildcard.
    """
    total = 0
    prefix = 0
    open_prefix = True
    index = 0
    while index < len(pattern):
        character = pattern[index]
        if character == "\\" and index + 1 < len(pattern):
            index += 2
            total += 1
        elif character == "[":
            end = _class_end(pattern, index)
            if end < 0:
                # Validation rejects unbalanced classes; count the bracket literally.
                index += 1
                total += 1
            else:
                width = _class_width(pattern[index + 1:end])
                index = end + 1
                if width is not None and width <= NARROW_CLASS_WIDTH:
                    total += 1
                else:
                    open_prefix = False
                    continue
        elif character in "*?":
            index += 1
            open_prefix = False
            continue
        else:
            index += 1
            total += 1
        if open_prefix:
            prefix += 1
    return total, prefix


def rule_specificity(rule: Rule) -> int:
    return sum(_pinned_units(pattern)[0] for pattern in rule.match.values())


def _order_key(rule: Rule) -> Tuple[int, int, str]:
    # Highest specificity, highest priority, then lexicographically smallest id.
    return (-rule_specificity(rule), -rule.priority, rule.id)


def compile_legacy(values: Mapping[str, str]) -> Tuple[Rule, ...]:
    unknown = sorted(key for key in values if key not in RISKS)
    if unknown:
        # A key that is not a risk tier would otherwise be dropped silently and
        # fall back to DEFAULTS, so a typo'd `deny` would compile to `ask`.
        raise PolicyRuleError(
            "legacy.{}: unknown risk tier (expected one of {})".format(
                unknown[0], ", ".join(RISKS)
            )
        )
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
    # Consent is decided by constraint, not by finite-domain coincidence: the pattern
    # must pin a prefix. `d*` pins "d", `*e` pins nothing before its wildcard, and a
    # run of wide classes pins nothing even though it matches only `destructive`
    # among the tiers.
    if not _pinned_units(pattern)[1]:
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
    verdict = _evaluate(rules, request, legacy=legacy)
    with _metrics_lock:
        _metrics["decisions"][verdict.decision] += 1
        if verdict.decision == "deny":
            _metrics["denials"] += 1
    return verdict


def _evaluate(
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


def explain(
    rules: Iterable[Rule],
    request: Request,
    *,
    legacy: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """The ordered match chain and the winner behind one ``evaluate`` call.

    The chain is precedence order (specificity, priority, rule id); the verdict
    is deny-first, so ``selected`` marks the deciding rule even when a more
    specific allow matched first.
    """
    started = time.monotonic()
    compiled = list(rules)
    if legacy is not None:
        compiled.extend(compile_legacy(legacy))
    verdict = evaluate(compiled, request)
    matched = [rule for rule in compiled if rule.enabled and _matches(rule, request)]
    ordered = sorted(matched, key=_order_key)
    result = {
        "decision": verdict.decision,
        "rule_id": verdict.rule_id,
        "reason": verdict.reason,
        "chain": [
            {"rule_id": rule.id, "decision": rule.decision,
             "specificity": rule_specificity(rule), "priority": rule.priority,
             "reason": rule.reason, "selected": rule.id == verdict.rule_id}
            for rule in ordered
        ],
    }
    elapsed_ms = (time.monotonic() - started) * 1000.0
    with _metrics_lock:
        _metrics["explain_count"] += 1
        _metrics["explain_ms_sum"] += elapsed_ms
    return result


# --- Versioned documents (slice c of #50) -----------------------------------
#
# A document is the unit that is versioned, exported, imported and rolled back to.
# Validation lives here rather than in ``cli.py`` so activation, import and lint
# share one implementation: a document that cannot be linted cannot be activated.

POLICY_DOCUMENT_VERSION = 1
POLICY_DOCUMENT_FIELDS = ("version", "rules")

# Characters that only mean something in a regex dialect: a glob that contains one
# of them would otherwise be read as a pattern it is not.
REGEX_ONLY_CHARACTERS = "^$()+{}|\\"


def reject_regex(pattern: str, path: str) -> None:
    offending = [character for character in REGEX_ONLY_CHARACTERS if character in pattern]
    if offending:
        raise PolicyRuleError(
            "{}: regex-looking pattern {!r}; policy patterns are globs (*, ?, [abc]) "
            "and {} are matched literally".format(
                path, pattern, ", ".join(repr(character) for character in offending)
            )
        )


def validate_document(document: object) -> Tuple[int, Tuple[Rule, ...]]:
    """Compile one versioned document, or raise :class:`PolicyRuleError`.

    Read-only. The returned rules are the exact ones an activation of this
    document would persist, so a caller cannot activate something it did not
    validate.
    """
    if not isinstance(document, dict):
        raise PolicyRuleError("document: expected an object")
    for key in document:
        if key not in POLICY_DOCUMENT_FIELDS:
            raise PolicyRuleError(
                "document.{}: unknown field".format(field_name(key))
            )
    version = document.get("version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise PolicyRuleError("document.version: expected an integer")
    if version != POLICY_DOCUMENT_VERSION:
        raise PolicyRuleError(
            "document.version: unsupported version {} (expected {})".format(
                version, POLICY_DOCUMENT_VERSION
            )
        )
    entries = document.get("rules")
    if not isinstance(entries, list):
        raise PolicyRuleError("document.rules: expected a list")
    compiled: List[Rule] = []
    seen = set()
    for index, entry in enumerate(entries):
        path = "document.rules[{}]".format(index)
        rule = Rule.from_mapping(entry, path)
        for dimension, pattern in rule.match.items():
            reject_regex(pattern, "{}.match.{}".format(path, dimension))
        if not rule.match:
            # A zero-constraint rule matches everything at specificity 0: it is the
            # shadowing shape #50 exists to prevent, so a document may not carry one.
            raise PolicyRuleError(
                "{}.match: a rule must constrain at least one dimension".format(path)
            )
        if rule.version != 1:
            # ``policy_rules`` has no per-rule version column yet, so a document that
            # asks for one is refused here instead of being silently stored as 1 and
            # then failing its own load check.
            raise PolicyRuleError(
                "{}.version: per-rule version {} is not persisted (only 1 is "
                "supported)".format(path, rule.version)
            )
        if rule.id in seen:
            raise PolicyRuleError("{}.id: duplicate rule id {!r}".format(path, rule.id))
        seen.add(rule.id)
        compiled.append(rule)
    return version, tuple(compiled)

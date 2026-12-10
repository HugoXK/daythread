"""Property: policy precedence holds for arbitrary rule sets.

Family 2 of the 125a slice. Contract: enabled matching rules -> deny wins ->
highest specificity -> highest priority -> smallest id, and an ``allow`` for a
destructive request needs an explicit destructive rule.

Generated patterns use only literals, ``*`` and ``?``, so specificity reduces to
a count of pinned characters; the reference counts instead of calling
``rule_specificity``, which keeps the expectation independent of the code under
test. Rules are generated relative to the request so the deny/allow conflicts
actually occur, and a second test pins that down so the corpus cannot go vacuous.

Red-first targets: drop the deny branch, or swap specificity and priority in
``_order_key``.
"""

from __future__ import annotations

import fnmatch
import unittest

from daythread.policy import RISKS, Request, Rule, evaluate, rule_specificity

from .runner import cases

PRINCIPALS = ("alice", "bob", "carol")
TOOLS = ("mail.send", "mail.read", "note.write", "shell.exec")
RESOURCES = ("inbox", "outbox", "launch.md")
RISK_PATTERNS = RISKS + ("*", "destr*", "d*")


def pinned(pattern):
    """(pinned characters, pinned prefix) of a literal/``*``/``?`` glob."""
    characters = 0
    prefix = 0
    open_prefix = True
    for character in pattern:
        if character in "*?":
            open_prefix = False
            continue
        characters += 1
        if open_prefix:
            prefix += 1
    return characters, prefix


def units(rule):
    return sum(pinned(pattern)[0] for pattern in rule.match.values())


def explicit_destructive(rule):
    pattern = rule.match.get("risk")
    if pattern is None or not fnmatch.fnmatchcase("destructive", pattern):
        return False
    if not pinned(pattern)[1]:
        return False
    return not any(fnmatch.fnmatchcase(risk, pattern) for risk in RISKS if risk != "destructive")


def matches(rule, request):
    # Generated requests carry no context, so every dimension is an attribute.
    for dimension, pattern in rule.match.items():
        value = getattr(request, dimension, None)
        if value is None or not fnmatch.fnmatchcase(value, pattern):
            return False
    return True


def expected(rules, request):
    """Reference implementation of the documented contract."""
    matched = [rule for rule in rules if rule.enabled and matches(rule, request)]
    denies = [rule for rule in matched if rule.decision == "deny"]
    if denies:
        winner = min(denies, key=lambda rule: (-units(rule), -rule.priority, rule.id))
        return "deny", winner.id
    if not matched:
        return "ask", None
    winner = min(matched, key=lambda rule: (-units(rule), -rule.priority, rule.id))
    if winner.decision != "allow":
        return winner.decision, winner.id
    escalated = request.risk is None or (
        request.risk == "destructive" and not explicit_destructive(winner)
    )
    return ("ask" if escalated else "allow"), winner.id


def make_request(rng):
    return Request(
        principal=rng.choice(PRINCIPALS + (None,)),
        tool=rng.choice(TOOLS + (None,)),
        resource=rng.choice(RESOURCES + (None,)),
        risk=rng.choice(RISKS + (None,)),
    )


def make_rules(rng, request):
    live = [
        (dimension, getattr(request, dimension))
        for dimension in ("principal", "tool", "resource", "risk")
        if getattr(request, dimension) is not None
    ]
    rules = []
    for index in range(rng.randint(1, 7)):
        match = {}
        for dimension, value in live:
            if rng.random() < 0.5:
                match[dimension] = (
                    rng.choice(RISK_PATTERNS)
                    if dimension == "risk"
                    else rng.choice((value, "*", value[:3] + "*", "*" + value[-3:]))
                )
        rules.append(
            Rule(
                id="r{}".format(index),
                decision=rng.choice(("allow", "allow", "ask", "deny", "deny")),
                match=match,
                priority=rng.choice((-1000, -1, 0, 2, 9)),
                enabled=rng.random() < 0.85,
                reason="seeded case",
            )
        )
    return rules


def corpus():
    """``(label, rules, request)`` per case: the single source of truth."""
    for label, rng in cases("policy"):
        request = make_request(rng)
        yield label, make_rules(rng, request), request


class PolicyPrecedencePropertyTest(unittest.TestCase):
    def test_precedence_matches_the_contract(self):
        for label, rules, request in corpus():
            with self.subTest(label):
                for rule in rules:
                    self.assertEqual(units(rule), rule_specificity(rule), label)
                result = evaluate(rules, request)
                want_decision, want_rule = expected(rules, request)
                self.assertEqual(want_decision, result.decision, label)
                self.assertEqual(want_rule, result.rule_id, label)
                denied = [
                    rule
                    for rule in rules
                    if rule.enabled and rule.decision == "deny" and matches(rule, request)
                ]
                if denied:
                    self.assertEqual("deny", result.decision, label)
                for rule in rules:
                    if rule.id == result.rule_id:
                        self.assertEqual(units(rule), result.specificity, label)
                        self.assertEqual(rule.priority, result.priority, label)

    def test_corpus_reaches_every_contract_branch(self):
        outcomes = {"deny": 0, "ask": 0, "allow": 0}
        conflicts = escalations = no_match = 0
        for _label, rules, request in corpus():
            decision, _rule_id = expected(rules, request)
            outcomes[decision] += 1
            matched = [rule for rule in rules if rule.enabled and matches(rule, request)]
            if any(rule.decision == "deny" for rule in matched) and any(
                rule.decision != "deny" for rule in matched
            ):
                conflicts += 1
            if request.risk == "destructive" and decision == "ask" and matched:
                escalations += 1
            if not matched:
                no_match += 1
        self.assertTrue(all(outcomes.values()), "corpus is missing an outcome: {}".format(outcomes))
        self.assertGreater(conflicts, 0, "corpus has no deny-vs-other conflict")
        self.assertGreater(escalations, 0, "corpus has no destructive escalation")
        self.assertGreater(no_match, 0, "corpus has no unmatched request")


if __name__ == "__main__":
    unittest.main()

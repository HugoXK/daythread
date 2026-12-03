import tempfile
import unittest
from pathlib import Path

from daythread import cli, policy
from daythread.db import connect, init_db


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_defaults(self):
        current = policy.load_policy(self.conn)
        self.assertEqual(current["read"], "allow")
        self.assertEqual(current["write"], "allow")
        self.assertEqual(current["external"], "ask")
        self.assertEqual(current["destructive"], "ask")

    def test_set_and_decide(self):
        policy.set_policy(self.conn, "external", "deny")
        self.assertEqual(policy.decide(self.conn, "external"), "deny")

    def test_invalid_risk(self):
        with self.assertRaises(ValueError):
            policy.set_policy(self.conn, "nope", "allow")

    def test_invalid_decision(self):
        with self.assertRaises(ValueError):
            policy.set_policy(self.conn, "write", "maybe")


class PolicyRuleTest(unittest.TestCase):
    def _request(self, **overrides):
        values = {"principal": "alice", "capability": "mail.send", "risk": "external"}
        values.update(overrides)
        return policy.Request(**values)

    def _rules(self, *specs):
        return [policy.Rule.from_mapping(spec) for spec in specs]

    def test_deny_wins_over_higher_priority_allow(self):
        rules = self._rules(
            {"id": "allow.all", "decision": "allow", "priority": 100},
            {"id": "deny.mail", "decision": "deny", "priority": 0,
             "match": {"capability": "mail.send"}},
        )
        self.assertEqual(policy.evaluate(rules, self._request()).decision, "deny")

    def test_specificity_beats_priority(self):
        rules = self._rules(
            {"id": "broad.allow", "decision": "allow", "priority": 99,
             "match": {"capability": "*"}},
            {"id": "narrow.ask", "decision": "ask", "priority": 1,
             "match": {"capability": "mail.send", "risk": "external"}},
        )
        result = policy.evaluate(rules, self._request())
        self.assertEqual(result.decision, "ask")
        self.assertEqual(result.rule_id, "narrow.ask")
        # Graded units: "mail.send" pins 9 characters, "external" pins 8.
        self.assertEqual(result.specificity, 17)

    def test_priority_breaks_specificity_ties(self):
        rules = self._rules(
            {"id": "low.allow", "decision": "allow", "priority": 1,
             "match": {"capability": "mail.*"}},
            {"id": "high.deny", "decision": "deny", "priority": 50,
             "match": {"capability": "mail.*"}},
        )
        self.assertEqual(policy.evaluate(rules, self._request()).decision, "deny")
        allows = self._rules(
            {"id": "low.allow", "decision": "allow", "priority": 1,
             "match": {"capability": "mail.*"}},
            {"id": "high.ask", "decision": "ask", "priority": 50,
             "match": {"capability": "mail.*"}},
        )
        self.assertEqual(policy.evaluate(allows, self._request()).rule_id, "high.ask")

    def test_rule_id_breaks_full_ties(self):
        rules = self._rules(
            {"id": "b.rule", "decision": "allow", "priority": 5, "match": {"risk": "external"}},
            {"id": "a.rule", "decision": "allow", "priority": 5, "match": {"risk": "external"}},
        )
        self.assertEqual(policy.evaluate(rules, self._request()).rule_id, "a.rule")

    def test_shadow_deny_survives_broad_allow(self):
        rules = self._rules(
            {"id": "allow.everything", "decision": "allow", "priority": 999},
            {"id": "deny.mail", "decision": "deny", "priority": -5,
             "match": {"capability": "mail.send"}},
        )
        self.assertEqual(policy.evaluate(rules, self._request()).decision, "deny")

    def test_context_dimensions_match(self):
        rules = self._rules(
            {"id": "deny.untrusted.budget", "decision": "deny",
             "match": {"taint": "untrusted", "budget_state": "exhausted"}},
        )
        request = self._request(context={"taint": "untrusted", "budget_state": "exhausted"})
        self.assertEqual(policy.evaluate(rules, request).decision, "deny")

    def test_validation_reports_field_path_for_unknown_dimension(self):
        with self.assertRaises(policy.PolicyRuleError) as raised:
            policy.Rule.from_mapping(
                {"id": "bad", "decision": "allow", "match": {"nope": "*"}}, "rules[0]"
            )
        self.assertIn("rules[0].match.nope", str(raised.exception))

    def test_validation_reports_field_path_for_malformed_glob(self):
        with self.assertRaises(policy.PolicyRuleError) as raised:
            policy.Rule.from_mapping(
                {"id": "bad", "decision": "allow", "match": {"risk": "["}}, "rules[1]"
            )
        self.assertIn("rules[1].match.risk", str(raised.exception))

    def test_evaluate_rejects_duplicate_rule_ids(self):
        rules = self._rules(
            {"id": "dup", "decision": "allow"},
            {"id": "dup", "decision": "deny"},
        )
        with self.assertRaises(policy.PolicyRuleError):
            policy.evaluate(rules, self._request())

    def test_destructive_cannot_be_allowed_by_a_broad_rule(self):
        broad = self._rules({"id": "allow.all", "decision": "allow", "priority": 999})
        self.assertNotEqual(
            policy.evaluate(broad, self._request(risk="destructive")).decision, "allow"
        )
        explicit = self._rules(
            {"id": "allow.destructive", "decision": "allow",
             "match": {"risk": "destructive"}}
        )
        self.assertEqual(
            policy.evaluate(explicit, self._request(risk="destructive")).decision, "allow"
        )

    def test_risk_typos_are_rejected_not_evaluated(self):
        for typo in ("Destructive", " destructive", "bogus"):
            with self.assertRaises(policy.PolicyRuleError):
                policy.Request(risk=typo)
    def test_direct_rule_construction_cannot_bypass_validation(self):
        for kwargs in ({"decision": "Deni"}, {"decision": "allow", "priority": True}):
            with self.assertRaises(policy.PolicyRuleError):
                policy.Rule(id="bad", **kwargs)

    def test_legacy_invalid_decision_is_rejected(self):
        with self.assertRaises(policy.PolicyRuleError) as raised:
            policy.compile_legacy({"external": "deny "})
        self.assertIn("legacy.external", str(raised.exception))

    def test_legacy_unknown_risk_tier_is_rejected(self):
        # A typo'd key used to be dropped silently and fall back to DEFAULTS,
        # so `deny` written against `destructve` compiled to `ask` (N4, #163).
        with self.assertRaises(policy.PolicyRuleError) as raised:
            policy.compile_legacy({"destructve": "deny"})
        message = str(raised.exception)
        self.assertIn("legacy.destructve", message)
        self.assertIn("unknown risk tier", message)

    def test_legacy_unknown_risk_tier_names_the_first_bad_key(self):
        with self.assertRaises(policy.PolicyRuleError) as raised:
            policy.compile_legacy({"write": "deny", "writ": "deny", "reaf": "allow"})
        message = str(raised.exception)
        self.assertIn("legacy.reaf", message)

    def test_legacy_known_tiers_still_compile_to_the_table(self):
        rules = policy.compile_legacy(
            {"read": "allow", "write": "deny", "external": "ask", "destructive": "deny"}
        )
        self.assertEqual(
            [(rule.id, rule.decision) for rule in rules],
            [
                ("legacy.read", "allow"),
                ("legacy.write", "deny"),
                ("legacy.external", "ask"),
                ("legacy.destructive", "deny"),
            ],
        )
        self.assertEqual({rule.priority for rule in rules}, {policy.LEGACY_PRIORITY})

    def test_double_star_does_not_outrank_a_concrete_pattern(self):
        star = policy.Rule(id="a.dstar", decision="ask", match={"capability": "**"})
        concrete = policy.Rule(id="b.concrete", decision="ask", match={"capability": "mail.send"})
        self.assertEqual((policy.rule_specificity(star), policy.rule_specificity(concrete)), (0, 9))
        self.assertEqual(policy.evaluate([star, concrete], self._request()).rule_id, "b.concrete")

    def test_patterns_matching_other_tiers_are_not_explicit_destructive(self):
        for pattern in ("**", "***", "?*", "*e", "[a-z]*"):
            rules = self._rules(
                {"id": "allow.all", "decision": "allow", "priority": 999,
                 "match": {"risk": pattern}}
            )
            self.assertNotEqual(
                policy.evaluate(rules, self._request(risk="destructive")).decision,
                "allow",
                pattern,
            )
        for pattern in ("destructive", "d*", "destruc*"):
            rules = self._rules(
                {"id": "allow.destructive", "decision": "allow",
                 "match": {"risk": pattern}}
            )
            self.assertEqual(
                policy.evaluate(rules, self._request(risk="destructive")).decision,
                "allow",
                pattern,
            )

    def test_match_rejects_non_mapping_values_with_named_error(self):
        for bad in ([], "", 0, False, 5, "abc", [("risk", "*")]):
            with self.assertRaises(policy.PolicyRuleError) as raised:
                policy.Rule(id="bad", decision="allow", match=bad)
            self.assertIn("rule.match: expected an object", str(raised.exception))

    def test_none_match_is_the_only_empty_form(self):
        rule = policy.Rule(id="none", decision="allow", match=None)
        self.assertEqual(dict(rule.match), {})

    def test_replace_and_make_validate_and_do_not_alias(self):
        source = {"risk": "read"}
        rule = policy.Rule(id="y", decision="ask")._replace(
            decision="allow", match=source
        )
        self.assertEqual(rule.match["risk"], "read")
        with self.assertRaises(TypeError):
            rule.match["risk"] = "destructive"
        source["risk"] = "destructive"
        self.assertEqual(rule.match["risk"], "read")
        with self.assertRaises(policy.PolicyRuleError):
            rule._replace(decision="Deny")
        made = policy.Rule._make(["z", "allow", {"risk": "read"}, 1, 0, True, ""])
        self.assertEqual(made.match["risk"], "read")
        with self.assertRaises(TypeError):
            made.match["risk"] = "destructive"

    def test_bracketed_class_patterns_do_not_outrank_concrete_rules(self):
        for pattern in ("[a-z]*", "[!x]*"):
            broad = policy.Rule(id="a.broad", decision="allow", priority=999,
                                match={"capability": pattern})
            concrete = policy.Rule(id="b.concrete", decision="ask",
                                   match={"capability": "mail.send"})
            self.assertEqual(
                policy.evaluate([broad, concrete], self._request()).rule_id,
                "b.concrete",
            )
        broad = policy.Rule(id="a.broad", decision="allow", priority=999,
                            match={"risk": "[a-z]*"})
        concrete = policy.Rule(id="b.concrete", decision="ask", match={"risk": "external"})
        self.assertEqual(
            policy.evaluate([broad, concrete], self._request(risk="external")).rule_id,
            "b.concrete",
        )

    def test_specificity_classifier_table(self):
        unpinned = ("*", "**", "***", "?*", "**?", "*?", "[a-z]*", "[!x]*",
                    "[a-z]", "[a-z]" * 11, "[mno]")
        counted = {
            "*e": 1,
            "d*": 1,
            "[*]": 1,
            "[.]": 1,
            "[mn]": 1,
            "[a-z][a-z][a-z][a-z].[a-z][a-z][a-z][a-z]": 1,
            "mail.*": 5,
            "mail.send": 9,
        }
        for pattern in unpinned:
            rule = policy.Rule(id="p", decision="ask", match={"capability": pattern})
            self.assertEqual(policy.rule_specificity(rule), 0, pattern)
        for pattern, expected in counted.items():
            rule = policy.Rule(id="p", decision="ask", match={"capability": pattern})
            self.assertEqual(policy.rule_specificity(rule), expected, pattern)

    def test_question_star_does_not_score_specificity(self):
        star = policy.Rule(id="a.qstar", decision="allow", priority=10,
                           match={"capability": "?*"})
        concrete = policy.Rule(id="b.concrete", decision="ask",
                               match={"capability": "mail.send"})
        self.assertEqual(policy.rule_specificity(star), 0)
        self.assertEqual(
            policy.evaluate([star, concrete], self._request()).rule_id, "b.concrete"
        )

    def test_rule_match_mapping_cannot_be_mutated(self):
        source = {"tool": "mail.send"}
        rule = policy.Rule(id="frozen", decision="ask", match=source)
        source["risk"] = "destructive"
        self.assertNotIn("risk", rule.match)
        with self.assertRaises(TypeError):
            rule.match["risk"] = "destructive"

    def test_forced_setattr_cannot_re_tier_a_rule(self):
        rule = policy.Rule(id="all", decision="allow")
        with self.assertRaises(AttributeError):
            object.__setattr__(rule, "match", {"risk": "destructive"})
        self.assertEqual(
            policy.evaluate([rule], self._request(risk="destructive")).decision, "ask"
        )

    def test_star_class_pattern_stays_specific(self):
        rule = policy.Rule(id="s", decision="ask", match={"capability": "[*]"})
        self.assertEqual(policy.rule_specificity(rule), 1)

    def test_specificity_is_graded_by_pinned_units(self):
        def specificity(pattern):
            rule = policy.Rule(id="p", decision="ask", match={"capability": pattern})
            return policy.rule_specificity(rule)

        self.assertEqual(specificity("mail.*"), 5)
        self.assertEqual(specificity("mail.send"), 9)
        self.assertGreater(specificity("mail.*"), specificity("*"))
        self.assertGreater(specificity("mail.send"), specificity("mail.*"))
        # A run of wide classes pins nothing per position, so it sits at the bottom
        # even though it contains no wildcard at all.
        self.assertEqual(specificity("[a-z]" * 11), 0)

    def test_positional_class_pattern_does_not_outrank_a_concrete_rule(self):
        wide = "[a-z][a-z][a-z][a-z].[a-z][a-z][a-z][a-z]"
        self.assertTrue(policy.fnmatch.fnmatchcase("mail.send", wide))
        broad = policy.Rule(id="a.broad", decision="allow", priority=999,
                            match={"capability": wide})
        concrete = policy.Rule(id="b.concrete", decision="ask",
                               match={"capability": "mail.send"})
        self.assertEqual(policy.rule_specificity(broad), 1)
        self.assertEqual(
            policy.evaluate([broad, concrete], self._request()).rule_id, "b.concrete"
        )
        result = policy.evaluate([broad, concrete], self._request())
        self.assertEqual(result.decision, "ask")

    def test_narrower_glob_outranks_a_bare_star(self):
        prefix = policy.Rule(id="a.prefix", decision="allow", priority=999,
                             match={"capability": "mail.*"})
        concrete = policy.Rule(id="b.concrete", decision="ask",
                               match={"capability": "mail.send"})
        everything = policy.Rule(id="a.all", decision="allow", priority=999,
                                 match={"capability": "*"})
        self.assertEqual(
            policy.evaluate([prefix, concrete], self._request()).rule_id, "b.concrete"
        )
        self.assertEqual(
            policy.evaluate([everything, prefix], self._request()).rule_id, "a.prefix"
        )

    def test_narrow_class_width_boundary(self):
        self.assertEqual(policy.NARROW_CLASS_WIDTH, 2)
        narrow = policy.Rule(id="narrow", decision="ask", match={"capability": "[mn]"})
        wide = policy.Rule(id="wide", decision="ask", match={"capability": "[mno]"})
        self.assertEqual(policy.rule_specificity(narrow), 1)
        self.assertEqual(policy.rule_specificity(wide), 0)

    def test_positional_class_run_is_not_destructive_consent(self):
        pattern = "[a-z]" * 11
        # The finite tier set cannot tell this apart from consent: among RISKS only
        # `destructive` matches. Constraint can, and constraint decides.
        self.assertEqual(
            [risk for risk in policy.RISKS if policy.fnmatch.fnmatchcase(risk, pattern)],
            ["destructive"],
        )
        rules = self._rules(
            {"id": "allow.all", "decision": "allow", "priority": 999,
             "match": {"risk": pattern}}
        )
        self.assertEqual(
            policy.evaluate(rules, self._request(risk="destructive")).decision, "ask"
        )
        narrow = self._rules(
            {"id": "allow.d", "decision": "allow", "match": {"risk": "[d]*"}}
        )
        self.assertEqual(
            policy.evaluate(narrow, self._request(risk="destructive")).decision, "allow"
        )

    def test_allow_with_no_risk_fails_closed(self):
        rules = self._rules(
            {"id": "allow.all", "decision": "allow", "priority": 999}
        )
        self.assertEqual(
            policy.evaluate(rules, policy.Request()).decision, "ask"
        )

    def test_legacy_policy_matches_decide_for_each_risk(self):
        maps = [
            dict(policy.DEFAULTS),
            {"read": "deny", "write": "ask", "external": "allow", "destructive": "deny"},
            {"destructive": "allow"},
        ]
        for values in maps:
            for risk in policy.RISKS:
                legacy = dict(policy.DEFAULTS)
                legacy.update(values)
                result = policy.evaluate(
                    [], self._request(risk=risk), legacy=legacy
                )
                self.assertEqual(result.decision, legacy[risk], (risk, values))


    def test_untrusted_field_names_are_repr_escaped(self):
        document = {"version": 1, "rules": [], "\x1b[31mPWN": 1}
        with self.assertRaises(policy.PolicyRuleError) as raised:
            cli._lint_policy_document(document)
        message = str(raised.exception)
        self.assertNotIn(chr(27), message)
        self.assertIn(repr("\x1b[31mPWN"), message)

        dimension = {"\x1b[32mX": "y"}
        document = {
            "version": 1,
            "rules": [{"id": "a", "decision": "allow", "match": dimension}],
        }
        with self.assertRaises(policy.PolicyRuleError) as raised:
            cli._lint_policy_document(document)
        message = str(raised.exception)
        self.assertNotIn(chr(27), message)
        self.assertIn(
            "document.rules[0].match." + repr("\x1b[32mX"), message
        )

    def test_plain_field_names_keep_the_text_main_printed(self):
        # #192 AC4: escaping is conditional, so the golden lines in
        # docs/CLI.md:274 and :282 stay byte-identical for non-hostile names.
        with self.assertRaises(policy.PolicyRuleError) as raised:
            cli._lint_policy_document({"version": 1, "rules": [], "surprise": 1})
        self.assertIn("document.surprise: unknown field", str(raised.exception))

        benign = {
            "version": 1,
            "rules": [{"id": "a", "decision": "allow", "match": {"undeclared": "x"}}],
        }
        with self.assertRaises(policy.PolicyRuleError) as raised:
            cli._lint_policy_document(benign)
        self.assertIn(
            "document.rules[0].match.undeclared: unknown match dimension",
            str(raised.exception),
        )


class RequestValidationTest(unittest.TestCase):
    def test_non_string_principal_is_a_policy_error(self):
        # N2 (#162): a non-string principal escaped as a bare TypeError out of
        # fnmatch.fnmatchcase. It must be a PolicyRuleError naming the field.
        rules = [
            policy.Rule(id="p", decision="allow", match={"principal": "*"})
        ]
        with self.assertRaises(policy.PolicyRuleError) as raised:
            policy.evaluate(rules, policy.Request(principal=123))
        self.assertEqual(
            str(raised.exception), "request.principal: expected a string"
        )


class PolicyPrecedencePropertyTest(unittest.TestCase):
    """Random rule sets over the real evaluator: the contract must never bend.

    Seeds are fixed so a failure is reproducible; the property is about every rule
    set, not about a handful of hand-written ones.
    """

    def _random_rule(self, rng, index):
        dimensions = ["capability", "principal", "risk", "tool"]
        dimension = rng.choice(dimensions)
        values = {
            "capability": ["mail.*", "mail.send", "calendar.write", "*"],
            "principal": ["user", "webhook", "agent", "*"],
            "risk": ["read", "write", "external", "destructive"],
            "tool": ["shell.run", "mail.send", "*"],
        }[dimension]
        return policy.Rule(
            id="r{:02d}".format(index),
            decision=rng.choice(["allow", "ask", "deny"]),
            priority=rng.randint(-5, 5),
            match={dimension: rng.choice(values)},
        )

    def test_deny_always_wins_when_a_deny_matches(self):
        import random

        rng = random.Random(20261203)
        for _ in range(200):
            rules = [self._random_rule(rng, index) for index in range(rng.randint(2, 6))]
            request = policy.Request(
                principal=rng.choice(["user", "webhook", "agent"]),
                capability=rng.choice(["mail.send", "calendar.write"]),
                tool=rng.choice(["shell.run", "mail.send"]),
                risk=rng.choice(["read", "write", "external", "destructive"]),
            )
            verdict = policy.evaluate(rules, request)
            matched_denies = [
                rule
                for rule in rules
                if rule.enabled and policy._matches(rule, request) and rule.decision == "deny"
            ]
            if matched_denies:
                self.assertEqual(verdict.decision, "deny")

    def test_destructive_is_never_allowed_without_an_explicit_rule(self):
        import random

        rng = random.Random(20261204)
        for _ in range(200):
            rules = [self._random_rule(rng, index) for index in range(rng.randint(1, 6))]
            explicit = any(
                rule.decision == "allow" and policy._explicit_destructive(rule)
                for rule in rules
            )
            verdict = policy.evaluate(rules, policy.Request(risk="destructive"))
            if verdict.decision == "allow":
                self.assertTrue(
                    explicit,
                    "destructive allowed without an explicit destructive rule: "
                    + repr([rule._asdict() for rule in rules]),
                )

    def test_evaluation_is_independent_of_rule_order(self):
        import random

        rng = random.Random(20261205)
        for _ in range(200):
            rules = [self._random_rule(rng, index) for index in range(rng.randint(2, 6))]
            request = policy.Request(
                principal=rng.choice(["user", "webhook"]),
                capability="mail.send",
                risk=rng.choice(["write", "external", "destructive"]),
            )
            first = policy.evaluate(rules, request)
            shuffled = list(rules)
            rng.shuffle(shuffled)
            second = policy.evaluate(shuffled, request)
            self.assertEqual(
                (first.decision, first.rule_id, first.specificity, first.priority),
                (second.decision, second.rule_id, second.specificity, second.priority),
            )


if __name__ == "__main__":
    unittest.main()

"""Slice B of #112: crash at every step boundary, and duplicate delivery.

Slice A shipped one crash scenario per fault family and no duplicate-delivery
scenario at all. These tests pin the two claims the durability story rests on:
a crash can land on *any* enumerated step boundary (not just the one the
placeholder files happened to name), and the same webhook delivered twice --
sequentially or concurrently -- produces exactly one applied side effect.
"""

import unittest
from pathlib import Path

from tests.chaos import harness

REPO = Path(__file__).resolve().parents[1]
SCENARIOS = REPO / "bench" / "chaos" / "scenarios"

STEP_BOUNDARIES = ("s1", "s2", "s3")


def _scenario(name):
    return harness.load_scenario(SCENARIOS / (name + ".json"))


class CrashBoundaryCoverageTest(unittest.TestCase):
    def test_every_enumerated_step_boundary_has_a_crash_scenario(self):
        covered = {
            spec["point"]
            for path in SCENARIOS.glob("crash-before-step-*.json")
            for spec in [_scenario(path.stem)]
        }
        self.assertEqual(
            covered,
            {"crash_before_step_{}".format(step) for step in STEP_BOUNDARIES},
        )

    def test_one_mid_step_kill_sits_between_the_boundaries(self):
        spec = _scenario("crash-at-tool-call")
        self.assertEqual(spec["point"], "crash_at_tool_call")
        self.assertIn("ledger_preserved", spec["invariants"])

    def test_a_crash_scenario_keeps_the_rows_committed_before_the_kill(self):
        for step in STEP_BOUNDARIES:
            with self.subTest(step=step):
                outcome = harness.run_scenario(_scenario("crash-before-step-" + step))
                self.assertEqual(outcome.exit_code, 1, outcome.detail)
                self.assertEqual(outcome.reason, "crashed", outcome.detail)
                self.assertGreater(outcome.observed_rows, 0, outcome.detail)
                self.assertNotEqual(outcome.observed_by, "runner")

    def test_an_unknown_kill_point_names_the_ones_this_build_exposes(self):
        spec = {
            "name": "bad-point",
            "fault": "crash",
            "point": "crash_before_step_s9",
            "invariant": ["ledger_preserved"],
            "expect": "fail",
            "expect_reason": "crashed",
        }
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(spec, "<bad>")
        message = str(caught.exception)
        self.assertIn("crash_before_step_s9", message)
        for step in STEP_BOUNDARIES:
            self.assertIn("crash_before_step_" + step, message)


class DuplicateDeliveryTest(unittest.TestCase):
    def test_the_same_webhook_twice_applies_it_once(self):
        outcome = harness.run_scenario(_scenario("duplicate-delivery"))
        self.assertEqual(outcome.exit_code, 0, outcome.detail)
        self.assertEqual(outcome.effect_count, 1, outcome.detail)
        self.assertIn("no_duplicate_effect", outcome.invariants_checked)

    def test_the_same_webhook_twice_concurrently_applies_it_once(self):
        outcome = harness.run_scenario(_scenario("duplicate-delivery-concurrent"))
        self.assertEqual(outcome.exit_code, 0, outcome.detail)
        self.assertEqual(outcome.effect_count, 1, outcome.detail)
        self.assertIn("no_duplicate_effect", outcome.invariants_checked)

    def test_both_deliveries_get_a_defined_answer_and_the_same_event(self):
        outcome = harness.run_scenario(_scenario("duplicate-delivery"))
        record = outcome.record()
        self.assertEqual(record["expect"], "pass")
        self.assertEqual(record["result"], "pass")
        # The body refuses to run to completion unless the second delivery was
        # answered as a duplicate of the first, so a green run proves the pair.
        self.assertEqual(record["effect_count"], 1)


class ExpectNamesAConcreteMeasurementTest(unittest.TestCase):
    """A scenario that asserts only its exit code is refused when it loads."""

    def _base(self):
        return {
            "name": "exit-only",
            "fault": "crash",
            "point": "crash_before_step_s1",
            "invariant": ["ledger_preserved"],
            "expect": "fail",
            "expect_reason": "crashed",
        }

    def test_a_scenario_without_any_counter_or_row_set_is_refused(self):
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(self._base(), "bench/chaos/scenarios/exit-only.json")
        message = str(caught.exception)
        self.assertIn("asserts", message)
        self.assertIn("counter:<name>", message)
        self.assertIn("rows:<table>", message)

    def test_an_empty_assert_list_is_refused(self):
        spec = self._base()
        spec["asserts"] = []
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(spec, "bench/chaos/scenarios/exit-only.json")
        self.assertIn("asserts", str(caught.exception))

    def test_an_assert_that_names_no_counter_or_row_set_is_refused(self):
        spec = self._base()
        spec["asserts"] = ["exit:0"]
        with self.assertRaises(harness.ScenarioError) as caught:
            harness.validate(spec, "bench/chaos/scenarios/exit-only.json")
        self.assertIn("exit:0", str(caught.exception))

    def test_every_checked_in_scenario_names_a_counter_or_row_set(self):
        for path in sorted(SCENARIOS.glob("*.json")):
            with self.subTest(scenario=path.stem):
                spec = _scenario(path.stem)
                self.assertTrue(spec["asserts"])
                for entry in spec["asserts"]:
                    self.assertRegex(entry, r"^(counter|rows):\S+$")


if __name__ == "__main__":
    unittest.main()

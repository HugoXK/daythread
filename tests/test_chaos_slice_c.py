"""Slice C of #112 (part 1): environment fault injectors and scenarios.

Clock jumps, a full disk, a dropped network retry, an expired lease, a relay
5xx and a torn write each have an injector, a scenario JSON and an invariant.
"""

import unittest
from pathlib import Path

from tests.chaos import harness

REPO = Path(__file__).resolve().parents[1]
SCENARIOS = REPO / "bench" / "chaos" / "scenarios"

SLICE_C = {
    "clock-jump-forward": ("clock", "clock_jump_sane"),
    "clock-jump-backward": ("clock", "clock_jump_sane"),
    "disk-full-write": ("disk", "disk_full_named"),
    "partial-write": ("partial", "partial_write_recovered"),
    "network-drop-retry": ("network", "retry_budget_respected"),
    "lease-expired": ("lease", "recovery_terminal"),
    "relay-5xx": ("relay", "relay_failure_named"),
}


def _scenario(name):
    return harness.load_scenario(SCENARIOS / (name + ".json"))


def _stub_spec(invariant, fault, point):
    return {
        "name": "stub",
        "fault": fault,
        "point": point,
        "invariant": [invariant],
        "expect": "pass",
        "asserts": ["rows:run_steps"],
    }


class ScenarioCoverageTest(unittest.TestCase):
    def test_each_slice_c_scenario_declares_its_fault_and_invariant(self):
        for name, (fault, invariant) in SLICE_C.items():
            with self.subTest(name=name):
                spec = _scenario(name)
                self.assertEqual(spec["name"], name)
                self.assertEqual(spec["fault"], fault)
                self.assertIn(invariant, spec["invariants"])
                self.assertTrue(spec["asserts"])
                self.assertTrue(spec["expect"] == "pass")

    def test_each_slice_c_scenario_passes_with_a_measured_recovery_time(self):
        for name in SLICE_C:
            with self.subTest(name=name):
                outcome = harness.run_scenario(_scenario(name))
                self.assertEqual(outcome.exit_code, 0, outcome.record())
                self.assertEqual(outcome.result, "pass")
                self.assertGreater(outcome.recovery_ms, 0.0)
                self.assertIsInstance(outcome.recovery_ms, float)

    def test_clock_jump_forward_marks_its_future_dated_row(self):
        outcome = harness.run_scenario(_scenario("clock-jump-forward"))
        self.assertEqual(outcome.marker, "clock-jump-+3600s")
        self.assertGreater(outcome.recovery_ms, 0.0)

    def test_partial_write_and_lease_recovery_times_are_measured_not_estimated(self):
        for name in ("partial-write", "lease-expired"):
            with self.subTest(name=name):
                outcome = harness.run_scenario(_scenario(name))
                self.assertGreater(outcome.recovery_ms, 0.0)
                # The measured recovery window is narrower than the whole run
                # (propose/approve happen before the timer starts).
                self.assertLess(
                    outcome.recovery_ms, outcome.duration * 1000.0, outcome.record()
                )

    def test_the_required_fault_families_are_all_covered(self):
        faults = {
            spec["fault"]
            for path in SCENARIOS.glob("*.json")
            for spec in [harness.load_scenario(path)]
        }
        for fault in ("clock", "disk", "network", "lease", "relay", "partial"):
            self.assertIn(fault, faults)


class MetaInvariantTest(unittest.TestCase):
    def test_an_unmarked_future_row_fails_the_clock_jump_invariant(self):
        def unmarked(ctx, handle):
            ctx.state.update(
                future_rows=["2999-01-01T00:00:00+00:00"],
                row_count=1,
                run_state="failed",
            )

        caught = harness.run_scenario(
            _stub_spec("clock_jump_sane", "clock", "clock_jump_forward"),
            work=unmarked,
            inject=False,
        )
        self.assertEqual(caught.exit_code, 4, caught.record())
        self.assertEqual(caught.invariant, "clock_jump_sane")
        self.assertIn("explicit marker", caught.detail)

        def marked(ctx, handle):
            unmarked(ctx, handle)
            ctx.state["marker"] = "clock-jump-+3600s"

        control = harness.run_scenario(
            _stub_spec("clock_jump_sane", "clock", "clock_jump_forward"),
            work=marked,
            inject=False,
        )
        self.assertEqual(control.exit_code, 0, control.record())

    def test_a_full_disk_reported_as_corruption_is_caught(self):
        def corrupt(ctx, handle):
            ctx.state.update(
                run_state="failed",
                error="sqlite corrupt: disk I/O error",
                integrity="ok",
            )

        caught = harness.run_scenario(
            _stub_spec("disk_full_named", "disk", "disk_full_write"),
            work=corrupt,
            inject=False,
        )
        self.assertEqual(caught.exit_code, 4, caught.record())
        self.assertEqual(caught.invariant, "disk_full_named")

        def full(ctx, handle):
            ctx.state.update(
                run_state="failed",
                error="OSError: [Errno 28] No space left on device",
                integrity="ok",
            )

        control = harness.run_scenario(
            _stub_spec("disk_full_named", "disk", "disk_full_write"),
            work=full,
            inject=False,
        )
        self.assertEqual(control.exit_code, 0, control.record())

    def test_an_exceeded_retry_budget_is_caught(self):
        def over(ctx, handle):
            ctx.state.update(attempts=3, connects=3, run_state="failed")

        caught = harness.run_scenario(
            _stub_spec("retry_budget_respected", "network", "network_drop_retry"),
            work=over,
            inject=False,
        )
        self.assertEqual(caught.exit_code, 4, caught.record())
        self.assertEqual(caught.invariant, "retry_budget_respected")
        self.assertIn("not honoured", caught.detail)




if __name__ == "__main__":
    unittest.main()

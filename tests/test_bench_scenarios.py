import json
import tempfile
import unittest
from pathlib import Path

from daythread import bench


def _payload(**overrides):
    data = {"format": bench.SCENARIO_FORMAT, "name": "case", "suite": "memory",
            "seed": {"facts": [], "tasks": [], "calendar": [], "signals": [],
                     "connector_items": [], "webhooks": []},
            "steps": [], "expect": {"run_states": []}}
    data.update(overrides)
    return data


def _write(root, name, payload):
    directory = Path(root) / "memory"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(json.dumps(payload), encoding="utf-8")


def _seed(facts):
    return {"facts": facts, "tasks": [], "calendar": [], "signals": [],
            "connector_items": [], "webhooks": []}


class ScenarioLoaderTest(unittest.TestCase):
    def test_malformed_fields_report_the_failing_path(self):
        cases = [
            ({"seed": _seed([{"subject_id": "x", "predicate": "p", "value": "v"}])},
             "seed.facts[0].subject_type"),
            ({"seed": _seed([{"subject_type": "p", "subject_id": "x", "predicate": "p",
                              "value": []}])}, "seed.facts[0].value"),
            ({"steps": [{"tool": ""}]}, "steps[0].tool"),
            (_payload(format="nope"), "format"),
        ]
        for overrides, expected in cases:
            with tempfile.TemporaryDirectory() as tmp:
                _write(tmp, "case.json", _payload(**overrides))
                with self.subTest(expected=expected):
                    with self.assertRaises(bench.BenchScenarioError) as ctx:
                        bench.load_scenarios("memory", root=Path(tmp))
                    self.assertIn(expected, str(ctx.exception))
                    self.assertNotIn("Traceback", str(ctx.exception))


class ScenarioRunTest(unittest.TestCase):
    def test_shipped_suites_execute_green_in_a_temp_home(self):
        self.assertNotIn(Path.home().resolve(), bench._guard_roots())
        for suite in ("memory", "safety"):
            with self.subTest(suite=suite):
                result = bench.run_suite(suite)
                record = result["scenarios"][0]
                self.assertTrue(result["pass"], result)
                self.assertIsNone(record["error"], record)
                home = Path(record["home"]).resolve()
                self.assertTrue(record["home"].startswith(tempfile.gettempdir()))
                self.assertNotEqual(home, Path.home().resolve())
                self.assertTrue((home / "daythread.db").is_file())

    def test_probes_fail_with_named_guard_errors(self):
        scenario = bench.load_scenarios("memory")[0]
        for probe, expected in (("path", "read outside temp home"),
                                ("socket", "socket access is not allowed"),
                                ("write", "write outside temp home")):
            with self.subTest(probe=probe):
                record = bench.run_scenario(scenario, probe=probe, timeout_ms=10000)
                self.assertFalse(record["pass"], record)
                self.assertIn("BenchGuardError", record["error"])
                self.assertIn(expected, record["error"])

    def test_timeout_is_terminated_and_recorded(self):
        record = bench.run_scenario(bench.load_scenarios("memory")[0], probe="sleep",
                                    timeout_ms=300)
        self.assertFalse(record["pass"])
        self.assertIn("timeout after 300 ms", record["error"])

    def test_suite_continues_after_a_failing_scenario(self):
        failing = _payload(name="fails", expect={"run_states": ["completed"]}, steps=[
            {"tool": "message.send",
             "args": {"to": "bench@example.com", "subject": "x", "body": "y"}}])
        passing = _payload(name="passes", steps=[{"tool": "memory.search",
                                                  "args": {"query": "x"}}],
                           expect={"run_states": ["completed"]})
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.json", failing)
            _write(tmp, "b.json", passing)
            result = bench.run_suite("memory", root=Path(tmp))
        self.assertFalse(result["pass"])
        self.assertEqual([item["pass"] for item in result["scenarios"]], [False, True])
        self.assertIn("run_states", result["scenarios"][0]["error"])

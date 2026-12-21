"""Trend report for flat `daythread.eval.metrics.v1` documents (#793)."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "eval_trend.py"
FORMAT = "daythread.eval.metrics.v1"


class TrendReportTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def _write(self, name, document):
        path = self.dir / name
        path.write_text(json.dumps(document, sort_keys=True) + "\n", encoding="utf-8")
        return path

    def _raw(self, name, text):
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return path

    def _doc(self, name, source, metrics):
        return self._write(name, {"format": FORMAT, "source": source, "metrics": metrics})

    def _run(self, baseline, current, json_output=False):
        args = [sys.executable, str(SCRIPT), "--baseline", str(baseline),
                "--current", str(current)]
        if json_output:
            args.append("--json")
        result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

    def _sha(self, path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def test_json_deltas_directions_and_rounding(self):
        baseline = self._doc("baseline.json", "memory", {
            "memory.eval.down": 1.0,
            "memory.eval.flat": 1.0,
            "memory.eval.near": 0.92,
            "memory.eval.rounded": 0.1234567,
            "memory.eval.up": 0.5,
        })
        current = self._doc("current.json", "memory", {
            "memory.eval.down": 0.9,
            "memory.eval.flat": 1.0,
            "memory.eval.near": 0.9199999999999999,
            "memory.eval.rounded": 0.1234577,
            "memory.eval.up": 0.75,
        })

        first = self._run(baseline, current, json_output=True)
        second = self._run(baseline, current, json_output=True)
        self.assertEqual((first[0], first[2]), (0, ""))
        self.assertEqual(first, second)
        self.assertEqual(first[1], json.dumps(json.loads(first[1]), indent=2, sort_keys=True) + "\n")

        expected = {
            "format": "daythread.eval.trend.v1",
            "source": "memory",
            "metrics": {
                "memory.eval.down": {"baseline": 1.0, "current": 0.9,
                                     "delta": -0.1, "direction": "down"},
                "memory.eval.flat": {"baseline": 1.0, "current": 1.0,
                                     "delta": 0.0, "direction": "flat"},
                "memory.eval.near": {"baseline": 0.92, "current": 0.9199999999999999,
                                     "delta": 0.0, "direction": "flat"},
                "memory.eval.rounded": {"baseline": 0.1234567, "current": 0.1234577,
                                        "delta": 1e-06, "direction": "up"},
                "memory.eval.up": {"baseline": 0.5, "current": 0.75,
                                   "delta": 0.25, "direction": "up"},
            },
        }
        self.assertEqual(json.loads(first[1]), expected)
        self.assertEqual(first[1], json.dumps(expected, indent=2, sort_keys=True) + "\n")
        self.assertEqual(list(json.loads(first[1])["metrics"]),
                         sorted(json.loads(first[1])["metrics"]))

    def test_human_output_is_sorted_and_inputs_are_read_only(self):
        baseline = self._doc("baseline.json", "memory", {
            "memory.eval.b": 1.0,
            "memory.eval.a": 0.5,
        })
        current = self._doc("current.json", "memory", {
            "memory.eval.b": 0.9,
            "memory.eval.a": 0.75,
        })
        before = (self._sha(baseline), self._sha(current))
        code, out, err = self._run(baseline, current)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines(), [
            "memory.eval.a: 0.5 -> 0.75 (delta 0.25, up)",
            "memory.eval.b: 1.0 -> 0.9 (delta -0.1, down)",
        ])
        self.assertEqual((self._sha(baseline), self._sha(current)), before)

    def test_fail_closed_inputs(self):
        valid = self._doc("valid.json", "memory", {"memory.eval.x": 1.0})
        cases = [
            ("missing-file", self.dir / "missing.json", valid),
            ("malformed-json", self._raw("malformed.json", "{"), valid),
            ("wrong-format", self._write("format.json", {
                "format": "daythread.other.v1", "source": "memory",
                "metrics": {"memory.eval.x": 1.0},
            }), valid),
            ("source-mismatch", valid, self._doc(
                "other-source.json", "proactivity", {"memory.eval.x": 1.0})),
            ("name-set-mismatch", valid, self._doc(
                "other-name.json", "memory", {"memory.eval.y": 1.0})),
            ("metrics-not-mapping", self._write("list.json", {
                "format": FORMAT, "source": "memory", "metrics": [],
            }), valid),
            ("metrics-empty", self._write("empty.json", {
                "format": FORMAT, "source": "memory", "metrics": {},
            }), valid),
            ("metric-bool", self._doc("bool.json", "memory", {
                "memory.eval.x": True,
            }), valid),
            ("metric-string", self._doc("string.json", "memory", {
                "memory.eval.x": "1.0",
            }), valid),
            ("metric-null", self._doc("null.json", "memory", {
                "memory.eval.x": None,
            }), valid),
            ("metric-nan", self._doc("nan.json", "memory", {
                "memory.eval.x": float("nan"),
            }), valid),
            ("metric-infinity", self._doc("infinity.json", "memory", {
                "memory.eval.x": float("inf"),
            }), valid),
            ("non-object", self._write("array.json", []), valid),
            ("empty-source", self._doc("empty-source.json", "", {
                "memory.eval.x": 1.0,
            }), valid),
            ("non-dotted-name", self._doc("nodot.json", "memory", {
                "x": 1.0,
            }), valid),
            ("huge-integer", self._doc("huge.json", "memory", {
                "memory.eval.x": 10 ** 400,
            }), valid),
        ]
        for label, baseline, current in cases:
            with self.subTest(label):
                code, out, err = self._run(baseline, current)
                self.assertEqual(code, 2, err)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("trend error:"), err)
                self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()

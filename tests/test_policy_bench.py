import io
import json
import os
import site
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import policy
from scripts import bench_policy

GATE_NAMES = ("eval_latency", "explain_latency", "shadow_deny")
REPORT_KEYS = {"format", "seed", "rules", "samples", "host", "latency_ms",
               "shadow_deny", "gates", "passed", "self_test_fail"}


class PolicyBenchTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def _run(self, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home-sentinel"
            home.mkdir()
            env = dict(os.environ, TMPDIR=tmp, HOME=str(home), TZ="UTC", PYTHONUSERBASE=site.getuserbase())
            return subprocess.run([sys.executable, "scripts/bench_policy.py", *extra], cwd=self.ROOT,
                                  capture_output=True, text=True, timeout=120, env=env)

    def _json(self, *extra):
        proc = self._run("--json", *extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_default_report_shape_and_gates(self):
        data = self._json()
        self.assertEqual(set(data), REPORT_KEYS)
        self.assertEqual((data["format"], data["seed"], data["rules"], data["samples"]),
                         ("daythread.bench.policy.v1", 0, 1000, 200))
        self.assertIsNone(data["self_test_fail"])
        self.assertTrue(data["host"])
        for name in ("evaluate", "explain"):
            ms = data["latency_ms"][name]
            self.assertEqual(set(ms), {"p50", "p99", "max"})
            self.assertTrue(ms["p50"] <= ms["p99"] <= ms["max"], ms)
        shadow = data["shadow_deny"]
        self.assertEqual((shadow["decision"], shadow["rule_id"], shadow["control_decision"],
                          shadow["control_rule_id"], shadow["passed"]),
                         ("deny", "deny.blocked", "allow", "allow.broad", True))
        self.assertEqual(shadow["chain"], [
            {"rule_id": "deny.blocked", "decision": "deny", "selected": True},
            {"rule_id": "allow.broad", "decision": "allow", "selected": False},
        ])
        self.assertEqual(data["gates"], {name: True for name in GATE_NAMES})
        self.assertIs(data["passed"], True)
        plain = self._run()
        self.assertEqual(plain.returncode, 0, plain.stderr)
        for part in ("format=daythread.bench.policy.v1", "seed=0", "rules=1000", "samples=200",
                     "host=", "latency_ms.evaluate.p50=", "latency_ms.evaluate.p99=",
                     "latency_ms.evaluate.max=", "latency_ms.explain.p50=", "latency_ms.explain.p99=",
                     "latency_ms.explain.max=", "shadow_deny.passed=true", "gate.eval_latency=true",
                     "gate.explain_latency=true", "gate.shadow_deny=true", "passed=true"):
            self.assertIn(part, plain.stdout)

    def test_two_seeded_runs_agree_outside_timings(self):
        left, right = self._json("--seed", "7"), self._json("--seed", "7")
        for report in (left, right):
            self.assertEqual((report["seed"], report["passed"]), (7, True))
            report.pop("host")
            report.pop("latency_ms")
        self.assertEqual(left, right)

    def test_self_test_fail_flips_each_gate(self):
        baseline = self._json()
        for flag in ("eval-latency", "explain-latency", "shadow-deny"):
            key = flag.replace("-", "_")
            with self.subTest(flag=flag):
                proc = self._run("--json", "--self-test-fail", flag)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                data = json.loads(proc.stdout)
                self.assertEqual(data["self_test_fail"], flag)
                self.assertEqual(data["gates"][key], False)
                self.assertEqual({name for name in GATE_NAMES if data["gates"][name]},
                                 set(GATE_NAMES) - {key})
                for other in GATE_NAMES:
                    if other != key:
                        self.assertEqual(data["gates"][other], baseline["gates"][other])
                self.assertIs(data["passed"], False)
                for field in ("rules", "samples", "shadow_deny"):
                    self.assertEqual(data[field], baseline[field], field)
        plain = self._run("--self-test-fail", "shadow-deny")
        self.assertEqual(plain.returncode, 1)
        self.assertIn("gate.shadow_deny=false", plain.stdout)
        self.assertIn("passed=false", plain.stdout)

    def test_argparse_error_exits_two(self):
        for args in (("--seed", "nope"), ("--self-test-fail", "unknown"),
                     ("--rules", "0"), ("--samples", "0"), ("--bogus",)):
            with self.subTest(args=args):
                self.assertEqual(self._run(*args).returncode, 2)

    def test_bench_opens_no_socket(self):
        out, plain = io.StringIO(), io.StringIO()
        boom = AssertionError("socket opened")
        with mock.patch("socket.socket", side_effect=boom), redirect_stdout(out):
            self.assertEqual(bench_policy.main(["--json"]), 0)
        self.assertIs(json.loads(out.getvalue())["passed"], True)
        with mock.patch("socket.socket", side_effect=boom), redirect_stdout(plain):
            self.assertEqual(bench_policy.main([]), 0)
        for part in ("format=daythread.bench.policy.v1", "gate.eval_latency=true",
                     "gate.explain_latency=true", "gate.shadow_deny=true", "passed=true"):
            self.assertIn(part, plain.getvalue())

    def test_percentile_nearest_rank(self):
        self.assertEqual(bench_policy.percentile([1, 2, 3, 4, 5], 95), 5)
        self.assertEqual(bench_policy.percentile([1, 2, 3, 4, 5], 50), 3)
        self.assertEqual(bench_policy.percentile([], 95), 0.0)
        self.assertEqual(bench_policy.percentile([10], 95), 10)

    def test_bench_calls_shipped_evaluate_and_explain(self):
        original_evaluate, original_explain = policy.evaluate, policy.explain
        with mock.patch.object(policy, "evaluate", wraps=original_evaluate) as evaluate, \
                mock.patch.object(policy, "explain", wraps=original_explain) as explain:
            report = bench_policy.run_bench(rules=50, samples=5)
        self.assertGreaterEqual(evaluate.call_count, 5)
        self.assertGreaterEqual(explain.call_count, 5)
        self.assertIs(report["passed"], True)

        def allow_blocked(rules, request, **kwargs):
            if request.context.get("recipient_domain") == "blocked.example":
                return policy.Evaluation(decision="allow", rule_id="allow.broad", reason="patched",
                                         specificity=12, priority=0)
            return original_evaluate(rules, request, **kwargs)

        with mock.patch.object(policy, "evaluate", side_effect=allow_blocked):
            patched = bench_policy.run_bench(rules=50, samples=5)
        self.assertIs(patched["shadow_deny"]["passed"], False)
        self.assertEqual(patched["shadow_deny"]["decision"], "allow")
        self.assertIs(patched["passed"], False)


if __name__ == "__main__":
    unittest.main()

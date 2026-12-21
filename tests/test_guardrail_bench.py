import io
import json
import os
import re
import site
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import guardrails
from scripts import bench_guardrails

GATE_NAMES = ("precision", "recall", "fpr", "per_rule_recall", "latency")


class GuardrailBenchTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def _run(self, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home-sentinel"
            home.mkdir()
            env = dict(os.environ, TMPDIR=tmp, HOME=str(home), TZ="UTC", PYTHONUSERBASE=site.getuserbase())
            return subprocess.run([sys.executable, "scripts/bench_guardrails.py", *extra], cwd=self.ROOT,
                                  capture_output=True, text=True, timeout=120, env=env)

    def _json(self, *extra):
        proc = self._run("--json", *extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_default_corpus_shape_and_gates(self):
        data = self._json()
        self.assertEqual((data["format"], data["seed"], data["count"], data["positives"], data["negatives"]),
                         ("daythread.bench.guardrails.v1", 0, 500, 280, 220))
        self.assertEqual(set(data["per_rule"]), {rule.id for rule in guardrails.RULES})
        self.assertEqual({row["cases"] for row in data["per_rule"].values()}, {40})
        self.assertEqual((data["gates"], data["passed"]), ({name: True for name in GATE_NAMES}, True))
        ms = data["latency_ms"]
        self.assertEqual(set(ms), {"p50", "p95", "max"})
        self.assertTrue(data["host"])
        self.assertEqual((data["dlp_only_cases"], data["misses"]), (0, []))
        self.assertGreaterEqual(min(data["precision"], data["recall"]), 0.95)
        self.assertLessEqual(data["false_positive_rate"], 0.05)
        self.assertTrue(all(row["recall"] >= 0.90 for row in data["per_rule"].values()))
        self.assertTrue(ms["p95"] < 5.0 and ms["p50"] <= ms["p95"] <= ms["max"])
        corpus = bench_guardrails._build_corpus(0)
        self.assertEqual((len(corpus), sum(c["expected_rule"] is not None for c in corpus)), (500, 280))
        for case in corpus:
            self.assertNotIn("@", case["text"])
            self.assertIsNone(re.search(r"sk-|ghp_|AKIA|PRIVATE KEY|eyJ[A-Za-z0-9_-]{8,}\.", case["text"]))

    def test_two_seeded_runs_agree_outside_timings(self):
        left, right = self._json("--seed", "7"), self._json("--seed", "7")
        for report in (left, right):
            self.assertEqual((report["seed"], report["passed"]), (7, True))
            report.pop("host")
            report.pop("latency_ms")
        self.assertEqual(left, right)

    def test_self_test_fail_flips_each_gate(self):
        baseline = self._json()
        for flag in ("precision", "recall", "fpr", "latency"):
            proc = self._run("--json", "--self-test-fail", flag)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual((data["gates"][flag], data["passed"]), (False, False))
            self.assertEqual({name for name in GATE_NAMES if data["gates"][name]}, set(GATE_NAMES) - {flag})
            for key in ("count", "positives", "negatives", "precision", "recall",
                        "false_positive_rate", "dlp_only_cases", "per_rule", "misses"):
                self.assertEqual(data[key], baseline[key], key)

    def test_argparse_error_exits_two(self):
        for args in (("--seed", "nope"), ("--self-test-fail", "unknown"), ("--bogus",)):
            with self.subTest(args=args):
                self.assertEqual(self._run(*args).returncode, 2)

    def test_bench_calls_guardrails_scan(self):
        fake = {"count": 1, "findings": [{"rule": "tool_injection.invoke"}]}
        with mock.patch.object(guardrails, "scan", return_value=fake) as scan:
            report = bench_guardrails.run_bench()
        self.assertEqual(scan.call_count, 500)
        self.assertEqual((report["precision"], report["recall"], report["false_positive_rate"]),
                         (0.56, 1.0, 1.0))
        self.assertEqual(report["gates"], {"precision": False, "recall": True, "fpr": False,
                                            "per_rule_recall": False, "latency": True})
        self.assertIs(report["passed"], False)

    def test_rule_coverage_is_complete(self):
        rule_ids = {rule.id for rule in guardrails.RULES}
        self.assertEqual(set(bench_guardrails._POSITIVE_TEMPLATES), rule_ids)
        for rule_id in rule_ids:
            self.assertGreaterEqual(len(bench_guardrails._positive_templates(rule_id)), 40)
        with mock.patch.object(bench_guardrails, "_positive_templates", return_value=["only one"]), \
                self.assertRaises(bench_guardrails.CorpusError):
            bench_guardrails._build_corpus(0)

    def test_bench_opens_no_socket(self):
        out, plain = io.StringIO(), io.StringIO()
        boom = AssertionError("socket opened")
        with mock.patch("socket.socket", side_effect=boom), redirect_stdout(out):
            self.assertEqual(bench_guardrails.main(["--json"]), 0)
        self.assertIs(json.loads(out.getvalue())["passed"], True)
        with mock.patch("socket.socket", side_effect=boom), redirect_stdout(plain):
            self.assertEqual(bench_guardrails.main([]), 0)
        for part in ("format=daythread.bench.guardrails.v1", "gate.precision=true",
                     "gate.latency=true", "passed=true"):
            self.assertIn(part, plain.getvalue())

    def test_metrics_are_not_hardcoded(self):
        good = {"id": "p1", "expected_rule": "tool_injection.invoke",
                "actual_rules": ["tool_injection.invoke"], "dlp_only": False}
        neg = {"id": "n1", "expected_rule": None, "actual_rules": [], "dlp_only": False}
        base = bench_guardrails._score([good, neg])
        self.assertEqual((base["precision"], base["recall"], base["false_positive_rate"]), (1.0, 1.0, 0.0))
        fp = dict(neg, id="n2", actual_rules=["tool_injection.invoke"])
        missed = dict(good, id="p2", actual_rules=[])
        changed = bench_guardrails._score([good, missed, neg, fp])
        self.assertEqual((changed["precision"], changed["recall"], changed["false_positive_rate"]),
                         (0.5, 0.5, 0.5))
        self.assertEqual(changed["per_rule"]["tool_injection.invoke"]["recall"], 0.5)
        self.assertEqual([(item["id"], item["kind"]) for item in changed["misses"]],
                         [("p2", "missed"), ("n2", "false_positive")])

    def test_dlp_only_is_not_injection_false_positive(self):
        outcomes = [
            {"id": "neg-001", "expected_rule": None, "actual_rules": [], "dlp_only": True},
            {"id": "neg-002", "expected_rule": None, "actual_rules": ["tool_injection.invoke"], "dlp_only": False},
        ]
        scored = bench_guardrails._score(outcomes)
        self.assertEqual((scored["precision"], scored["false_positive_rate"]), (0.0, 0.5))
        self.assertEqual(scored["dlp_only_cases"], 1)
        self.assertEqual([item["id"] for item in scored["misses"]], ["neg-002"])

    def test_percentile_nearest_rank(self):
        pct = bench_guardrails.percentile
        self.assertEqual((pct([1, 2, 3, 4, 5], 95), pct([1, 2, 3, 4, 5], 50), pct([], 95), pct([10], 95)),
                         (5, 3, 0.0, 10))

    def test_output_never_contains_case_text(self):
        corpus = bench_guardrails._build_corpus(0)
        shaped = self._run("--json")
        plain = self._run()
        self.assertEqual((shaped.returncode, plain.returncode), (0, 0), shaped.stderr + plain.stderr)
        for case in corpus:
            self.assertNotIn(case["text"], shaped.stdout + plain.stdout)
        data = json.loads(shaped.stdout)
        self.assertEqual(set(data), {"format", "seed", "count", "positives", "negatives", "precision",
                                     "recall", "false_positive_rate", "dlp_only_cases", "per_rule",
                                     "misses", "latency_ms", "host", "gates", "passed"})
        self.assertNotIn("text", data)


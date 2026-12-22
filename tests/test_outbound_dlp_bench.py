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

from daythread import dlp, outbound
from scripts import bench_outbound_dlp as bench

GATES = ("leaks", "precision", "recall", "fpr", "per_kind_recall", "outbound", "latency")
REPORT_KEYS = {"format", "seed", "count", "classes", "positives", "negatives", "precision", "recall", "false_positive_rate", "leaks", "outbound_leaks", "outbound_mismatches", "outbound_checked", "per_kind", "misses", "mismatches", "latency_ms", "host", "gates", "passed"}
METRIC_KEYS = ("count", "classes", "positives", "negatives", "precision", "recall", "false_positive_rate", "leaks", "outbound_leaks", "outbound_mismatches", "outbound_checked", "per_kind", "misses", "mismatches")


class OutboundDlpBenchTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def _run(self, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home-sentinel"
            home.mkdir()
            env = dict(os.environ, TMPDIR=tmp, HOME=str(home), TZ="UTC", PYTHONUSERBASE=site.getuserbase())
            return subprocess.run([sys.executable, "scripts/bench_outbound_dlp.py", *extra], cwd=self.ROOT, capture_output=True, text=True, timeout=120, env=env)

    def _json(self, *extra):
        proc = self._run("--json", *extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_default_corpus_shape_and_gates(self):
        data = self._json()
        self.assertEqual(set(data), REPORT_KEYS)
        self.assertEqual((data["format"], data["seed"], data["count"]), (bench.FORMAT, 0, 200))
        self.assertEqual(data["classes"], {"benign": 80, "secret": 60, "homograph": 30, "encoded": 30})
        self.assertEqual((data["positives"], data["negatives"], data["outbound_checked"]), (75, 125, 200))
        self.assertEqual(set(data["per_kind"]), set(bench.KINDS))
        self.assertEqual(sum(row["cases"] for row in data["per_kind"].values()), 75)
        self.assertTrue(all(row["recall"] >= 0.90 and row["recalled"] <= row["cases"] for row in data["per_kind"].values()))
        self.assertEqual((data["gates"], data["passed"]), ({name: True for name in GATES}, True))
        self.assertEqual((data["leaks"], data["outbound_leaks"], data["outbound_mismatches"], data["misses"], data["mismatches"]), (0, 0, 0, [], []))
        self.assertTrue(min(data["precision"], data["recall"]) >= 0.95 and data["false_positive_rate"] < 0.02)
        ms = data["latency_ms"]
        self.assertEqual(set(ms), {"p50", "p95", "max"})
        self.assertTrue(ms["p95"] < 5.0 and ms["p50"] <= ms["p95"] <= ms["max"] and data["host"])
        corpus = bench._build_corpus(0)
        self.assertEqual(len(corpus), 200)
        self.assertEqual({k: sum(c["class"] == k for c in corpus) for k in data["classes"]}, data["classes"])
        self.assertEqual(sum(bool(c["expected_kinds"]) for c in corpus), 75)

    def test_two_seeded_runs_agree_outside_timings(self):
        left, right = self._json("--seed", "7"), self._json("--seed", "7")
        for report in (left, right):
            self.assertEqual((report["seed"], report["passed"]), (7, True))
            report.pop("host")
            report.pop("latency_ms")
        self.assertEqual(left, right)
        a, b = bench._build_corpus(0), bench._build_corpus(7)
        for corpus in (a, b):
            self.assertEqual({k: sum(c["class"] == k for c in corpus) for k in bench.CLASS_COUNTS}, bench.CLASS_COUNTS)
            self.assertEqual(sum(bool(c["expected_kinds"]) for c in corpus), 75)
        self.assertEqual([c["id"] for c in a], [c["id"] for c in b])
        self.assertEqual(sorted((c["class"], c["text"], c["target"]["value"], tuple(c["expected_kinds"]), c["expected_decision"]) for c in a), sorted((c["class"], c["text"], c["target"]["value"], tuple(c["expected_kinds"]), c["expected_decision"]) for c in b))
        self.assertNotEqual([(c["id"], c["text"], c["target"]["value"]) for c in a], [(c["id"], c["text"], c["target"]["value"]) for c in b])

    def test_self_test_fail_flips_each_gate(self):
        baseline = self._json()
        for flag in GATES:
            with self.subTest(flag=flag):
                proc, plain = self._run("--json", "--self-test-fail", flag), self._run("--self-test-fail", flag)
                self.assertEqual((proc.returncode, plain.returncode), (1, 1), proc.stderr + plain.stderr)
                data = json.loads(proc.stdout)
                self.assertEqual((data["gates"][flag], data["passed"]), (False, False))
                self.assertEqual({name for name in GATES if data["gates"][name]}, set(GATES) - {flag})
                self.assertEqual([data[key] for key in METRIC_KEYS], [baseline[key] for key in METRIC_KEYS])
                self.assertIn("gate.{}=".format(flag) + "false", plain.stdout.splitlines())

    def test_argparse_error_exits_two(self):
        for args in (("--seed", "nope"), ("--self-test-fail", "unknown"), ("--bogus",)):
            with self.subTest(args=args):
                self.assertEqual(self._run(*args).returncode, 2)

    def test_bench_calls_real_modules_and_metrics_are_measured(self):
        with mock.patch.object(dlp, "scan", return_value={"count": 0, "findings": []}) as scan:
            report = bench.run_bench()
        self.assertEqual((scan.call_count, report["recall"]), (200, 0.0))
        self.assertEqual((report["gates"]["recall"], report["gates"]["per_kind_recall"]), (False, False))
        self.assertIs(report["passed"], False)
        allow = {"decision": "allow", "target": "", "reason": "stub", "matched": None}
        with mock.patch.object(outbound, "classify", return_value=allow) as classify:
            report = bench.run_bench()
        self.assertEqual((classify.call_count, report["outbound_checked"]), (200, 200))
        self.assertGreater(report["outbound_mismatches"], 0)
        self.assertGreater(report["outbound_leaks"], 0)
        self.assertIs(report["gates"]["outbound"], False)

    def test_bench_opens_no_socket(self):
        out, plain, boom = io.StringIO(), io.StringIO(), AssertionError("socket opened")
        with mock.patch("socket.socket", side_effect=boom), redirect_stdout(out):
            self.assertEqual(bench.main(["--json"]), 0)
        with mock.patch("socket.socket", side_effect=boom), redirect_stdout(plain):
            self.assertEqual(bench.main([]), 0)
        self.assertIs(json.loads(out.getvalue())["passed"], True)
        lines = plain.getvalue().splitlines()
        self.assertIn("format=daythread.bench.outbound_dlp.v1", lines[0])
        self.assertTrue(all("gate.{}=".format(name) + "true" in lines for name in GATES))
        self.assertIn("passed=true", lines)

    def test_output_never_contains_payload_text_or_secrets_and_report_schema(self):
        corpus, shaped, plain = bench._build_corpus(0), self._run("--json"), self._run()
        self.assertEqual((shaped.returncode, plain.returncode), (0, 0), shaped.stderr + plain.stderr)
        output, data = shaped.stdout + plain.stdout, json.loads(shaped.stdout)
        self.assertEqual(set(data), REPORT_KEYS)
        for case in corpus:
            self.assertNotIn(case["text"], output)
            self.assertNotIn(case["target"]["value"], output)
            for secret in case.get("secret_values", []):
                self.assertNotIn(secret, output)
        with mock.patch.object(dlp, "redact", side_effect=lambda text, findings=None: text):
            leaked = bench.run_bench()
        self.assertGreater(leaked["leaks"], 0)
        self.assertIs(leaked["gates"]["leaks"], False)

    def test_percentile_nearest_rank(self):
        pct = bench.percentile
        self.assertEqual((pct(list(range(1, 101)), 95), pct(list(range(1, 21)), 95), pct([1, 2, 3, 4, 5], 50), pct([], 95), pct([10], 95)), (95, 19, 3, 0.0, 10))

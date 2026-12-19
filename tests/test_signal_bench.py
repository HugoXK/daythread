import io
import json
import os
import site
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest import mock

from daythread import obs, proactivity
from daythread.db import connect, init_db, set_setting
from scripts import bench_signals

NOW = bench_signals.NOW


class SignalBenchTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.home = self.tmp / "home-sentinel"
        self.home.mkdir()
        self.env = dict(os.environ, TMPDIR=str(self.tmp), HOME=str(self.home), TZ="UTC",
                        PYTHONUSERBASE=site.getuserbase())

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run(self, *extra):
        return subprocess.run(
            [sys.executable, "scripts/bench_signals.py", *extra],
            cwd=self.ROOT, capture_output=True, text=True, timeout=120, env=self.env)

    def _json(self, *extra):
        proc = self._run("--json", *extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def _conn(self, name):
        conn = connect(self.tmp / name)
        init_db(conn)
        return conn

    def test_default_count_and_gate_shape(self):
        data = self._json()
        self.assertEqual((data["format"], data["seed"], data["count"]),
                         ("daythread.bench.signals.v1", 0, 10000))
        self.assertTrue(data["host"])
        self.assertEqual(data["dedupe"], {"sampled": 1000, "matched": 1000, "rate": 1.0})
        self.assertEqual(data["queue"], {"cap": 1000, "full_after": 1000, "refused": True})
        self.assertEqual(set(data["gates"]), {"latency", "dedupe", "queue"})
        self.assertTrue(all(data["gates"].values()))
        self.assertIs(data["passed"], True)
        ms = data["ingest_ms"]
        self.assertEqual(set(ms), {"p50", "p95", "max"})
        self.assertLess(ms["p95"], 20.0)
        self.assertLessEqual(ms["p50"], ms["p95"])
        self.assertLessEqual(ms["p95"], ms["max"])
        self.assertEqual(list(self.home.iterdir()), [])

    def test_two_runs_agree_outside_timings(self):
        left = self._json("--seed", "7", "--count", "250")
        right = self._json("--seed", "7", "--count", "250")
        for report in (left, right):
            self.assertEqual((report["seed"], report["count"]), (7, 250))
            self.assertIs(report["passed"], True)
        left_ms, right_ms = left.pop("ingest_ms"), right.pop("ingest_ms")
        self.assertEqual(left, right)
        self.assertEqual(set(left_ms), {"p50", "p95", "max"})
        self.assertEqual(set(right_ms), {"p50", "p95", "max"})

    def test_self_test_fail_flips_each_gate(self):
        baseline = self._json("--count", "50")
        self.assertIs(baseline["passed"], True)
        for flag in ("latency", "dedupe", "queue"):
            proc = self._run("--json", "--count", "50", "--self-test-fail", flag)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertIs(data["gates"][flag], False)
            self.assertIs(data["passed"], False)
            for other in ("latency", "dedupe", "queue"):
                if other != flag:
                    self.assertIs(data["gates"][other], True, other)
            self.assertEqual((data["dedupe"], data["queue"]), (baseline["dedupe"], baseline["queue"]))

    def test_argparse_errors_exit_two(self):
        cases = (("--seed", "not-an-int"), ("--count", "0"), ("--count", "-5"),
                 ("--count", "abc"), ("--self-test-fail", "unknown"))
        for args in cases:
            with self.subTest(args=args):
                self.assertEqual(self._run(*args).returncode, 2)

    def test_bench_ingests_through_proactivity(self):
        specs = bench_signals._specs(0, 25)
        with closing(self._conn("timed.db")) as conn:
            set_setting(conn, "proactivity.signal_queue_max", "1000")
            with mock.patch.object(proactivity, "ingest_signal",
                                   wraps=proactivity.ingest_signal) as spy:
                ids, samples = bench_signals._timed_ingest(conn, specs, NOW)
                self.assertEqual(spy.call_count, 25)
            self.assertEqual((len(set(ids)), len(samples)), (25, 25))
            self.assertEqual(bench_signals._counts(conn)[0], 25)
            self.assertEqual(obs.snapshot(conn)["signals.ingested"], 25)

    def test_bench_opens_no_socket(self):
        out, plain = io.StringIO(), io.StringIO()
        boom = AssertionError("socket opened")
        with mock.patch("socket.socket", side_effect=boom), \
                mock.patch.dict(os.environ, {"TMPDIR": str(self.tmp), "HOME": str(self.home)}), \
                mock.patch.object(tempfile, "tempdir", None), redirect_stdout(out):
            self.assertEqual(bench_signals.main(["--count", "100", "--json"]), 0)
        self.assertIs(json.loads(out.getvalue())["passed"], True)
        self.assertEqual(list(self.home.iterdir()), [])
        with mock.patch("socket.socket", side_effect=boom), redirect_stdout(plain):
            self.assertEqual(bench_signals.main(["--count", "20"]), 0)
        for part in ("format=daythread.bench.signals.v1", "gate.latency=true",
                     "gate.dedupe=true", "gate.queue=true", "passed=true"):
            self.assertIn(part, plain.getvalue())

    def test_dedupe_gate_can_fail(self):
        proc = self._run("--json", "--seed", "7", "--count", "250", "--self-test-fail", "dedupe")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["gates"], {"latency": True, "dedupe": False, "queue": True})
        self.assertIs(data["passed"], False)
        self.assertEqual(data["dedupe"], {"sampled": 250, "matched": 250, "rate": 1.0})

    def test_dedupe_sample_returns_same_ids(self):
        specs = bench_signals._specs(0, 4)
        with closing(self._conn("dedupe.db")) as conn:
            set_setting(conn, "proactivity.signal_queue_max", "100")
            ids, _ = bench_signals._timed_ingest(conn, specs, NOW)
            again = proactivity.ingest_signal(
                conn, specs[0]["source"], specs[0]["kind"], specs[0]["payload"],
                dedupe_key=specs[0]["dedupe_key"], taint="trusted", now=NOW + timedelta(seconds=1))
            self.assertEqual(again["id"], ids[0])
            self.assertEqual(bench_signals._counts(conn)[0], 4)
            self.assertEqual(obs.snapshot(conn)["signals.duplicates"], 1)
            sampled, matched = bench_signals._reingest_sample(
                conn, specs, ids, seed=0, sample_size=4, now=NOW + timedelta(seconds=1))
            self.assertEqual((sampled, matched), (4, 4))
            self.assertEqual(bench_signals._counts(conn)[0], 4)

    def test_queue_cap_refusal_leaves_rows_unchanged(self):
        with closing(self._conn("queue.db")) as conn:
            detail = bench_signals._queue_probe(conn)
            self.assertTrue(detail["ok"])
            self.assertEqual((detail["cap"], detail["full_after"]), (1000, 1000))
            self.assertTrue(detail["refused"])
            self.assertEqual(detail["message"], "signal queue is full; retry after drain")
            self.assertEqual((detail["pending_before"], detail["pending_after"]), (1000, 1000))
            self.assertEqual((detail["total_before"], detail["total_after"], detail["listed"]),
                             (1000, 1000, 1000))

    def test_percentile_nearest_rank(self):
        self.assertEqual(bench_signals.percentile([1, 2, 3, 4, 5], 95), 5)
        self.assertEqual(bench_signals.percentile([1, 2, 3, 4, 5], 50), 3)
        self.assertEqual(bench_signals.percentile([], 95), 0.0)
        self.assertEqual(bench_signals.percentile([10], 95), 10)


if __name__ == "__main__":
    unittest.main()

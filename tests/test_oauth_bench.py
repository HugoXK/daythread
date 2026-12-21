import json
import os
import site
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from daythread import connectors
from daythread.db import connect, init_db, set_setting
from scripts import bench_oauth

METRICS = {"leaks": "token_leaks", "rotation": "rotation_ok", "reuse": "reuse_detected"}


class OAuthBenchTest(unittest.TestCase):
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
            [sys.executable, "scripts/bench_oauth.py", *extra],
            cwd=self.ROOT, capture_output=True, text=True, timeout=120, env=self.env)

    def _json(self, *extra):
        proc = self._run("--json", *extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_bench_passes_all_gates_and_exits_zero(self):
        data = self._json()
        self.assertEqual(data["format"], "daythread.oauth.bench.v1")
        self.assertEqual((data["seed"], data["cycles"]), (0, 100))
        self.assertIs(data["passed"], True)
        self.assertIsNone(data["self_test_fail"])
        g = data["gates"]
        self.assertIs(g["latency"]["pass"], True)
        self.assertLess(g["latency"]["p95_ms"], 100.0)
        self.assertEqual(g["latency"]["limit_ms"], 100.0)
        self.assertEqual(g["leaks"], {"pass": True, "token_leaks": 0})
        self.assertEqual(g["rotation"], {"pass": True, "rotation_ok": 100})
        self.assertEqual(g["reuse"], {"pass": True, "reuse_detected": 1})
        plain = self._run()
        self.assertEqual(plain.returncode, 0, plain.stderr)
        for part in ["{}: pass=true".format(g) for g in ("latency", "leaks", "rotation", "reuse")] + ["verdict: passed=true"]:
            self.assertIn(part, plain.stdout)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_bench_same_seed_report_is_deterministic_except_timing(self):
        left, right = self._json("--seed", "0"), self._json("--seed", "0")
        for report in (left, right):
            self.assertIs(report["passed"], True)
            report["gates"]["latency"].pop("p95_ms")
        self.assertEqual(left, right)

    def test_bench_self_test_fail_each_gate_exits_one(self):
        baseline = self._json()
        for flag in ("latency", "leaks", "rotation", "reuse"):
            with self.subTest(flag=flag):
                proc = self._run("--json", "--self-test-fail", flag)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                data = json.loads(proc.stdout)
                self.assertEqual((data["passed"], data["self_test_fail"]), (False, flag))
                self.assertIs(data["gates"][flag]["pass"], False)
                for gate in ("latency", "leaks", "rotation", "reuse"):
                    if gate != flag:
                        self.assertIs(data["gates"][gate]["pass"], True, gate)
                        if gate != "latency":
                            self.assertEqual(data["gates"][gate][METRICS[gate]],
                                             baseline["gates"][gate][METRICS[gate]], gate)
                if flag == "latency":
                    self.assertLess(data["gates"]["latency"]["p95_ms"], 100.0)
                else:
                    self.assertEqual(data["gates"][flag][METRICS[flag]],
                                     baseline["gates"][flag][METRICS[flag]])
        self.assertEqual(self._run("--self-test-fail", "bogus").returncode, 2)

    def test_bench_reports_no_token_values_in_output_or_logs(self):
        proc = self._run("--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["gates"]["leaks"]["token_leaks"], 0)
        plain = self._run()
        self.assertEqual(plain.returncode, 0, plain.stderr)
        for output in (proc.stdout + proc.stderr, plain.stdout + plain.stderr):
            self.assertNotIn("access-token-", output)
            self.assertNotIn("refresh-token-", output)

    def test_bench_uses_fake_opener_and_no_network(self):
        with mock.patch.dict(os.environ, {"TMPDIR": str(self.tmp), "HOME": str(self.home)}), \
                mock.patch("tempfile.tempdir", None), \
                mock.patch("daythread.net.fetch", side_effect=AssertionError("network")), \
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")), \
                mock.patch("socket.socket", side_effect=AssertionError("socket")):
            report = bench_oauth.run_bench(seed=0)
        self.assertIs(report["passed"], True)
        self.assertIsNone(report["self_test_fail"])
        self.assertEqual(list(self.home.iterdir()), [])

    def test_bench_reuse_probe_disconnects_and_audits(self):
        home = self.tmp / "reuse"
        home.mkdir()
        conn = connect(home / "oauth-bench.db")
        try:
            init_db(conn)
            set_setting(conn, "oauth.google.client_id", "bench-google-client-id")
            spec = connectors.get_connector(bench_oauth.CONNECTOR_ID)
            store, past = bench_oauth._seed(conn, home, bench_oauth._nonce(0))
            cycle1 = store.load(bench_oauth.CONNECTOR_ID)
            endpoint = bench_oauth.RotatingFakeEndpoint(0)
            samples, rotation_ok = bench_oauth._run_cycles(
                conn, spec, home, store, endpoint, past)
            self.assertEqual((len(samples), rotation_ok), (100, 100))
            self.assertEqual((endpoint.verified, endpoint.mismatches), (100, 0))
            self.assertEqual(bench_oauth._reuse_probe(conn, spec, home, store, cycle1), 1)
            row = conn.execute("SELECT status, error, token_ref FROM connectors WHERE id = ?",
                               (bench_oauth.CONNECTOR_ID,)).fetchone()
            self.assertEqual((row["status"], row["token_ref"]), ("disconnected", None))
            self.assertIn("version 1", row["error"])
            self.assertIn("version 101", row["error"])
            self.assertIsNone(store.load(bench_oauth.CONNECTOR_ID))
            audit = conn.execute("SELECT detail FROM audit WHERE action = 'connector.token_reused'").fetchall()
            self.assertEqual(len(audit), 1)
            detail = json.loads(audit[0]["detail"])
            self.assertEqual((detail["presented_version"], detail["stored_version"]), (1, 101))
        finally:
            conn.close()

    def test_fake_endpoint_rejects_replayed_refresh_token(self):
        endpoint = bench_oauth.RotatingFakeEndpoint(seed=0)
        old = endpoint.expected_refresh
        def req(value):
            return mock.Mock(data=urllib.parse.urlencode({"refresh_token": value}).encode("utf-8"))
        endpoint(req(old))
        self.assertEqual((endpoint.verified, endpoint.mismatches), (1, 0))
        endpoint(req(old))
        self.assertEqual((endpoint.verified, endpoint.mismatches), (1, 1))


if __name__ == "__main__":
    unittest.main()

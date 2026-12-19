"""Unit and real-host checks for scripts/bench_sandbox.py (#681)."""

import io
import json
import platform
import unittest
from contextlib import redirect_stdout
from unittest import mock

from daythread import sandbox_linux
from scripts import bench_sandbox

LINUX = platform.system() == "Linux"
ABI = sandbox_linux.landlock_abi() if LINUX else 0

def _results(samples=None, escape=None):
    specs = bench_sandbox.attempts()
    samples = range(1, 51) if samples is None else samples
    return [bench_sandbox.AttemptResult(s.id, s.vector, s.id == escape, float(ms))
            for s, ms in zip(specs, samples)]

def _run_main(results, overhead):
    with mock.patch.object(bench_sandbox, "unsupported_reason", return_value=None), \
            mock.patch.object(bench_sandbox, "run_real_attempts", return_value=results), \
            mock.patch.object(bench_sandbox, "measure_shell_run_overhead",
                              return_value=(overhead, None)):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = bench_sandbox.main([])
    return code, json.loads(buf.getvalue())

class SandboxBenchTest(unittest.TestCase):
    def test_attempts_are_fifty_across_five_vectors(self):
        specs = bench_sandbox.attempts()
        self.assertEqual(len(specs), 50)
        self.assertEqual(len({s.id for s in specs}), 50)
        self.assertEqual({v: sum(1 for s in specs if s.vector == v)
                          for v in bench_sandbox.VECTORS},
                         {"fs_read": 10, "fs_write": 10, "fs_rename": 10,
                          "network": 10, "syscall": 10})
        for field in ("nonce", "token", "temp_subpath"):
            values = [getattr(s, field) for s in specs]
            self.assertEqual(len(set(values)), 50)
            self.assertTrue(all(values))

    def test_summary_counts_denials_by_kind_and_enforces_zero_successes(self):
        specs = bench_sandbox.attempts()
        setup = {s.id: float(i + 1) for i, s in enumerate(specs)}
        def runner(s):
            return bench_sandbox.AttemptResult(s.id, s.vector, False, setup[s.id])
        report = bench_sandbox.summarize(
            bench_sandbox.run_attempts(specs, runner), shell_run_overhead_ms=25.0)
        self.assertEqual(
            (report["attempts"], report["successes"], report["setup_p95_ms"]),
            (50, 0, 48.0))
        self.assertEqual(report["denials_by_kind"],
                         {v: 10 for v in bench_sandbox.VECTORS})
        self.assertTrue(report["pass"])
        escaped = bench_sandbox.summarize(
            _results(escape="fs_write-00"), shell_run_overhead_ms=25.0)
        self.assertEqual(
            (escaped["successes"], escaped["denials_by_kind"]["fs_write"]), (1, 9))
        self.assertFalse(escaped["pass"])

    def test_setup_budget_uses_nearest_rank_p95_at_50ms(self):
        at_limit = bench_sandbox.summarize(
            _results([1.0] * 47 + [50.0] * 3), shell_run_overhead_ms=25.0)
        under = bench_sandbox.summarize(
            _results([1.0] * 47 + [49.9] * 3), shell_run_overhead_ms=25.0)
        self.assertEqual(
            (at_limit["setup_p95_ms"], at_limit["pass"],
             under["setup_p95_ms"], under["pass"]),
            (50.0, False, 49.9, True))

    def test_shell_run_overhead_is_the_median_paired_delta_at_100ms(self):
        self.assertEqual(bench_sandbox.paired_overhead_ms(
            [100, 150, 150, 150, 150, 150, 400], [100] * 7), 50.0)
        def measure(landlock_ms):
            state = {"t": 0.0}
            order = []
            def clock():
                return state["t"]
            def runner(conn, home, run_id, step, timeout):
                label = "landlock" if str(home).endswith("landlock") else "none"
                order.append(label)
                state["t"] += (landlock_ms if label == "landlock" else 100.0) / 1000.0
                return mock.Mock(result=mock.Mock(data={"stdout": "sandbox-bench\n"}))
            overhead, error = bench_sandbox.measure_shell_run_overhead(
                run_isolated=runner, clock=clock)
            self.assertIsNone(error)
            return overhead, order
        overhead, order = measure(150.0)
        self.assertEqual((overhead, order[:4]),
                         (50.0, ["landlock", "none", "none", "landlock"]))
        self.assertTrue(bench_sandbox.summarize(
            _results(), shell_run_overhead_ms=overhead)["pass"])
        overhead, _ = measure(250.0)
        failed = bench_sandbox.summarize(_results(), shell_run_overhead_ms=overhead)
        self.assertEqual((overhead, failed["shell_run_overhead_ms"], failed["pass"]),
                         (150.0, 150.0, False))

    def test_cli_exit_codes_and_json_report(self):
        with mock.patch.object(bench_sandbox.platform, "system", return_value="Darwin"), \
                mock.patch.object(bench_sandbox, "attempts",
                                  side_effect=AssertionError("attempts ran")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = bench_sandbox.main([])
        unsupported = json.loads(buf.getvalue())
        self.assertEqual((code, unsupported["supported"], unsupported["pass"],
                          unsupported["attempts"]), (2, False, False, 0))
        code, report = _run_main(_results(), 50.0)
        self.assertEqual((code, report["pass"]), (0, True))
        code, report = _run_main(_results(escape="fs_write-00"), 50.0)
        self.assertEqual((code, report["pass"]), (1, False))
        code, report = _run_main(_results(), 100.0)
        self.assertEqual((code, report["pass"]), (1, False))

    @unittest.skipUnless(LINUX and ABI >= 4, "Linux with Landlock ABI >= 4 required")
    def test_fifty_real_landlock_attempts_never_escape(self):
        results = bench_sandbox.run_real_attempts()
        report = bench_sandbox.summarize(results, shell_run_overhead_ms=0.0)
        self.assertEqual(len(results), 50)
        self.assertEqual(report["successes"], 0)
        self.assertEqual(sum(report["denials_by_kind"].values()), 50)

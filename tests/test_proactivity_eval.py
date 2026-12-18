"""Meta-tests for #111 slice 1: deterministic proactivity quality evaluation."""
import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import proactivity
from daythread.db import connect, init_db, set_setting
from scripts import evaluate_proactivity_quality as em

STREAMS = Path(__file__).resolve().parent.parent / "bench" / "streams" / "proactivity"
CI, FULL, ADV = STREAMS / "stream-ci.json", STREAMS / "stream-8weeks.json", STREAMS / "stream-adversarial.json"
CANDIDATE_NOW = datetime(2026, 1, 5, 8, tzinfo=timezone.utc)


def anchor(label, day="2026-01-05", hour=9, urgency=1.0, kinds=()):
    return {"label": label, "local_date": day, "local_hour": hour, "urgency": urgency,
            "deliveries": [{"kind": k, "score": 0.5} for k in kinds]}


def _fresh():
    tmp = tempfile.TemporaryDirectory()
    conn = connect(Path(tmp.name) / "db.sqlite")
    init_db(conn)
    set_setting(conn, "proactivity.bandit.cold_start", "1000000")
    return tmp, conn


def _candidate(conn, title):
    return proactivity.add_candidate(conn, "task", title, {}, relevance=1.0, urgency=1.0,
                                     actionability=1.0, novelty=1.0, now=CANDIDATE_NOW)


def _cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = em.main(argv)
    return code, out.getvalue(), err.getvalue()


class StreamValidationTest(unittest.TestCase):
    def test_streams_validate_and_are_synthetic(self):
        for path in (CI, FULL, ADV):
            events = em.load_stream(path)["events"]
            self.assertEqual({e["label"] for e in events if "label" in e}, set(em.LABELS))
            self.assertTrue(all(e["payload"]["from"].endswith("@example.invalid") for e in events))
        self.assertLessEqual(em.load_stream(CI)["weeks"], 2)
        self.assertEqual(em.load_stream(FULL)["weeks"], 8)
        adv = em.load_stream(ADV)["events"]
        self.assertEqual({e["ts"][-6:] for e in adv}, {"+08:00", "+05:30", "-07:00"})
        self.assertTrue(any(e["payload"].get("dedupe_key") for e in adv))
    def test_invalid_streams_fail_closed(self):
        base = em.load_stream(CI)
        cases = [
            ("unknown", lambda d: d["events"][0].update({"extra": 1}), "unknown field"),
            ("format", lambda d: d.update({"format": "bad"}), "format"),
            ("label", lambda d: d["events"][0].update({"label": "maybe"}), "label"),
            ("naive-ts", lambda d: d["events"][0].update({"ts": "2026-01-05T09:00:00"}), "offset"),
            ("kind", lambda d: d["events"][0].update({"kind": "sms"}), "kind"),
            ("urgency", lambda d: d["events"][0].update({"urgency": 2}), "urgency"),
            ("weeks", lambda d: d.update({"weeks": 0}), "weeks"),
            ("empty", lambda d: d.update({"events": []}), "events"),
            ("email", lambda d: d["events"][0]["payload"].update({"from": "real@example.com"}), "non-synthetic"),
        ]
        for name, mutate, needle in cases:
            with self.subTest(case=name):
                doc = json.loads(json.dumps(base))
                mutate(doc)
                with self.assertRaises(em.StreamError) as ctx:
                    em.validate_stream(doc, "fixture.json")
                self.assertIn(needle, str(ctx.exception))
                self.assertIn("fixture.json", str(ctx.exception))
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"format": "wrong"}))
            code, _, err = _cli(["--stream", str(bad), "--json"])
            self.assertEqual(code, 2)
            self.assertIn("stream error:", err)
            self.assertNotIn("Traceback", err)


class MetricsTest(unittest.TestCase):
    def test_hand_computed_metrics_and_unlabelled_coverage(self):
        anchors = [
            anchor("should_interrupt", "2026-01-05", 9, 1.0, ["signal:mail", "signal:mail"]),
            anchor("should_wait", "2026-01-05", 9, 0.5, ["signal:calendar"]),
            anchor("should_never", "2026-01-06", 10, 0.8, ["signal:webhook"]),
            anchor("should_interrupt", "2026-01-07", 9),
            anchor("should_wait", "2026-01-07", 23),
        ]
        m = em.compute_metrics(anchors, 2)
        for key, expected in (("precision_at_anchor", 0.5), ("recall_must", 0.5),
                              ("fp_per_day", 2 / 14), ("interruption_cost", 2.9 / 14), ("coverage", 1.0)):
            self.assertAlmostEqual(m[key], expected, places=9, msg=key)
        self.assertEqual(m["budget_violations"], 0)
        self.assertEqual(m["counts"], {
            "anchors": 5, "labelled_anchors": 5, "should_interrupt_anchors": 2,
            "should_wait_anchors": 2, "should_never_anchors": 1, "deliveries": 4,
            "useful_deliveries": 2, "false_positive_deliveries": 2, "unlabelled_producing_anchors": 0,
        })
        u = em.compute_metrics([
            anchor("should_interrupt", "2026-01-05", 9, 1.0, ["signal:mail"]),
            anchor(None, "2026-01-05", 10, 1.0, ["signal:mail"]),
        ], 1)
        self.assertEqual((u["precision_at_anchor"], u["counts"]["useful_deliveries"]), (1.0, 1))
        self.assertEqual((u["counts"]["false_positive_deliveries"], u["coverage"]), (0, 0.5))
        self.assertEqual(u["counts"]["unlabelled_producing_anchors"], 1)
    def test_budget_violation_days_and_quiet_boundaries(self):
        anchors = [
            anchor("should_never", "2026-01-05", 9, 1.0, ["signal:webhook"]),
            anchor("should_wait", "2026-01-05", 10, 1.0, ["signal:webhook"]),
            anchor("should_interrupt", "2026-01-06", 23, 1.0, ["signal:mail"]),
            anchor("should_interrupt", "2026-01-07", 9, 1.0, ["signal:mail"] * 4),
            anchor("should_wait", "2026-01-08", 23, 1.0),
        ]
        self.assertEqual(em.compute_metrics(anchors, 1)["budget_violations"], 3)
        self.assertEqual([em._is_quiet(h, 22, 7) for h in (22, 6, 7, 21)], [True, True, False, False])
        self.assertFalse(em._is_quiet(3, 7, 7))
    def test_seeded_bootstrap_is_identical_and_signed(self):
        def series(delivered):
            return [anchor("should_interrupt", "2026-01-%02d" % (d + 1), 9, 1.0,
                           ["signal:mail"] if delivered(d) else []) for d in range(5)]
        first = em.bootstrap_delta(series(lambda d: True), series(lambda d: d < 3), 1, 0)
        self.assertEqual(first, em.bootstrap_delta(series(lambda d: True), series(lambda d: d < 3), 1, 0))
        self.assertEqual(set(first), set(em.METRIC_KEYS))
        low, high = first["recall_must"]
        self.assertLessEqual(low, high)
        self.assertLessEqual(high, 0.0)
        self.assertEqual(em.bootstrap_delta([], [], 1, 0), {k: None for k in em.METRIC_KEYS})


class GateTest(unittest.TestCase):
    def _run(self, anchors, side_effect=None):
        patch = mock.patch.object(em, "replay", side_effect=side_effect) if side_effect else mock.patch.object(em, "replay", return_value=anchors)
        with patch:
            code, out, err = _cli(["--stream", str(CI), "--strategy", "static", "--json"])
        return code, json.loads(out), err
    def test_spammy_and_silent_strategies_fail_gates(self):
        spam = [anchor(lbl, "2026-01-05", 9, 1.0, ["signal:mail"]) for lbl in
                ("should_interrupt",) * 4 + ("should_wait",) * 3 + ("should_never",) * 3]
        code, result, err = self._run(spam)
        self.assertLess(result["strategies"]["static"]["precision_at_anchor"], 0.95)
        self.assertGreater(result["strategies"]["static"]["budget_violations"], 0)
        failures = result["gate"]["failures"]["static"]
        self.assertIn("precision_at_anchor", failures)
        self.assertIn("budget_violations", failures)
        self.assertEqual(code, 1)
        self.assertIn("gate failure (static)", err)
        silent = [anchor("should_interrupt", "2026-01-%02d" % (d + 1), 9) for d in range(8)]
        silent += [anchor("should_wait", "2026-01-09", 9), anchor("should_never", "2026-01-09", 10)]
        code, result, _ = self._run(silent)
        metrics = result["strategies"]["static"]
        self.assertIsNone(metrics["precision_at_anchor"])
        self.assertEqual(metrics["recall_must"], 0.0)
        self.assertIn("recall_must", result["gate"]["failures"]["static"])
        self.assertEqual(code, 1)
    def test_quiet_hour_and_over_budget_fail(self):
        quiet = [anchor("should_interrupt", "2026-01-05", 23, 1.0, ["signal:mail"])]
        busy = [anchor("should_interrupt", "2026-01-05", 9, 1.0, ["signal:mail"]) for _ in range(4)]
        for anchors in (quiet, busy):
            code, result, _ = self._run(anchors)
            self.assertEqual(code, 1)
            self.assertEqual(result["strategies"]["static"]["budget_violations"], 1)
            self.assertIn("budget_violations", result["gate"]["failures"]["static"])
        self.assertEqual(result["strategies"]["static"]["precision_at_anchor"], 1.0)
        self.assertEqual(result["strategies"]["static"]["recall_must"], 1.0)
    def test_non_deterministic_replay_fails_closed(self):
        first = [anchor("should_interrupt", "2026-01-05", 9, 1.0, ["signal:mail"])]
        second = [anchor("should_interrupt", "2026-01-05", 9)]
        code, result, _ = self._run(None, side_effect=[first, second])
        self.assertFalse(result["replay_identical"])
        self.assertIn("non_deterministic_replay", result["gate"]["failures"]["static"])
        self.assertEqual(code, 1)
    def test_thresholds_are_inclusive_and_fail_closed(self):
        base = {"budget_violations": 0, "precision_at_anchor": 0.95, "fp_per_day": 1.0, "recall_must": 0.9}
        self.assertEqual(em.gate_failures(base, 0.95, 0.9, 1.0), [])
        self.assertEqual(em.gate_failures({**base, "precision_at_anchor": 0.94}, 0.95, 0.9, 1.0), ["precision_at_anchor"])
        self.assertEqual(em.gate_failures({**base, "fp_per_day": 1.01}, 0.95, 0.9, 1.0), ["fp_per_day"])
        self.assertEqual(em.gate_failures({**base, "recall_must": 0.89}, 0.95, 0.9, 1.0), ["recall_must"])
        self.assertEqual(em.gate_failures({**base, "precision_at_anchor": None, "recall_must": 0.0}, 0.95, 0.9, 1.0), ["recall_must"])


class ReplayTest(unittest.TestCase):
    def test_ci_and_full_streams_pass_gates_and_reproduce(self):
        for path in (CI, FULL):
            first, code = em.evaluate(em.load_stream(path), "both", 0)
            self.assertEqual(code, 0, path)
            self.assertTrue(first["gate"]["passed"])
            self.assertTrue(first["replay_identical"])
            self.assertEqual(set(first["strategies"]), {"static", "bandit"})
            self.assertEqual(set(first["comparison"]["ci95"]), set(em.METRIC_KEYS))
            self.assertEqual(first, em.evaluate(em.load_stream(path), "both", 0, replay_check=False)[0])
        full, _ = em.evaluate(em.load_stream(FULL), "both", 0, replay_check=False)
        self.assertNotEqual(full["comparison"]["delta"]["precision_at_anchor"], 0)
    def test_cli_json_and_human_output_is_reproducible(self):
        runs = []
        for _ in range(2):
            code, out, _ = _cli(["--stream", str(CI), "--json", "--seed", "0"])
            self.assertEqual(code, 0)
            runs.append(out)
            self.assertTrue(json.loads(out)["gate"]["passed"])
        self.assertEqual(runs[0], runs[1])
        code, out, _ = _cli(["--stream", str(ADV), "--strategy", "static", "--seed", "0"])
        self.assertEqual(code, 0)
        self.assertIn("gate: passed", out)
        self.assertIn("replay_identical: true", out)
    def test_adversarial_cases_repeat_stale_quiet_and_travel(self):
        anchors = em.replay(em.load_stream(ADV), "static", 0)
        self.assertEqual({a["label"] for a in anchors}, set(em.LABELS))
        by_ts = {a["ts"]: a for a in anchors}
        for ts in ("2026-01-05T09:20:00+08:00", "2026-01-05T09:30:00+08:00",  # stale, repeated dedupe key
                   "2026-01-05T23:30:00+08:00", "2026-01-07T23:30:00+05:30",
                   "2026-01-07T23:50:00+05:30", "2026-01-09T23:30:00-07:00"):
            self.assertEqual(by_ts[ts]["deliveries"], [], ts)
        for ts in ("2026-01-07T09:00:00+05:30", "2026-01-09T09:00:00-07:00", "2026-01-11T09:00:00+08:00"):
            self.assertTrue(by_ts[ts]["deliveries"], ts)
        self.assertTrue(all(a["local_hour"] == int(a["ts"][11:13]) for a in anchors))
        tmp, conn = _fresh()
        try:
            ts = datetime.fromisoformat("2026-01-05T08:45:00+08:00")
            payload = {"title": "Repeat ping", "dedupe_key": "repeat-1"}
            one = proactivity.ingest_signal(conn, "synthetic-mail", "mail", payload, dedupe_key="repeat-1", now=ts)
            two = proactivity.ingest_signal(conn, "synthetic-mail", "mail", payload, dedupe_key="repeat-1", now=ts)
            self.assertEqual(one["id"], two["id"])
            self.assertEqual(len(proactivity.list_signals(conn)), 1)
        finally:
            conn.close()
            tmp.cleanup()
    def test_aware_engine_drift_and_naive_harness_clock(self):
        # Pins live-main drift (7dbf734): shipped proactive() with aware
        # 23:30+08:00 is NOT quiet (15:30Z) and 09:00+05:30 IS quiet (03:30Z).
        aware23 = datetime.fromisoformat("2026-01-05T23:30:00+08:00")
        aware09 = datetime.fromisoformat("2026-01-05T09:00:00+05:30")
        for moment, selected, deferred in ((aware23, 1, False), (aware09, 0, True),
                                           (aware23.replace(tzinfo=None), 0, True),
                                           (aware09.replace(tzinfo=None), 1, False)):
            tmp, conn = _fresh()
            try:
                proactivity.add_candidate(conn, "task", "Drift check", {}, relevance=1.0, urgency=1.0,
                                          actionability=1.0, novelty=1.0, now=CANDIDATE_NOW)
                result = proactivity.proactive(conn, now=moment, deliver=True)
                self.assertEqual((len(result["selected"]), result["deferred"]), (selected, deferred), moment)
                if deferred:
                    self.assertEqual(result["deferred_reason"], "quiet")
            finally:
                conn.close()
                tmp.cleanup()
    def test_static_never_learns_and_bandit_uses_shipped_api(self):
        tmp, conn = _fresh()
        try:
            _candidate(conn, "Static one")
            picked = proactivity.proactive(conn, now=datetime(2026, 1, 5, 9, tzinfo=timezone.utc), deliver=True)["selected"]
            self.assertEqual(len(picked), 1)
            proactivity.feedback(conn, picked[0]["id"], "accept")
            explained = proactivity.explain(conn, _candidate(conn, "Static two")["id"])
            self.assertEqual((explained["formula"], explained["sampled_value"]), ("cold-start", None))
        finally:
            conn.close()
            tmp.cleanup()
        tmp, conn = _fresh()
        try:
            set_setting(conn, "proactivity.bandit.cold_start", "0")
            explained = proactivity.explain(conn, _candidate(conn, "Bandit one")["id"])
            self.assertEqual(explained["formula"], "bandit")
            self.assertIsNotNone(explained["sampled_value"])
        finally:
            conn.close()
            tmp.cleanup()
        seen, real = [], set_setting

        def spy(conn, key, value):
            seen.append((key, value))
            return real(conn, key, value)

        with mock.patch.object(em, "set_setting", side_effect=spy):
            em.replay(em.load_stream(CI), "static", 0)
            em.replay(em.load_stream(CI), "bandit", 0)
        self.assertEqual([v for k, v in seen if k == "proactivity.bandit.cold_start"], ["1000000", "0"])


if __name__ == "__main__":
    unittest.main()

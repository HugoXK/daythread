"""Meta-tests for #111 slice 1: deterministic proactivity quality evaluation."""
import contextlib
import io
import json
import math
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import proactivity
from daythread.db import connect, init_db, set_setting
from scripts import evaluate_proactivity_quality as em

STREAMS = Path(__file__).resolve().parent.parent / "bench" / "streams" / "proactivity"
BASELINE = Path(__file__).resolve().parent.parent / "bench" / "baselines" / "proactivity-quality.json"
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


def _write_baseline(tmp, doc, name="baseline.json"):
    path = Path(tmp) / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _drift_anchors():
    anchors = [anchor("should_interrupt", "2026-01-%02d" % day, 9, 1.0, ["signal:mail"])
               for day in range(5, 9)]
    anchors.append(anchor("should_wait", "2026-01-09", 9, 1.0, ["signal:calendar"]))
    return anchors


def _baseline_doc(stream, current, precision=1.0):
    entry = {key: current[key] for key in em.DRIFT_KEYS}
    entry["precision_at_anchor"] = precision
    return {"format": em.BASELINE_FORMAT, "streams": {stream["name"]: {"static": entry}}}


class BaselineDriftTest(unittest.TestCase):
    def test_shipped_baseline_matches_all_streams(self):
        baseline = em.load_baseline(BASELINE)
        for path in (CI, FULL, ADV):
            with self.subTest(stream=path.name):
                result, code = em.evaluate(em.load_stream(path), "both", 0, replay_check=False,
                                           baseline=baseline, drift_tolerance=0.0)
                self.assertEqual(code, 0)
                self.assertTrue(result["gate"]["passed"])
                self.assertEqual(result["drift"]["tolerance"], 0.0)
                for name in ("static", "bandit"):
                    for key, entry in result["drift"]["strategies"][name].items():
                        self.assertEqual((entry["delta"], entry["drifted"]), (0.0, False), (name, key))

    def test_baseline_drift_fails_gate_and_cli_with_entry_shape(self):
        stream = em.load_stream(CI)
        anchors = _drift_anchors()
        doc = _baseline_doc(stream, em.compute_metrics(anchors, stream["weeks"]))
        with mock.patch.object(em, "replay", return_value=anchors):
            result, code = em.evaluate(stream, "static", 0, min_precision=0.5,
                                       baseline=doc, drift_tolerance=0.05)
        self.assertEqual(code, 1)
        self.assertFalse(result["gate"]["passed"])
        self.assertIn("baseline_drift", result["gate"]["failures"]["static"])
        entry = result["drift"]["strategies"]["static"]["precision_at_anchor"]
        self.assertEqual((entry["baseline"], entry["current"], entry["delta"], entry["drifted"]),
                         (1.0, 0.8, -0.2, True))
        self.assertFalse(result["drift"]["strategies"]["static"]["recall_must"]["drifted"])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(em, "replay", return_value=anchors):
            path = _write_baseline(tmp, doc)
            code, out, err = _cli(["--stream", str(CI), "--strategy", "static", "--json",
                                   "--min-precision", "0.5", "--baseline", str(path), "--drift-tolerance", "0.05"])
        self.assertEqual(code, 1)
        self.assertIn("gate failure (static): baseline_drift", err)
        self.assertEqual(json.loads(out)["drift"]["strategies"]["static"]["precision_at_anchor"]["delta"], -0.2)

    def test_tolerance_equality_passes_and_extra_keys_ignored(self):
        stream = em.load_stream(CI)
        anchors = _drift_anchors()
        doc = _baseline_doc(stream, em.compute_metrics(anchors, stream["weeks"]), precision=0.85)
        doc["extra"] = {"ignored": True}
        doc["streams"][stream["name"]]["extra_stream_key"] = "ignored"
        doc["streams"][stream["name"]]["static"]["counts"] = {"anchors": 0}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(em, "replay", return_value=anchors):
            path = _write_baseline(tmp, doc)
            result, code = em.evaluate(stream, "static", 0, min_precision=0.5,
                                       baseline=em.load_baseline(path), drift_tolerance=0.05)
            self.assertEqual(code, 0)
            entry = result["drift"]["strategies"]["static"]["precision_at_anchor"]
            self.assertEqual((entry["baseline"], entry["current"], entry["delta"], entry["drifted"]),
                             (0.85, 0.8, -0.05, False))
            self.assertNotIn("baseline_drift", result["gate"]["failures"].get("static", []))
            code, out, _ = _cli(["--stream", str(CI), "--strategy", "static", "--json",
                                 "--min-precision", "0.5", "--baseline", str(path), "--drift-tolerance", "0.05"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["gate"]["passed"])

    def test_decimal_tolerance_boundary_is_inclusive(self):
        stream = em.load_stream(CI)
        anchors = [anchor("should_interrupt", "2026-01-%02d" % day, 9, 1.0, ["signal:mail"])
                   for day in range(5, 9)]
        current = em.compute_metrics(anchors, stream["weeks"])
        self.assertEqual(current["precision_at_anchor"], 1.0)
        cases = [(0.95, 0.05, 0.05, False), (0.85, 0.15, 0.15, False),
                 (0.70, 0.30, 0.30, False), (0.949, 0.05, 0.051, True)]
        for baseline_precision, tolerance, delta, drifted in cases:
            with self.subTest(baseline=baseline_precision, tolerance=tolerance):
                doc = _baseline_doc(stream, current, precision=baseline_precision)
                with mock.patch.object(em, "replay", return_value=anchors):
                    result, code = em.evaluate(stream, "static", 0, min_precision=0.5,
                                               min_recall=0.0, baseline=doc,
                                               drift_tolerance=tolerance)
                entry = result["drift"]["strategies"]["static"]["precision_at_anchor"]
                self.assertEqual((entry["baseline"], entry["current"], entry["delta"], entry["drifted"]),
                                 (baseline_precision, 1.0, delta, drifted))
                self.assertEqual(code, 1 if drifted else 0)
                self.assertEqual(result["gate"]["passed"], not drifted)
                if drifted:
                    self.assertIn("baseline_drift", result["gate"]["failures"]["static"])

    def test_drift_for_rejects_non_numeric_current(self):
        baseline = {key: 0.5 for key in em.DRIFT_KEYS}
        for bad in (None, True, "0.5", float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(em.BaselineError) as ctx:
                    em.drift_for({**baseline, "precision_at_anchor": bad}, baseline, 0.05)
                self.assertIn("precision_at_anchor", str(ctx.exception))

    def test_undefined_current_metric_is_a_baseline_error(self):
        stream = em.load_stream(CI)
        silent = [anchor("should_interrupt", "2026-01-%02d" % (day + 1), 9) for day in range(8)]
        silent += [anchor("should_wait", "2026-01-09", 9), anchor("should_never", "2026-01-09", 10)]
        doc = _baseline_doc(stream, em.compute_metrics(silent, stream["weeks"]))
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(em, "replay", return_value=silent):
            with self.assertRaises(em.BaselineError) as ctx:
                em.evaluate(stream, "static", 0, min_precision=0.5, min_recall=0.0,
                            baseline=doc, drift_tolerance=0.0)
            self.assertIn("precision_at_anchor", str(ctx.exception))
            path = _write_baseline(tmp, doc)
            code, out, err = _cli(["--stream", str(CI), "--strategy", "static", "--json",
                                   "--min-precision", "0.5", "--min-recall", "0.0",
                                   "--baseline", str(path)])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("baseline error:", err)
        self.assertIn("precision_at_anchor", err)

    def test_load_baseline_and_entry_errors_name_field(self):
        base = json.loads(BASELINE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(em.BaselineError) as ctx:
                em.load_baseline(Path(tmp) / "nope.json")
            self.assertIn("nope.json", str(ctx.exception))
            syntax = Path(tmp) / "syntax.json"
            syntax.write_text("{bad", encoding="utf-8")
            with self.assertRaises(em.BaselineError) as ctx:
                em.load_baseline(syntax)
            self.assertIn("syntax.json", str(ctx.exception))
            mutations = [
                ("root", "root", lambda d: [], "<root>"),
                ("format", "fmt", lambda d: d.update({"format": "wrong"}), "format"),
                ("streams", "streams", lambda d: d.update({"streams": []}), "streams"),
                ("stream-map", "stream-map", lambda d: d["streams"].update({"stream-ci": []}), "stream-ci"),
                ("strategy-map", "strategy-map", lambda d: d["streams"]["stream-ci"].update({"static": []}), "static"),
                ("missing-metric", "missing-metric", lambda d: d["streams"]["stream-ci"]["static"].pop("coverage"), "coverage"),
                ("bool-metric", "bool-metric", lambda d: d["streams"]["stream-ci"]["static"].update({"coverage": True}), "coverage"),
                ("string-metric", "string-metric", lambda d: d["streams"]["stream-ci"]["static"].update({"coverage": "1.0"}), "coverage"),
                ("nan-metric", "nan-metric", lambda d: d["streams"]["stream-ci"]["static"].update({"coverage": float("nan")}), "coverage"),
                ("inf-metric", "inf-metric", lambda d: d["streams"]["stream-ci"]["static"].update({"coverage": float("inf")}), "coverage"),
            ]
            for label, name, mutate, needle in mutations:
                with self.subTest(label):
                    doc = json.loads(json.dumps(base))
                    if label == "root":
                        doc = mutate(doc)
                    else:
                        mutate(doc)
                    path = _write_baseline(tmp, doc, name + ".json")
                    with self.assertRaises(em.BaselineError) as ctx:
                        em.load_baseline(path)
                    self.assertIn(needle, str(ctx.exception))
                    self.assertIn(name + ".json", str(ctx.exception))
            self.assertEqual(set(em.baseline_entry(base, "stream-ci", "both")), {"static", "bandit"})
            self.assertEqual(set(em.baseline_entry(base, "stream-ci", "static")), {"static"})
            for label, mutate, needle in (
                ("missing stream", lambda d: d["streams"].pop("stream-ci"), "stream-ci"),
                ("missing bandit", lambda d: d["streams"]["stream-ci"].pop("bandit"), "bandit"),
            ):
                with self.subTest(label):
                    doc = json.loads(json.dumps(base))
                    mutate(doc)
                    with self.assertRaises(em.BaselineError) as ctx:
                        em.baseline_entry(doc, "stream-ci", "both")
                    self.assertIn(needle, str(ctx.exception))
            doc = json.loads(json.dumps(base))
            doc["streams"]["stream-ci"].pop("bandit")
            self.assertEqual(set(em.baseline_entry(doc, "stream-ci", "static")), {"static"})

    def test_cli_baseline_input_errors_exit_two_without_stdout(self):
        stream = em.load_stream(CI)
        anchors = _drift_anchors()
        good = _baseline_doc(stream, em.compute_metrics(anchors, stream["weeks"]))
        with tempfile.TemporaryDirectory() as tmp:
            good_path = _write_baseline(tmp, good, "good.json")
            missing_stream = json.loads(json.dumps(good))
            missing_stream["streams"] = {"other": missing_stream["streams"][stream["name"]]}
            missing_strategy = json.loads(json.dumps(good))
            missing_strategy["streams"][stream["name"]].pop("static")
            wrong_format = json.loads(json.dumps(good))
            wrong_format["format"] = "wrong"
            bad_metric = json.loads(json.dumps(good))
            bad_metric["streams"][stream["name"]]["static"]["precision_at_anchor"] = "1.0"
            syntax = Path(tmp) / "syntax.json"
            syntax.write_text("{bad", encoding="utf-8")
            cases = [
                ("negative tolerance", ["--baseline", str(good_path), "--drift-tolerance", "-0.01"], []),
                ("nan tolerance", ["--baseline", str(good_path), "--drift-tolerance", "nan"], []),
                ("inf tolerance", ["--baseline", str(good_path), "--drift-tolerance", "inf"], []),
                ("missing file", ["--baseline", str(Path(tmp) / "missing.json")], []),
                ("malformed json", ["--baseline", str(syntax)], []),
                ("wrong format", ["--baseline", str(_write_baseline(tmp, wrong_format, "format.json"))], []),
                ("bad metric", ["--baseline", str(_write_baseline(tmp, bad_metric, "metric.json"))], []),
                ("missing stream", ["--baseline", str(_write_baseline(tmp, missing_stream, "stream.json"))], anchors),
                ("missing strategy", ["--strategy", "static", "--baseline",
                                      str(_write_baseline(tmp, missing_strategy, "strategy.json"))], anchors),
            ]
            for label, extra, plays in cases:
                with self.subTest(label), mock.patch.object(em, "replay", return_value=plays):
                    code, out, err = _cli(["--stream", str(CI), "--json"] + extra)
                    self.assertEqual(code, 2, (label, err))
                    self.assertEqual(out, "", label)
                    self.assertIn("baseline error:", err, label)

    def test_without_baseline_has_no_drift_key_and_cli_unchanged(self):
        result, code = em.evaluate(em.load_stream(CI), "static", 0, replay_check=False)
        self.assertEqual(code, 0)
        self.assertNotIn("drift", result)
        self.assertEqual(set(result), {"format", "stream", "seed", "weeks", "strategies",
                                       "replay_identical", "gate"})
        code, out, _ = _cli(["--stream", str(CI), "--strategy", "static", "--json", "--seed", "0"])
        self.assertEqual(code, 0)
        self.assertNotIn("drift", json.loads(out))


class MetricsExportTest(unittest.TestCase):
    METRICS = ("precision_at_anchor", "recall_must", "fp_per_day",
               "interruption_cost", "budget_violations", "coverage")

    def _expected(self, report, strategies):
        expected = {}
        for strategy in strategies:
            for metric in self.METRICS:
                value = report["strategies"][strategy][metric]
                if value is None:
                    continue
                name = "proactivity.eval.{}.{}.{}".format(report["stream"], strategy, metric)
                expected[name] = value
        return expected

    def test_both_exports_exact_closed_document(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "metrics.json"
            code, out, err = _cli([
                "--stream", str(CI), "--strategy", "both", "--seed", "0",
                "--json", "--metrics-out", str(path),
            ])
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            report = json.loads(out)
            self.assertTrue(report["gate"]["passed"])
            raw = path.read_text(encoding="utf-8")
            self.assertTrue(raw.endswith("\n"))
            doc = json.loads(raw)
            expected = self._expected(report, ("static", "bandit"))
            self.assertEqual(len(expected), 12)
            self.assertEqual(doc, {"format": "daythread.eval.metrics.v1",
                                   "source": "proactivity", "metrics": expected})
            self.assertEqual(raw, json.dumps(doc, indent=2, sort_keys=True) + "\n")
            for value in doc["metrics"].values():
                self.assertNotIsInstance(value, bool)
                self.assertIsInstance(value, (int, float))
                self.assertTrue(math.isfinite(value))

    def test_strategy_subsets_and_json_stdout_unchanged(self):
        for strategy in ("static", "bandit"):
            with self.subTest(strategy), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "metrics.json"
                base = ["--stream", str(CI), "--strategy", strategy, "--seed", "0", "--json"]
                plain_code, plain_out, plain_err = _cli(base)
                code, out, err = _cli(base + ["--metrics-out", str(path)])
                self.assertEqual(code, plain_code)
                self.assertEqual(out, plain_out)
                self.assertEqual(err, plain_err)
                report = json.loads(out)
                expected = self._expected(report, (strategy,))
                self.assertEqual(len(expected), 6)
                doc = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(doc["metrics"], expected)

    def test_null_precision_is_omitted_and_run_exit_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            stream = json.loads(CI.read_text(encoding="utf-8"))
            stream["name"] = "stream-no-labels"
            for event in stream["events"]:
                event.pop("label", None)
            crafted = Path(tmp) / "stream.json"
            crafted.write_text(json.dumps(stream), encoding="utf-8")
            path = Path(tmp) / "metrics.json"
            code, out, err = _cli([
                "--stream", str(crafted), "--strategy", "both", "--seed", "0",
                "--json", "--metrics-out", str(path),
            ])
            self.assertEqual(code, 1, err)
            self.assertIn("gate failure", err)
            report = json.loads(out)
            self.assertFalse(report["gate"]["passed"])
            for strategy in ("static", "bandit"):
                self.assertIsNone(report["strategies"][strategy]["precision_at_anchor"])
            expected = self._expected(report, ("static", "bandit"))
            self.assertEqual(len(expected), 10)
            doc = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(doc["metrics"], expected)
            self.assertFalse(any(name.endswith(".precision_at_anchor")
                                 for name in doc["metrics"]))

    def test_gate_failing_result_still_exports(self):
        metrics = {"precision_at_anchor": 1.0, "recall_must": 0.0, "fp_per_day": 0.0,
                   "interruption_cost": 0.0, "budget_violations": 0, "coverage": 1.0}
        fake = {
            "format": "daythread.proactivity_quality.v1", "stream": "stream-ci",
            "seed": 0, "weeks": 2, "strategies": {"static": dict(metrics),
            "bandit": dict(metrics)}, "replay_identical": True,
            "gate": {"passed": False, "failures": {"static": ["recall_must"],
                                                    "bandit": ["recall_must"]}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "metrics.json"
            with mock.patch.object(em, "evaluate", return_value=(fake, 1)):
                code, out, err = _cli([
                    "--stream", str(CI), "--strategy", "both", "--seed", "0",
                    "--json", "--metrics-out", str(path),
                ])
            self.assertEqual(code, 1)
            self.assertIn("gate failure", err)
            self.assertFalse(json.loads(out)["gate"]["passed"])
            doc = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(doc["metrics"]), 12)

    def test_input_errors_do_not_write_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            cases = (
                ("stream", ["--stream", str(directory / "missing-stream.json"), "--json"]),
                ("gate", ["--stream", str(CI), "--min-precision", "1.01", "--json"]),
                ("baseline", ["--stream", str(CI), "--baseline",
                              str(directory / "missing-baseline.json"), "--json"]),
            )
            for label, args in cases:
                with self.subTest(label):
                    path = directory / (label + ".json")
                    code, out, err = _cli(args + ["--metrics-out", str(path)])
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn(label + " error:", err)
                    self.assertFalse(path.exists())

    def test_unwritable_metrics_path_exits_two_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing" / "metrics.json"
            code, out, err = _cli([
                "--stream", str(CI), "--json", "--metrics-out", str(path),
            ])
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("metrics error:", err)
            self.assertNotIn("Traceback", err)

    def test_opt_in_creates_no_file_without_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            code, out, err = _cli(["--stream", str(CI), "--json", "--seed", "0"])
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            self.assertEqual(list(directory.iterdir()), [])
            self.assertFalse((directory / "metrics.json").exists())


if __name__ == "__main__":
    unittest.main()

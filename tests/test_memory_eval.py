"""Meta-tests for the deterministic memory-quality evaluation (#110)."""

import contextlib
import copy
import io
import json
import math
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from daythread import memory, migrations
from scripts import evaluate_memory as em

LABELS = Path(__file__).resolve().parent.parent / "bench" / "labels" / "memory"
BASELINE = Path(__file__).resolve().parent.parent / "bench" / "baselines" / "memory-quality.json"
EXPECTED_MEMORY_METRICS = {
    "memory.eval.extraction.precision": 1.0,
    "memory.eval.extraction.recall": 1.0,
    "memory.eval.extraction.f1": 1.0,
    "memory.eval.retrieval.mrr": 0.9199999999999999,
    "memory.eval.retrieval.ndcg_at_10": 0.8866911666161255,
    "memory.eval.retrieval.recall_at_10": 0.9,
    "memory.eval.conflicts.precision": 1.0,
    "memory.eval.conflicts.recall": 1.0,
    "memory.eval.conflicts.f1": 1.0,
    "memory.eval.deletion.deletion_recall": 1.0,
    "memory.eval.temporal.temporal_exactness": 1.0,
}


def _conflict_fact(ref, subject_id, value):
    return {"ref": ref, "subject_type": "person", "subject_id": subject_id,
            "predicate": "timezone", "value": value}


class MetricMathTest(unittest.TestCase):
    def test_extraction_micro_metrics_and_exact_match(self):
        facts = [
            {"subject_type": "person", "subject_id": "maya", "predicate": "role",
             "value": "co-founder"},
            {"subject_type": "self", "subject_id": "self", "predicate": "preference",
             "value": "green tea"},
        ]
        cases = [
            {"id": "one", "note": "Maya is my co-founder.",
             "expected": [dict(facts[0], value="wrong")]},
            {"id": "two", "note": "Maya is my co-founder. I prefer green tea.",
             "expected": facts},
        ]
        metrics = em.evaluate_extraction(cases)
        for key in ("precision", "recall", "f1"):
            self.assertAlmostEqual(metrics[key], 2 / 3, places=9)
        self.assertEqual((metrics["exact_match"], metrics["predicted"], metrics["expected"]), (1, 3, 3))

    def test_ranking_math_and_bad_stubs(self):
        scores = em.ranking_metrics(["b", "a"], {"a": 2}, 10)
        self.assertAlmostEqual(scores["ndcg_at_10"], 1 / math.log2(3), places=9)
        self.assertEqual((scores["mrr"], scores["recall_at_10"]), (0.5, 1.0))
        self.assertEqual(em.ndcg_at_k(["a", "b"], {"a": 2, "b": 1}, 10), 1.0)
        self.assertEqual(em.mrr(["x", "a"], {"a": 1}), 0.5)
        grades = {f"r{i}": (2 if i == 0 else 1) for i in range(10)}
        perfect = [f"r{i}" for i in range(10)]
        reversed_ranked = ["noise-{}".format(i) for i in range(10)] + list(reversed(perfect))
        for key in ("ndcg_at_10", "mrr", "recall_at_10"):
            self.assertAlmostEqual(em.ranking_metrics(perfect, grades, 10)[key], 1.0, places=9, msg=key)
        for stub in ([], reversed_ranked):
            stub_scores = em.ranking_metrics(stub[:10], grades, 10)
            for key in ("ndcg_at_10", "mrr", "recall_at_10"):
                self.assertEqual(stub_scores[key], 0.0, key)

    def test_conflict_and_temporal_hand_computed(self):
        cases = [
            {"id": "tp", "family": "conflicts", "expected_pairs": [["a", "b"]],
             "facts": [_conflict_fact("a", "maya", "UTC"),
                       _conflict_fact("b", "maya", "Asia/Tokyo")]},
            {"id": "fp", "family": "conflicts", "expected_pairs": [],
             "facts": [_conflict_fact("a", "sam", "UTC"),
                       _conflict_fact("b", "sam", "Asia/Tokyo")]},
            {"id": "fn", "family": "conflicts", "expected_pairs": [["a", "b"]],
             "facts": [_conflict_fact("a", "alex", "UTC"),
                       _conflict_fact("b", "alex", "UTC")]},
        ]
        conflicts = em.evaluate_conflicts(cases)
        self.assertEqual((conflicts["precision"], conflicts["recall"], conflicts["f1"]), (0.5, 0.5, 0.5))
        temporal = em.evaluate_temporal([{
            "id": "t", "family": "temporal", "actions": [],
            "facts": [{"ref": "a", "subject_type": "self", "subject_id": "self",
                       "predicate": "note", "value": "hello alpha"}],
            "assertions": [
                {"kind": "fact_field", "ref": "a", "field": "object",
                 "expected": "hello alpha"},
                {"kind": "fact_field", "ref": "a", "field": "object", "expected": "wrong"},
            ],
        }])
        self.assertEqual((temporal["temporal_exactness"], temporal["matched"]), (0.5, 1))


class DeletionAndFixturesTest(unittest.TestCase):
    def test_deletion_gate_passes_shipped_and_fails_a_leaky_stub(self):
        clean = em.evaluate_deletion(em.load_labels(LABELS, "deletion"))
        self.assertEqual((clean["deletion_recall"], clean["leaks"], clean["gate_failed"]), (1.0, 0, False))
        leaky = dict(em._default_read_paths(),
                     search_facts=lambda conn, query: [{"id": "leaked", "object": query}])
        result, code = em.run_evaluation(LABELS, ("deletion",), replay_check=False, read_paths=leaky)
        deletion = result["families"]["deletion"]
        self.assertEqual((deletion["deletion_recall"], code), (0.0, 1))
        self.assertGreaterEqual(deletion["leaks"], 1)
        self.assertIn("deletion_gate", result["gate"]["failures"])

    def test_fixtures_are_parseable_synthetic_and_retrieval_is_nontrivial(self):
        self.assertEqual(em.FAMILIES, ("extraction", "retrieval", "conflicts", "deletion", "temporal"))
        for family in em.FAMILIES:
            path = LABELS / "{}.jsonl".format(family)
            cases = em.load_labels(LABELS, family)
            self.assertGreaterEqual(len(cases), 10, family)
            self.assertEqual(len({case["id"] for case in cases}), len(cases), family)
            for address in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", path.read_text(encoding="utf-8")):
                self.assertTrue(address.endswith(".invalid"), address)
        positions = []
        for case in em.load_labels(LABELS, "retrieval"):
            conn = em._new_conn()
            try:
                id_map = {fact["ref"]: em._seed(conn, fact) for fact in case["facts"]}
                grades = {id_map[item["ref"]]: item["grade"] for item in case["relevant"]}
                payload = memory.hybrid_search(conn, case["query"], limit=10, now=em.FIXED_NOW)
                ranked = [row["id"] for row in payload["results"]][:10]
                positions.extend(ranked.index(fid) + 1 if fid in ranked else 99
                                 for fid, grade in grades.items() if grade == 2)
            finally:
                conn.close()
        self.assertTrue(any(position > 1 for position in positions), positions)
        self.assertTrue(any(position > 3 for position in positions), positions)

    def test_runner_starts_each_case_at_the_current_schema(self):
        # Base-relative by construction: no absolute LATEST_VERSION pin -- the
        # runner and its meta-tests must stay green as main adds migrations.
        conn = em._new_conn()
        try:
            self.assertEqual(migrations.current_version(conn), migrations.LATEST_VERSION)
        finally:
            conn.close()

    def test_runner_runs_are_identical_and_clean(self):
        first, code1 = em.run_evaluation(LABELS, em.FAMILIES, 0, replay_check=False)
        second, code2 = em.run_evaluation(LABELS, em.FAMILIES, 0, replay_check=False)
        self.assertEqual((code1, code2), (0, 0))
        self.assertEqual(first["families"], second["families"])
        self.assertTrue(first["gate"]["passed"])
        subset, code = em.run_evaluation(LABELS, ("extraction",), 0, replay_check=False)
        self.assertEqual((code, list(subset["families"])), (0, ["extraction"]))

    def test_malformed_label_files_exit_two_with_file_line_field(self):
        for text, expected in [
            ('{"id": "x", "family": "extraction", "note": "Maya is my co-founder."}\n', "expected"),
            ("{not json}\n", "'json'"),
        ]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "extraction.jsonl").write_text(text, encoding="utf-8")
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    code = em.main(["--labels", tmp, "--family", "extraction", "--json"])
                self.assertEqual(code, 2)
                self.assertIn("extraction.jsonl:1:", stderr.getvalue())
                self.assertIn(expected, stderr.getvalue())
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "retrieval.jsonl").write_text(json.dumps({
                "id": "r1", "family": "retrieval", "query": "alpha",
                "relevant": [{"ref": "missing", "grade": 1}],
                "facts": [{"ref": "a", "subject_type": "self", "subject_id": "self",
                           "predicate": "note", "value": "alpha"}],
            }) + "\n", encoding="utf-8")
            with self.assertRaises(em.LabelError) as caught:
                em.load_labels(tmp, "retrieval")
            self.assertEqual((caught.exception.line, caught.exception.field), (1, "relevant[0].ref"))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "retrieval.jsonl").write_text("\n", encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = em.main(["--labels", tmp, "--family", "retrieval", "--json"])
            self.assertEqual(code, 2)
            self.assertIn("retrieval.jsonl:0: field 'file': no cases", stderr.getvalue())
            self.assertNotIn("ZeroDivisionError", stderr.getvalue())


class BaselineDriftTest(unittest.TestCase):
    def _run(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = em.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def _baseline(self):
        return json.loads(BASELINE.read_text(encoding="utf-8"))

    def _write(self, directory, name, content):
        path = Path(directory) / name
        if isinstance(content, str):
            path.write_text(content, encoding="utf-8")
        else:
            path.write_text(json.dumps(content), encoding="utf-8")
        return str(path)

    def test_shipped_baseline_matches_current_run(self):
        code, out, err = self._run(
            "--json", "--labels", str(LABELS), "--seed", "0",
            "--baseline", str(BASELINE), "--drift-tolerance", "0.0")
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["gate"]["passed"])
        self.assertEqual(result["gate"]["failures"], [])
        self.assertEqual(result["drift"]["tolerance"], 0.0)
        self.assertEqual(set(result["drift"]["families"]), set(em.FAMILIES))
        for family, entries in result["drift"]["families"].items():
            self.assertEqual(set(entries), set(em.TRACKED_METRICS[family]))
            for key, entry in entries.items():
                self.assertEqual(entry["delta"], 0.0, "{}.{}".format(family, key))
                self.assertFalse(entry["drifted"], "{}.{}".format(family, key))

    def test_default_without_baseline_has_no_drift(self):
        args = ("--labels", str(LABELS), "--family", "extraction", "--seed", "0")
        code, out, err = self._run("--json", *args)
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertNotIn("drift", result)
        self.assertTrue(result["gate"]["passed"])
        code, out, err = self._run(*args)
        self.assertEqual(code, 0, err)
        self.assertNotIn("drift:", out)

    def test_drift_beyond_tolerance_fails_with_human_line(self):
        doc = self._baseline()
        doc["families"]["retrieval"]["mrr"] = 0.8699999999999999
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "baseline.json", doc)
            args = ("--labels", str(LABELS), "--family", "retrieval", "--seed", "0",
                    "--baseline", path, "--drift-tolerance", "0.01")
            code, out, err = self._run("--json", *args)
            self.assertEqual(code, 1, err)
            result = json.loads(out)
            self.assertFalse(result["gate"]["passed"])
            self.assertIn("baseline_drift", result["gate"]["failures"])
            self.assertEqual(list(result["drift"]["families"]), ["retrieval"])
            entry = result["drift"]["families"]["retrieval"]["mrr"]
            self.assertEqual(entry["baseline"], 0.8699999999999999)
            self.assertAlmostEqual(entry["current"], 0.9199999999999999, places=15)
            self.assertEqual(entry["delta"], 0.05)
            self.assertTrue(entry["drifted"])
            self.assertEqual(
                [(key, value["drifted"])
                 for key, value in result["drift"]["families"]["retrieval"].items()
                 if value["drifted"]],
                [("mrr", True)])
            code, human, err = self._run(*args)
            self.assertEqual(code, 1, err)
            self.assertEqual(human.strip().splitlines()[-1], "drift: failed: retrieval.mrr")

    def test_tolerance_boundary_and_inside_pass(self):
        for mrr in (0.91, 0.915):
            with self.subTest(mrr=mrr), tempfile.TemporaryDirectory() as tmp:
                doc = self._baseline()
                doc["families"]["retrieval"]["mrr"] = mrr
                path = self._write(tmp, "baseline.json", doc)
                code, out, err = self._run(
                    "--json", "--labels", str(LABELS), "--family", "retrieval", "--seed", "0",
                    "--baseline", path, "--drift-tolerance", "0.01")
                self.assertEqual(code, 0, err)
                result = json.loads(out)
                entry = result["drift"]["families"]["retrieval"]["mrr"]
                self.assertEqual(entry["delta"], 0.01 if mrr == 0.91 else 0.005)
                self.assertFalse(entry["drifted"])
                self.assertTrue(result["gate"]["passed"])

    def test_extra_family_key_is_ignored(self):
        doc = self._baseline()
        doc["families"]["retrieval"]["note"] = "ignored"
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "baseline.json", doc)
            loaded = em.load_baseline(path)
        self.assertEqual(loaded["families"]["retrieval"]["note"], "ignored")

    def test_malformed_baselines_raise_and_exit_two(self):
        cases = []
        for label, mutate in [
            ("wrong-format", lambda d: d.update(format="wrong")),
            ("wrong-version", lambda d: d.update(version=2)),
            ("families-not-mapping", lambda d: d.update(families=[])),
            ("unknown-family", lambda d: d["families"].update(bogus={})),
            ("missing-family", lambda d: d["families"].pop("temporal")),
            ("missing-selected-family", lambda d: d["families"].pop("retrieval")),
            ("missing-metric", lambda d: d["families"]["retrieval"].pop("mrr")),
            ("null-metric", lambda d: d["families"]["retrieval"].update(mrr=None)),
            ("bool-metric", lambda d: d["families"]["retrieval"].update(mrr=True)),
            ("string-metric", lambda d: d["families"]["retrieval"].update(mrr="0.9")),
            ("nan-metric", lambda d: d["families"]["retrieval"].update(mrr=float("nan"))),
            ("inf-metric", lambda d: d["families"]["retrieval"].update(mrr=float("inf"))),
        ]:
            doc = copy.deepcopy(self._baseline())
            mutate(doc)
            cases.append((label, doc))
        cases.append(("malformed-json", "{not json"))
        for label, content in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                path = self._write(tmp, "baseline.json", content)
                with self.assertRaises(em.BaselineError):
                    em.load_baseline(path)
                code, out, err = self._run(
                    "--json", "--labels", str(LABELS), "--family", "retrieval", "--seed", "0",
                    "--baseline", path)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("baseline error:", err)
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "missing.json")
            with self.assertRaises(em.BaselineError):
                em.load_baseline(path)
            code, out, err = self._run(
                "--json", "--labels", str(LABELS), "--family", "retrieval", "--seed", "0",
                "--baseline", path)
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("baseline error:", err)

    def test_bad_tolerance_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "baseline.json", self._baseline())
            for value in ("-0.01", "nan", "inf", "-inf"):
                with self.subTest(tolerance=value):
                    code, out, err = self._run(
                        "--json", "--labels", str(LABELS), "--family", "retrieval", "--seed", "0",
                        "--baseline", path, "--drift-tolerance", value)
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("baseline error:", err)


class MetricsExportTest(unittest.TestCase):
    def _run(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = em.main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_full_run_exports_closed_flat_document(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "metrics.json"
            code, out, err = self._run(
                "--json", "--labels", str(LABELS), "--seed", "0",
                "--metrics-out", str(path))
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["gate"]["passed"])
            raw = path.read_text(encoding="utf-8")
            self.assertTrue(raw.endswith("\n"))
            doc = json.loads(raw)
            self.assertEqual(doc, {"format": em.METRICS_FORMAT, "source": "memory",
                                   "metrics": EXPECTED_MEMORY_METRICS})
            self.assertEqual(raw, json.dumps(doc, indent=2, sort_keys=True) + "\n")
            for value in doc["metrics"].values():
                self.assertNotIsInstance(value, bool)
                self.assertIsInstance(value, (int, float))
                self.assertTrue(math.isfinite(value))

    def test_family_subsets_and_json_stdout_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = ("--json", "--labels", str(LABELS), "--family", "retrieval", "--seed", "0")
            with patch.object(em, "_host", return_value={"loadavg": [0.0, 0.0, 0.0]}):
                plain_code, plain_out, plain_err = self._run(*base)
                path = Path(tmp) / "retrieval.json"
                code, out, err = self._run(*(base + ("--metrics-out", str(path))))
            self.assertEqual(plain_code, 0, plain_err)
            self.assertEqual(code, 0, err)
            self.assertEqual(out, plain_out)
            self.assertEqual(err, plain_err)
            self.assertEqual(sorted(json.loads(path.read_text(encoding="utf-8"))["metrics"]),
                             sorted(["memory.eval.retrieval.mrr",
                                     "memory.eval.retrieval.ndcg_at_10",
                                     "memory.eval.retrieval.recall_at_10"]))
            path6 = Path(tmp) / "retrieval-temporal.json"
            code6, _, err6 = self._run(
                "--json", "--labels", str(LABELS), "--family", "retrieval,temporal",
                "--seed", "0", "--metrics-out", str(path6))
            self.assertEqual(code6, 0, err6)
            self.assertEqual(sorted(json.loads(path6.read_text(encoding="utf-8"))["metrics"]),
                             sorted(["memory.eval.retrieval.mrr",
                                     "memory.eval.retrieval.ndcg_at_10",
                                     "memory.eval.retrieval.recall_at_10",
                                     "memory.eval.temporal.temporal_exactness"]))

    def test_gate_failing_run_still_exports(self):
        fake = {
            "format": em.FORMAT, "seed": 0,
            "families": {"extraction": {"precision": 1.0, "recall": 1.0, "f1": 1.0,
                                        "cases": 1, "exact_match": 1, "expected": 1,
                                        "predicted": 1}},
            "replay_identical": True,
            "gate": {"passed": False, "failures": ["deletion_gate"]},
            "host": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "metrics.json"
            with patch.object(em, "run_evaluation", return_value=(fake, 1)):
                code, out, err = self._run(
                    "--json", "--labels", str(LABELS), "--family", "extraction",
                    "--seed", "0", "--metrics-out", str(path))
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["gate"]["passed"])
            self.assertEqual(err, "")
            self.assertEqual(sorted(json.loads(path.read_text(encoding="utf-8"))["metrics"]),
                             sorted(["memory.eval.extraction.precision",
                                     "memory.eval.extraction.recall",
                                     "memory.eval.extraction.f1"]))

    def test_unwritable_metrics_path_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing" / "metrics.json"
            code, out, err = self._run(
                "--json", "--labels", str(LABELS), "--family", "extraction", "--seed", "0",
                "--metrics-out", str(path))
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("metrics error:", err)
            self.assertNotIn("Traceback", err)

    def test_opt_in_and_labels_error_do_not_create_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            before = sorted(path.name for path in directory.iterdir())
            code, _, err = self._run(
                "--json", "--labels", str(LABELS), "--family", "extraction", "--seed", "0")
            self.assertEqual(code, 0, err)
            self.assertEqual(sorted(path.name for path in directory.iterdir()), before)
            bad_labels = directory / "bad-labels"
            bad_labels.mkdir()
            path = directory / "metrics.json"
            code, out, err = self._run(
                "--json", "--labels", str(bad_labels), "--family", "retrieval",
                "--seed", "0", "--metrics-out", str(path))
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("labels error:", err)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()

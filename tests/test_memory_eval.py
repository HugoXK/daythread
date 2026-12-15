"""Meta-tests for the deterministic memory-quality evaluation (#110)."""

import contextlib
import io
import json
import math
import re
import tempfile
import unittest
from pathlib import Path

from daythread import memory, migrations
from scripts import evaluate_memory as em

LABELS = Path(__file__).resolve().parent.parent / "bench" / "labels" / "memory"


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


if __name__ == "__main__":
    unittest.main()

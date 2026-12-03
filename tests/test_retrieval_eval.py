"""Metric math for the retrieval evaluation script (#67)."""

import unittest

from scripts.evaluate_retrieval import evaluate, mrr, ndcg_at_k


class RetrievalMetricTest(unittest.TestCase):
    def test_ndcg_is_one_for_the_ideal_order(self):
        grades = {"a": 2, "b": 1}
        self.assertAlmostEqual(ndcg_at_k(["a", "b"], grades, 10), 1.0)

    def test_ndcg_penalises_a_reversed_order(self):
        grades = {"a": 2, "b": 1}
        self.assertLess(ndcg_at_k(["b", "a"], grades, 10), 1.0)

    def test_ndcg_without_relevant_rows_is_zero(self):
        self.assertEqual(ndcg_at_k(["x"], {}, 10), 0.0)

    def test_mrr_uses_the_first_relevant_rank(self):
        self.assertEqual(mrr(["x", "a"], {"a": 1}), 0.5)
        self.assertEqual(mrr(["x"], {"a": 1}), 0.0)

    def test_evaluate_reports_bounded_values(self):
        result = evaluate(facts=60, queries=6, limit=5)
        self.assertGreaterEqual(result["ndcg_at_10"], 0.0)
        self.assertLessEqual(result["ndcg_at_10"], 1.0)
        self.assertGreaterEqual(result["mrr"], 0.0)
        self.assertLessEqual(result["mrr"], 1.0)
        self.assertEqual(result["sensitive_leaks"], 0)
        self.assertEqual(result["degraded_queries"], 0)


if __name__ == "__main__":
    unittest.main()

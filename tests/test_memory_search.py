"""Hybrid fact retrieval: parsing, fusion, ranking, diversity, explain (#67)."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import memory
from daythread.cli import main
from daythread.db import connect, init_db

NOW = datetime(2026, 12, 3, 2, 0, 0, tzinfo=timezone.utc)


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class SearchTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = str(self.home / "db.sqlite")
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def add(self, subject_id="maya", predicate="role", value="engineer", **kwargs):
        return memory.add_fact(
            self.conn, kwargs.pop("subject_type", "person"), subject_id, predicate, value, **kwargs
        )

    def touch_age(self, fact_id, days):
        stamp = (NOW - timedelta(days=days)).isoformat()
        self.conn.execute(
            "UPDATE facts SET updated_at = ?, valid_from = ? WHERE id = ?",
            (stamp, stamp, fact_id),
        )
        self.conn.commit()


class QueryParseTest(SearchTestCase):
    def test_quoted_phrase_and_field_filters(self):
        parsed = memory.parse_search_query('"design lead" subject:maya predicate:role tag:core')
        self.assertEqual(parsed["terms"], ["design lead"])
        self.assertEqual(parsed["filters"]["subject"], ["maya"])
        self.assertEqual(parsed["filters"]["predicate"], ["role"])
        self.assertEqual(parsed["filters"]["tag"], ["core"])

    def test_plain_terms_stay_separate(self):
        parsed = memory.parse_search_query("maya design")
        self.assertEqual(parsed["terms"], ["maya", "design"])
        self.assertEqual(parsed["filters"]["subject"], [])

    def test_empty_and_whitespace_query(self):
        self.assertEqual(memory.parse_search_query("")["terms"], [])
        self.assertEqual(memory.parse_search_query("   ")["terms"], [])

    def test_unbalanced_quote_is_tolerated(self):
        parsed = memory.parse_search_query('"design lead')
        self.assertEqual(parsed["terms"], ["design lead"])


class FusionMathTest(SearchTestCase):
    def test_source_lists_are_fused_with_reciprocal_rank(self):
        scores = memory._rrf_scores(
            {"lexical": ["a", "b"], "filter": ["b", "c"]}
        )
        self.assertGreater(scores["b"], scores["a"])
        self.assertGreater(scores["b"], scores["c"])
        self.assertAlmostEqual(
            scores["b"],
            memory.SEARCH_SOURCE_WEIGHTS["lexical"] / (memory.RRF_K + 2)
            + memory.SEARCH_SOURCE_WEIGHTS["filter"] / (memory.RRF_K + 1),
        )

    def test_same_inputs_fuse_identically(self):
        first = memory._rrf_scores({"lexical": ["a", "b"], "recent": ["b"]})
        second = memory._rrf_scores({"lexical": ["a", "b"], "recent": ["b"]})
        self.assertEqual(first, second)


class RankingTest(SearchTestCase):
    def test_higher_confidence_ranks_first(self):
        low = self.add(subject_id="a-person", confidence=0.3)
        high = self.add(subject_id="b-person", confidence=0.9)
        for fact in (low, high):
            self.touch_age(fact["id"], 1)
        results = memory.hybrid_search(self.conn, "engineer", now=NOW)["results"]
        self.assertEqual([fact["id"] for fact in results][:2], [high["id"], low["id"]])

    def test_newer_fact_ranks_first_at_equal_confidence(self):
        old = self.add(subject_id="a-person", confidence=0.8)
        new = self.add(subject_id="b-person", confidence=0.8)
        self.touch_age(old["id"], 60)
        self.touch_age(new["id"], 1)
        results = memory.hybrid_search(self.conn, "engineer", now=NOW)["results"]
        self.assertEqual([fact["id"] for fact in results][:2], [new["id"], old["id"]])

    def test_target_term_ranks_first(self):
        target = self.add(subject_id="atlas", predicate="status", value="review")
        self.add(subject_id="unrelated", predicate="status", value="idle")
        results = memory.hybrid_search(self.conn, "atlas predicate:status", now=NOW)["results"]
        self.assertTrue(results)
        self.assertEqual(results[0]["id"], target["id"])

    def test_same_query_same_order(self):
        self.add(subject_id="a-person", confidence=0.5)
        self.add(subject_id="b-person", confidence=0.5)
        first = [fact["id"] for fact in memory.hybrid_search(self.conn, "engineer", now=NOW)["results"]]
        second = [fact["id"] for fact in memory.hybrid_search(self.conn, "engineer", now=NOW)["results"]]
        self.assertEqual(first, second)

    def test_tie_break_uses_fact_id_last(self):
        entries = [
            {"score": 0.5, "confidence": 0.8, "fact_id": "bbb", "updated_at": NOW.isoformat()},
            {"score": 0.5, "confidence": 0.8, "fact_id": "aaa", "updated_at": NOW.isoformat()},
        ]
        ordered = sorted(entries, key=memory._candidate_sort_key)
        self.assertEqual([entry["fact_id"] for entry in ordered], ["aaa", "bbb"])


class DiversityTest(SearchTestCase):
    def test_subject_cap_keeps_two_and_explains_the_rest(self):
        for index in range(4):
            self.add(subject_id="atlas", predicate="fact-{}".format(index), value="engineer")
        payload = memory.hybrid_search(self.conn, "engineer", now=NOW, subject_cap=2)
        self.assertEqual(len(payload["results"]), 2)
        excluded = [item for item in payload["candidates"] if not item["included"]]
        self.assertEqual(len(excluded), 2)
        self.assertTrue(all("diversity" in item["reason"] for item in excluded))

    def test_different_subjects_are_not_capped(self):
        for index in range(4):
            self.add(subject_id="subject-{}".format(index), value="engineer")
        payload = memory.hybrid_search(self.conn, "engineer", now=NOW, subject_cap=2)
        self.assertEqual(len(payload["results"]), 4)


class SensitivityTest(SearchTestCase):
    def test_sensitive_facts_never_enter_candidates_by_default(self):
        self.add(subject_id="maya", value="passport-99887766", sensitivity="health")
        payload = memory.hybrid_search(self.conn, "passport", now=NOW)
        self.assertEqual(payload["results"], [])
        self.assertEqual(payload["candidates"], [])
        self.assertNotIn("passport-99887766", json.dumps(payload))

    def test_include_sensitive_is_explicit(self):
        fact = self.add(subject_id="maya", value="passport-99887766", sensitivity="health")
        payload = memory.hybrid_search(
            self.conn, "passport", include_sensitive=True, now=NOW
        )
        # Encrypted objects do not match FTS text; filters still return the row.
        self.assertEqual(payload["results"], [])
        payload = memory.hybrid_search(
            self.conn, "subject:maya", include_sensitive=True, now=NOW
        )
        self.assertEqual([item["id"] for item in payload["results"]], [fact["id"]])

    def test_archived_facts_are_excluded_unless_requested(self):
        fact = self.add(value="co-founder")
        memory.archive_fact(self.conn, fact["id"])
        self.assertEqual(memory.hybrid_search(self.conn, "co-founder", now=NOW)["results"], [])
        payload = memory.hybrid_search(self.conn, "co-founder", include_archived=True, now=NOW)
        self.assertEqual([item["id"] for item in payload["results"]], [fact["id"]])


class FiltersTest(SearchTestCase):
    def test_subject_predicate_tag_filters_narrow_candidates(self):
        maya = self.add(subject_id="maya", value="engineer", tags=["core"])
        sam = self.add(subject_id="sam", value="engineer", tags=["ops"])
        payload = memory.hybrid_search(self.conn, "engineer subject:maya", now=NOW)
        self.assertEqual([item["id"] for item in payload["results"]], [maya["id"]])
        payload = memory.hybrid_search(self.conn, "engineer predicate:role", now=NOW)
        self.assertEqual({item["id"] for item in payload["results"]}, {maya["id"], sam["id"]})
        payload = memory.hybrid_search(self.conn, "tag:ops", now=NOW)
        self.assertEqual([item["id"] for item in payload["results"]], [sam["id"]])

    def test_filter_only_query_returns_ranked_facts(self):
        maya = self.add(subject_id="maya", confidence=0.4)
        sam = self.add(subject_id="sam", confidence=0.9)
        payload = memory.hybrid_search(self.conn, "subject:maya OR subject:sam", now=NOW)
        self.assertEqual(payload["results"], [])
        payload = memory.hybrid_search(self.conn, "subject:sam", now=NOW)
        self.assertEqual([item["id"] for item in payload["results"]], [sam["id"]])
        self.assertNotIn(maya["id"], [item["id"] for item in payload["results"]])


class DegradedPathTest(SearchTestCase):
    def test_no_fts_degrades_and_still_finds(self):
        fact = self.add(value="co-founder")
        with mock.patch.object(memory, "_fts_available", return_value=False):
            payload = memory.hybrid_search(self.conn, "co-founder", now=NOW)
        self.assertTrue(payload["degraded"])
        self.assertEqual(payload["degraded_reason"], "fts_unavailable")
        self.assertEqual([item["id"] for item in payload["results"]], [fact["id"]])

    def test_fts_without_match_falls_back_to_like(self):
        # "o-f" is a punctuation fragment: FTS tokenizes it away, LIKE finds it.
        fact = self.add(value="co-founder")
        payload = memory.hybrid_search(self.conn, "o-f", now=NOW)
        self.assertTrue(payload["degraded"])
        self.assertEqual(payload["degraded_reason"], "fts_no_match")
        self.assertEqual([item["id"] for item in payload["results"]], [fact["id"]])

    def test_empty_query_returns_nothing(self):
        self.add(value="engineer")
        payload = memory.hybrid_search(self.conn, "   ", now=NOW)
        self.assertEqual(payload["results"], [])
        self.assertFalse(payload["degraded"])


class ExplainTest(SearchTestCase):
    def test_components_sum_to_final_score(self):
        self.add(value="engineer")
        payload = memory.hybrid_search(self.conn, "engineer", now=NOW)
        entry = payload["candidates"][0]
        weights = payload["weights"]
        total = sum(weights[name] * entry["components"][name] for name in weights)
        self.assertAlmostEqual(total, entry["score"], places=6)

    def test_explain_lists_sources_components_and_reasons(self):
        self.add(value="engineer", confidence=0.7)
        payload = memory.hybrid_search(self.conn, "engineer", now=NOW)
        entry = payload["candidates"][0]
        self.assertTrue(entry["sources"])
        self.assertEqual(entry["sources"][0]["source"], "lexical")
        self.assertIn("confidence", entry["components"])
        self.assertIn("recency", entry["components"])
        self.assertIn("provenance", entry["components"])
        self.assertTrue(entry["included"])
        self.assertEqual(entry["rank"], 1)
        self.assertIn("lexical", entry["reason"])

    def test_explain_never_leaks_sensitive_values(self):
        self.add(value="passport-99887766", sensitivity="health")
        payload = memory.hybrid_search(self.conn, "passport", now=NOW)
        self.assertNotIn("passport-99887766", json.dumps(payload))


class CorruptRowTest(SearchTestCase):
    def test_corrupt_candidate_is_skipped_and_counted(self):
        good = self.add(value="engineer")
        bad = self.add(subject_id="bad-person", value="engineer")
        self.conn.execute("UPDATE facts SET confidence = 'abc' WHERE id = ?", (bad["id"],))
        self.conn.commit()
        payload = memory.hybrid_search(self.conn, "engineer", now=NOW)
        self.assertEqual([item["id"] for item in payload["results"]], [good["id"]])
        self.assertEqual(payload["skipped_corrupt"], 1)


class SearchCliTest(SearchTestCase):
    def test_search_explain_text_output(self):
        code, out, _ = run_cli(
            ["--home", str(self.home), "fact", "add", "--type", "person",
             "--subject", "maya", "--predicate", "role", "--value", "engineer"]
        )
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", str(self.home), "fact", "search", "engineer", "--explain"])
        self.assertEqual(code, 0)
        self.assertIn("score=", out)
        self.assertIn("sources=lexical", out)
        self.assertIn("include=yes", out)
        self.assertRegex(out, r"#1 fact=[0-9a-f]{8} subject=person:maya")

    def test_search_explain_json_output(self):
        run_cli(
            ["--home", str(self.home), "fact", "add", "--type", "person",
             "--subject", "maya", "--predicate", "role", "--value", "engineer"]
        )
        code, out, _ = run_cli(
            ["--home", str(self.home), "fact", "search", "engineer", "--explain", "--json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["format"], memory.SEARCH_FORMAT)
        self.assertEqual(payload["candidates"][0]["rank"], 1)
        self.assertTrue(payload["results"])

    def test_search_limit_is_honoured(self):
        for index in range(5):
            run_cli(
                ["--home", str(self.home), "fact", "add", "--type", "person",
                 "--subject", "person-{}".format(index), "--predicate", "role",
                 "--value", "engineer"]
            )
        code, out, _ = run_cli(
            ["--home", str(self.home), "fact", "search", "engineer", "--limit", "2", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 2)


class TransactionTest(SearchTestCase):
    """A search is a read path: it must never commit the caller's open work.

    The two counterexample cases are adopted from Daythread Test's verified red
    test at /tmp/test269/verify/test_269_b1.py (Test wrote it against
    ``2770a245``; it failed there with 2 failures) and only re-homed onto the
    shared fixture. The metrics case is the other half of ruling 7368000347.
    """

    def test_hybrid_search_does_not_commit_the_open_transaction(self):
        self.add(value="tea")
        self.conn.execute("BEGIN")
        self.add(predicate="uncommitted", value="x", commit=False)
        self.assertTrue(self.conn.in_transaction)
        memory.hybrid_search(self.conn, "tea", now=NOW)
        self.assertTrue(
            self.conn.in_transaction, "search committed the caller's transaction"
        )
        self.conn.execute("ROLLBACK")
        self.assertEqual(
            0,
            self.conn.execute(
                "SELECT COUNT(*) FROM facts WHERE predicate='uncommitted'"
            ).fetchone()[0],
        )

    def test_empty_query_search_does_not_commit_either(self):
        self.conn.execute("BEGIN")
        self.add(predicate="uncommitted", value="y", commit=False)
        memory.hybrid_search(self.conn, "", now=NOW)
        self.assertTrue(self.conn.in_transaction, "empty-query search committed")
        self.conn.execute("ROLLBACK")

    def test_standalone_search_persists_its_metrics(self):
        self.add(value="engineer")
        self.conn.execute("DELETE FROM metrics")
        self.conn.commit()
        memory.hybrid_search(self.conn, "engineer", now=NOW)
        memory.flush_search_metrics(self.db_path)
        row = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'memory.search_ms'"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertGreaterEqual(row[0], 0.0)

    def test_standalone_search_defers_its_metric_write(self):
        """The search itself must not write or commit a metric row (B2-AC)."""
        self.add(value="engineer")
        self.conn.execute("DELETE FROM metrics")
        self.conn.commit()
        memory.hybrid_search(self.conn, "engineer", now=NOW)
        self.assertIsNone(
            self.conn.execute(
                "SELECT value FROM metrics WHERE name = 'memory.search_ms'"
            ).fetchone(),
            "the search committed its metric row on the search connection",
        )
        self.assertEqual(4, memory.flush_search_metrics(self.db_path))
        self.assertIsNotNone(
            self.conn.execute(
                "SELECT value FROM metrics WHERE name = 'memory.search_ms'"
            ).fetchone()
        )


class ReadOnlySearchTest(SearchTestCase):
    """A handle that cannot write must still serve a search (B1-readonly)."""

    def test_search_on_a_readonly_handle_returns_rows_and_writes_nothing(self):
        fact = self.add(value="engineer")
        self.conn.execute("DELETE FROM metrics")
        self.conn.commit()
        readonly = sqlite3.connect("file:{}?mode=ro".format(self.db_path), uri=True)
        readonly.row_factory = sqlite3.Row
        try:
            payload = memory.hybrid_search(readonly, "engineer", now=NOW)
            self.assertEqual(0, readonly.total_changes, "the read-only handle was written")
        finally:
            readonly.close()
        self.assertEqual([fact["id"]], [item["id"] for item in payload["results"]])
        # The rows never touched the read-only handle: the flush writes them later.
        self.assertEqual(4, memory.flush_search_metrics(self.db_path))
        self.assertIsNotNone(
            self.conn.execute(
                "SELECT value FROM metrics WHERE name = 'memory.search_ms'"
            ).fetchone()
        )

    def test_search_inside_a_transaction_on_a_readonly_handle_still_returns_rows(self):
        fact = self.add(value="engineer")
        self.conn.execute("DELETE FROM metrics")
        self.conn.commit()
        readonly = sqlite3.connect("file:{}?mode=ro".format(self.db_path), uri=True)
        readonly.row_factory = sqlite3.Row
        try:
            readonly.execute("BEGIN")
            payload = memory.hybrid_search(readonly, "engineer", now=NOW)
            self.assertEqual(0, readonly.total_changes, "the read-only handle was written")
        finally:
            readonly.rollback()
            readonly.close()
        self.assertEqual([fact["id"]], [item["id"] for item in payload["results"]])
        self.assertIsNone(
            self.conn.execute(
                "SELECT value FROM metrics WHERE name = 'memory.search_ms'"
            ).fetchone(),
            "a search inside a rolled-back read transaction left a metric row",
        )


class SearchMetricsTest(SearchTestCase):
    def metric(self, name):
        row = self.conn.execute(
            "SELECT value FROM metrics WHERE name = ?", (name,)
        ).fetchone()
        return None if row is None else row[0]

    def test_explain_ms_is_zero_without_explain(self):
        self.add(value="engineer")
        memory.hybrid_search(self.conn, "engineer", now=NOW)
        memory.flush_search_metrics(self.db_path)
        self.assertEqual(self.metric("memory.search_explain_ms"), 0.0)

    def test_explain_ms_is_written_when_requested(self):
        self.add(value="engineer")
        memory.hybrid_search(self.conn, "engineer", now=NOW, explain=True)
        memory.flush_search_metrics(self.db_path)
        value = self.metric("memory.search_explain_ms")
        self.assertIsNotNone(value)
        self.assertGreaterEqual(value, 0.0)


class DegradedSemanticsTest(SearchTestCase):
    def test_query_with_no_hit_anywhere_is_not_degraded(self):
        self.add(value="engineer")
        payload = memory.hybrid_search(self.conn, "zzz-no-such-token-anywhere", now=NOW)
        self.assertFalse(payload["degraded"])
        self.assertIsNone(payload["degraded_reason"])
        self.assertEqual(payload["results"], [])
        memory.flush_search_metrics(self.db_path)
        row = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'memory.search_degraded'"
        ).fetchone()
        self.assertEqual(row[0], 0.0)


class FilteredLexicalTest(SearchTestCase):
    def test_filter_and_term_run_on_fts_without_a_false_degraded_flag(self):
        maya = self.add(subject_id="maya", value="engineer", tags=["core"])
        self.add(subject_id="sam", value="engineer", tags=["ops"])
        payload = memory.hybrid_search(self.conn, "engineer subject:maya", now=NOW)
        self.assertFalse(payload["degraded"])
        self.assertIsNone(payload["degraded_reason"])
        self.assertEqual([item["id"] for item in payload["results"]], [maya["id"]])
        entry = next(
            item for item in payload["candidates"] if item["fact_id"] == maya["id"]
        )
        self.assertIn("lexical", [source["source"] for source in entry["sources"]])

    def test_tag_and_predicate_filters_also_avoid_the_ambiguous_join(self):
        fact = self.add(subject_id="maya", value="engineer", tags=["core"])
        payload = memory.hybrid_search(
            self.conn, "engineer predicate:role tag:core", now=NOW
        )
        self.assertFalse(payload["degraded"])
        self.assertIsNone(payload["degraded_reason"])
        self.assertEqual([item["id"] for item in payload["results"]], [fact["id"]])


class QuotedFilterGrammarTest(SearchTestCase):
    def test_quoted_field_prefix_stays_a_term(self):
        parsed = memory.parse_search_query('"subject:maya"')
        self.assertEqual(parsed["terms"], ["subject:maya"])
        self.assertEqual(parsed["filters"]["subject"], [])

    def test_quoted_value_after_an_unquoted_prefix_is_still_a_filter(self):
        parsed = memory.parse_search_query('subject:"maya ross"')
        self.assertEqual(parsed["filters"]["subject"], ["maya ross"])
        self.assertEqual(parsed["terms"], [])


if __name__ == "__main__":
    unittest.main()

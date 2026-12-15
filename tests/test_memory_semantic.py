"""Vector retrieval into hybrid search: cosine source fused with lexical (#68 V3)."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import memory, vectors
from daythread.db import connect, init_db


class SemanticSearchTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def add(self, subject_id="maya", value="leads the design team", **kwargs):
        fact = memory.add_fact(
            self.conn, "person", subject_id, "note", value, **kwargs
        )
        return fact["id"]

    def index(self, *fact_ids):
        for fact_id in fact_ids:
            vectors.store(self.conn, fact_id)
        self.conn.commit()


class SemanticSourceTest(SemanticSearchTestCase):
    def test_semantic_source_surfaces_a_fact_lexical_misses(self):
        fact_id = self.add()
        self.index(fact_id)
        payload = memory.hybrid_search(self.conn, "leading designers", explain=True)
        self.assertEqual([row["id"] for row in payload["results"]], [fact_id])
        entry = payload["candidates"][0]
        self.assertIn("semantic", [source["source"] for source in entry["sources"]])
        self.assertNotIn("lexical", [source["source"] for source in entry["sources"]])
        self.assertIn("semantic", payload["source_weights"])

    def test_no_semantic_source_without_an_index(self):
        self.add()
        payload = memory.hybrid_search(self.conn, "leading designers", explain=True)
        self.assertEqual(payload["results"], [])
        self.assertEqual(payload["candidates"], [])

    def test_semantic_source_respects_sensitivity(self):
        public_id = self.add()
        secret_id = self.add(sensitivity="secret")
        self.index(public_id, secret_id)
        visible = memory.hybrid_search(self.conn, "leading designers", explain=True)
        self.assertEqual([row["id"] for row in visible["results"]], [public_id])
        with_secret = memory.hybrid_search(
            self.conn, "leading designers", include_sensitive=True, explain=True
        )
        self.assertEqual(
            {row["id"] for row in with_secret["results"]}, {public_id, secret_id}
        )

    def test_semantic_source_respects_filters(self):
        maya_id = self.add(subject_id="maya")
        bob_id = self.add(subject_id="bob")
        self.index(maya_id, bob_id)
        payload = memory.hybrid_search(self.conn, "leading designers subject:maya")
        self.assertEqual([row["id"] for row in payload["results"]], [maya_id])

    def test_a_single_non_default_index_is_read(self):
        fact_id = self.add()
        vectors.store(self.conn, fact_id, model="custom-embed", dim=64)
        self.conn.commit()
        payload = memory.hybrid_search(self.conn, "leading designers", explain=True)
        self.assertEqual([row["id"] for row in payload["results"]], [fact_id])
        self.assertIn("semantic", [source["source"] for source in payload["candidates"][0]["sources"]])

    def test_corrupt_vector_is_skipped_and_counted(self):
        good_id = self.add()
        bad_id = self.add(subject_id="bob")
        self.index(good_id)
        self.conn.execute(
            "INSERT INTO fact_embeddings"
            "(fact_id, model, dim, vector, content_hash, sensitivity, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                bad_id,
                vectors.DEFAULT_MODEL,
                vectors.DEFAULT_DIM,
                b"\x00\x01\x02",
                "h",
                "normal",
                "2026-12-15T00:00:00Z",
            ),
        )
        self.conn.commit()
        payload = memory.hybrid_search(self.conn, "leading designers", explain=True)
        self.assertEqual([row["id"] for row in payload["results"]], [good_id])
        self.assertGreaterEqual(payload["skipped_corrupt"], 1)

    def test_explain_names_semantic_as_reason(self):
        fact_id = self.add()
        self.index(fact_id)
        payload = memory.hybrid_search(self.conn, "leading designers", explain=True)
        entry = payload["candidates"][0]
        self.assertIn("semantic", entry["reason"])
        self.assertGreater(entry["details"]["rrf_raw"], 0.0)

    def test_a_row_without_index_meta_is_not_semantic(self):
        fact_id = self.add()
        # A row exists without an embedding_meta row: the index is unavailable,
        # not corrupt, and search keeps working lexically.
        self.conn.execute(
            "INSERT INTO fact_embeddings"
            "(fact_id, model, dim, vector, content_hash, sensitivity, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                fact_id,
                vectors.DEFAULT_MODEL,
                vectors.DEFAULT_DIM,
                vectors.embed("person maya note leads the design team"),
                "h",
                "normal",
                "2026-12-15T00:00:00Z",
            ),
        )
        self.conn.commit()
        payload = memory.hybrid_search(self.conn, "leading designers")
        self.assertEqual(payload["results"], [])
        self.assertEqual(payload["skipped_corrupt"], 0)

    def test_a_stale_embedding_is_not_used_after_the_fact_is_edited(self):
        fact_id = self.add()
        self.index(fact_id)
        memory.edit_fact(self.conn, fact_id, value="owns payroll")
        payload = memory.hybrid_search(self.conn, "leading designers", explain=True)
        self.assertEqual(payload["results"], [])
        self.assertGreaterEqual(payload["skipped_corrupt"], 1)
        # The fact itself is unchanged by the index rule: lexical search still
        # finds the new value.
        found = memory.hybrid_search(self.conn, "payroll")
        self.assertEqual([row["id"] for row in found["results"]], [fact_id])

    def test_a_reclassified_fact_is_not_ranked_from_its_old_vector(self):
        fact_id = self.add()
        self.index(fact_id)
        memory.edit_fact(self.conn, fact_id, sensitivity="secret")
        payload = memory.hybrid_search(
            self.conn, "leading designers", include_sensitive=True, explain=True
        )
        self.assertEqual(payload["results"], [])
        self.assertGreaterEqual(payload["skipped_corrupt"], 1)

    def test_a_fact_reclassified_while_scoring_is_not_returned(self):
        fact_id = self.add()
        self.index(fact_id)
        other = connect(self.home / "db.sqlite")
        original = vectors.cosine
        state = {"calls": 0}

        def reclassify(query, vector, *, dim=None):
            if state["calls"] == 0:
                other.execute(
                    "UPDATE facts SET sensitivity = 'secret' WHERE id = ?",
                    (fact_id,),
                )
                other.commit()
            state["calls"] += 1
            return original(query, vector, dim=dim)

        try:
            with mock.patch.object(vectors, "cosine", side_effect=reclassify):
                payload = memory.hybrid_search(self.conn, "leading designers")
        finally:
            other.close()
        self.assertEqual(payload["results"], [])

    def test_an_empty_default_index_does_not_hide_a_populated_custom_model(self):
        fact_id = self.add()
        self.conn.execute(
            "INSERT INTO embedding_meta(model, dim, created_at, source)"
            " VALUES (?, ?, ?, ?)",
            (
                vectors.DEFAULT_MODEL,
                vectors.DEFAULT_DIM,
                "2026-12-15T00:00:00Z",
                "reindex",
            ),
        )
        vectors.store(self.conn, fact_id, model="custom-embed", dim=64)
        self.conn.commit()
        payload = memory.hybrid_search(self.conn, "leading designers", explain=True)
        self.assertEqual([row["id"] for row in payload["results"]], [fact_id])
        self.assertIn(
            "semantic", [source["source"] for source in payload["candidates"][0]["sources"]]
        )


if __name__ == "__main__":
    unittest.main()

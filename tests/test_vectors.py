"""Local embeddings: determinism, a partition-aware cache, erasure, and the v34 store (#68 V1).

Since V3 search reads these vectors as an optional semantic source, this file
pins the encoder and store contract, not retrieval itself.
"""

import math
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from daythread import memory, migrations, privacy, vectors
from daythread.db import connect, init_db

ROOT = Path(__file__).resolve().parents[1]


class EmbeddingUnitTest(unittest.TestCase):
    def test_embedding_is_deterministic_across_processes(self):
        first = vectors.embed("Maya is co-founder of Daythread", dim=64)
        second = vectors.embed("Maya is co-founder of Daythread", dim=64)
        self.assertEqual(first, second)
        # blake2b, not hash(): a different PYTHONHASHSEED must not move a
        # single byte, or the cache is worthless across runs.
        code = (
            "import sys; from daythread import vectors; "
            "sys.stdout.write(vectors.embed('Maya is co-founder of Daythread', dim=64).hex())"
        )
        env = {"PYTHONHASHSEED": "12345", "PATH": "/usr/bin:/bin"}
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), first.hex())

    def test_embedding_is_float32_little_endian_and_l2_normalised(self):
        dim = 32
        blob = vectors.embed("the quick brown fox", dim=dim)
        self.assertEqual(len(blob), dim * 4)
        floats = struct.unpack("<{}f".format(dim), blob)
        norm = math.sqrt(sum(value * value for value in floats))
        self.assertAlmostEqual(norm, 1.0, places=5)
        self.assertTrue(all(math.isfinite(value) for value in floats))

    def test_empty_text_is_a_zero_vector_not_an_error(self):
        blob = vectors.embed("   ", dim=32)
        self.assertEqual(blob, b"\x00" * (32 * 4))
        self.assertEqual(vectors.cosine(blob, blob, dim=32), 0.0)

    def test_dimension_is_validated(self):
        for bad in (0, 8, vectors.DIM_MAX + 1, "64", 64.5):
            with self.assertRaises(ValueError):
                vectors.embed("text", dim=bad)

    def test_cache_key_includes_the_sensitivity_partition(self):
        normal = vectors.content_hash("maya is co-founder", sensitivity="normal")
        secret = vectors.content_hash("maya is co-founder", sensitivity="secret")
        self.assertNotEqual(normal, secret)
        self.assertEqual(
            normal, vectors.content_hash("  Maya   is co-founder ", sensitivity="normal")
        )
        self.assertEqual(
            vectors.content_hash("maya", dim=64),
            vectors.content_hash("maya", dim=64),
        )
        self.assertNotEqual(
            vectors.content_hash("maya", dim=64), vectors.content_hash("maya", dim=128)
        )

    def test_cache_key_cannot_be_forged_through_a_separator(self):
        # The key used to be a "\x1f"-joined string, so model="a\x1fb" with
        # version="c" produced the same key as model="a" with version="b\x1fc".
        # Two different identities, one cached vector.
        left = vectors.content_hash("maya", model="a\x1fb", version="c")
        right = vectors.content_hash("maya", model="a", version="b\x1fc")
        self.assertNotEqual(left, right)
        # The framing is length-prefixed, so a field that *contains* the old
        # separator is not even special.
        self.assertEqual(left, vectors.content_hash("maya", model="a\x1fb", version="c"))

    def test_cache_key_includes_the_ngram_size(self):
        original = vectors.NGRAM_SIZE
        self.addCleanup(setattr, vectors, "NGRAM_SIZE", original)
        three = vectors.content_hash("maya is co-founder")
        vectors.NGRAM_SIZE = 4
        self.assertNotEqual(three, vectors.content_hash("maya is co-founder"))
        vectors.NGRAM_SIZE = original
        self.assertEqual(three, vectors.content_hash("maya is co-founder"))

    def test_decode_rejects_a_width_outside_the_supported_range(self):
        with self.assertRaises(ValueError):
            vectors.decode(b"\x00" * 4)  # one float: not a vector dimension
        with self.assertRaises(ValueError):
            vectors.decode(b"\x00" * (4 * (vectors.DIM_MAX + 1)))
        with self.assertRaises(ValueError):
            vectors.decode(b"\x00" * 3)

    def test_cosine_is_symmetric_and_bounded(self):
        left = vectors.embed("maya co-founder", dim=64)
        right = vectors.embed("maya engineer", dim=64)
        forward = vectors.cosine(left, right, dim=64)
        self.assertAlmostEqual(forward, vectors.cosine(right, left, dim=64), places=6)
        self.assertGreaterEqual(forward, -1.0001)
        self.assertLessEqual(forward, 1.0001)
        self.assertAlmostEqual(vectors.cosine(left, left, dim=64), 1.0, places=5)
        with self.assertRaises(ValueError):
            vectors.cosine(left, right, dim=32)

    def test_module_stays_offline(self):
        import ast

        source = (ROOT / "daythread" / "vectors.py").read_text(encoding="utf-8")
        imported = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                imported.add((node.module or "").split(".")[0])
        forbidden = {"socket", "urllib", "http", "requests", "ssl", "smtplib"}
        self.assertEqual(imported & forbidden, set())


class VectorStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_store_is_content_addressed_and_idempotent(self):
        self.assertEqual(vectors.store(self.conn, self.fact["id"]), "stored")
        first = vectors.load(self.conn, self.fact["id"])
        self.assertEqual(vectors.store(self.conn, self.fact["id"]), "unchanged")
        second = vectors.load(self.conn, self.fact["id"])
        self.assertEqual(first["vector"], second["vector"])
        self.assertEqual(first["updated_at"], second["updated_at"])
        self.assertEqual(vectors.count(self.conn), 1)
        self.assertEqual(first["dim"], vectors.DEFAULT_DIM)
        self.assertEqual(first["sensitivity"], "normal")

    def test_store_rewrites_when_the_text_changes(self):
        vectors.store(self.conn, self.fact["id"])
        memory.edit_fact(self.conn, self.fact["id"], value="engineer")
        self.assertEqual(vectors.store(self.conn, self.fact["id"]), "stored")
        row = vectors.load(self.conn, self.fact["id"])
        texts = vectors.fact_text(memory.get_fact(self.conn, self.fact["id"]))
        self.assertEqual(row["content_hash"], vectors.content_hash(texts))
        self.assertEqual(vectors.count(self.conn), 1)

    def test_missing_fact_is_reported_not_raised(self):
        self.assertEqual(vectors.store(self.conn, "no-such-fact"), "missing")
        self.assertIsNone(vectors.load(self.conn, "no-such-fact"))
        self.assertEqual(vectors.count(self.conn), 0)

    def test_a_soft_deleted_fact_is_not_embedded(self):
        # memory.delete_fact only sets deleted_at, so the row is still readable
        # and the naive store() would put erased content back into the index.
        self.assertEqual(vectors.store(self.conn, self.fact["id"]), "stored")
        memory.delete_fact(self.conn, self.fact["id"])
        self.assertEqual(vectors.store(self.conn, self.fact["id"]), "missing")
        row = vectors.load(self.conn, self.fact["id"])
        self.assertEqual(vectors.count(self.conn), 1)
        self.assertEqual(row["vector"], vectors.load(self.conn, self.fact["id"])["vector"])

    def test_a_soft_deleted_fact_that_was_never_stored_stays_empty(self):
        fact = memory.add_fact(self.conn, "person", "sam", "role", "engineer")
        memory.delete_fact(self.conn, fact["id"])
        self.assertEqual(vectors.store(self.conn, fact["id"]), "missing")
        self.assertEqual(vectors.count(self.conn), 0)

    def test_dimension_mismatch_is_rejected(self):
        vectors.store(self.conn, self.fact["id"], dim=64)
        with self.assertRaises(ValueError):
            vectors.store(self.conn, self.fact["id"], dim=128)
        with self.assertRaises(ValueError):
            vectors.load(self.conn, self.fact["id"], dim=128)

    def test_corrupt_vector_is_rejected_on_load(self):
        vectors.store(self.conn, self.fact["id"], dim=64)
        self.conn.execute(
            "UPDATE fact_embeddings SET vector = ? WHERE fact_id = ?",
            (b"\x00\x01\x02", self.fact["id"]),
        )
        with self.assertRaises(ValueError):
            vectors.load(self.conn, self.fact["id"], dim=64)

    def test_secret_fact_keeps_its_partition(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "health", "migraine", sensitivity="secret"
        )
        self.assertEqual(vectors.store(self.conn, fact["id"]), "stored")
        row = vectors.load(self.conn, fact["id"])
        self.assertEqual(row["sensitivity"], "secret")
        self.assertEqual(
            row["content_hash"],
            vectors.content_hash(vectors.fact_text(fact), sensitivity="secret"),
        )
        self.assertNotEqual(
            row["content_hash"], vectors.content_hash(vectors.fact_text(fact))
        )

    def test_load_only_serves_the_requested_partition(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "health", "migraine", sensitivity="secret"
        )
        vectors.store(self.conn, fact["id"])
        self.assertIsNotNone(vectors.load(self.conn, fact["id"], sensitivity="secret"))
        self.assertIsNone(vectors.load(self.conn, fact["id"], sensitivity="normal"))
        with self.assertRaises(ValueError):
            vectors.load(self.conn, fact["id"], sensitivity="not-a-partition")

    def test_meta_row_is_explicit_about_identity(self):
        vectors.store(self.conn, self.fact["id"], dim=64)
        meta = self.conn.execute(
            "SELECT model, dim, source FROM embedding_meta"
        ).fetchall()
        self.assertEqual([(row["model"], row["dim"], row["source"]) for row in meta],
                         [(vectors.DEFAULT_MODEL, 64, "hash")])


class ErasureTest(unittest.TestCase):
    """A vector is the fact's content: an erase that leaves it is no erase."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.fact = memory.add_fact(
            self.conn, "person", "maya", "health", "migraine", sensitivity="secret"
        )
        self.assertEqual(vectors.store(self.conn, self.fact["id"]), "stored")
        self.assertEqual(vectors.count(self.conn), 1)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_hard_forget_removes_the_subjects_vectors(self):
        privacy.forget_subject(self.conn, "maya", hard=True)
        self.assertEqual(vectors.count(self.conn), 0)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM fact_embeddings").fetchone()[0], 0
        )

    def test_purge_tombstones_removes_the_vectors(self):
        memory.delete_fact(self.conn, self.fact["id"])
        self.conn.execute(
            "UPDATE facts SET deleted_at = '2000-01-01T00:00:00+00:00' WHERE id = ?",
            (self.fact["id"],),
        )
        self.conn.commit()
        privacy.purge_tombstones(self.conn, older_than_days=0)
        self.assertEqual(vectors.count(self.conn), 0)

    def test_the_erase_is_audited_with_the_vector_count(self):
        privacy.forget_subject(self.conn, "maya", hard=True)
        row = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'privacy.forget'"
            " ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertIn('"embeddings":1', row["detail"])


class MigrationV34Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_v34_creates_tables_without_backfilling(self):
        migrations.migrate(self.conn, target=33, snapshot=False)
        # Insert pre-v48 rows directly: current memory.add_fact already writes
        # recorded_at, which v48 introduces.
        for fact_id, subject, value in (("f1", "maya", "co-founder"), ("f2", "sam", "engineer")):
            self.conn.execute(
                "INSERT INTO facts(id, subject_type, subject_id, predicate, object, "
                "confidence, provenance, created_by, updated_at) "
                "VALUES (?, 'person', ?, 'role', ?, 0.8, '[]', 'user', ?)",
                (fact_id, subject, value, "2026-01-01T00:00:00+00:00"),
            )
        self.conn.commit()
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        self.assertEqual(migrations.LATEST_VERSION, 59)
        self.assertEqual(vectors.count(self.conn), 0)
        tables = {
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertIn("fact_embeddings", tables)
        self.assertIn("embedding_meta", tables)

    def test_v34_snapshots_before_it_makes_the_store_unreadable_to_v33(self):
        v34 = next(item for item in migrations.MIGRATIONS if item.version == 34)
        self.assertTrue(v34.destructive)
        self.assertEqual(migrations.migrate(self.conn, target=33, snapshot=False), 33)
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        snapshots = list(
            (self.home / "backups").glob(
                "pre-migrate-v33-to-v{}-*.db".format(migrations.LATEST_VERSION)
            )
        )
        self.assertEqual(len(snapshots), 1)


if __name__ == "__main__":
    unittest.main()

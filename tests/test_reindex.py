"""Resumable local reindex of the embedding store (#68 V2).

The acceptance bar for this slice is AC3: the reindex is idempotent, it resumes
at the last committed batch after an interruption, and it runs with no network
at all.  V3 now reads these vectors as search's semantic source, so a reindex
can change retrieval: the ranking test below asserts that source appears rather
than that results are unchanged.

Run with: ``python3 -m unittest tests.test_reindex -v``
"""

import ast
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import memory, reindex, vectors
from daythread.cli import main
from daythread.db import connect, init_db

ROOT = Path(__file__).resolve().parents[1]


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ReindexTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        self.facts = [
            memory.add_fact(self.conn, "person", "maya", "role", "co-founder"),
            memory.add_fact(self.conn, "person", "sam", "role", "engineer"),
            memory.add_fact(self.conn, "person", "ada", "role", "researcher"),
            memory.add_fact(self.conn, "org", "daythread", "stage", "seed"),
            memory.add_fact(self.conn, "person", "lin", "role", "designer"),
        ]
        self.ids = sorted(fact["id"] for fact in self.facts)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_a_full_run_embeds_every_live_fact(self):
        report = reindex.reindex(self.conn, batch_size=2)
        self.assertTrue(report["done"])
        self.assertEqual(report["processed"], 5)
        self.assertEqual(report["stored"], 5)
        self.assertEqual(report["unchanged"], 0)
        self.assertEqual(report["skipped"], 0)
        self.assertEqual(report["bad_vectors"], 0)
        self.assertEqual(report["batches"], 3)
        self.assertEqual(vectors.count(self.conn), 5)
        for fact_id in self.ids:
            self.assertIsNotNone(vectors.load(self.conn, fact_id))

    def test_a_second_run_is_idempotent(self):
        reindex.reindex(self.conn)
        before = {
            fact_id: vectors.load(self.conn, fact_id)["vector"] for fact_id in self.ids
        }
        report = reindex.reindex(self.conn)
        self.assertTrue(report["done"])
        self.assertEqual(report["stored"], 0)
        self.assertEqual(report["unchanged"], 5)
        self.assertEqual(vectors.count(self.conn), 5)
        after = {
            fact_id: vectors.load(self.conn, fact_id)["vector"] for fact_id in self.ids
        }
        self.assertEqual(after, before)

    def test_a_limit_stops_after_the_committed_batches_and_the_next_run_resumes(self):
        first = reindex.reindex(self.conn, batch_size=1, limit=2)
        self.assertFalse(first["done"])
        self.assertEqual(first["processed"], 2)
        self.assertEqual(first["run_processed"], 2)
        # Only the two committed batches are in the store: a limit is not a
        # promise to finish, it is a promise to stop at a batch boundary.
        self.assertEqual(vectors.count(self.conn), 2)

        second = reindex.reindex(self.conn, batch_size=1)
        self.assertTrue(second["done"])
        self.assertEqual(second["run_processed"], 3)
        self.assertEqual(second["processed"], 5)
        self.assertEqual(second["processed"], second["stored"] + second["unchanged"])
        self.assertEqual(vectors.count(self.conn), 5)

    def test_a_failed_batch_rolls_back_every_fact_in_it(self):
        # The failure must land *after* a fact of the same batch was written:
        # failing before the first write of a batch proves nothing about
        # rollback.  Here the second fact of a two-fact batch explodes.
        target = self.ids[3]
        original = vectors.store

        def flaky(conn, fact_id, **kwargs):
            if fact_id == target:
                raise RuntimeError("simulated crash mid-batch")
            return original(conn, fact_id, **kwargs)

        with mock.patch.object(vectors, "store", side_effect=flaky):
            with self.assertRaises(RuntimeError):
                reindex.reindex(self.conn, batch_size=2)
        # The first batch committed; the second rolled back whole, including
        # the fact that succeeded before the failure, and its checkpoint never
        # landed.
        self.assertEqual(vectors.count(self.conn), 2)
        checkpoint = reindex.read_checkpoint(self.conn)
        self.assertFalse(checkpoint["done"])
        self.assertEqual(checkpoint["cursor"], self.ids[1])

        report = reindex.reindex(self.conn, batch_size=2)
        self.assertTrue(report["done"])
        self.assertEqual(report["processed"], 5)
        self.assertEqual(vectors.count(self.conn), 5)

    def test_switching_the_model_mid_run_aborts(self):
        reindex.reindex(self.conn, model="model-a", batch_size=1, limit=1)
        with self.assertRaises(ValueError) as caught:
            reindex.reindex(self.conn, model="model-b")
        message = str(caught.exception)
        self.assertIn("unfinished", message)
        self.assertIn("model-a", message)
        self.assertEqual(vectors.count(self.conn, model="model-a"), 1)
        self.assertEqual(vectors.count(self.conn, model="model-b"), 0)

        report = reindex.reindex(self.conn, model="model-b", restart=True, batch_size=2)
        self.assertTrue(report["done"])
        self.assertEqual(report["model"], "model-b")
        self.assertEqual(vectors.count(self.conn, model="model-b"), 5)

    def test_a_stored_vector_at_another_dimension_is_refused(self):
        # The preflight refuses to start rather than mixing widths in one
        # model's index: two dimensions cannot be compared by cosine.
        self.conn.execute(
            "INSERT INTO fact_embeddings"
            "(fact_id, model, dim, vector, content_hash, sensitivity, updated_at)"
            " VALUES(?, ?, ?, ?, ?, ?, ?)",
            (
                self.ids[0],
                vectors.DEFAULT_MODEL,
                512,
                b"\x00" * (512 * 4),
                "stray",
                "normal",
                "2026-01-01T00:00:00Z",
            ),
        )
        self.conn.commit()
        with self.assertRaises(ValueError) as caught:
            reindex.reindex(self.conn)
        self.assertIn("dim", str(caught.exception))
        self.assertEqual(vectors.count(self.conn), 1)

    def test_a_corrupt_stored_vector_is_discarded_and_counted(self):
        vectors.store(self.conn, self.ids[0])
        self.conn.execute(
            "UPDATE fact_embeddings SET vector = ? WHERE fact_id = ?",
            (b"\x00\x01\x02", self.ids[0]),
        )
        self.conn.commit()

        report = reindex.reindex(self.conn, batch_size=2)
        self.assertTrue(report["done"])
        self.assertEqual(report["bad_vectors"], 1)
        self.assertEqual(report["stored"], 5)
        self.assertEqual(vectors.count(self.conn), 5)
        # The bad blob was replaced by a valid one, not left in the index.
        self.assertEqual(len(vectors.load(self.conn, self.ids[0])["vector"]), 256 * 4)

    def test_a_fact_erased_between_selection_and_embedding_is_skipped(self):
        target = self.ids[3]
        original = vectors.store
        deleted = {"done": False}

        def erase_then_store(conn, fact_id, **kwargs):
            if fact_id == target and not deleted["done"]:
                memory.delete_fact(conn, fact_id)
                deleted["done"] = True
            return original(conn, fact_id, **kwargs)

        with mock.patch.object(vectors, "store", side_effect=erase_then_store):
            report = reindex.reindex(self.conn, batch_size=2)
        self.assertTrue(report["done"])
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["processed"], 5)
        self.assertEqual(vectors.count(self.conn), 4)

    def test_a_soft_deleted_fact_never_gets_a_vector(self):
        memory.delete_fact(self.conn, self.ids[0])
        report = reindex.reindex(self.conn)
        self.assertTrue(report["done"])
        self.assertIsNone(vectors.load(self.conn, self.ids[0]))
        self.assertEqual(vectors.count(self.conn), 4)

    def test_the_run_opens_no_socket(self):
        with mock.patch(
            "socket.socket", side_effect=AssertionError("reindex opened a socket")
        ), mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("reindex opened a socket"),
        ):
            report = reindex.reindex(self.conn, batch_size=2)
        self.assertTrue(report["done"])
        self.assertEqual(vectors.count(self.conn), 5)

    def test_the_reindex_modules_import_no_network_stack(self):
        network = {"socket", "ssl", "urllib", "http", "requests", "asyncio", "net"}
        for name in ("daythread/reindex.py", "daythread/vectors.py"):
            tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0] for alias in node.names)
                elif (
                    isinstance(node, ast.ImportFrom)
                    and node.level == 0
                    and node.module
                ):
                    imported.add(node.module.split(".")[0])
            self.assertEqual(
                imported & network,
                set(),
                "{} imports a network module".format(name),
            )

    def test_reindex_adds_the_semantic_source(self):
        # The fixture has one lexical candidate, so RRF normalization keeps its
        # score at 1.0 either way; what must change is the source list.
        before = memory.hybrid_search(self.conn, "co-founder", limit=5, explain=True)
        reindex.reindex(self.conn)
        after = memory.hybrid_search(self.conn, "co-founder", limit=5, explain=True)
        self.assertNotIn(
            "semantic",
            [source["source"] for source in before["candidates"][0]["sources"]],
        )
        self.assertIn(
            "semantic",
            [source["source"] for source in after["candidates"][0]["sources"]],
        )
        self.assertEqual(
            [row["id"] for row in before["results"]],
            [row["id"] for row in after["results"]],
        )


class ReindexCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        for subject in ("maya", "sam", "ada"):
            code, _, err = run_cli(
                [
                    "--home",
                    self.home,
                    "fact",
                    "add",
                    "--type",
                    "person",
                    "--subject",
                    subject,
                    "--predicate",
                    "role",
                    "--value",
                    "engineer",
                ]
            )
            self.assertEqual(code, 0, err)

    def tearDown(self):
        self.tmp.cleanup()

    def test_progress_lines_go_to_stderr_and_the_summary_to_stdout(self):
        code, out, err = run_cli(
            ["--home", self.home, "memory", "reindex", "--batch", "1"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("batch 1", err)
        self.assertIn("batch 3", err)
        self.assertIn("done", out)
        self.assertIn("3 vector(s)", out)

    def test_a_limited_run_says_partial_and_the_next_run_resumes(self):
        code, out, err = run_cli(
            ["--home", self.home, "memory", "reindex", "--batch", "1", "--limit", "1"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("partial", out)

        code, out, err = run_cli(["--home", self.home, "memory", "reindex"])
        self.assertEqual(code, 0, err)
        self.assertIn("done", out)
        self.assertIn("3 vector(s)", out)
        # The checkpoint counts the first invocation's batch, so the resumed run
        # reports the second (and final) batch with the cumulative counters.
        self.assertIn("batch 2", err)
        self.assertIn("processed 3", err)

    def test_json_prints_only_the_report(self):
        code, out, err = run_cli(
            ["--home", self.home, "memory", "reindex", "--json"]
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["done"])
        self.assertEqual(payload["processed"], 3)
        self.assertEqual(payload["model"], vectors.DEFAULT_MODEL)
        self.assertEqual(payload["dim"], vectors.DEFAULT_DIM)
        self.assertEqual(payload["embeddings"], 3)
        self.assertEqual(err, "")

    def test_switching_the_cli_model_mid_run_fails_loudly(self):
        code, _, err = run_cli(
            [
                "--home",
                self.home,
                "memory",
                "reindex",
                "--model",
                "model-a",
                "--batch",
                "1",
                "--limit",
                "1",
            ]
        )
        self.assertEqual(code, 0, err)
        code, out, err = run_cli(
            ["--home", self.home, "memory", "reindex", "--model", "model-b"]
        )
        self.assertEqual(code, 2)
        self.assertIn("unfinished", err)
        self.assertEqual(out, "")

        code, out, err = run_cli(
            [
                "--home",
                self.home,
                "memory",
                "reindex",
                "--model",
                "model-b",
                "--restart",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("done", out)


if __name__ == "__main__":
    unittest.main()

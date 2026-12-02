import hashlib
import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import db, ledger, migrations, runtime
from daythread.cli import main
from daythread.db import canonical, connect, init_db
from daythread.errors import LedgerCorruptError
from daythread.ledger import (
    ANCHOR_FILENAME,
    PROOF_FORMAT,
    anchor_file,
    build_proof,
    checkpoint_run,
    checkpoint_signature_valid,
    get_checkpoints,
    get_steps,
    localize_tamper,
    merkle_root,
    merkle_siblings,
    root_from_siblings,
    verify_ledger,
    verify_proof,
    verify_proof_offline,
    verify_run,
    write_anchor,
)


def leaf(index):
    return hashlib.sha256("leaf-{}".format(index).encode("utf-8")).hexdigest()


REFERENCE_ROOTS = {
    1: "d2dbf006f96dd05044a8f63d8f118f23925ba4cc5750f8b6c8e287fd506c8188",
    2: "8b0f563106070048a1057926820c7118dec20b8a73715544f4528487c16dc0d7",
    3: "d67d9c98dea63cd27037f054b1991a8c5f1518df375b9c0bcdac15ba4ef853ed",
    4: "476c4a255bbaa3fa397182c77cb1bc85be71aa10349349f67e5c2bdd0453bfa0",
    5: "860a3896f4e89ce155ab1520180baa7eed0e61fd6ea331606090f564b5e8b30a",
    7: "cb198ed6975098c9c8e3180acecdfe4b05ecdf716c0bafcedc8b26f7306bb62e",
    1000: "89151ca3e644b2be7ac32c8241aa3fa6fadd2ec30034c8a4e30325471fc31912",
}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _cli(self, argv):
        return run_cli(
            [
                "--home",
                str(self.home),
                "--db",
                str(self.home / "db.sqlite"),
            ]
            + argv
        )

    def _completed_run(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "launch.md", "content": "hello"},
            intent="test",
        )
        self.assertEqual(run["state"], "completed")
        return run

    def test_chain_verifies(self):
        run = self._completed_run()
        ok, errors = verify_run(self.conn, run["id"])
        self.assertTrue(ok, errors)
        self.assertGreaterEqual(len(get_steps(self.conn, run["id"])), 4)

    def test_tamper_detected(self):
        run = self._completed_run()
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND kind = 'executed'",
            ('{"tampered":true}', run["id"]),
        )
        self.conn.commit()
        ok, errors = verify_run(self.conn, run["id"])
        self.assertFalse(ok)
        self.assertTrue(errors)

    def test_merkle_root_reference_vectors(self):
        """1, 2, 3, 1000 leaves and odd counts have pinned roots."""
        for count, expected in REFERENCE_ROOTS.items():
            with self.subTest(count=count):
                self.assertEqual(
                    merkle_root([leaf(index) for index in range(count)]), expected
                )

    def test_merkle_paths_round_trip_for_odd_counts(self):
        for count in (1, 3, 5, 7, 9, 17):
            leaves = [leaf(index) for index in range(count)]
            root = merkle_root(leaves)
            for index in range(count):
                with self.subTest(count=count, index=index):
                    siblings = merkle_siblings(leaves, index)
                    self.assertEqual(root_from_siblings(leaves[index], siblings), root)

    def test_checkpoints_link_and_commit_to_the_chain(self):
        run = self._completed_run()
        steps = get_steps(self.conn, run["id"])
        created = checkpoint_run(self.conn, run["id"], self.home, interval=2, final=True)
        self.assertEqual(len(created), (len(steps) + 1) // 2)
        checkpoints = get_checkpoints(self.conn, run["id"])
        previous = ""
        for index, checkpoint in enumerate(checkpoints):
            with self.subTest(checkpoint=index):
                self.assertEqual(checkpoint["prev_checkpoint_hash"], previous)
                self.assertTrue(
                    checkpoint_signature_valid(
                        checkpoint, ledger.crypto.load_ledger_key(self.home)
                    )
                )
                covered = steps[
                    checkpoint["start_seq"] : checkpoint["end_seq"] + 1
                ]
                self.assertEqual(
                    checkpoint["root_hash"],
                    merkle_root([step["hash"] for step in covered]),
                )
                previous = ledger.checkpoint_digest(checkpoint)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM events WHERE type = 'ledger.checkpointed'"
            ).fetchone()[0],
            len(checkpoints),
        )
        result = verify_ledger(self.conn, run["id"], home=self.home, create=False)
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["mode"], "checkpoint")
        self.assertEqual(result["checkpoints"], len(checkpoints))

    def test_proof_verifies_unanchored_and_anchored(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, interval=2, final=True)
        proof = build_proof(self.conn, run["id"], 2, self.home)
        self.assertEqual(proof["format"], PROOF_FORMAT)
        self.assertEqual(proof["run_id"], run["id"])
        self.assertEqual(proof["seq"], 2)
        self.assertEqual(proof["start_seq"], 2)
        self.assertEqual(proof["leaf_index"], 0)

        unanchored = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertTrue(unanchored["ok"], unanchored["errors"])
        self.assertFalse(unanchored["anchored"])
        self.assertEqual(unanchored["verified_against"], "database")

        write_anchor(self.conn, run["id"], self.home)
        anchored = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertTrue(anchored["ok"], anchored["errors"])
        self.assertTrue(anchored["anchored"])
        self.assertEqual(anchored["verified_against"], "anchor")

    def test_proof_verifies_offline_with_anchor_only(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, final=True)
        write_anchor(self.conn, run["id"], self.home)
        proof = build_proof(self.conn, run["id"], 1, self.home)
        anchor = ledger.load_anchor(anchor_file(self.home), self.home)
        self.conn.close()
        self.conn = connect(self.home / "db.sqlite")
        result = verify_proof_offline(proof, anchor, self.home)
        self.assertTrue(result["ok"], result["errors"])
        self.assertTrue(result["anchored"])

    def test_proof_rejects_wrong_run(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, final=True)
        proof = build_proof(self.conn, run["id"], 1, self.home)
        proof["run_id"] = "another-run"
        result = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "run_mismatch")

    def test_proof_rejects_wrong_seq(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, interval=2, final=True)
        proof = build_proof(self.conn, run["id"], 2, self.home)
        proof["seq"] = 3
        result = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "seq_mismatch")

    def test_proof_rejects_corrupt_sibling_path(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, interval=2, final=True)
        proof = build_proof(self.conn, run["id"], 3, self.home)
        self.assertTrue(proof["siblings"])
        proof["siblings"][0]["hash"] = "00" * 32
        result = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "proof_root_mismatch")
        self.assertEqual(result["first_bad_seq"], 3)

    def test_tampered_middle_step_is_localized_to_the_exact_seq(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, interval=2, final=True)
        steps = get_steps(self.conn, run["id"])
        middle = len(steps) // 2
        seq = steps[middle]["seq"]
        proof = build_proof(self.conn, run["id"], seq, self.home)
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = ?",
            ('{"tampered":true}', run["id"], seq),
        )
        self.conn.commit()

        localized = localize_tamper(self.conn, run["id"])
        self.assertFalse(localized["ok"])
        self.assertEqual(localized["first_bad_seq"], seq)
        self.assertNotEqual(localized["expected"], localized["actual"])

        result = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["first_bad_seq"], seq)
        self.assertEqual(result["errors"][0]["code"], "step_tampered")

        verified = verify_ledger(self.conn, run["id"], home=self.home, create=False)
        self.assertFalse(verified["ok"])
        self.assertEqual(verified["first_bad_seq"], seq)
        self.assertTrue(any("hash mismatch" in error for error in verified["errors"]))

    def test_invalid_checkpoint_signature_fails_closed(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, final=True)
        proof = build_proof(self.conn, run["id"], 1, self.home)
        checkpoint = get_checkpoints(self.conn, run["id"])[0]
        self.conn.execute(
            "UPDATE ledger_checkpoints SET signature = ? WHERE id = ?",
            ("00" * 32, checkpoint["id"]),
        )
        self.conn.commit()
        proof["signature"] = "00" * 32
        result = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "signature_invalid")
        verified = verify_ledger(self.conn, run["id"], home=self.home, create=False)
        self.assertFalse(verified["ok"])
        self.assertTrue(
            any("signature" in error for error in verified["errors"]), verified["errors"]
        )

    def test_missing_checkpoint_falls_back_to_the_linear_chain(self):
        run = self._completed_run()
        self.assertEqual(get_checkpoints(self.conn, run["id"]), [])
        result = verify_ledger(self.conn, run["id"], home=self.home, create=False)
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["mode"], "linear")
        self.assertIn("no checkpoints", result["note"])
        self.assertEqual(result["first_bad_seq"], None)

    def test_corrupt_proof_document_is_a_structured_error(self):
        run = self._completed_run()
        result = verify_proof(self.conn, run["id"], "not an object", home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "invalid_proof")
        malformed = {
            "format": PROOF_FORMAT,
            "run_id": run["id"],
            "seq": 1,
            "leaf_hash": leaf(1),
            "root_hash": leaf(2),
            "checkpoint_id": "missing",
            "signature": "00",
            "siblings": "not-a-list",
        }
        result = verify_proof(self.conn, run["id"], malformed, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "invalid_siblings")

    def test_tampered_anchor_fails_closed(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, final=True)
        proof = build_proof(self.conn, run["id"], 1, self.home)
        write_anchor(self.conn, run["id"], self.home)
        path = anchor_file(self.home)
        document = json.loads(path.read_text())
        document["runs"][run["id"]]["checkpoints"][0]["root_hash"] = "00" * 32
        path.write_text(json.dumps(document))
        result = verify_proof(self.conn, run["id"], proof, home=self.home)
        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "anchor_invalid")

    def test_anchor_write_does_not_follow_a_planted_temp_symlink(self):
        run = self._completed_run()
        checkpoint_run(self.conn, run["id"], self.home, final=True)
        decoy = Path(self.home) / "decoy.txt"
        decoy.write_text("do not touch")
        planted = anchor_file(self.home).with_name(ANCHOR_FILENAME + ".tmp")
        try:
            planted.symlink_to(decoy)
        except OSError:
            self.skipTest("symlinks unavailable")
        path = write_anchor(self.conn, run["id"], self.home)
        self.assertEqual(decoy.read_text(), "do not touch")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_broken_chain_is_never_checkpointed(self):
        run = self._completed_run()
        steps = get_steps(self.conn, run["id"])
        self.conn.execute(
            "UPDATE run_steps SET hash = ? WHERE run_id = ? AND seq = ?",
            ("00" * 32, run["id"], steps[0]["seq"]),
        )
        self.conn.commit()
        with self.assertRaises(LedgerCorruptError):
            build_proof(self.conn, run["id"], steps[-1]["seq"], self.home)
        self.assertEqual(get_checkpoints(self.conn, run["id"]), [])

    def test_cli_proof_round_trip_and_stable_exit_codes(self):
        run = self._completed_run()
        code, out, err = self._cli(["ledger", run["id"], "--checkpoint"])
        self.assertEqual(code, 0, err)
        self.assertIn("checkpointed", out)
        anchor = Path(self.home) / ANCHOR_FILENAME
        self.assertTrue(anchor.exists())

        code, out, err = self._cli(["ledger", run["id"], "--proof", "1"])
        self.assertEqual(code, 0, err)
        proof = json.loads(out)
        proof_path = self.home / "proof.json"
        proof_path.write_text(json.dumps(proof))

        code, out, err = self._cli(
            ["--json", "ledger", run["id"], "--verify", "--proof", str(proof_path)]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["ok"])

        bad = dict(proof)
        bad["seq"] = 2
        proof_path.write_text(json.dumps(bad))
        code, out, err = self._cli(
            ["--json", "ledger", run["id"], "--verify", "--proof", str(proof_path)]
        )
        self.assertEqual(code, 1)
        document = json.loads(out)
        self.assertFalse(document["ok"])
        self.assertEqual(document["errors"][0]["code"], "seq_mismatch")
        self.assertIn("error: proof verification failed", err)

        proof_path.write_text("{not json")
        code, out, err = self._cli(
            ["--json", "ledger", run["id"], "--verify", "--proof", str(proof_path)]
        )
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["errors"][0]["code"], "invalid_proof_json")
        self.assertIn("code: invalid_proof_json", err)

    def test_cli_old_verify_still_reports_first_bad_seq(self):
        run = self._completed_run()
        code, out, err = self._cli(["ledger", run["id"], "--verify"])
        self.assertEqual(code, 0, err)
        self.assertIn("ledger OK", out)

        steps = get_steps(self.conn, run["id"])
        middle = len(steps) // 2
        seq = steps[middle]["seq"]
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = ?",
            ('{"tampered":true}', run["id"], seq),
        )
        self.conn.commit()
        code, out, err = self._cli(["ledger", run["id"], "--verify"])
        self.assertNotEqual(code, 0)
        self.assertIn("TAMPERED", out)
        self.assertIn("first bad seq: {}".format(seq), out)
        self.assertIn("expected:", out)
        self.assertIn("actual:", out)

    def test_v18_database_upgrades_to_v19_and_keeps_old_rows(self):
        path = self.home / "v18.sqlite"
        conn = connect(path)
        conn.executescript(db.SCHEMA)
        conn.execute("INSERT INTO meta(key, value) VALUES('schema_version', '1')")
        conn.commit()
        self.assertEqual(migrations.migrate(conn, target=18), 18)
        conn.execute(
            """
            INSERT INTO runs(
                id, intent, tool, args, state, risk, decision, created_at, updated_at
            ) VALUES ('old-run', 'old', 'note.write', '{}', 'completed',
                      'write', 'allow', 't0', 't0')
            """
        )
        conn.commit()
        ledger.append_step(conn, "old-run", "note", {"kept": True})
        before = get_steps(conn, "old-run")
        conn.close()

        conn = connect(path)
        self.assertEqual(migrations.current_version(conn), 18)
        self.assertEqual(migrations.migrate(conn), migrations.LATEST_VERSION)
        self.assertEqual(migrations.current_version(conn), 19)
        self.assertIsNotNone(
            conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='ledger_checkpoints'"
            ).fetchone()
        )
        self.assertIsNotNone(
            conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name='idx_ledger_checkpoints_run_end'"
            ).fetchone()
        )
        self.assertEqual(get_steps(conn, "old-run"), before)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM run_steps").fetchone()[0], 1)
        conn.close()

        # The normal startup path repeats the DDL before the migration runs.
        conn = connect(path)
        init_db(conn)
        self.assertEqual(migrations.current_version(conn), 19)
        self.assertEqual(get_steps(conn, "old-run"), before)
        conn.close()

    def test_perf_10k_verify_under_one_second_and_proof_under_100ms(self):
        """Unit-scale performance guard: no slow benchmark suite in the default run."""
        run_id = "perf-run"
        self.conn.execute(
            """
            INSERT INTO runs(
                id, intent, tool, args, state, risk, decision, created_at, updated_at
            ) VALUES (?, 'perf', 'note.write', '{}', 'running',
                      'write', 'allow', 't0', 't0')
            """,
            (run_id,),
        )
        rows = []
        previous = ""
        created_at = "2026-01-01T00:00:00+00:00"
        for seq in range(10000):
            body = {
                "run_id": run_id,
                "seq": seq,
                "kind": "note",
                "payload": {"i": seq},
                "prev_hash": previous,
                "created_at": created_at,
            }
            digest = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
            rows.append(
                (
                    "perf-{}".format(seq),
                    run_id,
                    seq,
                    "note",
                    canonical({"i": seq}),
                    previous,
                    digest,
                    created_at,
                )
            )
            previous = digest
        self.conn.executemany(
            """
            INSERT INTO run_steps(id, run_id, seq, kind, payload, prev_hash, hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self.conn.commit()

        checkpoint_run(self.conn, run_id, self.home, interval=256)
        started = time.perf_counter()
        result = verify_ledger(self.conn, run_id, home=self.home, create=False)
        verify_seconds = time.perf_counter() - started
        self.assertTrue(result["ok"], result["errors"])
        self.assertLess(verify_seconds, 1.0)

        started = time.perf_counter()
        proof = build_proof(self.conn, run_id, 7777, self.home)
        proof_seconds = time.perf_counter() - started
        self.assertLess(proof_seconds, 0.1)
        self.assertEqual(proof["seq"], 7777)
        started = time.perf_counter()
        verified = verify_proof(self.conn, run_id, proof, home=self.home)
        proof_verify_seconds = time.perf_counter() - started
        self.assertTrue(verified["ok"], verified["errors"])
        self.assertLess(proof_verify_seconds, 0.1)


if __name__ == "__main__":
    unittest.main()

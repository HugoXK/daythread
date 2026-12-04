import hashlib
import io
import json
import os
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from daythread import runtime
from daythread.cli import main
from daythread.db import canonical, connect, init_db
from daythread.ledger import (
    ANCHOR_FORMAT,
    CHECKPOINT_FORMAT,
    LEDGER_KEY_ENV,
    PROOF_FORMAT,
    LedgerProofError,
    anchor_status,
    append_step,
    build_proof,
    checkpoint_digest,
    checkpoint_for_seq,
    checkpoint_run,
    checkpoint_signature,
    checkpoint_signature_valid,
    create_checkpoint,
    get_steps,
    leaf_hash,
    list_checkpoints,
    load_anchor,
    merkle_levels,
    merkle_root,
    merkle_siblings,
    sibling_path_positions,
    sign_checkpoint,
    verify_anchor,
    verify_checkpoint_signature,
    verify_inclusion,
    verify_proof,
    verify_proof_offline,
    verify_run,
    verify_run_detailed,
    write_anchor,
)
from daythread.migrations import LATEST_VERSION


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

    def test_chain_verifies(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "launch.md", "content": "hello"},
            intent="test",
        )
        self.assertEqual(run["state"], "completed")
        ok, errors = verify_run(self.conn, run["id"])
        self.assertTrue(ok, errors)
        self.assertGreaterEqual(len(get_steps(self.conn, run["id"])), 4)

    def test_tamper_detected(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "launch.md", "content": "hello"},
            intent="test",
        )
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND kind = 'executed'",
            ('{"tampered":true}', run["id"]),
        )
        self.conn.commit()
        ok, errors = verify_run(self.conn, run["id"])
        self.assertFalse(ok)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()


def _reference_root(leaves):
    """Independent reference implementation for the documented tree rule."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        parent = []
        for index in range(0, len(current), 2):
            if index + 1 < len(current):
                parent.append(
                    hashlib.sha256(
                        (current[index] + current[index + 1]).encode("utf-8")
                    ).hexdigest()
                )
            else:
                parent.append(current[index])
        levels.append(parent)
    return levels[-1][0] if levels else ""


def _bulk_steps(conn, run_id, count):
    rows = []
    prev = ""
    for seq in range(count):
        created_at = "2026-01-01T00:00:{:02d}+00:00".format(seq % 60)
        body = {
            "run_id": run_id,
            "seq": seq,
            "kind": "bulk",
            "payload": {"i": seq},
            "prev_hash": prev,
            "created_at": created_at,
        }
        digest = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
        rows.append(
            (
                uuid4().hex,
                run_id,
                seq,
                "bulk",
                canonical({"i": seq}),
                prev,
                digest,
                created_at,
            )
        )
        prev = digest
    conn.executemany(
        "INSERT INTO run_steps(id, run_id, seq, kind, payload, prev_hash, hash,"
        " created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()


class MerkleTreeTest(unittest.TestCase):
    def test_empty_tree_has_empty_root(self):
        self.assertEqual(merkle_root([]), "")
        self.assertEqual(merkle_levels([]), [])

    def test_single_leaf_root_is_the_leaf(self):
        self.assertEqual(merkle_root(["deadbeef"]), "deadbeef")

    def test_reference_roots_match_frozen_vectors(self):
        leaves = [
            hashlib.sha256("leaf-{}".format(i).encode("utf-8")).hexdigest()
            for i in range(5)
        ]
        expected = {
            1: "d2dbf006f96dd05044a8f63d8f118f23925ba4cc5750f8b6c8e287fd506c8188",
            2: "980cf4c37f098c84759e9e66592cd515f70dc326e907370ff2f0715bb763e3cc",
            3: "bddd6ab60beb15e59422dd4eaaa923945a6f082cd00ab6f0ebf4b8dd6a404976",
            4: "a1f8a519d07b6d53d24b4b4d3e61d60bbc52f3360ad15e0ec858c82b5a01ec95",
            5: "fcb65e2069b833e64badbfa9ab40fcca9108e51434e907045a377580d1a77f28",
        }
        for size, root in expected.items():
            self.assertEqual(merkle_root(leaves[:size]), root, size)
            self.assertEqual(_reference_root(leaves[:size]), root, size)

    def test_thousand_leaves_match_reference(self):
        leaves = [
            hashlib.sha256("leaf-{}".format(i).encode("utf-8")).hexdigest()
            for i in range(1000)
        ]
        self.assertEqual(merkle_root(leaves), _reference_root(leaves))

    def test_odd_node_is_promoted_not_duplicated(self):
        leaves = ["aa", "bb", "cc"]
        left = hashlib.sha256(("aa" + "bb").encode("utf-8")).hexdigest()
        expected = hashlib.sha256((left + "cc").encode("utf-8")).hexdigest()
        self.assertEqual(merkle_root(leaves), expected)
        self.assertEqual(merkle_levels(leaves)[1], [left, "cc"])

    def test_inclusion_round_trip_for_every_index(self):
        for size in range(1, 18):
            leaves = ["{:02x}{}".format(i, "x" * 62) for i in range(size)]
            root = merkle_root(leaves)
            for index in range(size):
                siblings = merkle_siblings(leaves, index)
                self.assertTrue(
                    verify_inclusion(leaves[index], siblings, root),
                    "size {} index {}".format(size, index),
                )

    def test_sibling_path_positions_match_merkle_siblings(self):
        """The index-only walk and the tree walk must agree under promotion."""
        for size in range(1, 18):
            leaves = ["{:02x}{}".format(i, "x" * 62) for i in range(size)]
            for index in range(size):
                expected = [
                    item["position"] for item in merkle_siblings(leaves, index)
                ]
                self.assertEqual(
                    sibling_path_positions(index, size),
                    expected,
                    "size {} index {}".format(size, index),
                )

    def test_inclusion_rejects_wrong_leaf_root_or_sibling(self):
        leaves = ["aa", "bb", "cc", "dd", "ee"]
        root = merkle_root(leaves)
        siblings = merkle_siblings(leaves, 2)
        self.assertFalse(verify_inclusion("ff", siblings, root))
        self.assertFalse(verify_inclusion(leaves[2], siblings, "00" * 32))
        broken = [dict(item) for item in siblings]
        broken[0]["hash"] = "11" * 32
        self.assertFalse(verify_inclusion(leaves[2], broken, root))
        self.assertFalse(verify_inclusion(leaves[2], [{"position": "up", "hash": "aa"}], root))
        self.assertFalse(verify_inclusion(leaves[2], "not-a-list", root))

    def test_siblings_reject_bad_index(self):
        with self.assertRaises(LedgerProofError):
            merkle_siblings([], 0)
        with self.assertRaises(LedgerProofError):
            merkle_siblings(["aa"], 1)
        with self.assertRaises(LedgerProofError):
            merkle_siblings(["aa"], -1)


class CheckpointTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "hello"},
            intent="test",
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _drop_checkpoints(self):
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (self.run["id"],)
        )
        self.conn.commit()

    def test_in_band_checkpoint_counts_steps_since_the_last_window(self):
        # Completion already folded seq 0..last; an absolute `(seq+1) % N`
        # trigger would then skip the next window entirely (Reviewer 3's
        # 260-appended-steps repro), so the trigger counts pending steps.
        last = int(get_steps(self.conn, self.run["id"])[-1]["seq"])
        for index in range(4):
            append_step(
                self.conn,
                self.run["id"],
                "tick",
                {"i": index},
                checkpoint_every=4,
            )
        checkpoints = list_checkpoints(self.conn, self.run["id"])
        self.assertEqual(
            [(item["start_seq"], item["end_seq"]) for item in checkpoints],
            [(0, last), (last + 1, last + 4)],
        )

    def test_migration_v19_creates_the_table(self):
        self.assertEqual(LATEST_VERSION, 26)
        row = self.conn.execute(
            "SELECT version FROM schema_migrations WHERE version = 19"
        ).fetchone()
        self.assertIsNotNone(row)
        table = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
            " AND name='ledger_checkpoints'"
        ).fetchone()
        self.assertIsNotNone(table)
        index = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
            " AND name='idx_ledger_checkpoints_run'"
        ).fetchone()
        self.assertIsNotNone(index)

    def test_completion_checkpoints_the_whole_run(self):
        checkpoints = list_checkpoints(self.conn, self.run["id"])
        self.assertTrue(checkpoints)
        steps = get_steps(self.conn, self.run["id"])
        self.assertEqual(checkpoints[0]["start_seq"], 0)
        self.assertEqual(checkpoints[-1]["end_seq"], steps[-1]["seq"])
        window = [step for step in steps if step["seq"] <= checkpoints[-1]["end_seq"]]
        self.assertEqual(
            checkpoints[-1]["root_hash"],
            merkle_root([leaf_hash(step) for step in window]),
        )
        self.assertEqual(checkpoints[-1]["prev_checkpoint_hash"], "")

    def test_windows_are_contiguous_and_chained(self):
        self._drop_checkpoints()
        created = checkpoint_run(self.conn, self.run["id"], every=2, final=True)
        self.assertGreaterEqual(len(created), 2)
        previous_digest = ""
        expected_start = 0
        for checkpoint in created:
            self.assertEqual(checkpoint["start_seq"], expected_start)
            self.assertEqual(checkpoint["end_seq"], expected_start + 1)
            self.assertEqual(checkpoint["prev_checkpoint_hash"], previous_digest)
            previous_digest = checkpoint_digest(checkpoint)
            expected_start = checkpoint["end_seq"] + 1
        self.assertIsNone(checkpoint_for_seq(self.conn, self.run["id"], 10 ** 6))

    def test_create_checkpoint_rejects_a_gap(self):
        self._drop_checkpoints()
        create_checkpoint(self.conn, self.run["id"], 0, 1)
        with self.assertRaises(LedgerProofError):
            create_checkpoint(self.conn, self.run["id"], 3, 4)
        with self.assertRaises(LedgerProofError):
            create_checkpoint(self.conn, self.run["id"], 0, 0)

    def test_first_checkpoint_must_start_at_zero(self):
        self._drop_checkpoints()
        with self.assertRaises(LedgerProofError):
            create_checkpoint(self.conn, self.run["id"], 2, 3)

    def test_in_band_checkpoint_every_n_steps(self):
        self._drop_checkpoints()
        self.conn.execute(
            "DELETE FROM run_steps WHERE run_id = ?", (self.run["id"],)
        )
        self.conn.commit()
        for _ in range(3):
            append_step(self.conn, self.run["id"], "note.write", {"x": 1}, checkpoint_every=3)
        checkpoints = list_checkpoints(self.conn, self.run["id"])
        self.assertEqual(len(checkpoints), 1)
        self.assertEqual((checkpoints[0]["start_seq"], checkpoints[0]["end_seq"]), (0, 2))

    def test_checkpoint_run_with_nothing_pending_is_empty(self):
        self.assertEqual(checkpoint_run(self.conn, self.run["id"]), [])


class ProofTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "p.md", "content": "proof"},
            intent="test",
        )
        self.other = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "q.md", "content": "other"},
            intent="test",
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_proof_schema_and_every_step_verifies(self):
        expected_fields = {
            "format",
            "run_id",
            "seq",
            "leaf_hash",
            "siblings",
            "root_hash",
            "checkpoint_id",
            "signature",
            "checkpoint",
        }
        steps = get_steps(self.conn, self.run["id"])
        for step in steps:
            proof = build_proof(self.conn, self.run["id"], step["seq"])
            self.assertEqual(set(proof), expected_fields)
            self.assertEqual(proof["format"], PROOF_FORMAT)
            self.assertEqual(proof["leaf_hash"], step["hash"])
            result = verify_proof(proof, conn=self.conn)
            self.assertTrue(result["ok"], result["errors"])

    def test_unknown_seq_is_refused(self):
        with self.assertRaises(LedgerProofError):
            build_proof(self.conn, self.run["id"], 10 ** 6)

    def test_tampered_proof_is_refused(self):
        proof = build_proof(self.conn, self.run["id"], 1)
        damaged = json.loads(json.dumps(proof))
        if damaged["siblings"]:
            damaged["siblings"][0]["hash"] = "00" * 32
        else:
            damaged["leaf_hash"] = "00" * 32
        self.assertFalse(verify_proof(damaged, conn=self.conn)["ok"])
        mutated = json.loads(json.dumps(proof))
        mutated["seq"] = proof["seq"] + 1
        self.assertFalse(verify_proof(mutated, conn=self.conn)["ok"])

    def test_structural_errors_are_structured(self):
        cases = [
            "not-an-object",
            {"format": "other.v1"},
            {"format": PROOF_FORMAT, "run_id": "", "seq": 0},
            {**build_proof(self.conn, self.run["id"], 0), "siblings": "nope"},
            {**build_proof(self.conn, self.run["id"], 0), "seq": -1},
        ]
        for case in cases:
            result = verify_proof(case, conn=self.conn)
            self.assertFalse(result["ok"], case)
            self.assertTrue(result["errors"], case)

    def test_proof_for_another_run_is_refused(self):
        proof = build_proof(self.conn, self.run["id"], 0)
        wrong = dict(proof)
        wrong["run_id"] = self.other["id"]
        self.assertFalse(verify_proof(wrong, conn=self.conn)["ok"])

    def test_unknown_checkpoint_id_is_refused(self):
        proof = build_proof(self.conn, self.run["id"], 0)
        proof["checkpoint_id"] = "missing"
        result = verify_proof(proof, conn=self.conn)
        self.assertFalse(result["ok"])
        self.assertIn("unknown checkpoint", " ".join(result["errors"]))

    def test_proof_is_stable_across_rebuild(self):
        first = build_proof(self.conn, self.run["id"], 2)
        second = build_proof(self.conn, self.run["id"], 2)
        self.assertEqual(first, second)


class SignatureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "s.md", "content": "signed"},
            intent="test",
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_signed_checkpoint_verifies_and_wrong_key_fails_closed(self):
        self.conn.execute("DELETE FROM ledger_checkpoints")
        self.conn.commit()
        checkpoint = create_checkpoint(self.conn, self.run["id"], 0, 1, key="secret")
        self.assertTrue(checkpoint["signature"].startswith("hmac-sha256:"))
        digest = checkpoint_digest(checkpoint)
        self.assertTrue(verify_checkpoint_signature(digest, checkpoint["signature"], "secret"))
        self.assertFalse(verify_checkpoint_signature(digest, checkpoint["signature"], "other"))
        checkpoint_run(self.conn, self.run["id"], key="secret", final=True)
        proof = build_proof(self.conn, self.run["id"], 0, key="secret")
        good = verify_proof(proof, conn=self.conn, key="secret")
        self.assertTrue(good["ok"], good["errors"])
        self.assertEqual(good["signature"], "valid")
        bad = verify_proof(proof, conn=self.conn, key="wrong")
        self.assertFalse(bad["ok"])
        self.assertIn("signature", " ".join(bad["errors"]))

    def test_unsigned_checkpoint_is_reported_not_dropped(self):
        self.conn.execute("DELETE FROM ledger_checkpoints")
        self.conn.commit()
        checkpoint_run(self.conn, self.run["id"], key=None, final=True)
        proof = build_proof(self.conn, self.run["id"], 0, key=None)
        self.assertEqual(proof["signature"], "")
        result = verify_proof(proof, conn=self.conn)
        self.assertTrue(result["ok"])
        self.assertEqual(result["signature"], "none")

    def test_env_key_is_used_when_no_explicit_key(self):
        self.conn.execute("DELETE FROM ledger_checkpoints")
        self.conn.commit()
        with patch.dict(os.environ, {LEDGER_KEY_ENV: "from-env"}):
            checkpoint_run(self.conn, self.run["id"], final=True)
            proof = build_proof(self.conn, self.run["id"], 0)
        self.assertTrue(proof["signature"])
        with patch.dict(os.environ, {LEDGER_KEY_ENV: "from-env"}):
            self.assertTrue(verify_proof(proof, conn=self.conn)["ok"])
        with patch.dict(os.environ, {LEDGER_KEY_ENV: "different"}):
            self.assertFalse(verify_proof(proof, conn=self.conn)["ok"])


class AnchorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "anchor"},
            intent="test",
        )
        self.path = self.home / "ledger-anchor.json"

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_anchor_roundtrip_and_proof_status(self):
        anchor = write_anchor(self.path, self.conn, key="device", run_ids=[self.run["id"]])
        self.assertEqual(anchor["format"], ANCHOR_FORMAT)
        self.assertEqual(oct(self.path.stat().st_mode & 0o777), "0o600")
        loaded = load_anchor(self.path)
        self.assertTrue(verify_anchor(loaded, "device"))
        self.assertFalse(verify_anchor(loaded, "other"))
        proof = build_proof(self.conn, self.run["id"], 0, key="device")
        result = verify_proof(proof, conn=self.conn, anchor=loaded, key="device")
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["anchored"], "anchored")

    def test_anchor_without_key_is_refused(self):
        with patch.dict(os.environ, {LEDGER_KEY_ENV: ""}):
            with self.assertRaises(LedgerProofError):
                write_anchor(self.path, self.conn)

    def test_tampered_anchor_fails_closed(self):
        anchor = write_anchor(self.path, self.conn, key="device", run_ids=[self.run["id"]])
        tampered = json.loads(json.dumps(anchor))
        tampered["checkpoints"][0]["root_hash"] = "00" * 32
        self.assertFalse(verify_anchor(tampered, "device"))
        self.assertEqual(
            anchor_status(tampered, "any", "00" * 32, "device"), "anchor-tampered"
        )
        proof = build_proof(self.conn, self.run["id"], 0, key="device")
        result = verify_proof(proof, conn=self.conn, anchor=tampered, key="device")
        self.assertFalse(result["ok"])

    def test_missing_anchor_is_unanchored(self):
        self.assertFalse(self.path.exists())
        proof = build_proof(self.conn, self.run["id"], 0)
        result = verify_proof(proof, conn=self.conn, anchor=None)
        self.assertTrue(result["ok"])
        self.assertEqual(result["anchored"], "unanchored")
        self.assertEqual(anchor_status(None, "x", "y"), "unanchored")

    def test_anchor_without_key_marks_unverified(self):
        anchor = write_anchor(self.path, self.conn, key="device", run_ids=[self.run["id"]])
        self.assertEqual(anchor_status(anchor, "x", "y", None), "anchor-unverified")

    def test_offline_proof_relabelled_to_another_run_is_refused(self):
        anchor = write_anchor(
            self.path, self.conn, key="device", run_ids=[self.run["id"]]
        )
        proof = build_proof(self.conn, self.run["id"], 0, key="device")
        self.assertTrue(
            verify_proof(proof, conn=None, anchor=anchor, key="device")["ok"]
        )
        # Same leaf, same checkpoint and root: only the claimed identity moves.
        relabelled = json.loads(json.dumps(proof))
        relabelled["run_id"] = "run-somewhere-else"
        result = verify_proof(relabelled, conn=None, anchor=anchor, key="device")
        self.assertFalse(result["ok"])
        self.assertEqual(result["anchored"], "anchor-mismatch")
        self.assertIn(
            "anchor entry does not cover", "; ".join(result["errors"])
        )

    def test_offline_proof_relabelled_outside_the_anchored_window_is_refused(self):
        anchor = write_anchor(
            self.path, self.conn, key="device", run_ids=[self.run["id"]]
        )
        proof = build_proof(self.conn, self.run["id"], 0, key="device")
        moved = json.loads(json.dumps(proof))
        moved["seq"] = 7
        result = verify_proof(moved, conn=None, anchor=anchor, key="device")
        self.assertFalse(result["ok"])
        self.assertEqual(result["anchored"], "anchor-mismatch")

    def test_offline_proof_relabelled_inside_the_anchored_window_is_refused(self):
        """The anchor fixes the leaf index, so the path must match it exactly.

        Offline there are no rows to compare the leaf with; before the index
        check, moving ``seq`` to another step inside the same checkpoint left
        the root reconstructing and printed OK.
        """
        anchor = write_anchor(
            self.path, self.conn, key="device", run_ids=[self.run["id"]]
        )
        checkpoint = list_checkpoints(self.conn, self.run["id"])[-1]
        start = int(checkpoint["start_seq"])
        end = int(checkpoint["end_seq"])
        self.assertLess(start, end, "need a window with more than one step")
        relabels = 0
        for seq in range(start, end + 1):
            proof = build_proof(self.conn, self.run["id"], seq, key="device")
            honest = verify_proof(proof, conn=None, anchor=anchor, key="device")
            self.assertTrue(honest["ok"], (seq, honest["errors"]))
            self.assertEqual(honest["anchored"], "anchored")
            for target in range(start, end + 1):
                if target == seq:
                    continue
                relabelled = json.loads(json.dumps(proof))
                relabelled["seq"] = target
                result = verify_proof(
                    relabelled, conn=None, anchor=anchor, key="device"
                )
                self.assertFalse(result["ok"], (seq, target, result["errors"]))
                self.assertEqual(
                    result["anchored"], "anchor-mismatch", (seq, target)
                )
                relabels += 1
        self.assertGreater(relabels, 0)


class OfflineProofTest(unittest.TestCase):
    """#278 AC1-AC4: a stored proof alone is verifiable and localizes its defect."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "offline.md", "content": "offline"},
            intent="test",
        )
        self.anchor_path = self.home / "ledger-anchor.json"

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _keyed(self, seq=0):
        # The runtime closes a finished run with an unsigned checkpoint; a
        # device that configured a key re-checkpoints the same window signed.
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (self.run["id"],)
        )
        self.conn.commit()
        checkpoint_run(self.conn, self.run["id"], key="device", final=True)
        write_anchor(
            self.anchor_path, self.conn, key="device", run_ids=[self.run["id"]]
        )
        return build_proof(self.conn, self.run["id"], seq, key="device")

    def test_offline_verification_needs_no_connection(self):
        proof = self._keyed()
        result = verify_proof_offline(proof, key="device")
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["format"], PROOF_FORMAT)
        self.assertEqual(result["run_id"], self.run["id"])
        self.assertEqual(result["seq"], 0)
        self.assertEqual(result["anchored"], "unanchored")
        self.assertEqual(result["signature"], "valid")
        self.assertIsNone(result["first_bad"])
        for field in (
            "ok", "format", "run_id", "seq", "checkpoint_id",
            "anchored", "signature", "errors", "first_bad",
        ):
            self.assertIn(field, result)

    def test_a_closed_database_changes_nothing(self):
        proof = self._keyed()
        self.conn.close()
        result = verify_proof_offline(proof, key="device")
        self.assertTrue(result["ok"], result["errors"])

    def test_a_proof_without_a_checkpoint_document_is_never_valid(self):
        proof = self._keyed()
        del proof["checkpoint"]
        result = verify_proof_offline(proof, key="device")
        self.assertEqual(result["signature"], "unverified-no-key")
        self.assertNotEqual(result["signature"], "valid")
        # Old proofs still verify as they did: inclusion only.
        self.assertTrue(result["ok"], result["errors"])

    def test_no_key_never_claims_a_valid_signature(self):
        proof = self._keyed()
        with patch.dict(os.environ, {LEDGER_KEY_ENV: ""}):
            result = verify_proof_offline(proof)
        self.assertEqual(result["signature"], "unverified-no-key")
        self.assertNotEqual(result["signature"], "valid")

    def test_the_checkpoint_document_is_the_signed_body(self):
        proof = self._keyed()
        document = proof["checkpoint"]
        self.assertEqual(document["format"], CHECKPOINT_FORMAT)
        self.assertEqual(
            set(document),
            {
                "format", "run_id", "start_seq", "end_seq",
                "root_hash", "prev_checkpoint_hash", "signature",
            },
        )
        stored = list_checkpoints(self.conn, self.run["id"])[-1]
        self.assertEqual(checkpoint_digest(document), checkpoint_digest(stored))
        self.assertEqual(
            document["signature"],
            sign_checkpoint(checkpoint_digest(document), "device"),
        )
        self.assertTrue(checkpoint_signature_valid(document, "device"))

    def test_a_wrong_key_is_localized_to_the_signature(self):
        proof = self._keyed()
        result = verify_proof_offline(proof, key="other")
        self.assertFalse(result["ok"])
        self.assertEqual(result["signature"], "invalid")
        self.assertEqual(result["first_bad"]["kind"], "signature")
        self.assertEqual(result["first_bad"]["seq"], proof["seq"])

    def test_leaf_damage_is_localized_to_the_step(self):
        proof = self._keyed()
        proof["leaf_hash"] = "00" * 32
        result = verify_proof_offline(proof, key="device")
        self.assertFalse(result["ok"])
        self.assertEqual(result["first_bad"]["kind"], "leaf")
        self.assertEqual(result["first_bad"]["seq"], proof["seq"])

    def test_a_relabelled_path_is_localized(self):
        runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "second.md", "content": "second"},
            intent="test",
        )
        proof = self._keyed(seq=1)
        self.assertTrue(proof["siblings"], "need a multi-leaf window")
        flipped = json.loads(json.dumps(proof))
        for sibling in flipped["siblings"]:
            sibling["position"] = (
                "right" if sibling["position"] == "left" else "left"
            )
        result = verify_proof_offline(flipped, key="device")
        self.assertFalse(result["ok"])
        self.assertEqual(result["first_bad"]["kind"], "path", result["errors"])

    def test_a_window_that_does_not_cover_the_step_is_localized(self):
        proof = self._keyed()
        proof["checkpoint"]["start_seq"] += 5
        proof["checkpoint"]["end_seq"] += 5
        result = verify_proof_offline(proof, key="device")
        self.assertFalse(result["ok"])
        self.assertEqual(result["first_bad"]["kind"], "coverage")
        self.assertEqual(
            result["first_bad"]["seq"], proof["checkpoint"]["start_seq"]
        )

    def test_a_checkpoint_document_that_does_not_match_the_proof_is_refused(self):
        proof = self._keyed()
        # The leaf still reconstructs the claimed root; only the embedded
        # document's binding is wrong, so the binding check must catch it.
        proof["checkpoint"]["run_id"] = "run-somewhere-else"
        result = verify_proof_offline(proof, key="device")
        self.assertFalse(result["ok"])
        self.assertIn("proof.checkpoint run_id", "; ".join(result["errors"]))

    def test_a_proof_with_a_tampered_checkpoint_root_is_refused(self):
        proof = self._keyed()
        proof["checkpoint"]["root_hash"] = "00" * 32
        result = verify_proof_offline(proof, key="device")
        self.assertFalse(result["ok"])
        self.assertEqual(result["signature"], "invalid")


class CheckpointSignatureTest(unittest.TestCase):
    """#278 AC5/AC6: a checkpoint document is checkable on its own."""

    def setUp(self):
        self.body = {
            "format": CHECKPOINT_FORMAT,
            "run_id": "run-1",
            "start_seq": 0,
            "end_seq": 3,
            "root_hash": "ab" * 32,
            "prev_checkpoint_hash": "cd" * 32,
        }

    def _signed(self, body=None, key="device"):
        body = body or self.body
        return dict(body, signature=checkpoint_signature(body, key))

    def test_roundtrip_matches_sign_checkpoint(self):
        document = self._signed()
        self.assertTrue(checkpoint_signature_valid(document, "device"))
        self.assertEqual(
            document["signature"],
            sign_checkpoint(checkpoint_digest(self.body), "device"),
        )
        self.assertEqual(checkpoint_signature(self.body, "device"),
                         document["signature"])

    def test_wrong_key_is_false(self):
        self.assertFalse(checkpoint_signature_valid(self._signed(), "other"))

    def test_wrong_format_is_false(self):
        document = self._signed()
        document["format"] = "daythread.ledger.checkpoint.v2"
        self.assertFalse(checkpoint_signature_valid(document, "device"))

    def test_missing_integer_window_is_false(self):
        for field, value in (("start_seq", "0"), ("end_seq", None)):
            document = self._signed()
            document[field] = value
            self.assertFalse(
                checkpoint_signature_valid(document, "device"), field
            )
        missing = dict(self.body)
        del missing["end_seq"]
        self.assertFalse(
            checkpoint_signature_valid(dict(missing, signature="x"), "device")
        )

    def test_missing_prev_checkpoint_hash_is_false(self):
        document = self._signed()
        del document["prev_checkpoint_hash"]
        self.assertFalse(checkpoint_signature_valid(document, "device"))

    def test_junk_never_raises(self):
        for case in (None, [], "x", 3, {}, {"format": CHECKPOINT_FORMAT}):
            self.assertFalse(checkpoint_signature_valid(case, "device"))

    def test_frozen_negative_vectors(self):
        """#278 AC6: what must never verify is pinned as data."""
        good = self._signed()
        self.assertTrue(checkpoint_signature_valid(good, "device"))
        # 1. a signature over the root_hash alone
        root_only = dict(self.body)
        root_only["signature"] = sign_checkpoint(self.body["root_hash"], "device")
        self.assertFalse(checkpoint_signature_valid(root_only, "device"))
        # 2. a signature over a body with a different field set ...
        other_body = dict(self.body, end_seq=9)
        field_set = dict(self.body)
        field_set["signature"] = checkpoint_signature(other_body, "device")
        self.assertFalse(checkpoint_signature_valid(field_set, "device"))
        # ... and a document whose format is not the checkpoint format, even
        # when its signature covers the standard body
        format_doc = dict(self.body)
        format_doc["format"] = "daythread.ledger.checkpoint.v2"
        format_doc["signature"] = checkpoint_signature(self.body, "device")
        self.assertFalse(checkpoint_signature_valid(format_doc, "device"))
        # 3. another checkpoint's digest
        neighbour = self._signed(dict(self.body, run_id="run-2"))
        stolen = dict(self.body)
        stolen["signature"] = neighbour["signature"]
        self.assertFalse(checkpoint_signature_valid(stolen, "device"))
        self.assertTrue(checkpoint_signature_valid(neighbour, "device"))

    def test_anchor_helpers_work_without_a_connection(self):
        """#278 AC8: the anchor file is readable and checkable with no database."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        conn = connect(home / "db.sqlite")
        init_db(conn)
        run = runtime.propose(
            conn, home, "note.write", {"path": "a.md", "content": "a"},
            intent="test",
        )
        path = home / "ledger-anchor.json"
        write_anchor(path, conn, key="device", run_ids=[run["id"]])
        conn.close()
        anchor = load_anchor(path)
        self.assertTrue(verify_anchor(anchor, "device"))
        self.assertFalse(verify_anchor(anchor, "other"))


class OfflineProofCliTest(unittest.TestCase):
    """#278 AC7: the CLI verifies a proof file with no database at all."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db_home = self.root / "seeded"
        self.db_home.mkdir()
        self.conn = connect(self.db_home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.db_home,
            "note.write",
            {"path": "cli.md", "content": "cli"},
            intent="test",
        )
        self.anchor_path = self.db_home / "ledger-anchor.json"
        # A device with a key re-checkpoints the completed window signed.
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (self.run["id"],)
        )
        self.conn.commit()
        checkpoint_run(self.conn, self.run["id"], key="device", final=True)
        write_anchor(
            self.anchor_path, self.conn, key="device", run_ids=[self.run["id"]]
        )
        self.proof = build_proof(
            self.conn, self.run["id"], 0, key="device"
        )
        # A home that has never held a database.
        self.bare_home = self.root / "bare"
        self.bare_home.mkdir()
        self.proof_file = self.root / "proof.json"
        self.proof_file.write_text(
            json.dumps(self.proof, sort_keys=True), encoding="utf-8"
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_verifies_a_proof_and_an_anchor_without_a_database(self):
        with patch.dict(
            os.environ, {"HOME": str(self.bare_home), LEDGER_KEY_ENV: "device"}
        ):
            code, out, err = run_cli(
                [
                    "--json",
                    "proof",
                    "verify",
                    str(self.proof_file),
                    "--anchor",
                    str(self.anchor_path),
                ]
            )
        self.assertEqual(code, 0, (out, err))
        self.assertFalse((self.bare_home / "daythread.db").exists())
        self.assertFalse((self.bare_home / ".daythread").exists())
        result = json.loads(out)
        self.assertTrue(result["ok"], result["errors"])
        self.assertEqual(result["anchored"], "anchored")
        self.assertEqual(result["signature"], "valid")

    def test_a_failing_proof_exits_non_zero_and_names_the_defect(self):
        damaged = json.loads(json.dumps(self.proof))
        damaged["leaf_hash"] = "00" * 32
        bad_file = self.root / "bad.json"
        bad_file.write_text(json.dumps(damaged), encoding="utf-8")
        with patch.dict(
            os.environ, {"HOME": str(self.bare_home), LEDGER_KEY_ENV: "device"}
        ):
            code, out, err = run_cli(["proof", "verify", str(bad_file)])
        self.assertEqual(code, 1)
        self.assertIn("leaf", err)
        self.assertFalse((self.bare_home / "daythread.db").exists())


class TamperLocalizationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "t.md", "content": "tamper"},
            intent="test",
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_first_bad_seq_is_the_tampered_step(self):
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = 2",
            ('{"tampered":true}', self.run["id"]),
        )
        self.conn.commit()
        detailed = verify_run_detailed(self.conn, self.run["id"])
        self.assertFalse(detailed["ok"])
        self.assertEqual(detailed["first_bad"]["seq"], 2)
        self.assertEqual(detailed["first_bad"]["kind"], "hash")
        self.assertNotEqual(
            detailed["first_bad"]["expected"], detailed["first_bad"]["actual"]
        )
        ok, errors = verify_run(self.conn, self.run["id"])
        self.assertFalse(ok)
        self.assertTrue(errors)

    def test_prev_hash_tamper_is_localized(self):
        self.conn.execute(
            "UPDATE run_steps SET prev_hash = ? WHERE run_id = ? AND seq = 3",
            ("f" * 64, self.run["id"]),
        )
        self.conn.commit()
        detailed = verify_run_detailed(self.conn, self.run["id"])
        self.assertEqual(detailed["first_bad"]["seq"], 3)
        self.assertEqual(detailed["first_bad"]["kind"], "prev_hash")

    def test_verify_never_repairs(self):
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = 1",
            ('{"tampered":true}', self.run["id"]),
        )
        self.conn.commit()
        before = get_steps(self.conn, self.run["id"])
        verify_run(self.conn, self.run["id"])
        verify_run(self.conn, self.run["id"])
        self.assertEqual(get_steps(self.conn, self.run["id"]), before)


class TamperRefusalTest(unittest.TestCase):
    """A stale ``hash`` column must not launder a rewritten body."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "t.md", "content": "tamper"},
            intent="test",
        )
        self.run_id = self.run["id"]
        self.steps = get_steps(self.conn, self.run_id)
        self.last_seq = int(self.steps[-1]["seq"])

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _rewrite_payload(self, seq, payload='{"i": 999}'):
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = ?",
            (payload, self.run_id, seq),
        )
        self.conn.commit()

    def _drop_checkpoints(self):
        self.conn.execute(
            "DELETE FROM ledger_checkpoints WHERE run_id = ?", (self.run_id,)
        )
        self.conn.commit()

    def test_proof_verification_rejects_a_rewritten_payload_with_a_stale_hash(self):
        proof = build_proof(self.conn, self.run_id, 2)
        self.assertTrue(verify_proof(proof, conn=self.conn)["ok"])
        self._rewrite_payload(2)
        self.assertFalse(verify_run(self.conn, self.run_id)[0])
        result = verify_proof(proof, conn=self.conn)
        self.assertFalse(result["ok"])
        self.assertTrue(
            any("stored hash" in error for error in result["errors"]),
            result["errors"],
        )

    def test_checkpoint_refuses_a_window_whose_body_no_longer_matches(self):
        self._drop_checkpoints()
        self._rewrite_payload(2)
        with self.assertRaises(LedgerProofError) as caught:
            create_checkpoint(self.conn, self.run_id, 0, self.last_seq)
        self.assertIn("tampered window", str(caught.exception))
        self.assertEqual(list_checkpoints(self.conn, self.run_id), [])

    def test_build_proof_refuses_to_fold_a_tampered_window(self):
        self._drop_checkpoints()
        self._rewrite_payload(2)
        with self.assertRaises(LedgerProofError) as caught:
            build_proof(self.conn, self.run_id, 2)
        self.assertIn("tampered window", str(caught.exception))
        self.assertEqual(list_checkpoints(self.conn, self.run_id), [])

    def test_proof_over_a_deleted_row_fails(self):
        proof = build_proof(self.conn, self.run_id, 0)
        self.conn.execute(
            "DELETE FROM run_steps WHERE run_id = ? AND seq = 0", (self.run_id,)
        )
        self.conn.commit()
        result = verify_proof(proof, conn=self.conn)
        self.assertFalse(result["ok"])
        self.assertIn("no step is stored at that seq", result["errors"])
        with self.assertRaises(LedgerProofError) as caught:
            build_proof(self.conn, self.run_id, 1)
        self.assertIn("missing stored steps", str(caught.exception))

    def test_in_band_checkpoint_still_folds_an_intact_window(self):
        self._drop_checkpoints()
        created = checkpoint_run(
            self.conn, self.run_id, every=2, final=False
        )
        self.assertTrue(created)
        self.assertEqual(created[0]["start_seq"], 0)
        self.assertEqual(created[0]["end_seq"], 1)


class UnmigratedDatabaseTest(unittest.TestCase):
    """The v18 shape the rollback recipe leaves behind: no checkpoint table."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.conn.execute("DROP TABLE ledger_checkpoints")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_run_completion_needs_no_checkpoint_table(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "v18.md", "content": "no table"},
            intent="test",
        )
        self.assertEqual(run["state"], "completed")
        self.assertEqual(list_checkpoints(self.conn, run["id"]), [])
        ok, errors = verify_run(self.conn, run["id"])
        self.assertTrue(ok, errors)

    def test_writers_report_the_missing_table_instead_of_crashing(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "v18b.md", "content": "no table"},
            intent="test",
        )
        run_id = run["id"]
        for call in (
            lambda: checkpoint_run(self.conn, run_id),
            lambda: build_proof(self.conn, run_id, 0),
            lambda: write_anchor(self.home / "a.json", self.conn, key="device"),
        ):
            with self.assertRaises(LedgerProofError) as caught:
                call()
            self.assertIn("no ledger_checkpoints table", str(caught.exception))


class CliUnmigratedLedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self._env = patch.dict(os.environ, {LEDGER_KEY_ENV: ""})
        self._env.start()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "cli18.md", "content": "no table"},
            intent="test",
        )
        self.run_id = run["id"]
        self.conn.execute("DROP TABLE ledger_checkpoints")
        self.conn.commit()
        self.conn.close()

    def tearDown(self):
        self._env.stop()
        self.tmp.cleanup()

    def test_ledger_commands_are_structured_without_the_table(self):
        for argv in (
            ("ledger", self.run_id, "--checkpoint"),
            ("ledger", self.run_id, "--proof", "0"),
            ("ledger", self.run_id, "--anchor"),
        ):
            code, out, err = run_cli(["--home", str(self.home), *argv])
            self.assertEqual(code, 1, (argv, out, err))
            self.assertIn("no ledger_checkpoints table", err)
            self.assertNotIn("internal_error", err)
        code, out, err = run_cli(
            ["--home", str(self.home), "ledger", self.run_id, "--verify"]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("ledger OK", out)
        self.assertIn("checkpoints: none (linear chain only)", out)


class CliLedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self._env = patch.dict(os.environ, {LEDGER_KEY_ENV: ""})
        self._env.start()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "c.md", "content": "cli"},
            intent="test",
        )
        self.run_id = self.run["id"]

    def tearDown(self):
        self.conn.close()
        self._env.stop()
        self.tmp.cleanup()

    def _cli(self, *argv):
        return run_cli(["--home", str(self.home), *argv])

    def test_verify_keeps_the_old_behavior(self):
        code, out, _ = self._cli("ledger", self.run_id, "--verify")
        self.assertEqual(code, 0)
        self.assertIn("ledger OK", out)
        self.assertIn("checkpoints:", out)
        code, out, _ = self._cli("--json", "ledger", self.run_id, "--verify")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertIsNone(payload["first_bad"])
        self.assertTrue(payload["checkpoints"])

    def test_tampered_chain_exits_nonzero_with_first_bad(self):
        self.conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND seq = 2",
            ('{"tampered":true}', self.run_id),
        )
        self.conn.commit()
        code, out, _ = self._cli("--json", "ledger", self.run_id, "--verify")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["first_bad"]["seq"], 2)

    def test_checkpoint_flag_reports_windows(self):
        self.conn.execute("DELETE FROM ledger_checkpoints")
        self.conn.commit()
        code, out, _ = self._cli(
            "ledger", self.run_id, "--checkpoint", "--checkpoint-every", "2"
        )
        self.assertEqual(code, 0)
        self.assertIn("checkpoint", out)
        rows = list_checkpoints(self.conn, self.run_id)
        self.assertGreaterEqual(len(rows), 2)
        code, out, _ = self._cli("ledger", self.run_id, "--checkpoint")
        self.assertEqual(code, 0)
        self.assertIn("no new steps", out)

    def test_proof_export_then_offline_verify(self):
        proof_path = self.home / "proof.json"
        code, out, _ = self._cli(
            "ledger", self.run_id, "--proof", "2", "--out", str(proof_path)
        )
        self.assertEqual(code, 0, out)
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
        self.assertEqual(proof["format"], PROOF_FORMAT)
        code, out, _ = self._cli(
            "ledger", self.run_id, "--verify", "--proof", str(proof_path)
        )
        self.assertEqual(code, 0, out)
        self.assertIn("OK", out)

    def test_proof_for_another_run_is_rejected(self):
        other = runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "d.md", "content": "other"},
            intent="test",
        )
        proof_path = self.home / "mismatch.json"
        self._cli("ledger", self.run_id, "--proof", "0", "--out", str(proof_path))
        code, out, _ = self._cli(
            "ledger", other["id"], "--verify", "--proof", str(proof_path)
        )
        self.assertEqual(code, 1)
        self.assertIn("not {}".format(other["id"]), out)

    def test_corrupt_proof_file_is_a_structured_error(self):
        proof_path = self.home / "corrupt.json"
        proof_path.write_text("{not json", encoding="utf-8")
        code, _, err = self._cli(
            "ledger", self.run_id, "--verify", "--proof", str(proof_path)
        )
        self.assertEqual(code, 1)
        self.assertIn("is not valid JSON", err)

    def test_anchor_requires_a_key_then_proves_anchored(self):
        code, _, err = self._cli("ledger", self.run_id, "--anchor")
        self.assertEqual(code, 1)
        self.assertIn("device key", err)
        with patch.dict(os.environ, {LEDGER_KEY_ENV: "cli-device"}):
            code, out, _ = self._cli("ledger", self.run_id, "--anchor")
            self.assertEqual(code, 0, out)
            self.assertTrue((self.home / "ledger-anchor.json").exists())
            proof_path = self.home / "anchored.json"
            self._cli("ledger", self.run_id, "--proof", "1", "--out", str(proof_path))
            code, out, _ = self._cli(
                "ledger", self.run_id, "--verify", "--proof", str(proof_path)
            )
            self.assertEqual(code, 0, out)
            self.assertIn("anchored", out)


class LedgerPerformanceTest(unittest.TestCase):
    def test_10k_steps_verify_and_proof_budgets(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = connect(Path(tmp) / "db.sqlite")
            init_db(conn)
            try:
                run_id = "perf-run"
                now = "2026-01-01T00:00:00+00:00"
                conn.execute(
                    "INSERT INTO runs(id, intent, tool, args, state, risk,"
                    " decision, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (run_id, "perf", "bulk", "{}", "completed", "read",
                     "allow", now, now),
                )
                conn.commit()
                _bulk_steps(conn, run_id, 10000)
                started = time.perf_counter()
                detailed = verify_run_detailed(conn, run_id)
                verify_seconds = time.perf_counter() - started
                self.assertTrue(detailed["ok"], detailed["errors"][:1])
                started = time.perf_counter()
                checkpoints = checkpoint_run(conn, run_id, every=256, final=True)
                checkpoint_seconds = time.perf_counter() - started
                self.assertEqual(len(checkpoints), 40)
                started = time.perf_counter()
                proof = build_proof(conn, run_id, 9876)
                proof_seconds = time.perf_counter() - started
                started = time.perf_counter()
                result = verify_proof(proof, conn=conn)
                proof_verify_seconds = time.perf_counter() - started
                self.assertTrue(result["ok"], result["errors"])
                # Issue #55 budgets: 10k verify < 1s, proof gen < 100ms,
                # proof verify < 10ms.
                self.assertLess(verify_seconds, 1.0, verify_seconds)
                self.assertLess(checkpoint_seconds, 5.0, checkpoint_seconds)
                self.assertLess(proof_seconds, 0.1, proof_seconds)
                self.assertLess(proof_verify_seconds, 0.01, proof_verify_seconds)
            finally:
                conn.close()

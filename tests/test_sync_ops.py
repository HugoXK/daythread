"""Unit tests for the durable sync change log (#77)."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from daythread import blobs, commitments, crypto, entities, memory, privacy, sync, syncops, tools
from daythread.db import canonical, connect, init_db, utc_now
from daythread.errors import BackupError

HAS_CRYPTO = crypto.HAVE_CRYPTO
PASSPHRASE = "correct horse battery staple"


def make_op(
    table,
    entity_id,
    version,
    *,
    base_version=0,
    op="add",
    payload=None,
    device="device-a",
    op_id=None,
    payload_json=None,
):
    """Build one op dict exactly as it would arrive inside a v2 bundle."""
    body = payload if payload is not None else {"id": entity_id}
    text = payload_json if payload_json is not None else canonical(body)
    return {
        "id": op_id or uuid4().hex,
        "entity_table": table,
        "entity_id": entity_id,
        "op": op,
        "version": version,
        "base_version": base_version,
        "device_id": device,
        "ts": utc_now(),
        "payload_hash": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "payload_json": text,
        "tombstone": op == "delete",
    }


def make_bundle(payload, passphrase=PASSPHRASE):
    """Wrap a delta payload in a v2 envelope the way sync.build_delta_bundle does."""
    plaintext = canonical(payload).encode("utf-8")
    envelope = crypto.encrypt(passphrase, plaintext)
    return {
        "format": sync.FORMAT_V2,
        "kdf": "scrypt",
        "cipher": "aes-256-gcm",
        "created_at": payload["created_at"],
        "device_id": payload["device_id"],
        "checksum": hashlib.sha256(plaintext).hexdigest(),
        **envelope,
    }


def delta_payload(device, ops, vector=None, since=None):
    return {
        "format": sync.DELTA_FORMAT,
        "device_id": device,
        "schema_version": 25,
        "created_at": utc_now(),
        "since": since or {},
        "vector": vector or {"entities": 1, "facts": 1, "tasks": 1, "commitments": 1},
        "ops": ops,
        "counts": {},
    }


@unittest.skipUnless(HAS_CRYPTO, "cryptography is not installed")
class SyncOpsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def new_db(self):
        directory = Path(self.tmp.name) / uuid4().hex
        conn = connect(directory / "db.sqlite")
        init_db(conn)
        self.addCleanup(conn.close)
        return conn

    def ops(self, conn=None, table=None):
        conn = conn or self.conn
        sql = "SELECT * FROM sync_ops"
        params = ()
        if table:
            sql += " WHERE entity_table = ?"
            params = (table,)
        return conn.execute(sql + " ORDER BY rowid", params).fetchall()

    # -- write path -------------------------------------------------------- #

    def test_every_syncable_table_writer_logs_an_op(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        entities.add_alias(self.conn, fact["entity_id"], "maya c.")
        ctx = tools.ToolContext(conn=self.conn, home=self.home, run_id="run-1")
        task = tools.task_create(ctx, {"title": "send the deck"})
        tools.task_done(ctx, {"id": task.data["task_id"]})
        commitment = commitments.propose(self.conn, "send the deck", due_at="2030-01-01")
        commitments.confirm(self.conn, commitment["id"], due_at="2030-01-01")
        blobs.add_bytes(self.conn, self.home, "notes/op.txt", b"op payload")

        tables = {row["entity_table"] for row in self.ops()}
        self.assertEqual(tables, set(syncops.SYNCABLE_TABLES))
        # The split between synced and device-local tables is deliberate.
        self.assertIn("runs", syncops.LOCAL_ONLY_TABLES)
        self.assertNotIn("runs", syncops.SYNCABLE_TABLES)

    def test_one_op_per_write_and_version_moves_by_one(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        add = self.ops(table="facts")[-1]
        self.assertEqual(add["op"], "add")
        before = syncops.table_version(self.conn, "facts")
        memory.edit_fact(self.conn, fact["id"], value="cto")
        skip = [row for row in self.ops(table="facts") if row["op"] == "update"]
        self.assertEqual(len(skip), 1)
        self.assertEqual(skip[0]["version"], add["version"] + 1)
        self.assertEqual(skip[0]["base_version"], add["version"])
        self.assertEqual(syncops.table_version(self.conn, "facts"), before + 1)

    def test_delete_is_a_tombstone_op_not_an_absence(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.delete_fact(self.conn, fact["id"])
        tombstone = self.ops(table="facts")[-1]
        self.assertEqual(tombstone["op"], "delete")
        self.assertEqual(tombstone["tombstone"], 1)
        payload = json.loads(tombstone["payload_json"])
        self.assertEqual(payload["id"], fact["id"])
        self.assertIn("deleted_at", payload)

    def test_update_op_carries_only_changed_columns(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.edit_fact(self.conn, fact["id"], value="cto")
        payload = json.loads([r for r in self.ops(table="facts") if r["op"] == "update"][0]["payload_json"])
        self.assertEqual(payload["id"], fact["id"])
        self.assertIn("object", payload)
        self.assertNotIn("created_at", payload)

    def test_ops_since_uses_the_per_table_cursor(self):
        first = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        vector = syncops.vector(self.conn)
        memory.edit_fact(self.conn, first["id"], value="cto")
        later = syncops.ops_since(self.conn, vector)
        self.assertEqual([op["op"] for op in later], ["update"])
        self.assertEqual(later[0]["entity_id"], first["id"])

    def test_upgrade_seeds_a_baseline_once(self):
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.execute("DELETE FROM sync_ops")
        self.conn.execute("DELETE FROM sync_versions")
        seeded = syncops.seed_baseline(self.conn)
        self.assertGreater(seeded, 0)
        versions = {row["version"] for row in self.ops()}
        self.assertEqual(versions, {1})
        self.assertEqual(syncops.seed_baseline(self.conn), 0)

    # -- bundle integrity -------------------------------------------------- #

    def test_malformed_op_stops_and_names_the_op(self):
        target = self.new_db()
        good = make_op(
            "facts", "f1", 2, base_version=1, op="delete", payload={"id": "f1"}
        )
        bad = make_op("facts", "f2", 3, payload={"id": "f2", "object": "y"})
        bad["payload_hash"] = "0" * 64
        bundle = make_bundle(delta_payload("device-a", [good, bad]))
        with self.assertRaises(BackupError) as caught:
            sync.apply_delta(target, bundle, PASSPHRASE)
        self.assertIn(bad["id"], str(caught.exception))

    def test_checksum_mismatch_is_rejected_before_decrypting_ops(self):
        bundle = sync.build_delta_bundle(self.conn, PASSPHRASE)
        bundle["checksum"] = "0" * 64
        with self.assertRaises(BackupError):
            sync.decrypt_delta_bundle(bundle, PASSPHRASE)

    def test_bundle_cannot_claim_another_device_id(self):
        target = self.new_db()
        op = make_op("facts", "f1", 2, device="device-b", payload={"id": "f1"})
        bundle = make_bundle(delta_payload("device-a", [op]))
        with self.assertRaises(BackupError) as caught:
            sync.apply_delta(target, bundle, PASSPHRASE)
        self.assertIn("signed by device-b", str(caught.exception))

    def test_wrong_passphrase_is_rejected(self):
        bundle = sync.build_delta_bundle(self.conn, PASSPHRASE)
        with self.assertRaises(Exception):
            sync.decrypt_delta_bundle(bundle, "wrong")

    # -- apply semantics ---------------------------------------------------- #

    def test_apply_is_idempotent(self):
        target = self.new_db()
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        bundle = sync.build_delta_bundle(self.conn, PASSPHRASE)
        first = sync.apply_delta(target, bundle, PASSPHRASE)
        second = sync.apply_delta(target, bundle, PASSPHRASE)
        self.assertEqual(first["skipped"], 0)
        self.assertEqual(second["skipped"], first["ops"])
        self.assertEqual(second["applied"], {})
        self.assertEqual(len(memory.list_facts(target)), 1)

    def test_interrupted_import_rolls_everything_back(self):
        target = self.new_db()
        good = make_op("facts", "f1", 2, payload={"id": "f1"})
        bad = make_op("facts", "f2", 3)
        bad["payload_json"] = "{not json"
        bundle = make_bundle(delta_payload("device-a", [good, bad]))
        with self.assertRaises(BackupError):
            sync.apply_delta(target, bundle, PASSPHRASE)
        self.assertEqual(target.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0)
        self.assertEqual(target.execute("SELECT COUNT(*) FROM sync_applied").fetchone()[0], 0)
        self.assertEqual(syncops.cursors(target, "device-a"), {})

    def test_conflict_is_recorded_not_overwritten(self):
        peer = self.new_db()
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        sync.apply_delta(peer, sync.build_delta_bundle(self.conn, PASSPHRASE), PASSPHRASE)
        self.assertEqual(memory.get_fact(peer, fact["id"])["object"], "co-founder")

        # Both devices edit from the same imported version: a real divergence.
        sync.apply_delta(self.conn, sync.build_delta_bundle(peer, PASSPHRASE), PASSPHRASE)
        memory.edit_fact(peer, fact["id"], value="from peer")
        memory.edit_fact(self.conn, fact["id"], value="from origin")
        result = sync.apply_delta(peer, sync.build_delta_bundle(self.conn, PASSPHRASE), PASSPHRASE)
        self.assertEqual(result["conflicts"], 1)
        self.assertEqual(memory.get_fact(peer, fact["id"])["object"], "from peer")
        recorded = syncops.conflicts(peer)
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["entity_id"], fact["id"])

    def test_stale_add_cannot_resurrect_a_tombstone(self):
        peer = self.new_db()
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        sync.apply_delta(peer, sync.build_delta_bundle(self.conn, PASSPHRASE), PASSPHRASE)
        memory.delete_fact(self.conn, fact["id"])
        delete_bundle = sync.build_delta_bundle(
            self.conn, PASSPHRASE, since=syncops.cursors(self.conn, syncops.device_id(self.conn))
        )
        sync.apply_delta(peer, delete_bundle, PASSPHRASE)
        self.assertTrue(memory.get_fact(peer, fact["id"])["deleted_at"])

        version = syncops.latest_version(peer, "facts", fact["id"])
        stale = make_op(
            "facts",
            fact["id"],
            version + 1,
            base_version=version - 2,
            op="add",
            payload={"id": fact["id"], "object": '"resurrected"'},
            device="device-b",
        )
        result = sync.apply_delta(
            peer, make_bundle(delta_payload("device-b", [stale])), PASSPHRASE
        )
        self.assertEqual(result["conflicts"], 1)
        self.assertTrue(memory.get_fact(peer, fact["id"])["deleted_at"])

    def test_cursor_ahead_of_the_bundle_is_clamped(self):
        peer = self.new_db()
        syncops.set_cursor(peer, "device-a", "facts", 99)
        peer.commit()
        bundle = make_bundle(delta_payload("device-a", [], vector={"facts": 3}))
        result = sync.apply_delta(peer, bundle, PASSPHRASE)
        self.assertEqual(result["cursor_ahead"], {"facts": 99})
        self.assertNotIn("facts", syncops.cursors(peer, "device-a"))


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HAS_CRYPTO, "cryptography is not installed")
class SyncEdgeTest(SyncOpsTest):
    """Edges the first head got wrong: replay, baseline collision, tx order."""

    def test_replay_after_forget_peer_keeps_the_newest_payload(self):
        # `dt sync pull --full` forgets the peer's cursors and applied ids but
        # keeps the version counters. Re-applying the same bundle must land on
        # the bundle's newest payload; an older op must never win by arriving
        # again (R1/R3 B1).
        peer = self.new_db()
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.edit_fact(self.conn, fact["id"], value="cto")
        bundle = sync.build_delta_bundle(self.conn, PASSPHRASE, since={})
        first = sync.apply_delta(peer, bundle, PASSPHRASE)
        self.assertEqual(first["conflicts"], 0)
        self.assertEqual(memory.get_fact(peer, fact["id"])["object"], "cto")

        syncops.forget_peer(peer, syncops.device_id(self.conn))
        replay = sync.apply_delta(peer, bundle, PASSPHRASE)
        self.assertEqual(memory.get_fact(peer, fact["id"])["object"], "cto")
        self.assertEqual(replay["conflicts"], 0)
        self.assertEqual(replay["applied"], {})
        self.assertEqual(replay["stale"], first["ops"])

    def test_base_zero_baseline_does_not_overwrite_a_row_with_history(self):
        # Two devices upgraded from v24 each seed their own version 1 from the
        # same rows, so the second one's baseline arrives as base_version 0 on a
        # row the first device already has history for. Skip it as stale instead
        # of overwriting: a conflict per shared row would flood both devices on
        # their first sync (R3 B2).
        peer = self.new_db()
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        sync.apply_delta(
            peer, sync.build_delta_bundle(self.conn, PASSPHRASE, since={}), PASSPHRASE
        )
        memory.edit_fact(peer, fact["id"], value="edited on peer")
        self.assertEqual(syncops.latest_version(peer, "facts", fact["id"]), 2)
        row = dict(
            peer.execute("SELECT * FROM facts WHERE id = ?", (fact["id"],)).fetchone()
        )
        row["object"] = json.dumps("stale baseline")

        # The seeded v1 baseline as it actually arrives from the other device.
        baseline = make_op(
            "facts", fact["id"], 1, base_version=0, payload=dict(row), device="device-c"
        )
        result = sync.apply_delta(
            peer, make_bundle(delta_payload("device-c", [baseline])), PASSPHRASE
        )
        self.assertEqual(memory.get_fact(peer, fact["id"])["object"], "edited on peer")
        self.assertEqual(result["conflicts"], 0)
        self.assertEqual(result["stale"], 1)

        # A base-0 op that claims to be newer than the local history is the same
        # bootstrap collision one version later: still stale, never an overwrite.
        newer = make_op(
            "facts", fact["id"], 3, base_version=0, payload=dict(row), device="device-c"
        )
        again = sync.apply_delta(
            peer, make_bundle(delta_payload("device-c", [newer])), PASSPHRASE
        )
        self.assertEqual(memory.get_fact(peer, fact["id"])["object"], "edited on peer")
        self.assertEqual(again["conflicts"], 0)
        self.assertEqual(again["stale"], 1)

    def seed_upgraded_device(self, fact_id, value):
        """A v25 database whose v1/base0 baseline was seeded before it synced.

        The row exists before the first op, exactly like a v24 -> v25 upgrade;
        ``seed_baseline`` then logs it as ``add v1/base0`` with this device's
        bytes.
        """
        conn = self.new_db()
        conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object, "
            "confidence, provenance, created_by, updated_at) "
            "VALUES (?, 'person', 'maya', 'role', ?, 0.8, 'user', 'user', ?)",
            (fact_id, json.dumps(value), utc_now()),
        )
        conn.commit()
        self.assertEqual(syncops.seed_baseline(conn), 1)
        conn.commit()
        return conn

    def test_two_upgraded_devices_conflict_instead_of_swapping_values(self):
        # Two devices upgrade from v24 and each seeds its own baseline for the
        # same row, at the same version, with different bytes. A same-version
        # rival is a conflict, not a replay: neither side may adopt the other's
        # value just because its bundle arrived last (#277 seat 1).
        fact_id = uuid4().hex
        left = self.seed_upgraded_device(fact_id, "co-founder")
        right = self.seed_upgraded_device(fact_id, "edited on B before the upgrade")
        left_bundle = sync.build_delta_bundle(left, PASSPHRASE, since={})
        right_bundle = sync.build_delta_bundle(right, PASSPHRASE, since={})

        left_result = sync.apply_delta(left, right_bundle, PASSPHRASE)
        right_result = sync.apply_delta(right, left_bundle, PASSPHRASE)

        self.assertEqual(memory.get_fact(left, fact_id)["object"], "co-founder")
        self.assertEqual(
            memory.get_fact(right, fact_id)["object"],
            "edited on B before the upgrade",
        )
        for result in (left_result, right_result):
            self.assertEqual(result["applied"], {})
            self.assertEqual(result["stale"], 0)
            self.assertEqual(result["conflicts"], 1)
        for conn in (left, right):
            rows = conn.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0]
            self.assertEqual(rows, 1)

    def test_equal_version_with_a_different_payload_is_a_conflict_not_an_overwrite(
        self,
    ):
        # Pin the branch directly, not only through the upgrade scenario: an op
        # that reuses our version number with different bytes must never be
        # written over the local row, and it must not be counted as stale.
        fact = memory.add_fact(self.conn, "person", "maya", "role", "engineer")
        rival = make_op(
            "facts",
            fact["id"],
            1,
            base_version=0,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("rival")},
            device="device-rival",
        )
        result = sync.apply_delta(
            self.conn, make_bundle(delta_payload("device-rival", [rival])), PASSPHRASE
        )
        self.assertEqual(result["applied"], {})
        self.assertEqual(result["stale"], 0)
        self.assertEqual(result["conflicts"], 1)
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], "engineer")
        self.assertEqual(syncops.cursors(self.conn, "device-rival")["facts"], 1)

        # The same bundle again must not add a second conflict row: the op is
        # marked applied, and the conflict record itself is keyed by op id.
        repeat = sync.apply_delta(
            self.conn, make_bundle(delta_payload("device-rival", [rival])), PASSPHRASE
        )
        self.assertEqual(repeat["conflicts"], 0)
        self.assertEqual(repeat["stale"], 0)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0], 1
        )

    def test_op_whose_base_version_is_not_older_than_its_version_is_rejected(self):
        # A malformed op used to slip past validation as "the same version":
        # base_version == version made the conflict test accept it and the local
        # value was overwritten. Reject it before apply, naming the op.
        fact = memory.add_fact(self.conn, "person", "maya", "role", "engineer")
        bad = make_op(
            "facts",
            fact["id"],
            1,
            base_version=1,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("rival")},
            device="device-rival",
        )
        with self.assertRaises(BackupError) as caught:
            sync.apply_delta(
                self.conn,
                make_bundle(delta_payload("device-rival", [bad])),
                PASSPHRASE,
            )
        self.assertIn(bad["id"], str(caught.exception))
        self.assertIn("base_version", str(caught.exception))
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], "engineer")

    def test_older_divergent_edit_is_a_conflict_not_a_stale_skip(self):
        # A is at v3; B's edit is v2/base1, a branch A never saw. Version
        # arithmetic alone would call it stale and drop it silently; the base
        # says it is a divergence, so it must be recorded (R3 seat 2).
        fact = memory.add_fact(self.conn, "person", "maya", "role", "from-A1")
        memory.edit_fact(self.conn, fact["id"], value="from-A2")
        memory.edit_fact(self.conn, fact["id"], value="from-A3")
        self.assertEqual(syncops.latest_version(self.conn, "facts", fact["id"]), 3)
        op = make_op(
            "facts",
            fact["id"],
            2,
            base_version=1,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("from-B2")},
            device="device-b",
        )
        result = sync.apply_delta(
            self.conn,
            make_bundle(delta_payload("device-b", [op], vector={"facts": 2})),
            PASSPHRASE,
        )
        self.assertEqual(result["applied"], {})
        self.assertEqual(result["stale"], 0)
        self.assertEqual(result["conflicts"], 1)
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], "from-A3")
        row = self.conn.execute("SELECT * FROM sync_conflicts").fetchone()
        self.assertEqual(json.loads(row["payload_json"])["object"], json.dumps("from-B2"))
        self.assertEqual(syncops.cursors(self.conn, "device-b")["facts"], 2)

        repeat = sync.apply_delta(
            self.conn, make_bundle(delta_payload("device-b", [op])), PASSPHRASE
        )
        self.assertEqual(repeat["conflicts"], 0)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0], 1
        )

    def test_a_later_newer_edit_still_applies_after_a_recorded_conflict(self):
        # Rule 4 must not swallow the future: once the rival is recorded, the
        # next op that is genuinely newer than the local version applies
        # normally (the reflected evidence is per version+hash, not per entity).
        fact = memory.add_fact(self.conn, "person", "maya", "role", "from-A1")
        memory.edit_fact(self.conn, fact["id"], value="from-A2")
        memory.edit_fact(self.conn, fact["id"], value="from-A3")
        rival = make_op(
            "facts",
            fact["id"],
            2,
            base_version=1,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("from-B2")},
            device="device-b",
        )
        first = sync.apply_delta(
            self.conn,
            make_bundle(delta_payload("device-b", [rival], vector={"facts": 2})),
            PASSPHRASE,
        )
        self.assertEqual(first["conflicts"], 1)

        newer = make_op(
            "facts",
            fact["id"],
            4,
            base_version=3,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("from-B4")},
            device="device-b",
        )
        result = sync.apply_delta(
            self.conn,
            make_bundle(delta_payload("device-b", [newer], vector={"facts": 4})),
            PASSPHRASE,
        )
        self.assertEqual(result["applied"], {"facts": 1})
        self.assertEqual(result["stale"], 0)
        self.assertEqual(result["conflicts"], 0)
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], "from-B4")
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0], 1
        )
        self.assertEqual(syncops.cursors(self.conn, "device-b")["facts"], 4)

    def test_a_later_edit_applies_after_the_equal_version_rival(self):
        # Same rule from seat 1's fixture: after both ends recorded the v1
        # rival, one side's next edit (v2/base1) applies on the other.
        for direction in ("x_to_y", "y_to_x"):
            fact_id = uuid4().hex
            x = self.seed_upgraded_device(fact_id, "co-founder")
            y = self.seed_upgraded_device(fact_id, "edited on B before the upgrade")
            x_bundle = sync.build_delta_bundle(x, PASSPHRASE, since={})
            y_bundle = sync.build_delta_bundle(y, PASSPHRASE, since={})
            self.assertEqual(sync.apply_delta(x, y_bundle, PASSPHRASE)["conflicts"], 1)
            self.assertEqual(sync.apply_delta(y, x_bundle, PASSPHRASE)["conflicts"], 1)
            if direction == "x_to_y":
                source, target = x, y
            else:
                source, target = y, x
            memory.edit_fact(source, fact_id, value="from the newer edit")
            result = sync.apply_delta(
                target,
                sync.build_delta_bundle(source, PASSPHRASE, since={}),
                PASSPHRASE,
            )
            self.assertEqual(result["applied"], {"facts": 1}, direction)
            self.assertEqual(result["conflicts"], 0, direction)
            self.assertEqual(
                memory.get_fact(target, fact_id)["object"],
                "from the newer edit",
                direction,
            )
            self.assertEqual(
                target.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0],
                1,
                direction,
            )
            self.assertEqual(
                syncops.cursors(target, syncops.device_id(source))["facts"], 2, direction
            )

    def test_base_zero_non_baseline_update_is_rejected(self):
        # v1/base0 is the only baseline shape; v2/base0 cannot be placed in a
        # history and used to be swallowed by the bootstrap rule.
        bad = make_op(
            "facts",
            "never-seen",
            2,
            base_version=0,
            op="update",
            payload={"id": "never-seen", "object": json.dumps("x")},
            device="device-b",
        )
        with self.assertRaises(BackupError) as caught:
            sync.apply_delta(
                self.conn, make_bundle(delta_payload("device-b", [bad])), PASSPHRASE
            )
        self.assertIn(bad["id"], str(caught.exception))

    def test_status_reports_the_slot_this_device_pushed_under(self):
        # A peer seen during a pull is registered too; the push cursor must not
        # come from "the most recently seen device" (N1).
        syncops.remember_push_slot(self.conn, "slot-e")
        syncops.set_cursor(self.conn, "slot-e", "facts", 2)
        syncops.register_device(self.conn, "slot-f")
        syncops.set_cursor(self.conn, "slot-f", "facts", 3)
        self.conn.commit()
        self.assertEqual(syncops.push_slot(self.conn), "slot-e")
        self.assertEqual(syncops.status(self.conn)["tables"]["facts"]["push_cursor"], 2)
        fresh = self.new_db()
        self.assertEqual(syncops.push_slot(fresh), syncops.device_id(fresh))

    def test_hard_erase_leaves_the_value_nowhere_in_the_database(self):
        # The full-database scan, not sync_ops only: a recorded conflict copies
        # the peer's payload, so the erase must remove that copy as well.
        fact = memory.add_fact(
            self.conn, "person", "maya", "email", "alice@example.com"
        )
        rival = make_op(
            "facts",
            fact["id"],
            3,
            base_version=2,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("alice@example.com")},
            device="device-b",
        )
        result = sync.apply_delta(
            self.conn, make_bundle(delta_payload("device-b", [rival])), PASSPHRASE
        )
        self.assertEqual(result["conflicts"], 1)
        privacy.forget_subject(self.conn, "maya", hard=True)
        hits = []
        needle = "alice@example.com"
        tables = [
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        ]
        for table in tables:
            columns = [
                row[1]
                for row in self.conn.execute("PRAGMA table_info({})".format(table))
            ]
            for column in columns:
                found = self.conn.execute(
                    "SELECT COUNT(*) FROM {} WHERE CAST({} AS TEXT) LIKE ?".format(
                        table, column
                    ),
                    ("%" + needle + "%",),
                ).fetchone()[0]
                if found:
                    hits.append((table, column, found))
        self.assertEqual(hits, [])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0
        )

    def test_erase_keeps_other_entities_conflict_rows(self):
        # The deletion is scoped to the erased ids: a conflict for another
        # entity is not collateral damage.
        fact = memory.add_fact(
            self.conn, "person", "maya", "email", "alice@example.com"
        )
        other = memory.add_fact(self.conn, "person", "lin", "email", "lin@example.com")
        for target in (fact, other):
            rival = make_op(
                "facts",
                target["id"],
                4,
                base_version=3,
                op="update",
                payload={"id": target["id"], "object": json.dumps("rival")},
                device="device-b",
            )
            sync.apply_delta(
                self.conn,
                make_bundle(delta_payload("device-b", [rival], vector={"facts": 4})),
                PASSPHRASE,
            )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0], 2
        )
        privacy.forget_subject(self.conn, "maya", hard=True)
        rows = self.conn.execute("SELECT * FROM sync_conflicts").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["entity_id"], other["id"])

    def test_purge_tombstones_clears_conflicts_that_arrived_after_a_soft_delete(
        self,
    ):
        fact = memory.add_fact(
            self.conn, "person", "maya", "email", "alice@example.com"
        )
        memory.delete_fact(self.conn, fact["id"])
        # Backdate the tombstone so purge_tombstones(0) is deterministic.
        self.conn.execute(
            "UPDATE facts SET deleted_at = ? WHERE id = ?",
            ("2000-01-01T00:00:00+00:00", fact["id"]),
        )
        rival = make_op(
            "facts",
            fact["id"],
            3,
            base_version=1,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("alice@example.com")},
            device="device-b",
        )
        result = sync.apply_delta(
            self.conn,
            make_bundle(delta_payload("device-b", [rival], vector={"facts": 3})),
            PASSPHRASE,
        )
        self.assertEqual(result["conflicts"], 1)
        privacy.purge_tombstones(self.conn, older_than_days=0)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0
        )

    def test_peer_edit_after_a_local_hard_delete_is_a_conflict_not_an_abort(self):
        # A erased the row, B never saw the tombstone and edited it. A records
        # the divergence and skips the op: no NOT NULL error, no bundle abort,
        # and the cursor still moves past it (B3).
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.execute("DELETE FROM facts WHERE id = ?", (fact["id"],))
        self.conn.commit()
        version = syncops.latest_version(self.conn, "facts", fact["id"])
        edit = make_op(
            "facts",
            fact["id"],
            version + 1,
            base_version=version,
            op="update",
            payload={"id": fact["id"], "object": json.dumps("from the peer")},
            device="device-b",
        )
        result = sync.apply_delta(
            self.conn,
            make_bundle(
                delta_payload("device-b", [edit], vector={"facts": version + 1})
            ),
            PASSPHRASE,
        )
        self.assertEqual(result["conflicts"], 1)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM facts WHERE id = ?", (fact["id"],)
            ).fetchone()[0],
            0,
        )
        self.assertEqual(syncops.cursors(self.conn, "device-b").get("facts"), version + 1)

    def test_partial_update_for_an_unknown_entity_fails_loudly(self):
        # No local history at all: the add never arrived, so the pull refuses
        # instead of silently dropping the write (repair: source push --full).
        stranger = make_op(
            "facts",
            "never-seen",
            2,
            base_version=1,
            op="update",
            payload={"id": "never-seen", "object": json.dumps("x")},
            device="device-b",
        )
        with self.assertRaises(BackupError) as caught:
            sync.apply_delta(
                self.conn, make_bundle(delta_payload("device-b", [stranger])), PASSPHRASE
            )
        message = str(caught.exception)
        self.assertIn("never-seen", message)
        self.assertIn("dt sync push --full", message)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0)
        self.assertEqual(syncops.cursors(self.conn, "device-b"), {})

    def test_hard_erase_scrubs_the_log_so_a_fresh_device_cannot_recreate_it(self):
        fact = memory.add_fact(
            self.conn, "person", "maya", "email", "alice@example.com"
        )
        privacy.forget_subject(self.conn, "maya", hard=True)
        rows = self.conn.execute(
            "SELECT payload_json FROM sync_ops WHERE entity_id = ?", (fact["id"],)
        ).fetchall()
        self.assertTrue(rows)
        for row in rows:
            self.assertNotIn("alice@example.com", row["payload_json"])
        fresh = self.new_db()
        sync.apply_delta(
            fresh, sync.build_delta_bundle(self.conn, PASSPHRASE, since={}), PASSPHRASE
        )
        self.assertEqual(fresh.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0)

    def test_replaying_the_rewritten_bundle_after_an_erase_records_no_conflict(self):
        # Every version scrub_entity rewrites must move its reflected hash too,
        # or the replay reads as a brand-new rival at the same version (R3).
        # After the fix the marker outranks version arithmetic, so the replay is
        # an erased skip; the one typed row is the audit that the erasure met a
        # write, not a conflict, and it carries no peer bytes (C2/C3a).
        memory.add_fact(self.conn, "person", "maya", "email", "alice@example.com")
        self.conn.commit()
        privacy.forget_subject(self.conn, "maya", hard=True)
        self.conn.commit()
        bundle = sync.build_delta_bundle(self.conn, PASSPHRASE, since={})
        syncops.forget_peer(self.conn, bundle["device_id"])
        result = sync.apply_delta(self.conn, bundle, PASSPHRASE)
        self.assertEqual(result["conflicts"], 0)
        self.assertEqual(result["erased"], 2)
        rows = self.conn.execute("SELECT * FROM sync_conflicts").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["reason"], "erased")
        self.assertIsNone(rows[0]["payload_json"])
        self.assertIsNone(rows[0]["payload_hash"])
        self.assertIsNotNone(rows[0]["resolved_at"], "created dismissed (C2)")

    def test_peer_that_already_pulled_the_value_converges_to_deleted(self):
        peer = self.new_db()
        fact = memory.add_fact(
            self.conn, "person", "maya", "email", "alice@example.com"
        )
        sync.apply_delta(
            peer, sync.build_delta_bundle(self.conn, PASSPHRASE, since={}), PASSPHRASE
        )
        self.assertEqual(memory.get_fact(peer, fact["id"])["object"], "alice@example.com")
        privacy.forget_subject(self.conn, "maya", hard=True)
        replay = sync.apply_delta(
            peer, sync.build_delta_bundle(self.conn, PASSPHRASE, since={}), PASSPHRASE
        )
        self.assertEqual(replay["conflicts"], 0)
        self.assertIsNotNone(memory.get_fact(peer, fact["id"])["deleted_at"])

    def test_resolve_conflict_logs_one_op_per_written_row(self):
        winner = memory.add_fact(self.conn, "person", "maya", "timezone", "UTC")
        loser = memory.add_fact(self.conn, "person", "maya", "timezone", "Europe/Berlin")
        cluster = memory.list_conflict_clusters(self.conn)[0]
        memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=winner["id"], reason="verified"
        )
        rows = self.conn.execute(
            "SELECT * FROM sync_ops WHERE entity_table = 'facts' AND entity_id = ? "
            "AND op = 'update' ORDER BY version",
            (loser["id"],),
        ).fetchall()
        self.assertEqual(len(rows), 1)
        payload = json.loads(rows[0]["payload_json"])
        self.assertEqual(payload["superseded_by"], winner["id"])
        self.assertIn("valid_to", payload)

    def test_lifecycle_write_rolls_the_row_back_when_the_op_fails(self):
        # The row and its op share one transaction: a log write that fails must
        # not leave the fact pinned (R3 B4).
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.commit()
        original = syncops.record_row

        def boom(*args, **kwargs):
            raise BackupError("op log is unavailable")

        syncops.record_row = boom
        try:
            with self.assertRaises(BackupError):
                memory.pin_fact(self.conn, fact["id"], True)
        finally:
            syncops.record_row = original
        self.conn.rollback()
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["pinned"], 0)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM sync_ops WHERE entity_id = ? AND op = 'update'",
                (fact["id"],),
            ).fetchone()[0],
            0,
        )

"""The erased-entity sync contract (#77, docs/SYNC-STATE-MACHINE.md).

Each test here names one row of the spec's acceptance table. The needle is a
low-entropy address on purpose: any table or column that still holds it is a
failed erase, and a digest of it is a confirmation oracle (C3a).
"""

import json
import unittest
from pathlib import Path
from uuid import uuid4

from daythread import memory, migrations, privacy, sync, syncops, tools
from daythread.db import connect, init_db
from tests.test_sync_ops import (
    PASSPHRASE,
    SyncOpsTest,
    delta_payload,
    make_bundle,
    make_op,
)

NEEDLE = "alice@example.com"


def scan(conn, needle=NEEDLE):
    """Every table and every column, not just sync_ops."""
    hits = []
    tables = [
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    ]
    for table in tables:
        columns = [
            row[1]
            for row in conn.execute("PRAGMA table_info({})".format(table))
        ]
        for column in columns:
            found = conn.execute(
                "SELECT COUNT(*) FROM {} WHERE CAST({} AS TEXT) LIKE ?".format(
                    table, column
                ),
                ("%" + needle + "%",),
            ).fetchone()[0]
            if found:
                hits.append((table, column, found))
    return hits


def erased_rows(conn):
    return [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM sync_conflicts WHERE reason = 'erased' "
            "ORDER BY created_at"
        )
    ]


class ErasedSyncTest(SyncOpsTest):
    """Unit-level contract: no relay, one database plus a crafted bundle."""

    def _first_op(self, fact_id, table="facts"):
        row = self.conn.execute(
            "SELECT * FROM sync_ops WHERE entity_table = ? AND entity_id = ? "
            "ORDER BY version ASC LIMIT 1",
            (table, fact_id),
        ).fetchone()
        return dict(syncops.op_to_dict(row), device_id="device-b")

    def _rival(self, fact_id, version, base_version, device="device-b"):
        return make_op(
            "facts",
            fact_id,
            version,
            base_version=base_version,
            op="update",
            payload={"id": fact_id, "object": json.dumps(NEEDLE)},
            device=device,
        )

    def _apply(self, conn, ops, device="device-b"):
        return sync.apply_delta(
            conn, make_bundle(delta_payload(device, ops)), PASSPHRASE
        )

    def test_pre_erase_bundle_replay_after_forget_peer_is_an_erased_skip(self):
        fact = memory.add_fact(self.conn, "person", "maya", "email", NEEDLE)
        self.conn.commit()
        op = self._first_op(fact["id"])
        privacy.forget_subject(self.conn, "maya", hard=True)
        self.conn.commit()
        # `pull --full` forgets the applied ids, so the pre-erase op is
        # reclassified from scratch; the marker is what keeps it out.
        syncops.forget_peer(self.conn, "device-b")
        result = self._apply(self.conn, [op])
        self.assertEqual(result["applied"], {})
        self.assertEqual(result["stale"], 0)
        self.assertEqual(result["conflicts"], 0)
        self.assertEqual(result["erased"], 1)
        self.assertEqual(result["skipped"], 0)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0
        )
        rows = erased_rows(self.conn)
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["payload_json"])
        self.assertIsNone(rows[0]["payload_hash"])
        self.assertIsNotNone(rows[0]["resolved_at"], "created dismissed (C2)")
        self.assertEqual(scan(self.conn), [])
        status = syncops.status(self.conn)
        self.assertEqual(status["conflicts"], 0)
        self.assertEqual(status["erased"], 1)

    def test_two_later_peer_writes_after_erase_report_two_skips(self):
        fact = memory.add_fact(self.conn, "person", "maya", "email", NEEDLE)
        self.conn.commit()
        privacy.forget_subject(self.conn, "maya", hard=True)
        self.conn.commit()
        first = self._apply(self.conn, [self._rival(fact["id"], 3, 2)])
        second = self._apply(self.conn, [self._rival(fact["id"], 4, 3)])
        for result in (first, second):
            self.assertEqual(result["conflicts"], 0)
            self.assertEqual(result["erased"], 1)
        rows = erased_rows(self.conn)
        self.assertEqual(len(rows), 1, "one row per entity, not one per arrival")
        self.assertEqual(scan(self.conn), [])

    def test_second_replay_counts_the_skip_once(self):
        fact = memory.add_fact(self.conn, "person", "maya", "email", NEEDLE)
        self.conn.commit()
        op = self._first_op(fact["id"])
        privacy.forget_subject(self.conn, "maya", hard=True)
        self.conn.commit()
        syncops.forget_peer(self.conn, "device-b")
        first = self._apply(self.conn, [op])
        self.assertEqual(first["erased"], 1)
        # Same bundle, applied ids still recorded: every op is already applied,
        # so the second pull is a plain skip and adds no row.
        second = self._apply(self.conn, [op])
        self.assertEqual(second["skipped"], 1)
        self.assertEqual(second["erased"], 0)
        self.assertEqual(len(erased_rows(self.conn)), 1)

    def test_purge_tombstones_clears_late_arrivals_by_the_erased_set(self):
        fact = memory.add_fact(self.conn, "person", "maya", "email", NEEDLE)
        self.conn.commit()
        privacy.forget_subject(self.conn, "maya", hard=True)
        self.conn.commit()
        self._apply(self.conn, [self._rival(fact["id"], 3, 2)])
        self.assertEqual(len(erased_rows(self.conn)), 1)
        result = privacy.purge_tombstones(self.conn, older_than_days=0)
        # The fact row and its history are already gone, so the erased set is
        # the only path that can still reach the row the peer write minted.
        self.assertEqual(result["facts"], 0)
        self.assertEqual(result["erased"], 1)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM sync_conflicts").fetchone()[0], 0
        )
        self.assertEqual(scan(self.conn), [])
        # The marker survives the purge: it is the record that the value must
        # not come back, not garbage.
        self.assertEqual(syncops.status(self.conn)["erased"], 1)

    def test_typed_conflict_for_a_live_rival_still_carries_no_reason_change(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.commit()
        version = syncops.latest_version(self.conn, "facts", fact["id"])
        self._apply(
            self.conn,
            [
                make_op(
                    "facts",
                    fact["id"],
                    version,
                    base_version=max(version - 1, 0),
                    op="update",
                    payload={"id": fact["id"], "object": json.dumps("rival")},
                    device="device-b",
                )
            ],
        )
        row = self.conn.execute(
            "SELECT * FROM sync_conflicts WHERE resolved_at IS NULL"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["reason"], "rival_live")
        self.assertIsNotNone(row["payload_json"], "S02 needs the rival bytes")
        self.assertEqual(syncops.status(self.conn)["conflicts"], 1)

    def test_latest_creates_every_declared_object_and_writes(self):
        path = Path(self.tmp.name) / uuid4().hex / "db.sqlite"
        conn = connect(path)
        init_db(conn)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        self.assertIn("sync_reflected", tables)
        self.assertIn("sync_erased", tables)
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(sync_conflicts)")
        }
        self.assertIn("reason", columns)
        self.assertIn("payload_hash", columns)
        self.assertNotIn("resolution", columns)
        fact = memory.add_fact(conn, "person", "maya", "role", "co-founder")
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM sync_ops WHERE entity_id = ?", (fact["id"],)
            ).fetchone()[0],
            1,
        )
        conn.commit()
        conn.close()
        reopened = connect(path)
        init_db(reopened)
        try:
            state = migrations.status(reopened)
            # Assert against LATEST_VERSION, not a literal: this test checks
            # that a fresh database is current, not which version that is.
            self.assertEqual(state["current"], migrations.LATEST_VERSION)
            self.assertEqual(state["latest"], migrations.LATEST_VERSION)
            self.assertEqual(state["drift"], [])
            self.assertEqual(state["pending"], [])
        finally:
            reopened.close()

    def test_delete_of_a_row_with_no_logged_op_reaches_the_peer(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        self.conn.commit()
        peer = self.new_db()
        self._apply(peer, syncops.ops_since(self.conn), device=syncops.device_id(self.conn))
        self.assertIsNone(
            peer.execute(
                "SELECT deleted_at FROM facts WHERE id = ?", (fact["id"],)
            ).fetchone()["deleted_at"]
        )
        # The entity has no logged op to rewrite: only the delete itself can
        # describe the absence to the next device.
        self.conn.execute(
            "DELETE FROM sync_ops WHERE entity_id = ?", (fact["id"],)
        )
        self.conn.commit()
        ctx = tools.ToolContext(conn=self.conn, home=self.home, run_id="r1")
        tools.apply_undo(ctx, {"kind": "facts.delete", "ids": [fact["id"]]})
        self.conn.commit()
        ops = [
            op
            for op in syncops.ops_since(self.conn)
            if op["entity_id"] == fact["id"]
        ]
        self.assertEqual([op["op"] for op in ops], ["delete"])
        result = self._apply(
            peer, ops, device=syncops.device_id(self.conn)
        )
        self.assertEqual(result["conflicts"], 0)
        self.assertEqual(result["deleted"]["facts"], 1)
        self.assertIsNotNone(
            peer.execute(
                "SELECT deleted_at FROM facts WHERE id = ?", (fact["id"],)
            ).fetchone()["deleted_at"]
        )

    def test_hard_erase_of_a_row_with_no_logged_op_reaches_the_peer(self):
        fact = memory.add_fact(self.conn, "person", "maya", "email", NEEDLE)
        self.conn.commit()
        peer = self.new_db()
        self._apply(peer, syncops.ops_since(self.conn), device=syncops.device_id(self.conn))
        self.conn.execute("DELETE FROM sync_ops WHERE entity_id = ?", (fact["id"],))
        self.conn.commit()
        privacy.forget_subject(self.conn, "maya", hard=True)
        self.conn.commit()
        ops = [
            op
            for op in syncops.ops_since(self.conn)
            if op["entity_id"] == fact["id"]
        ]
        self.assertEqual([op["op"] for op in ops], ["delete"])
        result = self._apply(peer, ops, device=syncops.device_id(self.conn))
        self.assertEqual(result["deleted"]["facts"], 1)
        self.assertIsNotNone(
            peer.execute(
                "SELECT deleted_at FROM facts WHERE id = ?", (fact["id"],)
            ).fetchone()["deleted_at"]
        )


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import crypto, memory, runtime, sync
from daythread.db import connect, init_db
from daythread.errors import DaythreadError


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class SyncTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        runtime.propose(
            self.conn,
            self.home,
            "note.write",
            {"path": "a.md", "content": "A"},
            intent="sync test",
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_export_verify_import(self):
        path = sync.export_sync(self.conn, self.home, "correct horse")
        encoded = path.read_text(encoding="utf-8")
        self.assertNotIn("co-founder", encoded)

        info = sync.verify_sync(path, "correct horse")
        self.assertEqual(info["counts"]["facts"], 1)

        new_home = Path(self.tmp.name) / "new"
        new_conn = connect(new_home / "db.sqlite")
        init_db(new_conn)
        counts = sync.import_sync(new_conn, path, "correct horse")
        self.assertEqual(counts["facts"], 1)
        self.assertEqual(len(memory.list_facts(new_conn)), 1)
        self.assertEqual(new_conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 1)
        new_conn.close()

    def test_a_tombstone_travels_through_the_v1_bundle(self):
        """#289: the file export/import arm must carry a delete to a live target."""
        target_home = Path(self.tmp.name) / "target"
        target = connect(target_home / "db.sqlite")
        init_db(target)
        try:
            first = sync.export_sync(self.conn, self.home, "correct horse")
            sync.import_sync(target, first, "correct horse")
            fact_id = memory.list_facts(target)[0]["id"]
            self.assertIsNone(memory.get_fact(target, fact_id)["deleted_at"])

            # ``utc_now`` has one-second resolution, so pin the tombstone's
            # ``updated_at`` to a value strictly later than the target's row:
            # #289 AC3 refuses a delete that is not newer (see the residual in
            # the pull request body).
            with mock.patch.object(
                memory, "utc_now", return_value="2099-01-01T00:00:00+00:00"
            ):
                memory.delete_fact(self.conn, fact_id)
            second = sync.export_sync(self.conn, self.home, "correct horse")
            sync.import_sync(target, second, "correct horse")

            self.assertIsNotNone(
                memory.get_fact(target, fact_id)["deleted_at"],
                "the v1 restore dropped the tombstone for a row that already existed",
            )
            self.assertNotIn(fact_id, [fact["id"] for fact in memory.list_facts(target)])
        finally:
            target.close()

    def test_wrong_passphrase(self):
        path = sync.export_sync(self.conn, self.home, "correct")
        with self.assertRaises(DaythreadError):
            sync.decrypt_sync(path, "wrong")


if __name__ == "__main__":
    unittest.main()

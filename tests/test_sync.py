import base64
import errno
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import blobs, cli, crypto, identity, memory, relay, runtime, sync, syncops
from daythread.db import canonical, connect, init_db, set_setting, transaction
from daythread.errors import (
    BlobIntegrityError,
    BlobStoreFull,
    DaythreadError,
    NotFoundError,
    ProviderError,
    SyncConflictGone,
    SyncConflictLocked,
    SyncConflictStale,
    ValidationError,
)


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


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class BlobSyncTest(unittest.TestCase):
    PASSPHRASE = "correct horse"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home-a"
        self.home.mkdir()
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "net.allow_private", "1")
        set_setting(self.conn, "net.allow_http", "1")
        self.device = identity.init_identity(self.conn, self.home, name="a")
        self.relay = relay.RelayServer(
            self.root / "relay",
            token="relay-token",
            port=0,
            device_tokens={"device-a": "device-token-a"},
            trusted_devices={self.device["device_id"]: self.device["public_key"]},
        )
        self.relay.start()
        self.conn_b = None

    def tearDown(self):
        self.relay.stop()
        if self.conn_b is not None:
            self.conn_b.close()
        self.conn.close()
        self.tmp.cleanup()

    def _second_home(self):
        home_b = self.root / "home-b"
        home_b.mkdir()
        shutil.copy(self.home / "master.key", home_b / "master.key")
        self.conn_b = connect(home_b / "db.sqlite")
        init_db(self.conn_b)
        set_setting(self.conn_b, "net.allow_private", "1")
        set_setting(self.conn_b, "net.allow_http", "1")
        device_b = identity.init_identity(self.conn_b, home_b, name="b")
        self.relay.trusted_devices[device_b["device_id"]] = base64.b64decode(
            device_b["public_key"]
        )
        return home_b, self.conn_b

    def _relay_chunks(self):
        directory = self.root / "relay" / "blobs" / "chunks"
        return sorted(directory.iterdir()) if directory.is_dir() else []

    def test_chunk_manifest_roundtrip(self):
        data = (b"attachment payload 0123456789" * 400) + b"tail"
        manifest = blobs.add_bytes(
            self.conn, self.home, "notes/draft.bin", data, chunk_size=4096
        )
        self.assertEqual(manifest["format"], blobs.FORMAT)
        self.assertEqual(manifest["path"], "notes/draft.bin")
        self.assertEqual(manifest["size"], len(data))
        self.assertEqual(len(manifest["chunks"]), (len(data) + 4095) // 4096)

        # Chunk hashes are over ciphertext, and every stored chunk matches.
        for entry in manifest["chunks"]:
            chunk = self.home / "blobs" / "chunks" / entry["hash"]
            ciphertext = chunk.read_bytes()
            self.assertEqual(len(ciphertext), entry["size"])
            self.assertEqual(hashlib.sha256(ciphertext).hexdigest(), entry["hash"])
            self.assertNotIn(b"attachment payload", ciphertext)
        row = self.conn.execute(
            "SELECT * FROM blobs WHERE id = ?", (manifest["blob_id"],)
        ).fetchone()
        self.assertEqual(row["path"], "notes/draft.bin")
        self.assertEqual(row["deleted_at"], None)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM blob_chunks").fetchone()[0],
            len(manifest["chunks"]),
        )

        restored = blobs.restore(self.conn, self.home, manifest["blob_id"])
        self.assertEqual(
            restored, self.home / "blobs" / "files" / "notes" / "draft.bin"
        )
        self.assertEqual(restored.read_bytes(), data)

        pushed = blobs.push(
            self.conn, self.home, self.relay.url, "relay-token"
        )
        self.assertEqual(pushed["uploaded"], len(manifest["chunks"]))
        relay_files = self._relay_chunks()
        self.assertEqual(len(relay_files), len(manifest["chunks"]))
        # The relay sees opaque ciphertext chunks only: no plaintext, no
        # filename/path, no manifest, and only content-addressed names.
        for path in relay_files:
            self.assertRegex(path.name, r"^[0-9a-f]{64}$")
            body = path.read_bytes()
            self.assertNotIn(b"attachment payload", body)
            self.assertNotIn(b"draft.bin", body)
            self.assertNotIn(b"notes/", body)
        self.assertEqual(
            [p.name for p in (self.root / "relay").glob("*.json")], []
        )
        self.assertNotIn(
            "draft.bin", " ".join(str(p) for p in self.root.joinpath("relay").rglob("*"))
        )

        # A second device gets the manifest as an encrypted sync op, then
        # pulls the missing ciphertext chunks from the relay.
        home_b, conn_b = self._second_home()
        bundle = sync.build_delta_bundle(self.conn, self.PASSPHRASE, full=True)
        applied = sync.apply_delta(conn_b, bundle, self.PASSPHRASE)
        self.assertEqual(applied["applied"].get("blobs"), 1)
        pulled = blobs.pull(conn_b, home_b, self.relay.url, "relay-token")
        self.assertEqual(pulled["fetched"], len(manifest["chunks"]))
        restored_b = blobs.restore(conn_b, home_b, manifest["blob_id"])
        self.assertEqual(restored_b.read_bytes(), data)

    def test_resume_after_interrupt(self):
        data = os.urandom(4096 * 5)
        manifest = blobs.add_bytes(
            self.conn, self.home, "outbox/big.bin", data, chunk_size=4096
        )
        self.assertEqual(len(manifest["chunks"]), 5)
        original = blobs._chunk_request
        state = {"puts": 0}

        def flaky(method, url, token, body=None, **kwargs):
            if method == "PUT":
                state["puts"] += 1
                if state["puts"] == 3:
                    raise DaythreadError("injected network interruption at 50%")
            return original(method, url, token, body, **kwargs)

        with mock.patch.object(blobs, "_chunk_request", side_effect=flaky):
            with self.assertRaises(DaythreadError):
                blobs.push(self.conn, self.home, self.relay.url, "relay-token")
        self.assertEqual(len(self._relay_chunks()), 2)
        uploaded_rows = self.conn.execute(
            "SELECT COUNT(*) FROM blob_chunks WHERE uploaded_at IS NOT NULL"
        ).fetchone()[0]
        self.assertEqual(uploaded_rows, 2)

        calls = {"puts": 0, "heads": 0}

        def counting(method, url, token, body=None, **kwargs):
            if method == "PUT":
                calls["puts"] += 1
            if method == "HEAD":
                calls["heads"] += 1
            return original(method, url, token, body, **kwargs)

        with mock.patch.object(blobs, "_chunk_request", side_effect=counting):
            resumed = blobs.push(
                self.conn, self.home, self.relay.url, "relay-token"
            )
        # Only the 3 missing chunks are uploaded; the 2 complete chunks are
        # never re-uploaded and are skipped locally; each missing chunk is
        # probed with one HEAD before its PUT.
        self.assertEqual(resumed["uploaded"], 3)
        self.assertEqual(resumed["skipped"], 2)
        self.assertEqual(calls["puts"], 3)
        self.assertEqual(calls["heads"], 3)
        self.assertEqual(len(self._relay_chunks()), 5)
        restored = blobs.restore(self.conn, self.home, manifest["blob_id"])
        self.assertEqual(restored.read_bytes(), data)

    def test_path_conflict_preserves_both(self):
        first = blobs.add_bytes(self.conn, self.home, "notes/same.txt", b"alpha")
        second = blobs.add_bytes(self.conn, self.home, "notes/same.txt", b"beta")
        self.assertNotEqual(first["blob_id"], second["blob_id"])
        live = self.conn.execute(
            "SELECT id FROM blobs WHERE path = ? AND deleted_at IS NULL",
            ("notes/same.txt",),
        ).fetchall()
        self.assertEqual(
            sorted(row["id"] for row in live),
            sorted([first["blob_id"], second["blob_id"]]),
        )
        conflicts = self.conn.execute(
            "SELECT * FROM sync_conflicts WHERE entity_table = 'blobs' "
            "AND reason = 'path_conflict' AND resolved_at IS NULL"
        ).fetchall()
        self.assertEqual(len(conflicts), 1)
        payload = json.loads(conflicts[0]["payload_json"])
        self.assertEqual(payload["path"], "notes/same.txt")
        self.assertEqual(
            {payload["kept_blob_id"], payload["new_blob_id"]},
            {first["blob_id"], second["blob_id"]},
        )
        self.assertEqual(blobs.status(self.conn, self.home)["conflicts"], 1)
        # Re-adding identical content is idempotent: still two blobs, one
        # conflict, no third row.
        again = blobs.add_bytes(self.conn, self.home, "notes/same.txt", b"beta")
        self.assertEqual(again["blob_id"], second["blob_id"])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM blobs WHERE path = ? AND deleted_at IS NULL",
                ("notes/same.txt",),
            ).fetchone()[0],
            2,
        )
        # Restoring the second blob preserves the first file too.
        first_path = blobs.restore(self.conn, self.home, first["blob_id"])
        self.assertEqual(first_path.read_bytes(), b"alpha")
        second_path = blobs.restore(self.conn, self.home, second["blob_id"])
        self.assertNotEqual(first_path, second_path)
        self.assertEqual(first_path.read_bytes(), b"alpha")
        self.assertEqual(second_path.read_bytes(), b"beta")

    def test_path_traversal_rejected(self):
        for bad in (
            "../escape.txt",
            "notes/../../escape.txt",
            "/etc/passwd",
            "..",
            "a\\..\\b",
            "bad\x00name",
        ):
            with self.assertRaises(ValidationError, msg=bad):
                blobs.add_bytes(self.conn, self.home, bad, b"x")
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], 0
        )
        manifest = blobs.add_bytes(
            self.conn, self.home, "notes//./safe.txt", b"safe"
        )
        self.assertEqual(manifest["path"], "notes/safe.txt")
        for bad_target in ("../escape.txt", "/tmp/escape.txt", "a/../../b"):
            with self.assertRaises(ValidationError, msg=bad_target):
                blobs.restore(
                    self.conn, self.home, manifest["blob_id"], target=bad_target
                )
        self.assertFalse((self.home / "blobs" / "escape.txt").exists())
        restored = blobs.restore(
            self.conn, self.home, manifest["blob_id"], target="nested/ok.txt"
        )
        self.assertEqual(restored.read_bytes(), b"safe")

    def test_same_content_different_chunk_size_derives_distinct_blobs(self):
        data = b"same plaintext, two different chunkings" * 300
        small = blobs.add_bytes(
            self.conn, self.home, "notes/small.bin", data, chunk_size=1024
        )
        large = blobs.add_bytes(
            self.conn, self.home, "notes/large.bin", data, chunk_size=4096
        )
        self.assertNotEqual(small["blob_id"], large["blob_id"])
        self.assertEqual(len(small["chunks"]), (len(data) + 1023) // 1024)
        self.assertEqual(len(large["chunks"]), (len(data) + 4095) // 4096)
        nonce_small = (
            self.home / "blobs" / "chunks" / small["chunks"][0]["hash"]
        ).read_bytes()[:12]
        nonce_large = (
            self.home / "blobs" / "chunks" / large["chunks"][0]["hash"]
        ).read_bytes()[:12]
        self.assertNotEqual(nonce_small, nonce_large)
        # Same plaintext and same chunk size stay content-addressed.
        again = blobs.add_bytes(
            self.conn, self.home, "notes/small-copy.bin", data, chunk_size=1024
        )
        self.assertEqual(again["blob_id"], small["blob_id"])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], 2
        )
        blobs.push(self.conn, self.home, self.relay.url, "relay-token")
        self.assertEqual(
            len(self._relay_chunks()),
            len(small["chunks"]) + len(large["chunks"]),
        )
        for manifest in (small, large):
            restored = blobs.restore(self.conn, self.home, manifest["blob_id"])
            self.assertEqual(restored.read_bytes(), data)

    def test_pull_does_not_mark_local_chunks_as_uploaded(self):
        data = b"local chunks are not relay chunks" * 200
        manifest = blobs.add_bytes(
            self.conn, self.home, "notes/local.bin", data, chunk_size=1024
        )
        # Local chunks exist from add_bytes, but the relay has nothing yet.
        pulled = blobs.pull(self.conn, self.home, self.relay.url, "relay-token")
        self.assertEqual(pulled["fetched"], 0)
        self.assertEqual(pulled["skipped"], len(manifest["chunks"]))
        uploaded = self.conn.execute(
            "SELECT COUNT(*) FROM blob_chunks WHERE uploaded_at IS NOT NULL"
        ).fetchone()[0]
        self.assertEqual(uploaded, 0)
        self.assertEqual(self._relay_chunks(), [])
        # push must upload every chunk instead of trusting local presence.
        pushed = blobs.push(self.conn, self.home, self.relay.url, "relay-token")
        self.assertEqual(pushed["uploaded"], len(manifest["chunks"]))
        self.assertEqual(len(self._relay_chunks()), len(manifest["chunks"]))
        # A second device syncs the manifest and pulls intact chunks.
        home_b, conn_b = self._second_home()
        bundle = sync.build_delta_bundle(self.conn, self.PASSPHRASE, full=True)
        sync.apply_delta(conn_b, bundle, self.PASSPHRASE)
        pulled_b = blobs.pull(conn_b, home_b, self.relay.url, "relay-token")
        self.assertEqual(pulled_b["fetched"], len(manifest["chunks"]))
        self.assertEqual(
            blobs.restore(conn_b, home_b, manifest["blob_id"]).read_bytes(), data
        )
        # A real relay GET confirms remote presence, so a later push skips.
        uploaded_b = conn_b.execute(
            "SELECT COUNT(*) FROM blob_chunks WHERE uploaded_at IS NOT NULL"
        ).fetchone()[0]
        self.assertEqual(uploaded_b, len(manifest["chunks"]))
        second_push = blobs.push(
            conn_b, home_b, self.relay.url, "relay-token"
        )
        self.assertEqual(second_push["uploaded"], 0)
        self.assertEqual(second_push["skipped"], len(manifest["chunks"]))

    def test_delete_tombstone_propagates_to_peer(self):
        manifest = blobs.add_bytes(
            self.conn, self.home, "notes/delete-me.txt", b"tombstone payload"
        )
        blobs.push(self.conn, self.home, self.relay.url, "relay-token")
        home_b, conn_b = self._second_home()
        before_delete = syncops.vector(self.conn)
        bundle = sync.build_delta_bundle(self.conn, self.PASSPHRASE, full=True)
        sync.apply_delta(conn_b, bundle, self.PASSPHRASE)
        blobs.pull(conn_b, home_b, self.relay.url, "relay-token")
        blobs.delete(self.conn, self.home, manifest["blob_id"])
        delta = sync.build_delta_bundle(self.conn, self.PASSPHRASE, since=before_delete)
        applied = sync.apply_delta(conn_b, delta, self.PASSPHRASE)
        self.assertEqual(applied["deleted"].get("blobs"), 1)
        row = conn_b.execute(
            "SELECT deleted_at FROM blobs WHERE id = ?", (manifest["blob_id"],)
        ).fetchone()
        self.assertIsNotNone(row["deleted_at"])
        self.assertEqual(blobs.status(conn_b, home_b)["tombstones"], 1)
        with self.assertRaises(NotFoundError):
            blobs.restore(conn_b, home_b, manifest["blob_id"])

    def test_hash_mismatch_discard_and_refetch(self):
        data = b"refetch me" * 300
        manifest = blobs.add_bytes(
            self.conn, self.home, "notes/refetch.bin", data, chunk_size=1024
        )
        blobs.push(self.conn, self.home, self.relay.url, "relay-token")
        target = manifest["chunks"][0]
        for entry in manifest["chunks"]:
            (self.home / "blobs" / "chunks" / entry["hash"]).unlink()
        good = (
            self.root / "relay" / "blobs" / "chunks" / target["hash"]
        ).read_bytes()
        corrupt = bytes([good[0] ^ 0xFF]) + good[1:]
        attempts = {"n": 0}

        def one_bad(digest):
            if digest == target["hash"]:
                attempts["n"] += 1
                if attempts["n"] == 1:
                    return corrupt
            path = self.root / "relay" / "blobs" / "chunks" / digest
            return path.read_bytes()

        before = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'blobs.upload_retries'"
        ).fetchone()
        before_value = float(before["value"]) if before else 0.0
        result = blobs.pull(
            self.conn, self.home, self.relay.url, "relay-token", fetcher=one_bad
        )
        self.assertEqual(result["fetched"], len(manifest["chunks"]))
        self.assertEqual(result["refetched"], 1)
        self.assertEqual(attempts["n"], 2)
        stored = self.home / "blobs" / "chunks" / target["hash"]
        self.assertEqual(stored.read_bytes(), good)
        after = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'blobs.upload_retries'"
        ).fetchone()
        self.assertEqual(float(after["value"]), before_value + 1)
        self.assertEqual(
            blobs.restore(self.conn, self.home, manifest["blob_id"]).read_bytes(),
            data,
        )

        # A chunk that never arrives intact is discarded and raises typed.
        (self.home / "blobs" / "chunks" / target["hash"]).unlink()
        with self.assertRaises(BlobIntegrityError):
            blobs.pull(
                self.conn,
                self.home,
                self.relay.url,
                "relay-token",
                fetcher=lambda digest: corrupt if digest == target["hash"] else good,
            )
        self.assertFalse((self.home / "blobs" / "chunks" / target["hash"]).exists())
        row = self.conn.execute(
            "SELECT manifest_json FROM blobs WHERE id = ?", (manifest["blob_id"],)
        ).fetchone()
        self.assertEqual(json.loads(row["manifest_json"]), manifest)

    def test_disk_full_typed_error_manifest_not_corrupted(self):
        healthy = blobs.add_bytes(
            self.conn, self.home, "notes/healthy.txt", b"still here"
        )
        before = self.conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0]
        with mock.patch.object(
            Path, "write_bytes", side_effect=OSError(errno.ENOSPC, "No space left on device")
        ):
            with self.assertRaises(BlobStoreFull) as caught:
                blobs.add_bytes(
                    self.conn,
                    self.home,
                    "notes/full.bin",
                    b"x" * 5000,
                    chunk_size=1024,
                )
        self.assertEqual(caught.exception.code, "blob_store_full")
        self.assertEqual(caught.exception.status, 507)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], before
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM blobs WHERE path = 'notes/full.bin'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM sync_ops WHERE entity_table = 'blobs'"
            ).fetchone()[0],
            1,
        )
        leftovers = [
            p for p in (self.home / "blobs" / "chunks").iterdir() if ".tmp-" in p.name
        ]
        self.assertEqual(leftovers, [])
        self.assertEqual(
            blobs.restore(self.conn, self.home, healthy["blob_id"]).read_bytes(),
            b"still here",
        )

    def test_revoked_device_denied_fetch(self):
        manifest = blobs.add_bytes(
            self.conn, self.home, "notes/revoked.bin", b"secret bytes" * 200
        )
        blobs.push(self.conn, self.home, self.relay.url, "relay-token")
        for entry in manifest["chunks"]:
            (self.home / "blobs" / "chunks" / entry["hash"]).unlink()
        # A valid device token can fetch.
        pulled = blobs.pull(
            self.conn, self.home, self.relay.url, "device-token-a"
        )
        self.assertEqual(pulled["fetched"], len(manifest["chunks"]))
        # Revoking the device stops further chunk fetches.
        self.relay.revoked_tokens.add("device-token-a")
        for entry in manifest["chunks"]:
            (self.home / "blobs" / "chunks" / entry["hash"]).unlink()
        with self.assertRaises(ProviderError) as caught:
            blobs.pull(self.conn, self.home, self.relay.url, "device-token-a")
        self.assertIn("403", str(caught.exception))
        for entry in manifest["chunks"]:
            self.assertFalse(
                (self.home / "blobs" / "chunks" / entry["hash"]).exists()
            )

    def test_chunk_bounds_and_manifest_cap(self):
        for bad in (0, 512, blobs.MAX_CHUNK_SIZE + 1, True, "1024"):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                blobs.add_bytes(
                    self.conn, self.home, "notes/a.txt", b"data", chunk_size=bad
                )
        entries = [
            {"idx": index, "hash": "0" * 64, "size": 10}
            for index in range(blobs.MAX_MANIFEST_CHUNKS + 1)
        ]
        too_many = {
            "format": blobs.FORMAT,
            "blob_id": "a" * 64,
            "path": "notes/a.txt",
            "size": 1,
            "chunk_size": blobs.DEFAULT_CHUNK_SIZE,
            "chunks": entries,
        }
        with self.assertRaises(ValidationError):
            blobs.validate_manifest(too_many)
        duplicate = dict(too_many)
        duplicate["chunks"] = [
            {"idx": 0, "hash": "0" * 64, "size": 10},
            {"idx": 0, "hash": "1" * 64, "size": 10},
        ]
        with self.assertRaises(ValidationError):
            blobs.validate_manifest(duplicate)

    def test_quota_exceeded_fails_typed_and_keeps_manifest(self):
        manifest = blobs.add_bytes(
            self.conn, self.home, "notes/quota.bin", b"q" * 4096, chunk_size=1024
        )
        quota_relay = relay.RelayServer(
            self.root / "quota-relay",
            token="relay-token",
            port=0,
            blob_quota_bytes=100,
            trusted_devices={
                self.device["device_id"]: self.device["public_key"]
            },
        ).start()
        try:
            with self.assertRaises(ProviderError) as caught:
                blobs.push(self.conn, self.home, quota_relay.url, "relay-token")
            self.assertIn("quota", str(caught.exception))
            stored = list((self.root / "quota-relay").rglob("*"))
            files = [
                p
                for p in stored
                if p.is_file() and ".relay_state" not in p.parts
            ]
            self.assertEqual(files, [])
        finally:
            quota_relay.stop()
        self.assertEqual(
            blobs.restore(self.conn, self.home, manifest["blob_id"]).read_bytes(),
            b"q" * 4096,
        )

    def test_gc_respects_retention_and_relay_retention(self):
        keep = blobs.add_bytes(
            self.conn, self.home, "notes/keep.txt", b"keep me", chunk_size=4096
        )
        gone = blobs.add_bytes(
            self.conn, self.home, "notes/gone.txt", b"delete me", chunk_size=4096
        )
        blobs.push(self.conn, self.home, self.relay.url, "relay-token")
        blobs.delete(self.conn, self.home, gone["blob_id"])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'blob.deleted'"
            ).fetchone()[0],
            1,
        )
        # Fresh tombstone: nothing collected with retention.
        fresh = blobs.gc(self.conn, self.home, retention_days=30)
        self.assertEqual(fresh["blobs_deleted"], 0)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM blobs WHERE deleted_at IS NOT NULL"
            ).fetchone()[0],
            1,
        )
        # Past retention: the tombstone and its unreferenced chunks go away.
        expired = blobs.gc(
            self.conn,
            self.home,
            retention_days=1,
            now="2099-01-01T00:00:00+00:00",
        )
        self.assertEqual(expired["blobs_deleted"], 1)
        self.assertGreaterEqual(expired["chunks_deleted"], 1)
        self.assertIsNone(
            self.conn.execute(
                "SELECT 1 FROM blobs WHERE id = ?", (gone["blob_id"],)
            ).fetchone()
        )
        self.assertEqual(
            blobs.restore(self.conn, self.home, keep["blob_id"]).read_bytes(),
            b"keep me",
        )
        metrics = {
            row["name"]
            for row in self.conn.execute("SELECT name FROM metrics")
        }
        self.assertIn("blobs.bytes", metrics)
        self.assertIn("blobs.chunks", metrics)
        self.assertIn("blobs.gc", metrics)
        # Relay retention removes chunks older than the window.
        old = 1_000_000
        for path in self._relay_chunks():
            os.utime(str(path), (old, old))
        self.relay.retention_days = 1
        removed = self.relay.cleanup()
        self.assertEqual(removed, len(keep["chunks"]) + len(gone["chunks"]))
        self.assertEqual(self._relay_chunks(), [])

    def test_cli_blobs_status_and_add(self):
        source = self.root / "source.txt"
        source.write_bytes(b"cli payload" * 200)
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(
                [
                    "--home",
                    str(self.home),
                    "--json",
                    "sync",
                    "blobs",
                    "add",
                    str(source),
                    "--as",
                    "notes/cli.txt",
                ]
            )
        self.assertEqual(code, 0)
        manifest = json.loads(out.getvalue())
        self.assertEqual(manifest["path"], "notes/cli.txt")
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(
                ["--home", str(self.home), "--json", "sync", "blobs", "status"]
            )
        self.assertEqual(code, 0)
        status = json.loads(out.getvalue())
        self.assertEqual(status["blobs"], 1)
        self.assertEqual(status["chunks"], len(manifest["chunks"]))


class MergeEngineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.a, self.b = [connect(self.root / n) for n in ("a.sqlite", "b.sqlite")]
        for conn, name in ((self.a, "device-a"), (self.b, "device-b")):
            init_db(conn)
            set_setting(conn, "device.id", name)

    def tearDown(self):
        self.a.close()
        self.b.close()
        self.tmp.cleanup()

    def _at(self, ts):
        return mock.patch.object(syncops, "utc_now", return_value=ts)

    def _sql(self, sql, args=()):
        with transaction(self.a):
            self.a.execute(sql, args)

    def _fact(self, fid, conn=None):
        return tuple((conn or self.a).execute("SELECT * FROM facts WHERE id = ?", (fid,)).fetchone())

    def _shared(self):
        with self._at("2026-01-01T00:00:00+00:00"):
            fact = memory.add_fact(self.a, "person", "maya", "role", "base", tags=["base"])
        with transaction(self.b):
            syncops.apply_ops(self.b, syncops.ops_since(self.a), "device-a")
        return fact["id"]

    def _apply_b(self, fid):
        with transaction(self.a):
            ops = [op for op in syncops.ops_since(self.b) if op["entity_id"] == fid]
            return syncops.apply_ops(self.a, ops, "device-b")

    def _rival(self, local_ts, remote_ts):
        fid = self._shared()
        with self._at(local_ts):
            memory.edit_fact(self.a, fid, value="local", tags=["a", "shared"])
        with self._at(remote_ts):
            memory.edit_fact(self.b, fid, value="remote", tags=["b", "shared"])
        self.assertEqual(self._apply_b(fid)["conflicts"], 1)
        return fid, syncops.list_conflicts(self.a)[-1]

    def _merge(self, local, remote, **kw):
        args = dict(local_row=local, remote_payload=remote,
                    local_ts="2026-01-01T00:00:00+00:00", remote_ts="2026-02-01T00:00:00+00:00",
                    local_device="device-a", remote_device="device-b")
        args.update(kw)
        return syncops.merge_payloads(args.pop("table", "facts"), **args)

    def _refused(self, conflict, version, exc=ValidationError):
        cid, eid, table = conflict["id"], conflict["entity_id"], conflict["entity_table"]

        def state():
            row = (self.a.execute("SELECT * FROM facts WHERE id = ?", (eid,)).fetchone()
                   if table == "facts" else None)
            closed = self.a.execute("SELECT resolved_at FROM sync_conflicts WHERE id = ?",
                                    (cid,)).fetchone()[0]
            ops = self.a.execute("SELECT COUNT(*) FROM sync_ops").fetchone()[0]
            return tuple(row) if row is not None else None, ops, closed

        before = state()
        with self.assertRaises(exc):
            syncops.resolve_conflict(self.a, cid, "merge", expected_local_version=version)
        self.assertEqual(state(), before)

    def _cli(self, home, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(home), "--db", str(self.root / "a.sqlite"),
                             "sync", "conflicts", "resolve", *args])
        return code, out.getvalue(), err.getvalue()

    def test_lww_picks_newer_field_and_keeps_older_other_field(self):
        local = {"id": "f1", "object": "old", "predicate": "role", "tags": '["base"]'}
        remote = {"id": "f1", "object": "new"}
        merged, fields = self._merge(local, remote)
        newer, newer_fields = self._merge(local, remote, local_ts="2026-03-01T00:00:00+00:00")
        self.assertEqual((merged, fields, newer["object"], newer_fields), (
            {"id": "f1", "object": "new", "predicate": "role", "tags": '["base"]'},
            {"object": "remote"}, "old", {"object": "local"}))

    def test_tie_breaks_on_device_id_then_value_hash(self):
        local = {"id": "f1", "predicate": "role", "tags": '["x"]'}
        _, fields = self._merge(local, {"id": "f1", "predicate": "other"},
                                local_ts="2026-01-01T00:00:00+00:00", remote_ts="2026-01-01T00:00:00+00:00")
        expected = max(["a", "b"], key=lambda v: hashlib.sha256(canonical(v).encode()).hexdigest())
        merged, tie_fields = self._merge({"id": "f1", "object": "a"}, {"id": "f1", "object": "b"},
            local_ts="2026-01-01T00:00:00+00:00", remote_ts="2026-01-01T00:00:00+00:00",
            local_device="device-a", remote_device="device-a")
        self.assertEqual(fields, {"predicate": "remote"})
        self.assertEqual((merged["object"], tie_fields["object"]), (expected, "remote" if expected == "b" else "local"))

    def test_tags_union_is_order_independent(self):
        local = {"id": "f1", "object": "x", "tags": '["shared", "a"]'}
        first, fields = self._merge(local, {"id": "f1", "tags": '["b", "shared"]'})
        second, _ = self._merge(local, {"id": "f1", "tags": '["shared", "b"]'})
        self.assertEqual((first["tags"], second["tags"], fields["tags"]),
                         (canonical(["a", "b", "shared"]), canonical(["a", "b", "shared"]), "union"))
        for bad in ('{"a": 1}', '["a", 2]', "not json"):
            with self.assertRaises(ValidationError):
                self._merge(local, {"id": "f1", "tags": bad})

    def test_merge_resolution_records_winner_and_keeps_loser(self):
        fid, conflict = self._rival("2026-03-01T00:00:00+00:00", "2026-02-01T00:00:00+00:00")
        loser = syncops.reflected_hash(self.a, "facts", fid)
        view = syncops.resolve_conflict(self.a, conflict["id"], "merge", expected_local_version=2)
        res, fields = view["resolution"], {"object": "local", "provenance": "local", "tags": "union"}
        self.assertEqual((res["mode"], res["fields"], res["tombstone"], res["losing_payload_hash"],
                          view["resolved_at"] is not None), ("merge", fields, False, loser, True))
        row = self.a.execute("SELECT object, tags FROM facts WHERE id = ?", (fid,)).fetchone()
        new = self.a.execute("SELECT * FROM sync_ops WHERE entity_table = 'facts' AND entity_id = ? AND device_id = 'device-a' AND version = 3", (fid,)).fetchone()
        detail = json.loads(self.a.execute("SELECT detail FROM audit WHERE action = 'sync.conflict.resolved' AND target = ?", (conflict["id"],)).fetchone()["detail"])
        self.assertEqual((json.loads(row["object"]), json.loads(row["tags"]), new["op"],
                          new["base_version"], new["version"], detail["mode"], detail["fields"],
                          detail["tombstone"], detail["losing_payload_hash"]),
                         ("local", ["a", "b", "shared"], "update", 2, 3, "merge", fields, False, loser))
        remote = json.loads(self.a.execute("SELECT payload_json FROM sync_ops WHERE id = ?", (conflict["op_id"],)).fetchone()[0])
        old = json.loads(self.a.execute("SELECT payload_json FROM sync_ops WHERE entity_table = 'facts' AND entity_id = ? AND version = 2 AND device_id = 'device-a'", (fid,)).fetchone()[0])
        self.assertEqual((remote["object"], old["object"]), ('"remote"', '"local"'))

    def test_tombstone_wins_and_merge_never_resurrects(self):
        for first_delete in (True, False):
            fid = self._shared()
            with self._at("2026-02-01T00:00:00+00:00"):
                (memory.delete_fact(self.a, fid) if first_delete else memory.edit_fact(self.a, fid, value="local edit"))
            with self._at("2026-03-01T00:00:00+00:00"):
                (memory.edit_fact(self.b, fid, value="remote") if first_delete else memory.delete_fact(self.b, fid))
            self.assertEqual(self._apply_b(fid)["conflicts"], 1)
            c = syncops.list_conflicts(self.a)[-1]
            view = syncops.resolve_conflict(self.a, c["id"], "merge", expected_local_version=c["local_version"])
            deleted = self.a.execute("SELECT deleted_at FROM facts WHERE id = ?", (fid,)).fetchone()[0]
            latest = self.a.execute("SELECT op, tombstone FROM sync_ops WHERE entity_table = 'facts' AND entity_id = ? AND device_id = 'device-a' ORDER BY version DESC LIMIT 1", (fid,)).fetchone()
            self.assertEqual((view["resolution"]["tombstone"], deleted is not None, latest["op"], latest["tombstone"]), (True, True, "delete", 1))

    def test_merge_is_idempotent_when_reapplied(self):
        local = {"id": "f1", "object": "old", "tags": '["a"]'}
        remote = {"id": "f1", "object": "new", "tags": '["b"]'}
        (first, fields), (second, fields2) = self._merge(local, remote), self._merge(local, remote)
        self.assertEqual((canonical(second), fields2), (canonical(first), fields))
        fid, conflict = self._rival("2026-02-01T00:00:00+00:00", "2026-03-01T00:00:00+00:00")
        syncops.resolve_conflict(self.a, conflict["id"], "merge", expected_local_version=2)
        state = self._fact(fid)
        ops = [op for op in syncops.ops_since(self.a, {"facts": 2}, tables=["facts"]) if op["entity_id"] == fid]
        with transaction(self.a):
            again = syncops.apply_ops(self.a, ops, "device-a")
        self.assertEqual(([op["version"] for op in ops], again["stale"], self._fact(fid), syncops.latest_version(self.a, "facts", fid)), ([3], 1, state, 3))
        with self.assertRaises(SyncConflictGone):
            syncops.resolve_conflict(self.a, conflict["id"], "merge", expected_local_version=3)
        self.assertEqual(self._fact(fid), state)

    def test_merge_op_converges_on_second_device(self):
        fid, conflict = self._rival("2026-02-01T00:00:00+00:00", "2026-03-01T00:00:00+00:00")
        view = syncops.resolve_conflict(self.a, conflict["id"], "merge", expected_local_version=2)
        ops = syncops.ops_since(self.a, {"facts": 2}, tables=["facts"])
        self.assertEqual((view["resolution"]["fields"], [op["version"] for op in ops]), ({"object": "remote", "provenance": "remote", "tags": "union"}, [3]))
        with transaction(self.b):
            counts = syncops.apply_ops(self.b, ops, "device-a")
        row_a = self._fact(fid)
        self.assertEqual((counts["applied"].get("facts"), counts["conflicts"], self._fact(fid, self.b), row_a), (1, 0, row_a, row_a))
        self.assertEqual(tuple(json.loads(v) for v in self.b.execute("SELECT object, tags FROM facts WHERE id = ?", (fid,)).fetchone()), ("remote", ["a", "b", "shared"]))
        with transaction(self.b):
            counts = syncops.apply_ops(self.b, ops, "device-a")
        self.assertEqual(counts["skipped"], 1)

    def test_merge_refuses_unsupported_reason_table_and_payload(self):
        fid, conflict = self._rival("2026-02-01T00:00:00+00:00", "2026-03-01T00:00:00+00:00")
        for local, remote, table in (
                ({"id": fid, "object": "x"}, {"id": fid, "not_a_column": 1}, "facts"),
                ({"id": "e1", "type": "person"}, {"id": "e1"}, "entities"),
                ({"id": "b1"}, {"id": "b1"}, "blobs")):
            with self.assertRaises(ValidationError):
                self._merge(local, remote, table=table)
        for reason in ("missing_row", "path_conflict"):
            self._sql("UPDATE sync_conflicts SET reason = ? WHERE id = ?", (reason, conflict["id"]))
            self._refused(conflict, 2)
        self._sql("UPDATE sync_conflicts SET reason = 'rival_live' WHERE id = ?", (conflict["id"],))
        self._refused(conflict, 99, SyncConflictStale)
        self._sql("UPDATE facts SET sensitivity = 'secret' WHERE id = ?", (fid,))
        self._refused(conflict, 2, SyncConflictLocked)
        self._sql("UPDATE facts SET sensitivity = 'normal' WHERE id = ?", (fid,))
        self._sql("UPDATE sync_conflicts SET payload_json = ? WHERE id = ?", (canonical({"id": fid, "bogus": 1}), conflict["id"]))
        self._refused(conflict, 2)
        blob = canonical({"id": "b1", "path": "x"})
        op = {"id": "op-blob", "entity_table": "blobs", "entity_id": "b1", "op": "update", "device_id": "device-b", "base_version": 1, "version": 2, "ts": "2026-02-01T00:00:00+00:00", "payload_hash": hashlib.sha256(blob.encode()).hexdigest(), "payload_json": blob}
        with transaction(self.a):
            syncops._record_conflict(self.a, op, 0)
        self._refused({"id": self.a.execute("SELECT id FROM sync_conflicts WHERE op_id = 'op-blob'").fetchone()[0], "entity_table": "blobs", "entity_id": "b1"}, 0)

    def test_missing_op_metadata_fails_closed_no_write(self):
        _, conflict = self._rival("2026-02-01T00:00:00+00:00", "2026-03-01T00:00:00+00:00")
        ts = self.a.execute("SELECT ts FROM sync_ops WHERE id = ?", (conflict["op_id"],)).fetchone()[0]
        self._sql("UPDATE sync_ops SET ts = 'not-a-time' WHERE id = ?", (conflict["op_id"],))
        self._refused(conflict, 2)
        self._sql("UPDATE sync_ops SET ts = ? WHERE id = ?", (ts, conflict["op_id"]))
        self._sql("DELETE FROM sync_ops WHERE id = ?", (conflict["op_id"],))
        self._refused(conflict, 2)
        fid2, conflict2 = self._rival("2026-02-01T00:00:00+00:00", "2026-03-01T00:00:00+00:00")
        local_v = conflict2["local_version"]
        self._sql("DELETE FROM sync_ops WHERE entity_table = 'facts' AND entity_id = ? AND version = ? AND device_id = 'device-a'", (fid2, local_v))
        self._refused(conflict2, local_v)

    def test_cli_resolves_conflict_with_merge(self):
        _, conflict = self._rival("2026-03-01T00:00:00+00:00", "2026-02-01T00:00:00+00:00")
        home = self.root / "home"
        home.mkdir(exist_ok=True)
        code, out, err = self._cli(home, conflict["id"], "--mode", "merge", "--expected-local-version", "2", "--json")
        self.assertEqual(code, 0, err)
        view = json.loads(out)
        self.assertEqual((view["resolution"]["mode"], view["resolution"]["fields"]["tags"]), ("merge", "union"))
        code, _, _ = self._cli(home, "missing-id", "--mode", "merge", "--expected-local-version", "1")
        self.assertNotEqual(code, 0)

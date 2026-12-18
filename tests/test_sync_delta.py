"""Integration tests for entity-level delta sync over the relay (#77)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import crypto, identity, memory, privacy, relay, sensitivity, sync, syncops, tools
from daythread.cli import main as cli_main
from daythread.db import connect, init_db, set_setting
from daythread.errors import ProviderError

PASSPHRASE = "correct horse battery staple"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


def database_hits(conn, needle):
    """Every table and column that still holds the needle."""
    hits = []
    tables = [
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    ]
    for table in tables:
        columns = [row[1] for row in conn.execute("PRAGMA table_info({})".format(table))]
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


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class DeltaSyncTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home_a = self.root / "a"
        self.home_b = self.root / "b"
        self.conn_a = connect(self.home_a / "db.sqlite")
        init_db(self.conn_a)
        self.conn_b = connect(self.home_b / "db.sqlite")
        init_db(self.conn_b)
        for conn in (self.conn_a, self.conn_b):
            set_setting(conn, "net.allow_private", "1")
            set_setting(conn, "net.allow_http", "1")
        self.dev_a = identity.init_identity(self.conn_a, self.home_a, name="a")
        self.dev_b = identity.init_identity(self.conn_b, self.home_b, name="b")
        self.server = relay.RelayServer(
            self.root / "relay",
            token="relay-token",
            port=0,
            trusted_devices={
                self.dev_a["device_id"]: self.dev_a["public_key"],
                self.dev_b["device_id"]: self.dev_b["public_key"],
            },
        ).start()

    def tearDown(self):
        self.server.stop()
        self.conn_a.close()
        self.conn_b.close()
        self.tmp.cleanup()

    def push(self, conn, home, **kwargs):
        return sync.push(
            conn,
            home,
            PASSPHRASE,
            self.server.url,
            "relay-token",
            remote_device="device-a",
            **kwargs,
        )

    def pull(self, conn, home, **kwargs):
        return sync.pull(
            conn,
            home,
            PASSPHRASE,
            self.server.url,
            "relay-token",
            remote_device="device-a",
            **kwargs,
        )

    def test_add_edit_delete_roundtrip_uses_delta_bundles(self):
        fact = memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        self.push(self.conn_a, self.home_a)
        first = self.pull(self.conn_b, self.home_b)
        self.assertEqual(first["facts"], 1)
        self.assertEqual(memory.get_fact(self.conn_b, fact["id"])["object"], "co-founder")

        memory.edit_fact(self.conn_a, fact["id"], value="cto")
        self.push(self.conn_a, self.home_a)
        second = self.pull(self.conn_b, self.home_b)
        self.assertEqual(second["ops"], 1)
        self.assertEqual(memory.get_fact(self.conn_b, fact["id"])["object"], "cto")

        memory.delete_fact(self.conn_a, fact["id"])
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        self.assertTrue(memory.get_fact(self.conn_b, fact["id"])["deleted_at"])

        # Nothing new to send: the push cursor advanced, the bundle is empty.
        result = self.push(self.conn_a, self.home_a)
        self.assertEqual(result["size"] > 0, True)
        no_ops = self.pull(self.conn_b, self.home_b)
        self.assertEqual(no_ops["ops"], 0)

    def test_full_push_is_the_v1_payload_and_still_imports(self):
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        self.push(self.conn_a, self.home_a, full=True)
        remote = sync.list_remote(self.server.url, "relay-token", self.conn_a)
        self.assertEqual(remote["bundles"][0]["device_id"], "device-a")
        counts = self.pull(self.conn_b, self.home_b)
        self.assertEqual(counts["facts"], 1)
        self.assertEqual(len(memory.list_facts(self.conn_b)), 1)

    def test_failed_push_does_not_advance_the_cursor(self):
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        with self.assertRaises(ProviderError):
            sync.push(
                self.conn_a,
                self.home_a,
                PASSPHRASE,
                self.server.url,
                "wrong-token",
                remote_device="device-a",
            )
        self.assertEqual(syncops.cursors(self.conn_a, "device-a"), {})
        # The retry still carries the fact: nothing was marked as uploaded.
        self.push(self.conn_a, self.home_a)
        counts = self.pull(self.conn_b, self.home_b)
        self.assertEqual(counts["facts"], 1)

    def test_repeated_pull_is_idempotent(self):
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        again = self.pull(self.conn_b, self.home_b)
        self.assertEqual(again["applied"], {})
        self.assertEqual(again["skipped"], again["ops"])
        self.assertEqual(len(memory.list_facts(self.conn_b)), 1)

    def test_pull_full_reapplies_the_bundle_after_forgetting_the_cursor(self):
        # The documented recovery path: a restored device re-reads the peer's
        # bundle from the top instead of trusting cursors it no longer shares.
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        # Cursors are keyed by the peer's device id, not by its relay slot name.
        peer = syncops.device_id(self.conn_a)
        self.assertEqual(syncops.cursors(self.conn_b, peer)["facts"], 1)
        skipped = self.pull(self.conn_b, self.home_b)
        self.assertEqual(skipped["applied"], {})
        # A full pull forgets the real peer, so the ops are re-read instead of
        # being skipped as already seen. They must not be applied again: the
        # versions this database reflected are kept, so the replay is stale and
        # the row stays at the bundle's newest payload (F1).
        again = self.pull(self.conn_b, self.home_b, full=True)
        self.assertEqual(again["applied"], {})
        self.assertEqual(again["stale"], again["ops"])
        self.assertEqual(again["conflicts"], 0)
        self.assertEqual(len(memory.list_facts(self.conn_b)), 1)

    def test_delta_bundle_stays_under_five_percent_of_a_full_bundle(self):
        facts = [
            memory.add_fact(self.conn_a, "person", "p{}".format(i % 50), "fact{}".format(i), "value {}".format(i))
            for i in range(2000)
        ]
        before = syncops.vector(self.conn_a)
        for fact in facts[:200]:
            memory.edit_fact(self.conn_a, fact["id"], value="edited {}".format(fact["object"]))
        delta = sync.build_delta_bundle(self.conn_a, PASSPHRASE, since=before)
        full = sync.build_bundle(self.conn_a, PASSPHRASE)
        self.assertEqual(delta["op_count"], 200)
        ratio = len(json.dumps(delta)) / float(len(json.dumps(full)))
        self.assertLess(ratio, 0.05, "delta was {:.1%} of the full bundle".format(ratio))

    def test_header_reveals_no_per_table_volume(self):
        # The relay sees the envelope, so the envelope must not describe which
        # tables changed or how much: device name, op count and a size only.
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        bundle = sync.build_delta_bundle(self.conn_a, PASSPHRASE, since={}, full=True)
        self.assertEqual(
            set(bundle),
            {
                "format", "kdf", "cipher", "created_at", "device_id",
                "checksum", "op_count", "salt", "nonce", "ciphertext",
            },
        )
        self.assertNotIn("facts", json.dumps(bundle.get("counts", {})))
        self.assertNotIn("facts", json.dumps(bundle.get("vector", {})))

    def test_v1_bundle_still_imports(self):
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        bundle = sync.build_bundle(self.conn_a, PASSPHRASE)
        self.assertEqual(bundle["format"], sync.FORMAT)
        counts = sync.import_bundle(self.conn_b, bundle, PASSPHRASE)
        self.assertEqual(counts["facts"], 1)
        self.assertEqual(len(memory.list_facts(self.conn_b)), 1)

    def test_cli_sync_status_reports_the_change_log(self):
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        code, out, _ = run_cli(["--home", str(self.home_a), "--db", str(self.home_a / "db.sqlite"), "sync", "status", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["tables"]["facts"]["ops"], 1)
        self.assertEqual(data["conflicts"], 0)
        self.assertEqual(data["applied_ops"], 0)

    def test_pull_fails_closed_when_the_add_was_missed(self):
        fact = memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        self.push(self.conn_a, self.home_a)  # bundle 1 carries the add
        memory.edit_fact(self.conn_a, fact["id"], value="cto")
        self.push(self.conn_a, self.home_a)  # bundle 2 replaces it: update only
        code, out, err = run_cli(
            [
                "--home", str(self.home_b),
                "--db", str(self.home_b / "db.sqlite"),
                "sync", "pull",
                "--relay", self.server.url,
                "--token", "relay-token",
                "--passphrase", PASSPHRASE,
                "--device", "device-a",
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn(fact["id"], err)
        self.assertIn("dt sync push --full", err)
        self.assertEqual(syncops.cursors(self.conn_b, "device-a"), {})

    def test_plain_cursor_pull_after_a_peer_write_on_an_erased_entity_records_a_typed_skip(self):
        # C2 (docs/SYNC-STATE-MACHINE.md): the erased marker is consulted before
        # version arithmetic, so a peer write on an erased entity is a typed
        # skip, not a conflict, and the audit row keeps no bytes.
        fact = memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        ctx = tools.ToolContext(conn=self.conn_a, home=self.home_a, run_id="r1")
        tools.apply_undo(ctx, {"kind": "facts.delete", "ids": [fact["id"]]})
        self.conn_a.commit()
        memory.edit_fact(self.conn_b, fact["id"], value="from B")
        self.push(self.conn_b, self.home_b)
        counts = self.pull(self.conn_a, self.home_a)
        self.assertEqual(counts["conflicts"], 0)
        self.assertEqual(counts["erased"], 1)
        row = self.conn_a.execute("SELECT * FROM sync_conflicts").fetchone()
        self.assertEqual(row["reason"], "erased")
        self.assertIsNone(row["payload_json"])
        self.assertIsNone(row["payload_hash"])
        self.assertIsNotNone(row["resolved_at"], "created dismissed (C2)")
        self.assertEqual(
            self.conn_a.execute(
                "SELECT COUNT(*) FROM facts WHERE id = ?", (fact["id"],)
            ).fetchone()[0],
            0,
        )

    def test_pull_full_after_erase_keeps_the_value_out_of_sync_conflicts(self):
        needle = "alice@example.com"
        memory.add_fact(self.conn_a, "person", "maya", "email", needle)
        self.push(self.conn_a, self.home_a)
        privacy.forget_subject(self.conn_a, "maya", hard=True)
        self.conn_a.commit()
        # `pull --full` re-applies the relay bundle from scratch, so the
        # pre-erase add arrives back at the database that erased it.
        counts = self.pull(self.conn_a, self.home_a, full=True)
        self.assertEqual(counts["conflicts"], 0)
        # The bundle also carries this entity's two ops, which are stale against
        # the reflected pairs; only the fact op is an erased skip.
        self.assertEqual(counts["erased"], 1)
        self.assertEqual(counts["stale"], 2)
        self.assertEqual(database_hits(self.conn_a, needle), [])
        self.assertEqual(
            self.conn_a.execute(
                "SELECT COUNT(*) FROM facts WHERE deleted_at IS NULL"
            ).fetchone()[0],
            0,
        )

    def test_second_pull_full_is_idempotent_after_erase(self):
        needle = "alice@example.com"
        memory.add_fact(self.conn_a, "person", "maya", "email", needle)
        self.push(self.conn_a, self.home_a)
        privacy.forget_subject(self.conn_a, "maya", hard=True)
        self.conn_a.commit()
        first = self.pull(self.conn_a, self.home_a, full=True)
        second = self.pull(self.conn_a, self.home_a, full=True)
        for counts in (first, second):
            self.assertEqual(counts["conflicts"], 0)
            # One fact op is an erased skip; the entity ops are stale against
            # the reflected pairs in both pulls.
            self.assertEqual(counts["erased"], 1)
            self.assertEqual(counts["stale"], 2)
        # The marker is idempotent by primary key: one row, not one per pull.
        self.assertEqual(
            self.conn_a.execute(
                "SELECT COUNT(*) FROM sync_conflicts WHERE reason = 'erased'"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(database_hits(self.conn_a, needle), [])

    def test_conflicts_cli_withholds_only_erased_and_locked_bytes(self):
        rival_value = "rival@example.com"
        erased_value = "erased@example.com"
        secret_value = "sk-live-cccccccccccccccc"
        live = memory.add_fact(self.conn_a, "person", "maya", "email", rival_value)
        gone = memory.add_fact(self.conn_a, "person", "maya2", "email", erased_value)
        locked = memory.add_fact(
            self.conn_a, "person", "maya3", "token", secret_value,
            sensitivity="secret",
        )
        self.conn_a.commit()
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        # Both devices write version 2 of the live fact: a real rival whose
        # bytes the resolution surface needs both sides of (`#82`). The second
        # fact is erased here, so the peer's write to it arrives as a typed
        # skip; the third is `secret`, so it lists locked.
        memory.edit_fact(self.conn_a, live["id"], value="from A")
        memory.edit_fact(self.conn_a, locked["id"], value="from A too")
        privacy.forget_subject(self.conn_a, "maya2", hard=True)
        self.conn_a.commit()
        memory.edit_fact(self.conn_b, live["id"], value=rival_value)
        with self.assertRaises(sensitivity.DecryptionError):
            memory.edit_fact(self.conn_b, locked["id"], value="sk-live-dddddddddddddddd")
        memory.edit_fact(self.conn_b, gone["id"], value=erased_value)
        self.push(self.conn_b, self.home_b)
        counts = self.pull(self.conn_a, self.home_a)
        self.assertEqual(counts["conflicts"], 1)
        self.assertEqual(counts["erased"], 1)
        # A peer without the shared root key (#79) fails closed on the secret
        # row; seed the gated row so the CLI withholding contract stays covered.
        local_version = syncops.latest_version(self.conn_a, "facts", locked["id"])
        conflict_id = "conflict-" + locked["id"][:12]
        self.conn_a.execute(
            "INSERT INTO sync_conflicts(id, entity_table, entity_id, op_id, device_id, "
            "base_version, local_version, remote_version, payload_json, payload_hash, "
            "reason, created_at) VALUES(?, 'facts', ?, ?, 'device-b', 0, ?, ?, ?, ?, "
            "'rival_live', ?)",
            (conflict_id, locked["id"], "op-" + conflict_id, local_version,
             local_version + 1, json.dumps({"id": locked["id"], "sensitivity": "secret"}),
             "hash-" + conflict_id, syncops.utc_now()),
        )
        self.conn_a.commit()
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 2)
        base = [
            "--home", str(self.home_a),
            "--db", str(self.home_a / "db.sqlite"),
            "sync", "conflicts",
        ]
        for extra in ([], ["--json"]):
            code, out, _ = run_cli(base + extra)
            self.assertEqual(code, 0)
            self.assertIn(
                rival_value, out, "a normal row shows both sides by default"
            )
            self.assertNotIn(erased_value, out, "an erased row never prints bytes")
            self.assertNotIn(secret_value, out, "a secret row lists as locked")
        code, out, _ = run_cli(base + ["--json"])
        rows = {row["entity_id"]: row for row in json.loads(out)}
        self.assertEqual(rows[locked["id"]]["local"], "locked")
        self.assertEqual(rows[locked["id"]]["remote"], "locked")
        code, out, _ = run_cli(base + ["--json", "--show-payload"])
        self.assertEqual(code, 0)
        self.assertIn(rival_value, out, "--show-payload keeps the live rival")
        self.assertNotIn(erased_value, out)
        self.assertNotIn(secret_value, out, "--show-payload obeys the lock")
        # The erased row is created dismissed, so it is resolved and only shows
        # under --all; even there the bytes are withheld, not printed.
        code, out, _ = run_cli(base + ["--all", "--json", "--show-payload"])
        self.assertEqual(code, 0)
        rows = json.loads(out)
        erased = [row for row in rows if row["reason"] == "erased"]
        self.assertEqual(len(erased), 1)
        self.assertEqual(erased[0]["payload"], "withheld (entity erased)")
        self.assertNotIn(erased_value, out)
        code, out, _ = run_cli(base + ["--all", "--show-payload"])
        self.assertEqual(code, 0)
        self.assertIn("withheld (entity erased)", out)
        self.assertNotIn(erased_value, out)

    def test_cli_sync_status_reports_the_push_cursor(self):
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        self.push(self.conn_a, self.home_a)
        code, out, _ = run_cli(
            [
                "--home", str(self.home_a),
                "--db", str(self.home_a / "db.sqlite"),
                "sync", "status", "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["tables"]["facts"]["push_cursor"], 1)

    def test_cli_pull_rejects_since(self):
        # `--since` is a push option; pull applies the bundle the relay holds.
        # Accepting it and ignoring it would silently do something else than
        # asked (F5).
        code, out, err = run_cli(
            [
                "--home",
                str(self.home_b),
                "--db",
                str(self.home_b / "db.sqlite"),
                "sync",
                "pull",
                "--relay",
                self.server.url,
                "--token",
                "relay-token",
                "--passphrase",
                PASSPHRASE,
                "--device",
                "device-a",
                "--since",
                '{"facts": 1}',
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("not supported on pull", err)
        self.assertEqual(out, "")

    def test_cli_push_and_pull_use_the_cursor(self):
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        code, out, err = run_cli(
            [
                "--home",
                str(self.home_a),
                "--db",
                str(self.home_a / "db.sqlite"),
                "sync",
                "push",
                "--relay",
                self.server.url,
                "--token",
                "relay-token",
                "--passphrase",
                PASSPHRASE,
                "--device",
                "device-a",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("pushed device-a", out)
        code, out, err = run_cli(
            [
                "--home",
                str(self.home_b),
                "--db",
                str(self.home_b / "db.sqlite"),
                "sync",
                "pull",
                "--relay",
                self.server.url,
                "--token",
                "relay-token",
                "--passphrase",
                PASSPHRASE,
                "--device",
                "device-a",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("pulled", out)


if __name__ == "__main__":
    unittest.main()

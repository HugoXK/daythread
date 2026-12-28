"""Resolving a recorded sync divergence end to end (#82).

A skipped peer write is a dead end unless the user can see both sides and pick
one. These tests drive the real CLI and the real HTTP route against two homes
that both wrote the same fact at the same version, and they pin the two things
that make the record trustworthy: the choice is written down once (audit +
``resolution`` in the row) and the losing bytes are still identifiable by hash.
"""

import io
import json
import re
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import crypto, identity, memory, privacy, relay, sensitivity, sync, syncops
from daythread.cli import main as cli_main
from daythread.db import connect, init_db, set_setting
from daythread.errors import SyncConflictTombstoned
from daythread.server import ApiServer

PASSPHRASE = "correct horse battery staple"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


def stored_row(conn, table, entity_id):
    row = conn.execute(
        "SELECT * FROM {} WHERE id = ?".format(table), (entity_id,)
    ).fetchone()
    return {key: row[key] for key in row.keys()} if row is not None else None


def seed_sensitive_conflict(conn, fact_id, payload):
    """Record a gated facts conflict; peers without the root key (#79) fail closed."""
    cid = "conflict-" + fact_id[:12]
    local_version = syncops.latest_version(conn, "facts", fact_id)
    conn.execute(
        "INSERT INTO sync_conflicts(id, entity_table, entity_id, op_id, device_id, "
        "base_version, local_version, remote_version, payload_json, payload_hash, "
        "reason, created_at) VALUES(?, 'facts', ?, ?, 'device-b', 0, ?, ?, ?, ?, "
        "'rival_live', ?)",
        (cid, fact_id, "op-" + cid, local_version, local_version + 1,
         json.dumps(payload), "hash-" + cid, syncops.utc_now()),
    )
    conn.commit()
    return cid


# facts keeps these columns as JSON text, and a conflict row reports the stored
# column verbatim (the view does no per-table decoding), so a reader that wants
# a Python value decodes them the same way ``memory.get_fact`` does.
JSON_FACT_COLUMNS = ("object", "tags", "metadata", "provenance")


def decoded_fact(columns):
    decoded = dict(columns)
    for name in JSON_FACT_COLUMNS:
        if isinstance(decoded.get(name), str):
            decoded[name] = json.loads(decoded[name])
    return decoded


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class SyncConflictResolveTest(unittest.TestCase):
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
        self.api = None

    def tearDown(self):
        if self.api is not None:
            self.api.stop()
        self.server.stop()
        self.conn_a.close()
        self.conn_b.close()
        self.tmp.cleanup()

    # -- fixture ---------------------------------------------------------
    def push(self, conn, home):
        return sync.push(
            conn,
            home,
            PASSPHRASE,
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )

    def pull(self, conn, home):
        return sync.pull(
            conn,
            home,
            PASSPHRASE,
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )

    def base_argv(self, home):
        return ["--home", str(home), "--db", str(home / "db.sqlite")]

    def open_conflict(self, conn):
        row = conn.execute(
            "SELECT * FROM sync_conflicts WHERE resolved_at IS NULL "
            "AND reason != 'erased'"
        ).fetchone()
        self.assertIsNotNone(row, "the fixture expected one open rival_live row")
        return row

    def rival_fact(self, sensitivity="normal", value_a="kept by A", value_b="kept by B"):
        """Both homes write the same fact at the same version, A pulls B.

        Returns the fact id; the divergence is a ``rival_live`` row on A.
        """
        fact = memory.add_fact(
            self.conn_a,
            "person",
            "maya",
            "role",
            "co-founder",
            sensitivity=sensitivity,
        )
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        memory.edit_fact(self.conn_a, fact["id"], value=value_a)
        memory.edit_fact(self.conn_b, fact["id"], value=value_b)
        self.push(self.conn_b, self.home_b)
        counts = self.pull(self.conn_a, self.home_a)
        self.assertEqual(counts["conflicts"], 1, counts)
        return fact["id"]

    def api_request(self, method, path, payload=None):
        if self.api is None:
            self.api = ApiServer(
                self.home_a, self.home_a / "db.sqlite", port=0
            ).start()
        headers = {"Authorization": "Bearer {}".format(self.api.token)}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.api.port, path),
            data=data,
            method=method,
            headers=headers,
        )
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}

    # -- AC1 -------------------------------------------------------------
    def test_both_sides_visible(self):
        fact_id = self.rival_fact()
        conflict = self.open_conflict(self.conn_a)
        code, out, err = run_cli(
            self.base_argv(self.home_a) + ["sync", "conflicts", "--json"]
        )
        self.assertEqual(code, 0, err)
        rows = json.loads(out)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["id"], conflict["id"])
        self.assertEqual(row["entity_table"], "facts")
        self.assertEqual(row["entity_id"], fact_id)
        self.assertEqual(row["local"]["id"], row["entity_id"])
        local = decoded_fact(row["local"])
        self.assertEqual(local["object"], "kept by A")
        self.assertEqual(
            decoded_fact(row["remote"]["changed"])["object"], "kept by B"
        )
        self.assertEqual(row["remote"]["device_id"], syncops.device_id(self.conn_b))
        self.assertEqual(row["remote"]["version"], row["remote_version"])
        self.assertEqual(row["sensitivity"], "normal")
        self.assertIsNone(row["resolution"])
        self.assertIn("created_at", row)

    # -- AC2 -------------------------------------------------------------
    def test_keep_local_propagates_and_converges(self):
        fact_id = self.rival_fact()
        conflict = self.open_conflict(self.conn_a)
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                conflict["id"],
                "--mode",
                "keep_local",
                "--expected-local-version",
                str(conflict["local_version"]),
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        resolution = json.loads(out)["resolution"]
        self.assertEqual(resolution["mode"], "keep_local")
        code, out, err = run_cli(
            self.base_argv(self.home_a) + ["sync", "status", "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["conflicts"], 0)
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        self.assertEqual(
            memory.get_fact(self.conn_b, fact_id)["object"],
            "kept by A",
            "keep_local must re-record the local row so the peer converges",
        )
        self.assertEqual(
            memory.get_fact(self.conn_b, fact_id)["object"],
            memory.get_fact(self.conn_a, fact_id)["object"],
        )

    # -- AC3 -------------------------------------------------------------
    def test_keep_remote_applies_peer_delta(self):
        fact_id = self.rival_fact()
        conflict = self.open_conflict(self.conn_a)
        local_version = conflict["local_version"]
        losing_hash = syncops.reflected_hash(self.conn_a, "facts", fact_id)
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                conflict["id"],
                "--mode",
                "keep_remote",
                "--expected-local-version",
                str(local_version),
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        view = json.loads(out)
        self.assertEqual(decoded_fact(view["local"])["object"], "kept by B")
        self.assertEqual(
            view["resolution"]["losing_payload_hash"], losing_hash
        )
        self.assertEqual(
            syncops.latest_version(self.conn_a, "facts", fact_id), local_version + 1
        )
        self.assertEqual(memory.get_fact(self.conn_a, fact_id)["object"], "kept by B")
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        self.assertEqual(
            stored_row(self.conn_a, "facts", fact_id),
            stored_row(self.conn_b, "facts", fact_id),
            "both homes must end on the same stored row",
        )

    # -- AC4 -------------------------------------------------------------
    def test_keep_remote_touches_only_payload_fields(self):
        fact = memory.add_fact(
            self.conn_a, "person", "maya", "role", "co-founder", confidence=0.8
        )
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        # A moves the value, B moves only the confidence. B's recorded op still
        # rewrites the whole row it knows (edit_fact re-records every column), so
        # the peer payload carries B's stale object alongside the new confidence.
        memory.edit_fact(self.conn_a, fact["id"], value="kept by A")
        memory.edit_fact(self.conn_b, fact["id"], confidence=0.42)
        before = stored_row(self.conn_a, "facts", fact["id"])
        self.push(self.conn_b, self.home_b)
        self.assertEqual(self.pull(self.conn_a, self.home_a)["conflicts"], 1)
        conflict = self.open_conflict(self.conn_a)
        peer_payload = json.loads(conflict["payload_json"])
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                conflict["id"],
                "--mode",
                "keep_remote",
                "--expected-local-version",
                str(conflict["local_version"]),
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        after = stored_row(self.conn_a, "facts", fact["id"])
        # keep_remote replays the peer op the way a live apply would: a column
        # the op carries takes the peer's stored value...
        for name, value in peer_payload.items():
            if name in ("id", "updated_at"):
                continue
            self.assertEqual(after[name], value, name)
        # ...and a column the op never carries keeps the local row's value.
        for name in ("subject_type", "subject_id", "predicate", "valid_from",
                     "created_by", "sensitivity"):
            self.assertNotIn(name, peer_payload)
            self.assertEqual(after[name], before[name], name)
        # Consequence worth pinning: the resolution is a choice of side, not a
        # field merge, so A's newer object yields to B's stale copy of it.
        peer_row = stored_row(self.conn_b, "facts", fact["id"])
        self.assertEqual(after["object"], peer_row["object"])
        self.assertEqual(after["confidence"], 0.42)
        self.assertEqual(memory.get_fact(self.conn_a, fact["id"])["subject_id"], "maya")

    # -- AC5 -------------------------------------------------------------
    def test_stale_resolution_refused_no_write(self):
        fact_id = self.rival_fact()
        conflict = self.open_conflict(self.conn_a)
        stale_version = conflict["local_version"]
        memory.edit_fact(self.conn_a, fact_id, value="moved after the fetch")
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                conflict["id"],
                "--mode",
                "keep_local",
                "--expected-local-version",
                str(stale_version),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("stale", err.lower())
        status, body = self.api_request(
            "POST",
            "/v1/sync/conflicts/{}/resolve".format(conflict["id"]),
            {
                "mode": "keep_local",
                "expected_local_version": stale_version,
            },
        )
        self.assertEqual(status, 409, body)
        self.assertEqual(body["code"], "sync_conflict_stale")
        still_open = self.conn_a.execute(
            "SELECT resolved_at FROM sync_conflicts WHERE id = ?", (conflict["id"],)
        ).fetchone()
        self.assertIsNone(still_open["resolved_at"], "a refusal must not resolve")
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 1)
        self.assertEqual(
            syncops.latest_version(self.conn_a, "facts", fact_id), stale_version + 1
        )

    # -- AC6 -------------------------------------------------------------
    def test_secret_payload_locked_until_unlock(self):
        secret_a = "sk-live-aaaaaaaaaaaaaaaa"
        secret_b = "sk-live-bbbbbbbbbbbbbbbb"
        fact = memory.add_fact(
            self.conn_a, "self", "self", "token", secret_a, sensitivity="secret"
        )
        fact_id = fact["id"]
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        row_a = stored_row(self.conn_a, "facts", fact_id)
        row_b = stored_row(self.conn_b, "facts", fact_id)
        self.assertTrue(row_b["object"].startswith("dt.enc.v1:"))
        self.assertEqual(row_b["object"], row_a["object"])
        self.assertEqual(row_b["enc_version"], row_a["enc_version"])
        with self.assertRaises(sensitivity.DecryptionError):
            memory.get_fact(self.conn_b, fact_id)
        with self.assertRaises(sensitivity.DecryptionError):
            memory.edit_fact(self.conn_b, fact_id, value=secret_b)
        self.assertNotIn(secret_a, json.dumps(row_b))
        self.assertNotIn(secret_b, json.dumps(row_b))
        self.assertEqual(syncops.status(self.conn_b)["conflicts"], 0)
        seed_sensitive_conflict(self.conn_a, fact_id, {
            "id": fact_id, "sensitivity": "secret",
        })
        conflict = self.open_conflict(self.conn_a)
        code, out, err = run_cli(
            self.base_argv(self.home_a) + ["sync", "conflicts", "--json"]
        )
        self.assertEqual(code, 0, err)
        row = json.loads(out)[0]
        self.assertEqual(row["sensitivity"], "secret")
        self.assertEqual(row["local"], "locked")
        self.assertEqual(row["remote"], "locked")
        self.assertNotIn(secret_a, out)
        self.assertNotIn(secret_b, out)
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + ["sync", "conflicts", "--json", "--show-payload"]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(secret_a, out)
        self.assertNotIn(secret_b, out)
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                conflict["id"],
                "--mode",
                "keep_local",
                "--expected-local-version",
                str(conflict["local_version"]),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("locked", err.lower())
        status, body = self.api_request(
            "POST",
            "/v1/sync/conflicts/{}/resolve".format(conflict["id"]),
            {
                "mode": "keep_local",
                "expected_local_version": conflict["local_version"],
            },
        )
        self.assertEqual(status, 403, body)
        self.assertEqual(body["code"], "sync_conflict_locked")
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                conflict["id"],
                "--mode",
                "keep_local",
                "--expected-local-version",
                str(conflict["local_version"]),
                "--include-sensitive",
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        rows = self.conn_a.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'sync.conflict.resolved'"
        ).fetchone()[0]
        self.assertEqual(rows, 1, "the unlock resolution writes exactly one audit row")
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 0)
        self.assertEqual(memory.get_fact(self.conn_a, fact_id)["object"], secret_a)

    # -- AC7 -------------------------------------------------------------
    def test_erased_row_never_resolvable(self):
        erased_value = "erased-by-owner-xyz"
        live = memory.add_fact(self.conn_a, "person", "maya2", "role", "co-founder")
        gone = memory.add_fact(self.conn_a, "person", "maya2", "badge", "old")
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        memory.edit_fact(self.conn_a, live["id"], value="from A")
        privacy.forget_subject(self.conn_a, "maya2", hard=True)
        memory.edit_fact(self.conn_b, live["id"], value="from B")
        memory.edit_fact(self.conn_b, gone["id"], value=erased_value)
        self.push(self.conn_b, self.home_b)
        counts = self.pull(self.conn_a, self.home_a)
        # Two surviving peer ops target an erased entity, so every one of them
        # is recorded as an erased skip; the row for the deleted fact is the one
        # this test drives.
        self.assertGreaterEqual(counts["erased"], 1, counts)
        erased = self.conn_a.execute(
            "SELECT * FROM sync_conflicts WHERE reason = 'erased' AND entity_id = ?",
            (live["id"],),
        ).fetchone()
        self.assertIsNotNone(erased)
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                erased["id"],
                "--mode",
                "keep_remote",
                "--expected-local-version",
                str(erased["local_version"]),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("gone", err.lower())
        status, body = self.api_request(
            "POST",
            "/v1/sync/conflicts/{}/resolve".format(erased["id"]),
            {
                "mode": "keep_remote",
                "expected_local_version": erased["local_version"],
                "include_sensitive": True,
            },
        )
        self.assertEqual(status, 409, body)
        self.assertEqual(body["code"], "sync_conflict_gone")
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + ["sync", "conflicts", "--all", "--json", "--show-payload"]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(erased_value, out)
        rows = {row["id"]: row for row in json.loads(out)}
        self.assertIn(erased["id"], rows)
        self.assertEqual(rows[erased["id"]]["reason"], "erased")
        code, out, err = run_cli(
            self.base_argv(self.home_a) + ["sync", "conflicts", "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(erased["id"], {row["id"] for row in json.loads(out)})
        self.assertEqual(
            self.conn_a.execute("SELECT resolved_at FROM sync_conflicts WHERE id = ?",
                                (erased["id"],)).fetchone()["resolved_at"] is None,
            False,
        )

    # -- AC8 -------------------------------------------------------------
    def test_resolution_audit_and_history(self):
        fact_id = self.rival_fact()
        conflict = self.open_conflict(self.conn_a)
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + [
                "sync",
                "conflicts",
                "resolve",
                conflict["id"],
                "--mode",
                "keep_local",
                "--expected-local-version",
                str(conflict["local_version"]),
                "--note",
                "picked A's value",
            ]
        )
        self.assertEqual(code, 0, err)
        code, out, err = run_cli(
            self.base_argv(self.home_a)
            + ["sync", "conflicts", "--all", "--json"]
        )
        self.assertEqual(code, 0, err)
        row = [item for item in json.loads(out) if item["id"] == conflict["id"]][0]
        resolution = row["resolution"]
        self.assertEqual(resolution["mode"], "keep_local")
        self.assertEqual(resolution["by"], "user")
        self.assertTrue(resolution["at"])
        self.assertEqual(resolution["note"], "picked A's value")
        self.assertEqual(
            resolution["losing_payload_hash"], conflict["payload_hash"]
        )
        self.assertIsNotNone(row["resolved_at"])
        code, out, err = run_cli(
            ["--json"]
            + self.base_argv(self.home_a)
            + ["audit", "--action", "sync.conflict.resolved"]
        )
        self.assertEqual(code, 0, err)
        entries = json.loads(out)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["action"], "sync.conflict.resolved")
        self.assertEqual(entries[0]["target"], conflict["id"])
        self.assertIn(conflict["id"], entries[0]["detail"])
        self.assertEqual(
            syncops.latest_version(self.conn_a, "facts", fact_id),
            conflict["local_version"] + 1,
        )

    # -- AC9 -------------------------------------------------------------
    def test_openapi_declares_the_resolution_routes(self):
        from daythread.server import _openapi

        paths = _openapi()["paths"]
        self.assertIn("/v1/sync/conflicts", paths)
        self.assertIn("/v1/sync/conflicts/{id}", paths)
        self.assertIn("/v1/sync/conflicts/{id}/resolve", paths)
        self.assertIn("post", paths["/v1/sync/conflicts/{id}/resolve"])
        self.assertIn("get", paths["/v1/sync/conflicts/{id}"])
        docs = (Path(__file__).resolve().parents[1] / "docs" / "CLI.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("sync conflicts resolve", docs)

    def test_list_route_reports_locked_sensitive_rows(self):
        fact = memory.add_fact(
            self.conn_a, "person", "maya3", "token", "sk-a-1111", sensitivity="secret"
        )
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        with self.assertRaises(sensitivity.DecryptionError):
            memory.edit_fact(self.conn_b, fact["id"], value="sk-b-2222")
        seed_sensitive_conflict(self.conn_a, fact["id"], {
            "id": fact["id"], "sensitivity": "secret",
        })
        status, body = self.api_request("GET", "/v1/sync/conflicts")
        self.assertEqual(status, 200, body)
        self.assertEqual(len(body), 1)
        self.assertEqual(body[0]["sensitivity"], "secret")
        self.assertEqual(body[0]["local"], "locked")
        self.assertEqual(body[0]["remote"], "locked")
        status, body = self.api_request(
            "GET", "/v1/sync/conflicts?include_sensitive=1"
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body[0]["local"]["id"], body[0]["entity_id"])
        status, one = self.api_request(
            "GET", "/v1/sync/conflicts/{}".format(body[0]["id"])
        )
        self.assertEqual(status, 200, one)
        self.assertEqual(one["remote"], "locked")

    def test_validation_rejects_a_missing_expected_version(self):
        fact_id = self.rival_fact()
        conflict = self.open_conflict(self.conn_a)
        status, body = self.api_request(
            "POST",
            "/v1/sync/conflicts/{}/resolve".format(conflict["id"]),
            {"mode": "keep_local"},
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(body["code"], "validation_error")
        status, body = self.api_request(
            "POST",
            "/v1/sync/conflicts/{}/resolve".format(conflict["id"]),
            {
                "mode": "keep_local",
                "expected_local_version": conflict["local_version"],
                "note": "x" * 501,
            },
        )
        self.assertEqual(status, 400, body)
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 1)
        self.assertIsNotNone(fact_id)

    # -- delete-vs-edit ---------------------------------------------------
    def deleted_rival(self):
        """A deletes the fact, B edited it first: one rival_live row on A.

        The local side is a *soft-deleted* ``facts`` row, which is the class
        that used to be offered by both actions and refused by both.
        """
        fact = memory.add_fact(
            self.conn_a, "person", "maya", "role", "co-founder",
        )
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        memory.edit_fact(self.conn_b, fact["id"], value="kept by B")
        self.push(self.conn_b, self.home_b)
        memory.delete_fact(self.conn_a, fact["id"])
        counts = self.pull(self.conn_a, self.home_a)
        self.assertEqual(counts["conflicts"], 1, counts)
        row = self.conn_a.execute(
            "SELECT deleted_at FROM facts WHERE id = ?", (fact["id"],)
        ).fetchone()
        self.assertIsNotNone(row["deleted_at"], "the local side is a soft delete")
        return fact["id"], self.open_conflict(self.conn_a)["id"]

    def test_keep_local_closes_a_deleted_row_and_the_peer_converges(self):
        fact_id, conflict_id = self.deleted_rival()
        audit = "SELECT COUNT(*) FROM audit WHERE action = 'sync.conflict.resolved'"
        before = self.conn_a.execute(audit).fetchone()[0]
        resolved = syncops.resolve_conflict(
            self.conn_a, conflict_id, "keep_local", expected_local_version=2,
        )
        self.assertEqual(resolved["resolution"]["mode"], "keep_local")
        self.assertIsNotNone(resolved["resolution"]["at"])
        closed = self.conn_a.execute(
            "SELECT resolved_at FROM sync_conflicts WHERE id = ?", (conflict_id,)
        ).fetchone()
        self.assertIsNotNone(closed["resolved_at"], "the row must close")
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 0)
        self.assertEqual(self.conn_a.execute(audit).fetchone()[0] - before, 1)
        fact = self.conn_a.execute(
            "SELECT deleted_at FROM facts WHERE id = ?", (fact_id,)
        ).fetchone()
        self.assertIsNotNone(fact["deleted_at"], "the tombstone is preserved")
        self.assertEqual(
            self.conn_a.execute(
                "SELECT COUNT(*) FROM facts WHERE id = ?", (fact_id,)
            ).fetchone()[0],
            1,
            "the deleted row is updated, never duplicated",
        )
        # The resolution travels as one op carrying the tombstone, so the peer
        # converges on the delete after its next pull.
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        peer = self.conn_b.execute(
            "SELECT deleted_at FROM facts WHERE id = ?", (fact_id,)
        ).fetchone()
        self.assertIsNotNone(peer["deleted_at"], "B converges on the delete")
        # B recorded the same class when A's delete arrived at the version B had
        # already spent; it closes there by the same rule, so both ends reach 0.
        if syncops.status(self.conn_b)["conflicts"]:
            peer_conflict = self.conn_b.execute(
                "SELECT id FROM sync_conflicts WHERE resolved_at IS NULL"
            ).fetchone()["id"]
            syncops.resolve_conflict(
                self.conn_b, peer_conflict, "keep_local",
                expected_local_version=syncops.latest_version(
                    self.conn_b, "facts", fact_id),
            )
        self.assertEqual(syncops.status(self.conn_b)["conflicts"], 0)

    def test_keep_remote_refuses_a_deleted_row_without_writing(self):
        fact_id, conflict_id = self.deleted_rival()
        ops = "SELECT COUNT(*) FROM sync_ops"
        before = self.conn_a.execute(ops).fetchone()[0]
        with self.assertRaises(SyncConflictTombstoned) as caught:
            syncops.resolve_conflict(
                self.conn_a, conflict_id, "keep_remote", expected_local_version=2,
            )
        self.assertEqual(caught.exception.code, "sync_conflict_tombstoned")
        self.assertNotIn("gone", str(caught.exception))
        self.assertIsNone(
            self.conn_a.execute(
                "SELECT resolved_at FROM sync_conflicts WHERE id = ?", (conflict_id,)
            ).fetchone()["resolved_at"],
            "a refusal writes nothing",
        )
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 1)
        self.assertEqual(self.conn_a.execute(ops).fetchone()[0], before)
        row = self.conn_a.execute(
            "SELECT deleted_at FROM facts WHERE id = ?", (fact_id,)
        ).fetchone()
        self.assertIsNotNone(row["deleted_at"])

    # -- resolution seen by a device that never held the row --------------
    def fresh_device(self):
        """A third device that has never seen the fact under test."""
        home = self.root / "c"
        home.mkdir()
        conn = connect(home / "db.sqlite")
        init_db(conn)
        for name, value in (("net.allow_private", "1"), ("net.allow_http", "1")):
            set_setting(conn, name, value)
        self.addCleanup(conn.close)
        return conn, home

    def assert_no_row(self, conn, fact_id):
        self.assertIsNone(
            conn.execute("SELECT 1 FROM facts WHERE id = ?", (fact_id,)).fetchone(),
            "the fresh device must not invent a row from the resolution",
        )

    def test_a_fresh_peer_applies_the_resolution_as_a_delete(self):
        fact_id, conflict_id = self.deleted_rival()
        syncops.resolve_conflict(
            self.conn_a, conflict_id, "keep_local", expected_local_version=2,
        )
        self.push(self.conn_a, self.home_a)
        conn_c, home_c = self.fresh_device()
        # One push carries the tombstone and the resolution. C has no history
        # for this entity, so a resolution recorded as an ``update`` is a row it
        # cannot recreate: it either refuses the pull ("a push was missed") or
        # records a rival_live it can never resolve (both modes answer ``gone``).
        # The resolution must travel as a delete op, like the delete itself.
        self.pull(conn_c, home_c)
        self.assertEqual(syncops.status(conn_c)["conflicts"], 0)
        self.assert_no_row(conn_c, fact_id)

    def test_a_fresh_peer_survives_tombstone_then_resolution_split_pushes(self):
        fact_id, conflict_id = self.deleted_rival()
        self.push(self.conn_a, self.home_a)
        conn_c, home_c = self.fresh_device()
        self.pull(conn_c, home_c)  # C sees the tombstone before the resolution
        syncops.resolve_conflict(
            self.conn_a, conflict_id, "keep_local", expected_local_version=2,
        )
        self.push(self.conn_a, self.home_a)
        counts = self.pull(conn_c, home_c)  # must not raise BackupError
        self.assertEqual(counts["conflicts"], 0, counts)
        self.assertEqual(syncops.status(conn_c)["conflicts"], 0)
        self.assert_no_row(conn_c, fact_id)


    # -- version arithmetic after a conflict -------------------------------
    def ahead_rival(self):
        """A stays at v1; B edits to v4 without pushing v2-v4 to A."""
        fact = memory.add_fact(
            self.conn_a, "person", "maya", "role", "co-founder"
        )
        self.push(self.conn_a, self.home_a)
        self.pull(self.conn_b, self.home_b)
        for value in ("b-v2", "b-v3", "b-v4"):
            memory.edit_fact(self.conn_b, fact["id"], value=value)
        op = dict(
            self.conn_b.execute(
                "SELECT * FROM sync_ops WHERE entity_id = ? AND version = 4",
                (fact["id"],),
            ).fetchone()
        )
        with self.conn_a:
            counts = syncops.apply_ops(
                self.conn_a, [op], str(op["device_id"])
            )
        self.assertEqual(counts["conflicts"], 1)
        conflict = self.open_conflict(self.conn_a)
        self.assertEqual(conflict["remote_version"], 4)
        return fact["id"], conflict

    def last_op(self, fact_id):
        return self.conn_a.execute(
            "SELECT * FROM sync_ops WHERE entity_id = ? ORDER BY version DESC "
            "LIMIT 1",
            (fact_id,),
        ).fetchone()

    def test_keep_local_converges_when_the_rivals_version_is_ahead(self):
        fact_id, conflict = self.ahead_rival()
        syncops.resolve_conflict(
            self.conn_a,
            conflict["id"],
            "keep_local",
            expected_local_version=conflict["local_version"],
        )
        op = self.last_op(fact_id)
        # The op bases on the rival 4 and mints above it; a base of 1 made the
        # peer read version 5 as a stale branch and record a second conflict.
        self.assertEqual((op["version"], op["base_version"]), (5, 4))
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 0)
        self.push(self.conn_a, self.home_a)
        counts = self.pull(self.conn_b, self.home_b)
        self.assertEqual(counts["conflicts"], 0)
        self.assertEqual(
            memory.get_fact(self.conn_b, fact_id)["object"], "co-founder"
        )
        self.assertEqual(
            syncops.latest_version(self.conn_a, "facts", fact_id),
            syncops.latest_version(self.conn_b, "facts", fact_id),
        )
        self.assertEqual(
            syncops.latest_version(self.conn_b, "facts", fact_id), 5
        )

    def test_a_plain_edit_after_a_conflict_is_applied_by_the_peer(self):
        # The same arithmetic applies without a resolution: a local write may
        # not reuse a version this database saw in the rival branch.
        fact_id, _ = self.ahead_rival()
        memory.edit_fact(self.conn_a, fact_id, value="a-after-conflict")
        op = self.last_op(fact_id)
        self.assertEqual((op["version"], op["base_version"]), (5, 4))
        self.push(self.conn_a, self.home_a)
        counts = self.pull(self.conn_b, self.home_b)
        self.assertEqual(counts["conflicts"], 0)
        self.assertEqual(
            memory.get_fact(self.conn_b, fact_id)["object"], "a-after-conflict"
        )

    def test_a_peer_ahead_of_the_rival_version_is_not_overwritten(self):
        fact_id, conflict = self.ahead_rival()
        memory.edit_fact(self.conn_b, fact_id, value="b-v5")
        syncops.resolve_conflict(
            self.conn_a,
            conflict["id"],
            "keep_local",
            expected_local_version=conflict["local_version"],
        )
        self.push(self.conn_a, self.home_a)
        counts = self.pull(self.conn_b, self.home_b)
        # B is at 5 and A's decision is also version 5: a real collision, not
        # convergence, so B records a conflict and keeps its bytes.
        self.assertEqual(counts["conflicts"], 1)
        self.assertEqual(memory.get_fact(self.conn_b, fact_id)["object"], "b-v5")

@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class SyncConflictUiTest(unittest.TestCase):
    """`/ui/conflicts` carries the sync plane's rows and can resolve them (#82)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home_a = self.root / "a"
        self.home_b = self.root / "b"
        self.api = None
        self.conn_a = connect(self.home_a / "db.sqlite")
        init_db(self.conn_a)
        conn_b = connect(self.home_b / "db.sqlite")
        init_db(conn_b)
        for conn in (self.conn_a, conn_b):
            set_setting(conn, "net.allow_private", "1")
            set_setting(conn, "net.allow_http", "1")
        self.dev_a = identity.init_identity(self.conn_a, self.home_a, name="a")
        self.dev_b = identity.init_identity(conn_b, self.home_b, name="b")
        self.relay = relay.RelayServer(
            self.root / "relay",
            token="relay-token",
            port=0,
            trusted_devices={
                self.dev_a["device_id"]: self.dev_a["public_key"],
                self.dev_b["device_id"]: self.dev_b["public_key"],
            },
        ).start()
        fact = memory.add_fact(
            self.conn_a, "person", "maya", "role", "co-founder"
        )
        sync.push(
            self.conn_a, self.home_a, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        sync.pull(
            conn_b, self.home_b, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        memory.edit_fact(self.conn_a, fact["id"], value="kept by A")
        memory.edit_fact(conn_b, fact["id"], value="kept by B")
        sync.push(
            conn_b, self.home_b, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        sync.pull(
            self.conn_a, self.home_a, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        conn_b.close()
        self.fact_id = fact["id"]
        self.conflict = self.conn_a.execute(
            "SELECT * FROM sync_conflicts WHERE resolved_at IS NULL"
        ).fetchone()

    def tearDown(self):
        if self.api is not None:
            self.api.stop()
        self.relay.stop()
        self.conn_a.close()
        self.tmp.cleanup()

    def page(self, path="/ui/conflicts"):
        if self.api is None:
            self.api = ApiServer(
                self.home_a, self.home_a / "db.sqlite", port=0
            ).start()
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.api.port, path)
        )
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=5) as response:
                return response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    def post_form(self, path, fields):
        if self.api is None:
            self.page()
        data = urllib.parse.urlencode(fields).encode("utf-8")
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.api.port, path),
            data=data,
            method="POST",
        )
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=5) as response:
                return response.status, {
                    key.lower(): value for key, value in response.headers.items()
                }, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, {
                key.lower(): value for key, value in exc.headers.items()
            }, exc.read().decode("utf-8")

    def csrf(self):
        status, body = self.page()
        self.assertEqual(status, 200)
        match = re.search(r'name="csrf" value="([^"]+)"', body)
        self.assertIsNotNone(match)
        return match.group(1), body

    def test_the_page_shows_both_sides_and_resolves_via_the_button(self):
        token, body = self.csrf()
        self.assertIn("Sync conflicts", body)
        self.assertIn("kept by A", body)
        self.assertIn("kept by B", body)
        self.assertIn("Keep local", body)
        self.assertIn("Keep remote", body)
        status, headers, _ = self.post_form(
            "/ui/sync-conflicts/{}".format(self.conflict["id"]),
            {
                "csrf": token,
                "mode": "keep_local",
                "expected_local_version": str(self.conflict["local_version"]),
            },
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("location"), "/ui/conflicts")
        status, body = self.page()
        self.assertEqual(status, 200)
        self.assertIn("No sync conflicts.", body)
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 0)
        self.assertEqual(
            memory.get_fact(self.conn_a, self.fact_id)["object"], "kept by A"
        )
        rows = self.conn_a.execute(
            "SELECT COUNT(*) FROM audit WHERE action = 'sync.conflict.resolved'"
        ).fetchone()[0]
        self.assertEqual(rows, 1)

    def deleted_row_conflict(self):
        """A second fact with a delete-vs-edit conflict recorded by the pull.

        The local side is a soft-deleted ``facts`` row; the conflict row is
        written while the row is already deleted, so its ``local_version`` is
        the live version and the rendered Keep local button is actionable.
        """
        conn_b = connect(self.home_b / "db.sqlite")
        self.addCleanup(conn_b.close)
        fact = memory.add_fact(
            self.conn_a, "person", "maya-deleted", "role", "co-founder"
        )
        sync.push(
            self.conn_a, self.home_a, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        sync.pull(
            conn_b, self.home_b, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        memory.edit_fact(conn_b, fact["id"], value="kept by the peer")
        sync.push(
            conn_b, self.home_b, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        memory.delete_fact(self.conn_a, fact["id"])
        sync.pull(
            self.conn_a, self.home_a, PASSPHRASE, self.relay.url, "relay-token",
            remote_device="device-a",
        )
        conflict = self.conn_a.execute(
            "SELECT * FROM sync_conflicts WHERE resolved_at IS NULL "
            "AND entity_id = ?",
            (fact["id"],),
        ).fetchone()
        self.assertIsNotNone(conflict)
        return fact["id"], conflict

    def test_a_deleted_local_row_offers_only_keep_local(self):
        # A soft-deleted row is present, so the dict branch used to render both
        # forms; keep_remote is refused with sync_conflict_tombstoned.
        fact_id, conflict = self.deleted_row_conflict()
        token, body = self.csrf()
        marker = 'data-sync-conflict="{}"'.format(conflict["id"])
        card = body[body.index(marker):]
        card = card[: card.index("</li>")]
        self.assertIn("The local row is deleted.", card)
        self.assertIn("Keep local", card)
        self.assertNotIn('name="mode" value="keep_remote"', card)
        version = re.search(
            r'name="expected_local_version" value="([0-9]+)"', card
        ).group(1)
        status, headers, _ = self.post_form(
            "/ui/sync-conflicts/{}".format(conflict["id"]),
            {
                "csrf": token,
                "mode": "keep_local",
                "expected_local_version": version,
            },
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("location"), "/ui/conflicts")
        row = self.conn_a.execute(
            "SELECT deleted_at FROM facts WHERE id = ?", (fact_id,)
        ).fetchone()
        self.assertIsNotNone(row["deleted_at"], "the deletion must be kept")
        resolved = self.conn_a.execute(
            "SELECT resolved_at FROM sync_conflicts WHERE id = ?",
            (conflict["id"],),
        ).fetchone()
        self.assertIsNotNone(resolved["resolved_at"])

    def test_the_page_rejects_a_bad_csrf_and_a_stale_version(self):
        token, _ = self.csrf()
        status, _, _ = self.post_form(
            "/ui/sync-conflicts/{}".format(self.conflict["id"]),
            {
                "csrf": "bogus",
                "mode": "keep_local",
                "expected_local_version": str(self.conflict["local_version"]),
            },
        )
        self.assertEqual(status, 403)
        status, _, _ = self.post_form(
            "/ui/sync-conflicts/{}".format(self.conflict["id"]),
            {
                "csrf": token,
                "mode": "keep_local",
                "expected_local_version": str(self.conflict["local_version"] + 1),
            },
        )
        self.assertEqual(status, 409)
        self.assertEqual(syncops.status(self.conn_a)["conflicts"], 1)

    def test_a_missing_local_row_is_not_reported_as_sensitive(self):
        # ``_local_row`` returns None when the row is absent, so the view stores
        # the ``missing`` sentinel. That is not a sensitivity lock and the
        # resolver refuses the row with sync_conflict_gone, so the card must
        # say so and offer neither the opt-in link nor an action button.
        self.conn_a.execute("DELETE FROM facts WHERE id = ?", (self.fact_id,))
        self.conn_a.commit()
        view = syncops.get_conflict(self.conn_a, self.conflict["id"])
        self.assertEqual(view["local"], "missing")
        status, body = self.page()
        self.assertEqual(status, 200)
        marker = 'data-sync-conflict="{}"'.format(self.conflict["id"])
        card = body[body.index(marker):]
        card = card[: card.index("</li>")]
        self.assertIn("No local row exists for this conflict", card)
        self.assertNotIn("Sensitive", card)
        self.assertNotIn("include_sensitive", card)
        self.assertNotIn("Keep local</button>", card)
        self.assertNotIn("Keep remote</button>", card)

    def test_a_locked_sensitive_row_offers_no_button_until_the_opt_in(self):
        memory.edit_fact(
            self.conn_a, self.fact_id, value="kept by A", sensitivity="secret"
        )
        self.conflict = self.conn_a.execute(
            "SELECT * FROM sync_conflicts WHERE resolved_at IS NULL"
        ).fetchone()
        status, body = self.page()
        self.assertEqual(status, 200)
        self.assertIn("Sensitive (secret)", body)
        self.assertNotIn("Keep local</button>", body)
        status, body = self.page("/ui/conflicts?include_sensitive=1")
        self.assertEqual(status, 200)
        self.assertIn("Keep local</button>", body)


if __name__ == "__main__":
    unittest.main()

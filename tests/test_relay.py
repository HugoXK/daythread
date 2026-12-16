import hashlib
import io
import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import crypto, identity, memory, relay, sync
from daythread.cli import main as cli_main
from daythread.db import connect, init_db, set_setting
from daythread.errors import ProviderError, ValidationError


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class RelayTest(unittest.TestCase):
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
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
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

    def test_push_pull_roundtrip(self):
        pushed = sync.push(
            self.conn_a,
            self.home_a,
            "correct horse",
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )
        self.assertEqual(pushed["device_id"], "device-a")
        remote = sync.list_remote(self.server.url, "relay-token", self.conn_a)
        self.assertEqual(remote["bundles"][0]["device_id"], "device-a")

        counts = sync.pull(
            self.conn_b,
            self.home_b,
            "correct horse",
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )
        self.assertEqual(counts["facts"], 1)
        self.assertEqual(len(memory.list_facts(self.conn_b)), 1)

        raw = (self.root / "relay" / "device-a.json").read_text(encoding="utf-8")
        self.assertNotIn("co-founder", raw)

    def test_conflict_pull_and_retry(self):
        memory.add_fact(self.conn_b, "person", "hugo", "role", "engineer")
        sync.push(
            self.conn_a,
            self.home_a,
            "pw",
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )
        with self.assertRaises(ProviderError):
            sync.push(
                self.conn_b,
                self.home_b,
                "pw",
                self.server.url,
                "relay-token",
                remote_device="device-a",
                if_match="wrong",
            )
        sync.push(
            self.conn_b,
            self.home_b,
            "pw",
            self.server.url,
            "relay-token",
            remote_device="device-a",
            on_conflict="pull",
        )
        sync.pull(
            self.conn_a,
            self.home_a,
            "pw",
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )
        subjects = {fact["subject_id"] for fact in memory.list_facts(self.conn_a)}
        self.assertEqual(subjects, {"maya", "hugo"})

    def test_unauthorized(self):
        with self.assertRaises(ProviderError):
            sync.push(
                self.conn_a,
                self.home_a,
                "pw",
                self.server.url,
                "wrong-token",
                remote_device="device-a",
            )

    def _request(self, method, path, token):
        request = urllib.request.Request(
            self.server.url + path,
            method=method,
            headers={"Authorization": "Bearer {}".format(token)},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, {}

    def _request_full(self, method, path, token, data=None, headers=None):
        request_headers = {"Authorization": "Bearer {}".format(token)}
        request_headers.update(headers or {})
        request = urllib.request.Request(
            self.server.url + path,
            data=data,
            method=method,
            headers=request_headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read()), dict(response.headers)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}, dict(exc.headers)

    def test_etag_metadata_and_conflict(self):
        bundle = sync.build_bundle(self.conn_a, "pw")
        data = json.dumps(bundle).encode("utf-8")
        status, body, headers = self._request_full(
            "PUT",
            "/v1/bundles/device-a",
            "relay-token",
            data=data,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        etag = headers.get("ETag")
        self.assertTrue(etag)

        status, meta, _ = self._request_full(
            "GET", "/v1/bundles/device-a/meta", "relay-token"
        )
        self.assertEqual(status, 200)
        self.assertEqual(meta["sha256"], body["sha256"])

        status, _, _ = self._request_full(
            "PUT",
            "/v1/bundles/device-a",
            "relay-token",
            data=data,
            headers={"Content-Type": "application/json", "If-Match": '"wrong"'},
        )
        self.assertEqual(status, 409)

        status, _, _ = self._request_full(
            "PUT",
            "/v1/bundles/device-a",
            "relay-token",
            data=data,
            headers={"Content-Type": "application/json", "If-Match": etag},
        )
        self.assertEqual(status, 200)

    def test_expired_device_token(self):
        self.server.device_tokens["device-a"] = {
            "token": "device-token",
            "expires_at": "2000-01-01T00:00:00+00:00",
        }
        self.assertEqual(
            self._request("GET", "/v1/bundles/device-a", "device-token")[0], 401
        )

    def test_delete(self):
        sync.push(
            self.conn_a,
            self.home_a,
            "pw",
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )
        status, body = self._request("DELETE", "/v1/bundles/device-a", "relay-token")
        self.assertEqual(status, 200)
        self.assertTrue(body["deleted"])
        with self.assertRaises(ProviderError):
            sync.pull(
                self.conn_b,
                self.home_b,
                "pw",
                self.server.url,
                "relay-token",
                remote_device="device-a",
            )

    def test_retention_cleanup(self):
        sync.push(
            self.conn_a,
            self.home_a,
            "pw",
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )
        path = self.root / "relay" / "device-a.json"
        old = time.time() - 10 * 86400
        os.utime(path, (old, old))
        self.server.retention_days = 7
        self.assertEqual(self.server.cleanup(), 1)
        self.assertFalse(path.exists())

    def test_device_tokens(self):
        self.server.device_tokens["device-a"] = "device-token"
        sync.push(
            self.conn_a,
            self.home_a,
            "pw",
            self.server.url,
            "relay-token",
            remote_device="device-a",
        )
        self.assertEqual(
            self._request("GET", "/v1/bundles/device-a", "device-token")[0], 200
        )
        self.assertEqual(
            self._request("GET", "/v1/bundles/device-a", "wrong")[0], 401
        )
        self.assertEqual(self._request("GET", "/v1/bundles", "device-token")[0], 401)
        self.assertEqual(self._request("GET", "/v1/bundles", "relay-token")[0], 200)

    def test_missing_bundle(self):
        with self.assertRaises(ProviderError):
            sync.pull(
                self.conn_b,
                self.home_b,
                "pw",
                self.server.url,
                "relay-token",
                remote_device="missing",
            )


@unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
class RelayV2Test(unittest.TestCase):
    """Relay v2 (#81): quotas, replay protection, signed bundles, GC, metrics."""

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
        self.id_a = self.dev_a["device_id"]
        self.id_b = self.dev_b["device_id"]
        self.seed_a = identity.local_signing_key(self.conn_a, self.home_a)[1]
        self.seed_b = identity.local_signing_key(self.conn_b, self.home_b)[1]
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            try:
                server.stop()
            except Exception:  # noqa: BLE001 - already stopped/not started
                pass
        self.conn_a.close()
        self.conn_b.close()
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def _server(self, directory=None, **kwargs):
        if directory is None:
            directory = self.root / "relay-{}".format(len(self.servers))
        kwargs.setdefault("token", "relay-token")
        kwargs.setdefault("port", 0)
        kwargs.setdefault(
            "trusted_devices",
            {self.id_a: self.dev_a["public_key"], self.id_b: self.dev_b["public_key"]},
        )
        server = relay.RelayServer(directory, **kwargs).start()
        self.servers.append(server)
        return server

    def _send(self, server, method, path, token=None, data=None, headers=None):
        request_headers = dict(headers or {})
        if token:
            request_headers["Authorization"] = "Bearer {}".format(token)
        if data is not None:
            request_headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(
            server.url + path, data=data, method=method, headers=request_headers
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else {}, dict(response.headers), raw
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, json.loads(raw) if raw else {}, dict(exc.headers), raw

    def _bundle(self, conn=None, created_at=None, device_id=None):
        bundle = sync.build_delta_bundle(conn or self.conn_a, "pw", full=True)
        if created_at is not None:
            bundle["created_at"] = created_at
        if device_id is not None:
            bundle["device_id"] = device_id
        return bundle

    def _signed_put(self, server, slot, bundle, seed=None, signer=None, **kwargs):
        raw = json.dumps(bundle, ensure_ascii=False).encode("utf-8")
        signer = signer or self.id_a
        headers = relay.sign_relay_request(
            seed or self.seed_a, signer, "PUT", "/v1/bundles/{}".format(slot), raw, **kwargs
        )
        status, body, response_headers, _ = self._send(
            server, "PUT", "/v1/bundles/{}".format(slot), "relay-token", raw, headers
        )
        return status, body, response_headers, headers, raw

    def _signed_chunk_put(self, server, data, token, seed=None, signer=None):
        digest = hashlib.sha256(data).hexdigest()
        path = "/v1/blobs/chunks/{}".format(digest)
        signer = signer or self.id_a
        headers = relay.sign_relay_request(
            seed or self.seed_a, signer, "PUT", path, data
        )
        headers.setdefault("Content-Type", "application/octet-stream")
        status, body, response_headers, _ = self._send(
            server, "PUT", path, token, data, headers
        )
        return status, body, response_headers, digest

    # -- quota -----------------------------------------------------------
    def test_quota_429_with_retry_after(self):
        server = self._server(device_quotas={self.id_a: {"bytes": 10}})
        bundle = self._bundle()
        status, body, headers, _, _ = self._signed_put(server, self.id_a, bundle)
        self.assertEqual(status, 429)
        self.assertEqual(body["error"], "quota_exceeded")
        self.assertTrue(headers.get("Retry-After"))
        self.assertFalse((server.directory / "{}.json".format(self.id_a)).exists())
        self.assertEqual(
            relay.relay_status(server.directory)["metrics"]["quota_rejections"], 1
        )

        rate_server = self._server(
            device_quotas={self.id_a: {"rate": 1}}, rate_window_seconds=60
        )
        first = self._signed_put(rate_server, self.id_a, self._bundle())
        self.assertEqual(first[0], 200)
        second = self._signed_put(rate_server, self.id_a, self._bundle())
        self.assertEqual(second[0], 429)
        self.assertEqual(second[1]["error"], "quota_exceeded")
        self.assertGreaterEqual(int(second[2]["Retry-After"]), 1)

    # -- replay / freshness ----------------------------------------------
    def test_nonce_replay_rejected(self):
        server = self._server()
        bundle = self._bundle()
        status, body, _, headers, raw = self._signed_put(server, self.id_a, bundle)
        self.assertEqual(status, 200)
        replay = self._send(
            server, "PUT", "/v1/bundles/{}".format(self.id_a), "relay-token", raw, headers
        )
        self.assertEqual(replay[0], 409)
        self.assertEqual(replay[1]["error"], "replay_detected")
        # The nonce survives a restart: replay protection is on disk.
        server.stop()
        restarted = relay.RelayServer(
            server.directory,
            token="relay-token",
            port=0,
            trusted_devices={
                self.id_a: self.dev_a["public_key"],
                self.id_b: self.dev_b["public_key"],
            },
        ).start()
        self.servers.append(restarted)
        again = self._send(
            restarted,
            "PUT",
            "/v1/bundles/{}".format(self.id_a),
            "relay-token",
            raw,
            headers,
        )
        self.assertEqual(again[0], 409)
        self.assertEqual(again[1]["error"], "replay_detected")

    def test_future_timestamp_nonce_not_replayable_while_fresh(self):
        server = self._server(nonce_window_seconds=2)
        future = int(time.time()) + 2
        status, _, _, headers, raw = self._signed_put(
            server, self.id_a, self._bundle(), timestamp=future
        )
        self.assertEqual(status, 200)
        # Wait past now+window, but stay inside timestamp+window: the nonce
        # expiry must be anchored to the signed timestamp, not the receive time.
        time.sleep(2.15)
        replay = self._send(
            server, "PUT", "/v1/bundles/{}".format(self.id_a), "relay-token", raw, headers
        )
        self.assertEqual(replay[0], 409)
        self.assertEqual(replay[1]["error"], "replay_detected")

    def test_stale_bundle_rejected(self):
        server = self._server()
        status, _, _, _, _ = self._signed_put(
            server,
            self.id_a,
            self._bundle(created_at="2026-12-16T00:00:00+00:00"),
        )
        self.assertEqual(status, 200)
        older = self._bundle(created_at="2020-01-01T00:00:00+00:00")
        status, body, _, _, _ = self._signed_put(server, self.id_a, older)
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "stale_bundle")

    def test_created_at_requires_timezone_and_compare_never_crashes(self):
        server = self._server()
        slot_path = server.directory / "{}.json".format(self.id_a)
        # A v2 bundle with a naive created_at is refused before it is stored.
        status, body, _, _, _ = self._signed_put(
            server, self.id_a, self._bundle(created_at="2026-12-16T00:00:00")
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "validation_error")
        self.assertFalse(slot_path.exists())
        # The connection still works and an aware timestamp is accepted.
        status, body, _, _, _ = self._signed_put(
            server, self.id_a, self._bundle(created_at="2026-12-16T00:00:00+00:00")
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_a)

        # A legacy stored bundle with a naive timestamp is not comparable to an
        # aware incoming one: answer 400 instead of raising TypeError and
        # closing the connection.
        legacy = self._bundle(created_at="2026-12-17T00:00:00")
        slot_path.write_text(json.dumps(legacy, ensure_ascii=False), encoding="utf-8")
        status, body, _, _, _ = self._signed_put(
            server, self.id_a, self._bundle(created_at="2026-12-18T00:00:00+00:00")
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "validation_error")
        status, _, _, _ = self._send(server, "GET", "/v1/health")
        self.assertEqual(status, 200)

    def test_v1_bundle_without_created_at_cannot_replace_newer_bundle(self):
        server = self._server(device_tokens={self.id_a: "device-token"})
        newer = self._bundle(created_at="2026-12-16T00:00:00+00:00")
        status, _, _, _, _ = self._signed_put(server, self.id_a, newer)
        self.assertEqual(status, 200)
        slot_path = server.directory / "{}.json".format(self.id_a)
        before = slot_path.read_bytes()

        legacy = sync.build_bundle(self.conn_a, "pw")
        self.assertEqual(legacy["format"], "daythread.sync.v1")
        legacy.pop("created_at", None)
        raw = json.dumps(legacy, ensure_ascii=False).encode("utf-8")
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/bundles/{}".format(self.id_a),
            "device-token",
            raw,
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "validation_error")
        self.assertEqual(slot_path.read_bytes(), before)

    def test_v1_bundle_non_string_created_at_rejected(self):
        server = self._server(device_tokens={self.id_a: "device-token"})
        status, _, _, _, _ = self._signed_put(
            server,
            self.id_a,
            self._bundle(created_at="2026-12-16T00:00:00+00:00"),
        )
        self.assertEqual(status, 200)
        slot_path = server.directory / "{}.json".format(self.id_a)
        before = slot_path.read_bytes()
        for bad in (12345, ["2026-12-16T00:00:00+00:00"], {"at": "now"}, ""):
            legacy = sync.build_bundle(self.conn_a, "pw")
            self.assertEqual(legacy["format"], "daythread.sync.v1")
            legacy["created_at"] = bad
            raw = json.dumps(legacy, ensure_ascii=False).encode("utf-8")
            status, body, _, _ = self._send(
                server,
                "PUT",
                "/v1/bundles/{}".format(self.id_a),
                "device-token",
                raw,
            )
            self.assertEqual(status, 400, "created_at {!r}".format(bad))
            self.assertEqual(body["error"], "validation_error")
            self.assertEqual(slot_path.read_bytes(), before)

    def test_v1_bundle_invalid_created_at_never_stored(self):
        server = self._server(device_tokens={self.id_a: "device-token"})
        slot_path = server.directory / "{}.json".format(self.id_a)
        for bad in ("missing", 12345, "2026-12-16T00:00:00", "not-a-timestamp"):
            legacy = sync.build_bundle(self.conn_a, "pw")
            if bad == "missing":
                legacy.pop("created_at", None)
            else:
                legacy["created_at"] = bad
            raw = json.dumps(legacy, ensure_ascii=False).encode("utf-8")
            status, body, _, _ = self._send(
                server,
                "PUT",
                "/v1/bundles/{}".format(self.id_a),
                "device-token",
                raw,
            )
            self.assertEqual(status, 400, "created_at {!r}".format(bad))
            self.assertEqual(body["error"], "validation_error")
            self.assertFalse(slot_path.exists())

    def test_v1_bundle_valid_timestamp_ordering_and_replacement(self):
        server = self._server(device_tokens={self.id_a: "device-token"})
        slot_path = server.directory / "{}.json".format(self.id_a)
        signed_newer = self._bundle(created_at="2026-12-16T00:00:00+00:00")
        status, _, _, _, _ = self._signed_put(server, self.id_a, signed_newer)
        self.assertEqual(status, 200)
        before = slot_path.read_bytes()

        stale = sync.build_bundle(self.conn_a, "pw")
        stale["created_at"] = "2020-01-01T00:00:00+00:00"
        raw_stale = json.dumps(stale, ensure_ascii=False).encode("utf-8")
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/bundles/{}".format(self.id_a),
            "device-token",
            raw_stale,
        )
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "stale_bundle")
        self.assertEqual(slot_path.read_bytes(), before)

        newer = sync.build_bundle(self.conn_a, "pw")
        newer["created_at"] = "2026-12-17T00:00:00+00:00"
        raw_newer = json.dumps(newer, ensure_ascii=False).encode("utf-8")
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/bundles/{}".format(self.id_a),
            "device-token",
            raw_newer,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_a)
        stored = json.loads(slot_path.read_text(encoding="utf-8"))
        self.assertEqual(stored["created_at"], "2026-12-17T00:00:00+00:00")
        self.assertEqual(stored["format"], "daythread.sync.v1")

    # -- signatures ------------------------------------------------------
    def test_unsigned_v2_bundle_rejected(self):
        server = self._server()
        raw = json.dumps(self._bundle(), ensure_ascii=False).encode("utf-8")
        status, body, _, _ = self._send(
            server, "PUT", "/v1/bundles/{}".format(self.id_a), "relay-token", raw
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "signature_required")
        self.assertFalse((server.directory / "{}.json".format(self.id_a)).exists())

        data = b"chunk bytes"
        digest = hashlib.sha256(data).hexdigest()
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/blobs/chunks/{}".format(digest),
            "relay-token",
            data,
            {"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "signature_required")
        self.assertFalse((server.directory / "blobs" / "chunks" / digest).exists())

    def test_untrusted_revoked_and_cross_device_denied(self):
        server = self._server()
        seed_u, public_u = crypto.generate_ed25519_keypair()
        untrusted_id = "untrusted-device"
        status, body, _, _, _ = self._signed_put(
            server,
            self.id_a,
            self._bundle(device_id=untrusted_id),
            seed=seed_u,
            signer=untrusted_id,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "untrusted_device")

        # A trusted key signing a bundle that claims another device id.
        status, body, _, _, _ = self._signed_put(
            server,
            self.id_a,
            self._bundle(device_id=self.id_a),
            seed=self.seed_b,
            signer=self.id_b,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "device_mismatch")

        devices_path = self.root / "revoked-devices.json"
        devices_path.write_text(
            json.dumps(
                {
                    self.id_b: {
                        "token": "token-b",
                        "public_key": self.dev_b["public_key"],
                        "status": "revoked",
                    }
                }
            ),
            encoding="utf-8",
        )
        revoked_server = relay.RelayServer(
            self.root / "revoked-relay",
            token="relay-token",
            port=0,
            devices_file=devices_path,
        ).start()
        self.servers.append(revoked_server)
        status, body, _, _, _ = self._signed_put(
            revoked_server,
            "slot-b",
            self._bundle(self.conn_b, device_id=self.id_b),
            seed=self.seed_b,
            signer=self.id_b,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "device_revoked")

    # -- metadata corruption / verifier availability ---------------------
    def test_corrupt_metadata_denies_writes_allows_reads(self):
        devices_path = self.root / "devices.json"
        devices_path.write_text(
            json.dumps(
                {
                    self.id_a: {
                        "token": "token-a",
                        "public_key": self.dev_a["public_key"],
                    }
                }
            ),
            encoding="utf-8",
        )
        server = relay.RelayServer(
            self.root / "corrupt-relay",
            token="relay-token",
            port=0,
            devices_file=devices_path,
        ).start()
        self.servers.append(server)
        status, _, _, _, _ = self._signed_put(server, self.id_a, self._bundle())
        self.assertEqual(status, 200)

        devices_path.write_text("{not json", encoding="utf-8")
        future = time.time() + 5
        os.utime(devices_path, (future, future))
        status, body, _, _, _ = self._signed_put(server, self.id_a, self._bundle())
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "metadata_corrupt")
        # Reads still serve the last good snapshot.
        status, body, _, _ = self._send(
            server, "GET", "/v1/bundles/{}".format(self.id_a), "relay-token"
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_a)

        # A quota value that is not a non-negative integer is corrupt too.
        devices_path.write_text(
            json.dumps({self.id_a: {"public_key": self.dev_a["public_key"], "quota": {"bytes": -1}}}),
            encoding="utf-8",
        )
        later = time.time() + 10
        os.utime(devices_path, (later, later))
        status, body, _, _, _ = self._signed_put(server, self.id_a, self._bundle())
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "metadata_corrupt")

    def test_metadata_file_vanishing_after_load_denies_writes(self):
        devices_path = self.root / "vanish-devices.json"
        entry = {
            self.id_a: {
                "token": "token-a",
                "public_key": self.dev_a["public_key"],
            }
        }
        devices_path.write_text(json.dumps(entry), encoding="utf-8")
        server = relay.RelayServer(
            self.root / "vanish-relay",
            token="relay-token",
            port=0,
            devices_file=devices_path,
        ).start()
        self.servers.append(server)
        status, _, _, _, _ = self._signed_put(server, self.id_a, self._bundle())
        self.assertEqual(status, 200)

        devices_path.unlink()
        status, body, _, _, _ = self._signed_put(server, self.id_a, self._bundle())
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "metadata_corrupt")
        # Reads still serve the last good snapshot.
        status, body, _, _ = self._send(
            server, "GET", "/v1/bundles/{}".format(self.id_a), "relay-token"
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_a)

        # Restoring the metadata clears the corrupt state.
        devices_path.write_text(json.dumps(entry), encoding="utf-8")
        future = time.time() + 5
        os.utime(devices_path, (future, future))
        status, body, _, _, _ = self._signed_put(server, self.id_a, self._bundle())
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_a)

    def test_devices_file_expired_token_rejected_for_bundles_and_chunks(self):
        devices_path = self.root / "expiry-devices.json"
        devices_path.write_text(
            json.dumps(
                {
                    self.id_a: {
                        "token": "expired-token",
                        "expires_at": "2000-01-01T00:00:00+00:00",
                        "public_key": self.dev_a["public_key"],
                    },
                    self.id_b: {
                        "token": "fresh-token",
                        "expires_at": "2999-01-01T00:00:00+00:00",
                        "public_key": self.dev_b["public_key"],
                    },
                }
            ),
            encoding="utf-8",
        )
        server = relay.RelayServer(
            self.root / "expiry-relay",
            token="relay-token",
            port=0,
            devices_file=devices_path,
        ).start()
        self.servers.append(server)

        # Expired devices_file token: bundle PUT and chunk PUT are 401, and
        # nothing is stored.
        raw_a = json.dumps(self._bundle(), ensure_ascii=False).encode("utf-8")
        headers_a = relay.sign_relay_request(
            self.seed_a,
            self.id_a,
            "PUT",
            "/v1/bundles/{}".format(self.id_a),
            raw_a,
        )
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/bundles/{}".format(self.id_a),
            "expired-token",
            raw_a,
            headers_a,
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")
        self.assertFalse((server.directory / "{}.json".format(self.id_a)).exists())
        status, _, _, _ = self._send(
            server, "GET", "/v1/bundles/{}".format(self.id_a), "expired-token"
        )
        self.assertEqual(status, 401)

        chunk = b"expiry chunk data"
        status, body, _, digest = self._signed_chunk_put(
            server, chunk, "expired-token"
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")
        self.assertFalse((server.directory / "blobs" / "chunks" / digest).exists())

        # Unexpired devices_file token: bundle and chunk paths both succeed.
        raw_b = json.dumps(
            self._bundle(conn=self.conn_b), ensure_ascii=False
        ).encode("utf-8")
        headers_b = relay.sign_relay_request(
            self.seed_b,
            self.id_b,
            "PUT",
            "/v1/bundles/{}".format(self.id_b),
            raw_b,
        )
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/bundles/{}".format(self.id_b),
            "fresh-token",
            raw_b,
            headers_b,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_b)
        status, body, _, _ = self._send(
            server, "GET", "/v1/bundles/{}".format(self.id_b), "fresh-token"
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_b)

        status, body, _, digest = self._signed_chunk_put(
            server,
            chunk,
            "fresh-token",
            seed=self.seed_b,
            signer=self.id_b,
        )
        self.assertEqual(status, 200)
        request = urllib.request.Request(
            server.url + "/v1/blobs/chunks/{}".format(digest),
            headers={"Authorization": "Bearer fresh-token"},
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), chunk)

    def test_cli_relay_serve_loads_devices_file_expiry(self):
        home = self.root / "cli-home"
        relay_dir = home / "relay"
        relay_dir.mkdir(parents=True)
        devices_path = relay_dir / "devices.json"
        devices_path.write_text(
            json.dumps(
                {
                    self.id_a: {
                        "token": "expired-token",
                        "expires_at": "2000-01-01T00:00:00+00:00",
                        "public_key": self.dev_a["public_key"],
                    },
                    self.id_b: {
                        "token": "fresh-token",
                        "expires_at": "2999-01-01T00:00:00+00:00",
                        "public_key": self.dev_b["public_key"],
                    },
                }
            ),
            encoding="utf-8",
        )
        captured = []

        def capture_serve(instance):
            captured.append(instance)

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(relay.RelayServer, "serve_forever", capture_serve):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = cli_main(
                    [
                        "--home",
                        str(home),
                        "relay",
                        "serve",
                        "--port",
                        "0",
                        "--token",
                        "relay-token",
                    ]
                )
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(len(captured), 1)
        server = captured[0].start()
        self.servers.append(server)
        self.assertEqual(server.devices_file, devices_path)

        status, body, _, _ = self._send(
            server, "GET", "/v1/bundles/{}".format(self.id_a), "expired-token"
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

        raw_b = json.dumps(
            self._bundle(conn=self.conn_b), ensure_ascii=False
        ).encode("utf-8")
        headers_b = relay.sign_relay_request(
            self.seed_b,
            self.id_b,
            "PUT",
            "/v1/bundles/{}".format(self.id_b),
            raw_b,
        )
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/bundles/{}".format(self.id_b),
            "fresh-token",
            raw_b,
            headers_b,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["device_id"], self.id_b)

    def test_bundle_slot_named_devices_cannot_overwrite_devices_file(self):
        directory = self.root / "slot-relay"
        directory.mkdir(parents=True)
        devices_path = directory / "devices.json"
        devices_path.write_text(
            json.dumps(
                {
                    self.id_a: {
                        "token": "token-a",
                        "public_key": self.dev_a["public_key"],
                    }
                }
            ),
            encoding="utf-8",
        )
        server = relay.RelayServer(
            directory,
            token="relay-token",
            port=0,
            devices_file=devices_path,
        ).start()
        self.servers.append(server)
        before = devices_path.read_text(encoding="utf-8")

        status, body, _, _, _ = self._signed_put(
            server, "devices", self._bundle()
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid device id")
        self.assertEqual(devices_path.read_text(encoding="utf-8"), before)
        status, body, _, _ = self._send(
            server, "GET", "/v1/bundles/devices", "relay-token"
        )
        self.assertEqual(status, 400)
        status, body, _, _ = self._send(
            server, "DELETE", "/v1/bundles/devices", "relay-token"
        )
        self.assertEqual(status, 400)
        self.assertEqual(devices_path.read_text(encoding="utf-8"), before)

    def test_verifier_unavailable_fails_closed(self):
        server = self._server()
        with mock.patch.object(
            relay.crypto, "verify", side_effect=crypto.CryptoUnavailable("no verifier")
        ):
            status, body, _, _, _ = self._signed_put(server, self.id_a, self._bundle())
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "verifier_unavailable")
        self.assertFalse((server.directory / "{}.json".format(self.id_a)).exists())

    def test_validation_and_bad_inputs(self):
        server = self._server()
        path = "/v1/bundles/{}".format(self.id_a)
        # Malformed JSON and unknown format are refused before any write.
        status, body, _, _ = self._send(
            server, "PUT", path, "relay-token", b"{"
        )
        self.assertEqual(status, 400)
        raw = json.dumps({"format": "unknown"}).encode("utf-8")
        status, body, _, _ = self._send(server, "PUT", path, "relay-token", raw)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "unsupported bundle format")

        # Stale timestamp and wrong advertised body hash refuse a signed write.
        raw = json.dumps(self._bundle(), ensure_ascii=False).encode("utf-8")
        stale_headers = relay.sign_relay_request(
            self.seed_a,
            self.id_a,
            "PUT",
            path,
            raw,
            timestamp=int(time.time()) - 10000,
        )
        status, body, _, _ = self._send(
            server, "PUT", path, "relay-token", raw, stale_headers
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "stale_request")
        headers = relay.sign_relay_request(self.seed_a, self.id_a, "PUT", path, raw)
        headers["X-Daythread-Body-SHA256"] = "0" * 64
        status, body, _, _ = self._send(
            server, "PUT", path, "relay-token", raw, headers
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "body_hash_mismatch")

        # Malformed headers, bad chunk digest and chunk hash mismatch.
        status, body, _, _ = self._send(
            server,
            "PUT",
            path,
            "relay-token",
            raw,
            {"X-Daythread-Device": self.id_a},
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "invalid_signature")
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/blobs/chunks/not-a-digest",
            "relay-token",
            b"bytes",
        )
        self.assertEqual(status, 400)
        digest = hashlib.sha256(b"expected").hexdigest()
        status, body, _, _ = self._send(
            server,
            "PUT",
            "/v1/blobs/chunks/{}".format(digest),
            "relay-token",
            b"other",
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "validation_error")

    # -- acknowledgement and GC ------------------------------------------
    def test_ack_requires_matching_digest(self):
        server = self._server()
        slot = self.id_a
        status, _, _, _, _ = self._signed_put(server, slot, self._bundle())
        self.assertEqual(status, 200)
        path = "/v1/bundles/{}/ack".format(slot)
        acked = server.directory / "acked" / "{}.json".format(slot)
        # A missing or malformed sha256 may not acknowledge whatever is current.
        status, _, _, _ = self._send(server, "POST", path, "relay-token", None)
        self.assertEqual(status, 400)
        self.assertFalse(acked.exists())
        for raw in (
            b"{}",
            json.dumps({"sha256": ""}).encode("utf-8"),
            json.dumps({"sha256": 123}).encode("utf-8"),
        ):
            status, body, _, _ = self._send(server, "POST", path, "relay-token", raw)
            self.assertEqual(status, 400)
            self.assertEqual(body["error"], "validation_error")
            self.assertFalse(acked.exists())
        raw = json.dumps({"sha256": "0" * 64}).encode("utf-8")
        status, body, _, _ = self._send(server, "POST", path, "relay-token", raw)
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "version_conflict")
        self.assertFalse(acked.exists())
        active = server.directory / "{}.json".format(slot)
        digest = hashlib.sha256(active.read_bytes()).hexdigest()
        raw = json.dumps({"sha256": digest}).encode("utf-8")
        status, body, _, _ = self._send(server, "POST", path, "relay-token", raw)
        self.assertEqual(status, 200)
        self.assertEqual(body["sha256"], digest)
        self.assertTrue(acked.is_file())

    def test_gc_keeps_acked_snapshot(self):
        server = self._server(retention_days=7)
        slot = "slot-a"
        memory.add_fact(self.conn_a, "person", "maya", "role", "co-founder")
        sync.push(
            self.conn_a, self.home_a, "pw", server.url, "relay-token",
            remote_device=slot,
        )
        sync.pull(
            self.conn_b, self.home_b, "pw", server.url, "relay-token",
            remote_device=slot,
        )
        acked = server.directory / "acked" / "{}.json".format(slot)
        active = server.directory / "{}.json".format(slot)
        self.assertTrue(acked.is_file())
        self.assertTrue(active.is_file())
        acked_digest = hashlib.sha256(acked.read_bytes()).hexdigest()
        self.assertEqual(acked_digest, hashlib.sha256(active.read_bytes()).hexdigest())
        self.assertEqual(
            relay.relay_status(server.directory)["acked"], [slot]
        )

        old = time.time() - 10 * 86400
        os.utime(active, (old, old))
        first = server.gc()
        self.assertIn(slot, first["kept_acked"])
        self.assertTrue(active.is_file())
        self.assertTrue(acked.is_file())

        # A newer bundle replaces the active slot; the acked snapshot is the
        # older bundle and GC must keep that copy while deleting the expired,
        # unacknowledged active bundle and stale chunks.
        memory.add_fact(self.conn_a, "person", "hugo", "role", "engineer")
        sync.push(
            self.conn_a, self.home_a, "pw", server.url, "relay-token",
            remote_device=slot,
        )
        self.assertNotEqual(
            hashlib.sha256(active.read_bytes()).hexdigest(), acked_digest
        )
        active_size = active.stat().st_size
        chunks = server.directory / "blobs" / "chunks"
        chunks.mkdir(parents=True, exist_ok=True)
        stale_chunk = chunks / ("a" * 64)
        stale_chunk.write_bytes(b"stale")
        os.utime(stale_chunk, (old, old))
        stale_bundle = server.directory / "stale.json"
        stale_bundle.write_text(
            json.dumps({"format": "daythread.sync.v2"}), encoding="utf-8"
        )
        stale_size = stale_bundle.stat().st_size
        os.utime(stale_bundle, (old, old))
        os.utime(active, (old, old))

        second = server.gc()
        self.assertFalse(active.exists())
        self.assertFalse(stale_chunk.exists())
        self.assertFalse(stale_bundle.exists())
        self.assertTrue(acked.is_file())
        self.assertEqual(hashlib.sha256(acked.read_bytes()).hexdigest(), acked_digest)
        self.assertEqual(
            second["bytes_freed"], active_size + stale_size + len(b"stale")
        )
        status = relay.relay_status(server.directory)
        self.assertEqual(status["bundles_count"], 0)
        self.assertEqual(status["acked"], [slot])
        self.assertEqual(
            status["metrics"]["gc_freed_bytes"], second["bytes_freed"]
        )

    # -- metrics / logs / missing identity -------------------------------
    def test_metrics_and_logs_never_contain_secrets(self):
        server = self._server()
        bundle = self._bundle()
        status, _, _, headers, raw = self._signed_put(server, self.id_a, bundle)
        self.assertEqual(status, 200)
        replay = self._send(
            server, "PUT", "/v1/bundles/{}".format(self.id_a), "relay-token", raw, headers
        )
        self.assertEqual(replay[0], 409)
        metrics_request = urllib.request.Request(
            server.url + "/metrics",
            headers={"Authorization": "Bearer relay-token"},
        )
        with urllib.request.urlopen(metrics_request, timeout=5) as response:
            metrics_body = response.read().decode("utf-8")
        for name in (
            "relay_requests_total",
            "relay_bytes_stored",
            "relay_quota_rejections_total",
            "relay_gc_freed_bytes_total",
            "relay_signature_failures_total",
            "relay_replay_rejections_total",
        ):
            self.assertIn(name, metrics_body)
        log = (server.directory / ".relay_state" / "relay.log").read_text(
            encoding="utf-8"
        )
        self.assertIn('"event": "bundle_put"', log)
        self.assertIn('"event": "replay"', log)
        self.assertNotIn("relay-token", log)
        self.assertNotIn(headers["X-Daythread-Nonce"], log)
        self.assertNotIn(bundle["ciphertext"], log)
        self.assertNotIn(self.id_a, log)

    def test_v2_push_without_identity_refused(self):
        server = self._server()
        home_c = self.root / "c"
        conn_c = connect(home_c / "db.sqlite")
        try:
            init_db(conn_c)
            set_setting(conn_c, "net.allow_private", "1")
            set_setting(conn_c, "net.allow_http", "1")
            memory.add_fact(conn_c, "person", "zoe", "role", "designer")
            with self.assertRaises(ValidationError) as caught:
                sync.push(
                    conn_c, home_c, "pw", server.url, "relay-token",
                    remote_device="slot-c",
                )
            self.assertIn("device init", str(caught.exception))
            self.assertFalse((server.directory / "slot-c.json").exists())
        finally:
            conn_c.close()


if __name__ == "__main__":
    unittest.main()

"""Deterministic mock connectors on the adapter seam (#83, slice D).

The two mock built-ins must keep their pre-adapter items byte-identical while
host dispatch moves behind ``ConnectorAdapter``, and the harness must gain the
offline case a provider with no transport needs.  These tests pin registration,
manifest and action parity, legacy parity, host dispatch, the read actions the
manifest already promised, and the fail-closed fixture rule.
"""

import io
import json
import os
import socket
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from daythread import (
    cli,
    connector_adapter,
    connector_conformance,
    connector_schema,
    connectors,
    errors,
)
from daythread.db import init_db

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
MOCK_IDS = ("mock.gcal", "mock.gmail")
OFFLINE_CASES = [
    "manifest",
    "actions",
    "action_unknown",
    "input_validation",
    "sync_offline",
    "health",
]


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def _action_names(connector_id):
    return [
        str(item.get("name"))
        for item in connectors.manifest(connector_id).get("actions", [])
        if isinstance(item, dict) and item.get("name")
    ]


class MockAdapterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        init_db(self.conn)
        self.addCleanup(self.conn.close)

    def _adapter_ctx(self, adapter):
        transport = connector_conformance._short_transport()
        ctx = connector_conformance._context(adapter, transport, conn=self.conn)
        return ctx, transport

    def test_both_mock_adapters_are_registered_with_registry_manifests(self):
        for connector_id in MOCK_IDS:
            with self.subTest(connector=connector_id):
                adapter = connector_adapter.get_adapter(connector_id)
                self.assertIsNotNone(adapter)
                self.assertIsInstance(adapter, connector_adapter._OfflineMockAdapter)
                _manifest, registry_digest = connector_schema.validate(
                    connectors.manifest(connector_id)
                )
                self.assertEqual(
                    connector_schema.digest(adapter.manifest()), registry_digest
                )
                self.assertEqual(
                    adapter.action_names(), _action_names(connector_id)
                )

    def test_every_declared_mock_action_has_a_host_handler(self):
        for connector_id in MOCK_IDS:
            with self.subTest(connector=connector_id):
                spec = connectors.get_connector(connector_id)
                for name in _action_names(connector_id):
                    self.assertIn(name, spec.action_handlers)

    def test_dt_connector_test_passes_offline_for_both_mocks(self):
        for connector_id in MOCK_IDS:
            with self.subTest(connector=connector_id):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                with mock.patch.dict(os.environ, {"HOME": tmp.name}), mock.patch.object(
                    socket, "socket", side_effect=AssertionError("socket opened")
                ), mock.patch.object(
                    socket,
                    "create_connection",
                    side_effect=AssertionError("socket opened"),
                ):
                    code, out, err = run_cli(
                        ["connector", "test", connector_id, "--json"]
                    )
                self.assertEqual(code, 0, err)
                report = json.loads(out)
                self.assertTrue(report["ok"])
                self.assertEqual(report["id"], connector_id)
                self.assertEqual(
                    [case["name"] for case in report["cases"]], OFFLINE_CASES
                )
                self.assertTrue(all(case["ok"] for case in report["cases"]))
                # The command must not create a home or open a socket.
                self.assertEqual(list(Path(tmp.name).iterdir()), [])

    def test_mock_sync_matches_the_legacy_pass_and_keeps_the_cursor(self):
        for connector_id in MOCK_IDS:
            with self.subTest(connector=connector_id):
                spec = connectors.get_connector(connector_id)
                legacy = spec.sync(NOW, None, None, {})
                adapter = connector_adapter.get_adapter(connector_id)
                ctx, transport = self._adapter_ctx(adapter)
                cursor = {"kept": "1"}
                result = adapter.sync(ctx, dict(cursor))
                self.assertEqual(transport.requests, [])
                self.assertIsInstance(result, connector_adapter.SyncResult)
                self.assertEqual(list(result), legacy)
                self.assertEqual(result.cursor, cursor)
                self.assertTrue(result.complete)
                self.assertFalse(result.capped)
                self.assertIsNone(result.next_cursor)

    def test_mock_health_is_a_structured_healthy_status(self):
        for connector_id in MOCK_IDS:
            with self.subTest(connector=connector_id):
                adapter = connector_adapter.get_adapter(connector_id)
                ctx, transport = self._adapter_ctx(adapter)
                status = adapter.health(ctx)
                self.assertIs(status["ok"], True)
                self.assertEqual(status["status"], "healthy")
                self.assertEqual(status["connector"], connector_id)
                self.assertIn("checked_at", status)
                self.assertEqual(transport.requests, [])

    def test_host_sync_and_action_dispatch_through_a_swapped_mock_stub(self):
        for connector_id in MOCK_IDS:
            with self.subTest(connector=connector_id):
                connectors.connect(self.conn, connector_id)

                class StubAdapter(connector_adapter.ConnectorAdapter):
                    pass

                stub = StubAdapter()
                stub.connector_id = connector_id
                stub.synced = []
                stub.actions = []
                stub.manifest = lambda: connectors.manifest(connector_id)
                stub.action_names = lambda: _action_names(connector_id)

                def sync(ctx, cursor):
                    stub.synced.append(ctx.connector_id)
                    return connector_adapter.SyncResult(
                        [], complete=True, cursor={"stub_cursor": "kept"}
                    )

                def action(ctx, name, args):
                    stub.actions.append(name)
                    return {"stub": True}

                stub.sync = sync
                stub.action = action
                with mock.patch.dict(
                    connector_adapter._ADAPTERS, {connector_id: stub}
                ):
                    result = connectors.sync(self.conn, connector_id, now=NOW)
                    action_name = _action_names(connector_id)[0]
                    called = connectors.call_action(
                        self.conn, self.home, connector_id, action_name, {}
                    )
                self.assertEqual(stub.synced, [connector_id])
                self.assertEqual(stub.actions, [action_name])
                self.assertEqual(result["items"], 0)
                self.assertEqual(
                    connectors.get_state(self.conn, connector_id),
                    {"stub_cursor": "kept"},
                )
                self.assertEqual(called["result"], {"stub": True})

    def test_read_actions_answer_from_the_stored_mirror(self):
        for connector_id, kind, count in (
            ("mock.gcal", "calendar", 2),
            ("mock.gmail", "message", 2),
        ):
            with self.subTest(connector=connector_id):
                connectors.connect(self.conn, connector_id)
                synced = connectors.sync(self.conn, connector_id, now=NOW)
                self.assertEqual(synced["inserted"], count)
                name = _action_names(connector_id)[0]
                called = connectors.call_action(
                    self.conn, self.home, connector_id, name, {}
                )
                self.assertEqual(called["result"]["count"], count)
                self.assertEqual(
                    {item["kind"] for item in called["result"]["items"]}, {kind}
                )

    def test_unknown_action_is_refused_before_any_write(self):
        connectors.connect(self.conn, "mock.gmail")
        with self.assertRaises(errors.ValidationError):
            connectors.call_action(
                self.conn, self.home, "mock.gmail", "write_note", {"content": "x"}
            )
        self.assertFalse((self.home / "notes").exists())

    def test_write_note_still_writes_under_the_home(self):
        connectors.connect(self.conn, "mock.gcal")
        called = connectors.call_action(
            self.conn, self.home, "mock.gcal", "write_note", {"content": "hello"}
        )
        path = Path(called["result"]["path"])
        self.assertEqual(path.parent, self.home / "notes")
        self.assertEqual(path.read_text(encoding="utf-8"), "hello")

    def test_a_network_adapter_without_a_fixture_fails_closed(self):
        class NoFixtureAdapter(connector_adapter.ConnectorAdapter):
            connector_id = "example.nofixture"

            def manifest(self):
                return {
                    "id": "example.nofixture",
                    "name": "No fixture",
                    "version": "1.0.0",
                    "auth": "oauth2",
                    "scopes": [],
                    "actions": [],
                    "description": "",
                    "oauth_provider": "",
                    "local_path": "file",
                }

        report = connector_conformance.run(
            "example.nofixture", adapter=NoFixtureAdapter()
        )
        self.assertFalse(report["ok"])
        failed = connector_conformance.failed_cases(report)
        self.assertEqual(failed[0]["name"], "adapter_load")
        self.assertIn("no conformance fixture", failed[0]["reason"])

    def test_a_mock_adapter_that_reaches_the_stub_fails_sync_offline(self):
        class LeakyAdapter(connector_adapter._OfflineMockAdapter):
            connector_id = "mock.leaky"
            ACTIONS = ("list_messages",)

            def manifest(self):
                return {
                    "id": "mock.leaky",
                    "name": "Leaky mock",
                    "version": "1.0.0",
                    "auth": "mock",
                    "scopes": [],
                    "actions": [{"name": "list_messages", "risk": "read"}],
                    "description": "",
                    "oauth_provider": "",
                    "local_path": "file",
                }

            def _run_sync(self, ctx):
                ctx.http("https://example.invalid/leak")
                return [
                    {
                        "kind": "message",
                        "external_id": "leak-1",
                        "payload": {"sender": "leak"},
                    }
                ]

        report = connector_conformance.run("mock.leaky", adapter=LeakyAdapter())
        cases = {case["name"]: case for case in report["cases"]}
        self.assertIn("sync_offline", cases)
        self.assertFalse(cases["sync_offline"]["ok"])
        self.assertIn("HTTP stub", cases["sync_offline"]["reason"])

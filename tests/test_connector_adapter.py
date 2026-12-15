"""Connector SDK v1 adapter protocol, offline conformance harness, and
`dt connector test` (#83, slice B).

Pins the AC1-AC6 contract: the built-in github.notifications adapter is routed
through the protocol with byte-identical manifests/items/action results, the
harness covers pagination/cursor, error and quota mapping, webhook rejection
and structured health, and both the harness and the CLI stay offline and
read-only.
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
    connector_governor,
    connector_schema,
    connectors,
    errors,
)
from daythread.db import init_db

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
SECRET = "adapter-test-secret-token"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def scratch_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def connect_github(conn):
    conn.execute(
        """
        INSERT INTO connectors(
            id, version, status, scopes, connected_at, last_sync, token_ref, error
        ) VALUES('github.notifications', '1.0.0', 'connected', '[]',
                 '2026-12-08T00:00:00+00:00', NULL, NULL, NULL)
        """
    )
    conn.commit()


def github_thread(number, title="Thread"):
    return {
        "id": number,
        "unread": True,
        "reason": "review_requested",
        "updated_at": "2026-12-08T11:00:00Z",
        "subject": {
            "title": title,
            "type": "PullRequest",
            "url": "https://api.github.com/repos/HugoXK/daythread/pulls/{}".format(
                number
            ),
        },
        "repository": {
            "full_name": "HugoXK/daythread",
            "html_url": "https://github.com/HugoXK/daythread",
        },
    }


class ScriptedOpener:
    def __init__(self, payload, headers=None):
        self.payload = payload
        self.headers = dict(headers or {})
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        data = json.dumps(self.payload).encode("utf-8")

        class _Response:
            def __init__(self, headers):
                self.headers = headers

            def read(self):
                return data

        return _Response(self.headers)


class HarnessCliTest(unittest.TestCase):
    def test_json_run_passes_with_registry_digest(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with mock.patch.dict(os.environ, {"HOME": tmp.name}):
            code, out, err = run_cli(
                ["connector", "test", "github.notifications", "--json"]
            )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["id"], "github.notifications")
        manifest, registry_digest = connector_schema.validate(
            connectors.manifest("github.notifications")
        )
        self.assertEqual(report["digest"], registry_digest)
        self.assertEqual(
            report["digest"],
            connector_schema.digest(
                connector_adapter.GitHubNotificationsAdapter().manifest()
            ),
        )
        names = [case["name"] for case in report["cases"]]
        self.assertEqual(
            names,
            [
                "manifest",
                "actions",
                "action_unknown",
                "input_validation",
                "sync_pagination",
                "cursor_malformed",
                "provider_error",
                "quota",
                "health",
                "webhook_valid",
                "webhook_tampered",
                "webhook_non_ascii_signature",
                "webhook_non_ascii_timestamp",
            ],
        )
        self.assertTrue(all(case["ok"] for case in report["cases"]))
        self.assertEqual(manifest["id"], "github.notifications")
        # The command must not create a home or open a socket.
        self.assertEqual(list(Path(tmp.name).iterdir()), [])

    def test_global_json_flag_works_before_connector(self):
        code, out, err = run_cli(
            ["--json", "connector", "test", "github.notifications"]
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["ok"])

    def test_human_output_lists_every_case(self):
        code, out, err = run_cli(["connector", "test", "github.notifications"])
        self.assertEqual(code, 0, err)
        self.assertIn("ok    manifest", out)
        self.assertIn("ok    sync_pagination", out)
        self.assertIn("ok connector.v1 (13 cases, digest ", out)

    def test_unknown_connector_fails_and_names_the_id(self):
        code, out, err = run_cli(
            ["connector", "test", "no.such.connector", "--json"]
        )
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertFalse(report["ok"])
        failed = connector_conformance.failed_cases(report)
        self.assertEqual(failed[0]["name"], "adapter_load")
        self.assertIn("no.such.connector", failed[0]["reason"])

    def test_no_socket_is_opened_and_no_home_is_written(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with mock.patch.dict(os.environ, {"HOME": tmp.name}), mock.patch.object(
            socket, "socket", side_effect=AssertionError("socket opened")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("socket opened")
        ):
            code, out, err = run_cli(
                ["connector", "test", "github.notifications", "--json"]
            )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["ok"])
        self.assertEqual(list(Path(tmp.name).iterdir()), [])


class HarnessCaseDetailsTest(unittest.TestCase):
    def setUp(self):
        self.report = connector_conformance.run("github.notifications")
        self.cases = {case["name"]: case for case in self.report["cases"]}

    def test_report_passes(self):
        self.assertTrue(self.report["ok"])

    def test_pagination_and_cursor_details(self):
        case = self.cases["sync_pagination"]
        self.assertTrue(case["ok"])
        self.assertEqual(case["items"], 51)
        self.assertEqual(case["pages"], 2)
        self.assertIsNone(case["next_cursor"])
        self.assertEqual(case["cursor"], {})
        requests = case["requests"]
        self.assertIsNone(requests[0]["cursor"])
        self.assertEqual(requests[1]["cursor"], "page-2")
        self.assertIn("next_cursor=page-2", requests[1]["url"])

    def test_malformed_cursor_is_a_mapped_provider_error(self):
        case = self.cases["cursor_malformed"]
        self.assertTrue(case["ok"])
        self.assertEqual(case["code"], "provider_error")
        self.assertIn("cursor", case["message"])

    def test_provider_error_is_retryable_and_redacted(self):
        case = self.cases["provider_error"]
        self.assertTrue(case["ok"])
        self.assertEqual(case["code"], "provider_error")
        self.assertTrue(case["retryable"])
        self.assertNotIn(SECRET, case["message"])

    def test_quota_refusal_happens_before_the_http_stub(self):
        case = self.cases["quota"]
        self.assertTrue(case["ok"])
        self.assertEqual(case["code"], "egress_denied")
        self.assertEqual(case["reason"], "minute_quota")
        self.assertEqual(case["http_calls"], 1)
        self.assertEqual(case["first_sync_calls"], 1)

    def test_health_failure_is_structured(self):
        case = self.cases["health"]
        self.assertTrue(case["ok"])
        status = case["status"]
        self.assertIs(status["ok"], False)
        self.assertEqual(status["connector"], "github.notifications")
        self.assertEqual(status["status"], "unhealthy")
        self.assertEqual(status["error"]["code"], "provider_error")
        self.assertTrue(status["error"]["retryable"])
        self.assertNotIn(SECRET, json.dumps(status))

    def test_webhook_valid_event_and_tampered_refusal(self):
        valid = self.cases["webhook_valid"]
        self.assertTrue(valid["ok"])
        self.assertIs(valid["event"]["verified"], True)
        self.assertEqual(valid["event"]["event"], "notification")
        self.assertEqual(valid["event"]["delivery_id"], "delivery-1")
        tampered = self.cases["webhook_tampered"]
        self.assertTrue(tampered["ok"])
        self.assertEqual(tampered["code"], "invalid_signature")
        self.assertEqual(tampered["body_code"], "invalid_signature")
        self.assertEqual(tampered["signature_code"], "invalid_signature")

    def test_unknown_action_is_refused_before_http(self):
        case = self.cases["action_unknown"]
        self.assertTrue(case["ok"])
        self.assertEqual(case["code"], "validation_error")
        self.assertEqual(case["http_calls"], 0)

    def test_non_ascii_webhook_headers_are_mapped_refusals(self):
        for name in ("webhook_non_ascii_signature", "webhook_non_ascii_timestamp"):
            with self.subTest(case=name):
                case = self.cases[name]
                self.assertTrue(case["ok"])
                self.assertEqual(case["code"], "invalid_signature")


class HarnessMutationTest(unittest.TestCase):
    def test_manifest_action_without_handler_names_the_action(self):
        class Mutated(connector_adapter.GitHubNotificationsAdapter):
            def manifest(self):
                document = super().manifest()
                document["actions"] = list(document["actions"]) + [
                    {"name": "phantom_action", "risk": "read"}
                ]
                return document

        report = connector_conformance.run(
            "github.notifications", adapter=Mutated()
        )
        self.assertFalse(report["ok"])
        failed = {case["name"]: case for case in connector_conformance.failed_cases(report)}
        self.assertIn("actions", failed)
        self.assertIn("phantom_action", failed["actions"]["reason"])
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {"github.notifications": Mutated()}
        ):
            code, out, _err = run_cli(
                ["connector", "test", "github.notifications", "--json"]
            )
        self.assertEqual(code, 1)
        self.assertIn("phantom_action", out)

    def test_adapter_action_not_in_manifest_names_the_action(self):
        class Mutated(connector_adapter.GitHubNotificationsAdapter):
            def action_names(self):
                return ["list_notifications", "ghost_action"]

        report = connector_conformance.run(
            "github.notifications", adapter=Mutated()
        )
        self.assertFalse(report["ok"])
        failed = {case["name"]: case for case in connector_conformance.failed_cases(report)}
        self.assertIn("actions", failed)
        self.assertIn("ghost_action", failed["actions"]["reason"])

    def test_manifest_digest_drift_fails_the_manifest_case(self):
        class Mutated(connector_adapter.GitHubNotificationsAdapter):
            def manifest(self):
                document = super().manifest()
                document["description"] = "changed description"
                return document

        report = connector_conformance.run(
            "github.notifications", adapter=Mutated()
        )
        self.assertFalse(report["ok"])
        failed = {case["name"]: case for case in connector_conformance.failed_cases(report)}
        self.assertIn("manifest", failed)
        self.assertIn("digest", failed["manifest"]["reason"])


class DispatchParityTest(unittest.TestCase):
    def setUp(self):
        self.conn = scratch_conn()
        connect_github(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_manifest_is_byte_identical_to_registry_manifest(self):
        adapter = connector_adapter.get_adapter("github.notifications")
        self.assertEqual(adapter.manifest(), connectors.manifest("github.notifications"))
        self.assertEqual(
            connector_schema.digest(adapter.manifest()),
            connector_schema.digest(connectors.manifest("github.notifications")),
        )

    def test_sync_and_action_use_the_adapter_protocol(self):
        adapter = connector_adapter.get_adapter("github.notifications")
        opener = ScriptedOpener([github_thread(77)], {})
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": SECRET}
        ):
            listing = adapter.sync(
                connectors._adapter_context("github.notifications", NOW, {"access_token": SECRET}, opener),
                {},
            )
            result = connectors.sync(
                self.conn, "github.notifications", now=NOW, opener=opener
            )
        self.assertEqual(len(listing), 1)
        self.assertEqual(listing[0]["external_id"], "notification:77")
        self.assertTrue(listing.complete)
        self.assertEqual(result["inserted"], 1)
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": SECRET}
        ):
            action = connectors.call_action(
                self.conn, None, "github.notifications", "list_notifications", {}
            )
        self.assertEqual(action["result"]["count"], 1)
        self.assertEqual(
            action["result"]["items"][0]["payload"]["subject"], "Thread"
        )
        self.assertEqual(action["connector"], "github.notifications")

    def test_host_sync_and_action_dispatch_through_a_swapped_stub_adapter(self):
        class StubAdapter(connector_adapter.ConnectorAdapter):
            connector_id = "github.notifications"
            ACTIONS = ("list_notifications",)

            def __init__(self):
                self.synced = []
                self.actions = []

            def manifest(self):
                return connectors.manifest("github.notifications")

            def action_names(self):
                return ["list_notifications"]

            def sync(self, ctx, cursor):
                self.synced.append(ctx.connector_id)
                return connector_adapter.SyncResult(
                    [], complete=True, cursor={"stub_cursor": "kept"}
                )

            def action(self, ctx, name, args):
                self.actions.append(name)
                return {"stub": True}

        stub = StubAdapter()
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {"github.notifications": stub}
        ), mock.patch.object(
            connectors, "_get_token", return_value={"access_token": SECRET}
        ):
            result = connectors.sync(
                self.conn, "github.notifications", now=NOW, opener=ScriptedOpener([], {})
            )
            action = connectors.call_action(
                self.conn,
                None,
                "github.notifications",
                "list_notifications",
                {},
            )
        self.assertEqual(stub.synced, ["github.notifications"])
        self.assertEqual(result["items"], 0)
        self.assertEqual(
            connectors.get_state(self.conn, "github.notifications"),
            {"stub_cursor": "kept"},
        )
        self.assertEqual(stub.actions, ["list_notifications"])
        self.assertEqual(action["result"], {"stub": True})

    def test_unknown_action_is_refused_before_the_adapter_or_http(self):
        class RecordingAdapter(connector_adapter.GitHubNotificationsAdapter):
            def __init__(self):
                self.calls = []

            def action(self, ctx, name, args):
                self.calls.append(name)
                return super().action(ctx, name, args)

        adapter = RecordingAdapter()
        with mock.patch.dict(
            connector_adapter._ADAPTERS, {"github.notifications": adapter}
        ), mock.patch.object(
            connectors, "_get_token", return_value={"access_token": SECRET}
        ):
            with self.assertRaises(errors.ValidationError) as caught:
                connectors.call_action(
                    self.conn,
                    None,
                    "github.notifications",
                    "ghost_action",
                    {},
                )
        self.assertEqual(caught.exception.code, "validation_error")
        self.assertEqual(adapter.calls, [])

    def test_quota_refuses_sync_before_the_adapter_http_stub(self):
        connector_governor.ConnectorGovernor(self.conn).set_limits(
            "github.notifications",
            connector_governor.SYNC_ACTION,
            rpm=1,
            daily=100,
            burst=1,
        )
        opener = ScriptedOpener([github_thread(77)], {})
        with mock.patch.object(
            connectors, "_get_token", return_value={"access_token": SECRET}
        ):
            first = connectors.sync(
                self.conn, "github.notifications", now=NOW, opener=opener
            )
            calls = len(opener.requests)
            with self.assertRaises(errors.EgressDenied) as caught:
                connectors.sync(
                    self.conn, "github.notifications", now=NOW, opener=opener
                )
        self.assertEqual(first["items"], 1)
        self.assertEqual(calls, 1)
        self.assertEqual(caught.exception.code, "egress_denied")
        self.assertEqual(len(opener.requests), 1)

    def test_webhook_verification_uses_the_injected_clock(self):
        adapter = connector_adapter.get_adapter("github.notifications")
        body = json.dumps({"event": "notification", "payload": {"id": 9}}).encode()
        timestamp = int(NOW.timestamp())
        headers = {
            connector_adapter.TIMESTAMP_HEADER: str(timestamp),
            connector_adapter.SIGNATURE_HEADER: connector_conformance.connector_adapter_signature(
                connector_conformance.WEBHOOK_SECRET, body, timestamp
            ),
        }
        ctx = connector_adapter.ConnectorContext(
            connector_id="github.notifications",
            http=lambda *args, **kwargs: {},
            clock=lambda: NOW,
            webhook_secret=connector_conformance.WEBHOOK_SECRET,
        )
        event = adapter.verify_webhook(ctx, headers, body)
        self.assertTrue(event["verified"])
        self.assertEqual(event["event"], "notification")
        with self.assertRaises(errors.DaythreadError) as caught:
            adapter.verify_webhook(ctx, headers, body + b"!")
        self.assertEqual(caught.exception.code, "invalid_signature")

    def test_non_ascii_webhook_headers_raise_mapped_invalid_signature(self):
        adapter = connector_adapter.get_adapter("github.notifications")
        body = json.dumps({"event": "notification", "payload": {"id": 9}}).encode()
        timestamp = int(NOW.timestamp())
        headers = {
            connector_adapter.TIMESTAMP_HEADER: str(timestamp),
            connector_adapter.SIGNATURE_HEADER: connector_conformance.connector_adapter_signature(
                connector_conformance.WEBHOOK_SECRET, body, timestamp
            ),
        }
        ctx = connector_adapter.ConnectorContext(
            connector_id="github.notifications",
            http=lambda *args, **kwargs: {},
            clock=lambda: NOW,
            webhook_secret=connector_conformance.WEBHOOK_SECRET,
        )
        cases = [
            (
                "non-ascii signature",
                {
                    **headers,
                    connector_adapter.SIGNATURE_HEADER: "sha256=\u00e9",
                },
            ),
            (
                "non-ascii decimal timestamp",
                {
                    **headers,
                    connector_adapter.TIMESTAMP_HEADER: "\u0661\u0667\u0669\u0666\u0667\u0663\u0661\u0662\u0660\u0660",
                },
            ),
        ]
        for label, broken in cases:
            with self.subTest(case=label):
                with self.assertRaises(connector_adapter.InvalidWebhookSignature) as caught:
                    adapter.verify_webhook(ctx, broken, body)
                self.assertEqual(caught.exception.code, "invalid_signature")
                self.assertIsInstance(caught.exception, errors.ValidationError)


class ValidateUnchangedTest(unittest.TestCase):
    def test_connector_validate_output_is_unchanged(self):
        root = Path(__file__).resolve().parent.parent
        example = root / "examples" / "connectors" / "echo" / "connector.json"
        code, out, err = run_cli(["connector", "validate", str(example)])
        self.assertEqual(code, 0, err)
        self.assertIn("ok connector.v1 ", out)
        self.assertIn("(example.echo 1.0.0)", out)
        for connector_id in sorted(connectors.REGISTRY):
            manifest = connectors.manifest(connector_id)
            validated, digest = connector_schema.validate(manifest)
            self.assertEqual(validated["id"], connector_id)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()

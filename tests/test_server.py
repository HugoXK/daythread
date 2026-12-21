import io
import json
import re
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import crypto, receipt, runtime
from daythread.db import canonical, connect, init_db, set_setting, utc_now
from daythread.server import ApiServer


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def request(self, method, path, payload=None, auth=True, raw=None):
        headers = {}
        if auth:
            headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if raw is not None:
            data = raw
            headers["Content-Type"] = "application/json"
        elif payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        url = "http://127.0.0.1:{}{}".format(self.server.port, path)
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}

    def request_full(self, method, path, payload=None, auth=True, headers=None):
        request_headers = dict(headers or {})
        if auth:
            request_headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=request_headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return (
                    response.status,
                    json.loads(response.read()),
                    dict(response.headers),
                )
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read()), dict(exc.headers)

    def completed_run(self):
        status, run = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "note.write",
                        "args": {"path": "receipt.md", "content": "hello"},
                    }
                ]
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(run["state"], "completed")
        return run

    def seed_stale_run(self):
        conn = connect(self.db_path)
        try:
            now = utc_now()
            past = (
                datetime.now(timezone.utc) - timedelta(seconds=30)
            ).isoformat()
            conn.execute(
                "INSERT INTO runs(id, intent, tool, args, state, risk, decision, "
                "created_at, updated_at, lease_owner, lease_until) VALUES("
                "'run-stale01', 'crashed', 'note.write', ?, 'running', 'write', "
                "'allow', ?, ?, 'gone:1', ?)",
                (
                    canonical({"path": "a.md", "content": "A"}),
                    now,
                    now,
                    past,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return "run-stale01"

    def test_stale_runs_listing_and_recover_endpoint(self):
        run_id = self.seed_stale_run()
        status, runs = self.request("GET", "/v1/runs?stale=1")
        self.assertEqual(status, 200)
        self.assertEqual([run["id"] for run in runs], [run_id])
        self.assertEqual(runs[0]["lease_owner"], "gone:1")

        status, payload = self.request(
            "POST", "/v1/runs/{}/recover".format(run_id)
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["recovered"])
        self.assertEqual(payload["run"]["state"], "paused")
        self.assertEqual(payload["run"]["fencing_token"], 1)
        self.assertIsNone(payload["run"]["lease_owner"])

        # A live (or already recovered) run is reported, not stolen.
        status, payload = self.request(
            "POST", "/v1/runs/{}/recover".format(run_id)
        )
        self.assertEqual(status, 200)
        self.assertFalse(payload["recovered"])
        self.assertEqual(payload["run"]["state"], "paused")

        status, document = self.request("GET", "/v1/openapi.json")
        self.assertEqual(status, 200)
        self.assertIn("/v1/runs/{id}/recover", document["paths"])
        conn = connect(self.db_path)
        try:
            self.assertEqual(runtime.stale_runs(conn), [])
        finally:
            conn.close()

    def test_health_without_auth(self):
        status, body = self.request("GET", "/v1/health", auth=False)
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_unauthorized(self):
        status, body = self.request("GET", "/v1/facts", auth=False)
        self.assertEqual(status, 401)

    def test_fact_crud(self):
        status, fact = self.request(
            "POST",
            "/v1/facts",
            {"subject_type": "person", "subject_id": "maya", "predicate": "role", "value": "co-founder"},
        )
        self.assertEqual(status, 201)
        status, facts = self.request("GET", "/v1/facts")
        self.assertEqual(status, 200)
        self.assertEqual(len(facts), 1)
        _, _, headers = self.request_full("GET", "/v1/facts/{}".format(fact["id"]))
        etag = next(value for key, value in headers.items() if key.lower() == "etag")
        status, _ = self.request_full(
            "DELETE",
            "/v1/facts/{}".format(fact["id"]),
            headers={"If-Match": etag},
        )[:2]
        self.assertEqual(status, 200)

    def test_run_approval_flow(self):
        status, run = self.request(
            "POST",
            "/v1/runs",
            {"steps": [{"id": "s1", "tool": "note.write", "args": {"path": "a.md", "content": "A"}}]},
        )
        self.assertEqual(status, 201)
        self.assertEqual(run["state"], "completed")

        status, run = self.request(
            "POST",
            "/v1/runs",
            {"steps": [{"id": "s1", "tool": "message.send", "args": {"to": "maya@example.com"}}]},
        )
        self.assertEqual(status, 201)
        self.assertEqual(run["state"], "pending_approval")
        status, approved = self.request("POST", "/v1/runs/{}/approve".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertEqual(approved["state"], "completed")

    def test_invalid_json(self):
        status, body = self.request("POST", "/v1/facts", raw=b"not-json")
        self.assertEqual(status, 400)

    def test_metrics(self):
        status, metrics = self.request("GET", "/v1/metrics")
        self.assertEqual(status, 200)
        self.assertIsInstance(metrics, dict)

    def test_receipt_endpoint_requires_auth(self):
        run = self.completed_run()
        status, body, _ = self.request_full(
            "GET", "/v1/runs/{}/receipt".format(run["id"]), auth=False
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["code"], "unauthorized")
        self.assertNotIn("receipt", body)

    def test_receipt_endpoint_rejects_non_loopback_host(self):
        run = self.completed_run()
        status, body, _ = self.request_full(
            "GET",
            "/v1/runs/{}/receipt".format(run["id"]),
            headers={"Host": "evil.example"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "invalid_host")
        self.assertNotIn("receipt", body)

    def test_receipt_endpoint_unknown_run_is_404_without_internals(self):
        status, body = self.request("GET", "/v1/runs/does-not-exist/receipt")
        self.assertEqual(status, 404)
        text = json.dumps(body)
        self.assertNotIn(str(self.home), text)
        self.assertNotIn("Traceback", text)

    def test_receipt_endpoint_returns_cli_json_and_verified(self):
        run = self.completed_run()
        status, body, headers = self.request_full(
            "GET",
            "/v1/runs/{}/receipt".format(run["id"]),
            headers={"X-Request-Id": "req-receipt-1"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Request-Id"), "req-receipt-1")
        self.assertIs(body["verified"], True)
        conn = connect(self.db_path)
        try:
            expected = json.loads(
                receipt.to_json(receipt.build_receipt(conn, run["id"]))
            )
        finally:
            conn.close()
        self.assertEqual(body["receipt"], expected)
        self.assertTrue(receipt.verify_receipt(body["receipt"])["ok"])

    def test_receipt_endpoint_marks_tampered_ledger_unverified(self):
        run = self.completed_run()
        conn = connect(self.db_path)
        conn.execute(
            "UPDATE run_steps SET payload = ? WHERE run_id = ? AND kind = 'executed'",
            ('{"tampered":true}', run["id"]),
        )
        conn.commit()
        conn.close()
        status, body = self.request("GET", "/v1/runs/{}/receipt".format(run["id"]))
        self.assertEqual(status, 200)
        self.assertIs(body["verified"], False)

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_prometheus_webhook_gauges(self):
        conn = connect(self.db_path)
        try:
            from daythread import webhook as webhook_module

            webhook_module.create_subscription(conn, self.home, "demo")
            webhook_module.ingest(conn, "demo", {"id": "e1"}, dedupe_key="e1")
        finally:
            conn.close()
        headers = {"Authorization": "Bearer {}".format(self.token)}
        request = urllib.request.Request(
            "http://127.0.0.1:{}/metrics".format(self.server.port), headers=headers
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            text = response.read().decode("utf-8")
        self.assertIn('daythread_webhook_subscriptions{status="active"} 1', text)
        self.assertIn('daythread_webhook_subscriptions{status="paused"} 0', text)
        self.assertIn("daythread_webhook_events_24h 1", text)

    def _auto_freeze(self, observed=4):
        from daythread import controls, obs

        conn = connect(self.db_path)
        try:
            for index in range(observed):
                obs.audit(
                    conn,
                    "breaker.opened",
                    actor="system",
                    target="tool-2",
                    detail={"tool": "tool-2"},
                )
            conn.commit()
            controls.auto_freeze(conn, "breaker_storm", observed)
            conn.commit()
        finally:
            conn.close()

    def _metrics_text(self):
        headers = {"Authorization": "Bearer {}".format(self.token)}
        request = urllib.request.Request(
            "http://127.0.0.1:{}/metrics".format(self.server.port), headers=headers
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.read().decode("utf-8")

    def _set_flag(self, name, enabled):
        from daythread import controls

        conn = connect(self.db_path)
        try:
            controls.set_flag(conn, name, enabled)
            conn.commit()
        finally:
            conn.close()

    def test_health_exposes_auto_freeze_additively(self):
        status, before = self.request("GET", "/v1/health")
        self.assertEqual(status, 200)
        self.assertIsNone(before["controls"]["auto_freeze"]["last"])
        self.assertEqual(before["controls"]["auto_freeze"]["armed"][0]["observed"], 0)
        for key in ("safe_mode", "frozen", "freezes", "flags"):
            self.assertIn(key, before["controls"])

        self._auto_freeze(4)
        status, after = self.request("GET", "/v1/health")
        self.assertEqual(status, 200)
        auto = after["controls"]["auto_freeze"]
        self.assertEqual(auto["last"]["trigger"], "breaker_storm")
        self.assertGreaterEqual(auto["last"]["observed"], auto["last"]["threshold"])
        self.assertTrue(auto["last"]["active"])
        self.assertEqual(auto["last"]["threshold"], 3)
        self.assertEqual(auto["last"]["window_seconds"], 300)
        self.assertEqual(auto["armed"][0]["observed"], 4)
        self.assertEqual(after["controls"]["frozen"], ["external"])

    def test_health_after_unfreeze_keeps_the_record_inactive(self):
        from daythread import controls

        self._auto_freeze(3)
        conn = connect(self.db_path)
        try:
            controls.unfreeze(conn, "all")
            conn.commit()
        finally:
            conn.close()
        status, body = self.request("GET", "/v1/health")
        self.assertEqual(status, 200)
        self.assertFalse(body["controls"]["auto_freeze"]["last"]["active"])
        self.assertEqual(body["controls"]["frozen"], [])

    def test_health_survives_an_unreadable_controls_store(self):
        conn = connect(self.db_path)
        try:
            conn.execute("ALTER TABLE freezes DROP COLUMN cleared_by")
            conn.commit()
        finally:
            conn.close()
        status, body = self.request("GET", "/v1/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["controls"]["safe_mode"])
        self.assertIn("error", body["controls"])
        self.assertEqual(body["controls"]["auto_freeze"], {"armed": [], "last": None})

    def _corrupt_auto_freeze_detail(self, values):
        conn = connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT detail FROM audit WHERE action = 'ops.auto_freeze' "
                "ORDER BY ts DESC"
            ).fetchone()
            detail = json.loads(row[0])
            detail.update(values)
            conn.execute(
                "UPDATE audit SET detail = ? WHERE action = 'ops.auto_freeze'",
                (json.dumps(detail),),
            )
            conn.commit()
        finally:
            conn.close()

    def test_health_keeps_the_controls_document_with_a_malformed_detail(self):
        # #406 F1: a present-but-mistyped detail is not a store fault.  The
        # document keeps its real values and the episode falls back to settings.
        self._auto_freeze(4)
        self._corrupt_auto_freeze_detail(
            {"observed": "seven", "threshold": None, "window_seconds": [300]}
        )
        status, body = self.request("GET", "/v1/health")
        self.assertEqual(status, 200)
        self.assertNotIn("error", body["controls"])
        self.assertEqual(body["controls"]["frozen"], ["external"])
        last = body["controls"]["auto_freeze"]["last"]
        self.assertEqual(last["trigger"], "breaker_storm")
        self.assertEqual(last["observed"], 0)
        self.assertEqual(last["threshold"], 3)
        self.assertEqual(last["window_seconds"], 300)
        self.assertTrue(last["active"])

    def test_metrics_survive_a_malformed_auto_freeze_detail(self):
        self._auto_freeze(4)
        self._corrupt_auto_freeze_detail({"threshold": {"not": "an int"}})
        text = self._metrics_text()
        self.assertIn('daythread_auto_freeze_total{trigger="breaker_storm"} 1', text)
        self.assertIn('daythread_auto_freeze_active{trigger="breaker_storm"} 1', text)
        self.assertIn("daythread_safe_mode 0", text)
        self.assertNotIn("Traceback", text)

    def test_metrics_export_flags_and_auto_freeze_families(self):
        from daythread import controls

        text = self._metrics_text()
        for name in sorted(controls.FLAG_DEFAULTS):
            self.assertIn('daythread_flag{{name="{}"}} 0'.format(name), text)
        self.assertIn('daythread_auto_freeze_total{trigger="breaker_storm"} 0', text)
        self.assertIn('daythread_auto_freeze_active{trigger="breaker_storm"} 0', text)

        self._auto_freeze(4)
        text = self._metrics_text()
        self.assertIn('daythread_auto_freeze_total{trigger="breaker_storm"} 1', text)
        self.assertIn('daythread_auto_freeze_active{trigger="breaker_storm"} 1', text)

        conn = connect(self.db_path)
        try:
            controls.auto_freeze(conn, "breaker_storm", 9)
            conn.commit()
            controls.unfreeze(conn, "all")
            conn.commit()
        finally:
            conn.close()
        text = self._metrics_text()
        self.assertIn('daythread_auto_freeze_total{trigger="breaker_storm"} 1', text)
        self.assertIn('daythread_auto_freeze_active{trigger="breaker_storm"} 0', text)

    def test_metrics_flag_labels_stay_bounded_to_the_documented_names(self):
        from daythread import controls

        self._set_flag("local_model", True)
        text = self._metrics_text()
        self.assertIn('daythread_flag{name="local_model"} 1', text)
        names = set(re.findall(r'daythread_flag\{name="([^"]+)"\}', text))
        self.assertEqual(names, set(controls.FLAG_DEFAULTS))

    def test_metrics_surface_is_still_reachable_with_an_unreadable_store(self):
        conn = connect(self.db_path)
        try:
            conn.execute("ALTER TABLE freezes DROP COLUMN cleared_by")
            conn.commit()
        finally:
            conn.close()
        text = self._metrics_text()
        self.assertIn("daythread_safe_mode 1", text)
        self.assertIn('daythread_auto_freeze_total{trigger="breaker_storm"} 0', text)
        self.assertNotIn("Traceback", text)

    def test_run_preview_redacts_a_secret_in_the_plan(self):
        # #358 F3: the read surfaces must not render the raw plan an approver
        # sees; only the stored row execution reads keeps the secret.
        secret = "AKIAIOSFODNN7EXAMPLE"
        status, created = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "nobody@unknown.example",
                            "subject": "Deck",
                            "body": "token {}".format(secret),
                        },
                    }
                ],
                "force_approval": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(created["state"], "pending_approval")
        self.assertNotIn(secret, json.dumps(created))
        status, shown = self.request("GET", "/v1/runs/{}".format(created["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(secret, json.dumps(shown))
        self.assertIn(
            "[REDACTED:aws_access_key]", shown["plan"]["steps"][0]["args"]["body"]
        )
        # The recipient stays readable so the approver can judge the action.
        self.assertEqual(shown["plan"]["steps"][0]["args"]["to"], "nobody@unknown.example")
        conn = connect(self.db_path)
        try:
            raw = runtime.get_run(conn, created["id"])
        finally:
            conn.close()
        self.assertIn(secret, raw["plan"]["steps"][0]["args"]["body"])

    def test_run_preview_masks_a_secret_mapping_key(self):
        # Reviewer 1 at 869eba5d: the API shares `display_run`, and a secret
        # used as a mapping key survived the value-only redactor.
        secret = "AKIAIOSFODNN7EXAMPLE"
        status, created = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "nobody@unknown.example",
                            "subject": "Deck",
                            "body": {secret: "v"},
                        },
                    }
                ],
                "force_approval": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertNotIn(secret, json.dumps(created))
        status, shown = self.request("GET", "/v1/runs/{}".format(created["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(secret, json.dumps(shown))
        self.assertEqual(
            shown["plan"]["steps"][0]["args"]["body"],
            {"[REDACTED:aws_access_key]": "v"},
        )
        self.assertIn(
            "aws_access_key", [item["kind"] for item in shown["findings"]]
        )

    def test_key_named_secret_in_the_approval_binding_is_redacted_on_read(self):
        # Reviewer repro at d1de25c: `diff_json` is a JSON string, so handing
        # it to the text redactor skipped the key-name rule and a credential
        # such as `password` survived even though the plan masked it.
        credential = "hunter2-not-a-pattern"
        status, created = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "nobody@unknown.example",
                            "subject": "Deck",
                            "password": credential,
                        },
                    }
                ],
                "force_approval": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(created["state"], "pending_approval")
        self.assertEqual(
            created["plan"]["steps"][0]["args"]["password"], "[redacted]"
        )
        self.assertNotIn(credential, created["approvals"][0]["diff_json"])
        self.assertIn("[redacted]", created["approvals"][0]["diff_json"])
        status, shown = self.request("GET", "/v1/runs/{}".format(created["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(credential, json.dumps(shown))
        conn = connect(self.db_path)
        try:
            raw = runtime.get_run(conn, created["id"])
        finally:
            conn.close()
        # The binding text execution compares against stays raw.
        self.assertIn(credential, raw["approvals"][0]["diff_json"])

    def test_run_list_redacts_a_key_named_secret_in_the_plan(self):
        # Reviewer 1 at 280591f: `list_runs` keeps `plan` as the stored JSON
        # string and `display_run` only redacted a dict plan, so the list
        # endpoint returned `"password":"hunter2-not-a-pattern"` verbatim.
        credential = "hunter2-not-a-pattern"
        status, created = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "nobody@unknown.example",
                            "subject": "Deck",
                            "password": credential,
                        },
                    }
                ],
                "force_approval": True,
            },
        )
        self.assertEqual(status, 201)
        status, listed = self.request("GET", "/v1/runs")
        self.assertEqual(status, 200)
        self.assertNotIn(credential, json.dumps(listed))
        row = next(item for item in listed if item["id"] == created["id"])
        self.assertIsInstance(row["plan"], str)
        self.assertIn("[redacted]", row["plan"])

    def test_escaped_json_credential_in_a_step_argument_is_redacted(self):
        # Review Lead at 280591f: the stored DLP preview carries the arguments
        # as an escaped JSON string (`\"password\": \"...\"`), which the
        # read-time text rules did not match, so the preview leaked it on
        # create and on read.
        credential = "hunter3-not-a-pattern"
        status, created = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "nobody@unknown.example",
                            "subject": "Deck",
                            "note": json.dumps({"password": credential}),
                        },
                    }
                ],
                "force_approval": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertNotIn(credential, json.dumps(created))
        status, shown = self.request("GET", "/v1/runs/{}".format(created["id"]))
        self.assertEqual(status, 200)
        self.assertNotIn(credential, json.dumps(shown))
        conn = connect(self.db_path)
        try:
            raw = runtime.get_run(conn, created["id"])
        finally:
            conn.close()
        self.assertIn(credential, json.dumps(raw["steps"]))
        self.assertEqual(
            raw["plan"]["steps"][0]["args"]["note"],
            json.dumps({"password": credential}),
        )

    def test_explicit_intent_free_text_redacts_key_named_values(self):
        # Review Lead minor 2/3 at 280591f: free text only masked the exact
        # `key=value` spelling, so `client_secret=` and `password: value`
        # survived a caller-supplied intent.
        credential = "hunter5-not-a-pattern"
        status, created = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {"to": "nobody@unknown.example", "subject": "Deck"},
                    }
                ],
                "intent": "send with client_secret=cs-9f8e7d and password: {}".format(
                    credential
                ),
                "force_approval": True,
            },
        )
        self.assertEqual(status, 201)
        self.assertNotIn(credential, created["intent"])
        self.assertNotIn("cs-9f8e7d", created["intent"])
        self.assertIn("client_secret=[redacted]", created["intent"])
        self.assertIn("password: [redacted]", created["intent"])


    def test_today_endpoint_redacts_the_pending_run_row(self):
        # Lead at c04de7b: `GET /v1/today` returned the brief payload with the
        # pending run rows raw, so the same credential the run endpoints mask
        # came back through the brief door.
        credential = "hunter2-not-a-pattern"
        secret = "AKIAIOSFODNN7EXAMPLE"
        status, created = self.request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {
                            "to": "nobody@unknown.example",
                            "subject": "Deck",
                            "body": "token {}".format(secret),
                            "password": credential,
                        },
                    }
                ],
                "force_approval": True,
            },
        )
        self.assertEqual(status, 201)
        status, today = self.request("GET", "/v1/today")
        self.assertEqual(status, 200)
        rendered = json.dumps(today)
        self.assertNotIn(credential, rendered)
        self.assertNotIn(secret, rendered)
        self.assertIn("password=[redacted]", rendered)
        conn = connect(self.db_path)
        try:
            raw = runtime.get_run(conn, created["id"])
        finally:
            conn.close()
        self.assertEqual(raw["args"]["password"], credential)

    def test_models_route_returns_decision_without_provider_call(self):
        conn = connect(self.db_path)
        try:
            events_before = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            audit_before = conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'model.completed'"
            ).fetchone()[0]
        finally:
            conn.close()
        with mock.patch(
            "daythread.net.fetch", side_effect=AssertionError("provider call")
        ):
            status, decision = self.request("GET", "/v1/models/route?task=brief")
        self.assertEqual(status, 200)
        self.assertEqual(decision["task"], "brief")
        self.assertIsInstance(decision["candidates"], list)
        self.assertEqual(decision["fallback"], "static-chain")
        for key in (
            "degraded",
            "degraded_reason",
            "spent_today_tokens",
            "budget_tokens",
        ):
            self.assertIn(key, decision)
        conn = connect(self.db_path)
        try:
            events_after = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            audit_after = conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'model.completed'"
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(events_after, events_before)
        self.assertEqual(audit_after, audit_before)

    def test_models_route_requires_task_and_valid_sensitivity(self):
        status, body = self.request("GET", "/v1/models/route")
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")
        self.assertIn("task", body["detail"])

        status, body = self.request("GET", "/v1/models/route?task=")
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")
        self.assertIn("task", body["detail"])

        status, body = self.request("GET", "/v1/models/route?task=nope")
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")
        self.assertIn("nope", body["detail"])
        for task in ("chat", "brief", "extract", "plan", "classify"):
            self.assertIn(task, body["detail"])

        status, body = self.request(
            "GET", "/v1/models/route?task=brief&sensitivity=secretly"
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")
        self.assertIn("sensitivity", body["detail"])
        self.assertIn("secretly", body["detail"])
        for partition in ("normal", "pii", "health", "secret"):
            self.assertIn(partition, body["detail"])

    def test_models_route_selected_candidate_matches_cli_decision(self):
        from daythread.cli import main

        conn = connect(self.db_path)
        try:
            set_setting(
                conn,
                "model.routes",
                json.dumps(
                    {
                        "routes": [
                            {
                                "task": "brief",
                                "provider": "local.echo",
                                "model": "echo-1",
                                "priority": 1,
                                "weight": 2.0,
                                "local_only": False,
                                "max_cost": 0.0,
                                "max_latency_ms": 500,
                            }
                        ]
                    }
                ),
            )
        finally:
            conn.close()
        status, decision = self.request("GET", "/v1/models/route?task=brief")
        self.assertEqual(status, 200)
        selected = [item for item in decision["candidates"] if item["selected"]]
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["provider"], "local.echo")
        self.assertEqual(selected[0]["model"], "echo-1")
        self.assertTrue(selected[0]["reason"])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(
                [
                    "--home",
                    str(self.home),
                    "--db",
                    str(self.db_path),
                    "model",
                    "route",
                    "--task",
                    "brief",
                    "--json",
                ]
            )
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(json.loads(out.getvalue()), decision)

    def test_models_route_is_listed_in_openapi(self):
        status, document = self.request("GET", "/v1/openapi.json")
        self.assertEqual(status, 200)
        operation = document["paths"]["/v1/models/route"]["get"]
        self.assertTrue(operation["summary"])
        parameters = {item["name"]: item for item in operation["parameters"]}
        self.assertTrue(parameters["task"]["required"])
        self.assertEqual(
            parameters["task"]["schema"]["enum"],
            ["chat", "brief", "extract", "plan", "classify"],
        )
        self.assertFalse(parameters["sensitivity"].get("required", False))
        self.assertEqual(
            parameters["sensitivity"]["schema"]["enum"],
            ["normal", "pii", "health", "secret"],
        )
        self.assertEqual(parameters["sensitivity"]["schema"]["default"], "normal")


class AuthFailureAuditTest(unittest.TestCase):
    """#407: rejected credentials persist one row, and never the credential."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def _post(self, path, body, headers):
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code

    def _rows(self, action):
        conn = connect(self.db_path)
        try:
            return conn.execute(
                "SELECT target, detail, actor FROM audit WHERE action = ?", (action,)
            ).fetchall()
        finally:
            conn.close()

    def test_a_rejected_bearer_leaves_one_row_without_the_token(self):
        request = urllib.request.Request(
            "http://127.0.0.1:{}/v1/runs".format(self.server.port),
            headers={"Authorization": "Bearer wrong-token-value"},
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 401)
        rows = self._rows("ops.auth_failed")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "api")
        self.assertEqual(rows[0]["actor"], "system")
        self.assertIn("unauthorized", rows[0]["detail"])
        self.assertNotIn("wrong-token-value", rows[0]["detail"])

    def _subscribe(self, source="demo", secret="s3cret"):
        from daythread import webhook as webhook_module

        conn = connect(self.db_path)
        try:
            webhook_module.create_subscription(conn, self.home, source, secret=secret)
            conn.commit()
        finally:
            conn.close()

    def test_a_rejected_signature_leaves_one_row_with_the_source(self):
        self._subscribe()
        body = b'{"id": "x"}'
        timestamp = str(int(time.time()))
        status = self._post(
            "/v1/webhooks/demo",
            body,
            {
                "Content-Type": "application/json",
                "X-Daythread-Timestamp": timestamp,
                "X-Daythread-Signature": "sha256=deadbeef",
            },
        )
        self.assertEqual(status, 401)
        rows = self._rows("ops.auth_failed")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "webhook:demo")
        self.assertIn("invalid_signature", rows[0]["detail"])
        self.assertNotIn("s3cret", rows[0]["detail"])

    def test_a_valid_delivery_writes_only_webhook_ingested(self):
        from daythread import webhook as webhook_module

        self._subscribe()
        body = b'{"id": "x"}'
        signed = webhook_module.sign("s3cret", body)
        status = self._post(
            "/v1/webhooks/demo",
            body,
            {
                "Content-Type": "application/json",
                "X-Daythread-Timestamp": signed["timestamp"],
                "X-Daythread-Signature": signed["signature"],
            },
        )
        self.assertEqual(status, 202)
        self.assertEqual(self._rows("ops.auth_failed"), [])
        self.assertEqual(len(self._rows("webhook.ingested")), 1)


class ProactivityWindowsApiTest(unittest.TestCase):
    """#717: HTTP routes for quiet windows and travel periods."""

    QUIET = "/v1/proactivity/quiet_windows"
    TRAVEL = "/v1/proactivity/travel_periods"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def request(self, method, path, payload=None, auth=True, raw=None):
        headers = {}
        if auth:
            headers["Authorization"] = "Bearer {}".format(self.token)
        data = None
        if raw is not None:
            data = raw
        elif payload is not None:
            data = json.dumps(payload).encode("utf-8")
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=data,
            method=method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}

    def _quiet_payload(self, **overrides):
        payload = {
            "start": "2026-12-20T09:00",
            "end": "2026-12-20T11:00",
            "timezone": "America/New_York",
            "reason": "deep work",
        }
        payload.update(overrides)
        return payload

    def _travel_payload(self, **overrides):
        payload = {
            "start_date": "2026-12-21",
            "end_date": "2026-12-24",
            "timezone": "Asia/Tokyo",
        }
        payload.update(overrides)
        return payload

    def _assert_validation_problem(self, method, path, field, value=None, **request_kwargs):
        status, problem = self.request(method, path, **request_kwargs)
        self.assertEqual(status, 400, problem)
        self.assertEqual(problem["code"], "validation_error")
        self.assertIn(field, problem["detail"])
        if value is not None:
            self.assertIn(value, problem["detail"])
        return problem

    def test_quiet_windows_post_get_roundtrip(self):
        status, items = self.request("GET", self.QUIET)
        self.assertEqual(status, 200)
        self.assertEqual(items, [])

        status, item = self.request("POST", self.QUIET, self._quiet_payload())
        self.assertEqual(status, 201)
        self.assertIsInstance(item["id"], str)
        self.assertTrue(item["id"])
        self.assertEqual(
            item,
            {
                "id": item["id"],
                "start_utc": "2026-12-20T14:00:00Z",
                "end_utc": "2026-12-20T16:00:00Z",
                "timezone": "America/New_York",
                "reason": "deep work",
            },
        )
        status, items = self.request("GET", self.QUIET)
        self.assertEqual(status, 200)
        self.assertEqual(items, [item])

    def test_travel_periods_post_get_roundtrip(self):
        status, items = self.request("GET", self.TRAVEL)
        self.assertEqual(status, 200)
        self.assertEqual(items, [])

        status, item = self.request("POST", self.TRAVEL, self._travel_payload())
        self.assertEqual(status, 201)
        self.assertIsInstance(item["id"], str)
        self.assertTrue(item["id"])
        self.assertEqual(
            item,
            {
                "id": item["id"],
                "start_date": "2026-12-21",
                "end_date": "2026-12-24",
                "timezone": "Asia/Tokyo",
            },
        )
        status, items = self.request("GET", self.TRAVEL)
        self.assertEqual(status, 200)
        self.assertEqual(items, [item])

    def test_quiet_window_validation_errors_return_400(self):
        cases = []
        for field in ("start", "end", "timezone", "reason"):
            missing = self._quiet_payload()
            del missing[field]
            cases.append(({"payload": missing}, field, None))
            cases.append(({"payload": self._quiet_payload(**{field: "   "})}, field, None))
            cases.append(({"payload": self._quiet_payload(**{field: 7})}, field, None))
        cases.append(
            ({"payload": self._quiet_payload(timezone="Mars/Olympus")}, "timezone", "Mars/Olympus")
        )
        cases.append(
            ({"payload": self._quiet_payload(start="not-a-datetime")}, "start", "not-a-datetime")
        )
        cases.append(
            ({"payload": self._quiet_payload(end="not-a-datetime")}, "end", "not-a-datetime")
        )
        cases.append(({"payload": self._quiet_payload(end="2026-12-20T09:00")}, "end", None))
        cases.append(({"payload": self._quiet_payload(reason="x" * 501)}, "reason", "500"))
        for kwargs, field, value in cases:
            problem = self._assert_validation_problem("POST", self.QUIET, field, value, **kwargs)
            self.assertNotIn("local_start", problem["detail"])
            self.assertNotIn("local_end", problem["detail"])
            status, items = self.request("GET", self.QUIET)
            self.assertEqual(status, 200)
            self.assertEqual(items, [])
        self._assert_validation_problem("POST", self.QUIET, "object", raw=b"[]")

    def test_travel_period_validation_errors_return_400(self):
        cases = []
        for field in ("start_date", "end_date", "timezone"):
            missing = self._travel_payload()
            del missing[field]
            cases.append(({"payload": missing}, field, None))
            cases.append(({"payload": self._travel_payload(**{field: "   "})}, field, None))
            cases.append(({"payload": self._travel_payload(**{field: 7})}, field, None))
        cases.append(
            ({"payload": self._travel_payload(timezone="Mars/Olympus")}, "timezone", "Mars/Olympus")
        )
        cases.append(
            ({"payload": self._travel_payload(start_date="2026-13-01")}, "start_date", "2026-13-01")
        )
        cases.append(
            (
                {"payload": self._travel_payload(start_date="2026-12-24", end_date="2026-12-21")},
                "end_date",
                "2026-12-21",
            )
        )
        for kwargs, field, value in cases:
            self._assert_validation_problem("POST", self.TRAVEL, field, value, **kwargs)
            status, items = self.request("GET", self.TRAVEL)
            self.assertEqual(status, 200)
            self.assertEqual(items, [])
        self._assert_validation_problem("POST", self.TRAVEL, "object", raw=b"[]")

    def test_proactivity_window_routes_listed_in_openapi(self):
        status, document = self.request("GET", "/v1/openapi.json")
        self.assertEqual(status, 200)
        for route in (self.QUIET, self.TRAVEL):
            self.assertIn(route, document["paths"])
            for method in ("get", "post"):
                self.assertIn(method, document["paths"][route])
                self.assertTrue(document["paths"][route][method]["summary"])
        for method, path, payload in (
            ("GET", self.QUIET, None),
            ("POST", self.QUIET, self._quiet_payload()),
            ("GET", self.TRAVEL, None),
            ("POST", self.TRAVEL, self._travel_payload()),
        ):
            status, _ = self.request(method, path, payload=payload, auth=False)
            self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()

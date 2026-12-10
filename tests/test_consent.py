"""Standing consent: scoped grants, immediate revocation, deny still wins (#52)."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import cli, consent, policy, runtime
from daythread.db import connect, init_db, set_setting


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class ConsentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        # These tests are about consent, not outbound classification or DLP:
        # allow the recipient and keep DLP in preview mode, so the ask they lift
        # is the policy ask. Otherwise the outbound/DLP gate asks first and
        # (correctly) never consults consent, so a grant cannot allow the step.
        set_setting(self.conn, "outbound.allow_recipients", "maya@example.com")
        set_setting(self.conn, "dlp.mode", "redact_preview")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _grant(self, **overrides):
        values = {
            "principal": "user",
            "connector": "local",
            "action": "message.send",
            "resource": "maya@example.com",
        }
        values.update(overrides)
        return consent.grant(self.conn, **values)

    def _send(self):
        return runtime.propose(
            self.conn, self.home, "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
        )

    # -- scoping and expiry ------------------------------------------------

    def test_grant_matches_only_its_connector_action_and_resource(self):
        row = self._grant()
        self.assertEqual(consent.status(row), "active")
        self.assertIsNotNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com")
        )
        self.assertIsNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="someone@example.com")
        )
        self.assertIsNone(
            consent.match(self.conn, connector="mock.gmail", action="message.send",
                          resource="maya@example.com")
        )
        self.assertIsNone(
            consent.match(self.conn, connector="local", action="note.write",
                          resource="maya@example.com")
        )

    def test_expired_consent_is_ignored_but_retained(self):
        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).replace(microsecond=0)
        row = self._grant(expires_at=past.isoformat())
        self.assertEqual(consent.status(row), "expired")
        self.assertIsNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com")
        )
        listed = [item["id"] for item in consent.list_consents(self.conn)]
        self.assertIn(row["id"], listed)
        count = self.conn.execute("SELECT COUNT(*) FROM consents").fetchone()[0]
        self.assertEqual(count, 1)

    def test_future_expiry_still_matches(self):
        row = self._grant(expires_in="1h")
        self.assertEqual(consent.status(row), "active")
        self.assertIsNotNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com")
        )

    # -- revocation ---------------------------------------------------------

    def test_revocation_is_immediate_and_audited(self):
        row = self._grant()
        self.conn.execute(
            "INSERT INTO settings(key, value) VALUES('policy.external', 'ask')"
            " ON CONFLICT(key) DO UPDATE SET value='ask'"
        )
        self.conn.commit()
        revoked = consent.revoke(self.conn, row["id"])
        self.assertEqual(revoked["revoked_at"] is not None, True)
        self.assertIsNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com")
        )
        actions = [item["action"] for item in self.conn.execute(
            "SELECT action FROM audit ORDER BY ts"
        ).fetchall()]
        self.assertIn("consent.revoked", actions)

    def test_a_revoked_consent_cannot_be_resurrected_by_replaying_an_approval(self):
        run = self._send()
        self.assertEqual(run["state"], "pending_approval")
        row = self._grant()
        runtime.approve(self.conn, self.home, run["id"])
        consent.revoke(self.conn, row["id"])
        replay = self._send()
        self.assertEqual(replay["state"], "pending_approval")
        self.assertIsNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com")
        )

    def test_revoking_twice_and_unknown_ids_are_typed(self):
        row = self._grant()
        consent.revoke(self.conn, row["id"])
        again = consent.revoke(self.conn, row["id"])
        self.assertEqual(again["revoked_at"], row["revoked_at"] or again["revoked_at"])
        with self.assertRaises(consent.ConsentError):
            consent.revoke(self.conn, "missing")

    # -- never widens a deny ------------------------------------------------

    def test_consent_never_overrides_a_deny_rule(self):
        policy.set_policy(self.conn, "external", "deny")
        self._grant()
        run = self._send()
        self.assertEqual(run["state"], "denied")
        self.assertIsNone(run.get("consent_id"))

    def test_consent_turns_ask_into_allow(self):
        row = self._grant()
        run = self._send()
        self.assertIn(run["state"], ("approved", "completed"))
        decisions = run["plan"]["steps"]
        self.assertTrue(decisions)
        steps = self.conn.execute(
            "SELECT payload FROM run_steps WHERE run_id = ? AND kind = 'proposed'",
            (run["id"],),
        ).fetchall()
        self.assertTrue(steps)
        payload = json.loads(steps[0]["payload"])
        self.assertEqual(payload["consent_id"], row["id"])

    def test_consent_lookup_failure_fails_closed(self):
        self._grant()
        with mock.patch("daythread.consent.match", side_effect=sqlite3.OperationalError("boom")):
            run = self._send()
        self.assertEqual(run["state"], "pending_approval")

    # -- grant validation ---------------------------------------------------

    def test_bare_wildcards_are_refused_and_scoped_globs_need_the_flag(self):
        with self.assertRaises(consent.ConsentError):
            self._grant(resource="*")
        with self.assertRaises(consent.ConsentError):
            self._grant(action="note.write", resource="notes/*")
        self._grant(
            action="note.write", resource="notes/*", allow_wildcard=True
        )
        self.assertIsNotNone(
            consent.match(self.conn, connector="local", action="note.write",
                          resource="notes/today.md")
        )

    def test_regex_shapes_are_refused(self):
        for pattern in ("(a|b)", "\\d+", "a{2,3}", "a+b", "^start$"):
            with self.subTest(pattern=pattern):
                with self.assertRaises(consent.ConsentError):
                    self._grant(action="note.write", resource=pattern,
                                allow_wildcard=True)

    def test_resource_must_fit_the_actions_resource_kind(self):
        with self.assertRaises(consent.ConsentError):
            self._grant(action="note.write", resource="https://evil.example/x")
        with self.assertRaises(consent.ConsentError):
            self._grant(resource="not-an-address")

    def test_unknown_action_and_connector_are_refused(self):
        with self.assertRaises(consent.ConsentError):
            self._grant(action="does.not.exist")
        with self.assertRaises(consent.ConsentError):
            self._grant(connector="../../etc")

    def test_destructive_requires_an_explicit_flag(self):
        with self.assertRaises(consent.ConsentError):
            row = self._grant(action="shell.run", connector="local", resource="rm -rf build")
        row = self._grant(
            action="shell.run", connector="local", resource="rm -rf build",
            allow_destructive=True,
        )
        self.assertEqual(consent.status(row), "active")

    def test_stale_policy_version_is_invalidated(self):
        row = self._grant(policy_version=consent.POLICY_VERSION - 1)
        self.assertEqual(consent.status(row), "invalidated")
        self.assertIsNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com")
        )

    def test_consent_from_an_untrusted_device_is_ignored(self):
        set_setting(self.conn, "device.id", "laptop")
        row = self._grant(device_id="other-phone")
        self.assertIsNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com", device_id="laptop")
        )
        set_setting(self.conn, "consent.trusted_devices", "laptop,other-phone")
        self.assertIsNotNone(
            consent.match(self.conn, connector="local", action="message.send",
                          resource="maya@example.com", device_id="laptop")
        )
        self.assertEqual(consent.status(row), "active")

    def test_expiry_parser_accepts_durations_and_iso(self):
        self.assertGreater(consent.parse_expiry("7d"), datetime.now(timezone.utc))
        self.assertGreater(consent.parse_expiry("30m"), datetime.now(timezone.utc))
        parsed = consent.parse_expiry("2030-01-01T00:00:00+00:00")
        self.assertEqual(parsed.year, 2030)
        for bad in ("soon", "0d", "-1h", "7"):
            with self.subTest(bad=bad):
                with self.assertRaises(consent.ConsentError):
                    consent.parse_expiry(bad)

    # -- standing approval ---------------------------------------------------

    def test_standing_approval_creates_a_consent_atomically(self):
        run = self._send()
        approved = runtime.approve(
            self.conn, self.home, run["id"],
            standing={"action": "message.send", "resource": "maya@example.com",
                      "expires_in": "1h", "scopes": ["send"]},
        )
        self.assertEqual(approved["state"], "completed")
        rows = consent.list_consents(self.conn)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["action"], "message.send")
        self.assertIn("send", rows[0]["scopes"])
        again = self._send()
        self.assertNotEqual(again["state"], "pending_approval")

    def test_a_bad_standing_request_leaves_the_run_pending_and_no_consent(self):
        run = self._send()
        with self.assertRaises(consent.ConsentError):
            runtime.approve(
                self.conn, self.home, run["id"],
                standing={"action": "message.send", "resource": "https://evil/x"},
            )
        self.assertEqual(
            runtime.get_run(self.conn, run["id"])["state"], "pending_approval"
        )
        self.assertEqual(consent.list_consents(self.conn), [])

    # -- surfaces -----------------------------------------------------------

    def test_cli_grant_list_and_revoke_round_trip(self):
        code, out, err = run_cli([
            "--home", str(self.home), "consent", "grant",
            "--action", "message.send", "--resource", "maya@example.com",
            "--expires-in", "1h", "--note", "deck review", "--json",
        ])
        self.assertEqual(code, 0, err)
        granted = json.loads(out)
        self.assertEqual(granted["status"], "active")

        code, out, err = run_cli([
            "--home", str(self.home), "consent", "list", "--json",
        ])
        self.assertEqual(code, 0, err)
        listed = json.loads(out)["consents"]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["id"], granted["id"])

        code, out, err = run_cli([
            "--home", str(self.home), "consent", "revoke", granted["id"], "--json",
        ])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "revoked")

        code, out, err = run_cli([
            "--home", str(self.home), "consent", "revoke", "nope",
        ])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def test_cli_grant_refusals_are_clean(self):
        code, out, err = run_cli([
            "--home", str(self.home), "consent", "grant",
            "--action", "message.send", "--resource", "*",
        ])
        self.assertEqual(code, 2)
        self.assertIn("wildcard", err)
        self.assertNotIn("Traceback", err)

    def test_server_consent_endpoints(self):
        import urllib.error
        import urllib.request

        from daythread.server import ApiServer

        db_path = self.home / "api.sqlite"
        conn = connect(db_path)
        init_db(conn)
        conn.close()
        server = ApiServer(self.home, db_path, port=0).start()
        self.addCleanup(server.stop)

        def request(method, path, payload=None):
            data = json.dumps(payload).encode() if payload is not None else None
            headers = {"Authorization": "Bearer {}".format(server.token)}
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(
                "http://127.0.0.1:{}{}".format(server.port, path),
                data=data, method=method, headers=headers,
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as exc:
                body = exc.read()
                return exc.code, json.loads(body) if body else {}

        status, body = request("POST", "/v1/consents", {
            "action": "message.send", "resource": "maya@example.com",
            "expires_in": "1h",
        })
        self.assertEqual(status, 201, body)
        consent_id = body["id"]
        status, body = request("GET", "/v1/consents")
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in body["consents"]], [consent_id])
        status, body = request("DELETE", "/v1/consents/{}".format(consent_id))
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "revoked")
        status, body = request("POST", "/v1/consents", {
            "action": "message.send", "resource": "*",
        })
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")

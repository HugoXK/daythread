"""Explicit user-consented taint downgrade (#53 S4)."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import cli, consent, taint
from daythread.db import connect, init_db
from daythread.errors import ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class TaintDowngradeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _grant(self, resource="message:m1", **overrides):
        values = {
            "action": "taint.downgrade",
            "resource": resource,
            "expires_in": "1h",
        }
        values.update(overrides)
        return consent.grant(self.conn, **values)

    def _record(self, entity_type="message", entity_id="m1", **kwargs):
        taint.record(self.conn, entity_type, entity_id, "untrusted", **kwargs)
        self.conn.commit()

    def _audits(self):
        rows = self.conn.execute(
            "SELECT actor, target, detail FROM audit WHERE action = 'taint.downgraded'"
        ).fetchall()
        return [dict(row) for row in rows]

    def _metric(self):
        row = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'taint.downgrades'"
        ).fetchone()
        return None if row is None else float(row["value"])

    def _refused(self, entity_id, consent_id, *phrases):
        self._record(entity_id=entity_id)
        audits, metric = len(self._audits()), self._metric()
        with self.assertRaises(ValidationError) as caught:
            taint.downgrade(
                self.conn, "message", entity_id,
                consent_id=consent_id, reason="user reviewed",
            )
        for phrase in phrases:
            self.assertIn(phrase, str(caught.exception))
        self.assertEqual(
            taint.lookup(self.conn, "message", entity_id)["taint"], "untrusted"
        )
        self.assertEqual(len(self._audits()), audits)
        self.assertEqual(self._metric(), metric)

    def test_downgrade_requires_active_matching_consent(self):
        revoked = self._grant("message:revoked")["id"]
        consent.revoke(self.conn, revoked)
        expired = self._grant(
            "message:expired", expires_in=None, expires_at="2000-01-01T00:00:00Z"
        )["id"]
        invalidated = self._grant("message:invalidated", policy_version=0)["id"]
        wrong_action = self._grant("message:wrong-action", action="note.write")["id"]
        wrong_resource = self._grant("message:elsewhere")["id"]
        self._refused("missing", "consent-does-not-exist", "consent-does-not-exist", "message:missing")
        self._refused("revoked", revoked, revoked, "message:revoked", "revoked")
        self._refused("expired", expired, expired, "message:expired", "expired")
        self._refused("invalidated", invalidated, invalidated, "message:invalidated", "invalidated")
        self._refused("wrong-action", wrong_action, wrong_action, "message:wrong-action", "action")
        self._refused(
            "wrong-resource", wrong_resource, wrong_resource,
            "message:wrong-resource", "message:elsewhere",
        )
        # The optional ``now`` clock makes an otherwise active grant expired.
        fresh = self._grant("message:later")["id"]
        self._record(entity_id="later")
        future = datetime.now(timezone.utc) + timedelta(hours=2)
        with self.assertRaises(ValidationError) as caught:
            taint.downgrade(
                self.conn, "message", "later", consent_id=fresh,
                reason="user reviewed", now=future,
            )
        self.assertIn("expired", str(caught.exception))
        # A matching active grant is accepted.
        grant = self._grant("message:ready")["id"]
        self._record(entity_id="ready")
        result = taint.downgrade(
            self.conn, "message", "ready", consent_id=grant, reason="user reviewed"
        )
        self.assertEqual(result["taint"], "trusted")

    def test_downgrade_refuses_unknown_or_trusted_entity(self):
        grant = self._grant("message:missing")["id"]
        with self.assertRaises(ValidationError) as caught:
            taint.downgrade(
                self.conn, "message", "missing", consent_id=grant, reason="user reviewed"
            )
        self.assertEqual(str(caught.exception), "unknown taint source: message:missing")
        grant = self._grant("message:trusted")["id"]
        taint.record(self.conn, "message", "trusted", "trusted")
        self.conn.commit()
        before = consent.get(self.conn, grant)
        with self.assertRaises(ValidationError) as caught:
            taint.downgrade(
                self.conn, "message", "trusted", consent_id=grant, reason="user reviewed"
            )
        self.assertIn(
            "taint source message:trusted is not untrusted; nothing to downgrade",
            str(caught.exception),
        )
        self.assertEqual(consent.get(self.conn, grant), before)
        self.assertEqual(self._audits(), [])
        self.assertIsNone(self._metric())
        # Bad inputs are refused before any write.
        base = {
            "entity_type": "message", "entity_id": "trusted",
            "consent_id": grant, "reason": "user reviewed",
        }
        for change in (
            {"entity_type": ""}, {"entity_id": ""}, {"reason": "   "},
            {"reason": "x" * 501}, {"reason": "bad\x00reason"},
        ):
            values = dict(base, **change)
            with self.assertRaises(ValidationError):
                taint.downgrade(self.conn, **values)
        self.assertEqual(self._audits(), [])
        self.assertIsNone(self._metric())

    def test_downgrade_sets_trusted_and_records_audit_and_metric(self):
        self._record(source_event_id="evt-1", created_at="2026-01-01T00:00:00+00:00")
        grant = self._grant()
        result = taint.downgrade(
            self.conn, "message", "m1", consent_id=grant["id"],
            reason="user reviewed the source", actor="user",
        )
        row = taint.lookup(self.conn, "message", "m1")
        self.assertEqual(row["taint"], "trusted")
        self.assertEqual(row["source_event_id"], "evt-1")
        self.assertEqual(row["created_at"], "2026-01-01T00:00:00+00:00")
        self.assertEqual(result["consent_id"], grant["id"])
        self.assertEqual(result["previous_taint"], "untrusted")
        self.assertEqual(result["new_taint"], "trusted")
        audits = self._audits()
        self.assertEqual(len(audits), 1)
        self.assertEqual(audits[0]["actor"], "user")
        self.assertEqual(audits[0]["target"], "message:m1")
        self.assertEqual(json.loads(audits[0]["detail"]), {
            "entity_type": "message",
            "entity_id": "m1",
            "consent_id": grant["id"],
            "previous_taint": "untrusted",
            "new_taint": "trusted",
            "reason": "user reviewed the source",
        })
        self.assertEqual(self._metric(), 1.0)
        with self.assertRaises(ValidationError):
            taint.downgrade(
                self.conn, "message", "m1", consent_id=grant["id"], reason="again"
            )
        self.assertEqual(self._metric(), 1.0)
        self.assertEqual(len(self._audits()), 1)

    def test_downgrade_is_atomic_when_audit_or_metric_fails(self):
        grant = self._grant()["id"]
        self._record()
        self.conn.execute(
            "CREATE TRIGGER fail_audit BEFORE INSERT ON audit"
            " WHEN NEW.action = 'taint.downgraded'"
            " BEGIN SELECT RAISE(ABORT, 'audit failed'); END"
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            taint.downgrade(
                self.conn, "message", "m1", consent_id=grant, reason="user reviewed"
            )
        self.assertEqual(taint.lookup(self.conn, "message", "m1")["taint"], "untrusted")
        self.assertEqual(self._audits(), [])
        self.assertIsNone(self._metric())
        self.conn.execute("DROP TRIGGER fail_audit")
        self.conn.execute(
            "CREATE TRIGGER fail_metric BEFORE INSERT ON metrics"
            " WHEN NEW.name = 'taint.downgrades'"
            " BEGIN SELECT RAISE(ABORT, 'metric failed'); END"
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            taint.downgrade(
                self.conn, "message", "m1", consent_id=grant, reason="user reviewed"
            )
        self.assertEqual(taint.lookup(self.conn, "message", "m1")["taint"], "untrusted")
        self.assertEqual(self._audits(), [])
        self.assertIsNone(self._metric())

    def test_downgrade_accepts_result_entity_ids_with_colon(self):
        self._record(
            entity_type="model_output", entity_id="run-1:step-2",
            source_event_id="run-1:step-2",
        )
        grant = self._grant("model_output:run-1:step-2")
        result = taint.downgrade(
            self.conn, "model_output", "run-1:step-2",
            consent_id=grant["id"], reason="user checked",
        )
        self.assertEqual(result["entity_type"], "model_output")
        self.assertEqual(result["entity_id"], "run-1:step-2")
        self.assertEqual(result["taint"], "trusted")
        self.assertEqual(
            taint.lookup(self.conn, "model_output", "run-1:step-2")["taint"], "trusted"
        )
        self._record(entity_type="model_output", entity_id="run-2:step-4")
        code, out, err = run_cli([
            "--home", str(self.home), "consent", "grant",
            "--action", "taint.downgrade", "--resource", "model_output:run-2:step-4",
            "--expires-in", "1h", "--json",
        ])
        self.assertEqual(code, 0, err)
        cli_grant = json.loads(out)
        code, out, err = run_cli([
            "--home", str(self.home), "taint", "downgrade", "model_output",
            "run-2:step-4", "--consent", cli_grant["id"],
            "--reason", "user checked", "--json",
        ])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["entity_type"], "model_output")
        self.assertEqual(payload["entity_id"], "run-2:step-4")
        self.assertEqual(payload["taint"], "trusted")

    def test_downgrade_cli_and_json(self):
        self._record()
        code, out, err = run_cli([
            "--home", str(self.home), "consent", "grant",
            "--action", "taint.downgrade", "--resource", "message:m1",
            "--expires-in", "1h", "--json",
        ])
        self.assertEqual(code, 0, err)
        granted = json.loads(out)
        self.assertEqual(granted["action"], "taint.downgrade")
        self.assertEqual(granted["resource"], "message:m1")
        self.assertEqual(granted["status"], "active")
        code, out, err = run_cli(["--home", str(self.home), "consent", "list", "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(
            [row["id"] for row in json.loads(out)["consents"]], [granted["id"]]
        )
        code, out, err = run_cli([
            "--home", str(self.home), "taint", "downgrade", "message", "m1",
            "--consent", granted["id"], "--reason", "user reviewed",
        ])
        self.assertEqual(code, 0, err)
        self.assertEqual(
            out.strip(),
            "taint message:m1: untrusted -> trusted (consent {})".format(granted["id"]),
        )
        self._record(
            entity_id="m2", source_event_id="evt-2",
            created_at="2026-01-01T00:00:00+00:00",
        )
        code, out, err = run_cli([
            "--home", str(self.home), "consent", "grant", "--action", "taint.downgrade",
            "--resource", "message:m2", "--expires-in", "1h", "--json",
        ])
        self.assertEqual(code, 0, err)
        second = json.loads(out)
        code, out, err = run_cli([
            "--home", str(self.home), "taint", "downgrade", "message", "m2",
            "--consent", second["id"], "--reason", "user reviewed", "--json",
        ])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload, {
            "consent_id": second["id"],
            "created_at": "2026-01-01T00:00:00+00:00",
            "entity_id": "m2",
            "entity_type": "message",
            "new_taint": "trusted",
            "previous_taint": "untrusted",
            "source_event_id": "evt-2",
            "taint": "trusted",
        })
        code, out, err = run_cli([
            "--home", str(self.home), "taint", "downgrade", "message", "m2",
            "--consent", second["id"], "--reason", "again",
        ])
        self.assertEqual(code, 2)
        self.assertIn("nothing to downgrade", err)
        self.assertNotIn("Traceback", err)

    def test_taint_downgrade_consent_has_no_wildcards_or_urls(self):
        refused = [
            ("message:*", False),
            ("message:*", True),
            ("message:m?", True),
            ("message:m1", True),
            ("message:http://evil.example/x", False),
            ("message", False),
            ("message:", False),
            ("/message:m1", False),
            ("message:m 1", False),
            ("Message:m1", False),
        ]
        for resource, allow_wildcard in refused:
            with self.assertRaises(consent.ConsentError) as caught:
                consent.grant(
                    self.conn, action="taint.downgrade", resource=resource,
                    expires_in="1h", allow_wildcard=allow_wildcard,
                )
            if "*" in resource or "?" in resource or allow_wildcard:
                self.assertIn("wildcards are not allowed", str(caught.exception))
        accepted = self._grant("message:run-1:step-2")
        self.assertEqual(accepted["resource"], "message:run-1:step-2")
        self.assertEqual(accepted["status"], "active")
        tool = consent.grant(
            self.conn, action="note.write", resource="notes/*",
            expires_in="1h", allow_wildcard=True,
        )
        self.assertEqual(tool["resource"], "notes/*")
        code, out, err = run_cli([
            "--home", str(self.home), "consent", "grant",
            "--action", "taint.downgrade", "--resource", "message:*",
            "--allow-wildcard", "--expires-in", "1h",
        ])
        self.assertEqual(code, 2)
        self.assertIn("wildcards are not allowed", err)
        self.assertNotIn("Traceback", err)

    def test_downgraded_entity_is_trusted_for_later_join(self):
        self._record(entity_id="m1")
        self._record(entity_id="m2")
        grant = self._grant("message:m1")
        level, _, _ = taint.effective(self.conn, "trusted", [("message", "m1")])
        self.assertEqual(level, "untrusted")
        taint.downgrade(
            self.conn, "message", "m1", consent_id=grant["id"], reason="user reviewed"
        )
        level, sources, missing = taint.effective(self.conn, "trusted", [("message", "m1")])
        self.assertEqual(level, "trusted")
        self.assertEqual(sources[0]["taint"], "trusted")
        self.assertEqual(missing, [])
        self.assertEqual(taint.lookup(self.conn, "message", "m2")["taint"], "untrusted")
        level, _, _ = taint.effective(
            self.conn, "trusted", [("message", "m1"), ("message", "m2")]
        )
        self.assertEqual(level, "untrusted")
        taint.record(self.conn, "message", "m2", "trusted")
        self.assertEqual(taint.lookup(self.conn, "message", "m2")["taint"], "untrusted")

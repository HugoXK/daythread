"""Approval expiry, scope, and offline receipt (#359, T02-2).

The approval record from #354 binds a decision to the diff the approver saw.
This file covers the second half of the card: a decision that expires, a scope
that says how often it may be used, and a receipt that proves the decision
offline.
"""

import io
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from daythread import approvals, receipt, runtime
from daythread.cli import main as cli_main
from daythread.db import connect, init_db
from daythread.determinism import Clock
from daythread.errors import (
    ApprovalScopeError,
    ApprovalStaleError,
    ValidationError,
)
from daythread.server import ApiServer


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


def _when(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class _FixedClock(Clock):
    def __init__(self, moment):
        self.moment = moment

    def now(self):
        return self.moment


class ApprovalExpiryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _pending_run(self):
        return runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )

    def _approve_row(self, run_id):
        return approvals.latest(self.conn, run_id)

    def test_default_expiry_is_24h_from_the_decision(self):
        run = self._pending_run()
        runtime.approve(self.conn, self.home, run["id"], approver="alice")
        row = self._approve_row(run["id"])
        decided = _when(row["decided_at"])
        expires = _when(row["expires_at"])
        self.assertEqual(
            expires - decided,
            timedelta(seconds=approvals.ttl_seconds(row["risk"])),
        )
        self.assertEqual(approvals.ttl_seconds("write"), 24 * 3600)

    def test_per_risk_ttl_overrides_the_default(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(
            approvals.expiry_for("destructive", now=now),
            "2026-01-01T01:00:00+00:00",
        )
        self.assertEqual(
            approvals.expiry_for("read", now=now), "2026-01-04T00:00:00+00:00"
        )
        self.assertEqual(
            approvals.expiry_for("write", now=now, expires_in="30m"),
            "2026-01-01T00:30:00+00:00",
        )

    def test_an_expired_approval_refuses_execution_under_an_injected_clock(self):
        run = self._pending_run()
        binding = self._approve_row(run["id"])
        approvals.mark_approved(
            self.conn,
            binding["id"],
            "alice",
            "2026-01-01T00:00:00+00:00",
            expires_at="2026-01-01T01:00:00+00:00",
        )
        self.conn.execute(
            "UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],)
        )
        self.conn.commit()
        clock = _FixedClock("2026-01-01T02:00:00+00:00")
        with self.assertRaises(Exception) as caught:
            runtime.execute_run(self.conn, self.home, run["id"], clock=clock)
        self.assertIn("expired", str(caught.exception))
        self.assertEqual(
            approvals.latest(self.conn, run["id"])["status"], approvals.EXPIRED
        )

    def test_the_same_approval_executes_before_its_expiry(self):
        run = self._pending_run()
        binding = self._approve_row(run["id"])
        approvals.mark_approved(
            self.conn,
            binding["id"],
            "alice",
            "2026-01-01T00:00:00+00:00",
            expires_at="2026-01-01T01:00:00+00:00",
        )
        self.conn.execute(
            "UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],)
        )
        self.conn.commit()
        clock = _FixedClock("2026-01-01T00:30:00+00:00")
        finished = runtime.execute_run(self.conn, self.home, run["id"], clock=clock)
        self.assertEqual(finished["state"], "completed")


class ApprovalScopeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _pending_run(self):
        return runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )

    def _sent(self):
        return self.home / "outbox" / "sent.jsonl"

    def test_approve_records_the_default_scope_once(self):
        run = self._pending_run()
        runtime.approve(self.conn, self.home, run["id"])
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["scope"], "once")
        self.assertIsNotNone(row["consumed_at"])

    def test_a_once_approval_cannot_be_consumed_twice(self):
        run = self._pending_run()
        runtime.approve(self.conn, self.home, run["id"])
        first = approvals.latest(self.conn, run["id"])
        self.assertIsNotNone(first["consumed_at"])
        # A replay puts the run back in `approved` with the same binding.
        self.conn.execute(
            "UPDATE runs SET state = 'approved', lease_owner = NULL,"
            " lease_until = NULL WHERE id = ?",
            (run["id"],),
        )
        self.conn.commit()
        with self.assertRaises(ApprovalScopeError) as caught:
            runtime.execute_run(self.conn, self.home, run["id"])
        self.assertIn("consumed", str(caught.exception))
        self.assertEqual(
            len(self._sent().read_text(encoding="utf-8").splitlines()), 1
        )

    def test_a_row_written_before_v38_still_executes(self):
        # A pre-v38 row has NULL scope and NULL deadline. It must keep working
        # as a `once` decision that never expires, not become unusable.
        run = self._pending_run()
        binding = approvals.latest(self.conn, run["id"])
        self.conn.execute(
            "UPDATE approvals SET scope = NULL, expires_at = NULL WHERE id = ?",
            (binding["id"],),
        )
        approvals.mark_approved(self.conn, binding["id"], "alice")
        self.conn.execute(
            "UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],)
        )
        self.conn.commit()
        finished = runtime.execute_run(self.conn, self.home, run["id"])
        self.assertEqual(finished["state"], "completed")
        row = approvals.latest(self.conn, run["id"])
        self.assertIsNone(row["scope"])
        self.assertIsNotNone(row["consumed_at"])

    def test_a_session_approval_refuses_a_different_session(self):
        run = self._pending_run()
        binding = approvals.latest(self.conn, run["id"])
        approvals.mark_approved(
            self.conn,
            binding["id"],
            "alice",
            expires_at="2099-01-01T00:00:00+00:00",
            scope="session",
            session_id="session-a",
        )
        self.conn.execute(
            "UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],)
        )
        self.conn.commit()
        with self.assertRaises(ApprovalScopeError) as caught:
            runtime.execute_run(self.conn, self.home, run["id"], session_id="session-b")
        self.assertIn("session", str(caught.exception))
        self.assertFalse(self._sent().exists())
        # The refusal released the lease, so the right session can still run it.
        finished = runtime.execute_run(
            self.conn, self.home, run["id"], session_id="session-a"
        )
        self.assertEqual(finished["state"], "completed")

    def test_a_session_scope_needs_a_session_id(self):
        run = self._pending_run()
        with self.assertRaises(ValidationError):
            runtime.approve(
                self.conn, self.home, run["id"], scope="session"
            )
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "pending_approval")

    def test_an_unknown_scope_is_refused(self):
        run = self._pending_run()
        with self.assertRaises(ValidationError):
            runtime.approve(self.conn, self.home, run["id"], scope="forever")

    def test_a_standing_scope_writes_the_consent_in_the_approval_transaction(self):
        run = self._pending_run()
        runtime.approve(
            self.conn,
            self.home,
            run["id"],
            scope="standing",
            standing={
                "action": "message.send",
                "resource": "maya@example.com",
                "expires_in": "2d",
            },
        )
        row = approvals.latest(self.conn, run["id"])
        self.assertEqual(row["scope"], "standing")
        consents = self.conn.execute(
            "SELECT action, resource FROM consents"
        ).fetchall()
        self.assertEqual(len(consents), 1)
        self.assertEqual(consents[0]["action"], "message.send")


class ApprovalReceiptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        self.run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )
        runtime.approve(self.conn, self.home, self.run["id"], approver="alice")
        self.path = self.home / "approval-receipt.json"

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _export(self):
        code, out, err = _run_cli(
            [
                "--home",
                str(self.home),
                "--json",
                "receipt",
                self.run["id"],
                "--approval-receipt",
                "--out",
                str(self.path),
            ]
        )
        self.assertEqual(code, 0, err)
        return json.loads(self.path.read_text(encoding="utf-8"))

    def test_an_approval_receipt_verifies_offline(self):
        data = self._export()
        self.assertEqual(data["kind"], "approval-receipt")
        self.assertEqual(data["approval"]["approver"], "alice")
        code, out, err = _run_cli(
            ["--home", str(self.home), "receipt", "--verify", "--input", str(self.path)]
        )
        self.assertEqual(code, 0, out + err)
        self.assertIn("verified: true", out)

    def test_the_signed_document_is_json_even_without_the_json_flag(self):
        code, out, err = _run_cli(
            ["--home", str(self.home), "receipt", self.run["id"], "--approval-receipt"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["kind"], "approval-receipt")
        self.assertIn("mac", data)

    def test_any_byte_change_breaks_the_receipt(self):
        data = self._export()
        data["approval"]["approver"] = "mallory"
        self.path.write_text(json.dumps(data), encoding="utf-8")
        code, out, err = _run_cli(
            ["--home", str(self.home), "receipt", "--verify", "--input", str(self.path)]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("verified: false", out + err)

    def test_a_receipt_from_another_device_key_is_refused(self):
        data = self._export()
        other = Path(self.tmp.name) / "other-home"
        other.mkdir()
        other_path = other / "approval-receipt.json"
        other_path.write_text(json.dumps(data), encoding="utf-8")
        code, out, err = _run_cli(
            ["--home", str(other), "receipt", "--verify", "--input", str(other_path)]
        )
        self.assertNotEqual(code, 0)


class ApproveCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        conn = connect(self.home / "daythread.db")
        init_db(conn)
        self.run = runtime.propose(
            conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_approve_accepts_scope_and_expires_in(self):
        code, out, err = _run_cli(
            [
                "--home",
                str(self.home),
                "approve",
                self.run["id"],
                "--scope",
                "once",
                "--expires-in",
                "2h",
            ]
        )
        self.assertEqual(code, 0, out + err)
        conn = connect(self.home / "daythread.db")
        try:
            row = approvals.latest(conn, self.run["id"])
        finally:
            conn.close()
        self.assertEqual(row["scope"], "once")
        self.assertEqual(
            _when(row["expires_at"]) - _when(row["decided_at"]), timedelta(hours=2)
        )

    def test_approve_session_scope_without_a_session_is_refused(self):
        code, out, err = _run_cli(
            ["--home", str(self.home), "approve", self.run["id"], "--scope", "session"]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("session", (out + err).lower())


class ApprovalReceiptUnitTest(unittest.TestCase):
    def test_the_receipt_payload_is_canonical(self):
        binding = {
            "id": "a1",
            "run_id": "r1",
            "diff_hash": "h",
            "action": "message.send",
            "resource": "maya@example.com",
            "risk": "external",
            "scope": "once",
            "status": "approved",
            "approver": "alice",
            "decided_at": "2026-01-01T00:00:00+00:00",
            "expires_at": "2026-01-02T00:00:00+00:00",
            "session_id": None,
        }
        payload = approvals.receipt_payload(binding)
        self.assertEqual(payload["approval_id"], "a1")
        self.assertNotIn("created_at", payload)
        self.assertIsInstance(receipt.approval_receipt_mac(payload, b"key"), str)


class ApproveApiTest(unittest.TestCase):
    """`POST /v1/runs/{id}/approve` carries the scope fields (#359)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        conn = connect(self.db_path)
        init_db(conn)
        conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def _request(self, method, path, payload):
        request = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(self.server.port, path),
            data=json.dumps(payload).encode("utf-8"),
            method=method,
            headers={
                "Authorization": "Bearer {}".format(self.server.token),
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, json.loads(body) if body else {}

    def _pending(self):
        status, run = self._request(
            "POST",
            "/v1/runs",
            {
                "steps": [
                    {
                        "id": "s1",
                        "tool": "message.send",
                        "args": {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
                    }
                ]
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(run["state"], "pending_approval")
        return run

    def test_the_api_records_scope_and_expiry(self):
        run = self._pending()
        status, approved = self._request(
            "POST",
            "/v1/runs/{}/approve".format(run["id"]),
            {"scope": "once", "expires_in": "2h", "note": "send the deck"},
        )
        self.assertEqual(status, 200, approved)
        self.assertEqual(approved["state"], "completed")
        conn = connect(self.db_path)
        try:
            row = approvals.latest(conn, run["id"])
        finally:
            conn.close()
        self.assertEqual(row["scope"], "once")
        self.assertEqual(row["note"], "send the deck")
        self.assertEqual(
            _when(row["expires_at"]) - _when(row["decided_at"]), timedelta(hours=2)
        )

    def test_the_api_refuses_a_session_scope_without_a_session(self):
        run = self._pending()
        status, body = self._request(
            "POST",
            "/v1/runs/{}/approve".format(run["id"]),
            {"scope": "session"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")

    def test_the_api_refuses_a_non_string_field(self):
        run = self._pending()
        status, body = self._request(
            "POST",
            "/v1/runs/{}/approve".format(run["id"]),
            {"scope": ["once"]},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "validation_error")


class ReapprovalAfterExpiryTest(unittest.TestCase):
    """Re-approval after expiry (#359/#443); red before the C1/C2 fix."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _pending_run(self):
        return runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )

    def _expire(self, run_id):
        """Drive a session-scoped approval past its deadline.

        This is the state an approver lands in after ``dt resume`` refuses:
        the row is ``expired`` and the run is back in ``pending_approval``.
        The deadline sits relative to the real clock because ``approve()``
        hands ``execute_run()`` the wall clock, not the injected one.
        """
        now = datetime.now(timezone.utc).replace(microsecond=0)
        decided = (now - timedelta(hours=2)).isoformat()
        expires = (now - timedelta(hours=1)).isoformat()
        binding = approvals.latest(self.conn, run_id)
        approvals.mark_approved(
            self.conn,
            binding["id"],
            "alice",
            decided,
            scope=approvals.SESSION,
            session_id="session-a",
            expires_at=expires,
        )
        self.conn.execute(
            "UPDATE runs SET state = 'approved' WHERE id = ?", (run_id,)
        )
        self.conn.commit()
        clock = _FixedClock(now.isoformat())
        with self.assertRaises(Exception) as caught:
            runtime.execute_run(self.conn, self.home, run_id, clock=clock)
        self.assertIn("expired", str(caught.exception))
        self.assertEqual(
            approvals.latest(self.conn, run_id)["status"], approvals.EXPIRED
        )
        self.assertEqual(
            runtime.get_run(self.conn, run_id)["state"], "pending_approval"
        )
        return clock

    def test_reapproval_after_expiry_binds_a_new_session_decision(self):
        run = self._pending_run()
        clock = self._expire(run["id"])
        reapproved = runtime.approve(
            self.conn,
            self.home,
            run["id"],
            approver="alice",
            scope=approvals.SESSION,
            session_id="session-b",
            clock=clock,
        )
        fresh = approvals.latest(self.conn, run["id"])
        self.assertEqual(reapproved["state"], "completed")
        self.assertEqual(fresh["status"], approvals.APPROVED)
        self.assertEqual(fresh["scope"], approvals.SESSION)
        self.assertEqual(fresh["session_id"], "session-b")
        self.assertEqual(fresh["approver"], "alice")

    def test_reapproval_with_scope_once_clears_the_old_session_binding(self):
        run = self._pending_run()
        clock = self._expire(run["id"])
        runtime.approve(
            self.conn,
            self.home,
            run["id"],
            approver="alice",
            scope=approvals.ONCE,
            clock=clock,
        )
        fresh = approvals.latest(self.conn, run["id"])
        self.assertEqual(fresh["status"], approvals.APPROVED)
        self.assertEqual(fresh["scope"], approvals.ONCE)
        self.assertIsNone(fresh["session_id"])
        sent = (self.home / "outbox" / "sent.jsonl").read_text(encoding="utf-8")
        self.assertEqual(len(sent.splitlines()), 1)

    def test_execution_fails_closed_for_a_binding_that_is_not_approved(self):
        for status in (approvals.PENDING, approvals.REJECTED, approvals.EXPIRED):
            with self.subTest(status=status):
                run = self._pending_run()
                binding = approvals.latest(self.conn, run["id"])
                self.conn.execute(
                    "UPDATE approvals SET status = ? WHERE id = ?",
                    (status, binding["id"]),
                )
                # A run can reach `approved` with a spent decision only when an
                # earlier attempt stored the decision and the run together.
                self.conn.execute(
                    "UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],)
                )
                self.conn.commit()
                with self.assertRaises(ApprovalStaleError) as caught:
                    runtime.execute_run(self.conn, self.home, run["id"])
                self.assertIn(status, str(caught.exception))
                self.assertEqual(
                    runtime.get_run(self.conn, run["id"])["state"],
                    "pending_approval",
                )
                self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())

    def test_a_run_with_no_approval_record_still_executes_as_pre_v29(self):
        # The one named exception to the fail-closed rule: a run proposed before
        # v29 has no approvals row at all and was approved under the old model.
        run = self._pending_run()
        self.conn.execute("DELETE FROM approvals WHERE run_id = ?", (run["id"],))
        self.conn.execute(
            "UPDATE runs SET state = 'approved' WHERE id = ?", (run["id"],)
        )
        self.conn.commit()
        finished = runtime.execute_run(self.conn, self.home, run["id"])
        self.assertEqual(finished["state"], "completed")
        self.assertTrue((self.home / "outbox" / "sent.jsonl").exists())

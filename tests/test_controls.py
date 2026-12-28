"""Operational controls: feature flags, the kill switch, and safe mode (#121 G03).

Three sibling slices, one durable module: ``#356`` flags, ``#357`` the freeze
kill switch, ``#358`` local-only safe mode.  The tests below pin the properties
the cards promise: durable state, an audit row per transition, an unknown flag
that evaluates off instead of raising, and enforcement at the boundary that a
caller cannot talk its way past.
"""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import breakers, cli, connectors, controls, mcp, obs, proactivity, sync, webhook
from daythread.db import connect, get_setting, init_db
from daythread.errors import PolicyDeniedError, ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class ControlsCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db = self.home / "db.sqlite"
        self.conn = connect(self.db)
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def audit_actions(self):
        return [
            row["action"]
            for row in self.conn.execute("SELECT action FROM audit ORDER BY seq").fetchall()
        ]


class FlagTest(ControlsCase):
    def test_unknown_flag_is_off_and_never_raises(self):
        self.assertFalse(controls.flag_enabled(self.conn, "not_a_documented_flag"))
        self.assertFalse(controls.flag_enabled(self.conn, ""))
        self.assertFalse(controls.flag_enabled(self.conn, "policy_v2"))
        self.assertTrue(controls.flag_enabled(self.conn, "POLICY_V2") is False)

    def test_documented_defaults_are_off_until_their_owner_lands(self):
        listed = {item["name"]: item for item in controls.list_flags(self.conn)}
        self.assertEqual(
            set(listed), {"policy_v2", "crdt_sync", "bandit_proactivity", "local_model"}
        )
        for item in listed.values():
            self.assertFalse(item["enabled"])
            self.assertFalse(item["default"])

    def test_set_persists_and_writes_one_audit_row(self):
        row = controls.set_flag(self.conn, "policy_v2", True, actor="user")
        self.assertTrue(row["enabled"])
        self.assertFalse(row["was"])
        self.assertTrue(controls.flag_enabled(self.conn, "policy_v2"))
        self.assertEqual(self.audit_actions().count("flag.set"), 1)
        # A restart reads the stored row, not the default table.
        reopened = connect(self.db)
        try:
            init_db(reopened)
            self.assertTrue(controls.flag_enabled(reopened, "policy_v2"))
        finally:
            reopened.close()

    def test_reset_returns_to_default_and_audits_both_values(self):
        controls.set_flag(self.conn, "mock_unknown_flag", True)
        self.assertTrue(controls.flag_enabled(self.conn, "mock_unknown_flag"))
        row = controls.reset_flag(self.conn, "mock_unknown_flag")
        self.assertTrue(row["was"])
        self.assertFalse(row["enabled"])
        self.assertFalse(controls.flag_enabled(self.conn, "mock_unknown_flag"))
        detail = json.loads(
            self.conn.execute(
                "SELECT detail FROM audit WHERE action = 'flag.reset'"
            ).fetchone()["detail"]
        )
        self.assertEqual(detail["old"], True)
        self.assertEqual(detail["new"], False)

    def test_cli_lists_and_sets(self):
        code, out, _ = run_cli(["--home", str(self.home), "flags", "set", "policy_v2", "on"])
        self.assertEqual(code, 0)
        self.assertIn("on", out)
        code, out, _ = run_cli(["--home", str(self.home), "flags", "list"])
        self.assertEqual(code, 0)
        self.assertIn("policy_v2", out)
        self.assertIn("crdt_sync", out)


class FreezeTest(ControlsCase):
    def test_freeze_requires_a_known_scope_and_a_reason(self):
        with self.assertRaises(ValidationError):
            controls.freeze(self.conn, "everything", "because")
        with self.assertRaises(ValidationError):
            controls.freeze(self.conn, "external", "   ")

    def test_freeze_is_durable_and_survives_restart(self):
        controls.freeze(self.conn, "external", "incident 42", actor="user")
        self.assertTrue(controls.frozen(self.conn, "external"))
        self.assertFalse(controls.frozen(self.conn, "sync"))
        reopened = connect(self.db)
        try:
            init_db(reopened)
            self.assertTrue(controls.frozen(reopened, "external"))
            reasons = [item["reason"] for item in controls.active_freezes(reopened)]
            self.assertEqual(reasons, ["incident 42"])
        finally:
            reopened.close()

    def test_hundred_external_attempts_are_all_denied(self):
        controls.freeze(self.conn, "external", "drill")
        denied = 0
        for _ in range(100):
            with self.assertRaises(PolicyDeniedError):
                controls.refuse_if_frozen(self.conn, "external", "message.send")
            denied += 1
        self.assertEqual(denied, 100)
        # The mutation the card names: remove the check and this count is zero.
        controls.unfreeze(self.conn, "external")
        controls.refuse_if_frozen(self.conn, "external", "message.send")

    def test_freeze_all_covers_every_scope(self):
        controls.freeze(self.conn, "all", "everything off")
        for scope in ("external", "proactivity", "sync"):
            self.assertTrue(controls.frozen(self.conn, scope), scope)
        controls.unfreeze(self.conn, "all")
        self.assertFalse(controls.frozen(self.conn, "external"))

    def test_connector_and_mcp_refuse_before_any_lookup(self):
        controls.freeze(self.conn, "external", "drill")
        with self.assertRaises(PolicyDeniedError):
            connectors.call_action(self.conn, None, "no-such-connector", "send", {})
        with self.assertRaises(PolicyDeniedError):
            connectors.sync(self.conn, "no-such-connector")
        with self.assertRaises(PolicyDeniedError):
            mcp.call(self.conn, "no-such-server", "tool", {})

    def test_sync_push_and_pull_refuse_while_sync_is_frozen(self):
        controls.freeze(self.conn, "sync", "no pushes today")
        with self.assertRaises(PolicyDeniedError):
            sync.push(self.conn, self.home, "passphrase", "http://127.0.0.1:1", "token")
        with self.assertRaises(PolicyDeniedError):
            sync.pull(self.conn, self.home, "passphrase", "http://127.0.0.1:1", "token")

    def test_webhook_ingest_refuses_while_external_is_frozen(self):
        controls.freeze(self.conn, "external", "closed for the day")
        with self.assertRaises(PolicyDeniedError):
            webhook.ingest(self.conn, "source", {"hello": "world"})

    def test_frozen_proactivity_delivers_nothing_and_keeps_candidates(self):
        proactivity.add_candidate(
            self.conn,
            "nudge",
            "frozen nudge",
            {"text": "hello"},
            relevance=1.0,
            urgency=1.0,
            actionability=1.0,
            novelty=1.0,
        )
        controls.freeze(self.conn, "proactivity", "quiet hours")
        report = proactivity.proactive(self.conn, deliver=True)
        self.assertEqual(report["selected"], [])
        self.assertTrue(report["deferred"])
        self.assertEqual(proactivity.list_candidates(self.conn, status="new")[0]["title"], "frozen nudge")

    def test_unfreeze_audits_the_clear(self):
        controls.freeze(self.conn, "external", "drill")
        row = controls.unfreeze(self.conn, "external")
        self.assertEqual(row["cleared"], ["external"])
        self.assertIn("freeze.set", self.audit_actions())
        self.assertIn("freeze.clear", self.audit_actions())
        self.assertFalse(controls.frozen(self.conn, "external"))

    def test_cli_freeze_and_unfreeze(self):
        code, out, _ = run_cli(
            ["--home", str(self.home), "freeze", "--scope", "external", "--reason", "drill"]
        )
        self.assertEqual(code, 0, out)
        self.assertIn("freeze external: on", out)
        code, _, err = run_cli(["--home", str(self.home), "unfreeze"])
        self.assertEqual(code, 2)
        self.assertIn("requires confirmation", err)
        code, out, _ = run_cli(["--home", str(self.home), "unfreeze", "--yes"])
        self.assertEqual(code, 0)
        self.assertIn("cleared external", out)

    def test_a_missing_freezes_table_on_a_current_store_refuses(self):
        from daythread import migrations

        self.assertEqual(
            migrations.current_version(self.conn), migrations.LATEST_VERSION
        )
        self.conn.execute("DROP TABLE freezes")
        with self.assertRaises(PolicyDeniedError) as caught:
            controls.refuse_if_frozen(self.conn, "external", "message.send")
        self.assertIn("controls unreadable", str(caught.exception))
        # The public predicates fail closed too; none of them may spell a
        # corrupt the current store as "not frozen".
        self.assertTrue(controls.frozen(self.conn))
        self.assertIn("controls unreadable", controls.gate_denial(self.conn) or "")

    def test_a_missing_freezes_table_before_v31_is_still_off(self):
        from daythread import migrations

        self.conn.execute("DROP TABLE freezes")
        self.conn.execute("UPDATE meta SET value = '30' WHERE key = 'schema_version'")
        self.conn.commit()
        self.assertEqual(migrations.current_version(self.conn), 30)
        self.assertFalse(controls.frozen(self.conn))
        self.assertIsNone(controls.gate_denial(self.conn))
        controls.refuse_if_frozen(self.conn, "external", "message.send")


class SafeModeTest(ControlsCase):
    def test_enter_forces_local_egress_and_persists(self):
        self.assertEqual(get_setting(self.conn, "model.egress", ""), "")
        row = controls.enter_safe_mode(self.conn)
        self.assertFalse(row["was_on"])
        self.assertTrue(controls.safe_mode_enabled(self.conn))
        self.assertEqual(get_setting(self.conn, "model.egress", ""), "local_only")
        reopened = connect(self.db)
        try:
            init_db(reopened)
            self.assertTrue(controls.safe_mode_enabled(reopened))
            self.assertEqual(get_setting(reopened, "model.egress", ""), "local_only")
        finally:
            reopened.close()

    def test_external_boundaries_refuse_in_safe_mode(self):
        controls.enter_safe_mode(self.conn)
        with self.assertRaises(PolicyDeniedError):
            connectors.call_action(self.conn, None, "c", "send", {})
        with self.assertRaises(PolicyDeniedError):
            mcp.call(self.conn, "s", "tool", {})
        # Repro from the review: an unknown connector used to raise KeyError
        # before the controls gate could refuse it.
        with self.assertRaises(PolicyDeniedError):
            connectors.sync(self.conn, "no-such-connector")
        with self.assertRaises(PolicyDeniedError):
            webhook.ingest(self.conn, "source", {"a": 1})
        with self.assertRaises(PolicyDeniedError):
            sync.push(self.conn, self.home, "p", "http://127.0.0.1:1", "t")

    def test_leaving_requires_confirmation_and_restores_egress(self):
        from daythread.db import set_setting

        set_setting(self.conn, "model.egress", "allow")
        controls.enter_safe_mode(self.conn)
        with self.assertRaises(ValidationError):
            controls.leave_safe_mode(self.conn)
        row = controls.leave_safe_mode(self.conn, confirm=True)
        self.assertFalse(row["was_on"] is False)
        self.assertEqual(row["egress_restored"], "allow")
        self.assertEqual(get_setting(self.conn, "model.egress", ""), "allow")
        self.assertFalse(controls.safe_mode_enabled(self.conn))

    def test_both_transitions_are_audited(self):
        controls.enter_safe_mode(self.conn)
        controls.leave_safe_mode(self.conn, confirm=True)
        actions = self.audit_actions()
        self.assertIn("safe_mode.enter", actions)
        self.assertIn("safe_mode.leave", actions)

    def test_cli_requires_yes_to_leave(self):
        code, _, _ = run_cli(["--home", str(self.home), "safe-mode", "on"])
        self.assertEqual(code, 0)
        code, _, err = run_cli(["--home", str(self.home), "safe-mode", "off"])
        self.assertEqual(code, 2)
        self.assertIn("requires confirmation", err)
        code, out, _ = run_cli(["--home", str(self.home), "safe-mode", "off", "--yes"])
        self.assertEqual(code, 0, out)
        self.assertIn("safe mode: off", out)


class FreezeMidRunTest(ControlsCase):
    def test_external_step_stops_between_steps_when_the_switch_flips(self):
        from unittest import mock

        from daythread import runtime

        steps = [
            {"id": "s1", "tool": "message.send",
             "args": {"to": "maya@example.com", "subject": "one", "body": "one"}},
            {"id": "s2", "tool": "message.send",
             "args": {"to": "maya@example.com", "subject": "two", "body": "two"}},
        ]
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "pending_approval")

        original = runtime._execute_step
        seen = []

        def first_step_then_freeze(*args, **kwargs):
            seen.append(kwargs["step"]["id"] if "step" in kwargs else args[3]["id"])
            if len(seen) == 1:
                controls.freeze(self.conn, "external", "flipped mid-run")
            return original(*args, **kwargs)

        with mock.patch.object(runtime, "_execute_step", side_effect=first_step_then_freeze):
            finished = runtime.approve(self.conn, self.home, run["id"])

        self.assertEqual(seen, ["s1"])
        self.assertEqual(finished["state"], "failed")
        self.assertIn("frozen", finished.get("error") or "")
        sent = (self.home / "outbox" / "sent.jsonl").read_text(encoding="utf-8")
        self.assertIn("one", sent)
        self.assertNotIn("two", sent)

    def test_read_only_steps_keep_running_during_an_external_freeze(self):
        controls.freeze(self.conn, "external", "drill")
        run = runtime_propose_read_only(self.conn, self.home)
        self.assertEqual(run["state"], "completed")

    def test_external_step_stops_when_the_freeze_read_faults(self):
        import sqlite3
        from unittest import mock

        from daythread import runtime

        steps = [
            {"id": "s1", "tool": "note.write",
             "args": {"path": "local.md", "content": "local"}},
            {"id": "s2", "tool": "message.send",
             "args": {"to": "maya@example.com", "subject": "two", "body": "two"},
             "depends_on": ["s1"]},
        ]
        run = runtime.propose_plan(self.conn, self.home, steps)
        self.assertEqual(run["state"], "pending_approval")

        original = runtime._execute_step
        fault = {"armed": False}

        def first_step_arms_the_fault(*args, **kwargs):
            result = original(*args, **kwargs)
            fault["armed"] = True
            return result

        real_active_freezes = controls._active_freezes

        def flaky_active_freezes(conn):
            if fault["armed"]:
                raise sqlite3.OperationalError("database is locked")
            return real_active_freezes(conn)

        with mock.patch.object(controls, "_active_freezes", side_effect=flaky_active_freezes), \
                mock.patch.object(runtime, "_execute_step", side_effect=first_step_arms_the_fault):
            finished = runtime.approve(self.conn, self.home, run["id"])

        # The step after the fault is stopped: an unknown controls state is a
        # freeze, so the between-steps check must not report "not frozen".
        self.assertEqual(finished["state"], "failed")
        self.assertIn("controls unreadable", finished.get("error") or "")
        self.assertFalse((self.home / "outbox" / "sent.jsonl").exists())


def runtime_propose_read_only(conn, home):
    from daythread import runtime

    return runtime.propose(conn, home, "note.write", {"path": "keep.md", "content": "local"})


class UiBannerTest(ControlsCase):
    def _page(self):
        from daythread import ui

        return ui.today_page(self.conn, "csrf", "nonce")

    def test_freeze_banner_is_shown_and_cannot_be_dismissed(self):
        self.assertNotIn("data-controls", self._page())
        controls.freeze(self.conn, "external", "incident 42")
        page = self._page()
        self.assertIn('role="status"', page)
        self.assertIn("Frozen (external): incident 42", page)
        # No dismiss control: the banner leaves only when the scope is cleared.
        self.assertNotIn("dismiss", page.lower())

    def test_safe_mode_banner(self):
        controls.enter_safe_mode(self.conn)
        self.assertIn("Safe mode", self._page())

    def test_banner_disappears_after_unfreeze(self):
        controls.freeze(self.conn, "sync", "drill")
        self.assertIn("Frozen (sync)", self._page())
        controls.unfreeze(self.conn, "sync")
        self.assertNotIn("data-controls", self._page())


class AutoFreezeStatusTest(ControlsCase):
    """#406: the auto-freeze read surface for /v1/health and the banner."""

    def _storm(self, count):
        for index in range(count):
            obs.audit(
                self.conn,
                "breaker.opened",
                actor="system",
                target="tool-{}".format(index % 2),
                detail={"tool": "tool-{}".format(index % 2)},
            )
        self.conn.commit()

    def test_before_any_episode_last_is_null_and_armed_shows_the_documented_pair(self):
        document = controls.auto_freeze_status(self.conn)
        self.assertIsNone(document["last"])
        self.assertEqual(
            document["armed"],
            [
                {
                    "trigger": "breaker_storm",
                    "threshold": 3,
                    "window_seconds": 300,
                    "observed": 0,
                },
                {
                    "trigger": "auth_failure",
                    "threshold": 5,
                    "window_seconds": 300,
                    "observed": 0,
                },
                {
                    "trigger": "ledger_tamper",
                    "threshold": 1,
                    "window_seconds": 300,
                    "observed": 0,
                },
            ],
        )

    def test_armed_observed_counts_the_window(self):
        self._storm(2)
        document = controls.auto_freeze_status(self.conn)
        self.assertEqual(document["armed"][0]["observed"], 2)

    def test_last_carries_the_episode_detail_while_active(self):
        self._storm(4)
        controls.auto_freeze(self.conn, "breaker_storm", 4)
        document = controls.auto_freeze_status(self.conn)
        last = document["last"]
        self.assertEqual(last["trigger"], "breaker_storm")
        self.assertEqual(last["observed"], 4)
        self.assertEqual(last["threshold"], 3)
        self.assertEqual(last["window_seconds"], 300)
        self.assertTrue(last["active"])
        self.assertTrue(last["freeze_id"])
        self.assertTrue(last["created_at"])
        freeze = controls.active_freezes(self.conn)[0]
        self.assertEqual(last["freeze_id"], freeze["id"])
        self.assertEqual(last["created_at"], freeze["created_at"])

    def test_last_stays_after_unfreeze_and_is_inactive(self):
        self._storm(3)
        controls.auto_freeze(self.conn, "breaker_storm", 3)
        controls.unfreeze(self.conn, "all")
        document = controls.auto_freeze_status(self.conn)
        self.assertEqual(document["last"]["trigger"], "breaker_storm")
        self.assertFalse(document["last"]["active"])

    def test_a_manual_freeze_is_not_an_auto_freeze_episode(self):
        controls.freeze(self.conn, "external", "incident 42")
        self.assertIsNone(controls.auto_freeze_status(self.conn)["last"])

    def test_an_unknown_reason_never_becomes_last(self):
        controls.freeze(self.conn, "external", "auto_freeze:made_up")
        self.assertIsNone(controls.auto_freeze_status(self.conn)["last"])

    def test_an_unreadable_store_reads_empty_instead_of_raising(self):
        self.conn.execute("ALTER TABLE freezes DROP COLUMN cleared_by")
        self.assertEqual(controls.auto_freeze_status(self.conn), {"armed": [], "last": None})

    def _corrupt_detail(self, values):
        row = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'ops.auto_freeze' ORDER BY ts DESC"
        ).fetchone()
        detail = json.loads(row[0])
        detail.update(values)
        self.conn.execute(
            "UPDATE audit SET detail = ? WHERE action = 'ops.auto_freeze'",
            (json.dumps(detail),),
        )
        self.conn.commit()

    def test_a_detail_with_the_wrong_types_falls_back_to_the_current_settings(self):
        # #406 F1: the key is present but the value is not an int.  Rendering it
        # must not raise: the read surface falls back to the armed pair instead.
        self._storm(4)
        controls.auto_freeze(self.conn, "breaker_storm", 4)
        self._corrupt_detail(
            {"observed": "seven", "threshold": None, "window_seconds": [300]}
        )
        last = controls.auto_freeze_status(self.conn)["last"]
        self.assertEqual(last["trigger"], "breaker_storm")
        self.assertEqual(last["observed"], 0)
        self.assertEqual(last["threshold"], 3)
        self.assertEqual(last["window_seconds"], 300)
        self.assertTrue(last["active"])

    def test_a_detail_that_is_not_an_object_is_skipped_not_raised(self):
        self._storm(3)
        controls.auto_freeze(self.conn, "breaker_storm", 3)
        self.conn.execute(
            "UPDATE audit SET detail = ? WHERE action = 'ops.auto_freeze'",
            ("[1, 2, 3]",),
        )
        self.conn.commit()
        last = controls.auto_freeze_status(self.conn)["last"]
        self.assertEqual(
            (last["observed"], last["threshold"], last["window_seconds"]),
            (0, 3, 300),
        )

    def test_episode_totals_count_each_trigger(self):
        self._storm(3)
        controls.auto_freeze(self.conn, "breaker_storm", 3)
        self.assertEqual(
            controls.auto_freeze_totals(self.conn),
            {"breaker_storm": 1, "auth_failure": 0, "ledger_tamper": 0},
        )
        controls.unfreeze(self.conn, "all")
        controls.auto_freeze(self.conn, "breaker_storm", 5)
        self.assertEqual(
            controls.auto_freeze_totals(self.conn),
            {"breaker_storm": 2, "auth_failure": 0, "ledger_tamper": 0},
        )


class AutoFreezeBannerTest(ControlsCase):
    def _page(self):
        from daythread import ui

        return ui.today_page(self.conn, "csrf", "nonce")

    def _storm(self, count):
        for index in range(count):
            obs.audit(
                self.conn,
                "breaker.opened",
                actor="system",
                target="tool-2",
                detail={"tool": "tool-2"},
            )
        self.conn.commit()

    def test_auto_freeze_banner_says_it_was_automatic_with_the_numbers(self):
        self._storm(4)
        controls.auto_freeze(self.conn, "breaker_storm", 4)
        page = self._page()
        self.assertIn(
            "External actions frozen automatically: breaker storm "
            "(4 openings in 300 s).",
            page,
        )
        self.assertNotIn("auto_freeze:breaker_storm", page)
        self.assertNotIn("dismiss", page.lower())

    def test_auth_failure_banner_explains_recovery(self):
        for _ in range(5):
            controls.record_auth_failure(self.conn, "api", "unauthorized")
        page = self._page()
        self.assertIn("5 failures in 300 s", page)
        self.assertIn("Check API credentials and proxy access logs", page)

    def test_auto_banner_without_audit_detail_falls_back_to_the_fixed_label(self):
        self.conn.execute(
            "INSERT INTO freezes(id, scope, reason, created_at) VALUES(?, ?, ?, ?)",
            ("freeze-no-detail", "external", "auto_freeze:breaker_storm", "2026-01-01T00:00:00+00:00"),
        )
        self.conn.commit()
        page = self._page()
        self.assertIn("External actions frozen automatically: breaker storm.", page)
        self.assertNotIn("auto_freeze:breaker_storm", page)

    def test_manual_freeze_text_is_unchanged(self):
        controls.freeze(self.conn, "external", "incident 42")
        self.assertIn("Frozen (external): incident 42", self._page())
        self.assertNotIn("frozen automatically", self._page())

    def test_manual_reason_is_escaped(self):
        controls.freeze(self.conn, "external", '<script>alert("x")</script> & <b>')
        page = self._page()
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("&amp;", page)


class StatusTest(ControlsCase):
    def test_status_document_covers_all_three(self):
        controls.set_flag(self.conn, "crdt_sync", True)
        controls.freeze(self.conn, "sync", "drill")
        controls.enter_safe_mode(self.conn)
        document = controls.status(self.conn)
        self.assertTrue(document["safe_mode"])
        self.assertEqual(document["frozen"], ["sync"])
        self.assertEqual(document["flags"], {"crdt_sync": True})
        self.assertGreaterEqual(len(document["freezes"]), 1)

    def test_cli_controls_json(self):
        controls.freeze(self.conn, "external", "drill")
        code, out, _ = run_cli(
            ["--home", str(self.home), "--db", str(self.db), "--json", "controls"]
        )
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(document["frozen"], ["external"])


class AutoFreezeTest(ControlsCase):
    """Slice 6: a threshold breach freezes, tells a human once, and stays put."""

    def test_threshold_boundary_freezes_at_n_not_n_minus_1(self):
        threshold = controls.auto_freeze_settings(self.conn, "breaker_storm")["threshold"]
        self.assertIsNone(
            controls.maybe_auto_freeze(self.conn, "breaker_storm", threshold - 1)
        )
        self.assertFalse(controls.frozen(self.conn, "external"))
        result = controls.maybe_auto_freeze(self.conn, "breaker_storm", threshold)
        self.assertEqual(result["state"], "frozen")
        self.assertTrue(controls.frozen(self.conn, "external"))

    def test_one_freeze_row_one_audit_and_one_notification(self):
        controls.auto_freeze(self.conn, "breaker_storm", 7)
        controls.auto_freeze(self.conn, "breaker_storm", 11)
        rows = self.conn.execute("SELECT * FROM freezes").fetchall()
        self.assertEqual(len(rows), 1, "a repeated trigger must not stack freeze rows")
        audits = self.conn.execute(
            "SELECT actor, target, detail FROM audit WHERE action = 'ops.auto_freeze'"
        ).fetchall()
        self.assertEqual(len(audits), 1, "notify once: no repeat audit while frozen")
        self.assertEqual(audits[0]["actor"], "system")
        detail = json.loads(audits[0]["detail"])
        self.assertEqual(detail["trigger"], "breaker_storm")
        self.assertEqual(detail["observed"], 7)
        notifications = self.conn.execute(
            "SELECT kind FROM notifications WHERE kind = 'auto_freeze'"
        ).fetchall()
        self.assertEqual(len(notifications), 1, "a human is told once per freeze episode")

    def test_reason_names_the_trigger_in_a_machine_readable_form(self):
        result = controls.auto_freeze(self.conn, "breaker_storm", 5)
        self.assertEqual(controls.auto_freeze_trigger(result["reason"]), "breaker_storm")
        self.assertEqual(controls.auto_freeze_trigger("human wrote this"), None)

    def test_stays_frozen_until_a_human_clears_it(self):
        controls.auto_freeze(self.conn, "breaker_storm", 5)
        controls.unfreeze(self.conn, "external", actor="user")
        self.assertFalse(controls.frozen(self.conn, "external"))
        # Only a person clears it; the next storm freezes again as a new episode.
        self.assertEqual(controls.auto_freeze(self.conn, "breaker_storm", 5)["state"], "frozen")
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM freezes").fetchone()[0], 2
        )

    def test_breaker_storm_is_the_wired_trigger(self):
        threshold = controls.auto_freeze_settings(self.conn, "breaker_storm")["threshold"]
        for index in range(threshold):
            key = "tool-{}".format(index)
            for _ in range(breakers.threshold(self.conn)):
                breakers.record_failure(self.conn, key, breakers.RETRYABLE)
        self.assertTrue(
            controls.frozen(self.conn, "external"),
            "opening {} breakers in the window must freeze external".format(threshold),
        )
        audit = self.conn.execute(
            "SELECT actor, detail FROM audit WHERE action = 'ops.auto_freeze'"
        ).fetchone()
        self.assertIsNotNone(audit)
        self.assertEqual(audit["actor"], "system")
        self.assertGreaterEqual(json.loads(audit["detail"])["observed"], threshold)

    def test_window_excludes_events_older_than_the_window(self):
        for _ in range(3):
            obs.audit(self.conn, "breaker.opened", actor="agent", target="tool")
        self.assertEqual(controls.recent_event_count(self.conn, "breaker.opened", 300), 3)
        old = self.conn.execute(
            "SELECT seq FROM audit WHERE action = 'breaker.opened' ORDER BY seq LIMIT 1"
        ).fetchone()[0]
        self.conn.execute(
            "UPDATE audit SET ts = '2000-01-01T00:00:00+00:00' WHERE seq = ?", (old,)
        )
        self.assertEqual(controls.recent_event_count(self.conn, "breaker.opened", 300), 2)

    def test_a_broken_freeze_table_does_not_turn_an_opening_into_an_exception(self):
        # A real corrupt table, not a mock: dropping a column makes
        # _active_freezes raise ControlStateUnavailable, which sits outside
        # sqlite3.Error.  Feeding an already-recorded opening through that fault
        # must not raise out of record_failure or lose the OPEN write.
        self.conn.execute("ALTER TABLE freezes DROP COLUMN cleared_by")
        self.conn.commit()
        threshold = controls.auto_freeze_settings(self.conn, "breaker_storm")["threshold"]
        with self.assertLogs("daythread.breakers", level="WARNING"):
            for index in range(threshold):
                key = "tool-{}".format(index)
                for _ in range(breakers.threshold(self.conn)):
                    breakers.record_failure(self.conn, key, breakers.RETRYABLE)
        row = self.conn.execute(
            "SELECT state, failures FROM circuit_breakers WHERE key = ?", ("tool-2",)
        ).fetchone()
        self.assertEqual(row["state"], breakers.OPEN)
        self.assertEqual(row["failures"], breakers.threshold(self.conn))
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'breaker.opened'"
            ).fetchone()[0],
            threshold,
        )
        # The unreadable kill switch still reads closed.
        self.assertTrue(controls.frozen(self.conn, "external"))

    def test_an_audit_fault_leaves_no_freeze_without_its_record(self):
        # The freeze row, its ops.auto_freeze audit row, and the notification
        # are one unit: if the audit insert is rejected the freeze must not
        # survive to be committed by a later transaction.
        self.conn.execute(
            "CREATE TRIGGER block_auto_freeze BEFORE INSERT ON audit "
            "WHEN NEW.action = 'ops.auto_freeze' "
            "BEGIN SELECT RAISE(ABORT, 'audit write blocked'); END"
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            controls.auto_freeze(self.conn, "breaker_storm", 3)
        self.conn.commit()  # a later commit must not flush a partial freeze
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM freezes").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE kind = 'auto_freeze'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'ops.auto_freeze'"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(controls.frozen(self.conn, "external"))

    def test_a_notification_fault_rolls_the_audit_row_back_too(self):
        # The audit row must stay inside the same unit as the notification: if
        # the notification insert is rejected after the audit insert succeeded,
        # committing the audit on its own would leave a freeze record with no
        # freeze.  Everything rolls back.
        self.conn.execute(
            "CREATE TRIGGER block_auto_freeze_notice BEFORE INSERT ON notifications "
            "WHEN NEW.kind = 'auto_freeze' "
            "BEGIN SELECT RAISE(ABORT, 'notification write blocked'); END"
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            controls.auto_freeze(self.conn, "breaker_storm", 3)
        self.conn.commit()
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM freezes").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'ops.auto_freeze'"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(controls.frozen(self.conn, "external"))

    def test_unreadable_freeze_table_fails_closed_and_logs(self):
        self.conn.execute("ALTER TABLE freezes RENAME TO freezes_hidden")
        self.conn.commit()
        with self.assertLogs("daythread.controls", level="WARNING"):
            self.assertTrue(controls.frozen(self.conn, "external"))
        with self.assertRaises(PolicyDeniedError):
            controls.refuse_if_frozen(self.conn, "external", "a connector call")


class AutoFreezeTriggerRecordTest(ControlsCase):
    """#407: persist the two missing signals, then count them into a freeze."""

    @staticmethod
    def _stamp(offset):
        from datetime import datetime, timedelta

        from daythread.ledger import utc_now

        return (datetime.fromisoformat(utc_now()) + timedelta(seconds=offset)).isoformat()

    def _auth_rows(self):
        return self.conn.execute(
            "SELECT target, detail, actor, ts FROM audit "
            "WHERE action = 'ops.auth_failed' ORDER BY seq"
        ).fetchall()

    def test_two_failures_in_one_second_are_one_row(self):
        controls.record_auth_failure(
            self.conn, "api", "unauthorized", now="2026-01-01T00:00:00+00:00"
        )
        controls.record_auth_failure(
            self.conn, "api", "unauthorized", now="2026-01-01T00:00:00.999999+00:00"
        )
        rows = self._auth_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["target"], "api")
        self.assertEqual(rows[0]["actor"], "system")
        self.assertIn("unauthorized", rows[0]["detail"])
        controls.record_auth_failure(
            self.conn, "api", "unauthorized", now="2026-01-01T00:00:01+00:00"
        )
        self.assertEqual(len(self._auth_rows()), 2)

    def test_a_different_surface_is_its_own_row(self):
        controls.record_auth_failure(
            self.conn, "api", "unauthorized", now="2026-01-01T00:00:00+00:00"
        )
        controls.record_auth_failure(
            self.conn, "webhook:demo", "invalid_signature",
            now="2026-01-01T00:00:00+00:00",
        )
        self.assertEqual(
            {row["target"] for row in self._auth_rows()},
            {"api", "webhook:demo"},
        )

    def test_both_new_triggers_are_armed_with_the_documented_pair(self):
        self.assertEqual(
            controls.auto_freeze_settings(self.conn, "auth_failure"),
            {"threshold": 5, "window_seconds": 300},
        )
        self.assertEqual(
            controls.auto_freeze_settings(self.conn, "ledger_tamper"),
            {"threshold": 1, "window_seconds": 300},
        )
        armed = {
            item["trigger"]: item for item in controls.auto_freeze_status(self.conn)["armed"]
        }
        self.assertEqual(set(armed), set(controls.AUTO_FREEZE_TRIGGERS))
        self.assertEqual(armed["auth_failure"]["threshold"], 5)
        self.assertEqual(armed["ledger_tamper"]["window_seconds"], 300)

    def test_a_bad_stored_pair_falls_back_to_the_documented_default(self):
        self.conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("controls.auto_freeze.auth_failure.threshold", "zero"),
        )
        self.conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("controls.auto_freeze.ledger_tamper.window_seconds", "0"),
        )
        self.conn.commit()
        self.assertEqual(
            controls.auto_freeze_settings(self.conn, "auth_failure")["threshold"], 5
        )
        self.assertEqual(
            controls.auto_freeze_settings(self.conn, "ledger_tamper")["window_seconds"],
            300,
        )

    def test_the_recorded_failures_are_counted_in_the_window(self):
        for offset in range(3):
            controls.record_auth_failure(
                self.conn, "api", "unauthorized", now=self._stamp(offset)
            )
        armed = {
            item["trigger"]: item["observed"]
            for item in controls.auto_freeze_status(self.conn)["armed"]
        }
        self.assertEqual(armed["auth_failure"], 3)

    def test_a_burst_in_one_second_reaches_the_threshold(self):
        self.conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("controls.auto_freeze.auth_failure.threshold", "25"),
        )
        self.conn.commit()
        moment = self._stamp(0)
        for _ in range(25):
            controls.record_auth_failure(
                self.conn, "api", "unauthorized", now=moment
            )
        # The chain keeps one row per (surface, second) ...
        rows = self._auth_rows()
        self.assertEqual(len(rows), 1)
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["reason"], "unauthorized")
        self.assertEqual(detail["counter"], controls.AUTH_FAILURE_COUNTER)
        self.assertEqual(detail["bucket"], moment[:19])
        # ... while the durable counter row it points at records every attempt,
        # including the ones the row deduped, with the aggregated count.
        counter_row = self.conn.execute(
            "SELECT value FROM control_counters WHERE name = ? AND bucket = ?",
            (detail["counter"], detail["bucket"]),
        ).fetchone()
        self.assertEqual(counter_row["value"], 25)
        # The trigger reads that counter, so it can see the burst.
        self.assertEqual(
            controls.recent_counter_total(
                self.conn,
                controls.AUTH_FAILURE_COUNTER,
                300,
                now=moment,
            ),
            25,
        )
        freezes = controls.active_freezes(self.conn)
        self.assertEqual(len(freezes), 1)
        self.assertEqual(
            controls.auto_freeze_trigger(freezes[0]["reason"]), "auth_failure"
        )
        detail = json.loads(
            self.conn.execute(
                "SELECT detail FROM audit WHERE action = 'ops.auto_freeze'"
            ).fetchone()["detail"]
        )
        self.assertEqual(detail["observed"], 25)
        armed = {
            item["trigger"]: item["observed"]
            for item in controls.auto_freeze_status(self.conn)["armed"]
        }
        self.assertEqual(armed["auth_failure"], 25)

    def test_a_tamper_detail_without_a_numeric_seq_is_refused(self):
        for bad in (None, "not-a-number", {}):
            with self.assertRaises(ValidationError) as caught:
                controls.record_ledger_tamper(
                    self.conn, "run:demo", {"seq": bad, "kind": "hash"}
                )
            self.assertIn("numeric seq", str(caught.exception))
            self.assertIn(repr(bad), str(caught.exception))
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'ops.ledger_tamper'"
            ).fetchone()[0],
            0,
        )

    def test_five_auth_failures_freeze_external_once(self):
        for offset in range(5):
            controls.record_auth_failure(
                self.conn, "api", "unauthorized", now=self._stamp(offset)
            )
        freezes = controls.active_freezes(self.conn)
        self.assertEqual(len(freezes), 1)
        self.assertEqual(freezes[0]["scope"], "external")
        self.assertEqual(
            controls.auto_freeze_trigger(freezes[0]["reason"]), "auth_failure"
        )
        rows = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'ops.auto_freeze'"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        detail = json.loads(rows[0]["detail"])
        self.assertEqual(detail["trigger"], "auth_failure")
        self.assertEqual(detail["observed"], 5)
        self.assertEqual(detail["threshold"], 5)
        self.assertEqual(detail["window_seconds"], 300)
        notes = self.conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE kind = 'auto_freeze'"
        ).fetchone()[0]
        self.assertEqual(notes, 1)
        # A further crossing while frozen writes neither a row nor a notice.
        controls.record_auth_failure(
            self.conn, "api", "unauthorized", now=self._stamp(6)
        )
        self.assertEqual(len(controls.active_freezes(self.conn)), 1)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE kind = 'auto_freeze'"
            ).fetchone()[0],
            1,
        )

    def test_an_unreadable_freeze_store_is_not_swallowed(self):
        for offset in range(4):
            controls.record_auth_failure(
                self.conn, "api", "unauthorized", now=self._stamp(offset)
            )
        self.conn.execute("ALTER TABLE freezes RENAME TO freezes_gone")
        self.conn.commit()
        with self.assertRaises(controls.ControlStateUnavailable):
            controls.record_auth_failure(
                self.conn, "api", "unauthorized", now=self._stamp(9)
            )


if __name__ == "__main__":
    unittest.main()

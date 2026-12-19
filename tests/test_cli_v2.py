import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import obs
from daythread.cli import main
from daythread.db import connect


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliV2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_plan_preview_and_execute(self):
        code, out, _ = run_cli(["--home", self.home, "--json", "plan", "send x@example.com | Hi | Body"])
        self.assertEqual(code, 0)
        preview = json.loads(out)
        self.assertTrue(preview["requires_approval"])
        self.assertEqual(len(preview["steps"]), 2)

        code, out, _ = run_cli(
            ["--home", self.home, "--json", "plan", "send x@example.com | Hi | Body", "--execute"]
        )
        self.assertEqual(code, 0)
        run = json.loads(out)
        self.assertEqual(run["state"], "pending_approval")
        code, out, _ = run_cli(["--home", self.home, "approve", run["id"]])
        self.assertEqual(code, 0)

    def test_connector_commands(self):
        code, out, _ = run_cli(["--home", self.home, "connector", "connect", "mock.gmail"])
        self.assertEqual(code, 0)
        self.assertIn("connected", out)
        code, out, _ = run_cli(["--home", self.home, "connector", "sync", "mock.gmail"])
        self.assertEqual(code, 0)
        self.assertIn("2 new", out)
        code, out, _ = run_cli(["--home", self.home, "connector", "list"])
        self.assertEqual(code, 0)
        self.assertIn("mock.gmail", out)

    def test_skill_commands(self):
        code, out, _ = run_cli(["--home", self.home, "skill", "list"])
        self.assertEqual(code, 0)
        self.assertIn("morning.brief", out)
        code, out, _ = run_cli(["--home", self.home, "--json", "skill", "run", "morning.brief"])
        self.assertEqual(code, 0)
        run = json.loads(out)
        self.assertEqual(run["state"], "completed")

    def test_memory_extract_and_conflicts(self):
        code, out, _ = run_cli(
            ["--home", self.home, "fact", "extract", "Maya is my co-founder.", "--apply"]
        )
        self.assertEqual(code, 0)
        self.assertIn("maya", out)
        run_cli(
            ["--home", self.home, "fact", "add", "--type", "person", "--subject", "maya", "--predicate", "timezone", "--value", "A"]
        )
        run_cli(
            ["--home", self.home, "fact", "add", "--type", "person", "--subject", "maya", "--predicate", "timezone", "--value", "B"]
        )
        code, out, _ = run_cli(["--home", self.home, "fact", "conflicts"])
        self.assertEqual(code, 0)
        self.assertIn("2 variants", out)

    def test_signals_and_proactive(self):
        code, out, _ = run_cli(
            [
                "--home",
                self.home,
                "signal",
                "add",
                "--source",
                "demo",
                "--kind",
                "note",
                "--payload",
                '{"title":"Review launch"}',
                "--dedupe-key",
                "k",
            ]
        )
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", self.home, "--json", "proactive"])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertTrue(any(item["kind"] == "signal:note" for item in result["candidates"]))
        target = result["candidates"][0]["id"]
        code, out, _ = run_cli(["--home", self.home, "feedback", target, "accept"])
        self.assertEqual(code, 0)

    def test_config_metrics_audit_doctor(self):
        code, out, _ = run_cli(["--home", self.home, "config", "set", "budget.max_steps", "5"])
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", self.home, "config", "show"])
        self.assertEqual(code, 0)
        self.assertIn("budget.max_steps", out)
        code, out, _ = run_cli(["--home", self.home, "--json", "metrics"])
        self.assertEqual(code, 0)
        self.assertIsInstance(json.loads(out), dict)
        code, out, _ = run_cli(["--home", self.home, "audit"])
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", self.home, "doctor"])
        self.assertEqual(code, 0)
        self.assertIn("integrity", out)
        code, _, _ = run_cli(["--home", self.home, "config", "set", "sandbox.backend", "landlock"])
        self.assertEqual(code, 0)
        code, out, _ = run_cli(["--home", self.home, "doctor"])
        self.assertEqual(code, 0)
        self.assertIn("sandbox_linux:", out)
        self.assertIn("hosts=unsupported", out)


class RouteConfigAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _set(self, key, value):
        return run_cli(["--home", str(self.home), "config", "set", key, value])

    def _conn(self):
        return connect(self.home / "daythread.db")

    def _route_rows(self, conn):
        return conn.execute(
            "SELECT * FROM audit WHERE action = 'model.route.updated' ORDER BY seq"
        ).fetchall()

    def _detail(self, row):
        return json.loads(row["detail"])

    def test_config_set_route_key_audits_hashes_not_value(self):
        code, out, err = self._set("model.degrade_at_pct", "70")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "model.degrade_at_pct = 70\n")
        samples = {
            "model.provider": "local.echo",
            "model.fallback": "local.ollama",
            "model.routes": '{"routes": []}',
            "model.route_health.window": "20",
            "model.route_breaker": "local.ollama",
            "model.breaker.failures": "4",
            "model.breaker.cooldown_s": "60",
            "model.prices": '{"local.echo": 0}',
            "model.route_cost.weight": "0.25",
            "model.egress": "deny",
        }
        for key, value in samples.items():
            code, out, err = self._set(key, value)
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "{} = {}\n".format(key, value))
        conn = self._conn()
        try:
            rows = self._route_rows(conn)
            self.assertEqual(
                [row["target"] for row in rows],
                ["model.degrade_at_pct"] + list(samples),
            )
            self.assertEqual(
                self._detail(rows[0]),
                {
                    "changed": True,
                    "old_sha256": None,
                    "new_sha256": hashlib.sha256(b"70").hexdigest(),
                },
            )
            for row, value in zip(rows[1:], samples.values()):
                self.assertEqual(row["actor"], "user")
                self.assertEqual(
                    self._detail(row),
                    {
                        "changed": True,
                        "old_sha256": None,
                        "new_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                    },
                )
            self.assertTrue(obs.verify_audit(conn)["ok"])
        finally:
            conn.close()

    def test_config_set_repeated_route_value_writes_no_audit(self):
        for _ in range(2):
            code, out, err = self._set("model.degrade_at_pct", "70")
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "model.degrade_at_pct = 70\n")
        with mock.patch(
            "daythread.cli.set_setting", side_effect=sqlite3.OperationalError("disk full")
        ):
            code, _, _ = self._set("model.fallback", "local.ollama")
        self.assertNotEqual(code, 0)
        conn = self._conn()
        try:
            rows = self._route_rows(conn)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["target"], "model.degrade_at_pct")
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM settings WHERE key = 'model.degrade_at_pct'"
                ).fetchone()["value"],
                "70",
            )
        finally:
            conn.close()

    def test_config_set_non_route_key_writes_no_route_audit(self):
        writes = {
            "budget.max_steps": "9",
            "model.temperature": "0.5",
            "model.model": "echo-2",
            "proactivity.max_per_day": "3",
            "db.encryption": "plaintext",
        }
        for key, value in writes.items():
            code, out, err = self._set(key, value)
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "{} = {}\n".format(key, value))
        conn = self._conn()
        try:
            self.assertEqual(self._route_rows(conn), [])
            for key, value in writes.items():
                self.assertEqual(
                    conn.execute(
                        "SELECT value FROM settings WHERE key = ?", (key,)
                    ).fetchone()["value"],
                    value,
                )
        finally:
            conn.close()

    def test_config_set_route_key_records_previous_hash(self):
        first = '{"routes": []}'
        second = '{"routes": [{"task": "brief", "provider": "local.echo", "model": "echo-1"}]}'
        code, out, err = self._set("model.routes", first)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "model.routes = {}\n".format(first))
        conn = self._conn()
        try:
            before = conn.execute(
                "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        code, out, err = self._set("model.routes", second)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "model.routes = {}\n".format(second))
        conn = self._conn()
        try:
            rows = self._route_rows(conn)
            self.assertEqual(len(rows), 2)
            first_row, second_row = rows
            first_hash = hashlib.sha256(first.encode("utf-8")).hexdigest()
            second_hash = hashlib.sha256(second.encode("utf-8")).hexdigest()
            self.assertEqual(
                self._detail(first_row),
                {"changed": True, "old_sha256": None, "new_sha256": first_hash},
            )
            self.assertEqual(
                self._detail(second_row),
                {"changed": True, "old_sha256": first_hash, "new_sha256": second_hash},
            )
            self.assertEqual(second_row["seq"], before["seq"] + 1)
            self.assertEqual(second_row["prev_hash"], before["hash"])
            for row in rows:
                self.assertEqual(row["actor"], "user")
                self.assertEqual(row["target"], "model.routes")
            for row in conn.execute("SELECT * FROM audit").fetchall():
                self.assertNotIn(first, row["detail"] or "")
                self.assertNotIn(second, row["detail"] or "")
                self.assertNotIn(first, row["target"] or "")
                self.assertNotIn(second, row["target"] or "")
            verdict = obs.verify_audit(conn)
            self.assertTrue(verdict["ok"], verdict)
        finally:
            conn.close()

    def test_config_set_canary_never_in_audit_detail(self):
        canary = "ROUTE-SECRET-CANARY-9c1e"
        previous = '{"routes": []}'
        value = (
            '{"routes": [{"task": "brief", "provider": "%s", "model": "echo-1"}]}'
            % canary
        )
        code, _, err = self._set("model.routes", previous)
        self.assertEqual(code, 0, err)
        code, out, err = self._set("model.routes", value)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "model.routes = {}\n".format(value))
        self.assertNotIn(canary, err)
        conn = self._conn()
        try:
            rows = self._route_rows(conn)
            self.assertEqual(len(rows), 2)
            detail = self._detail(rows[-1])
            self.assertEqual(set(detail), {"changed", "old_sha256", "new_sha256"})
            self.assertIs(detail["changed"], True)
            self.assertEqual(
                detail["old_sha256"],
                hashlib.sha256(previous.encode("utf-8")).hexdigest(),
            )
            self.assertEqual(
                detail["new_sha256"],
                hashlib.sha256(value.encode("utf-8")).hexdigest(),
            )
            for row in conn.execute("SELECT * FROM audit").fetchall():
                for column in row.keys():
                    self.assertNotIn(canary, str(row[column]))
            stored = conn.execute(
                "SELECT value FROM settings WHERE key = 'model.routes'"
            ).fetchone()["value"]
            self.assertIn(canary, stored)
            self.assertTrue(obs.verify_audit(conn)["ok"])
        finally:
            conn.close()


class ProactivityBudgetConfigAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _set(self, key, value):
        return run_cli(["--home", str(self.home), "config", "set", key, value])

    def _conn(self):
        return connect(self.home / "daythread.db")

    def _rows(self, conn, action="proactivity.budget.updated"):
        return conn.execute(
            "SELECT * FROM audit WHERE action = ? ORDER BY seq", (action,)
        ).fetchall()

    def _detail(self, row):
        return json.loads(row["detail"])

    def test_config_set_budget_key_audits_hashes_not_value(self):
        code, out, err = self._set("proactivity.max_per_day", "5")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "proactivity.max_per_day = 5\n")
        conn = self._conn()
        try:
            rows = self._rows(conn)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["actor"], "user")
            self.assertEqual(rows[0]["target"], "proactivity.max_per_day")
            self.assertEqual(
                self._detail(rows[0]),
                {
                    "changed": True,
                    "old_sha256": None,
                    "new_sha256": hashlib.sha256(b"5").hexdigest(),
                },
            )
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM settings WHERE key = 'proactivity.max_per_day'"
                ).fetchone()["value"],
                "5",
            )
            self.assertEqual(self._rows(conn, "model.route.updated"), [])
            self.assertTrue(obs.verify_audit(conn)["ok"])
        finally:
            conn.close()

    def test_channel_budget_key_audits_hashes(self):
        old_hash = hashlib.sha256(b"2").hexdigest()
        new_hash = hashlib.sha256(b"4").hexdigest()
        targets = []
        for channel in ("desktop", "email", "im"):
            key = "proactivity.max_per_day.{}".format(channel)
            targets.append(key)
            for value in ("2", "4"):
                code, out, err = self._set(key, value)
                self.assertEqual(code, 0, err)
                self.assertEqual(out, "{} = {}\n".format(key, value))
        conn = self._conn()
        try:
            rows = self._rows(conn)
            self.assertEqual(len(rows), 6)
            self.assertEqual(
                [row["target"] for row in rows],
                [key for key in targets for _ in range(2)],
            )
            for index, row in enumerate(rows):
                self.assertEqual(row["actor"], "user")
                self.assertEqual(
                    self._detail(row),
                    {
                        "changed": True,
                        "old_sha256": None if index % 2 == 0 else old_hash,
                        "new_sha256": old_hash if index % 2 == 0 else new_hash,
                    },
                )
            for channel in ("desktop", "email", "im"):
                key = "proactivity.max_per_day.{}".format(channel)
                stored = conn.execute(
                    "SELECT value FROM settings WHERE key = ?", (key,)
                ).fetchone()["value"]
                self.assertEqual(stored, "4")
            self.assertTrue(obs.verify_audit(conn)["ok"])
        finally:
            conn.close()

    def test_budget_canary_never_in_audit_detail(self):
        canary = "BUDGET-CANARY-7d2f"
        key = "proactivity.max_per_day.email"
        code, out, err = self._set(key, "1")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "{} = 1\n".format(key))
        conn = self._conn()
        try:
            before = conn.execute(
                "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        code, out, err = self._set(key, canary)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "{} = {}\n".format(key, canary))
        self.assertNotIn(canary, err)
        conn = self._conn()
        try:
            rows = self._rows(conn)
            self.assertEqual(len(rows), 2)
            detail = self._detail(rows[-1])
            self.assertEqual(set(detail), {"changed", "old_sha256", "new_sha256"})
            self.assertIs(detail["changed"], True)
            self.assertEqual(
                detail["old_sha256"], hashlib.sha256(b"1").hexdigest()
            )
            self.assertEqual(
                detail["new_sha256"],
                hashlib.sha256(canary.encode("utf-8")).hexdigest(),
            )
            self.assertEqual(rows[-1]["seq"], before["seq"] + 1)
            self.assertEqual(rows[-1]["prev_hash"], before["hash"])
            for row in conn.execute("SELECT * FROM audit").fetchall():
                for column in row.keys():
                    self.assertNotIn(canary, str(row[column]))
            stored = conn.execute(
                "SELECT value FROM settings WHERE key = ?", (key,)
            ).fetchone()["value"]
            self.assertEqual(stored, canary)
            self.assertTrue(obs.verify_audit(conn)["ok"])
        finally:
            conn.close()

    def test_repeated_budget_value_writes_no_audit(self):
        key = "proactivity.max_per_day.desktop"
        for _ in range(2):
            code, out, err = self._set(key, "2")
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "{} = 2\n".format(key))
        with mock.patch(
            "daythread.cli.set_setting", side_effect=sqlite3.OperationalError("disk full")
        ):
            code, _, _ = self._set(key, "3")
        self.assertNotEqual(code, 0)
        conn = self._conn()
        try:
            rows = self._rows(conn)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["target"], key)
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM settings WHERE key = ?", (key,)
                ).fetchone()["value"],
                "2",
            )
            self.assertTrue(obs.verify_audit(conn)["ok"])
        finally:
            conn.close()

    def test_budget_audit_failure_surfaces_as_cli_error(self):
        key = "proactivity.max_per_day"
        code, _, err = self._set(key, "1")
        self.assertEqual(code, 0, err)
        with mock.patch(
            "daythread.cli.obs.audit", side_effect=RuntimeError("budget audit down")
        ):
            code, _, err = self._set(key, "5")
        self.assertNotEqual(code, 0)
        self.assertTrue(err.strip())
        conn = self._conn()
        try:
            rows = self._rows(conn)
            self.assertEqual(len(rows), 1)
            self.assertEqual(
                self._detail(rows[0]),
                {
                    "changed": True,
                    "old_sha256": None,
                    "new_sha256": hashlib.sha256(b"1").hexdigest(),
                },
            )
            self.assertEqual(
                conn.execute(
                    "SELECT value FROM settings WHERE key = ?", (key,)
                ).fetchone()["value"],
                "5",
            )
        finally:
            conn.close()

    def test_non_budget_keys_write_no_proactivity_audit(self):
        writes = {
            "proactivity.quiet_start": "21",
            "proactivity.bandit.cold_start": "10",
            "proactivity.signal_queue_max": "2000",
            "proactivity.emergency.max_per_day": "2",
            "budget.max_steps": "9",
            "db.encryption": "plaintext",
        }
        for key, value in writes.items():
            code, out, err = self._set(key, value)
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "{} = {}\n".format(key, value))
        code, out, err = self._set("model.degrade_at_pct", "70")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "model.degrade_at_pct = 70\n")
        code, out, err = self._set("proactivity.max_per_day", "5")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "proactivity.max_per_day = 5\n")
        conn = self._conn()
        try:
            rows = self._rows(conn)
            self.assertEqual(
                [row["target"] for row in rows], ["proactivity.max_per_day"]
            )
            route_rows = self._rows(conn, "model.route.updated")
            self.assertEqual(
                [row["target"] for row in route_rows], ["model.degrade_at_pct"]
            )
            for key, value in writes.items():
                self.assertEqual(
                    conn.execute(
                        "SELECT value FROM settings WHERE key = ?", (key,)
                    ).fetchone()["value"],
                    value,
                )
            self.assertTrue(obs.verify_audit(conn)["ok"])
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()

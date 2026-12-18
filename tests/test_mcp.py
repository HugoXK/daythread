import json
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import mcp, migrations, runtime
from daythread.db import canonical, connect, init_db, set_setting, utc_now
from daythread.errors import McpError, PolicyDeniedError, ValidationError

FIXTURE = Path(__file__).parent / "fixtures" / "mcp_echo_server.py"
REGISTRY_FIXTURE = Path(__file__).parent / "fixtures" / "mcp_registry_server.py"


class McpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        mcp.add_server(self.conn, "echo", sys.executable, [str(FIXTURE)])

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_server_tools_and_call(self):
        tools = mcp.server_tools(self.conn, "echo", cwd=self.home)
        self.assertEqual(tools[0]["name"], "echo")
        result = mcp.call(self.conn, "echo", "echo", {"text": "hello"}, cwd=self.home)
        self.assertEqual(result["content"][0]["text"], "hello")

    def test_mcp_tool_via_runtime(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "mcp.call",
            {"server": "echo", "tool": "echo", "arguments": {"text": "runtime"}},
        )
        self.assertEqual(run["state"], "pending_approval")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")
        executed = [step for step in run["steps"] if step["kind"] == "executed"][0]
        self.assertEqual(
            executed["payload"]["data"]["result"]["content"][0]["text"], "runtime"
        )

    def test_isolated_step_timeout(self):
        set_setting(self.conn, "runtime.step_timeout_seconds", "0.5")
        run = runtime.propose(
            self.conn,
            self.home,
            "mcp.call",
            {"server": "echo", "tool": "slow", "arguments": {"seconds": 5}},
        )
        self.assertEqual(run["state"], "pending_approval")
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "failed")
        self.assertIn("timed out", run["error"])

    def test_unknown_server(self):
        with self.assertRaises(KeyError):
            mcp.call(self.conn, "missing", "echo", {}, cwd=self.home)

    def test_remove(self):
        mcp.remove_server(self.conn, "echo")
        self.assertEqual(mcp.list_servers(self.conn), [])

    def test_disallowed_command(self):
        with self.assertRaises(ValidationError):
            mcp.add_server(self.conn, "bad", "sh", ["-c", "echo hi"])

    def test_base_env_scrubbed(self):
        import os

        os.environ["DAYTHREAD_TEST_SECRET"] = "x"
        env = mcp._base_env()
        self.assertNotIn("DAYTHREAD_TEST_SECRET", env)
        self.assertIn("PATH", env)


class McpRegistryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _add(self, server_id="reg", extra_args=None, env=None, **kwargs):
        args = [str(REGISTRY_FIXTURE)] + list(extra_args or [])
        return mcp.add_server(
            self.conn, server_id, sys.executable, args, env or {}, **kwargs
        )

    def _audits(self, action):
        return self.conn.execute(
            "SELECT * FROM audit WHERE action = ? ORDER BY rowid", (action,)
        ).fetchall()

    def _history(self, server_id="reg"):
        return self.conn.execute(
            "SELECT * FROM mcp_schema_history WHERE server_id = ? ORDER BY rowid",
            (server_id,),
        ).fetchall()

    def test_v52_migration_adds_pin_columns_and_history_table(self):
        self.assertEqual(migrations.LATEST_VERSION, 59)
        columns = {
            row["name"] for row in self.conn.execute("PRAGMA table_info(mcp_servers)")
        }
        for name in (
            "version",
            "binary_hash",
            "schema_hash",
            "allowed_tools_json",
            "limits_json",
            "pinned_at",
        ):
            self.assertIn(name, columns)
        table = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'mcp_schema_history'"
        ).fetchone()
        self.assertIsNotNone(table)
        history_columns = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(mcp_schema_history)")
        }
        self.assertEqual(
            history_columns,
            {"id", "server_id", "schema_hash", "diff_json", "approved", "created_at"},
        )

    def test_registration_stores_pin_hash_allowlist_and_limits(self):
        server = self._add(
            allowed_tools=["echo"],
            limits={"timeout_seconds": 3, "max_concurrency": 2},
            version="1.2.3",
        )
        self.assertTrue(server["pinned"])
        self.assertIsNotNone(server["pinned_at"])
        self.assertEqual(server["version"], "1.2.3")
        self.assertEqual(len(server["binary_hash"]), 64)
        self.assertEqual(server["allowed_tools"], ["echo"])
        self.assertEqual(server["limits"], {"timeout_seconds": 3.0, "max_concurrency": 2})
        self.assertIsNone(server["schema_hash"])
        self.assertEqual(len(self._audits("mcp.pinned")), 1)
        self.assertEqual(self._audits("mcp.pinned")[0]["target"], "reg")
        # The probe fills version when the operator did not supply one.
        probed = self._add("probed", probe_version=True)
        self.assertEqual(probed["version"], "registry-server 2.5.0")
        # An unparseable probe leaves version null but still pins the hashes.
        failed = self._add("probe-fail", extra_args=["--probe-fail"])
        self.assertIsNone(failed["version"])
        self.assertTrue(failed["pinned"])
        self.assertEqual(len(failed["binary_hash"]), 64)

    def test_version_probe_uses_restricted_env(self):
        token_name = "DSH_SECRET_GH_TOKEN_MAIN"
        sentinel_name = "DAYTHREAD_TEST_SECRET"
        os.environ[token_name] = "probe-token-secret"
        os.environ[sentinel_name] = "probe-sentinel"
        dump = self.home / "probe-env.json"
        script = (
            "import json, os, sys\n"
            "open(sys.argv[1], 'w').write(json.dumps(sorted(os.environ)))\n"
            "print('probe-server 1.0')\n"
        )
        try:
            server = mcp.add_server(
                self.conn,
                "probe-env",
                sys.executable,
                ["-c", script, str(dump)],
                env={"MCP_TEST_SCHEMA": "v1", "EXTRA_TOKEN": "configured"},
                probe_version=True,
            )
            self.assertEqual(server["version"], "probe-server 1.0")
            probed = set(json.loads(dump.read_text()))
            self.assertEqual(probed, set(mcp._base_env()))
            for name in (
                token_name,
                sentinel_name,
                "MCP_TEST_SCHEMA",
                "EXTRA_TOKEN",
            ):
                self.assertNotIn(name, probed)
            dump.unlink()
            mcp.pin_server(self.conn, "probe-env", probe_version=True)
            probed_pin = set(json.loads(dump.read_text()))
            self.assertEqual(probed_pin, set(mcp._base_env()))
            self.assertNotIn(token_name, probed_pin)
            self.assertNotIn(sentinel_name, probed_pin)
            self.assertNotIn("MCP_TEST_SCHEMA", probed_pin)
        finally:
            os.environ.pop(token_name, None)
            os.environ.pop(sentinel_name, None)

    def test_duplicate_add_is_refused_without_touching_existing_row(self):
        self._add(
            "dup",
            env={"KNOWN": "v1"},
            allowed_tools=["echo"],
            version="1.0",
        )
        self.conn.execute(
            "UPDATE mcp_servers SET schema_hash = ? WHERE id = 'dup'",
            ("schema-baseline",),
        )
        self.conn.commit()
        before = mcp.get_server(self.conn, "dup")
        with self.assertRaises(ValidationError) as exc:
            mcp.add_server(
                self.conn,
                "dup",
                sys.executable,
                [str(REGISTRY_FIXTURE)],
                {"KNOWN": "v2"},
                probe_version=False,
            )
        self.assertIn("dt mcp remove dup", str(exc.exception))
        after = mcp.get_server(self.conn, "dup")
        for field in (
            "env",
            "allowed_tools",
            "schema_hash",
            "pinned_at",
            "binary_hash",
            "version",
            "limits",
        ):
            self.assertEqual(after[field], before[field], field)
        self.assertEqual(after["allowed_tools"], ["echo"])
        self.assertEqual(after["schema_hash"], "schema-baseline")
        self.assertEqual(len(self._audits("mcp.server.added")), 1)

    def test_env_values_never_enter_hash_audit_or_trust_output(self):
        secret = "supersecretvalue-123"
        server = self._add(
            env={"MCP_TEST_SCHEMA": "v1", "EXTRA_TOKEN": secret}, probe_version=False
        )
        expected = mcp._pin_hash(
            server["command"],
            server["args"],
            {"MCP_TEST_SCHEMA": "different", "EXTRA_TOKEN": "different"},
        )[2]
        self.assertEqual(server["binary_hash"], expected)
        self.assertNotIn(secret, json.dumps(server["binary_hash"]))
        for row in self._audits("mcp.pinned"):
            self.assertNotIn(secret, row["detail"] or "")
        report = json.dumps(mcp.trust_report(self.conn))
        self.assertNotIn(secret, report)
        mcp.server_tools(self.conn, "reg", cwd=self.home)
        self.assertNotIn(secret, json.dumps([dict(r) for r in self._history()]))

    def test_hash_mismatch_refuses_to_start_unless_repinned(self):
        bin_dir = self.home / "bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "python3"
        wrapper.write_text(
            "#!/bin/sh\nexec '{}' '{}' \"$@\"\n".format(sys.executable, REGISTRY_FIXTURE),
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        original_path = os.environ.get("PATH", "")
        with mock.patch.dict(
            os.environ, {"PATH": str(bin_dir) + os.pathsep + original_path}
        ):
            server = mcp.add_server(
                self.conn, "reg", "python3", [], probe_version=False
            )
        self.assertEqual(server["command"], str(wrapper))
        mcp.server_tools(self.conn, "reg", cwd=self.home)
        old_hash = server["binary_hash"]
        with wrapper.open("a", encoding="utf-8") as handle:
            handle.write("\n# changed\n")
        _, _, new_hash = mcp._pin_hash(str(wrapper), [], {})
        self.assertNotEqual(old_hash, new_hash)
        with mock.patch.object(
            mcp.subprocess, "Popen", side_effect=AssertionError("child spawned")
        ):
            with self.assertRaises(PolicyDeniedError) as verify_exc:
                mcp.verify_server(self.conn, "reg")
            with self.assertRaises(PolicyDeniedError):
                mcp.server_tools(self.conn, "reg", cwd=self.home)
            with self.assertRaises(PolicyDeniedError):
                mcp.call(self.conn, "reg", "echo", {"text": "x"}, cwd=self.home)
        message = str(verify_exc.exception)
        self.assertIn(old_hash, message)
        self.assertIn(new_hash, message)
        self.assertIn("verify", message)
        refused = self._audits("mcp.pin_refused")
        self.assertTrue(refused)
        self.assertIn(old_hash, refused[0]["detail"])
        self.assertTrue(self._audits("mcp.pin_refused"))
        result = mcp.verify_server(self.conn, "reg", update_pin=True)
        self.assertEqual(result["status"], "updated")
        self.assertEqual(result["binary_hash"], new_hash)
        self.assertTrue(self._audits("mcp.pin_updated"))
        self.assertEqual(
            mcp.call(self.conn, "reg", "echo", {"text": "ok"}, cwd=self.home)[
                "content"
            ][0]["text"],
            "ok",
        )

    def test_argument_change_and_tampered_pin_row_are_refused(self):
        mcp.add_server(
            self.conn, "reg", sys.executable, [str(REGISTRY_FIXTURE)], probe_version=False
        )
        old_hash = mcp.get_server(self.conn, "reg")["binary_hash"]
        self.conn.execute(
            "UPDATE mcp_servers SET args = ? WHERE id = 'reg'",
            (canonical([str(REGISTRY_FIXTURE), "changed-arg"]),),
        )
        self.conn.commit()
        with mock.patch.object(
            mcp.subprocess, "Popen", side_effect=AssertionError("child spawned")
        ):
            with self.assertRaises(PolicyDeniedError):
                mcp.call(self.conn, "reg", "echo", {}, cwd=self.home)
        # Restore args, then tamper the stored hash: refusal, never auto-repair.
        self.conn.execute(
            "UPDATE mcp_servers SET args = ? WHERE id = 'reg'",
            (canonical([str(REGISTRY_FIXTURE)]),),
        )
        self.conn.execute(
            "UPDATE mcp_servers SET binary_hash = ? WHERE id = 'reg'",
            ("0" * 64,),
        )
        self.conn.commit()
        with self.assertRaises(PolicyDeniedError) as exc:
            mcp.verify_server(self.conn, "reg")
        self.assertIn(old_hash, str(exc.exception))
        self.assertIn("0" * 64, str(exc.exception))
        self.assertEqual(
            mcp.get_server(self.conn, "reg")["binary_hash"], "0" * 64
        )
        mcp.verify_server(self.conn, "reg", update_pin=True)
        self.assertEqual(
            mcp.get_server(self.conn, "reg")["binary_hash"], old_hash
        )

    def test_pin_covers_the_resolved_command_path(self):
        original_path = os.environ.get("PATH", "")
        bin_a = self.home / "bin-a"
        bin_b = self.home / "bin-b"
        bin_a.mkdir()
        bin_b.mkdir()
        link = bin_a / "python3"
        os.symlink(sys.executable, link)
        with mock.patch.dict(
            os.environ, {"PATH": str(bin_a) + os.pathsep + original_path}
        ):
            server = mcp.add_server(
                self.conn,
                "shadow",
                "python3",
                [str(REGISTRY_FIXTURE)],
                probe_version=False,
            )
        self.assertEqual(server["command"], str(Path(sys.executable).resolve()))
        self.assertNotEqual(server["command"], "python3")
        old_hash = server["binary_hash"]
        shadow = bin_b / "python3"
        shadow.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        shadow.chmod(0o755)
        # Resolution now lands on a different executable: the stored pin must
        # refuse until the operator re-approves it.
        self.conn.execute(
            "UPDATE mcp_servers SET command = ? WHERE id = 'shadow'",
            (str(shadow),),
        )
        self.conn.commit()
        with self.assertRaises(PolicyDeniedError):
            mcp.verify_server(self.conn, "shadow")
        result = mcp.verify_server(self.conn, "shadow", update_pin=True)
        self.assertEqual(result["status"], "updated")
        self.assertNotEqual(result["binary_hash"], old_hash)

    def test_tool_schema_change_requires_reapproval(self):
        self._add(env={"MCP_TEST_SCHEMA": "v1"})
        tools = mcp.server_tools(self.conn, "reg", cwd=self.home)
        self.assertEqual({tool["name"] for tool in tools}, {"echo", "slow", "hidden"})
        baseline = mcp.get_server(self.conn, "reg")
        self.assertEqual(len(baseline["schema_hash"]), 64)
        history = self._history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["approved"], 1)
        self.conn.execute(
            "UPDATE mcp_servers SET env = ? WHERE id = 'reg'",
            (canonical({"MCP_TEST_SCHEMA": "v2"}),),
        )
        self.conn.commit()
        self.assertTrue(mcp.verify_server(self.conn, "reg")["ok"])
        with self.assertRaises(PolicyDeniedError) as exc:
            mcp.server_tools(self.conn, "reg", cwd=self.home)
        message = str(exc.exception)
        self.assertIn("added: extra", message)
        self.assertIn("removed: slow", message)
        self.assertIn("changed: echo", message)
        history = self._history()
        self.assertEqual(len(history), 2)
        self.assertEqual(history[-1]["approved"], 0)
        diff = mcp.diff_schema(self.conn, "reg")
        self.assertTrue(diff["drift"])
        self.assertEqual(diff["added"], ["extra"])
        self.assertEqual(diff["removed"], ["slow"])
        self.assertEqual(diff["changed"], ["echo"])
        accepted = mcp.diff_schema(self.conn, "reg", accept=True)
        self.assertTrue(accepted["accepted"])
        self.assertTrue(self._audits("mcp.schema_accepted"))
        metric = self.conn.execute(
            "SELECT value FROM metrics WHERE name = 'mcp.schema_drifts'"
        ).fetchone()
        self.assertEqual(metric["value"], 1.0)
        history = self._history()
        self.assertEqual(sum(1 for row in history if row["approved"]), 2)
        self.assertEqual(mcp.diff_schema(self.conn, "reg")["drift"], False)
        with self.assertRaises(ValidationError):
            mcp.diff_schema(self.conn, "reg", accept=True)
        tools = mcp.server_tools(self.conn, "reg", cwd=self.home)
        self.assertEqual({tool["name"] for tool in tools}, {"echo", "hidden", "extra"})
        self.assertEqual(len(self._history()), 2)
        self.assertEqual(
            mcp.call(self.conn, "reg", "echo", {"text": "v2"}, cwd=self.home)[
                "content"
            ][0]["text"],
            "v2",
        )

    def test_consecutive_schema_drifts_diff_from_approved_baseline(self):
        self._add(env={"MCP_TEST_SCHEMA": "v1"})
        mcp.server_tools(self.conn, "reg", cwd=self.home)
        self.conn.execute(
            "UPDATE mcp_servers SET env = ? WHERE id = 'reg'",
            (canonical({"MCP_TEST_SCHEMA": "v2"}),),
        )
        self.conn.commit()
        with self.assertRaises(PolicyDeniedError):
            mcp.server_tools(self.conn, "reg", cwd=self.home)
        # A second drift arrives before the operator accepted the first one.
        self.conn.execute(
            "UPDATE mcp_servers SET env = ? WHERE id = 'reg'",
            (canonical({"MCP_TEST_SCHEMA": "v3"}),),
        )
        self.conn.commit()
        with self.assertRaises(PolicyDeniedError) as exc:
            mcp.server_tools(self.conn, "reg", cwd=self.home)
        self.assertIn("extra", str(exc.exception))
        self.assertIn("third", str(exc.exception))
        diff = mcp.diff_schema(self.conn, "reg")
        self.assertTrue(diff["drift"])
        self.assertEqual(diff["added"], ["extra", "third"])
        self.assertEqual(diff["removed"], ["slow"])
        self.assertEqual(diff["changed"], ["echo"])
        accepted = mcp.diff_schema(self.conn, "reg", accept=True)
        self.assertTrue(accepted["accepted"])
        self.assertEqual(accepted["added"], ["extra", "third"])
        self.assertEqual(accepted["removed"], ["slow"])
        history = self._history()
        approved = [row for row in history if int(row["approved"]) == 1]
        self.assertEqual(len(approved), 2)
        self.assertEqual(approved[-1]["schema_hash"], accepted["schema_hash"])
        self.assertEqual(
            {tool["name"] for tool in mcp.server_tools(self.conn, "reg", cwd=self.home)},
            {"echo", "hidden", "extra", "third"},
        )

    def test_unchanged_schema_calls_without_a_prompt(self):
        self._add()
        mcp.server_tools(self.conn, "reg", cwd=self.home)
        mcp.server_tools(self.conn, "reg", cwd=self.home)
        mcp.call(self.conn, "reg", "echo", {"text": "x"}, cwd=self.home)
        history = self._history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["approved"], 1)
        self.assertEqual(mcp.diff_schema(self.conn, "reg")["drift"], False)
        self.assertFalse(self._audits("mcp.schema_accepted"))

    def test_undeclared_tools_are_hidden_and_audited(self):
        self._add()
        all_names = {
            tool["name"] for tool in mcp.server_tools(self.conn, "reg", cwd=self.home)
        }
        self.assertEqual(all_names, {"echo", "slow", "hidden"})
        mcp.allow_tool(self.conn, "reg", "echo")
        visible = mcp.server_tools(self.conn, "reg", cwd=self.home)
        self.assertEqual([tool["name"] for tool in visible], ["echo"])
        with mock.patch.object(
            mcp.subprocess, "Popen", side_effect=AssertionError("child spawned")
        ):
            with self.assertRaises(PolicyDeniedError):
                mcp.call(self.conn, "reg", "hidden", {}, cwd=self.home)
        refused = self._audits("mcp.tool_refused")
        self.assertTrue(refused)
        self.assertEqual(refused[-1]["detail"].count("hidden"), 1)
        self.assertEqual(
            mcp.call(self.conn, "reg", "echo", {"text": "hi"}, cwd=self.home)[
                "content"
            ][0]["text"],
            "hi",
        )
        mcp.allow_tool(self.conn, "reg", "slow")
        self.assertEqual(mcp.get_server(self.conn, "reg")["allowed_tools"], ["echo", "slow"])
        mcp.allow_tool(self.conn, "reg", "slow", remove=True)
        self.assertEqual(mcp.get_server(self.conn, "reg")["allowed_tools"], ["echo"])
        mcp.allow_tool(self.conn, "reg", "ghost")
        with self.assertRaises(PolicyDeniedError):
            mcp.call(self.conn, "reg", "ghost", {}, cwd=self.home)
        self.assertIn("ghost", self._audits("mcp.tool_refused")[-1]["detail"])
        with self.assertRaises(ValidationError):
            mcp.allow_tool(self.conn, "reg", " ")

    def test_limits_bound_timeout_and_concurrency(self):
        pidfile = self.home / "server.pid"
        self._add(
            "timed",
            extra_args=["--pidfile", str(pidfile)],
            limits={"timeout_seconds": 0.4},
        )
        started = time.monotonic()
        with self.assertRaises(McpError) as exc:
            mcp.call(
                self.conn, "timed", "slow", {"seconds": 5}, cwd=self.home
            )
        self.assertIn("timed out after 0.4s", str(exc.exception))
        self.assertLess(time.monotonic() - started, 2.5)
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail("timed-out MCP child {} is still alive".format(pid))

        conc_pid = self.home / "conc.pid"
        self._add(
            "conc",
            extra_args=["--pidfile", str(conc_pid)],
            limits={"max_concurrency": 1},
        )
        mcp.server_tools(self.conn, "conc", cwd=self.home)
        conc_pid.unlink(missing_ok=True)
        results = {}
        errors = []

        def first_call():
            worker_conn = connect(self.home / "db.sqlite")
            try:
                results["first"] = mcp.call(
                    worker_conn, "conc", "slow", {"seconds": 1.5}, cwd=self.home
                )
            except Exception as exc:  # noqa: BLE001 - surfaced by assertion below
                errors.append(exc)
            finally:
                worker_conn.close()

        thread = threading.Thread(target=first_call)
        thread.start()
        deadline = time.monotonic() + 3.0
        while not conc_pid.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(conc_pid.exists(), "first concurrent call did not spawn")
        started = time.monotonic()
        with self.assertRaises(PolicyDeniedError) as exc:
            mcp.call(self.conn, "conc", "slow", {"seconds": 0.1}, cwd=self.home)
        self.assertIn("max_concurrency", str(exc.exception))
        self.assertLess(time.monotonic() - started, 0.5)
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(
            results["first"]["content"][0]["text"], "slow done"
        )
        for bad_limits in (
            {"timeout_seconds": 0},
            {"timeout_seconds": -1},
            {"timeout_seconds": "fast"},
            {"timeout_seconds": float("nan")},
            {"timeout_seconds": float("inf")},
            {"timeout_seconds": float("-inf")},
            {"max_concurrency": 0},
            {"max_concurrency": 1.5},
            {"max_concurrency": float("nan")},
            {"max_concurrency": float("inf")},
            {"max_concurrency": True},
            {"unknown": 1},
        ):
            with self.assertRaises(ValidationError):
                mcp.add_server(
                    self.conn,
                    "bad",
                    sys.executable,
                    [str(REGISTRY_FIXTURE)],
                    limits=bad_limits,
                    probe_version=False,
                )

    def test_unpinned_legacy_row_is_refused_and_repinned(self):
        resolved = mcp._resolve_command(sys.executable)
        self.conn.execute(
            """
            INSERT INTO mcp_servers(id, command, args, env, status, created_at, last_error)
            VALUES('legacy', ?, ?, '{}', 'configured', ?, NULL)
            """,
            (resolved, canonical([str(REGISTRY_FIXTURE)]), utc_now()),
        )
        self.conn.commit()
        with mock.patch.object(
            mcp.subprocess, "Popen", side_effect=AssertionError("child spawned")
        ):
            with self.assertRaises(PolicyDeniedError) as tools_exc:
                mcp.server_tools(self.conn, "legacy", cwd=self.home)
            with self.assertRaises(PolicyDeniedError) as call_exc:
                mcp.call(self.conn, "legacy", "echo", {}, cwd=self.home)
        self.assertIn("dt mcp pin legacy", str(tools_exc.exception))
        self.assertIn("dt mcp pin legacy", str(call_exc.exception))
        self.assertTrue(self._audits("mcp.pin_refused"))
        run = runtime.propose(
            self.conn,
            self.home,
            "mcp.call",
            {"server": "legacy", "tool": "echo", "arguments": {"text": "x"}},
        )
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "failed")
        self.assertIn("dt mcp pin legacy", run["error"])
        mcp.pin_server(self.conn, "legacy", probe_version=False)
        tools = mcp.server_tools(self.conn, "legacy", cwd=self.home)
        self.assertIn("echo", {tool["name"] for tool in tools})

    def test_trust_report_and_verify_on_unpinned(self):
        self._add("one", probe_version=False)
        resolved = mcp._resolve_command(sys.executable)
        self.conn.execute(
            """
            INSERT INTO mcp_servers(id, command, args, env, status, created_at, last_error)
            VALUES('legacy', ?, ?, '{}', 'configured', ?, NULL)
            """,
            (resolved, canonical([str(REGISTRY_FIXTURE)]), utc_now()),
        )
        self.conn.commit()
        report = {item["id"]: item for item in mcp.trust_report(self.conn)}
        self.assertEqual(report["one"]["pin_state"], "pinned")
        self.assertEqual(report["legacy"]["pin_state"], "unpinned")
        with self.assertRaises(PolicyDeniedError):
            mcp.verify_server(self.conn, "legacy")
        self.assertTrue(self._audits("mcp.pin_refused"))
        mcp.pin_server(self.conn, "one", version="7.7.7", probe_version=False)
        self.assertEqual(mcp.get_server(self.conn, "one")["version"], "7.7.7")
        self.assertTrue(self._audits("mcp.pinned"))


def _child_gone(pid: int, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    proc_path = Path("/proc/{}/stat".format(pid))
    while time.monotonic() < deadline:
        if proc_path.exists():
            try:
                state = proc_path.read_text(encoding="utf-8").split(") ")[1][:1]
            except (OSError, IndexError):
                state = "?"
            if state != "Z":
                time.sleep(0.05)
                continue
        else:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            except PermissionError:
                pass
            time.sleep(0.05)
            continue
        return True
    return False


class McpClientV2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _add(self, server_id="v2", extra_args=None, limits=None, **kwargs):
        args = [str(FIXTURE)] + list(extra_args or [])
        if limits is not None:
            kwargs["limits"] = limits
        return mcp.add_server(
            self.conn, server_id, sys.executable, args, {}, **kwargs
        )

    def _audits(self, action=None):
        if action is None:
            return self.conn.execute("SELECT * FROM audit ORDER BY rowid").fetchall()
        return self.conn.execute(
            "SELECT * FROM audit WHERE action = ? ORDER BY rowid", (action,)
        ).fetchall()

    def _sessions(self):
        return self.conn.execute(
            "SELECT * FROM mcp_sessions ORDER BY rowid"
        ).fetchall()

    def test_progress_ordered_unknown_token_truncated_and_bounded(self):
        self._add()
        collected = []
        result = mcp.call(
            self.conn,
            "v2",
            "progress",
            {"count": 3, "unknown_token": True, "message": "p"},
            cwd=self.home,
            progress=collected.append,
        )
        self.assertEqual(result["content"][0]["text"], "progress done")
        self.assertEqual([entry["seq"] for entry in collected], [1, 2, 3])
        self.assertEqual([entry["progress"] for entry in collected], [1, 2, 3])
        self.assertEqual([entry["total"] for entry in collected], [3, 3, 3])
        self.assertEqual([entry["message"] for entry in collected], ["p 1", "p 2", "p 3"])
        for entry in collected:
            self.assertEqual(set(entry), {"seq", "progress", "total", "message"})

        long_msg = []
        mcp.call(
            self.conn,
            "v2",
            "progress",
            {"count": 1, "message": "x" * 300},
            cwd=self.home,
            progress=long_msg.append,
        )
        self.assertEqual(len(long_msg[0]["message"]), 200)

        # Runtime ledger records progress on the executed step with the tool
        # result unchanged; more than 100 entries keeps the last 100.
        run = runtime.propose(
            self.conn,
            self.home,
            "mcp.call",
            {"server": "v2", "tool": "progress", "arguments": {"count": 105, "message": "m"}},
        )
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "completed")
        executed = [step for step in run["steps"] if step["kind"] == "executed"][0]
        payload = executed["payload"]
        self.assertEqual(payload["data"]["result"]["content"][0]["text"], "progress done")
        progress = payload["progress"]
        self.assertEqual(progress["dropped"], 5)
        self.assertEqual(len(progress["entries"]), 100)
        self.assertEqual(progress["entries"][0]["seq"], 6)
        self.assertEqual(progress["entries"][-1]["seq"], 105)
        self.assertEqual(
            set(progress["entries"][0]),
            {"seq", "progress", "total", "message"},
        )
        session = self._sessions()[-1]
        stored = json.loads(session["progress_json"])
        self.assertEqual(stored["dropped"], 5)
        self.assertEqual(len(stored["entries"]), 100)

    def test_timeout_cancel_and_no_orphans(self):
        pidfile = self.home / "server.pid"
        cancel_log = self.home / "cancel.log"
        self._add(
            extra_args=[
                "--ignore-sigterm",
                "--pidfile",
                str(pidfile),
                "--cancel-log",
                str(cancel_log),
            ],
            limits={"timeout_seconds": 0.4},
        )
        started = time.monotonic()
        with self.assertRaises(McpError) as exc:
            mcp.call(self.conn, "v2", "slow", {"seconds": 30}, cwd=self.home)
        self.assertIn("MCP call timed out", str(exc.exception))
        self.assertIn("timed out after 0.4s", str(exc.exception))
        self.assertLess(time.monotonic() - started, 5.5)
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        self.assertTrue(_child_gone(pid), "timed-out child {} still alive".format(pid))
        cancelled = [
            json.loads(line)
            for line in cancel_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertTrue(cancelled)
        self.assertEqual(cancelled[0]["reason"], "timeout")
        session = self._sessions()[-1]
        self.assertEqual(session["state"], "timed_out")

        # Explicit cancel() is idempotent and the pending call raises cancelled.
        pidfile.unlink(missing_ok=True)
        cancel_log.unlink(missing_ok=True)
        client = mcp.McpStdioClient(
            [
                sys.executable,
                str(FIXTURE),
                "--ignore-sigterm",
                "--pidfile",
                str(pidfile),
                "--cancel-log",
                str(cancel_log),
            ],
            cwd=self.home,
            timeout=10,
        )
        errors = []

        def _pending():
            try:
                client.call_tool("slow", {"seconds": 30})
            except Exception as exc:  # noqa: BLE001 - asserted below
                errors.append(exc)

        with client:
            client.initialize()
            thread = threading.Thread(target=_pending)
            thread.start()
            deadline = time.monotonic() + 5.0
            while (
                client.active_request_id is None or not pidfile.exists()
            ) and time.monotonic() < deadline:
                time.sleep(0.02)
            rid = client.active_request_id
            self.assertIsNotNone(rid)
            child_pid = int(pidfile.read_text(encoding="utf-8").strip())
            client.cancel(rid, reason="test-cancel")
            client.cancel(rid, reason="test-cancel")
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertIn("cancelled", str(errors[0]))
            self.assertTrue(
                _child_gone(child_pid), "cancelled child {} still alive".format(child_pid)
            )
            log_rows = [
                json.loads(line)
                for line in cancel_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(log_rows), 1)
            self.assertEqual(log_rows[0]["requestId"], rid)
            self.assertEqual(log_rows[0]["reason"], "test-cancel")

        # A normal call leaves no child behind.
        pidfile.unlink(missing_ok=True)
        mcp.server_tools(self.conn, "v2", cwd=self.home)
        self.assertTrue(pidfile.exists())
        normal_pid = int(pidfile.read_text(encoding="utf-8").strip())
        self.assertTrue(
            _child_gone(normal_pid), "normal child {} still alive".format(normal_pid)
        )

    def test_cancel_during_request_write_reports_cancelled(self):
        client = mcp.McpStdioClient(
            [sys.executable, str(FIXTURE)], cwd=self.home, timeout=5
        )
        fake = mock.Mock()
        fake.stdin = mock.Mock()
        fake.stdout = mock.Mock()
        fake.stderr = None
        client.proc = fake
        observed = []

        def racing_write(inner, payload):
            observed.append(inner.active_request_id)
            inner.cancel(inner.last_request_id, reason="race")
            raise McpError("MCP server closed the stream")

        with mock.patch.object(
            mcp.McpStdioClient, "_write", racing_write
        ), mock.patch.object(mcp, "_terminate_process_group"):
            with self.assertRaises(McpError) as exc:
                client.request(
                    "tools/call", {"name": "slow", "arguments": {"seconds": 30}}
                )
        self.assertEqual(str(exc.exception), "MCP call cancelled")
        self.assertEqual(observed, [None])
        self.assertIsNone(client.proc)
        self.assertIsNone(client.active_request_id)

    def test_runtime_step_timeout_cancels_and_reaps(self):
        pidfile = self.home / "runtime.pid"
        cancel_log = self.home / "runtime-cancel.log"
        self._add(
            "slow",
            extra_args=[
                "--ignore-sigterm",
                "--pidfile",
                str(pidfile),
                "--cancel-log",
                str(cancel_log),
            ],
        )
        set_setting(self.conn, "runtime.step_timeout_seconds", "0.5")
        run = runtime.propose(
            self.conn,
            self.home,
            "mcp.call",
            {"server": "slow", "tool": "slow", "arguments": {"seconds": 30}},
        )
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "failed")
        self.assertIn("timed out", run["error"])
        self.assertTrue(pidfile.exists())
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        self.assertTrue(_child_gone(pid), "runtime-timed-out child {} alive".format(pid))
        log_rows = [
            json.loads(line)
            for line in cancel_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertTrue(log_rows)
        session = self._sessions()[-1]
        self.assertIn(session["state"], ("failed", "timed_out"))

    def test_server_requests_refused_by_default_and_policy(self):
        response_log = self.home / "response.log"
        self._add(extra_args=["--response-log", str(response_log)])
        calls = []

        def handler(method, params):
            calls.append((method, params))
            return {"role": "assistant", "content": {"type": "text", "text": "no"}}

        # Disabled by default: handler is never invoked, the wire gets a
        # JSON-RPC error, the audit records the refusal and the call fails.
        with self.assertRaises(PolicyDeniedError):
            mcp.call(
                self.conn,
                "v2",
                "sampling",
                {},
                cwd=self.home,
                server_requests=handler,
            )
        self.assertEqual(calls, [])
        self.assertTrue(self._audits("mcp.server_request_refused"))
        self.assertFalse(self._audits("mcp.server_request_accepted"))
        reply = json.loads(response_log.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(reply["error"]["code"], -32601)
        self.assertEqual(self._sessions()[-1]["state"], "failed")

        # Runtime never passes a handler, so even with the setting enabled the
        # default policy refuses server requests.
        set_setting(self.conn, "mcp.allow_server_requests", "1")
        run = runtime.propose(
            self.conn,
            self.home,
            "mcp.call",
            {"server": "v2", "tool": "sampling", "arguments": {}},
        )
        run = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(run["state"], "failed")
        self.assertIn("refused", run["error"])
        reply = json.loads(response_log.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(reply["error"]["code"], -32601)

    def test_server_requests_validation_and_acceptance(self):
        response_log = self.home / "accepted.log"
        self._add(extra_args=["--response-log", str(response_log)])
        set_setting(self.conn, "mcp.allow_server_requests", "1")
        calls = []

        def sampling_handler(method, params):
            calls.append(method)
            return {
                "role": "assistant",
                "content": {"type": "text", "text": "answer"},
            }

        result = mcp.call(
            self.conn,
            "v2",
            "sampling",
            {},
            cwd=self.home,
            server_requests=sampling_handler,
        )
        self.assertEqual(result["content"][0]["text"], "server request accepted")
        self.assertEqual(calls, ["sampling/createMessage"])
        self.assertTrue(self._audits("mcp.server_request_accepted"))
        reply = json.loads(response_log.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(reply["result"]["role"], "assistant")

        def elicit_handler(method, params):
            calls.append(method)
            return {"action": "accept", "content": {"choice": "a"}}

        result = mcp.call(
            self.conn,
            "v2",
            "elicitation",
            {},
            cwd=self.home,
            server_requests=elicit_handler,
        )
        self.assertEqual(result["content"][0]["text"], "server request accepted")
        reply = json.loads(response_log.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(reply["result"]["content"], {"choice": "a"})

        # Invalid request: maxTokens over the bound and a prompt secret that
        # must not reach the handler, audit rows, or the session error.
        calls.clear()
        secret_request = {
            "messages": [
                {
                    "role": "user",
                    "content": {"type": "text", "text": "PROMPT-SECRET-123"},
                }
            ],
            "maxTokens": 10000,
        }
        with self.assertRaises(PolicyDeniedError):
            mcp.call(
                self.conn,
                "v2",
                "sampling",
                {"request": secret_request},
                cwd=self.home,
                server_requests=sampling_handler,
            )
        self.assertEqual(calls, [])
        reply = json.loads(response_log.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(reply["error"]["code"], -32602)
        self.assertIn("maxTokens", self._audits("mcp.server_request_refused")[-1]["detail"])

        huge_schema = {
            "message": "Pick",
            "requestedSchema": {
                "type": "object",
                "properties": {"p{}".format(i): {"type": "string"} for i in range(21)},
                "required": ["p0"],
            },
        }
        with self.assertRaises(PolicyDeniedError):
            mcp.call(
                self.conn,
                "v2",
                "elicitation",
                {"request": huge_schema},
                cwd=self.home,
                server_requests=elicit_handler,
            )
        bad_required = {
            "message": "Pick",
            "requestedSchema": {
                "type": "object",
                "properties": {"choice": {"type": "string"}},
                "required": ["missing"],
            },
        }
        with self.assertRaises(PolicyDeniedError):
            mcp.call(
                self.conn,
                "v2",
                "elicitation",
                {"request": bad_required},
                cwd=self.home,
                server_requests=elicit_handler,
            )
        self.assertEqual(calls, [])

        # Invalid handler response is refused and never sent as a result.
        secret_calls = []

        def bad_response_handler(method, params):
            secret_calls.append(method)
            return {"role": "user", "content": "SECRET-RESPONSE"}

        with self.assertRaises(PolicyDeniedError):
            mcp.call(
                self.conn,
                "v2",
                "sampling",
                {},
                cwd=self.home,
                server_requests=bad_response_handler,
            )
        self.assertEqual(secret_calls, ["sampling/createMessage"])
        reply = json.loads(response_log.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(reply["error"]["code"], -32602)
        self.assertEqual(
            json.loads(self._audits("mcp.server_request_refused")[-1]["detail"])["reason"],
            "invalid_response",
        )

        # Handler exception: error reply, audit, McpError, no raw text leaked.
        def boom(method, params):
            raise RuntimeError("PROMPT-SECRET-123")

        with self.assertRaises(McpError) as exc:
            mcp.call(
                self.conn,
                "v2",
                "sampling",
                {},
                cwd=self.home,
                server_requests=boom,
            )
        self.assertNotIn("PROMPT-SECRET-123", str(exc.exception))
        self.assertEqual(
            json.loads(self._audits("mcp.server_request_refused")[-1]["detail"])["reason"],
            "handler_error",
        )
        audit_dump = json.dumps(
            [
                row["detail"]
                for row in self._audits()
                if row["action"].startswith("mcp.server_request_")
            ]
        )
        self.assertNotIn("PROMPT-SECRET-123", audit_dump)
        self.assertNotIn("SECRET-RESPONSE", audit_dump)
        session_dump = json.dumps([dict(row) for row in self._sessions()])
        self.assertNotIn("PROMPT-SECRET-123", session_dump)
        self.assertNotIn("SECRET-RESPONSE", session_dump)

    def test_message_bounds_and_setting_validation(self):
        pidfile = self.home / "huge.pid"
        self._add(extra_args=["--pidfile", str(pidfile)])
        set_setting(self.conn, "mcp.max_message_bytes", "16384")
        self.assertEqual(
            mcp.call(self.conn, "v2", "echo", {"text": "ok"}, cwd=self.home)[
                "content"
            ][0]["text"],
            "ok",
        )
        with self.assertRaises(McpError) as exc:
            mcp.call(self.conn, "v2", "huge", {"bytes": 40000}, cwd=self.home)
        self.assertIn("MCP message too large", str(exc.exception))
        self.assertEqual(self._sessions()[-1]["state"], "failed")
        pid = int(pidfile.read_text(encoding="utf-8").strip())
        self.assertTrue(_child_gone(pid))

        set_setting(self.conn, "mcp.max_message_bytes", "")
        set_setting(self.conn, "mcp.max_concurrent_calls", "1")
        started = threading.Event()
        errors = []
        result = {}

        def first():
            worker = connect(self.home / "db.sqlite")
            try:
                started.set()
                result["first"] = mcp.call(
                    worker, "v2", "slow", {"seconds": 1.0}, cwd=self.home
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                worker.close()

        pidfile.unlink(missing_ok=True)
        thread = threading.Thread(target=first)
        thread.start()
        deadline = time.monotonic() + 4.0
        while not pidfile.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(pidfile.exists())
        with mock.patch.object(
            mcp.subprocess, "Popen", side_effect=AssertionError("child spawned")
        ):
            with self.assertRaises(PolicyDeniedError) as exc:
                mcp.call(self.conn, "v2", "echo", {"text": "x"}, cwd=self.home)
        self.assertIn("max_concurrency", str(exc.exception))
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(
            result["first"]["content"][0]["text"], "slow done"
        )
        set_setting(self.conn, "mcp.max_concurrent_calls", "")

        for key, bad_values in (
            ("mcp.max_concurrent_calls", ["0", "-1", "abc", "1.5"]),
            ("mcp.max_message_bytes", ["0", "-5", "x"]),
            ("mcp.session_lease_seconds", ["0", "x"]),
            ("mcp.sampling_max_tokens", ["0", "x"]),
            ("mcp.allow_server_requests", ["maybe", "2"]),
        ):
            for value in bad_values:
                set_setting(self.conn, key, value)
                with self.assertRaises(ValidationError, msg="{}={}".format(key, value)):
                    mcp.call(
                        self.conn,
                        "v2",
                        "echo",
                        {"text": "x"},
                        cwd=self.home,
                    )
                set_setting(self.conn, key, "")
        with self.assertRaises(ValidationError):
            mcp.call(self.conn, "v2", "echo", {"text": "x"}, cwd=self.home, timeout=0)

    def test_sessions_lifecycle_interrupted_and_no_raw_text(self):
        self._add()
        secret = "SECRET-ARG-456"
        mcp.call(self.conn, "v2", "echo", {"text": secret}, cwd=self.home)
        rows = self._sessions()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "completed")
        self.assertIsNotNone(rows[0]["request_id"])
        self.assertIsNotNone(rows[0]["closed_at"])
        self.assertIsNone(rows[0]["progress_json"])
        self.assertNotIn(secret, json.dumps([dict(row) for row in rows]))

        # Every lifecycle closes in a terminal state, even on exceptions.
        with self.assertRaises(PolicyDeniedError):
            mcp.call(self.conn, "v2", "missing-tool", {}, cwd=self.home)
        self.assertEqual(self._sessions()[-1]["state"], "failed")
        self.assertIn("not exposed", self._sessions()[-1]["error"])

        with mock.patch.object(
            mcp.McpStdioClient,
            "call_tool",
            side_effect=McpError("MCP call cancelled"),
        ):
            with self.assertRaises(McpError):
                mcp.call(self.conn, "v2", "echo", {"text": "x"}, cwd=self.home)
        self.assertEqual(self._sessions()[-1]["state"], "cancelled")

        timeout_server = self._add(
            "timeout", limits={"timeout_seconds": 0.3}
        )
        self.assertEqual(timeout_server["id"], "timeout")
        with self.assertRaises(McpError):
            mcp.call(self.conn, "timeout", "slow", {"seconds": 30}, cwd=self.home)
        states = [row["state"] for row in self._sessions() if row["server_id"] == "timeout"]
        self.assertEqual(states, ["timed_out"])

        # server_tools also opens exactly one session per client lifecycle.
        before = len(self._sessions())
        mcp.server_tools(self.conn, "v2", cwd=self.home)
        rows = self._sessions()
        self.assertEqual(len(rows), before + 1)
        self.assertEqual(rows[-1]["state"], "completed")

        # A running session older than the lease is marked interrupted on the
        # next client operation for that server and audited; a fresh one stays.
        now = datetime.now(timezone.utc).replace(microsecond=0)
        old_started = (now - timedelta(seconds=1000)).isoformat()
        self.conn.execute(
            "INSERT INTO mcp_sessions(id, server_id, request_id, state, progress_json,"
            " started_at, closed_at, error) VALUES('old1', 'v2', NULL, 'running', NULL, ?, NULL, NULL)",
            (old_started,),
        )
        self.conn.execute(
            "INSERT INTO mcp_sessions(id, server_id, request_id, state, progress_json,"
            " started_at, closed_at, error) VALUES('fresh1', 'v2', NULL, 'running', NULL, ?, NULL, NULL)",
            (now.isoformat(),),
        )
        self.conn.commit()
        mcp.call(self.conn, "v2", "echo", {"text": "x"}, cwd=self.home)
        old = self.conn.execute(
            "SELECT * FROM mcp_sessions WHERE id = 'old1'"
        ).fetchone()
        fresh = self.conn.execute(
            "SELECT * FROM mcp_sessions WHERE id = 'fresh1'"
        ).fetchone()
        self.assertEqual(old["state"], "interrupted")
        self.assertIsNotNone(old["closed_at"])
        self.assertEqual(fresh["state"], "running")
        interrupted = self._audits("mcp.session_interrupted")
        self.assertEqual(len(interrupted), 1)
        self.assertEqual(interrupted[0]["target"], "v2")
        self.assertIn("old1", interrupted[0]["detail"])

    def test_v53_migration_adds_sessions_table(self):
        table = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'mcp_sessions'"
        ).fetchone()
        self.assertIsNotNone(table)
        columns = {
            row["name"] for row in self.conn.execute("PRAGMA table_info(mcp_sessions)")
        }
        self.assertEqual(
            columns,
            {
                "id",
                "server_id",
                "request_id",
                "state",
                "progress_json",
                "started_at",
                "closed_at",
                "error",
            },
        )
        index = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
            " AND name = 'idx_mcp_sessions_server_state'"
        ).fetchone()
        self.assertIsNotNone(index)


if __name__ == "__main__":
    unittest.main()

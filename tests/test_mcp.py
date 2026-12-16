import json
import os
import sys
import tempfile
import threading
import time
import unittest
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
        self.assertEqual(migrations.LATEST_VERSION, 52)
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


if __name__ == "__main__":
    unittest.main()

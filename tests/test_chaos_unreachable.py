"""Measurement for #546 AC6: no injection entry is reachable from CLI or API.

Names match when one of their ``-_.``-separated tokens starts with ``chaos``,
``fault``, ``inject`` or ``hook``. The match is token-based rather than a raw
substring search because ``webhook`` is an existing, legitimate subcommand and
API path: a substring search would make this assertion unsatisfiable on main,
and the test would have to be weakened instead of made correct. The two exact
``webhook`` tokens are allowlisted by name, while prefixes such as ``hooks`` or
``injector`` still match, so an injection entry cannot hide behind a longer
token.

The negative fixtures below prove the check bites: a parser with a registered
``chaos`` subcommand and a path list with ``/v1/chaos`` must be reported, and
``hooks``/``injector`` must be caught while ``webhook`` is not.
"""

import argparse
import ast
import importlib
import re
import socket
import unittest
from pathlib import Path

from daythread import cli, net, runtime, server, tools
from tests.chaos import clock, crash, delivery, network

REPO = Path(__file__).resolve().parents[1]
CORE = REPO / "daythread"
WORDS = {"chaos", "fault", "inject", "hook"}
ALLOWLIST = {"webhook", "webhooks"}
CHAOS_MODULES = (
    "tests.chaos.crash",
    "tests.chaos.delivery",
    "tests.chaos.network",
    "tests.chaos.clock",
    "tests.chaos.env",
    "tests.chaos.report",
    "tests.chaos.harness",
)


def tokens(name):
    return {part.lower() for part in re.findall(r"[A-Za-z0-9]+", name)}


def matching_names(names):
    matched = []
    for name in names:
        for token in tokens(name):
            if token in ALLOWLIST:
                continue
            if any(token.startswith(word) for word in WORDS):
                matched.append(name)
                break
    return sorted(matched)


def parser_names(parser):
    """Every subcommand name and every option string in the parser tree."""
    names, options = [], []

    def visit(current):
        for action in current._actions:
            options.extend(action.option_strings)
            if isinstance(action, argparse._SubParsersAction):
                for name, subparser in action.choices.items():
                    names.append(name)
                    visit(subparser)

    visit(parser)
    return names, options


class CliSurfaceTest(unittest.TestCase):
    def test_no_subcommand_or_option_names_an_injection_entry(self):
        names, options = parser_names(cli.build_parser())
        self.assertEqual(matching_names(names), [])
        self.assertEqual(matching_names(options), [])

    def test_the_check_bites_on_a_registered_chaos_subcommand(self):
        parser = cli.build_parser()
        subparsers = [
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        ][0]
        subparsers.add_parser("chaos")
        names, options = parser_names(parser)
        self.assertEqual(matching_names(names), ["chaos"])
        self.assertEqual(matching_names(options), [])


class MatchingRuleTest(unittest.TestCase):
    def test_prefixes_are_caught_and_the_webhook_tokens_are_not(self):
        caught = ["hooks", "injector", "chaosy", "/v1/chaosrunner"]
        allowed = ["webhook", "webhooks", "/v1/webhooks/events", "clock"]
        self.assertEqual(matching_names(caught), sorted(caught))
        self.assertEqual(matching_names(allowed), [])

    def test_a_webhook_option_is_not_mistaken_for_a_hook(self):
        self.assertEqual(matching_names(["--webhook-url", "--hook"]), ["--hook"])


class ApiSurfaceTest(unittest.TestCase):
    def test_no_openapi_path_names_an_injection_entry(self):
        paths = list(server._openapi()["paths"])
        self.assertTrue(paths)
        self.assertEqual(matching_names(paths), [])

    def test_the_path_check_bites(self):
        paths = list(server._openapi()["paths"]) + ["/v1/chaos"]
        self.assertEqual(matching_names(paths), ["/v1/chaos"])


class CoreTreeTest(unittest.TestCase):
    def test_the_core_never_imports_the_chaos_package_or_reads_the_flag(self):
        offenders = []
        for path in sorted(CORE.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "tests.chaos" or alias.name.startswith(
                            "tests.chaos."
                        ):
                            offenders.append((path.name, alias.name))
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    if module == "tests.chaos" or module.startswith("tests.chaos."):
                        offenders.append((path.name, module))
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if node.value == "DAYTHREAD_CHAOS" or node.value.startswith(
                        "tests.chaos"
                    ):
                        offenders.append((path.name, node.value))
        self.assertEqual(offenders, [])

    def test_importing_the_chaos_modules_installs_no_patch(self):
        watched = {
            "runtime.execute_run": runtime.execute_run,
            "runtime._execute_step": runtime._execute_step,
            "runtime._run_isolated": runtime._run_isolated,
            "tools.TOOLS": tools.TOOLS,
            "tools.note.write": tools.TOOLS["note.write"].handler,
            "net._resolve": net._resolve,
            "net._connect": net._connect,
            "net.time": net.time,
        }
        for name in CHAOS_MODULES:
            importlib.reload(importlib.import_module(name))
        after = {
            "runtime.execute_run": runtime.execute_run,
            "runtime._execute_step": runtime._execute_step,
            "runtime._run_isolated": runtime._run_isolated,
            "tools.TOOLS": tools.TOOLS,
            "tools.note.write": tools.TOOLS["note.write"].handler,
            "net._resolve": net._resolve,
            "net._connect": net._connect,
            "net.time": net.time,
        }
        self.assertEqual(after, watched)

    def test_each_injector_restores_state_when_its_block_exits(self):
        def snapshot():
            return {
                "execute_run": runtime.execute_run,
                "execute_step": runtime._execute_step,
                "run_isolated": runtime._run_isolated,
                "note_handler": tools.TOOLS["note.write"].handler,
                "socket": socket.socket,
                "create_connection": socket.create_connection,
                "getaddrinfo": socket.getaddrinfo,
                "resolve": net._resolve,
                "connect": net._connect,
                "net_time": net.time,
                "datetime": runtime.datetime,
                "utc_now": runtime.utc_now,
            }

        before = snapshot()
        for context in (
            crash.crash_before_step("s1"),
            crash.crash_at_tool_call("note.write"),
            delivery.kill_before_delivery("message.send"),
            delivery.kill_after_delivery("message.send"),
            network.no_real_network(),
            network.vetted_addresses(network.PUBLIC_IP),
            network.connection_fault("refused"),
            clock.frozen_egress_clock(),
            clock.frozen_runtime_clock(),
        ):
            with context:
                pass
        self.assertEqual(snapshot(), before)


if __name__ == "__main__":
    unittest.main()

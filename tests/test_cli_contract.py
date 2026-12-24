"""The `--json` contract that docs/CLI.md states, checked against the parser.

`--json` is registered once as a *global* option (`daythread/cli.py:155`), so
`dt --json <command>` parses for every command in the tree. A command that the
docs show as `dt <command> --json` has to accept the flag *after* its leaf
subcommand too, and that half is per-command work: each leaf parser is built by
hand, and only some of them mirror the global flag with
`default=argparse.SUPPRESS` so the global value survives.

Twelve documented commands did not accept it (issue #123, slice S1), which made
the documented form `dt fact list --json` an argparse error rather than machine
output. This file is the contract: argv taken from docs/CLI.md, with values
because argparse enforces required positionals.
"""

import argparse
import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import errors
from daythread.cli import build_parser, main

ROOT = Path(__file__).resolve().parent.parent

# argv exactly as docs/CLI.md documents the command, minus the trailing --json.
# test_the_contract_table_matches_documented_forms keeps this table and the
# forms documented in docs/CLI.md in bijection.
DOCUMENTED_JSON_ARGV = [
    ["doctor"],
    ["i18n", "check"],
    ["db", "status"],
    ["db", "verify"],
    ["db", "encrypt"],
    ["fact", "list"],
    ["fact", "search", "needle"],
    ["fact", "candidates"],
    ["fact", "accept", "1"],
    ["fact", "reject", "1"],
    ["entity", "list"],
    ["task", "list"],
    ["human", "list"],
    ["human", "show", "1"],
    ["device", "list"],
    ["device", "show", "1"],
    ["device", "pair", "request"],
    ["device", "pair", "approve", "CODE"],
    ["device", "pair", "accept", "TOKEN"],
    ["budget", "show", "--day"],
    ["consent", "list"],
    ["flags", "list"],
    ["controls"],
    ["connector", "list"],
    ["notifications"],
    ["audit", "sink", "--flush"],
    ["config", "show"],
    ["policy", "lint", "policy.json"],
    ["model", "cache", "stats"],
    ["model", "route", "--task", "chat"],
    ["show", "1"],
    ["ledger", "1"],
    ["breaker", "list"],
    ["budget", "set", "--run", "max_tokens=1000"],
    ["connector", "token", "status"],
    ["connector", "secret", "status", "google"],
    ["connector", "validate", "connector.json"],
    ["connector", "test", "github.notifications"],
    ["connector", "verify", "bundle.json"],
    ["connector", "inspect", "bundle.json"],
    ["connector", "trust", "list"],
    ["mcp", "pin", "srv"],
    ["mcp", "verify", "srv"],
    ["mcp", "diff", "srv"],
    ["mcp", "allow", "srv", "--tool", "echo"],
    ["mcp", "trust"],
    ["consent", "revoke", "1"],
    ["taint", "downgrade", "message", "m1", "--consent", "c1", "--reason", "ok"],
    ["db", "migrate"],
    ["dlp", "scan", "--file", "notes.txt"],
    ["guardrail", "scan", "--file", "notes.txt"],
    ["guardrail", "status"],
    ["memory", "key", "status"],
    ["memory", "key", "rotate", "--sensitivity", "health"],
    ["keys", "status"],
    ["keys", "storage", "--to", "fallback"],
    ["flags", "reset", "flag"],
    ["flags", "set", "flag", "on"],
    ["model", "local", "list"],
    ["model", "local", "status"],
    ["model", "local", "caps"],
    ["model", "local", "pull", "llama3.2:1b"],
    ["net", "allowlist", "add", "host.example"],
    ["net", "allowlist", "ls"],
    ["net", "allowlist", "rm", "host.example"],
    ["notifications", "flush"],
    ["notifications", "send", "1"],
    ["outbound", "check", "--url", "https://x.test/"],
    ["policy", "explain", "--tool", "message.send"],
    ["profile", "run", "smoke"],
    ["receipt", "1"],
    ["sync", "blobs", "add", "notes.txt"],
    ["sync", "blobs", "status"],
    ["sync", "blobs", "gc"],
    ["sync", "conflicts"],
    ["sync", "conflicts", "resolve", "1", "--mode", "keep_local",
     "--expected-local-version", "1"],
    ["sync", "status"],
    ["relay", "status"],
    ["relay", "gc", "--retention-days", "7"],
    ["proactive"],
    ["signal", "add", "--source", "s", "--kind", "k"],
    ["otel", "status"],
    ["otel", "test"],
    ["otel", "trace", "1"],
    ["update", "verify", "--manifest", "m.json", "--public-key", "m.pub"],
]


def _subparsers(parser):
    return [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]


def _accepts_stop(parser):
    actions = _subparsers(parser)
    return not actions or not any(getattr(a, "required", False) for a in actions)


def _documented_paths_in(command, root):
    """Subcommand paths from one `dt ... --json` string, if it documents one."""
    command = command.split("#", 1)[0].strip()
    match = re.search(r"(?<![\w-])dt\s+(.*)", command)
    if not match:
        return set()
    tokens = match.group(1).replace("`", "").split()
    if not any(token.strip("[]") == "--json" for token in tokens):
        return set()
    states = [((), root)]
    for raw in tokens:
        token = raw.strip("[]").rstrip(".,;:")
        if not token or token.startswith("-"):
            continue
        alternatives = [p.strip("[]").rstrip(".,;:") for p in re.split(r"\\?\|", token) if p]
        next_states = []
        for path, parser in states:
            choices = {}
            for action in _subparsers(parser):
                choices.update(action.choices)
            matched = [(alt, choices[alt]) for alt in alternatives if alt in choices]
            if matched:
                for alt, child in matched:
                    next_states.append((path + (alt,), child))
            else:
                next_states.append((path, parser))
        states = next_states
    return {path for path, parser in states if path and _accepts_stop(parser)}


def _documented_json_paths():
    """Every subcommand path docs/CLI.md documents with `--json`."""
    root = build_parser()
    text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
    commands, current, fence = [], None, False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            if current is not None:
                commands.append(current)
                current = None
            fence = not fence
            continue
        if not fence:
            for match in re.finditer(r"`([^`]*)`", line):
                if "dt " in match.group(1) and "--json" in match.group(1):
                    commands.append(match.group(1))
            continue
        if stripped.startswith(("dt ", "$ dt ")):
            if current is not None:
                commands.append(current)
            current = re.sub(r"^\$ ", "", stripped)
        elif (
            current is not None
            and stripped
            and line[:1].isspace()
            and not stripped.startswith("#")
        ):
            current += " " + stripped
        elif current is not None:
            commands.append(current)
            current = None
    if current is not None:
        commands.append(current)
    paths = set()
    for command in commands:
        paths.update(_documented_paths_in(command, root))
    return paths


def _leaves(root=None):
    """Every leaf subcommand in the parser tree, as (path, parser) pairs."""
    out = []
    stack = [([], root or build_parser())]
    while stack:
        path, parser = stack.pop()
        subparsers = [
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        ]
        if not subparsers:
            if path:
                out.append((path, parser))
            continue
        for action in subparsers:
            for name, child in action.choices.items():
                stack.append((path + [name], child))
    return out


def _parse(argv):
    """Parse without letting argparse print a usage block on the way out."""
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        return build_parser().parse_args(argv)


class JsonAfterLeafTest(unittest.TestCase):
    def test_documented_commands_accept_json_after_the_leaf(self):
        for argv in DOCUMENTED_JSON_ARGV:
            with self.subTest(command=" ".join(argv)):
                args = _parse(argv + ["--json"])
                self.assertTrue(
                    getattr(args, "as_json", False),
                    f"`dt {' '.join(argv)} --json` parsed but did not set as_json",
                )

    def test_global_position_still_parses_every_documented_command(self):
        for argv in DOCUMENTED_JSON_ARGV:
            with self.subTest(command=" ".join(argv)):
                args = _parse(["--json"] + argv)
                self.assertTrue(getattr(args, "as_json", False))

    def test_the_leaf_flag_does_not_shadow_the_global_one(self):
        # `dt --json fact list` and `dt fact list --json` must both hold; a leaf
        # that defaulted as_json to False would erase the global value.
        self.assertTrue(_parse(["--json", "fact", "list"]).as_json)
        self.assertTrue(_parse(["fact", "list", "--json"]).as_json)
        self.assertFalse(_parse(["fact", "list"]).as_json)

    def test_no_leaf_flag_can_erase_the_global_one(self):
        # The table above can only cover the commands someone remembered to
        # write down; this walks the whole tree so a leaf that copies the flag
        # with `default=False` (the `device show` defect) fails without needing
        # an entry. argparse applies a leaf default to the same namespace the
        # global parser filled, so only SUPPRESS keeps `dt --json <cmd>` true.
        for path, leaf in _leaves():
            if not any(
                isinstance(a, argparse._StoreTrueAction) and a.dest == "as_json"
                for a in leaf._actions
            ):
                continue
            with self.subTest(command=" ".join(path)):
                self.assertIs(
                    leaf.get_default("as_json"),
                    argparse.SUPPRESS,
                    f"`dt {' '.join(path)}` copies --json without SUPPRESS and "
                    "would erase the global flag",
                )

    def test_json_stays_rejected_where_no_contract_exists(self):
        # the opt-in above is per command: a leaf without a JSON form must keep
        # refusing the flag instead of silently accepting a no-op.
        for argv in (["init"], ["migrate"], ["demo"]):
            with self.subTest(command=" ".join(argv)):
                with self.assertRaises(SystemExit):
                    _parse(argv + ["--json"])

    def test_the_contract_table_matches_documented_forms(self):
        root = build_parser()
        documented = _documented_json_paths()
        table = [
            next(iter(_documented_paths_in("dt " + " ".join(argv) + " --json", root)))
            for argv in DOCUMENTED_JSON_ARGV
        ]
        self.assertEqual(
            len(table), len(set(table)), "DOCUMENTED_JSON_ARGV repeats a command"
        )
        self.assertEqual(
            set(table),
            documented,
            "docs/CLI.md and DOCUMENTED_JSON_ARGV must list the same `--json` "
            "commands; only in docs: {}; only in the table: {}".format(
                sorted(documented - set(table)),
                sorted(set(table) - documented),
            ),
        )


class ExitCodeContractTest(unittest.TestCase):
    """The 0-8 table pinned to the catalogue, and every code driven at least once.

    The table in ``docs/CLI.md`` and ``errors.EXIT_CODES`` are two hand-written
    surfaces that describe the same numbers; a code added to one and not the
    other is a contract that lies to half its readers.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = str(Path(self.tmp.name) / "home")

    def documented_table(self):
        """Exit code -> (meaning, example) from the table's four-cell rows.

        The example cell is what names ``dt ...``; parsing only the meaning
        column once left the command guard vacuous, because no meaning cell
        contains a command (#565 review).
        """
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        section = text.split("## Exit codes", 1)[1].split("\n## ", 1)[0]
        rows = {}
        for line in section.splitlines():
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) == 3 and re.fullmatch(r"`\d+`", cells[0]):
                rows[int(cells[0].strip("`"))] = (cells[1], cells[2])
        return rows

    def run_cli(self, argv, dispatch=None):
        out, err = io.StringIO(), io.StringIO()
        patcher = (
            mock.patch("daythread.cli._dispatch", side_effect=dispatch)
            if dispatch is not None
            else contextlib.nullcontext()
        )
        with patcher, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_every_catalogue_code_has_a_documented_exit_status(self):
        rows = self.documented_table()
        self.assertEqual(sorted(rows), list(range(9)), "the table must list 0-8")
        every = {errors.EXIT_OK, errors.EXIT_FAILED, errors.NOT_FOUND_EXIT}
        every.update(errors.EXIT_CODES.values())
        self.assertEqual(sorted(every), sorted(rows))
        for code, entry in errors.CATALOG.items():
            with self.subTest(code=code):
                self.assertIn(entry.exit_code, rows)

    def test_one_catalogue_code_per_exit_code_two_of_them_through_the_parser(self):
        # 0: a command that writes nothing does succeed.
        self.assertEqual(self.run_cli(["--home", self.home, "init"])[0], 0)
        # 1: a verdict is the command's answer, not an error family.
        self.assertEqual(errors.exit_code_for("bench_error", "internal"), 1)
        # 3: a real argv, no mock - a documented example of the table.
        code, _, err = self.run_cli(["--home", self.home, "connector", "validate", "missing.json"])
        self.assertEqual(code, errors.NOT_FOUND_EXIT, err)
        # 2 and 4-8: the dispatch raises, and the exit code has to come from the
        # catalogue entry rather than from _fail's default.
        for expected in (2, 4, 5, 6, 7, 8):
            code_name = next(
                name
                for name, entry in sorted(errors.CATALOG.items())
                if entry.exit_code == expected and name not in errors.VERDICT_CODES
            )
            with self.subTest(exit_code=expected, code=code_name):
                exc = errors.error_for_code(code_name, "contract")
                got, out, _ = self.run_cli(["--home", self.home, "init"], dispatch=exc)
                self.assertEqual(got, expected, code_name)
                self.assertEqual(out, "")

    def test_the_example_column_names_a_live_command(self):
        # Rows whose example column carries a `dt ...` command must name a real
        # leaf of the parser, so the table cannot cite a command that moved.
        rows = self.documented_table()
        leaves = {" ".join(path) for path, _ in _leaves()}
        examples = []
        for number, (_, example) in rows.items():
            match = re.search(r"`dt ([^`]+)`", example)
            if not match:
                continue
            words = [
                word
                for word in match.group(1).split()
                if not word.startswith("-") and re.match(r"^[a-z][a-z0-9-]*$", word)
            ]
            with self.subTest(exit_code=number, row=match.group(1)):
                self.assertTrue(words, "an example names `dt` and no command")
                self.assertIn(
                    " ".join(words),
                    leaves,
                    "the table documents a command that moved",
                )
            examples.append(" ".join(words))
        # The guard above is only worth its name while the table keeps naming
        # commands; if a rewrite moves them into prose, say so instead of going
        # quiet (#565 review finding 1).
        self.assertGreaterEqual(
            len(examples), 2, "the table stopped naming commands; the guard is vacuous"
        )


class SyncJsonContractTest(unittest.TestCase):
    """`dt --json sync status|conflicts` and the leaf form emit one JSON body."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = str(Path(self.tmp.name) / "home")

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--home", self.home] + argv)
        return code, out.getvalue(), err.getvalue()

    def test_sync_status_and_conflicts_match_in_both_flag_positions(self):
        code, _, err = self.run_cli(["init"])
        self.assertEqual(code, 0, err)
        for leaf in (["sync", "status"], ["sync", "conflicts"]):
            with self.subTest(command=" ".join(leaf)):
                global_code, global_out, global_err = self.run_cli(
                    ["--json"] + leaf
                )
                leaf_code, leaf_out, leaf_err = self.run_cli(leaf + ["--json"])
                self.assertEqual(global_code, 0, global_err)
                self.assertEqual(leaf_code, 0, leaf_err)
                self.assertEqual(leaf_out, global_out)
                json.loads(leaf_out)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

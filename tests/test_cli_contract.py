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
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import errors
from daythread.cli import build_parser, main

ROOT = Path(__file__).resolve().parent.parent

# argv exactly as docs/CLI.md documents the command, minus the trailing --json.
DOCUMENTED_JSON_ARGV = [
    ["doctor"],
    ["i18n", "check"],
    ["db", "status"],
    ["db", "verify"],
    ["fact", "list"],
    ["fact", "search", "needle"],
    ["entity", "list"],
    ["task", "list"],
    ["human", "list"],
    ["human", "show", "1"],
    ["device", "list"],
    ["device", "show", "1"],
    ["budget", "show", "--day"],
    ["consent", "list"],
    ["flags", "list"],
    ["controls"],
    ["connector", "list"],
    ["notifications"],
    ["audit", "sink", "--flush"],
    ["config", "show"],
    ["policy", "lint", "policy.json"],
    # #123: documented in docs/CLI.md:51, :1685 and :794; the leaf flag was
    # missing, so the documented form was an argparse error at this head.
    ["model", "cache", "stats"],
    ["show", "1"],
    ["ledger", "1"],
]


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


class ExitCodeContractTest(unittest.TestCase):
    """One real command per exit code, and the documented table pinned to the catalogue.

    The table in ``docs/CLI.md`` and ``errors.EXIT_CODES`` are two hand-written
    surfaces that describe the same numbers; a code added to one and not the
    other is a contract that lies to half its readers.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = str(Path(self.tmp.name) / "home")

    def documented_table(self):
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        section = text.split("## Exit codes", 1)[1].split("\n## ", 1)[0]
        rows = {}
        for line in section.splitlines():
            match = re.match(r"^\| `(\d+)` \| ([^|]+)\|", line)
            if match:
                rows[int(match.group(1))] = match.group(2).strip()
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

    def test_one_command_per_exit_code(self):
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

    def test_the_table_names_a_command_for_the_codes_it_can_drive(self):
        # Rows that carry an example must name a real subcommand of the parser.
        rows = self.documented_table()
        leaves = {" ".join(path) for path, _ in _leaves()}
        for number, meaning in rows.items():
            match = re.search(r"`dt ([a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*)*)", meaning)
            if not match:
                continue
            with self.subTest(exit_code=number, argv=match.group(1)):
                self.assertIn(match.group(1), leaves, "the table documents a command that moved")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

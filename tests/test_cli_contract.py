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
import unittest

from daythread.cli import build_parser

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


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

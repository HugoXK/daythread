"""Render the ``dt(1)`` man page from the argparse parser (#123 S2).

Every command, option and help string is read from ``build_parser()``, so the
page cannot list anything the CLI does not define. Shell completions live in
``daythread/completion.py`` and are not duplicated here.
"""

from __future__ import annotations

import argparse
from typing import Iterable, List, Tuple

from . import __version__


def _subparsers(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    raise ValueError("parser has no subcommands")


def commands(parser: argparse.ArgumentParser) -> List[Tuple[str, str]]:
    """Top-level ``(name, help)`` pairs, sorted by name."""
    sub = _subparsers(parser)
    help_by = {entry.dest: (entry.help or "") for entry in sub._choices_actions}
    return [(name, help_by.get(name, "")) for name in sorted(sub.choices)]


def options(parser: argparse.ArgumentParser) -> List[Tuple[str, str]]:
    """Global ``(flags, help)`` pairs in declaration order."""
    result: List[Tuple[str, str]] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction) or action.dest == "help":
            continue
        flags = ", ".join(action.option_strings)
        if flags:
            result.append((flags, action.help or ""))
    return result


def _roff(text: str) -> str:
    return text.replace("\\", r"\\").replace("-", r"\-")


def _entries(pairs: Iterable[Tuple[str, str]]) -> List[str]:
    lines: List[str] = []
    for name, help in pairs:
        lines += [".TP", ".B {}".format(_roff(name)), _roff(help) or name]
    return lines


def _wrapped(text: str, width: int = 76) -> List[str]:
    words, lines, line = text.split(), [], ""
    for word in words:
        if line and len(line) + 1 + len(word) > width:
            lines.append(line)
            line = word
        else:
            line = "{} {}".format(line, word).strip()
    return lines + ([line] if line else [])


def render_man(parser: argparse.ArgumentParser) -> str:
    """One compact ``dt(1)`` page; ``dt <command> --help`` has the details."""
    description = parser.description or "Daythread command line interface."
    names = ", ".join(name for name, _ in commands(parser))
    lines = [
        '.TH DT 1 "" "daythread {}" "User Commands"'.format(__version__),
        ".SH NAME",
        "dt \\- {}".format(_roff(description)),
        ".SH SYNOPSIS",
        ".B dt",
        "[\\fIOPTIONS\\fR] \\fICOMMAND\\fR [\\fIARGS\\fR]",
        ".SH DESCRIPTION",
        _roff(description),
        ".SH COMMANDS",
    ]
    lines += _wrapped(_roff(names) + ".")
    lines += ["Run \\fBdt \\fIcommand\\fR --help\\fR for the options of one command."]
    lines += [".SH OPTIONS"]
    lines += _entries(options(parser))
    lines += [
        ".SH NOTES",
        "This page is generated from the argparse parser by "
        "scripts/gen_man.py; regenerate it rather than editing docs/man/dt.1.",
        "",
    ]
    return "\n".join(lines)

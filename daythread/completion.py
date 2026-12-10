"""Shell completion scripts generated from the argparse tree (#123).

The command tree and its options have one source of truth: ``build_parser``.
These renderers walk that parser, so a new subcommand or flag appears in bash,
zsh and fish without a second list to maintain. Nothing here executes a
command: the scripts only print candidate words, and option values that name a
path or a text are skipped rather than offered.

A command line is matched onto the tree word by word. A word advances the path
only when the joined path is itself a node; the first positional argument stops
the walk, so ``dt fact edit <id> --<TAB>`` still offers that leaf's flags
instead of falling off the tree.
"""

from __future__ import annotations

import argparse
from typing import Dict, List, Set, Tuple

CommandPath = Tuple[str, ...]


class _Node:
    def __init__(self) -> None:
        self.commands: Dict[str, "_Node"] = {}
        self.words: List[str] = []


def _value_options(parser: argparse.ArgumentParser, found: Set[str]) -> None:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                _value_options(sub, found)
        elif action.option_strings and action.nargs in (None, 1):
            # ``nargs=?`` is deliberately excluded: an optional value may be
            # absent, and skipping the next word would swallow a subcommand.
            found.update(action.option_strings)


def _walk(parser: argparse.ArgumentParser, node: _Node) -> None:
    words: Set[str] = set()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                child = _Node()
                node.commands[name] = child
                _walk(sub, child)
        elif action.option_strings:
            words.update(action.option_strings)
        elif action.choices:
            words.update(str(choice) for choice in action.choices)
    node.words = sorted(words)


def command_tree(parser: argparse.ArgumentParser) -> _Node:
    root = _Node()
    _walk(parser, root)
    return root


def _leaves(root: _Node, path: CommandPath = ()):
    yield path, root
    for name, child in root.commands.items():
        yield from _leaves(child, path + (name,))


def _words(node: _Node) -> List[str]:
    return sorted(node.commands) + node.words


def _quote(value: str) -> str:
    """Single-quote a word for bash, zsh and fish (no shell expansion)."""
    return "'" + value.replace("'", "'\\''") + "'"


def _pattern(options: Set[str]) -> str:
    return "|".join(sorted(_quote(option) for option in options))


def _pattern_list(root: _Node) -> str:
    return "|".join(
        _quote(" ".join(path)) for path, _ in _leaves(root)
    )


def render_bash(root: _Node, value_options: Set[str]) -> str:
    lines = [
        "# bash completion for dt; generated from the argparse parser.",
        "_dt_is_node() {",
        '    case "$1" in',
        "        {}) return 0 ;;".format(_pattern_list(root)),
        "    esac",
        "    return 1",
        "}",
        "_dt_complete() {",
        '    local cur path="" word i skip=0 candidate',
        '    cur="${COMP_WORDS[COMP_CWORD]}"',
        "    for ((i = 1; i < COMP_CWORD; i++)); do",
        '        word="${COMP_WORDS[i]}"',
        '        if [[ $skip -eq 1 ]]; then skip=0; continue; fi',
        '        case "$word" in',
        "            {}) skip=1; continue ;;".format(_pattern(value_options)),
        "        esac",
        '        case "$word" in',
        "            -*) continue ;;",
        "        esac",
        '        if [[ -z "$path" ]]; then candidate="$word"; else candidate="$path $word"; fi',
        '        _dt_is_node "$candidate" || break',
        '        path="$candidate"',
        "    done",
        '    case "$path" in',
    ]
    for path, node in _leaves(root):
        lines.append(
            '        "{}") opts="{}" ;;'.format(
                " ".join(path), " ".join(_words(node))
            )
        )
    lines.extend(
        [
            '        *) opts="" ;;',
            "    esac",
            '    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )',
            "}",
            "complete -o default -F _dt_complete dt",
            "",
        ]
    )
    return "\n".join(lines)


def render_zsh(root: _Node, value_options: Set[str]) -> str:
    lines = [
        "#compdef dt",
        "# zsh completion for dt; generated from the argparse parser.",
        "_dt_is_node() {",
        "    case $1 in",
        "        {}) return 0 ;;".format(_pattern_list(root)),
        "    esac",
        "    return 1",
        "}",
        "_dt_complete() {",
        "    local -a parts",
        '    local word path="" skip=0 candidate',
        "    parts=()",
        "    for word in ${words[2,CURRENT-1]}; do",
        "        if [[ $skip -eq 1 ]]; then skip=0; continue; fi",
        "        case $word in",
        "            {}) skip=1; continue ;;".format(_pattern(value_options)),
        "        esac",
        "        [[ $word == -* ]] && continue",
        '        if [[ -z "$path" ]]; then candidate="$word"; else candidate="$path $word"; fi',
        '        _dt_is_node "$candidate" || break',
        '        path="$candidate"',
        "    done",
        "    case $path in",
    ]
    for path, node in _leaves(root):
        words = " ".join(_quote(word) for word in _words(node))
        lines.append('        "{}") compadd -- {} ;;'.format(" ".join(path), words))
    lines.extend(
        [
            "    esac",
            "}",
            "_dt_complete \"$@\"",
            "",
        ]
    )
    return "\n".join(lines)


def render_fish(root: _Node, value_options: Set[str]) -> str:
    patterns = " ".join(_quote(option) for option in sorted(value_options))
    node_patterns = " ".join(_quote(" ".join(path)) for path, _ in _leaves(root))
    lines = [
        "# fish completion for dt; generated from the argparse parser.",
        "function __dt_is_node",
        '    switch "$argv[1]"',
        "        case {}".format(node_patterns),
        "            return 0",
        "    end",
        "    return 1",
        "end",
        "function __dt_path",
        "    set -l parts (commandline -opc)",
        "    set -e parts[1]",
        "    set -l skip 0",
        "    set -l path ''",
        "    for part in $parts",
        "        if test $skip -eq 1",
        "            set skip 0",
        "            continue",
        "        end",
        '        switch "$part"',
        "            case {}".format(patterns),
        "                set skip 1",
        "                continue",
        "        end",
        "        string match -q -- '-*' $part; and continue",
        "        if test -z \"$path\"",
        "            set candidate $part",
        "        else",
        "            set candidate \"$path $part\"",
        "        end",
        "        __dt_is_node \"$candidate\"; or break",
        "        set path $candidate",
        "    end",
        "    echo $path",
        "end",
        "function __dt_candidates",
        "    set -l path (__dt_path | string join ' ')",
        '    switch "$path"',
    ]
    for path, node in _leaves(root):
        lines.append("        case '{}'".format(" ".join(path)))
        words = " ".join(_quote(word) for word in _words(node))
        if words:
            lines.append("            printf '%s\\n' {}".format(words))
        lines.append("            ;;")
    lines.extend(
        [
            "    end",
            "end",
            "complete -c dt -f -a '(__dt_candidates)'",
            "",
        ]
    )
    return "\n".join(lines)


RENDERERS = {
    "bash": render_bash,
    "zsh": render_zsh,
    "fish": render_fish,
}


def render(shell: str, parser: argparse.ArgumentParser) -> str:
    try:
        renderer = RENDERERS[shell]
    except KeyError:
        raise ValueError(
            "unknown shell {!r}; choose bash, zsh, or fish".format(shell)
        )
    found: Set[str] = set()
    _value_options(parser, found)
    return renderer(command_tree(parser), found)

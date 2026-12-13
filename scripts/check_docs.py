#!/usr/bin/env python3
"""Check the docs as a reader uses them: relative links open, ``docs:run``
examples execute.

Relative links in ``README.md``, ``CONTRIBUTING.md``, ``SECURITY.md`` and
``docs/**/*.md`` must name a file that exists (fragments and external schemes
are skipped); inline ``[text](target)`` and reference-style ``[text][label]``
links both count, and a broken reference names the definition's line. A
reference whose label has no definition is a problem; an unused
``[label]: target`` definition is not a link and is not checked.
``docs/link-allowlist.txt`` holds ``<source>:<target>`` pairs expected to close
later. A fence tagged ``docs:run`` runs under
``bash -eu -o pipefail`` in a throwaway ``DAYTHREAD_HOME`` with a ``dt`` shim,
so documented commands are the ones tested. Stdlib only; names ``file:line``.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ("README.md", "CONTRIBUTING.md", "SECURITY.md")
ALLOWLIST = Path("docs/link-allowlist.txt")
LINK = re.compile(r"\[[^\]]*\]\(([^()]*(?:\([^()]*\)[^()]*)*)\)")
# Reference-style links: `[text][label]`, `[label][]` (collapsed) and a bare
# `[label]` (shortcut) resolve through a definition line `[label]: target`.
# A definition no usage names is not a link, so it is never checked.
REF_DEF = re.compile(r"^ {0,3}\[([^\]]+)\]:\s*(<[^>]*>|\S+)")
REF_USE = re.compile(r"!?\[([^\]]*)\]\[([^\]]*)\]")
REF_SHORT = re.compile(r"(?<!!)\[([^\[\]]+)\](?![\[(])")
CODE_SPAN = re.compile(r"(`+)(.+?)\1", re.DOTALL)
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
MARKER = "docs:run"
SHELLS = ([], ["sh"], ["bash"], ["shell"])


def markdown_files(root: Path) -> List[Path]:
    files = [root / name for name in SOURCES if (root / name).is_file()]
    docs = root / "docs"
    return files + (sorted(docs.rglob("*.md")) if docs.is_dir() else [])


def allowlisted(root: Path) -> set:
    path = root / ALLOWLIST
    if not path.is_file():
        return set()
    lines = path.read_text(encoding="utf-8").splitlines()
    return {line.strip() for line in lines if line.strip()[:1] not in ("", "#")}


def link_target(raw: str) -> str:
    target = raw.strip()
    if target.startswith("<") and ">" in target:
        target = target[1 : target.index(">")]
    else:
        target = target.split(" ", 1)[0]
    return target.split("#", 1)[0].split("?", 1)[0].strip()


def label_of(text: str) -> str:
    """A reference label as Markdown matches it: casefolded, whitespace collapsed."""
    return " ".join(text.split()).casefold()


def reference_definitions(lines: Iterable[str]) -> dict:
    """Map each label to the ``(line, raw target)`` of its first definition."""
    definitions: dict = {}
    for number, line in enumerate(lines, start=1):
        match = REF_DEF.match(line)
        if match:
            definitions.setdefault(
                label_of(match.group(1)), (number, match.group(2))
            )
    return definitions


def scannable_lines(text: str) -> List[str]:
    """The lines a reader sees as prose, with code fenced or spanned away.

    Markdown inside a fence or an inline code span is not a link, and an
    undefined label is now a problem, so text that only looks like a
    reference must not fail the check. Line positions are preserved.
    """
    lines = text.splitlines()
    hidden = set()
    for start, _info, body in fenced_blocks(text):
        hidden.update(range(start, start + len(body) + 2))
    visible = [
        "" if number in hidden else line
        for number, line in enumerate(lines, start=1)
    ]
    masked = CODE_SPAN.sub(
        lambda match: "".join(
            "\n" if char == "\n" else " " for char in match.group(0)
        ),
        "\n".join(visible),
    )
    return masked.splitlines()


def target_problem(
    root: Path, path: Path, relative: str, number: int, raw: str, allowed: set
) -> Optional[str]:
    """One problem line when a relative target does not exist, else ``None``."""
    target = link_target(raw)
    if not target or SCHEME.match(target):
        return None
    if "{}:{}".format(relative, raw.strip()) in allowed:
        return None
    resolved = (
        root / target.lstrip("/")
        if target.startswith("/")
        else path.parent / target
    )
    if resolved.exists():
        return None
    return "{}:{}: link target does not exist: {}".format(
        relative, number, raw.strip()
    )


def check_links(root: Path, files: Iterable[Path] | None = None) -> List[str]:
    allowed = allowlisted(root)
    problems: List[str] = []
    for path in files if files is not None else markdown_files(root):
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            problems.append("{}: cannot read: {}".format(relative, exc))
            continue
        lines = text.splitlines()
        scan = scannable_lines(text)
        definitions = reference_definitions(scan)
        used = set()
        for number, line in enumerate(scan, start=1):
            prose = lines[number - 1] if number <= len(lines) else line
            for match in LINK.finditer(line):
                problem = target_problem(
                    root, path, relative, number, match.group(1), allowed
                )
                if problem:
                    problems.append(problem)
            if REF_DEF.match(line):
                # A definition line names a target; it does not use a label.
                continue
            for match in REF_USE.finditer(line):
                label = label_of(match.group(2) or match.group(1))
                if label in definitions:
                    used.add(label)
                    continue
                # `[text][label]` and `[text][]` are explicit references, so a
                # label with no definition is a broken link, not a skip.
                shown = prose[match.start() : match.end()].strip()
                problems.append(
                    "{}:{}: reference link has no definition: {}".format(
                        relative, number, shown
                    )
                )
            # Remove inline links and reference usages before looking for the
            # shortcut form, so `[text](url)` and `[text][label]` are each read
            # once and a label inside them is not mistaken for a bare `[label]`.
            rest = REF_USE.sub(lambda match: " " * len(match.group(0)), line)
            rest = LINK.sub(lambda match: " " * len(match.group(0)), rest)
            for match in REF_SHORT.finditer(rest):
                label = label_of(match.group(1))
                if label in definitions:
                    used.add(label)
        for label in sorted(used, key=lambda item: definitions[item][0]):
            number, raw = definitions[label]
            problem = target_problem(root, path, relative, number, raw, allowed)
            if problem:
                problems.append(problem)
    return problems


def fenced_blocks(text: str) -> List[Tuple[int, str, List[str]]]:
    blocks: List[Tuple[int, str, List[str]]] = []
    info: str | None = None
    start, body = 0, []
    for number, line in enumerate(text.splitlines(), start=1):
        if info is None:
            if line.strip().startswith("```"):
                info, start, body = line.strip()[3:].strip(), number, []
            continue
        if line.strip().startswith("```"):
            blocks.append((start, info, body))
            info = None
            continue
        body.append(line)
    return blocks


def run_blocks(
    root: Path, files: Sequence[Path], python: str | None = None
) -> List[str]:
    problems: List[str] = []
    authored = [
        path
        for path in files
        if any(
            MARKER in info.split()
            for _, info, _ in fenced_blocks(
                path.read_text(encoding="utf-8", errors="replace")
            )
        )
    ]
    if not authored:
        return problems
    workdir = Path(tempfile.mkdtemp(prefix="daythread-docs-"))
    try:
        shim = workdir / "bin"
        shim.mkdir()
        cli = shim / "dt"
        cli.write_text(
            '#!/bin/sh\nexec "{}" -m daythread "$@"\n'.format(
                python or sys.executable
            ),
            encoding="utf-8",
        )
        cli.chmod(0o755)
        # Built from scratch: the caller's environment carries tokens, agent
        # sockets and proxy settings that a documented command has no business
        # reading, and an example is not worth a credential leak.
        env = {
            "HOME": str(workdir / "home"),
            "DAYTHREAD_HOME": str(workdir / "home"),
            "PATH": "{}{}{}".format(
                shim, os.pathsep, os.environ.get("PATH", os.defpath)
            ),
            "PYTHONPATH": str(root),
            "TMPDIR": str(workdir / "tmp"),
        }
        for key in ("LANG", "LC_ALL", "TZ"):
            if key in os.environ:
                env[key] = os.environ[key]
        for key in ("HOME", "TMPDIR"):
            Path(env[key]).mkdir(parents=True, exist_ok=True)
        for path in authored:
            relative = path.relative_to(root).as_posix()
            for number, info, body in fenced_blocks(
                path.read_text(encoding="utf-8")
            ):
                if MARKER not in info.split():
                    continue
                shell = [part for part in info.split() if part != MARKER]
                if shell not in SHELLS:
                    problems.append(
                        "{}:{}: docs:run needs a sh/bash fence, not {!r}".format(
                            relative, number, info
                        )
                    )
                    continue
                try:
                    result = subprocess.run(
                        ["bash", "-eu", "-o", "pipefail", "-c", "\n".join(body)],
                        cwd=str(workdir),
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                except OSError as exc:
                    problems.append(
                        "{}:{}: cannot run examples: {}".format(
                            relative, number, exc
                        )
                    )
                    continue
                if result.returncode != 0:
                    tail = (result.stdout + result.stderr).strip().splitlines()
                    problems.append(
                        "{}:{}: example exited {}\n{}".format(
                            relative,
                            number,
                            result.returncode,
                            "\n".join("    " + line for line in tail[-12:]),
                        )
                    )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(ROOT), help="repository root")
    parser.add_argument("--links-only", action="store_true")
    parser.add_argument("--python", default=None, help="interpreter for `dt`")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    files = markdown_files(root)
    problems: List[str] = []
    problems.extend(check_links(root, files))
    if not args.links_only:
        problems.extend(run_blocks(root, files, args.python))
    for problem in problems:
        print(problem)
    if problems:
        print("docs: {} problem(s)".format(len(problems)))
        return 1
    print("docs: {} files, links resolve, examples run".format(len(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

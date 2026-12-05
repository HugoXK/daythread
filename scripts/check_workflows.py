"""Refuse mutable action tags and implicit workflow permissions (#236).

Every remote ``uses:`` needs a 40-hex commit and a trailing tag comment, and
every workflow needs workflow-level ``permissions`` with ``contents: read`` (or
``none``); job blocks may widen one job, as ``release.yml`` does.  ``uses:``
inside ``run:`` blocks and comments is text, not an action.  Stdlib only.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Iterator, List, Optional

ROOT = Path(__file__).resolve().parent.parent
SHA = re.compile(r"^[0-9a-f]{40}$")
# Actions executes `uses : owner/action@v4`; match the space so it cannot hide a tag.
USES = re.compile(r"^(\s*)(?:-\s+)?uses\s*:\s*(\S+)(?:\s+#\s*(.*))?$")
BLOCK = re.compile(r":\s*[|>][+-]?\s*$")


def _content_lines(text: str) -> Iterator[str]:
    """Yield lines outside ``run:``/``script:`` block scalars and comments."""

    block_indent: Optional[int] = None
    for raw in text.splitlines():
        if block_indent is not None:
            if raw.strip() and len(raw) - len(raw.lstrip()) > block_indent:
                continue
            block_indent = None
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if BLOCK.search(raw):
            block_indent = len(raw) - len(raw.lstrip())
            continue
        yield raw


def _permissions(text: str) -> List[str]:
    """Problems with the workflow-level permissions block."""

    lines = text.splitlines()
    start = None
    for index, raw in enumerate(lines):
        if re.match(r"^permissions:\s*$", raw):
            start = index
            break
    if start is None:
        return [
            "missing workflow-level permissions block (add `permissions:` with "
            "`contents: read` at the top level)"
        ]
    problems: List[str] = []
    contents = None
    for raw in lines[start + 1 :]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith((" ", "\t")):
            break
        key, _, value = raw.strip().partition(":")
        if key == "contents":
            contents = value.strip()
    if contents is None:
        problems.append(
            "workflow-level permissions must declare `contents: read` or `none`"
        )
    elif contents not in ("read", "none"):
        problems.append(
            "workflow-level permissions grant contents: {} (expected read or none)".format(
                contents
            )
        )
    return problems


def scan_text(text: str, name: str = "workflow.yml") -> List[str]:
    """Return every pin/permission problem in one workflow body."""

    problems: List[str] = []
    for raw in _content_lines(text):
        match = USES.match(raw)
        if not match:
            continue
        reference = match.group(2)
        comment = match.group(3)
        if reference.startswith("./") or reference.startswith("docker://"):
            continue
        if "@" not in reference:
            problems.append(
                "{}: `uses: {}` is not a 40-hex SHA".format(name, reference)
            )
            continue
        _, _, ref = reference.rpartition("@")
        if not SHA.match(ref):
            problems.append(
                "{}: `uses: {}` is not a 40-hex SHA (pin the commit; put the tag "
                "in a comment)".format(name, reference)
            )
            continue
        if not comment or not comment.strip().startswith("v"):
            problems.append(
                "{}: `uses: {}` is missing a trailing tag comment (e.g. `# v4`)"
                .format(name, reference)
            )
    problems.extend("{}: {}".format(name, item) for item in _permissions(text))
    return problems


def scan_tree(root: Path = ROOT) -> List[str]:
    """Scan ``root/.github/workflows`` (or an explicit directory)."""

    directory = Path(root)
    if directory.name != "workflows":
        directory = directory / ".github" / "workflows"
    if not directory.is_dir():
        return ["{}: workflow directory is unreadable".format(directory)]
    problems: List[str] = []
    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            problems.append("{}: unreadable ({})".format(path, exc))
            continue
        problems.extend(scan_text(text, str(path.relative_to(directory.parent.parent))))
    return problems


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    problems = scan_tree(Path(argv[0]) if argv else ROOT)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print("workflows: every action is SHA-pinned and permissions are explicit")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

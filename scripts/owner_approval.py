"""The T3 owner-approval line is a grammar, not two substrings (#209).

``bin/auto-merge.sh`` accepted any line containing both ``Owner approval`` and
the head SHA, so a comment that quoted the required line *while saying it was
missing* opened the guard.  A line counts only when it is anchored at column 0
(an optional ``-``/``*`` bullet is allowed), carries exactly the 40-hex head,
uses a real UTC instant rather than ``<ISO>``, and is not a quotation inside a
fence, an indented block, a blockquote, or inline code::

    Owner approval — <40-hex sha> at 2026-12-03T16:00:00Z
    Owner approval — <40-hex sha> — by <author> — 2026-12-03T16:00:00Z — <reason>
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable

SHA = re.compile(r"^[0-9a-f]{40}$")
INSTANT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
SIMPLE = re.compile(
    r"^(?:[-*][ \t]+)?Owner approval\s+\u2014\s+([0-9a-f]{40})\s+at\s+(\S+)\s*$"
)
AUTHORED = re.compile(
    r"^(?:[-*][ \t]+)?Owner approval\s+\u2014\s+([0-9a-f]{40})\s+\u2014\s+"
    r"by\s+([^\u2014\n]+?)\s+\u2014\s+(\S+)\s+\u2014\s+([^\u2014\n]+?)\s*$"
)


def _real_instant(value: str) -> bool:
    if not INSTANT.match(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _lines(text: str) -> Iterable[str]:
    """Lines outside fenced blocks; the fence line itself is not a candidate."""

    fence = None
    for raw in text.splitlines():
        marker = FENCE.match(raw)
        if marker:
            token = marker.group(1)[0]
            fence = token if fence is None else (None if fence == token else fence)
            continue
        if fence is None:
            yield raw


def line_matches(line: str, sha: str) -> bool:
    """True when ``line`` is exactly an owner-approval line for ``sha``."""

    simple = SIMPLE.match(line)
    if simple:
        return simple.group(1) == sha and _real_instant(simple.group(2))
    authored = AUTHORED.match(line)
    return bool(
        authored
        and authored.group(1) == sha
        and authored.group(2).strip()
        and _real_instant(authored.group(3))
        and authored.group(4).strip()
    )


def owner_line_present(texts, sha: str) -> bool:
    """True when any text carries one anchored owner-approval line for ``sha``."""

    if not isinstance(sha, str) or not SHA.match(sha):
        return False
    if isinstance(texts, str):
        texts = (texts,)
    return any(
        line_matches(line, sha) for text in texts for line in _lines(str(text or ""))
    )

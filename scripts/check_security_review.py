"""Check the required security review checklist (#127). Offline, stdlib only.

    python scripts/check_security_review.py --body-file pr.md --files-file changed.txt

Required when a PR carries ``risk:T3`` or touches a security-critical path.
Exit 0 ok/not required, 1 missing section, unchecked item, placeholder answer
or invalid waiver, 2 unreadable input.
"""

from __future__ import annotations

import argparse
import re
import sys
from typing import Iterable, Optional

SECTION = "## Security review checklist"
ITEMS = (
    "Boundary", "Taint", "Policy and approval", "Secrets",
    "File and path handling", "Failure mode", "Logging and audit", "Tests",
    "Supply chain", "Residual risk",
)
CRITICAL = (
    ".github/workflows/", "daythread/policy.py", "daythread/sandbox.py",
    "daythread/crypto.py", "daythread/server.py", "daythread/oauth.py",
    "daythread/sync.py", "daythread/mcp_server.py", "daythread/dlp.py",
    "daythread/webhook.py", "daythread/migrations.py", "scripts/release.py",
)
WAIVER = re.compile(r"Waiver:[^\n]*owner=\S+[^\n]*\bexpiry=\d{4}-\d{2}-\d{2}\b")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
# Answers that still carry the template's fill-me-in text are not answers.
PLACEHOLDERS = (
    "…", "...", "<base sha>", "<name>", "<40-hex", "<issue", "b__",
    "yyyy-mm-dd",
)
ITEM_LINE = {
    item: re.compile(
        r"^\s*[-*]\s*\[([ xX])\]\s*" + re.escape(item) + r"\b(.*)$",
        re.M,
    )
    for item in ITEMS
}


def requires_checklist(files: Iterable[str], labels: Iterable[str]) -> bool:
    return "risk:T3" in set(labels) or any(
        path.startswith(CRITICAL) for path in files
    )


def section(body: str) -> Optional[str]:
    """Return the checklist section, ignoring ``## ...`` inside code fences."""
    started = False
    fence = None
    tail = []
    for line in body.splitlines():
        marker = FENCE.match(line)
        if marker:
            marker = marker.group(1)
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            if started:
                tail.append(line)
            continue
        if fence is not None:
            if started:
                tail.append(line)
            continue
        if not started:
            if line.strip().startswith(SECTION):
                started = True
            continue
        if line.startswith("## "):
            break
        tail.append(line)
    return "\n".join(tail) if started else None


def answer_of(tail: str) -> str:
    tail = tail.strip()
    if tail.startswith(":"):
        tail = tail[1:].strip()
    return tail


def is_placeholder(answer: str) -> bool:
    if not answer:
        return True
    lowered = answer.lower()
    return any(token in lowered for token in PLACEHOLDERS)


def waiver_problem(body: str) -> Optional[str]:
    """Every ``Waiver:`` line must name an owner and an expiry; one good line
    does not excuse a bare one."""
    found = section(body) or ""
    for line in found.splitlines():
        if "Waiver:" in line and not WAIVER.search(line):
            return (
                "waiver without owner and expiry: {} "
                "(expected: Waiver: owner=<name> expiry=YYYY-MM-DD)".format(
                    line.strip()
                )
            )
    return None


def checklist_problems(body: str) -> list:
    found = section(body)
    if found is None:
        return ["missing section: {}".format(SECTION)]
    problems = []
    missing = []
    unchecked = []
    placeholders = []
    for item in ITEMS:
        match = ITEM_LINE[item].search(found)
        if match is None:
            missing.append(item)
            continue
        if match.group(1) == " ":
            unchecked.append(item)
        if is_placeholder(answer_of(match.group(2))):
            placeholders.append(item)
    if missing:
        problems.append("missing checklist items: {}".format(", ".join(missing)))
    if unchecked:
        problems.append("unchecked checklist items: {}".format(", ".join(unchecked)))
    if placeholders:
        problems.append(
            "placeholder answers (fill in or write N/A and why): {}".format(
                ", ".join(placeholders)
            )
        )
    waiver = waiver_problem(body)
    if waiver:
        problems.append(waiver)
    return problems


def check(body: str, files: Iterable[str], labels: Iterable[str]) -> list:
    if not requires_checklist(files, labels):
        return []
    return checklist_problems(body)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--body-file", required=True)
    parser.add_argument("--files-file", required=True)
    parser.add_argument("--labels", default="", help="comma-separated")
    args = parser.parse_args(argv)
    try:
        with open(args.body_file, encoding="utf-8") as handle:
            body = handle.read()
        with open(args.files_file, encoding="utf-8") as handle:
            files = [line.strip() for line in handle if line.strip()]
    except OSError as exc:
        print("check_security_review: {}".format(exc), file=sys.stderr)
        return 2
    labels = [label.strip() for label in args.labels.split(",") if label.strip()]
    problems = check(body, files, labels)
    for problem in problems:
        print("check_security_review: {}".format(problem), file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

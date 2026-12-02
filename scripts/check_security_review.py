"""Check the required security review checklist (#127). Offline, stdlib only.

    python scripts/check_security_review.py --body-file pr.md --files-file changed.txt

Required when a PR carries ``risk:T3`` or touches a security-critical path.
Exit 0 ok/not required, 1 missing or incomplete checklist or invalid waiver,
2 unreadable input.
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
# Pull requests opened before the check existed are exempt once; the rule starts
# with this change and applies to every PR opened afterwards.
GRANDFATHER_BEFORE = "2026-12-02T01:43:00Z"


def requires_checklist(
    files: Iterable[str], labels: Iterable[str], created_at: str = ""
) -> bool:
    if created_at and created_at < GRANDFATHER_BEFORE:
        return False
    return "risk:T3" in set(labels) or any(
        path.startswith(CRITICAL) for path in files
    )


def section(body: str) -> Optional[str]:
    lines = body.splitlines()
    for index, line in enumerate(lines):
        if line.strip().startswith(SECTION):
            tail = []
            for later in lines[index + 1:]:
                if later.startswith("## "):
                    break
                tail.append(later)
            return "\n".join(tail)
    return None


def missing_items(body: str) -> list:
    found = section(body)
    if found is None:
        return list(ITEMS)
    return [item for item in ITEMS if item not in found]


def waiver_problem(body: str) -> Optional[str]:
    found = section(body) or ""
    if "Waiver:" in found and not WAIVER.search(found):
        return (
            "waiver without owner and expiry "
            "(expected: Waiver: owner=<name> expiry=YYYY-MM-DD)"
        )
    return None


def check(
    body: str, files: Iterable[str], labels: Iterable[str], created_at: str = ""
) -> list:
    if not requires_checklist(files, labels, created_at):
        return []
    if section(body) is None:
        return ["missing section: {}".format(SECTION)]
    problems = []
    lacking = missing_items(body)
    if lacking:
        problems.append("missing checklist items: {}".format(", ".join(lacking)))
    waiver = waiver_problem(body)
    if waiver:
        problems.append(waiver)
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--body-file", required=True)
    parser.add_argument("--files-file", required=True)
    parser.add_argument("--labels", default="", help="comma-separated")
    parser.add_argument("--created-at", default="", help="PR created_at, ISO 8601")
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
    problems = check(body, files, labels, args.created_at)
    for problem in problems:
        print("check_security_review: {}".format(problem), file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())

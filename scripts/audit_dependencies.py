#!/usr/bin/env python3
"""Audit the dependency locks with pip-audit and the expiring allowlist.

One parser owns the allowlist: ``verify_release.verify_audit_allowlist`` validates
the schema, owner, reason and expiry, and this runner refuses to call pip-audit
at all when the document is malformed, unknown-keyed or has an expired entry.
Only valid, unexpired allowlist ids are passed to pip-audit as
``--ignore-vuln``; any remaining advisory, or a pip-audit failure, is non-zero.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.verify_release import verify_audit_allowlist  # noqa: E402

DEFAULT_REQUIREMENTS = (
    ROOT / "requirements-dev.txt",
    ROOT / "requirements-release.txt",
)
DEFAULT_ALLOWLIST = ROOT / ".github" / "audit-allowlist.json"


def active_allowlist_ids(
    path: Path, today: Optional[date] = None
) -> Tuple[List[str], List[str]]:
    """Return ``(problems, ids)``; ids are valid and unexpired by construction."""

    problems = verify_audit_allowlist(path, today)
    if problems:
        return problems, []
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:  # defensive: the parser already read it
        return ["audit allowlist: unreadable: {}".format(exc)], []
    current = today or date.today()
    ids = []
    for entry in document.get("exceptions", []):
        # verify_audit_allowlist has already validated every entry and rejected
        # expired ones, so this date parse cannot fail here.
        if date.fromisoformat(entry["expires"]) >= current:
            ids.append(entry["id"].strip())
    return [], ids


def build_command(
    pip_audit: str, requirement: Path, ignored_ids: Sequence[str]
) -> List[str]:
    command = [pip_audit, "--requirement", str(requirement)]
    for identifier in ignored_ids:
        command.extend(["--ignore-vuln", identifier])
    return command


def run_audit(
    pip_audit: str,
    requirements: Sequence[Path],
    ignored_ids: Sequence[str],
) -> Tuple[int, str]:
    """Run pip-audit for each lock; return the first non-zero result and output."""

    for requirement in requirements:
        if not Path(requirement).is_file():
            return 1, "FAIL requirements file does not exist: {}".format(requirement)
        command = build_command(pip_audit, Path(requirement), ignored_ids)
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, check=False
            )
        except OSError as exc:
            return 1, "FAIL could not run {}: {}".format(pip_audit, exc)
        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0:
            return result.returncode, output
        if output:
            print(output, end="")
    return 0, ""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--requirements",
        action="append",
        default=None,
        help="requirements file to audit (repeatable; default: requirements-dev.txt and requirements-release.txt)",
    )
    parser.add_argument(
        "--allowlist",
        default=str(DEFAULT_ALLOWLIST),
        help="dependency-audit allowlist JSON (schema 1)",
    )
    parser.add_argument(
        "--today",
        default=None,
        help="YYYY-MM-DD override for allowlist expiry checks",
    )
    parser.add_argument(
        "--pip-audit",
        default="pip-audit",
        help="pip-audit executable to run (default: pip-audit on PATH)",
    )
    args = parser.parse_args(argv)

    today: Optional[date] = None
    if args.today:
        try:
            today = date.fromisoformat(args.today)
        except ValueError:
            print("FAIL --today is not YYYY-MM-DD: {}".format(args.today), file=sys.stderr)
            return 1

    problems, ignored_ids = active_allowlist_ids(Path(args.allowlist), today)
    if problems:
        for problem in problems:
            print("FAIL {}".format(problem), file=sys.stderr)
        # Validate the allowlist independently of pip-audit: do not run an
        # audit whose exception document cannot be trusted.
        return 1

    requirements = (
        [Path(item) for item in args.requirements]
        if args.requirements
        else list(DEFAULT_REQUIREMENTS)
    )
    returncode, output = run_audit(args.pip_audit, requirements, ignored_ids)
    if returncode != 0:
        if output:
            print(output, end="", file=sys.stderr)
        return returncode
    print(
        "dependency audit: clean ({} requirement file(s), {} active allowlist id(s))".format(
            len(requirements), len(ignored_ids)
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

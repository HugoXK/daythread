#!/usr/bin/env python3
"""Incremental mypy gate for the core modules (issue #66).

The gate passes only when the errors reported by mypy are exactly the checked-in
baseline: a new error fails the run, and a baseline entry that mypy no longer
reports is stale and must be removed.  The mypy version is pinned in the `dev`
extra so the baseline line numbers and error codes stay stable.

Usage:
    python3 scripts/type_gate.py
    python3 scripts/type_gate.py --root . --baseline mypy-baseline.txt

Exit codes: 0 = clean, 1 = gate failure, 2 = tool/configuration failure.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

ERROR_RE = re.compile(
    r"^(?P<file>[^:]+\.py):(?P<line>\d+): error: (?P<message>.*?)"
    r"(?:  \[(?P<code>[a-z0-9-]+)\])?$"
)
BASELINE_RE = re.compile(r"^(?P<file>[^:]+\.py):(?P<line>\d+):(?P<code>[a-z0-9-]+)$")
OWNER_RE = re.compile(r"\bowner=(?P<owner>\S+)")
ISSUE_RE = re.compile(r"\bissue=#?(?P<issue>\d+)")


class GateError(Exception):
    """A configuration or tooling problem, not a baseline mismatch."""


class Entry(NamedTuple):
    file: str
    line: int
    code: str

    def render(self) -> str:
        return "{}:{}:{}".format(self.file, self.line, self.code)


def _normalize_file(path: str) -> str:
    return path.replace("\\", "/").removeprefix("./")


def parse_mypy_output(output: str) -> Tuple[List[Entry], List[str]]:
    """Return (errors, unparsed non-summary lines)."""
    errors: List[Entry] = []
    ignored: List[str] = []
    for raw in output.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        match = ERROR_RE.match(line)
        if match is None:
            if ": note:" in line or line.startswith("Success:") or line.startswith("Found "):
                continue
            ignored.append(line)
            continue
        code = match.group("code")
        if code is None:
            raise GateError(
                "mypy reported an error without an error code (expected --show-error-codes): "
                + line
            )
        errors.append(
            Entry(_normalize_file(match.group("file")), int(match.group("line")), code)
        )
    return errors, ignored


def load_baseline(path: Path) -> List[Entry]:
    if not path.is_file():
        raise GateError("baseline file not found: {}".format(path))
    entries: List[Entry] = []
    seen = set()
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entry_text, _, comment = stripped.partition("#")
        token = entry_text.strip().split()[0] if entry_text.strip() else ""
        match = BASELINE_RE.match(token)
        if match is None:
            raise GateError(
                "{}:{}: expected <file>:<line>:<error-code>, got {!r}".format(
                    path, number, stripped
                )
            )
        owner = OWNER_RE.search(comment)
        issue = ISSUE_RE.search(comment)
        if owner is None or issue is None:
            raise GateError(
                "{}:{}: baseline entry needs an owner and an issue in its comment, "
                "e.g. '# owner=HugoXK issue=#66'".format(path, number)
            )
        entry = Entry(
            _normalize_file(match.group("file")),
            int(match.group("line")),
            match.group("code"),
        )
        if entry in seen:
            raise GateError("{}:{}: duplicate baseline entry {}".format(
                path, number, entry.render()
            ))
        seen.add(entry)
        entries.append(entry)
    return entries


def run_mypy(root: Path) -> Tuple[int, str, str]:
    command = [
        sys.executable,
        "-m",
        "mypy",
        "--no-incremental",
        "--no-error-summary",
        "--show-error-codes",
        "--no-color",
    ]
    try:
        process = subprocess.run(
            command,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except FileNotFoundError as exc:
        raise GateError("could not start {}: {}".format(command[0], exc))
    except subprocess.TimeoutExpired:
        raise GateError("mypy timed out after 120 seconds")
    return process.returncode, process.stdout, process.stderr


def _summary_by_file(entries: List[Entry]) -> Dict[str, int]:
    counts = Counter(entry.file for entry in entries)
    return {path: counts[path] for path in sorted(counts)}


def _print_entries(title: str, entries: List[Entry]) -> None:
    print(title)
    for entry in sorted(entries):
        print("  " + entry.render())


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root containing pyproject.toml (default: repo root)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="baseline file (default: <root>/mypy-baseline.txt)",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    baseline_path = (args.baseline or root / "mypy-baseline.txt").resolve()

    try:
        baseline = load_baseline(baseline_path)
        returncode, stdout, stderr = run_mypy(root)
        errors, unparsed = parse_mypy_output(stdout)
        if unparsed:
            raise GateError(
                "mypy produced output the gate could not parse:\n" + "\n".join(unparsed)
            )
        if returncode == 2 or (returncode != 0 and not errors):
            detail = stderr.strip() or stdout.strip() or "exit code {}".format(returncode)
            if "No module named mypy" in detail:
                detail += "\ninstall the dev extra: python3 -m pip install -e \".[dev]\""
            raise GateError("mypy did not produce a usable report:\n" + detail)
    except GateError as exc:
        print("type gate: ERROR: {}".format(exc), file=sys.stderr)
        return 2

    current = Counter(errors)
    known = Counter(baseline)
    new = list((current - known).elements())
    stale = list((known - current).elements())

    print(
        "type gate: {} known error(s), {} reported error(s)".format(
            len(baseline), len(errors)
        )
    )
    for path, count in _summary_by_file(errors).items():
        print("  {}: {}".format(path, count))

    if new or stale:
        if new:
            _print_entries("NEW type errors (fix, or add to the baseline with an owner/issue):", new)
        if stale:
            _print_entries("STALE baseline entries (no longer reported; remove them):", stale)
        print(
            "type gate: FAIL ({} new, {} stale)".format(len(new), len(stale))
        )
        return 1

    print("type gate: OK (matches {} baseline entr(y/ies))".format(len(baseline)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

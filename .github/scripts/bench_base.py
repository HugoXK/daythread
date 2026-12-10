"""Resolve the base commit for the bench gate from the API, not the event payload (card #204).

A ``pull_request`` event can arrive carrying a base the pull request no longer has: when a
PR is retargeted, an event minted before the change still names the old base. The gate used
to diff ``GITHUB_BASE_REF`` from that payload, so it named baseline files the retargeted
diff never touched -- a false red on an innocent PR, and the re-push that clears it voids
every verdict bound to the old sha. The base is read from ``pulls/{number}.base`` instead,
and the payload ref is used only to report a disagreement with what the API says.

If the API cannot name the base, the step fails instead of falling back to the payload: a
stale base is the defect this module exists to remove, so guessing it is not an option.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

API = "https://api.github.com"
BASELINE_PREFIX = "bench/baselines/"


def token() -> str:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""


def github_pull(repo: str, number: int) -> Dict[str, Any]:
    """Read ``repos/{repo}/pulls/{number}``; the only field this module needs is ``base``."""
    key = token()
    if not key:
        raise RuntimeError("GITHUB_TOKEN is required to resolve the pull request base")
    request = urllib.request.Request(
        "{}/repos/{}/pulls/{}".format(API, repo, number),
        headers={
            "Authorization": "Bearer {}".format(key),
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "daythread-bench-base",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")[:300]
        raise RuntimeError("GitHub API {} {}: {}".format(exc.code, request.full_url, body)) from exc
    return payload if isinstance(payload, dict) else {}


def resolve_base(pull: Dict[str, Any], payload_ref: str = "") -> Dict[str, Any]:
    """Name the base the API reports, and whether the event payload still agreed."""
    base = pull.get("base") or {}
    sha = str(base.get("sha") or "")
    ref = str(base.get("ref") or "")
    return {
        "sha": sha,
        "ref": ref,
        "source": "api" if sha else "none",
        "payload_ref": payload_ref,
        "disagreement": bool(payload_ref) and payload_ref != ref,
        "reason": "" if sha else "pulls/{number}.base.sha is missing from the API payload",
    }


def baseline_paths(paths: Sequence[str]) -> List[str]:
    """Keep only the baseline files a diff touched; the gate only cares about those."""
    return sorted({item.strip() for item in paths
                   if item.strip().startswith(BASELINE_PREFIX)})


def split_baseline_changes(status_lines: Sequence[str]) -> tuple:
    """Separate a new baseline from an edited one.

    A new file cannot approve itself -- there was no yardstick to move -- while an edit can.
    ``git diff --name-status`` marks them ``A`` and ``M``; a plain ``--name-only`` diff (the
    shape older callers and tests produce) is treated as an edit so it stays fail-closed.
    """
    added: List[str] = []
    edited: List[str] = []
    for line in status_lines:
        if not line.strip():
            continue
        if "\t" in line:
            status, path = line.split("\t", 1)
        else:
            status, path = "M", line
        path = path.strip()
        if not path.startswith(BASELINE_PREFIX):
            continue
        (added if status.startswith("A") else edited).append(path)
    return sorted(set(added)), sorted(set(edited))


def metadata_only_change(root: Path, base_sha: str, path: str,
                         runner: Callable[..., Any]) -> bool:
    """True when a baseline edit leaves ``metrics`` and ``thresholds`` untouched.

    Adding the recording commit or refreshing the environment fingerprint cannot move the
    yardstick; changing a metric or a threshold can. Anything unreadable stays an edit, so
    the gate fails closed on a malformed or missing object.
    """
    try:
        old = _git(["show", "{}:{}".format(base_sha, path)], runner)
        new = (root / path).read_text(encoding="utf-8")
        before, after = json.loads(old), json.loads(new)
    except (OSError, ValueError, RuntimeError):
        return False
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    return (before.get("metrics") == after.get("metrics")
            and before.get("thresholds") == after.get("thresholds"))


def note_text(base: Dict[str, Any], paths: Sequence[str],
              additions: Sequence[str] = ()) -> str:
    """The step summary: the resolved base, how it was obtained, and any disagreement."""
    lines = ["## Bench base", ""]
    if base["sha"]:
        lines.append("Base commit: `{}` (ref `{}`, resolved via `{}` from "
                     "`pulls/N.base`).".format(base["sha"], base["ref"] or "<unset>",
                                               base["source"]))
    else:
        lines.append("Base commit: **unresolved** — {}.".format(
            base["reason"] or "the API returned no base"))
    if base["disagreement"]:
        lines.append("")
        lines.append("Disagreement: the event payload carried `GITHUB_BASE_REF={}` but the "
                     "pull request's current base is `{}`. The API base wins; the payload can "
                     "be stale after a retarget.".format(base["payload_ref"], base["ref"]))
    lines.append("")
    if paths:
        lines.append("Baseline changes: {}".format(", ".join("`{}`".format(item)
                                                            for item in paths)))
    else:
        lines.append("Baseline changes: none")
    if additions:
        lines.append("New baselines (not a self-approval): {}".format(
            ", ".join("`{}`".format(item) for item in additions)))
    return "\n".join(lines)


def _git(args: Sequence[str], runner: Callable[..., Any]) -> str:
    result = runner(["git", *args], capture_output=True, text=True)
    stdout = getattr(result, "stdout", "") or ""
    if getattr(result, "returncode", 0) != 0:
        stderr = (getattr(result, "stderr", "") or "").strip()[:300]
        raise RuntimeError("git {} failed: {}".format(" ".join(args), stderr))
    return stdout


def main(argv: Optional[Sequence[str]] = None,
         api_fn: Optional[Callable[[str, int], Dict[str, Any]]] = None,
         git_fn: Optional[Callable[..., Any]] = None) -> int:
    parser = argparse.ArgumentParser(description="Resolve the bench gate's base from the API")
    parser.add_argument("--pull", type=int, required=True, help="the pull request number")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--payload-base-ref", default="",
                        help="GITHUB_BASE_REF from the event, compared, never trusted")
    parser.add_argument("--env-file", default=os.environ.get("GITHUB_ENV", ""))
    parser.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    args = parser.parse_args(list(argv) if argv is not None else None)

    fetch = api_fn or github_pull
    try:
        pull = fetch(args.repo, args.pull)
    except (RuntimeError, OSError, ValueError) as exc:
        text = "## Bench base\n\nBase commit: **unresolved** — {}\n".format(exc)
        print(text)
        if args.summary:
            with open(args.summary, "a", encoding="utf-8") as handle:
                handle.write(text + "\n")
        return 1

    base = resolve_base(pull, args.payload_base_ref)
    if not base["sha"]:
        base["reason"] = (base["reason"] or "the API returned no base").format(number=args.pull)
        text = note_text(base, [])
        print(text)
        if args.summary:
            with open(args.summary, "a", encoding="utf-8") as handle:
                handle.write(text + "\n")
        return 1

    runner = git_fn or subprocess.run
    _git(["fetch", "--no-tags", "origin", base["sha"]], runner)
    changed = _git(["diff", "--name-status", "{}...HEAD".format(base["sha"]),
                    "--", BASELINE_PREFIX], runner).splitlines()
    additions, edited = split_baseline_changes(changed)
    root = Path(_git(["rev-parse", "--show-toplevel"], runner).strip() or ".")
    paths = [item for item in baseline_paths(edited)
             if not metadata_only_change(root, base["sha"], item, runner)]
    text = note_text(base, paths, additions)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")
    if args.env_file:
        with open(args.env_file, "a", encoding="utf-8") as handle:
            handle.write("BASELINE_CHANGES={}\n".format(" ".join(paths)))
            handle.write("BASELINE_ADDITIONS={}\n".format(" ".join(additions)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

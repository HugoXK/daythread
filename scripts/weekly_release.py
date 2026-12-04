#!/usr/bin/env python3
"""Plan the weekly release and write its version into the repository.

Every repository in the fleet releases once a week, on Friday at 12:00Z
(20:00 Asia/Shanghai); ADR 0030 records the cadence for Fledge and this module
is the same rule for the other four. The version is allocated from the highest
*published* tag, never from a tag whose publish failed: a tag that exists but
has no GitHub Release still consumes its number, so advancing past it silently
is how a release feed skips a version. Such a tag is either published, or
recorded in ``docs/releases/abandoned.json``; only then may the planner move
past it.

The module is pure and standard-library only. The workflow reads the tags,
releases and the merged pull request through the API and passes the values
here, so every decision is testable without a network.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
from pathlib import Path

SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$"
)
TAG = re.compile(
    r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$"
)


def _parse(text: str, pattern: re.Pattern[str]):
    match = pattern.match(str(text or "").strip())
    if match is None:
        return None
    groups = match.groups()
    return (int(groups[0]), int(groups[1]), int(groups[2]), groups[3] or "")


def _week(iso: str):
    """The UTC ISO year/week of an ISO instant, or None when it is unreadable."""
    text = str(iso or "").strip()
    if text == "":
        return None
    try:
        at = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=dt.timezone.utc)
    year, week, _ = at.astimezone(dt.timezone.utc).date().isocalendar()
    return (year, week)


def _instant(text: str):
    """An aware UTC instant from an ISO string, or None when it is unreadable."""
    value = str(text or "").strip()
    if value == "":
        return None
    try:
        at = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=dt.timezone.utc)
    return at.astimezone(dt.timezone.utc)


def latest_boundary(now: str):
    """The most recent Friday 12:00Z slot at or before ``now``."""
    at = _instant(now)
    if at is None:
        return None
    days = (at.weekday() - 4) % 7
    boundary = (at - dt.timedelta(days=days)).replace(
        hour=12, minute=0, second=0, microsecond=0
    )
    if boundary > at:
        boundary -= dt.timedelta(days=7)
    return boundary


def _refusal(reason: str, current: str, last_tag: str) -> dict:
    return {
        "version": "",
        "bump": "",
        "lastTag": last_tag,
        "supersedes": [],
        "reason": reason,
        "shouldRelease": False,
        "current": current,
    }


def plan(
    current: str,
    last_tag: str,
    last_tag_date: str,
    now: str,
    published_tags=None,
    abandoned_tags=None,
) -> dict:
    """Decide the next version from the tag the last release left behind.

    ``published_tags`` is the set of tags that carry a GitHub Release. When it is
    supplied, an unpublished ``last_tag`` fails closed unless it is recorded in
    ``abandoned_tags``. ``None`` means "not asked" and keeps the planner usable
    in a unit test that has no release feed.
    """
    cur = _parse(current, SEMVER)
    if cur is None:
        return _refusal(f"invalid-current: {current!r} is not X.Y.Z", current, last_tag)

    published = None
    if published_tags is not None:
        published = {str(tag).strip() for tag in published_tags if str(tag).strip() != ""}
    abandoned = {str(tag).strip() for tag in (abandoned_tags or []) if str(tag).strip() != ""}

    now_at = _instant(now)
    if now_at is None:
        return _refusal(f"invalid-now: {now!r} is not an ISO instant", current, last_tag)

    if str(last_tag or "").strip() == "":
        return {
            "version": current,
            "bump": "none",
            "lastTag": "",
            "supersedes": sorted(abandoned),
            "reason": f"first-release: no tag exists, so v{current} is the first release",
            "shouldRelease": True,
            "current": current,
        }

    last = _parse(last_tag, TAG)
    if last is None:
        return _refusal(f"invalid-tag: {last_tag!r} is not vX.Y.Z", current, last_tag)

    # The version files and the highest tag must name the same release. A stale
    # tree is exactly how a number gets allocated twice or skipped, so the
    # planner refuses instead of guessing which side is right.
    last_text = f"{last[0]}.{last[1]}.{last[2]}" + (f"-{last[3]}" if last[3] else "")
    if current != last_text:
        return _refusal(
            f"version-files-mismatch: the tree says {current} but the highest tag is {last_tag}",
            current,
            last_tag,
        )

    if published is not None and last_tag not in published and last_tag not in abandoned:
        return _refusal(
            f"unreleased-tag: {last_tag} has no GitHub Release; publish it or record it in docs/releases/abandoned.json",
            current,
            last_tag,
        )

    # A tag with no readable commit time cannot be placed in a week. Guessing
    # the week turns a due minor into a patch, and skipping the guard lets the
    # 13:00Z catch-up ship a second release, so refuse instead.
    last_at = _instant(last_tag_date)
    if last_at is None:
        return _refusal(
            f"unknown-tag-date: {last_tag} has no readable commit time ({last_tag_date!r}); refusing to guess its week",
            current,
            last_tag,
        )

    # One release a week: the 13:00Z catch-up must not ship a second one after
    # the 12:00Z slot already tagged. Without this the stateless version rule
    # would read the fresh tag as "same UTC week" and open a patch release.
    # A pre-release tag consumes nothing, so it does not fill the slot either:
    # `v0.2.0-alpha.1` published after Friday noon still lets Friday ship 0.2.0.
    boundary = latest_boundary(now)
    if boundary is not None and not last[3] and last_at >= boundary:
        return _refusal(
            f"slot-shipped: {last_tag} was tagged at {last_at.strftime('%Y-%m-%dT%H:%M:%SZ')}, at or after the {boundary.strftime('%Y-%m-%dT%H:%M:%SZ')} slot",
            current,
            last_tag,
        )

    major, minor, patch, pre = last
    if pre:
        # A pre-release tag consumes nothing: the weekly slot publishes the
        # release version its core names (0.2.0-alpha.1 -> 0.2.0).
        version = f"{major}.{minor}.{patch}"
        bump = "release"
        reason = f"release {last_tag} as {version}"
    elif _week(last_tag_date) is not None and _week(last_tag_date) == _week(now):
        version = f"{major}.{minor}.{patch + 1}"
        bump = "patch"
        reason = f"{last_tag} shipped in the same UTC week, so {version} is the patch"
    else:
        version = f"{major}.{minor + 1}.0"
        bump = "minor"
        reason = f"{last_tag} shipped in an earlier UTC week, so {version} is the minor"

    supersedes = sorted(
        tag
        for tag in abandoned
        if tag != "" and (published is None or tag not in published)
    )
    if supersedes:
        reason = f"{reason}; carries past {', '.join(supersedes)}"

    return {
        "version": version,
        "bump": bump,
        "lastTag": last_tag,
        "supersedes": supersedes,
        "reason": reason,
        "shouldRelease": True,
        "current": current,
    }


def write_version(path, version: str) -> None:
    """Write ``version`` into a pyproject.toml, a package.json or a .py file."""
    target = Path(path)
    text = target.read_text(encoding="utf-8")
    if target.suffix == ".toml":
        updated, count = re.subn(
            r'(?m)^version\s*=\s*"[^"]+"', f'version = "{version}"', text, count=1
        )
    elif target.suffix == ".py":
        updated, count = re.subn(
            r'(?m)^__version__\s*=\s*"[^"]+"',
            f'__version__ = "{version}"',
            text,
            count=1,
        )
    elif target.suffix == ".json":
        data = json.loads(text)
        data["version"] = version
        packages = data.get("packages")
        if isinstance(packages, dict) and isinstance(packages.get(""), dict):
            packages[""]["version"] = version
        updated, count = json.dumps(data, indent=2, ensure_ascii=False) + "\n", 1
    else:
        raise ValueError(f"{path}: no version writer for this file type")
    if count != 1:
        raise ValueError(f"{path}: no version line to replace")
    target.write_text(updated, encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current", default="", help="the version the tree holds")
    parser.add_argument("--last-tag", default="", help="the highest vX.Y.Z tag")
    parser.add_argument("--last-tag-date", default="", help="that tag's commit time, ISO")
    parser.add_argument("--now", default="", help="the slot instant, ISO; default: now")
    parser.add_argument("--published-tags", default=None, help="comma-separated tags with a Release")
    parser.add_argument("--abandoned-tags", default=None, help="comma-separated tags in the ledger")
    parser.add_argument("--set", default="", metavar="VERSION", help="write this version into --write files, then exit")
    parser.add_argument("--write", nargs="*", default=[], help="write the version into these files")
    parser.add_argument("--check", default="", help="verify the tree holds this version, then exit")
    args = parser.parse_args(argv)

    try:
        if args.set:
            written = []
            for path in args.write:
                write_version(path, args.set)
                written.append(path)
            print(json.dumps({"written": written, "version": args.set}, sort_keys=True))
            return 0

        if args.check:
            ok = args.current == args.check
            print(
                json.dumps(
                    {
                        "ok": ok,
                        "version": args.current,
                        "reason": "the tree matches the released version"
                        if ok
                        else f"the tree is {args.current}, the release is {args.check}",
                    },
                    sort_keys=True,
                )
            )
            return 0 if ok else 1

        published = None if args.published_tags is None else args.published_tags.split(",")
        abandoned = [] if args.abandoned_tags is None else args.abandoned_tags.split(",")
        now = args.now or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        result = plan(
            args.current,
            args.last_tag,
            args.last_tag_date,
            now,
            published_tags=published,
            abandoned_tags=abandoned,
        )
        written = []
        if result["shouldRelease"] and args.write:
            for path in args.write:
                write_version(path, result["version"])
                written.append(path)
        result["written"] = written
        result["now"] = now
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"shouldRelease": False, "reason": str(exc)}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

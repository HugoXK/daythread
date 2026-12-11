"""The merge-fence timeout signer (#401).

`main` on `chief-merge-fence-20261206` requires the commit status
``chief-merge-authorization`` and nothing in this repository produces it: the
status is hand-posted from one inbox, so a pull request can be approved with
every other context green and still never merge. This script makes the
producer deterministic instead of discretionary.

A *request* is a pull request comment whose first non-empty line reads
``Fence-request: <40-hex sha> at <UTC instant>``. Once that request is at least
``REQUEST_MIN_AGE_MINUTES`` old and names the current head, the signer posts the
status itself -- but only when all six conditions below hold, re-reading the
head immediately before the write:

1. every other required context has a success at that sha (protection contexts
   unioned with the ruleset's; a token that cannot read the ruleset falls back
   to the static list and says so);
2. no ``chief-merge-authorization`` status exists at the sha;
3. a request names the same sha and is old enough;
4. the pull request carries neither ``risk:T3`` nor ``security-block`` and is
   not a draft;
5. the head sha is unchanged between evaluation and write;
6. this sha does not already carry an auto-sign (one per sha, ever).

Nothing else signs: a head that never gets a request stays open, and
``--check`` prints ``Fence-missing:`` once it has been green for longer than
``MISSING_SLA_MINUTES`` so the silence is visible instead of looking like a
normal wait. ``--check`` without ``--apply`` writes nothing; ``--apply`` is the
scheduled tick's mode and still refuses every head that fails a condition.

The script is stdlib only and speaks to the API with ``GITHUB_TOKEN`` (CI) or
``GH_TOKEN`` (a laptop). ``--dry-run`` prints the decision for every open pull
request and never writes.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

FENCE_CONTEXT = "chief-merge-authorization"
# Restated from `main`'s protection because a token that cannot read the
# ruleset must still be able to say what "green except the fence" means.
STATIC_REQUIRED = ("ci-ok", "review-gate-runner")
REQUEST_MIN_AGE_MINUTES = 30
MISSING_SLA_MINUTES = 60
REQUEST_RE = re.compile(
    r"^Fence-request:\s*([0-9a-f]{40})\s+at\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s*$"
)
AUTO_PREFIX = "auto: request"
API_ROOT = "https://api.github.com"


# --- pure decision --------------------------------------------------------


def parse_instant(text: str) -> datetime:
    """Parse the UTC form the request line pins, and nothing looser."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def strip_code(text: str) -> List[str]:
    """Drop fenced blocks and quoted lines: a pasted request is not a request."""
    lines: List[str] = []
    fenced = False
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            fenced = not fenced
            continue
        if fenced or stripped.startswith(">"):
            continue
        lines.append(line)
    return lines


def parse_request(comments: Iterable[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Newest ``Fence-request`` line in the pull request's comments, if any."""
    found: Tuple[datetime, Dict[str, Any]] = (None, None)  # type: ignore[assignment]
    for comment in comments or []:
        for line in strip_code(str(comment.get("body") or "")):
            match = REQUEST_RE.match(line.strip())
            if not match:
                continue
            at = parse_instant(match.group(2))
            if found[0] is None or at > found[0]:
                found = (at, {"sha": match.group(1), "at": at,
                              "author": (comment.get("user") or {}).get("login")})
    return found[1]


def minutes_between(now: datetime, then: Optional[datetime]) -> Optional[int]:
    if then is None:
        return None
    return int((now - then).total_seconds() // 60)


def decide(candidate: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    """The six conditions and the action, from one instant's API reading."""
    labels = {str(label).lower() for label in candidate.get("labels") or []}
    request = candidate.get("request") or None
    head = str(candidate.get("head_sha") or "")
    request_age = None
    if request and request.get("sha") == head:
        request_age = minutes_between(now, request.get("at"))

    conditions = {
        "1": bool(candidate.get("other_green")),
        "2": not bool(candidate.get("has_fence")),
        "3": request_age is not None and request_age >= REQUEST_MIN_AGE_MINUTES,
        "4": bool(
            not candidate.get("draft")
            and "risk:t3" not in labels
            and "security-block" not in labels
        ),
        "5": bool(candidate.get("sha_unchanged", True)),
        "6": not bool(candidate.get("auto_signed")),
    }

    if not conditions["4"]:
        reason = "risk-t3" if {"risk:t3", "security-block"} & labels else "draft"
        action = "skip:" + reason
    elif candidate.get("has_fence"):
        action, reason = "skip:fenced", "fenced"
    elif candidate.get("auto_signed"):
        action, reason = "skip:auto-signed", "auto-signed"
    elif request is None:
        action, reason = "wait", "no-request"
    elif request.get("sha") != head:
        action, reason = "skip:request-sha", "request-sha"
    elif not conditions["3"]:
        action, reason = "wait", "request-too-young"
    elif not conditions["1"]:
        action, reason = "wait", "other-contexts"
    elif not conditions["5"]:
        action, reason = "wait", "head-moved"
    else:
        action, reason = "sign", "sign"

    age = request_age
    if age is None:
        age = minutes_between(now, candidate.get("green_since"))
    return {"conditions": conditions, "action": action, "reason": reason,
            "age_m": age}


def evaluate(
    candidates: Iterable[Dict[str, Any]], now: datetime, repo: str = "daythread"
) -> List[Dict[str, Any]]:
    """Per-candidate report: the shape `--json` prints and `--apply` acts on."""
    reports = []
    for candidate in candidates:
        decision = decide(candidate, now)
        reports.append({
            "repo": repo,
            "pr": candidate.get("pr"),
            "sha12": str(candidate.get("head_sha") or "")[:12],
            "age_m": decision["age_m"],
            "conditions": decision["conditions"],
            "action": decision["action"],
            "reason": decision["reason"],
        })
    return reports


def missing_line(repo: str, pr: int, sha12: str, age_m: int) -> str:
    return "Fence-missing: {}#{} {} {}m".format(repo, pr, sha12, age_m)


def missing(reports: Iterable[Dict[str, Any]]) -> List[str]:
    """The alarm: green except the fence, past the SLA, no request on record."""
    lines = []
    for report in reports:
        action = report.get("action")
        if action not in ("wait",) or report.get("reason") not in (
            "no-request", "request-too-young"
        ):
            continue
        if not report.get("conditions", {}).get("1"):
            continue
        if report["conditions"].get("2") is False:
            continue
        age = report.get("age_m")
        if age is None or age <= MISSING_SLA_MINUTES:
            continue
        lines.append(
            missing_line(report.get("repo") or "daythread", int(report["pr"]),
                         report["sha12"], int(age))
        )
    return lines


def check_exit(lines: Iterable[str]) -> int:
    return 1 if list(lines) else 0


# --- API reading ----------------------------------------------------------


class Client(object):
    """The two reads and the two writes this script needs, over HTTPS."""

    def __init__(self, token: str, api_root: str = API_ROOT) -> None:
        self.token = token
        self.api_root = api_root

    def call(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            self.api_root + path,
            data=data,
            method=method,
            headers={
                "Authorization": "Bearer " + self.token,
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "daythread-fence-sla",
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
        return json.loads(body) if body else {}

    def get(self, path: str):
        return self.call("GET", path)

    def post(self, path: str, payload: Dict[str, Any]):
        return self.call("POST", path, payload)


def safe_get(client: Client, path: str, default: Any) -> Any:
    try:
        return client.get(path)
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError):
        return default


def required_contexts(client: Client, repo: str, warn: List[str]) -> List[str]:
    """Protection contexts unioned with the ruleset's, or the static list."""
    contexts: List[str] = []
    try:
        contexts.extend(client.get(
            "/repos/{}/branches/main/protection".format(repo)
        ).get("required_status_checks", {}).get("contexts") or [])
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError):
        warn.append("protection unreadable: using the static list")
    try:
        rules = client.get("/repos/{}/rules/branches/main".format(repo))
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError):
        rules = None
        warn.append("ruleset unreadable: using the static list")
    if isinstance(rules, list):
        for rule in rules:
            if rule.get("type") != "required_status_checks":
                continue
            for check in (rule.get("parameters") or {}).get(
                "required_status_checks", []
            ):
                contexts.append(check.get("context"))
    merged = [name for name in contexts if name]
    merged.extend(name for name in STATIC_REQUIRED if name not in merged)
    return sorted(set(merged))


def context_states(client: Client, repo: str, sha: str) -> Dict[str, Dict[str, Any]]:
    """Newest state per context, from commit statuses and check runs alike."""
    states: Dict[str, Dict[str, Any]] = {}
    for status in safe_get(client, "/repos/{}/commits/{}/statuses".format(repo, sha), []):
        name = str(status.get("context") or "")
        states[name] = {
            "state": str(status.get("state") or "").lower(),
            "at": status.get("updated_at") or status.get("created_at"),
            "description": status.get("description") or "",
            "source": "status",
        }
    runs = safe_get(
        client, "/repos/{}/commits/{}/check-runs?per_page=100".format(repo, sha), {}
    )
    for run in (runs or {}).get("check_runs") or []:
        name = str(run.get("name") or "")
        states[name] = {
            "state": str(run.get("conclusion") or run.get("status") or "").lower(),
            "at": run.get("completed_at"),
            "description": _check_title(run),
            "source": "check_run",
        }
    return states


def _check_title(run: Dict[str, Any]) -> str:
    """A check run's output is an object in the API and a string in history."""
    output = run.get("output")
    if isinstance(output, dict):
        return str(output.get("title") or "")
    return ""


def parse_instant_field(text: Optional[str]) -> Optional[datetime]:
    if not text:
        return None
    try:
        return parse_instant(text.replace("+00:00", "Z"))
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def collect(client: Client, repo: str, warn: List[str]) -> List[Dict[str, Any]]:
    """Every open pull request, reduced to what `decide` needs."""
    required = required_contexts(client, repo, warn)
    pulls = safe_get(
        client,
        "/repos/{}/pulls?state=open&per_page=50&sort=updated&direction=desc".format(repo),
        [],
    )
    candidates = []
    for pull in pulls or []:
        sha = str((pull.get("head") or {}).get("sha") or "")
        if not sha:
            continue
        states = context_states(client, repo, sha)
        others = [name for name in required if name != FENCE_CONTEXT]
        pending = [
            name for name in others
            if states.get(name, {}).get("state") not in ("success", "pass")
        ]
        created = [parse_instant_field(states.get(name, {}).get("at")) for name in others]
        created = [stamp for stamp in created if stamp is not None]
        green_since = max(created) if created and not pending else None
        comments = safe_get(
            client,
            "/repos/{}/issues/{}/comments?per_page=100".format(repo, pull.get("number")),
            [],
        )
        fence = states.get(FENCE_CONTEXT) or {}
        candidates.append({
            "pr": pull.get("number"),
            "head_sha": sha,
            "draft": bool(pull.get("draft")),
            "labels": [
                (label.get("name") if isinstance(label, dict) else label)
                for label in pull.get("labels") or []
            ],
            "other_green": not pending,
            "pending": pending,
            "green_since": green_since,
            "has_fence": bool(fence),
            "auto_signed": fence.get("description", "").startswith(AUTO_PREFIX),
            "request": parse_request(comments),
            "required": required,
        })
    return candidates


# --- writes ---------------------------------------------------------------


def sign(db: Client, repo: str, candidate: Dict[str, Any], report: Dict[str, Any],
         now: datetime) -> Optional[str]:
    """Post the status and one audit comment, after re-reading the head."""
    number = candidate["pr"]
    fresh = safe_get(db, "/repos/{}/pulls/{}".format(repo, number), {})
    head = str((fresh.get("head") or {}).get("sha") or "")
    if head != candidate["head_sha"]:
        return "skip:head-moved"
    age = report.get("age_m") or 0
    sha12 = candidate["head_sha"][:12]
    db.post("/repos/{}/statuses/{}".format(repo, candidate["head_sha"]), {
        "state": "success",
        "context": FENCE_CONTEXT,
        "description": "auto: request {}m @{}".format(age, sha12),
    })
    request = candidate.get("request") or {}
    db.post("/repos/{}/issues/{}/comments".format(repo, number), {
        "body": "Fence-auto: {} · request {} · age {}m · conditions 1-6".format(
            candidate["head_sha"],
            (request.get("at") or now).strftime("%Y-%m-%dT%H:%M:%SZ"),
            age,
        )
    })
    return None


# --- CLI ------------------------------------------------------------------


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sign the merge fence after a 30-minute request, or alarm "
                    "when a green pull request has waited past the SLA."
    )
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""),
                        help="owner/name; defaults to GITHUB_REPOSITORY")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--apply", action="store_true",
                        help="post the status and the audit comment (scheduled tick)")
    parser.add_argument("--dry-run", action="store_true",
                        help="never write, whatever else is set")
    parser.add_argument("--check", action="store_true",
                        help="exit non-zero on a green pull request whose fence is "
                             "missing past the SLA")
    parser.add_argument("--api-root", default=os.environ.get("FENCE_API_ROOT", API_ROOT),
                        help="override the API root (tests, GitHub Enterprise)")
    parser.add_argument("--now", default="",
                        help="evaluate at this UTC instant instead of the clock")
    return parser.parse_args(argv)


def repo_name(raw: str) -> str:
    if "/" in raw:
        return raw
    return "HugoXK/" + raw if raw else ""


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    repo = repo_name(args.repo)
    if not repo:
        print("fence_sla: --repo or GITHUB_REPOSITORY is required", file=sys.stderr)
        return 2
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    now = parse_instant(args.now) if args.now else datetime.now(timezone.utc)
    warn: List[str] = []
    db = Client(token, args.api_root)
    candidates = collect(db, repo, warn)
    reports = evaluate(candidates, now, repo.split("/")[-1])
    for note in warn:
        print("Required-contexts: {} (static fallback)".format(note), file=sys.stderr)
    if args.json:
        print(json.dumps({"candidates": reports}, indent=2, sort_keys=True))
    else:
        for report in reports:
            print("{}#{} {} {}m {} {}".format(
                repo.split("/")[-1], report["pr"], report["sha12"],
                report["age_m"], report["action"], report["reason"],
            ))
    by_pr = {candidate["pr"]: candidate for candidate in candidates}
    if args.apply and not args.dry_run:
        for report in reports:
            if report["action"] != "sign":
                continue
            candidate = by_pr.get(report["pr"])
            if candidate is None:
                continue
            outcome = sign(db, repo, candidate, report, now)
            if outcome:
                print("Fence-{}: #{}".format(outcome.replace("skip:", ""), report["pr"]))
    alarms = missing(reports)
    # `--json` is consumed by a machine (the PR body, a test), so the alarm goes
    # to stderr there and stdout stays one parseable document.
    stream = sys.stderr if args.json else sys.stdout
    for line in alarms:
        print(line, file=stream)
    if args.check:
        return check_exit(alarms)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

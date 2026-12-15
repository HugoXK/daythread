"""The merge-fence timeout signer (#401).

`main` requires the commit status ``chief-merge-authorization`` and nothing in
this repository produces it: the status is hand-posted from one inbox, so a
pull request can be approved with every other context green and still never
merge. This script makes the producer deterministic instead of discretionary.

A *request* is a pull request comment whose first non-empty line reads
``Fence-request: <40-hex sha> at <UTC instant>``. The wait is measured from the
comment's server-assigned ``created_at``, never from the instant the body
claims: a body instant that disagrees with ``created_at`` by more than
``REQUEST_DECLARED_TOLERANCE_MINUTES`` (or lies in the future) is a backdated
request and never signs, so a comment written ten seconds ago cannot claim a
forty-minute wait. A request also only counts from an account with write
access to the repository (or a login in ``FENCE_REQUESTERS``), since a request
is a seat's act, not a stranger's.

Once the request is at least ``REQUEST_MIN_AGE_MINUTES`` old and names the
current head, the signer posts the status itself -- but only when all six
conditions below hold, and the whole decision is re-evaluated immediately
before the write:

1. every other required context has a success at that sha (protection contexts
   unioned with the ruleset's; a token that cannot read the ruleset falls back
   to the static list, and the fallback is named in the record and the report
   rather than only on stderr);
2. no ``chief-merge-authorization`` status exists at the sha (a fence that
   exists in any state is never overwritten, and a non-success fence is named
   in the record so its absence from the alarm path is explained);
3. a request names the same sha, comes from an allowed author, matches its own
   ``created_at``, and is old enough;
4. the pull request carries neither ``risk:T3`` nor ``security-block`` and is
   not a draft;
5. the head sha is unchanged between evaluation and write -- reported as
   ``null`` until the write-time re-read has actually checked it;
6. this sha does not already carry an auto-sign (one per sha, ever).

Nothing else signs: a head that never gets a request stays open, and
``--check`` prints ``Fence-missing:`` once it has been green for longer than
``MISSING_SLA_MINUTES`` so the silence is visible instead of looking like a
normal wait. ``--check`` without ``--apply`` writes nothing; ``--apply`` is the
scheduled tick's mode and still refuses every head that fails a condition.

The script is stdlib only and speaks to the API with ``GITHUB_TOKEN`` (CI) or
``GH_TOKEN`` (a laptop). ``--dry-run`` prints the decision for every open pull
request and never writes.

Exit status separates a working signer with an alarm from a broken one: 0 is
clean, 1 is at least one ``Fence-missing:`` alarm from ``--check``, and 2 is a
per-head write failure. A failure while signing one head is reported as
``Fence-error:`` and never aborts the remaining heads (#401).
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
# The body instant is a convenience for the reader; the clock is `created_at`.
# Five minutes absorbs a requester's clock skew without admitting a backdate.
REQUEST_DECLARED_TOLERANCE_MINUTES = 5
# Open pull requests are walked page by page, capped so one tick cannot run for
# ever; hitting the cap is reported, never silent.
PULL_PAGES_MAX = 10
PULL_PAGE_SIZE = 50
WRITE_PERMISSIONS = frozenset({"admin", "maintain", "write"})
REQUEST_RE = re.compile(
    r"^Fence-request:\s*([0-9a-f]{40})\s+at\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s*$"
)
AUTO_PREFIX = "auto: request"
API_ROOT = "https://api.github.com"


# --- pure decision --------------------------------------------------------


def parse_instant(text: str) -> datetime:
    """Parse the UTC form the request line pins, and nothing looser."""
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def parse_instant_field(text: Optional[str]) -> Optional[datetime]:
    """Parse whatever the API put in `created_at`/`updated_at`."""
    if not text:
        return None
    try:
        return parse_instant(text)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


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
    """Newest ``Fence-request`` line, aged from the comment's own ``created_at``.

    The declared ``at`` is kept for the mismatch check but is never the age
    source: a commenter controls the body, not the server timestamp. A comment
    whose line starts with ``Fence-request:`` but cannot be parsed is still the
    newest request -- it is returned with ``declared_offset_m`` of ``None`` and
    refuses to start a clock -- so a malformed replacement can never fall back
    to the older request it was meant to supersede.
    """
    newest: Optional[Dict[str, Any]] = None
    for comment in comments or []:
        created = parse_instant_field(comment.get("created_at"))
        if created is None:
            continue
        requested = False
        declared = None
        match = None
        for line in strip_code(str(comment.get("body") or "")):
            stripped = line.strip()
            if stripped.startswith("Fence-request:"):
                # A line that claims to be a request is one even when it is
                # unreadable: the newest claim has to win, or a typo would leave
                # an older request the requester meant to replace in force.
                requested = True
                match = REQUEST_RE.match(stripped)
                declared = parse_instant(match.group(2)) if match else None
        if not requested:
            continue
        offset = None
        if declared is not None and match is not None:
            offset = int((declared - created).total_seconds() // 60)
        found = {
            "sha": match.group(1) if match else "",
            "at": created,
            "declared": declared,
            "declared_offset_m": offset,
            "author": (comment.get("user") or {}).get("login"),
        }
        if newest is None or created > newest["at"]:
            newest = found
    return newest


def minutes_between(now: datetime, then: Optional[datetime]) -> Optional[int]:
    if then is None:
        return None
    return int((now - then).total_seconds() // 60)


def request_problem(request: Optional[Dict[str, Any]], now: datetime) -> Optional[str]:
    """Why a request cannot start the clock, or None when it can."""
    if not request:
        return None
    if request.get("author_ok") is False:
        return "request-unauthorised"
    offset = request.get("declared_offset_m")
    if offset is None:
        return "request-malformed"
    if offset > REQUEST_DECLARED_TOLERANCE_MINUTES:
        return "request-future"
    if offset < -REQUEST_DECLARED_TOLERANCE_MINUTES:
        return "request-backdated"
    declared = request.get("declared")
    ahead = minutes_between(now, declared)
    if ahead is not None and ahead < -REQUEST_DECLARED_TOLERANCE_MINUTES:
        return "request-future"
    return None


def decide(candidate: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    """The six conditions and the action, from one instant's API reading."""
    labels = {str(label).lower() for label in candidate.get("labels") or []}
    request = candidate.get("request") or None
    head = str(candidate.get("head_sha") or "")
    problem = request_problem(request, now)
    request_age = None
    if request and request.get("sha") == head and problem is None:
        request_age = minutes_between(now, request.get("at"))

    unchanged = candidate.get("sha_unchanged")
    conditions = {
        "1": bool(candidate.get("other_green")),
        "2": not bool(candidate.get("has_fence")),
        "3": request_age is not None and request_age >= REQUEST_MIN_AGE_MINUTES,
        "4": bool(
            not candidate.get("draft")
            and "risk:t3" not in labels
            and "security-block" not in labels
        ),
        "5": None if unchanged is None else bool(unchanged),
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
    elif problem in ("request-malformed", "request-backdated", "request-future",
                     "request-unauthorised"):
        # A request that cannot start a clock is reported as such even when it
        # also names another sha: it is the newest claim, and the alarm has to
        # name it rather than point at an older, valid-looking request.
        action, reason = "wait", problem
    elif request.get("sha") != head:
        action, reason = "skip:request-sha", "request-sha"
    elif problem is not None:
        action, reason = "wait", problem
    elif not conditions["3"]:
        action, reason = "wait", "request-too-young"
    elif not conditions["1"]:
        action, reason = "wait", "other-contexts"
    elif unchanged is False:
        action, reason = "wait", "head-moved"
    else:
        action, reason = "sign", "sign"

    age = request_age
    if age is None:
        age = minutes_between(now, candidate.get("green_since"))
    return {"conditions": conditions, "action": action, "reason": reason,
            "age_m": age, "request_problem": problem}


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
            "required": list(candidate.get("required") or []),
            "contexts_source": candidate.get("contexts_source") or "unknown",
            "fence_state": candidate.get("fence_state"),
        })
    return reports


def missing_line(repo: str, pr: int, sha12: str, age_m: int) -> str:
    return "Fence-missing: {}#{} {} {}m".format(repo, pr, sha12, age_m)


ALARM_REASONS = frozenset({
    "no-request", "request-backdated", "request-future", "request-malformed",
    "request-unauthorised",
})


def missing(reports: Iterable[Dict[str, Any]]) -> List[str]:
    """The alarm: green except the fence, past the SLA, no usable request."""
    lines = []
    for report in reports:
        if report.get("action") != "wait" or report.get("reason") not in ALARM_REASONS:
            continue
        conditions = report.get("conditions") or {}
        if not conditions.get("1") or conditions.get("2") is False:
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
            link = response.headers.get("Link") or ""
        return (json.loads(body) if body else {}), link

    def get(self, path: str):
        return self.call("GET", path)[0]

    def get_page(self, path: str) -> Tuple[Any, str]:
        """The body plus the ``Link`` header, for the one paginated read."""
        return self.call("GET", path)

    def post(self, path: str, payload: Dict[str, Any]):
        return self.call("POST", path, payload)[0]


def next_link(link_header: str) -> Optional[str]:
    """The ``rel="next"`` URL, or None when the walk is finished."""
    for part in (link_header or "").split(","):
        if 'rel="next"' in part:
            match = re.search(r"<([^>]+)>", part)
            if match:
                return match.group(1)
    return None


def safe_get(client: Client, path: str, default: Any) -> Any:
    try:
        return client.get(path)
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError):
        return default


def required_contexts(
    client: Client, repo: str, warn: List[str]
) -> Tuple[List[str], str]:
    """Protection contexts unioned with the ruleset's, or the static list."""
    contexts: List[str] = []
    degraded = 0
    try:
        contexts.extend(
            client.get("/repos/{}/branches/main/protection".format(repo))
            .get("required_status_checks", {})
            .get("contexts") or []
        )
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError):
        degraded += 1
        warn.append("protection unreadable: using the static list")
    try:
        rules = client.get("/repos/{}/rules/branches/main".format(repo))
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError):
        rules = None
        degraded += 1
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
    source = "static" if degraded == 2 else ("mixed" if degraded else "ruleset")
    return sorted(set(merged)), source


def _check_title(run: Dict[str, Any]) -> str:
    """A check run's output is an object in the API and a string in history."""
    output = run.get("output")
    if isinstance(output, dict):
        return str(output.get("title") or "")
    return ""


# What counts as green. Everything else -- `skipped`, `neutral`, an unknown
# word from a newer API -- is not green, so a name this script does not
# recognise fails closed instead of passing.
GREEN_STATES = frozenset({"success", "pass"})
# A context that is queued or running has no completion timestamp, and it is the
# current state of that name: it must be able to displace an older success.
PENDING_STATES = frozenset({
    "queued", "in_progress", "waiting", "pending", "expected", "requested",
})


def state_rank(state: str) -> int:
    """Worse states rank higher: a tie is settled towards the worse reading."""
    if state in GREEN_STATES:
        return 0
    if state in PENDING_STATES:
        return 1
    return 2


def replaces(new: Dict[str, Any], held: Dict[str, Any]) -> bool:
    """Whether `new` should take the place of `held` for the same name.

    Newest wins when both readings are dated. When one is undated -- a queued
    check run has neither `started_at` nor `completed_at` -- time cannot decide,
    so the worse reading wins: a queued run displaces an older success, an older
    success never displaces a run that is still going, and two readings in the
    same second are settled by severity rather than by the order the API
    happened to return them in. Nothing here reads the list order.
    """
    new_rank, held_rank = state_rank(new["state"]), state_rank(held["state"])
    new_at = parse_instant_field(new.get("at"))
    held_at = parse_instant_field(held.get("at"))
    if new_at is not None and held_at is not None:
        if new_at != held_at:
            return new_at > held_at
        return new_rank > held_rank
    if new_at is None and held_at is None:
        return new_rank > held_rank
    if new_at is None:
        # Undated and newer-looking: it may be the current run, so it wins only
        # when it is not better than what is already held.
        return new_rank >= held_rank
    # Dated against an undated reading: only a strictly worse state displaces it,
    # because the undated one may be the run that is happening now.
    return new_rank > held_rank


def context_states(client: Client, repo: str, sha: str) -> Dict[str, Dict[str, Any]]:
    """The current state per context, from commit statuses and check runs alike.

    The API returns statuses newest-first and check runs in their own order, and
    this repository produces duplicate names, so a reading is only accepted when
    `replaces()` says it is newer or worse. List order never decides.
    """
    states: Dict[str, Dict[str, Any]] = {}

    def record(name: str, state: str, at: Optional[str], description: str,
               source: str) -> None:
        if not name:
            return
        reading = {"state": state, "at": at, "description": description,
                   "source": source}
        held = states.get(name)
        if held is not None and not replaces(reading, held):
            return
        states[name] = reading

    for status in safe_get(
        client, "/repos/{}/commits/{}/statuses?per_page=100".format(repo, sha), []
    ) or []:
        record(
            str(status.get("context") or ""),
            str(status.get("state") or "").lower(),
            status.get("updated_at") or status.get("created_at"),
            status.get("description") or "",
            "status",
        )
    runs = safe_get(
        client, "/repos/{}/commits/{}/check-runs?per_page=100".format(repo, sha), {}
    )
    for run in (runs or {}).get("check_runs") or []:
        record(
            str(run.get("name") or ""),
            str(run.get("conclusion") or run.get("status") or "").lower(),
            run.get("completed_at") or run.get("started_at"),
            _check_title(run),
            "check_run",
        )
    return states


def walk_pulls(client: Client, repo: str, warn: List[str]) -> List[Dict[str, Any]]:
    """Every open pull request, paginated, or the page cap named in the record."""
    pulls: List[Dict[str, Any]] = []
    path = (
        "/repos/{}/pulls?state=open&per_page={}&sort=updated&direction=desc"
        .format(repo, PULL_PAGE_SIZE)
    )
    for _ in range(PULL_PAGES_MAX):
        body, link = client.get_page(path)
        pulls.extend(body or [])
        following = next_link(link)
        if not following:
            return pulls
        if not following.startswith(API_ROOT):
            warn.append("pull pagination refused a foreign next link")
            return pulls
        path = following[len(API_ROOT):]
    warn.append("pull pagination hit the {}-page cap".format(PULL_PAGES_MAX))
    return pulls


def author_allowed(
    client: Optional[Client], repo: str, login: Optional[str], cache: Dict[str, bool]
) -> bool:
    """A request is a seat's act: only a writer's comment starts the clock."""
    if not login:
        return False
    allow = {name.strip() for name in os.environ.get("FENCE_REQUESTERS", "").split(",")
             if name.strip()}
    if login in allow:
        return True
    if client is None:
        return False
    if login in cache:
        return cache[login]
    permission = safe_get(
        client, "/repos/{}/collaborators/{}/permission".format(repo, login), {}
    )
    allowed = str((permission or {}).get("permission") or "") in WRITE_PERMISSIONS
    cache[login] = allowed
    return allowed


def collect(
    client: Client, repo: str, warn: List[str], check_authors: bool = True
) -> List[Dict[str, Any]]:
    """Every open pull request, reduced to what `decide` needs."""
    required, source = required_contexts(client, repo, warn)
    pulls = walk_pulls(client, repo, warn)
    seen: Dict[str, bool] = {}
    candidates = []
    for pull in pulls or []:
        sha = str((pull.get("head") or {}).get("sha") or "")
        if not sha:
            continue
        states = context_states(client, repo, sha)
        others = [name for name in required if name != FENCE_CONTEXT]
        pending = [
            name for name in others if states.get(name, {}).get("state") not in GREEN_STATES
        ]
        stamps = [parse_instant_field(states.get(name, {}).get("at")) for name in others]
        stamps = [stamp for stamp in stamps if stamp is not None]
        green_since = max(stamps) if stamps and not pending else None
        comments = safe_get(
            client,
            "/repos/{}/issues/{}/comments?per_page=100".format(repo, pull.get("number")),
            [],
        )
        request = parse_request(comments)
        if request is not None:
            request["author_ok"] = (
                author_allowed(client, repo, request.get("author"), seen)
                if check_authors else True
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
            "fence_state": fence.get("state"),
            "auto_signed": str(fence.get("description") or "").startswith(AUTO_PREFIX),
            "request": request,
            "required": required,
            "contexts_source": source,
        })
    return candidates


# --- writes ---------------------------------------------------------------


def sign(db: Client, repo: str, candidate: Dict[str, Any], now: datetime) -> Optional[str]:
    """Re-evaluate everything, then post the status and one audit comment."""
    number = candidate["pr"]
    # Conditions 1 and 4 are read again here: a context can turn red between the
    # report and the write, and the report is not the authority.
    again = next(
        (item for item in collect(db, repo, []) if item.get("pr") == number), None
    )
    if again is None:
        return "skip:pr-gone"
    # The head is read last, after the state read, so condition 5 is decided from
    # the freshest head there is and not from the one `collect()` saw.
    fresh = safe_get(db, "/repos/{}/pulls/{}".format(repo, number), {})
    head = str((fresh.get("head") or {}).get("sha") or "")
    again["sha_unchanged"] = head == candidate["head_sha"]
    if not again["sha_unchanged"]:
        return "skip:head-moved"
    decision = decide(again, now)
    if decision["action"] != "sign":
        return "skip:re-evaluated-" + decision["reason"]
    age = decision["age_m"] or 0
    sha12 = candidate["head_sha"][:12]
    db.post("/repos/{}/statuses/{}".format(repo, candidate["head_sha"]), {
        "state": "success",
        "context": FENCE_CONTEXT,
        "description": "auto: request {}m @{}".format(age, sha12),
    })
    request = again.get("request") or {}
    db.post("/repos/{}/issues/{}/comments".format(repo, number), {
        "body": "Fence-auto: {} · request {} · age {}m · conditions 1-6 · "
                "contexts {} ({})".format(
                    candidate["head_sha"],
                    (request.get("at") or now).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    age,
                    len(again.get("required") or []),
                    again.get("contexts_source") or "unknown",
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
        print("Required-contexts: {} (record carries the source)".format(note),
              file=sys.stderr)
    if args.json:
        print(json.dumps({"candidates": reports}, indent=2, sort_keys=True))
    else:
        for report in reports:
            print("{}#{} {} {}m {} {}{}".format(
                repo.split("/")[-1], report["pr"], report["sha12"],
                report["age_m"], report["action"], report["reason"],
                "" if report["contexts_source"] == "ruleset"
                else " [{}]".format(report["contexts_source"]),
            ))
    by_pr = {candidate["pr"]: candidate for candidate in candidates}
    errors: List[str] = []
    if args.apply and not args.dry_run:
        for report in reports:
            if report["action"] != "sign":
                continue
            candidate = by_pr.get(report["pr"])
            if candidate is None:
                continue
            try:
                outcome = sign(db, repo, candidate, now)
            except Exception as error:  # one head must not abort the rest (#401)
                line = "Fence-error: {}#{} {}: {}".format(
                    repo.split("/")[-1], report["pr"], type(error).__name__, error
                )
                errors.append(line)
                print(line, file=sys.stderr)
                continue
            if outcome:
                print("Fence-{}: #{}".format(outcome.replace("skip:", ""), report["pr"]))
    alarms = missing(reports)
    # `--json` is consumed by a machine (the PR body, a test), so the alarm goes
    # to stderr there and stdout stays one parseable document.
    stream = sys.stderr if args.json else sys.stdout
    for line in alarms:
        print(line, file=stream)
    if errors:
        return 2
    if args.check:
        return check_exit(alarms)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

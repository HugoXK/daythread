"""Require a PASS from the configured reviewer at the pull request tip.

The reviewer identity is separate from the author identity. The reviewer may
post a verdict in any of three places:

  - a pull request review (APPROVED, or a body with `Verdict: PASS`);
  - a pull request issue comment containing the head SHA and a PASS verdict;
  - a commit comment on the head SHA (the current HugoXK-bot behaviour).

The newest verdict at the head SHA is the one that counts. A new commit moves the
head, so an older PASS no longer applies. A REQUEST_CHANGES is a blocking
verdict even if a PASS was posted earlier. A verdict in a pull request issue
comment only counts when the SHA immediately after the verdict phrase is the
full 40-character head SHA (a short prefix or a missing SHA does not count).
A `COMMENTED` review or commit comment binds the adjacent SHA token after the
phrase the same way when one is present; a verdict with no SHA counts only on
its first non-empty line.
Fenced code blocks and `>`-quoted lines are stripped before any path parses a
verdict.

Every review object the gate reads must also be an authored verdict, not merely
a non-dismissed review (`#400`): its first non-empty line must bind the head SHA
through the same adjacent-token rule the comment paths use, it must carry a
`Reviewer:` line naming a seat, and its last non-empty line must be
`Written-by: <identity>`. An object whose state is APPROVED but whose body
breaks one of those rules is not a verdict, and the gate says which rule.

A **T0 docs-only** pull request may be waived by policy when
`t0DocsAutoPass` is true and the reviewer has posted no verdict at all. An
explicit REQUEST_CHANGES still blocks; an explicit PASS still counts. Code, CI,
schema and vertical changes never qualify.

This script is read-only with respect to the pull request; it executes no pull
request code. It creates the advisory `review-gate` check run on the head SHA so
the gate also works for commit comments, which do not trigger a workflow; the
required context is the workflow job `review-gate-runner`, which runs it.

The policy's `authors` list names the identities a pull request tip may be
authored by. Membership alone cannot admit a commit: a display name is freely
typeable, so the decision also requires the commit's email to be the seat's own
`<seat>@<lane>.invalid` address. The decision is `admitted` with the seat named,
or `unattributed` with the author string it saw; a missing, unparseable or
unknown-version policy fails closed to `unattributed`, never to an admit. The
decision is surfaced in the check summary and through `--attribute <author>`.

A `risk:T3` tip needs a `Security: <40-hex sha> — CLEAR|BLOCK` line from
Security as the first non-empty line of a pull request comment, and only a
comment whose `user.login` is in the base-branch `securityPosters` allowlist is
evidence: a stranger's line neither clears nor blocks, and its login is named in
the summary. A missing, empty or non-list `securityPosters` fails closed naming
the key, never a silent skip. The read walks every comment page, so a line after
the hundredth comment decides like any other. The walk stops on a short page; if
it reaches `MAX_COMMENT_PAGES` with a full page still in hand it fails closed
with `security evidence truncated at page <n>; a newer line may exist`, and if a
page cannot be read it fails closed with `security evidence unreadable at page
<n> (<error>)` (or the `(not a comment list)` form) rather than reporting
`CLEAR` from a partial read.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Any

API = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
REPO = os.environ.get("GITHUB_REPOSITORY", "")
TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
REVIEWER_FALLBACK = os.environ.get("REVIEWER_LOGIN", "HugoXK-bot")
CHECK_NAME = "review-gate"
VERDICT_RE = re.compile(
    r"(?:^|\n)\s*(?:Verdict\s*:\s*|##\s*Review\s*[—-]\s*)(PASS|REQUEST_CHANGES)\b",
    re.IGNORECASE,
)
SHA_AFTER_VERDICT_RE = re.compile(
    r"^[ \t]*(?:[-\u2013\u2014:;,]+[ \t]*)?"
    r"(?:(?:at|sha)[ \t]+|@[ \t]*)*"
    r"(?:[-\u2013\u2014:;,]+[ \t]*)?"
    r"[`*_(\[<]*[ \t]*([0-9a-fA-F]{7,})",
    re.IGNORECASE,
)
FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")
# `#560` finding 5: an HTML comment renders as nothing, so a `Seat-claim:` or
# `Security:` line inside one is invisible to every reader of the page. Parsing
# it would make the gate accept evidence no reviewer can see. An unterminated
# opener swallows the rest of the body, exactly as the renderer does.
HTML_COMMENT_RE = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)

DOC_FILES = {
    "README.md",
    "README.zh.md",
    "CHANGELOG.md",
    "LICENSE",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "AGENTS.md",
    "LESSONS.md",
}
DOC_PREFIXES = ("docs/", "changelog.d/")

# The lane this gate serves. A seat commits from `<seat>@<lane>.invalid`; the
# display name only decides which seat, not whether the commit is admitted.
LANE = "daythread"
LANE_DOMAIN = "daythread.invalid"
SEAT_PREFIX = "Daythread "
SUPPORTED_POLICY_VERSION = 3
SECURITY_POSTER_KEY = "securityPosters"
GIT_AUTHOR_RE = re.compile(r"^\s*(?P<name>[^<>]*?)\s*<(?P<email>[^<>\s]*)>\s*$")

# `attribution_line` uses this marker so a reader can tell "refused by policy"
# from "could not be decided" in the check summary.
UNAVAILABLE = "attribution unavailable"


def api(path: str, method: str = "GET", data: dict[str, Any] | None = None) -> Any:
    if not TOKEN:
        raise RuntimeError("GITHUB_TOKEN is required")
    request = urllib.request.Request(
        f"{API}/repos/{REPO}{path}",
        method=method,
        data=json.dumps(data).encode() if data is not None else None,
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "latent-review-gate",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")[:300]
        raise RuntimeError(f"GitHub API {exc.code} {path}: {body}") from exc


def load_policy() -> dict[str, Any]:
    """Read the policy from the base branch checkout."""
    try:
        with open(".github/agent/review-policy.json", encoding="utf-8") as handle:
            value = json.load(handle)
        return value if isinstance(value, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def reviewer_login(policy: dict[str, Any] | None = None) -> str:
    policy = policy if policy is not None else load_policy()
    value = policy.get("requiredPass")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return REVIEWER_FALLBACK


def normalise_security_posters(value: Any) -> list[str] | None:
    """The allowlist as logins, or None when the value cannot carry one.

    A missing, empty, non-list or blank-only value is None: the caller must
    fail closed and name the key, never fall through to "no author rule". A
    non-string element is dropped rather than trusted.
    """
    if not isinstance(value, list):
        return None
    logins: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            logins.append(item.strip())
    return logins or None


def policy_security_posters(policy: dict[str, Any]) -> list[str] | None:
    """The `securityPosters` allowlist from the base-branch policy, or None."""
    return normalise_security_posters(policy.get(SECURITY_POSTER_KEY))


def policy_version(policy: dict[str, Any]) -> int | None:
    """The declared policy version, or None when it is absent or not an int."""
    version = policy.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        return None
    return version


def seat_email(name: str) -> str | None:
    """The address this seat commits from, or None when the name is no seat.

    `Daythread Dev 2` maps to `dev-2@daythread.invalid`: the lane constrains the
    domain, and the seat constrains the local part. A name that carries no lane
    prefix (for example the owner login) maps to nothing rather than to a guessed
    address, so the decision stays explicit.
    """
    if not isinstance(name, str) or not name.startswith(SEAT_PREFIX):
        return None
    slug = "-".join(name[len(SEAT_PREFIX):].strip().lower().split())
    if not slug:
        return None
    return f"{slug}@{LANE_DOMAIN}"


def parse_git_author(raw: str) -> tuple[str, str] | None:
    """Split a git author string (`Name <email>`) or return None."""
    match = GIT_AUTHOR_RE.match(raw or "")
    if not match:
        return None
    name = match.group("name").strip()
    email = match.group("email").strip()
    if not name or not email:
        return None
    return name, email


def _decision(state: str, author: str, reason: str, seat: str = "") -> dict[str, str]:
    return {"state": state, "seat": seat, "author": author, "reason": reason}


def _policy_today(today: datetime.date | None) -> datetime.date:
    return today if today is not None else datetime.date.today()


def authors_table(authors: Any) -> tuple[dict[str, datetime.date], str]:
    """Validate the `authors` table; return name -> expiry, or an empty map and why.

    Every entry is an object with exactly `name` and `until`; `until` is an ISO
    `YYYY-MM-DD` date. A string entry (the version-2 form), a missing or
    unparseable date, or an unknown key invalidates the whole table: the reader
    already fails closed on a malformed list, and one bad entry must not leave a
    half-admitted roster behind.
    """
    if not isinstance(authors, list):
        return {}, "authors is not a list of {name, until} entries"
    table: dict[str, datetime.date] = {}
    for index, entry in enumerate(authors, 1):
        if not isinstance(entry, dict):
            return {}, f"authors entry {index} is not an object with name and until"
        unknown = sorted(set(entry) - {"name", "until"})
        if unknown:
            return {}, f"authors entry {index} carries unknown key {unknown[0]!r}"
        name = entry.get("name")
        until = entry.get("until")
        if not isinstance(name, str) or not name.strip():
            return {}, f"authors entry {index} carries no name"
        if not isinstance(until, str):
            return {}, f"authors entry {index} ({name}) carries no until date"
        try:
            expiry = datetime.date.fromisoformat(until)
        except ValueError:
            return {}, f"authors entry {index} ({name}) has an unparseable until {until!r}"
        if until != expiry.isoformat():
            return {}, f"authors entry {index} ({name}) has an unparseable until {until!r}"
        table[name] = expiry
    return table, ""


def attribute(
    name: str,
    email: str,
    policy: dict[str, Any] | None = None,
    today: datetime.date | None = None,
) -> dict[str, str]:
    """Decide whether `name <email>` may be named as a pull request author.

    Fail-closed: an unsupported policy version, a malformed `authors` table, a
    name outside it, an address that is not that seat's own identity, or an
    entry whose `until` has passed all produce `unattributed`. Nothing here
    raises for bad policy input.

    Admission is a property of the name string with a declared lifetime, not a
    live-seat lookup: the table is read from the base branch, where no Bot tree
    exists, so `today <= until` is the only liveness the reader can prove. A
    lapsed entry says when it ended, so a human reads expiry rather than a typo.
    """
    policy = load_policy() if policy is None else policy
    display = f"{name} <{email}>" if email else str(name or "")
    if not isinstance(policy, dict):
        return _decision("unattributed", display, "policy is not an object")
    version = policy_version(policy)
    if version != SUPPORTED_POLICY_VERSION:
        seen = "missing" if version is None else str(version)
        return _decision(
            "unattributed",
            display,
            f"policy version {seen} is not supported ({SUPPORTED_POLICY_VERSION})",
        )
    table, malformed = authors_table(policy.get("authors"))
    if malformed:
        return _decision("unattributed", display, malformed)
    if not name or name not in table:
        return _decision("unattributed", display, f"{name or 'author'} is not in authors")
    expiry = table[name]
    current = _policy_today(today)
    if current > expiry:
        return _decision(
            "unattributed", display, f"{name}: admission ended {expiry.isoformat()}"
        )
    expected = seat_email(name)
    if expected is None:
        return _decision(
            "unattributed", display, f"{name} names no {LANE}.invalid seat address"
        )
    if email.lower() != expected:
        return _decision(
            "unattributed", display, f"{email} is not the address of {name} ({expected})"
        )
    return _decision("admitted", display, f"{name} <{expected}>", seat=name)


def attribute_author(
    raw: str,
    policy: dict[str, Any] | None = None,
    today: datetime.date | None = None,
) -> dict[str, str]:
    """Decide from a git author string; an unparseable one is unattributed."""
    parsed = parse_git_author(raw)
    if parsed is None:
        return _decision(
            "unattributed",
            str(raw or ""),
            "author is not a `Name <email>` pair",
        )
    return attribute(parsed[0], parsed[1], policy, today)


def attribution_line(result: dict[str, str]) -> str:
    """The one-line decision a human reads in the check summary or the CLI."""
    if result.get("state") == "admitted":
        return f"admitted: {result.get('seat', '')}"
    return f"unattributed: {result.get('author', '')} ({result.get('reason', '')})"


def pull_attribution(
    pull: dict[str, Any], policy: dict[str, Any] | None = None
) -> dict[str, str]:
    """Decide the tip commit's author; an unreadable commit is unattributed."""
    head = str(pull.get("head", {}).get("sha", ""))
    try:
        commit = api(f"/commits/{head}")
        author = (commit.get("commit") or {}).get("author") or {}
        name = str(author.get("name") or "")
        email = str(author.get("email") or "")
    except (RuntimeError, AttributeError) as error:
        return _decision(
            "unattributed", head[:7] or "tip", f"{UNAVAILABLE}: {error}"
        )
    if not name:
        return _decision(
            "unattributed", head[:7] or "tip", f"{UNAVAILABLE}: commit has no author"
        )
    return attribute(name, email, policy)


def strip_noise(body: str) -> str:
    """Drop HTML comments, fenced code blocks and `>`-quoted lines.

    `#560` finding 5: an HTML comment is invisible on the rendered page, so it
    is not evidence; the span is replaced with a newline so a line that carried
    one still ends rather than joining its neighbours into a new line.
    """
    kept = []
    fence = None
    for line in HTML_COMMENT_RE.sub("\n", body or "").splitlines():
        match = FENCE_RE.match(line)
        if fence is None:
            if match:
                fence = match.group(1)[0]
                continue
            if line.lstrip().startswith(">"):
                continue
            kept.append(line)
        else:
            if match and match.group(1)[0] == fence:
                fence = None
            continue
    return "\n".join(kept)


# `#400`: an object's state is not a verdict's shape. The first line, the seat
# line and the attribution are the only authorship signal the API carries when
# two seats share one login, so the gate reads them.
SHAPE_REVIEWER_LINE_RE = re.compile(
    r"^[ \t]*Reviewer[ \t]*:[ \t]*(\S.*?)[ \t]*$", re.MULTILINE
)
# The attribution is a line, not a position: a body that appends findings after
# `Written-by:` is still authored, and 13 of the 16 live review objects at open
# heads put a section after it. `verdict-lint.sh` already accepts the line
# anywhere, so the gate matches it rather than demanding the last line.
SHAPE_WRITTEN_BY_RE = re.compile(
    r"^[ \t]*Written-by[ \t]*:[ \t]*(\S.*?)[ \t]*$", re.MULTILINE
)
SHAPE_FIRST_LINE = (
    "FAIL first line must be 'Verdict: <PASS|REQUEST_CHANGES> at <sha>'"
)
# `#560`: a shaped object is not a claimed seat. Two seats share one reviewer
# login, so the object alone cannot say which seat wrote it; the login has to
# have claimed the seat at this head first, as a comment naming the tip. Both
# this line and the `Security:` line below are read at column 0 only: an
# indented line is a code block on GitHub, i.e. a quotation of the evidence and
# not the evidence.
SEAT_CLAIM_RE = re.compile(
    r"^Seat-claim[ \t]*:[ \t]*(\S.*?)[ \t]*$", re.MULTILINE
)
SEAT_CLAIM_SHA_RE = re.compile(r"\b([0-9a-fA-F]{7,40})\b")
# `#560`: a `risk:T2`/`risk:T3` object must cite Security's decision at its own
# head. This is the object-side citation; `pull_security_line()` stays the
# authority for a T3 tip, so the two are read, not merged.
OBJECT_SECURITY_RE = re.compile(
    r"^Security[ \t]*:[ \t]*([0-9a-fA-F]{40})[ \t]*[—–-][ \t]*(CLEAR|BLOCK)[ \t]*$"
)


def review_object_shape(body: str, head: str) -> tuple[bool, str]:
    """Is this body an authored verdict bound to ``head``? (#400)

    Returns ``(True, "ok")`` or ``(False, reason)`` where the reason starts with
    ``FAIL`` and names the one rule the body broke. Binding reuses the same
    token rule as every other verdict parse, so a form that binds elsewhere
    binds here too. Fenced blocks and `>`-quoted lines are stripped first.
    """
    stripped = strip_noise(body)
    lines = [line for line in stripped.splitlines() if line.strip()]
    if not lines:
        return False, "FAIL object has no body"
    first = lines[0].strip()
    match = VERDICT_RE.match(first)
    if not match:
        return False, SHAPE_FIRST_LINE
    bound = _sha_after(first[match.end():])
    if bound is None:
        return False, SHAPE_FIRST_LINE
    if not head.lower().startswith(bound.lower()):
        return False, "FAIL first line sha {} is not a prefix of head {}".format(
            bound.lower(), head[:7]
        )
    if not SHAPE_REVIEWER_LINE_RE.search(stripped):
        return False, "FAIL missing 'Reviewer:' line naming a seat"
    if not SHAPE_WRITTEN_BY_RE.search(stripped):
        return False, "FAIL missing 'Written-by: <identity>' line"
    return True, "ok"


def parse_verdict(body: str) -> str | None:
    match = VERDICT_RE.search(strip_noise(body))
    return match.group(1).upper() if match else None


def _verdict_context(stripped: str, match):
    line_end = stripped.find("\n", match.end())
    if line_end == -1:
        line_end = len(stripped)
    line_start = stripped.rfind("\n", 0, match.end()) + 1
    return stripped[line_start:line_end], stripped[match.end():line_end]


def _sha_after(after: str) -> str | None:
    sha = SHA_AFTER_VERDICT_RE.match(after)
    return sha.group(1) if sha else None


def _first_non_empty_line(stripped: str) -> str:
    for line in stripped.splitlines():
        if line.strip():
            return line
    return ""


def bound_verdict(body: str, head: str, *, require_sha: bool) -> str | None:
    """First verdict with an optional full-head SHA binding.

    Only the token adjacent to the verdict phrase binds. When one is present it
    must be exactly 40 hex characters equal to ``head``; a short token or a
    different full SHA yields no verdict. A later full head elsewhere on the
    same line never rescues a non-adjacent or short token. Only when the
    adjacent token is absent does the path-specific no-SHA rule apply.
    """
    stripped = strip_noise(body)
    match = VERDICT_RE.search(stripped)
    if not match:
        return None
    verdict = match.group(1).upper()
    line, after = _verdict_context(stripped, match)
    sha = _sha_after(after)
    if sha is not None:
        return verdict if len(sha) == 40 and sha.lower() == head.lower() else None
    # A full SHA elsewhere on the verdict line is not adjacent, so it must not
    # rescue the verdict through the path-specific no-SHA allowance.
    if re.search(r"[0-9a-fA-F]{40}", line):
        return None
    if require_sha:
        return None
    return verdict if line == _first_non_empty_line(stripped) else None


SECURITY_LINE_RE = re.compile(r"Security: ([0-9a-fA-F]{40}) \u2014 (CLEAR|BLOCK)")

# `#345`: the Security read walks comment pages and a page is 100 comments. The
# bound exists only so a looping or malformed API cannot read forever: 400 pages
# is 40,000 comments, far past any real pull request (the largest seen here is
# the 3,001-comment probe on `#337`, i.e. 31 pages). Reaching it means the walk
# did not finish, which fails closed — a partial read is never reported `CLEAR`.
MAX_COMMENT_PAGES = 400
COMMENTS_PER_PAGE = 100

# `#219`: a later line is void when it opens with the word `Security` once any
# leading non-letter prefix is ignored (prose included), or when it carries a
# decision-shaped claim anywhere. Single-line inline code spans are dropped
# first: a quotation is not a claim. The two clauses and the span drop are the
# definition; the rows in the tests only witness shapes.
#
# Every part is a single left-to-right pass. Wildcard regexes backtrack
# super-linearly on attacker-written text — the first revision spent 56 s on a
# 16 KB backtick run and 7 s on a 13 KB token flood — and the gate parses every
# comment body of every `risk:T3` pull request, so the shapes are found by
# position instead of by `.*?`.
SECURITY_OPENS_WITH_RE = re.compile(r"^[^A-Za-z]*security", re.IGNORECASE)
SECURITY_CLAIM_RE = re.compile(r"security", re.IGNORECASE)

_ASCII_HEX = frozenset("0123456789abcdefABCDEF")
_ASCII_ALNUM = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)


def _void_later_line(line: str) -> bool:
    """Whether one line below the first is a Security claim or Security prose.

    Spans are paired by tick run, and the claim shape is resolved through
    suffix indices, so a line of any length costs one pass and no wildcard span
    can backtrack. Pairing by run also keeps the AC5c rule: a line whose
    content is only a span is a quotation, and a lone unmatched run stays
    literal text.
    """
    # Tick runs, in order, maximal.
    runs: list[tuple[int, int]] = []
    i, n = 0, len(line)
    while i < n:
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1

    # Pair each run with the next run of the same length and drop the span: a
    # well-formed inline code span. A run with no equal-length successor stays
    # literal text, so a malformed tick sequence can now keep a claim visible
    # where the old wildcard closed on a shorter opener (an extra veto). Where
    # the old wildcard left a claim visible inside a well-formed span, pairing
    # by run quotes it, which is the AC5c rule applied consistently.
    pieces: list[str] = []
    pending: dict[int, int] = {}
    last = 0
    for start, length in runs:
        if start < last:
            continue
        opener = pending.pop(length, None)
        if opener is None or opener < last:
            pending[length] = start
            continue
        pieces.append(line[last:opener])
        last = start + length
    pieces.append(line[last:])
    scanned = "".join(pieces)

    if SECURITY_OPENS_WITH_RE.match(scanned):
        return True

    # A claim needs `security`, then `:` or `(` after optional whitespace, then
    # a 40-hex SHA, then `-`/`—`, then CLEAR/BLOCK, all in that order. The
    # first anchor that has its colon decides: a SHA placed after a later
    # anchor is also after this one, so if this anchor finds no such tail no
    # later anchor can either.
    t = scanned
    m = len(t)
    tail = None
    for match in SECURITY_CLAIM_RE.finditer(t):
        pos = match.end()
        while pos < m and t[pos].isspace():
            pos += 1
        if pos < m and t[pos] in ":(":
            tail = t[pos + 1:]
            break
    if tail is None:
        return False

    t = tail
    m = len(t)

    # next_dash[pos] / next_word[pos]: first dash or decision word at or after
    # pos. dash_then_word[pos]: a dash at or after pos is followed by
    # CLEAR/BLOCK. Built backwards, so every lookup is O(1).
    next_dash = [m] * (m + 1)
    next_word = [m] * (m + 1)
    for pos in range(m - 1, -1, -1):
        next_dash[pos] = pos if t[pos] in "-\u2014" else next_dash[pos + 1]
        word = t[pos:pos + 5].lower()
        next_word[pos] = pos if word in ("clear", "block") else next_word[pos + 1]

    dash_then_word = [False] * (m + 1)
    for pos in range(m - 1, -1, -1):
        dash = next_dash[pos]
        dash_then_word[pos] = (
            dash < m and next_word[dash + 1] < m
        ) or dash_then_word[pos + 1]

    # hex_run[pos]: length of the hex-character run that starts at pos. A claim
    # SHA is a run of exactly 40 hex characters that is not glued to an ASCII
    # letter or digit on either side.
    hex_run = [0] * (m + 1)
    for pos in range(m - 1, -1, -1):
        if t[pos] in _ASCII_HEX:
            hex_run[pos] = hex_run[pos + 1] + 1

    sha_then_ok = [False] * (m + 1)
    for pos in range(m - 1, -1, -1):
        if sha_then_ok[pos + 1]:
            sha_then_ok[pos] = True
            continue
        if hex_run[pos] != 40:
            continue
        if pos and t[pos - 1] in _ASCII_ALNUM:
            continue
        end = pos + 40
        if end < m and t[end] in _ASCII_ALNUM:
            continue
        if dash_then_word[end]:
            sha_then_ok[pos] = True

    return sha_then_ok[0]


def parse_security_line(body: str, head: str) -> dict[str, Any]:
    """Parse one comment body as Security evidence for a `risk:T3` tip.

    Only the first non-empty line of the raw body counts, with no leading
    whitespace (four spaces render the line as a code block on GitHub), and it
    must be exactly ``Security: <40-hex sha> — CLEAR|BLOCK`` with the pull
    request head SHA. Quoted, fenced, relayed and indented lines are void, and
    a body that carries any further Security-shaped line is rejected even when
    the first line is compliant: void forms never combine into an accept.

    A later line is void when, after single-line inline code spans are dropped
    (a quotation is not a claim), it opens with the word ``Security`` once any
    leading non-letter prefix is ignored, or when it carries a decision-shaped
    ``Security:`` claim anywhere in the line. The first is the fail-closed
    prose rule; the second is prefix-agnostic by construction, so a relayed,
    bulleted, emphasised, fenced-quoted, tabled, tilde-wrapped, underscored,
    headed or numbered claim voids the body the same way.
    """
    raw = [line for line in (body or "").splitlines() if line.strip()]
    empty_reason = (
        "first line is not the required form "
        "`Security: <40-hex sha> — CLEAR|BLOCK`: (nothing left after quotes "
        "and fences are stripped)"
    )
    if not raw:
        return {"accepted": False, "decision": None, "reason": empty_reason}
    first = raw[0]
    match = SECURITY_LINE_RE.fullmatch(first.rstrip())
    if not match or first != first.lstrip():
        return {
            "accepted": False,
            "decision": None,
            "reason": (
                "first line is not the required form "
                f"`Security: <40-hex sha> — CLEAR|BLOCK`: {first.strip()[:60]}"
            ),
        }
    void = []
    for line in raw[1:]:
        # A quotation is not a claim and wrapping a claim in backticks gains an
        # attacker nothing, so single-line spans are dropped first. There is no
        # fence tracking — the drop is line by line — so a raw `Security:` line
        # inside a fence is still void. `_void_later_line` does the drop and
        # both clauses in one pass; see its docstring.
        if _void_later_line(line):
            void.append(line.strip())
    if void:
        return {
            "accepted": False,
            "decision": None,
            "reason": (
                "void Security form present beside the first line: "
                f"{void[0][:60]} — relayed, proxied and Security-clear forms "
                "never count"
            ),
        }
    sha = match.group(1).lower()
    if sha != head.lower():
        return {
            "accepted": False,
            "decision": None,
            "reason": f"SHA {sha} is not the tip {head}",
        }
    return {"accepted": True, "decision": match.group(2), "reason": "compliant"}


def _security_truncated(page: int) -> str:
    return f"security evidence truncated at page {page}; a newer line may exist"


def pull_security_line(
    number: int, head: str, security_posters: list[str] | None
) -> tuple[str | None, str]:
    """Newest accepted Security decision at the tip, or ``None`` and the gap.

    Only pull request comments carry Security evidence, and only a comment
    whose ``user.login`` is in ``security_posters`` is evidence: a stranger's
    line neither clears nor blocks, and its login is named in the detail so the
    attempt is visible. An unusable allowlist fails closed and names the key.

    Every comment page is read, so a line after the hundredth comment is judged
    like any other. The walk stops on a short or empty page. If it reaches
    ``MAX_COMMENT_PAGES`` with a full page still in hand, or a page cannot be
    read, the answer is the gap and never `CLEAR`: a partial read cannot clear a
    tip, because the decisive line may be on a page that was never fetched.

    A line bound to another SHA is void for this tip, and nothing is inherited
    from an earlier head: a new commit re-arms the requirement.
    """
    allowed = normalise_security_posters(security_posters)
    if allowed is None:
        return None, (
            f"review-policy.json carries no usable {SECURITY_POSTER_KEY} "
            "allowlist — a risk:T3 tip cannot read Security evidence until "
            ".github/agent/review-policy.json lists who may post it"
        )
    accepted: list[tuple[str, str]] = []
    ignored: list[str] = []
    page = 1
    while True:
        if page > MAX_COMMENT_PAGES:
            return None, _security_truncated(MAX_COMMENT_PAGES)
        try:
            batch = api(
                f"/issues/{number}/comments?per_page={COMMENTS_PER_PAGE}&page={page}"
            )
        except Exception as error:  # noqa: BLE001 - a read failure fails closed
            return None, (
                f"security evidence unreadable at page {page} ({error}); "
                "a newer line may exist"
            )
        if not isinstance(batch, list):
            return None, (
                f"security evidence unreadable at page {page} (not a comment "
                "list); a newer line may exist"
            )
        if not batch:
            break
        for comment in batch:
            result = parse_security_line(str(comment.get("body") or ""), head)
            if not result["accepted"]:
                continue
            login = str((comment.get("user") or {}).get("login") or "")
            if login not in allowed:
                ignored.append(login or "(unknown login)")
                continue
            accepted.append(
                (str(comment.get("created_at") or ""), str(result["decision"]))
            )
        if len(batch) < COMMENTS_PER_PAGE:
            break
        page += 1
    note = ""
    if ignored:
        note = (
            f" (ignored Security: line from {ignored[-1]}: not in "
            f"{SECURITY_POSTER_KEY})"
        )
    if not accepted:
        if ignored:
            return None, (
                f"Security: line at {head} is from {ignored[-1]}, which is not in "
                f"{SECURITY_POSTER_KEY} (.github/agent/review-policy.json) — "
                "only an allowlisted login can clear or block a risk:T3 tip"
            )
        return None, (
            f"no Security: line at {head} — a risk:T3 pull request needs "
            "`Security: <40-hex sha> — CLEAR|BLOCK` at its tip"
        )
    accepted.sort(key=lambda item: item[0])
    decision = accepted[-1][1]
    return decision, f"Security {decision} at {head}{note}"


def is_docs_only(paths: list[str]) -> bool:
    return bool(paths) and all(
        path in DOC_FILES or path.startswith(DOC_PREFIXES) for path in paths
    )


def pull_files(number: int, expected: int) -> list[str]:
    files: list[dict[str, Any]] = []
    page = 1
    while len(files) < expected and page <= 30:
        batch = api(f"/pulls/{number}/files?per_page=100&page={page}")
        if not batch:
            break
        files.extend(batch)
        page += 1
    return [str(file.get("filename", "")) for file in files]


def event() -> dict[str, Any]:
    path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def pull_numbers(payload: dict[str, Any]) -> list[int]:
    name = os.environ.get("GITHUB_EVENT_NAME", "")
    if name in ("pull_request", "pull_request_review", "pull_request_target"):
        number = payload.get("pull_request", {}).get("number")
        return [int(number)] if number else []
    if name == "issue_comment":
        issue = payload.get("issue", {})
        if issue.get("pull_request") and issue.get("number"):
            return [int(issue["number"])]
        return []
    explicit = os.environ.get("PR") or payload.get("inputs", {}).get("pr")
    if explicit:
        return [int(explicit)]
    open_pulls = api("/pulls?state=open&per_page=100")
    return [int(pull["number"]) for pull in open_pulls]


def seat_claim_at_head(body: str, head: str) -> bool:
    """Does this body claim the seat for ``head``? (`#560`)

    A `Seat-claim:` line binds only through a SHA token written inside that line
    which is a prefix of the tip: a claim naming another head, or naming no head
    at all, does not carry over to this one. Fenced and `>`-quoted lines are
    stripped first, so a quotation of a claim never counts as one. The line must
    start at column 0, the same markdown rule `Security:` follows: an indented
    line renders as a code block, i.e. a quotation of a claim rather than one.
    """
    lowered = head.lower()
    for line in strip_noise(body or "").splitlines():
        match = SEAT_CLAIM_RE.match(line)
        if not match:
            continue
        for token in SEAT_CLAIM_SHA_RE.findall(match.group(1)):
            if lowered.startswith(token.lower()):
                return True
    return False


def read_pages(path: str, what: str) -> tuple[list[dict[str, Any]], str]:
    """Every page of a paged list, or the gap that stopped the walk. (`#560`)

    The claim and the verdict may be written on any page, so a one-page read
    would refuse a lane whose claim exists (Review Lead's read of the first
    tip). `#560` finding 3: review objects are read the same way — a newer
    `REQUEST_CHANGES` beyond page one used to lose to an older `APPROVED`, which
    is fail-open in the one direction that matters. The walk stops on a short
    page; a truncated or unreadable walk returns the gap and the caller fails
    closed, because a list only partly read cannot say which seat claimed the
    head or what the last verdict was.
    """
    items: list[dict[str, Any]] = []
    page = 1
    while True:
        if page > MAX_COMMENT_PAGES:
            return items, (
                f"{what} truncated at page {MAX_COMMENT_PAGES}; a claim or verdict "
                "may exist on a page that was not read"
            )
        try:
            batch = api(f"{path}?per_page={COMMENTS_PER_PAGE}&page={page}")
        except Exception as error:  # noqa: BLE001 - a read failure fails closed
            return items, f"{what} unreadable at page {page} ({error})"
        if not isinstance(batch, list):
            return items, f"{what} unreadable at page {page} (not a list)"
        items.extend(batch)
        if len(batch) < COMMENTS_PER_PAGE:
            return items, ""
        page += 1


def seat_claims(
    comments: list[dict[str, Any]], reviewer: str, head: str
) -> list[dict[str, str]]:
    """Every `Seat-claim:` at ``head`` from the reviewer login, with its stamps.

    `#560` finding 2: the stamp is part of the evidence, not decoration. A claim
    written after the object would seat whatever object happens to sit at the
    head, so the caller keeps only claims that precede the object it reads.
    `#560` finding 2b: `updated_at` is kept too. A comment body is editable, so
    a claim whose text changed after the verdict it seats is not the text that
    preceded the verdict, and the caller must refuse it rather than read it.
    """
    found: list[dict[str, str]] = []
    for comment in comments or []:
        login = str((comment.get("user") or {}).get("login") or "")
        if login != reviewer:
            continue
        body = str(comment.get("body") or "")
        if seat_claim_at_head(body, head):
            created = str(comment.get("created_at") or "")
            found.append(
                {
                    "created_at": created,
                    "updated_at": str(comment.get("updated_at") or created),
                    "body": body,
                }
            )
    return found


def parse_stamp(value: Any) -> datetime.datetime | None:
    """Parse a GitHub ISO-8601 timestamp; ``None`` when missing or malformed. (`#574`)

    A claim is evidence only by its order against the verdict object, so a
    stamp the gate cannot verify cannot seat anything. Comparing the raw
    strings let a missing or malformed value seat an object whenever it sorted
    first (`""`, `"0000-not-a-date"`). The API sends `…Z`; an explicit offset is
    the same time and accepted, a naive or malformed value is refused.
    """
    text = str(value or "").strip()
    if not text:
        return None
    if text[-1] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(datetime.timezone.utc)


def claim_evidence(
    body: str,
    head: str,
    claims: list[dict[str, str]],
    stamp: str,
    reviewer: str,
) -> tuple[bool, str]:
    """Did a separate claim comment for ``head`` precede this object?

    `#560` finding A: the claim has to be its own comment. A verdict body is
    editable after `submitted_at` and carries no edit time in the payload, so an
    embedded `Seat-claim:` line cannot be ordered against the verdict it seats —
    accepting one lets a claim-less PASS be seated by editing it afterwards.

    `#560` finding 2b: a claim comment is editable too. `updated_at` at or after
    the verdict means the text read now may not be the text written before it,
    so the claim is void and the failure names the edit and asks for a new claim.

    `#560` finding 4: the order is strict. A claim written in the same second as
    the object cannot be shown to precede it, so it does not seat it.

    `#574`: the order is decided on parsed UTC datetimes, not on raw strings.
    A missing or unparseable stamp is a named refusal: the old string compare
    let `""` and any malformed value sorting before the object seat the PASS.
    """
    embedded = seat_claim_at_head(body, head)
    object_stamp = parse_stamp(stamp)
    if object_stamp is None:
        return False, (
            f"FAIL this verdict object at {head[:7]} has a missing or unparseable "
            f"timestamp ({stamp or 'missing'}) — an object whose time cannot be "
            "read cannot be ordered against a claim"
        )
    edited: list[dict[str, str]] = []
    later: list[str] = []
    unreadable: list[str] = []
    for claim in claims:
        created_raw = claim.get("created_at") or ""
        created = parse_stamp(created_raw)
        if created is None:
            unreadable.append(created_raw or "missing")
            continue
        if created >= object_stamp:
            later.append(created_raw)
            continue
        updated_raw = claim.get("updated_at") or created_raw
        updated = parse_stamp(updated_raw)
        if updated is None:
            unreadable.append(updated_raw or "missing")
            continue
        if updated >= object_stamp:
            edited.append(claim)
            continue
        return True, "ok"
    if unreadable:
        return False, (
            f"FAIL the 'Seat-claim: … at {head[:7]}' comment from {reviewer} has a "
            f"missing or unparseable stamp ({unreadable[0]}) — an unverifiable "
            "stamp cannot seat this object; post a new claim comment"
        )
    if edited:
        return False, (
            f"FAIL the 'Seat-claim: … at {head[:7]}' comment from {reviewer} was "
            f"edited at {edited[0]['updated_at']}, at or after this object "
            f"({stamp or 'unstamped'}) — an edited claim is not the text that "
            "preceded the verdict; a new claim comment is needed"
        )
    if later:
        return False, (
            f"FAIL no 'Seat-claim: … at {head[:7]}' precedes this object (object "
            f"{stamp or 'unstamped'}, earliest claim {min(later) or 'unstamped'}) — a "
            "claim written later cannot seat it retroactively, and one written in "
            "the same second cannot be shown to come first"
        )
    if embedded:
        return False, (
            f"FAIL this object embeds its own 'Seat-claim: … at {head[:7]}' line — a "
            "verdict body stays editable after it is submitted, so a claim inside it "
            "cannot be ordered against it; the claim must be a separate comment "
            "stamped before the verdict"
        )
    return False, (
        f"FAIL no 'Seat-claim: … at {head[:7]}' comment from {reviewer} — a verdict "
        "object alone cannot say which seat wrote it"
    )


def comment_edit_refusal(
    comment: dict[str, Any], what: str, head: str
) -> str:
    """Refuse a PASS comment whose body changed after it was posted. (`#560`)

    A pull request comment and a commit comment both carry `updated_at`, and
    both stay editable. The verdict stamp is `created_at`, so a body edited
    afterwards can add the `Security:` citation (or anything else) without
    moving the stamp the gate reads — the same defect as an embedded claim, on
    the one source whose edit time the API exposes. Only the PASS side is
    guarded: an edited block still blocks, because a block that disappears from
    the read is outranked by any PASS at the head (`#400`).
    """
    created = str(comment.get("created_at") or "")
    updated = str(comment.get("updated_at") or created)
    if not updated or updated == created:
        return ""
    return (
        f"FAIL this {what} was edited at {updated} after it was posted ({created or 'unstamped'}) "
        f"at {head[:7]} — a comment body stays editable and only its creation stamp is read, "
        "so an edited PASS is not evidence; post the verdict in a new comment"
    )


def object_security(body: str, head: str) -> tuple[str | None, str]:
    """The object's own `Security: <40-hex sha> — CLEAR|BLOCK` line at ``head``.

    Every such line in the body is read at the top level only: an indented line
    renders as a code block on GitHub and is void, exactly like a fenced one.
    A line bound to another SHA is not this tip's evidence, and two lines that
    disagree refuse rather than let the later one win.
    """
    decisions: list[str] = []
    for line in strip_noise(body or "").splitlines():
        match = OBJECT_SECURITY_RE.match(line)
        if not match:
            continue
        if match.group(1).lower() != head.lower():
            continue
        decisions.append(match.group(2).upper())
    if not decisions:
        return None, (
            f"FAIL no 'Security: {head} — CLEAR|BLOCK' line inside the object — a "
            "risk-labelled tip must cite Security's decision at its own head"
        )
    if len(set(decisions)) > 1:
        return None, (
            "FAIL the object cites both Security CLEAR and Security BLOCK at the "
            "tip — a contradicted citation is not a clearance"
        )
    if decisions[0] == "BLOCK":
        return "BLOCK", (
            f"FAIL Security BLOCK at {head} — the Security seat refused this tip"
        )
    return "CLEAR", "ok"


def pass_evidence(
    body: str,
    head: str,
    claims: list[tuple[str, str]],
    stamp: str,
    *,
    reviewer: str,
    labelled: bool,
) -> tuple[bool, str]:
    """Can this body be read as a PASS? (`#560`)

    The claim is read first because it is the cheaper refusal and the one the
    incident lacked; the Security citation is read second, and only on a
    `risk:T2`/`risk:T3` pull request, so an unlabelled body is judged exactly as
    it was before. `stamp` is the body's own time: the claim has to precede it.
    """
    ok, reason = claim_evidence(body, head, claims, stamp, reviewer)
    if not ok:
        return False, reason
    if labelled:
        decision, detail = object_security(body, head)
        if decision != "CLEAR":
            return False, detail
    return True, "ok"


def newest_verdict(
    pull: dict[str, Any], reviewer: str, *, risk: str = ""
) -> tuple[bool | None, str]:
    number = int(pull["number"])
    head = str(pull["head"]["sha"])
    author = str(pull.get("user", {}).get("login", ""))
    if author == reviewer:
        return (
            False,
            f"{reviewer} is the pull request author; identities must be separate",
        )

    verdicts: list[tuple[str, str, str]] = []
    shape_failures: list[str] = []

    # `#560`: the seat claim and the object are both read from this head, so the
    # comment walk happens before the review walk rather than beside it. The
    # claim is read from every page: a claim after the hundredth comment is
    # evidence like any other, and a partial read fails closed instead of
    # refusing a lane whose claim exists.
    comments, gap = read_pages(
        f"/issues/{number}/comments", "pull request comments"
    )
    if gap:
        return False, f"FAIL {gap} — the seat claim cannot be read from a partial thread"
    claims = seat_claims(comments, reviewer, head)
    labelled = risk in ("risk:T2", "risk:T3")

    # `#560` finding 3: review objects are paged too. Reading page one only let
    # a newer `REQUEST_CHANGES` past page one lose to an older `APPROVED` on it.
    reviews, gap = read_pages(f"/pulls/{number}/reviews", "review objects")
    if gap:
        return False, f"FAIL {gap} — the verdict list cannot be read from a partial walk"
    for review in reviews:
        if str(review.get("user", {}).get("login", "")) != reviewer:
            continue
        if str(review.get("commit_id", "")) != head:
            continue
        state = str(review.get("state", "")).upper()
        stamp = str(review.get("submitted_at") or "")
        body = str(review.get("body") or "")
        if state == "DISMISSED":
            # #400: a dismissal blocks on state alone. There is no verdict body
            # to read, so the shape rules have nothing to accept or reject.
            verdicts.append((stamp, "REQUEST_CHANGES", "dismissed review"))
        elif state == "APPROVED":
            shaped, reason = review_object_shape(body, head)
            if not shaped:
                shape_failures.append(reason)
                continue
            allowed, refusal = pass_evidence(
                body, head, claims, stamp, reviewer=reviewer, labelled=labelled
            )
            if not allowed:
                shape_failures.append(refusal)
                continue
            verdicts.append((stamp, "PASS", "approving review"))
        elif state == "CHANGES_REQUESTED":
            # #400: state blocks before shape. Shape may only refuse to read an
            # unattributed object as a PASS; it must never turn a block into a
            # non-event that a shaped PASS can outrank. A body that fails a rule
            # still blocks, and the summary carries the failing rule.
            shaped, reason = review_object_shape(body, head)
            if not shaped:
                verdicts.append(
                    (
                        stamp,
                        "REQUEST_CHANGES",
                        f"changes-requested review, unshaped: {reason}",
                    )
                )
                continue
            verdicts.append((stamp, "REQUEST_CHANGES", "changes-requested review"))
        elif state == "COMMENTED":
            verdict = bound_verdict(body, head, require_sha=False)
            if verdict is None:
                continue
            if verdict == "REQUEST_CHANGES":
                # #400: the comment's bound verdict decides before its body
                # shape, exactly like CHANGES_REQUESTED above. Shape may only
                # refuse to read an unattributed PASS as authored; it must
                # never drop a block, because a block that disappears is
                # outranked by any shaped PASS at the same head.
                shaped, reason = review_object_shape(body, head)
                detail = "review comment"
                if not shaped:
                    detail = f"review comment, unshaped: {reason}"
                verdicts.append((stamp, "REQUEST_CHANGES", detail))
                continue
            shaped, reason = review_object_shape(body, head)
            if not shaped:
                shape_failures.append(reason)
                continue
            allowed, refusal = pass_evidence(
                body, head, claims, stamp, reviewer=reviewer, labelled=labelled
            )
            if not allowed:
                shape_failures.append(refusal)
                continue
            verdicts.append((stamp, verdict, "review comment"))

    # `#560` finding 1: a verdict posted as a comment is a PASS source too, so
    # it carries the same evidence as an object. Only the PASS side is checked:
    # a block must never disappear from the read (#400).
    for comment in comments:
        if str(comment.get("user", {}).get("login", "")) != reviewer:
            continue
        body = str(comment.get("body") or "")
        verdict = bound_verdict(body, head, require_sha=True)
        if verdict is None:
            continue
        stamp = str(comment.get("created_at") or "")
        if verdict == "PASS":
            edited = comment_edit_refusal(comment, "pull request comment", head)
            if edited:
                shape_failures.append(edited)
                continue
            allowed, refusal = pass_evidence(
                body, head, claims, stamp, reviewer=reviewer, labelled=labelled
            )
            if not allowed:
                shape_failures.append(refusal)
                continue
        verdicts.append((stamp, verdict, "pull request comment"))

    commit_comments, gap = read_pages(
        f"/commits/{head}/comments", "commit comments"
    )
    if gap:
        return False, (
            f"FAIL {gap} — a commit-comment verdict cannot be read from a partial list"
        )
    for comment in commit_comments:
        if str(comment.get("user", {}).get("login", "")) != reviewer:
            continue
        body = str(comment.get("body") or "")
        verdict = bound_verdict(body, head, require_sha=False)
        if verdict is None:
            continue
        stamp = str(comment.get("created_at") or "")
        if verdict == "PASS":
            edited = comment_edit_refusal(comment, "commit comment", head)
            if edited:
                shape_failures.append(edited)
                continue
            allowed, refusal = pass_evidence(
                body, head, claims, stamp, reviewer=reviewer, labelled=labelled
            )
            if not allowed:
                shape_failures.append(refusal)
                continue
        verdicts.append((stamp, verdict, "commit comment"))

    if not verdicts:
        if shape_failures:
            return (
                False,
                f"{reviewer} reviewed {head[:7]} but no object is an authored "
                f"verdict: {shape_failures[0]}",
            )
        return None, f"no verdict from {reviewer} at {head[:7]}"

    # `#560` finding 4: a block and a PASS stamped in the same second cannot be
    # ordered, and append order is not evidence. Refuse instead of letting the
    # source list decide which one governs.
    verdicts.sort(key=lambda item: item[0])
    newest = verdicts[-1][0]
    deciding = [item for item in verdicts if item[0] == newest]
    if len({item[1] for item in deciding}) > 1:
        rows = "; ".join(f"{state} ({source}, {stamp})" for stamp, state, source in deciding)
        return False, (
            f"FAIL {reviewer} posted both PASS and REQUEST_CHANGES in the same second "
            f"at {head[:7]} ({rows}) — the two objects cannot be ordered, so neither "
            "governs; one verdict per head, in different seconds"
        )
    stamp, verdict, source = verdicts[-1]
    if verdict == "PASS":
        return True, f"{reviewer} PASS at {head[:7]} ({source}, {stamp})"
    return False, f"{reviewer} REQUEST_CHANGES at {head[:7]} ({source}, {stamp})"


def evaluate(
    pull: dict[str, Any],
    reviewer: str,
    auto_pass_t0_docs: bool,
    security_posters: list[str] | None = None,
) -> tuple[bool, str]:
    """One pull request's decision. `security_posters` is the base-branch allowlist.

    It is not used on a non-`risk:T3` pull request, so that path is unchanged.
    On a T3 tip an unusable allowlist is a failure naming the policy key, and a
    Security line from outside it is excluded rather than read as refusal.
    """
    head = str(pull["head"]["sha"])
    labels = {
        str(label.get("name", "")) for label in (pull.get("labels") or [])
    }
    # `#560`: the object-side Security citation is required on a risk-labelled
    # tip. The label decides which pull requests that is; the citation is read
    # inside the object, so it cannot be inherited from a sibling comment.
    risk = "risk:T3" if "risk:T3" in labels else "risk:T2" if "risk:T2" in labels else ""
    if "state:hold" in labels:
        # A hold outranks any verdict, and it must be visible: the required
        # `review-gate` context goes red rather than the lane silently skipping
        # the pull request. #414 merged with this label still applied because
        # nothing in the merge path refused it.
        return False, (
            f"held: state:hold is applied at {head[:7]} — a hold refuses the "
            "merge regardless of any PASS; lift the label to re-run the gate"
        )
    security_note = ""
    if "risk:T3" in labels:
        # Fail-closed and tip-only: a T3 tip needs an accepted Security line
        # before any verdict is read, and a BLOCK is never reported as missing.
        decision, security_detail = pull_security_line(
            int(pull["number"]), head, security_posters
        )
        if decision is None:
            return False, security_detail
        if decision == "BLOCK":
            return False, (
                f"Security BLOCK at {head} — the Security seat refused this tip"
            )
        security_note = security_detail
    verdict, detail = newest_verdict(pull, reviewer, risk=risk)
    if verdict is not None:
        if verdict and security_note:
            return True, f"{detail} [{security_note}]"
        return verdict, detail
    if auto_pass_t0_docs:
        files = pull_files(int(pull["number"]), int(pull.get("changed_files") or 0))
        if is_docs_only(files):
            return True, f"T0 docs-only at {head[:7]}: reviewer waived by policy"
    return False, detail


def latest_check(head: str) -> dict[str, Any] | None:
    data = api(
        f"/commits/{head}/check-runs?check_name={CHECK_NAME}&filter=latest&per_page=100"
    )
    runs = data.get("check_runs", [])
    return runs[0] if runs else None


def default_branch_sha() -> str:
    """Head sha of the repository default branch, or "" when unknown."""
    branch = str(event().get("repository", {}).get("default_branch") or "")
    if not branch:
        return ""
    try:
        return str(api(f"/commits/{branch}").get("sha") or "")
    except RuntimeError:
        return ""


def _post_check(
    head: str, ok: bool, detail: str, attribution: str = "", force: bool = False
) -> bool:
    """POST one completed `review-gate` run; False when it was refused or skipped.

    `force` skips the "already this conclusion and summary" shortcut. The error
    path needs it: a second run on a sha that already carries `success` may only
    narrow the result to `failure`, never inherit the earlier green.
    """
    if not head:
        return False
    # The `review-gate` check must describe a pull request head, not `main`: a
    # comment-triggered run resolves to the default branch, and a merged
    # fast-forward pull request can share its sha. Refuse to repaint the name
    # there; the comment job carries `review-gate-comment`.
    if head == default_branch_sha():
        print(f"review-gate: {head[:7]} is the default branch; not publishing {CHECK_NAME}")
        return False
    conclusion = "success" if ok else "failure"
    summary = detail
    if attribution:
        summary = f"{detail}\n\ntip author {attribution}"
    if not force:
        current = latest_check(head)
        current_summary = str((current or {}).get("output", {}).get("summary") or "")
        if (
            current
            and current.get("status") == "completed"
            and current.get("conclusion") == conclusion
            and current_summary == summary
        ):
            print(f"review-gate: {head[:7]} already {conclusion}")
            return False
    api(
        "/check-runs",
        method="POST",
        data={
            "name": CHECK_NAME,
            "head_sha": head,
            "status": "completed",
            "conclusion": conclusion,
            "output": {
                "title": f"review-gate: {'PASS' if ok else 'BLOCKED'}",
                "summary": summary,
            },
        },
    )
    print(f"review-gate: {head[:7]} {conclusion} — {summary}")
    return True


def publish_check(
    pull: dict[str, Any],
    ok: bool,
    detail: str,
    attribution: str = "",
    force: bool = False,
) -> bool:
    return _post_check(str(pull["head"]["sha"]), ok, detail, attribution, force)


def evaluation_failure(head: str, error: BaseException) -> str:
    """The summary an exception owes the sha it could not evaluate.

    It names the full tip sha, so a reader can tell which run is being replaced,
    and it says the gate could not evaluate rather than reusing the text of a
    substantive ruling: an exception is not a missing `Security:` line and must
    not read like one.
    """
    return (
        f"gate could not evaluate {head} — {type(error).__name__}: {error}"
    )


def publish_evaluation_error(number: int, head: str, error: BaseException) -> bool:
    """Publish `failure` for a sha the gate could not evaluate; never inherit green.

    When neither the API nor the event payload yields a head sha there is
    nothing to publish against, so the run says so in writing and stays red.
    """
    if not head:
        print(
            f"review-gate: #{number} ERROR — no head sha from the API or the "
            "event payload; no check run published"
        )
        return False
    return _post_check(head, False, evaluation_failure(head, error), force=True)


def report_attribution(number: int, pull: dict[str, Any], policy: dict[str, Any]) -> str:
    """The tip-author line for the check summary; never blocks the gate."""
    try:
        line = attribution_line(pull_attribution(pull, policy))
    except (RuntimeError, AttributeError) as error:
        line = f"{UNAVAILABLE}: {error}"
    print(f"review-gate: #{number} tip author {line}")
    return line


def cli(argv: list[str]) -> int | None:
    """`--attribute <author>` prints one decision; None means run the gate."""
    if argv and argv[0] == "--attribute":
        raw = argv[1] if len(argv) > 1 else ""
        result = attribute_author(raw)
        print(attribution_line(result))
        return 0 if result["state"] == "admitted" else 1
    return None


def payload_head(payload: dict[str, Any], number: int) -> str:
    """The evaluated head sha as the event payload carries it, or "".

    `pulls/{number}` may be what raised, and then there is no `pull` to read a
    sha from. `pull_request.head.sha` needs no extra call; when the payload
    describes a different pull request its sha is not this one's.
    """
    pull = payload.get("pull_request")
    if not isinstance(pull, dict):
        return ""
    held = pull.get("number")
    if held is not None and int(held) != number:
        return ""
    head = pull.get("head")
    return str(head.get("sha") or "") if isinstance(head, dict) else ""


def main() -> None:
    policy = load_policy()
    reviewer = reviewer_login(policy)
    security_posters = policy_security_posters(policy)
    auto_pass_t0_docs = policy.get("t0DocsAutoPass") is True
    payload = event()
    numbers = pull_numbers(payload)
    if not numbers:
        print("review-gate: no open pull requests")
        return
    failures = 0
    for number in numbers:
        head = ""
        try:
            pull = api(f"/pulls/{number}")
            head = str(pull.get("head", {}).get("sha") or "") or payload_head(payload, number)
            if pull.get("draft") is True:
                print(f"review-gate: #{number} is a draft; skipped")
                continue
            ok, detail = evaluate(
                pull, reviewer, auto_pass_t0_docs, security_posters
            )
            attribution = report_attribution(number, pull, policy)
            publish_check(pull, ok, detail, attribution=attribution)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as error:
            # Fail closed: an exception is a result, and it owes the sha a
            # published `failure`. Only KeyboardInterrupt and SystemExit are
            # allowed to escape unrecorded.
            failures += 1
            print(f"review-gate: #{number} ERROR — {type(error).__name__}: {error}")
            try:
                publish_evaluation_error(
                    number, head or payload_head(payload, number), error
                )
            except Exception as publish_error:
                print(
                    f"review-gate: #{number} ERROR — the failure check could not be "
                    f"published: {type(publish_error).__name__}: {publish_error}"
                )
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    decision = cli(sys.argv[1:])
    if decision is None:
        main()
    else:
        sys.exit(decision)

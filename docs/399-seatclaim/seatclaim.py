#!/usr/bin/env python3
"""Seat-claim allocation for the daythread lanes (#399).

The team tools live outside this repository, so the rule ships as a tested
artifact: a pure parser and resolver plus fixtures for the acceptance shapes.
Only the Lead allocates; a reviewer line is a claim. The earliest Lead
``Seat-claim:`` at a full SHA governs unless a later Lead line supersedes it by
comment id. An object counts only when its ``Reviewer:`` line names the
governing seat.

The declared ``by=`` must be the login that actually wrote the comment: a
comment authored by a bot cannot govern a head by putting the Lead's login in
its own text. ``check()`` also reads every non-Lead claim at the head through
``reviewer_status()`` and prints one ``valid``/``void``/``provisional`` line per
claim, so AC3/AC4 are reachable from the tool rather than only from a helper.

Run ``python3 seatclaim.py selftest``: it prints ``N/N fixture tests passed``.

``seatclaim.py check`` is the one implementation the tools call:
``--comments FILE --head SHA [--objects FILE] [--now ISO] [--landed-at ISO]
[--required N] [--fail-on-surplus]``. It prints the verdict line
(``PASS``/``WARN``/``FAIL``), one line per non-Lead claim, ``surplus_seat=<n>
ids=<object ids>`` and ``dispatched_not_landed=<n>``, and exits non-zero on
``FAIL``. A malformed seat line prints one clean ``FAIL comment <id>: <reason>``
line instead of a traceback. ``--landed-at`` opens the 72-hour WARN window from
that instant; without it the gate reads strict ``FAIL``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

LEAD = "HugoXK"
REVIEWERS = ("Daythread Reviewer 1", "Daythread Reviewer 2")
PROVISIONAL_WINDOW = timedelta(minutes=15)
WARN_WINDOW = timedelta(hours=72)
UTCNOW = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SHA = re.compile(r"^[0-9a-f]{40}$")
CLAIM = re.compile(
    r"^Seat-claim: (?P<sha>[0-9a-f]{40}) "
    r"seat=(?P<seat>\d+)/(?P<seats>\d+) "
    r"reviewer=(?P<reviewer>Daythread Reviewer [12]) "
    r"by=(?P<by>[A-Za-z0-9][A-Za-z0-9-]{0,38}) "
    r"at=(?P<at>\S+)$"
)
SUPERSEDES = re.compile(r"^Supersedes:\s*(?P<id>\d+)\s*$")
REVIEWER_LINE = re.compile(r"^Reviewer:\s*(?P<who>\S.*?)\s*$")
LOGIN_SUFFIX = re.compile(r"\s*\([^()]*\)\s*$")


class SeatClaimError(ValueError):
    """A comment is not a well-formed allocation or claim."""


def _is_decimal_id(value: Any) -> bool:
    """One predicate for comment ids: admitted by the guard, sortable by int().

    ``str.isdigit()`` admits characters such as ``²`` (and non-ASCII digits
    such as ``١٢٣``) that ``int()`` cannot compare or sort the same way, so the
    guard and the sort both use ASCII decimal digits only.
    """
    return isinstance(value, str) and value.isascii() and value.isdecimal()


@dataclass(frozen=True)
class SeatClaim:
    sha: str
    seat: int
    seats: int
    reviewer: str
    by: str
    at: datetime
    comment_id: str
    supersedes: Optional[str] = None


@dataclass(frozen=True)
class FormalObject:
    object_id: str
    reviewer: Optional[str]
    at: datetime
    dismissed: bool = False


@dataclass
class Allocation:
    lead: str
    sha: str = ""
    claims: List[SeatClaim] = field(default_factory=list)
    governing: Optional[SeatClaim] = None
    superseded: List[str] = field(default_factory=list)
    conflicts: List[Dict[str, str]] = field(default_factory=list)


def parse_instant(text: str) -> datetime:
    if not isinstance(text, str):
        raise SeatClaimError(
            "at must be an ISO-8601 string, got {}".format(type(text).__name__)
        )
    if not UTCNOW.match(text):
        raise SeatClaimError("at must be an ISO UTC instant ending in Z")
    try:
        value = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise SeatClaimError("at is not a real UTC instant: {}".format(text)) from exc
    return value.replace(tzinfo=timezone.utc)


def parse_claim(comment_id: str, author: str, body: str) -> SeatClaim:
    """Parse one comment as an allocation/claim, or name why it is not one.

    A ``Seat-claim:`` inside the body but not on the first line is a quotation,
    never an allocation; so is a short SHA or a wrapped line.
    """
    if not _is_decimal_id(comment_id):
        raise SeatClaimError(
            "comment id must be a non-negative integer, got {!r}".format(comment_id)
        )
    lines = body.splitlines()
    if not lines or not lines[0].strip():
        raise SeatClaimError("empty comment")
    first = lines[0]
    if not first.startswith("Seat-claim:"):
        raise SeatClaimError("the first line must start with 'Seat-claim: '")
    for later in lines[1:]:
        if later.strip().startswith("Seat-claim:"):
            raise SeatClaimError("Seat-claim must appear only on the first line")
    match = CLAIM.match(first)
    if match is None:
        tokens = first.split()
        sha_token = tokens[1] if len(tokens) > 1 else ""
        if not SHA.match(sha_token):
            raise SeatClaimError(
                "sha must be the full 40-hex commit id, got {!r}".format(sha_token)
            )
        if not re.search(r"(?:^|\s)at=", first):
            raise SeatClaimError("'at=' is required")
        raise SeatClaimError("malformed Seat-claim line: {!r}".format(first))
    seat, seats = int(match.group("seat")), int(match.group("seats"))
    if not 1 <= seat <= seats <= 2:
        raise SeatClaimError(
            "seat must be n/m with 1 <= n <= m <= 2, got {}/{}".format(seat, seats)
        )
    at = parse_instant(match.group("at"))
    supersedes = None
    for later in lines[1:]:
        stripped = later.strip()
        if stripped.startswith("Supersedes:"):
            found = SUPERSEDES.match(stripped)
            if found is None:
                raise SeatClaimError("malformed 'Supersedes: <comment-id>' line")
            supersedes = found.group("id")
    by = match.group("by")
    if not author.strip():
        # ``by=`` is a claim about who posted the line, so an unknown author
        # cannot verify it: fail closed rather than trust the body.
        raise SeatClaimError(
            "comment {}: the author is unknown, so by={!r} cannot be "
            "verified".format(comment_id, by)
        )
    if by != author:
        raise SeatClaimError(
            "comment {}: by= must name the comment author: body says {!r}, "
            "comment author is {!r}".format(comment_id, by, author)
        )
    if supersedes is not None:
        if by != LEAD:
            raise SeatClaimError("only the Lead allocation may carry Supersedes")
        if supersedes == comment_id:
            raise SeatClaimError("a claim cannot supersede itself")
    return SeatClaim(
        sha=match.group("sha"),
        seat=seat,
        seats=seats,
        reviewer=match.group("reviewer"),
        by=by,
        at=at,
        comment_id=comment_id,
        supersedes=supersedes,
    )


def canonical(who: Optional[str]) -> Optional[str]:
    """The seat a ``Reviewer:`` tail names, without the login that speaks for it.

    Live objects read ``Reviewer: Daythread Reviewer 1 (HugoXK-bot)``: the seat
    plus the bots allowed to answer for it. An allocation names the seat alone,
    so every comparison of an object against a claim goes through here; done on
    the raw strings it reports a correctly seated object as unbound.
    """
    if who is None:
        return None
    return LOGIN_SUFFIX.sub("", who).strip() or None


def object_identity(body: str) -> Optional[str]:
    for line in body.splitlines():
        found = REVIEWER_LINE.match(line.strip())
        if found is not None:
            return canonical(found.group("who"))
    return None


def _comment_order(item: SeatClaim) -> Tuple[datetime, int]:
    """Order claims by instant and numeric comment id, refusing a bad id."""
    if not _is_decimal_id(item.comment_id):
        raise SeatClaimError(
            "comment id must be a non-negative integer, got {!r}".format(item.comment_id)
        )
    return (item.at, int(item.comment_id))


def resolve(claims: Sequence[SeatClaim], sha: str, lead: str = LEAD) -> Allocation:
    """Find the governing allocation at ``sha`` and record surplus dispatch."""
    allocation = Allocation(lead=lead, sha=sha)
    allocation.claims = sorted(
        (item for item in claims if item.sha == sha),
        key=_comment_order,
    )
    lead_claims = [item for item in allocation.claims if item.by == lead]
    if not lead_claims:
        return allocation
    allocation.governing = lead_claims[0]
    for later in lead_claims[1:]:
        if later.supersedes == allocation.governing.comment_id:
            allocation.superseded.append(allocation.governing.comment_id)
            allocation.governing = later
        else:
            allocation.conflicts.append(
                {
                    "earlier": allocation.governing.comment_id,
                    "later": later.comment_id,
                    "reviewer": later.reviewer,
                }
            )
    return allocation


def reviewer_status(
    claim: SeatClaim,
    allocation: Allocation,
    objects: Sequence[FormalObject],
    now: datetime,
) -> str:
    """R3: whether a reviewer's claim binds, and if not, why."""
    if claim.by == allocation.lead:
        return "allocation"
    if allocation.governing is not None:
        if claim.reviewer == allocation.governing.reviewer:
            return "valid: named by the governing allocation"
        return "void: governing allocation names {}".format(
            allocation.governing.reviewer
        )
    earliest = min(allocation.claims, key=_comment_order)
    if claim.comment_id != earliest.comment_id:
        return "void: later than the earliest seat line at this head"
    arrival = sorted(
        (
            item
            for item in objects
            if canonical(item.reviewer) == canonical(claim.reviewer)
        ),
        key=lambda item: item.at,
    )
    if arrival and arrival[0].at < claim.at:
        # R3 forbids binding retroactively: a claim cannot adopt work that was
        # already on the head before it spoke.
        return "void: first object {} predates the claim".format(arrival[0].object_id)
    if arrival and arrival[0].at <= claim.at + PROVISIONAL_WINDOW:
        return "valid: provisional claim landed its first object"
    if now > claim.at + PROVISIONAL_WINDOW:
        return "void: provisional claim expired without an object"
    return "provisional: pending the first object or 15 minutes"


def gate(
    allocation: Allocation, objects: Sequence[FormalObject], warn: bool
) -> Tuple[str, str, int]:
    """R6: WARN before the cutoff, FAIL after it."""
    short = allocation.sha[:12]
    if allocation.governing is None:
        verdict = "WARN" if warn else "FAIL"
        return verdict, "no governing Seat-claim at {}".format(short), 0 if warn else 1
    identity = canonical(allocation.governing.reviewer)
    if allocation.conflicts:
        # A later Lead dispatch that does not name the governing comment in a
        # ``Supersedes:`` line is a second allocation at one head (R5), so the
        # gate has to fail on it instead of letting the binding check pass.
        pairs = ", ".join(
            "{} -> {}".format(item["earlier"], item["later"])
            for item in allocation.conflicts
        )
        verdict = "WARN" if warn else "FAIL"
        return (
            verdict,
            "{} Lead dispatch(es) at {} are not a Supersedes chain of the "
            "governing {}: {}".format(
                len(allocation.conflicts), short, allocation.governing.comment_id, pairs
            ),
            0 if warn else 1,
        )
    if not any(
        canonical(item.reviewer) == identity for item in objects if not item.dismissed
    ):
        verdict = "WARN" if warn else "FAIL"
        return (
            verdict,
            "no object bound to the governing claim at {}".format(short),
            0 if warn else 1,
        )
    return "PASS", "governing allocation {} is bound at {}".format(identity, short), 0


def warn_open(
    now: datetime, landed_at: datetime, window: timedelta = WARN_WINDOW
) -> bool:
    """R6: the gate reads WARN until ``window`` after the rule lands."""
    return now < landed_at + window


def gate_at(
    allocation: Allocation,
    objects: Sequence[FormalObject],
    now: datetime,
    landed_at: datetime,
    window: timedelta = WARN_WINDOW,
) -> Tuple[str, str, int]:
    """R6: the same gate, with WARN/FAIL decided by the rollout clock."""
    return gate(allocation, objects, warn_open(now, landed_at, window))


def surplus_seat_count(seats: Sequence[str], required: int) -> int:
    """R4: how many reviewer seats exceed the requirement at one head.

    ``required == 0`` means the requirement could not be read, not that no seat
    is allowed; that is the blind spot in ``thread-audit.py`` (``if need and
    len(seats) > need``), where a zero requirement silently skipped the check.
    One seat is always presumed legitimate, so two seats with a zero requirement
    still report one surplus seat.
    """
    return max(0, len(set(seats)) - max(int(required), 1))


def surplus(
    allocation: Allocation, objects: Sequence[FormalObject], required: int
) -> Dict[str, Any]:
    """R4/R5: surplus objects and dispatches that never landed.

    The seat count is the number of distinct reviewer identities that the
    allocation does not allow. It is never a count of objects: one identity
    posting twice is one surplus seat, and two foreign identities are two, not
    the double count an object tally plus an identity tally would produce. A
    Lead dispatch that never produced an object is reported only through
    ``dispatched_not_landed`` (R5), never as a surplus seat on top of it.
    """
    live = [item for item in objects if not item.dismissed]
    identities = {canonical(item.reviewer) for item in live if item.reviewer is not None}
    governing = None if allocation.governing is None else canonical(allocation.governing.reviewer)
    surplus_objects: List[str] = []
    if allocation.governing is None:
        surplus_seats = surplus_seat_count(identities, required)
    else:
        allowed = {governing} if governing is not None else set()
        for item in live:
            if canonical(item.reviewer) not in allowed:
                surplus_objects.append(item.object_id)
        surplus_seats = len(identities - allowed)
    landed = allocation.governing is not None and any(
        canonical(item.reviewer) == governing for item in live
    )
    unlanded = [
        item
        for item in allocation.conflicts
        if canonical(item.get("reviewer")) not in identities
    ]
    return {
        "surplus_seat": surplus_seats,
        "surplus_objects": surplus_objects,
        "dispatched_not_landed": int(allocation.governing is not None and not landed)
        + len(unlanded),
        "conflict_count": len(allocation.conflicts),
        "governing": None
        if allocation.governing is None
        else {
            "comment_id": allocation.governing.comment_id,
            "reviewer": allocation.governing.reviewer,
        },
        "conflicts": list(allocation.conflicts),
        "superseded": list(allocation.superseded),
    }


def load_comments(items: Sequence[Dict[str, Any]]) -> Tuple[List[SeatClaim], int]:
    """Parse the comments that claim to be seat lines; skip every other one.

    A comment whose first line starts with ``Seat-claim:`` is a claim and must
    parse, so a malformed one is a hard ``FAIL`` naming the comment id. A
    ``Seat-claim:`` quoted further down a body is prose, so that comment is
    skipped rather than rejected. The comment's ``author`` is passed through so
    a body that declares another login in ``by=`` is refused, not trusted.
    """
    claims: List[SeatClaim] = []
    skipped = 0
    for item in items:
        body = item.get("body") or ""
        first = body.splitlines()[0] if body.splitlines() else ""
        if not first.strip().startswith("Seat-claim:"):
            skipped += 1
            continue
        comment_id = str(item.get("id", "")).strip()
        if not _is_decimal_id(comment_id):
            # ``comment_id`` is sorted and compared as a number, so a feed item
            # without a numeric id must be named here, not crash the sort.
            raise SeatClaimError(
                "comment id must be a non-negative integer, got {!r}".format(item.get("id"))
            )
        author = item.get("author")
        if not isinstance(author, str) or not author.strip():
            raise SeatClaimError(
                "comment {}: the author is missing, so by= cannot be "
                "verified".format(comment_id)
            )
        try:
            claims.append(parse_claim(comment_id, author, body))
        except SeatClaimError as exc:
            message = str(exc)
            if not message.startswith("comment "):
                message = "comment {}: {}".format(comment_id, message)
            raise SeatClaimError(message) from exc
    return claims, skipped


def load_objects(items: Sequence[Dict[str, Any]]) -> List[FormalObject]:
    """Build objects the way a live comment does: its ``Reviewer:`` line.

    A dismissed object whose ``Reviewer:`` line cannot be resolved is carried
    with ``reviewer=None`` instead of aborting the feed: ``surplus()`` excludes
    dismissed objects from every count and the gate ignores them, so refusing
    one would only make it impossible to withdraw an unattributable object
    (the inline-only ``COMMENTED`` review shape). A live object with no
    resolvable reviewer still fails closed here.
    """
    objects: List[FormalObject] = []
    for item in items:
        object_id = str(item.get("id", "")).strip()
        if not object_id:
            raise SeatClaimError("an object entry has no id")
        if "at" not in item:
            raise SeatClaimError("object {}: 'at' is required".format(object_id))
        if not isinstance(item["at"], str):
            raise SeatClaimError(
                "object {}: 'at' must be an ISO-8601 string, got {}".format(
                    object_id, type(item["at"]).__name__
                )
            )
        dismissed = bool(item.get("dismissed", False))
        reviewer = item.get("reviewer")
        if reviewer is not None and not isinstance(reviewer, str):
            raise SeatClaimError(
                "object {}: 'reviewer' must be a string, got {}".format(
                    object_id, type(reviewer).__name__
                )
            )
        if reviewer is None and item.get("body"):
            if not isinstance(item["body"], str):
                raise SeatClaimError(
                    "object {}: 'body' must be a string, got {}".format(
                        object_id, type(item["body"]).__name__
                    )
                )
            reviewer = object_identity(item["body"])
        if not reviewer:
            if dismissed:
                objects.append(
                    FormalObject(
                        object_id=str(item.get("id", "")),
                        reviewer=None,
                        at=parse_instant(item["at"]),
                        dismissed=True,
                    )
                )
                continue
            # R4 counts a formal object only when its ``Reviewer:`` line
            # resolves to a seat; an object nobody can attribute cannot bind
            # one, so it is a named refusal and never a silent free pass.
            raise SeatClaimError(
                "object {}: no Reviewer: line, so it cannot bind a "
                "seat".format(object_id)
            )
        objects.append(
            FormalObject(
                object_id=str(item.get("id", "")),
                reviewer=canonical(reviewer),
                at=parse_instant(item["at"]),
                dismissed=dismissed,
            )
        )
    return objects


def reviewer_notes(
    allocation: Allocation, objects: Sequence[FormalObject], now: datetime
) -> Tuple[List[str], Optional[Tuple[SeatClaim, str]]]:
    """AC3/AC4: every non-Lead claim at the head, and the one that may govern.

    A reviewer line is a claim, never an allocation. When a Lead allocation
    exists the claim is reported ``valid`` or ``void`` beside it; when none
    does, only the earliest seat line may be provisional. The lines go into
    ``check()``'s output so the status is reachable from the tool.
    """
    notes: List[str] = []
    provisional: Optional[Tuple[SeatClaim, str]] = None
    for claim in allocation.claims:
        if claim.by == allocation.lead:
            continue
        status = reviewer_status(claim, allocation, objects, now)
        word, _, detail = status.partition(":")
        detail = detail.strip()
        if word == "void":
            notes.append("void comment {}: {}".format(claim.comment_id, detail))
            continue
        notes.append("{} comment {}: {}".format(word, claim.comment_id, detail))
        if allocation.governing is None and provisional is None:
            provisional = (claim, status)
    return notes, provisional


def check(
    comments: Sequence[Dict[str, Any]],
    head: str,
    objects: Sequence[FormalObject] = (),
    now: Optional[datetime] = None,
    landed_at: Optional[datetime] = None,
    required: int = 0,
    fail_on_surplus: bool = False,
    window: timedelta = WARN_WINDOW,
) -> Tuple[str, List[str], int]:
    """Resolve one head and return the lines and exit code the tools print.

    ``required`` is the declared ``Seat: n of m`` count, not a derivation:
    ``0`` means nothing was declared, and R4 still counts a rogue object as
    surplus. ``landed_at`` opens the 72-hour WARN window; without it the gate
    is strict ``FAIL``. A reviewer-only claim with no Lead line is provisional
    for its first object or 15 minutes (AC4); a reviewer claim beside a Lead
    line is reported ``valid`` or ``void`` with its comment id (AC3).
    """
    moment = now or datetime.now(timezone.utc)
    claims, _ = load_comments(comments)
    allocation = resolve(claims, head)
    warn = landed_at is not None and warn_open(moment, landed_at, window)
    notes, provisional = reviewer_notes(allocation, objects, moment)
    if allocation.governing is not None:
        verdict, message, code = gate(allocation, objects, warn)
    elif provisional is not None:
        claim, status = provisional
        bound = any(
            canonical(item.reviewer) == canonical(claim.reviewer)
            for item in objects
            if not item.dismissed
        )
        if status.startswith("valid") and bound:
            verdict = "PASS"
            message = "provisional allocation {} is bound at {}".format(
                canonical(claim.reviewer), head[:12]
            )
            code = 0
        else:
            verdict = "FAIL"
            message = "no object bound to the provisional Seat-claim {} at {}".format(
                claim.comment_id, head[:12]
            )
            code = 1
    else:
        verdict, message, code = gate(allocation, objects, warn)
    report = surplus(allocation, objects, required)
    names = ",".join(report["surplus_objects"]) or "none"
    if fail_on_surplus and (report["surplus_seat"] or report["surplus_objects"]):
        code = 1
        if verdict != "FAIL":
            verdict = "FAIL"
            message = "surplus_seat={} ids={} at {} (--fail-on-surplus)".format(
                report["surplus_seat"], names, head[:12]
            )
    lines = ["{} {}".format(verdict, message)]
    lines.extend(notes)
    lines.append("surplus_seat={} ids={}".format(report["surplus_seat"], names))
    lines.append("dispatched_not_landed={}".format(report["dispatched_not_landed"]))
    return verdict, lines, code


HEAD = "a" * 40


def _claim(cid, at, reviewer, by=LEAD, extra="", sha=HEAD):
    body = "Seat-claim: {} seat=1/2 reviewer={} by={} at={}".format(sha, reviewer, by, at)
    if extra:
        body += "\n" + extra
    return parse_claim(cid, by, body)


def _object(oid, at, reviewer, dismissed=False):
    return FormalObject(
        object_id=oid,
        reviewer=reviewer,
        at=parse_instant(at),
        dismissed=dismissed,
    )


def _object_from_body(oid, at, body, dismissed=False):
    """Build the object the way a live comment does: from its ``Reviewer:`` line."""
    return FormalObject(
        object_id=oid,
        reviewer=object_identity(body),
        at=parse_instant(at),
        dismissed=dismissed,
    )


def _rejects(call, needle):
    try:
        call()
    except SeatClaimError as exc:
        assert needle in str(exc), str(exc)
    else:
        raise AssertionError("accepted: {}".format(needle))


def _selftest_cases() -> List[Tuple[str, Any]]:
    def format_rules():
        parsed = _claim("1", "2026-12-09T00:00:00Z", REVIEWERS[0])
        assert parsed.sha == HEAD and parsed.seat == 1 and parsed.seats == 2
        for sha in ("abc123", "a" * 41, "A" * 40):
            _rejects(lambda sha=sha: _claim("1", "2026-12-09T00:00:00Z", REVIEWERS[0], sha=sha), "40-hex")

    def body_line():
        _rejects(
            lambda: parse_claim(
                "1",
                LEAD,
                "hi\nSeat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
                    HEAD, REVIEWERS[0], LEAD
                ),
            ),
            "first line",
        )

    def bad_instant():
        _rejects(lambda: _claim("1", "2026-02-30T00:00:00Z", REVIEWERS[0]), "real UTC instant")

    def allocation_rules():
        conflict = resolve(
            [
                _claim("10", "2026-12-09T00:00:00Z", REVIEWERS[0]),
                _claim("11", "2026-12-09T00:01:00Z", REVIEWERS[1]),
            ],
            HEAD,
        )
        report = surplus(conflict, [], 0)
        assert report["governing"]["comment_id"] == "10", report
        assert report["conflicts"] == [
            {"earlier": "10", "later": "11", "reviewer": REVIEWERS[1]}
        ], report
        assert report["conflict_count"] == 1 and report["surplus_seat"] == 0, report
        assert report["dispatched_not_landed"] == 2, report
        chain = resolve(
            [
                _claim("10", "2026-12-09T00:00:00Z", REVIEWERS[0]),
                _claim("11", "2026-12-09T00:01:00Z", REVIEWERS[1], extra="Supersedes: 10"),
            ],
            HEAD,
        )
        assert chain.governing is not None and chain.governing.comment_id == "11"
        assert chain.superseded == ["10"] and not chain.conflicts

    def reviewer_line_never_governs():
        # #396: a reviewer line at T, the Lead naming another seat 18s later.
        claim = _claim("20", "2026-12-09T00:00:00Z", REVIEWERS[1], by="ReviewerLogin")
        allocation = resolve(
            [claim, _claim("21", "2026-12-09T00:00:18Z", REVIEWERS[0])], HEAD
        )
        assert allocation.governing is not None
        assert allocation.governing.reviewer == REVIEWERS[0]
        status = reviewer_status(claim, allocation, [], datetime(2026, 12, 9, 2, tzinfo=timezone.utc))
        assert status.startswith("void") and "names {}".format(REVIEWERS[0]) in status, status

    def provisional_rules():
        claim = _claim("30", "2026-12-09T00:00:00Z", REVIEWERS[0], by="ReviewerLogin")
        objects = [_object("r1", "2026-12-09T00:05:00Z", REVIEWERS[0])]
        landed = reviewer_status(claim, resolve([claim], HEAD), objects, datetime(2026, 12, 9, 2, tzinfo=timezone.utc))
        assert landed.startswith("valid"), landed
        expired = reviewer_status(claim, resolve([claim], HEAD), [], datetime(2026, 12, 9, 0, 16, tzinfo=timezone.utc))
        assert expired.startswith("void"), expired

    def real_body_identity():
        # A live object names the seat and the login that speaks for it; the
        # allocation names the seat alone. Both must resolve to one seat.
        body = (
            "Verdict: REQUEST_CHANGES at {}".format(HEAD)
            + "\n\nWritten-by: HugoXK-bot\n"
            + "Reviewer: {} (HugoXK-bot)\n".format(REVIEWERS[0])
            + "Seat: 1 of 1\n"
        )
        assert object_identity(body) == REVIEWERS[0], object_identity(body)
        allocation = resolve([_claim("50", "2026-12-09T00:00:00Z", REVIEWERS[0])], HEAD)
        obj = _object_from_body("o1", "2026-12-09T00:05:00Z", body)
        verdict, message, code = gate(allocation, [obj], False)
        assert (verdict, code) == ("PASS", 0), (verdict, message)
        report = surplus(allocation, [obj], 1)
        assert report["dispatched_not_landed"] == 0, report
        assert report["surplus_seat"] == 0 and report["surplus_objects"] == [], report

    def object_before_claim_is_void():
        claim = _claim("60", "2026-12-09T00:15:00Z", REVIEWERS[0], by="ReviewerLogin")
        objects = [_object("r9", "2026-12-09T00:00:00Z", REVIEWERS[0])]
        status = reviewer_status(
            claim, resolve([claim], HEAD), objects, datetime(2026, 12, 9, 2, tzinfo=timezone.utc)
        )
        assert status.startswith("void") and "predates" in status, status

    def conflicting_dispatch_fails_gate():
        allocation = resolve(
            [
                _claim("70", "2026-12-09T00:00:00Z", REVIEWERS[0]),
                _claim("71", "2026-12-09T00:01:00Z", REVIEWERS[1]),
            ],
            HEAD,
        )
        verdict, message, code = gate(allocation, [], False)
        assert verdict == "FAIL" and code != 0 and "Supersedes" in message, (verdict, message)
        assert gate(allocation, [], True)[0] == "WARN"
        report = surplus(allocation, [], 1)
        assert report["conflict_count"] == 1 and report["surplus_seat"] == 0, report
        assert report["dispatched_not_landed"] == 2, report

    def mismatched_object_is_surplus():
        allocation = resolve([_claim("40", "2026-12-09T00:00:00Z", REVIEWERS[0])], HEAD)
        objects = [_object("r2", "2026-12-09T00:10:00Z", "Daythread Review Lead")]
        report = surplus(allocation, objects, 1)
        assert report["surplus_seat"] == 1 and report["surplus_objects"] == ["r2"], report
        dismissed = [_object("r2", "2026-12-09T00:10:00Z", "Daythread Review Lead", dismissed=True)]
        assert surplus(allocation, dismissed, 1)["surplus_seat"] == 0

    def undeclared_seat_still_reports_one():
        objects = [
            _object("r3", "2026-12-09T00:10:00Z", REVIEWERS[0]),
            _object("r4", "2026-12-09T00:11:00Z", REVIEWERS[1]),
        ]
        report = surplus(Allocation(lead=LEAD, sha=HEAD), objects, 0)
        assert report["surplus_seat"] == 1, report

    def unlanded_dispatch_is_not_a_surplus_seat():
        # R5: a competing Lead dispatch with no object of its own is reported
        # through ``dispatched_not_landed``, not as a surplus seat.
        allocation = resolve(
            [
                _claim("90", "2026-12-09T00:00:00Z", REVIEWERS[0]),
                _claim("91", "2026-12-09T00:05:00Z", REVIEWERS[1]),
            ],
            HEAD,
        )
        objects = [_object("r1", "2026-12-09T00:10:00Z", REVIEWERS[0])]
        report = surplus(allocation, objects, 1)
        assert report["surplus_seat"] == 0, report
        assert report["dispatched_not_landed"] == 1, report

    def two_foreign_seats_count_once_each():
        allocation = resolve([_claim("80", "2026-12-09T00:00:00Z", REVIEWERS[0])], HEAD)
        objects = [
            _object("r5", "2026-12-09T00:10:00Z", "Daythread Review Lead"),
            _object("r6", "2026-12-09T00:11:00Z", REVIEWERS[1]),
        ]
        report = surplus(allocation, objects, 1)
        assert report["surplus_seat"] == 2, report
        assert report["surplus_objects"] == ["r5", "r6"], report

    def zero_requirement_still_counts_extras():
        # thread-audit.py skipped this case with ``if need and ...``: a zero
        # requirement must not hide the second seat.
        assert surplus_seat_count(["a", "b"], 0) == 1
        assert surplus_seat_count(["a", "b", "c"], 2) == 1
        assert surplus_seat_count(["a"], 0) == 0
        assert surplus_seat_count([], 0) == 0

    def warn_then_fail():
        allocation = resolve([], HEAD)
        assert gate(allocation, [], True)[0] == "WARN"
        verdict, message, code = gate(allocation, [], False)
        assert verdict == "FAIL" and code != 0 and "no governing" in message

    def author_must_be_the_comment_author():
        # A bot-authored comment cannot declare itself the Lead in its text.
        body = "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
            HEAD, REVIEWERS[0], LEAD
        )
        _rejects(lambda: parse_claim("1", "HugoXK-bot", body), "comment author")
        assert parse_claim("1", LEAD, body).by == LEAD
        loaded, _skipped = load_comments([{"id": "1", "author": LEAD, "body": body}])
        assert loaded[0].by == LEAD

    def reviewer_claim_status_reaches_check():
        # AC3: the #396 shape prints the reviewer comment id as void.
        comments = [
            {
                "id": "20",
                "author": "HugoXK-bot",
                "body": "Seat-claim: {} seat=1/2 reviewer={} by=HugoXK-bot "
                "at=2026-12-09T00:00:00Z".format(HEAD, REVIEWERS[1]),
            },
            {
                "id": "21",
                "author": LEAD,
                "body": "Seat-claim: {} seat=1/2 reviewer={} by={} "
                "at=2026-12-09T00:00:18Z".format(HEAD, REVIEWERS[0], LEAD),
            },
        ]
        objects = [_object("o1", "2026-12-09T00:05:00Z", REVIEWERS[0])]
        verdict, lines, code = check(
            comments, HEAD, objects, now=datetime(2026, 12, 9, 2, tzinfo=timezone.utc)
        )
        assert (verdict, code) == ("PASS", 0), lines
        assert (
            "void comment 20: governing allocation names {}".format(REVIEWERS[0])
            in lines
        ), lines

    def provisional_claim_status_reaches_check():
        # AC4: a reviewer-only claim binds its first object, then expires.
        comments = [
            {
                "id": "30",
                "author": "HugoXK-bot",
                "body": "Seat-claim: {} seat=1/2 reviewer={} by=HugoXK-bot "
                "at=2026-12-09T00:00:00Z".format(HEAD, REVIEWERS[0]),
            }
        ]
        objects = [_object("r1", "2026-12-09T00:05:00Z", REVIEWERS[0])]
        verdict, lines, code = check(
            comments, HEAD, objects, now=datetime(2026, 12, 9, 0, 6, tzinfo=timezone.utc)
        )
        assert (verdict, code) == ("PASS", 0), lines
        expired = check(
            comments, HEAD, [], now=datetime(2026, 12, 9, 0, 16, tzinfo=timezone.utc)
        )
        assert expired[0] == "FAIL" and expired[2] == 1, expired
        assert (
            "void comment 30: provisional claim expired without an object"
            in expired[1]
        ), expired[1]

    def comment_id_must_be_ascii_decimal():
        # #572 AC1: ``²`` is isdigit() but not int()-able, and ``١٢٣`` is both
        # isdigit() and int()-able; one predicate must admit both the guard and
        # the sort, so a bad id is a named refusal and never a sort crash.
        good = "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
            HEAD, REVIEWERS[0], LEAD
        )
        for bad in ("²", "١٢٣", "", "12a", None):
            _rejects(
                lambda bad=bad: load_comments([{"id": bad, "author": LEAD, "body": good}]),
                "non-negative integer",
            )
        _rejects(
            lambda: parse_claim("²", LEAD, good),
            "non-negative integer",
        )
        claims, _skipped = load_comments(
            [
                {"id": "11", "author": LEAD, "body": good},
                {"id": "12", "author": LEAD, "body": good},
            ]
        )
        assert resolve(claims, HEAD).governing.comment_id == "11"

    def object_at_must_be_a_string():
        # #572 AC2: ``"at": null`` and ``"at": 123`` pass the presence test.
        for bad in (None, 123):
            _rejects(
                lambda bad=bad: load_objects(
                    [
                        {
                            "id": "o1",
                            "at": bad,
                            "reviewer": REVIEWERS[0],
                        }
                    ]
                ),
                "ISO-8601 string",
            )

    def object_reviewer_must_be_a_string():
        # #572 AC3: a non-string reviewer reaches canonical() as a TypeError.
        for bad in (123, {"seat": 1}):
            _rejects(
                lambda bad=bad: load_objects(
                    [
                        {
                            "id": "o1",
                            "at": "2026-12-09T00:05:00Z",
                            "reviewer": bad,
                        }
                    ]
                ),
                "object o1: 'reviewer' must be a string, got {}".format(type(bad).__name__),
            )

    def dismissed_object_may_be_unattributable():
        # #572 AC4: withdrawing an unattributable object must not halt the
        # audit; a live object with no Reviewer: line still fails closed.
        objects = load_objects(
            [
                {"id": "o1", "at": "2026-12-09T00:05:00Z", "reviewer": REVIEWERS[0]},
                {
                    "id": "o2",
                    "at": "2026-12-09T00:06:00Z",
                    "body": "inline only",
                    "dismissed": True,
                },
            ]
        )
        assert len(objects) == 2 and objects[1].dismissed is True
        assert objects[1].reviewer is None
        allocation = resolve([_claim("10", "2026-12-09T00:00:00Z", REVIEWERS[0])], HEAD)
        assert gate(allocation, objects, False)[0] == "PASS"
        assert surplus(allocation, objects, 1)["surplus_seat"] == 0
        _rejects(
            lambda: load_objects(
                [{"id": "o3", "at": "2026-12-09T00:06:00Z", "body": "inline only"}]
            ),
            "no Reviewer: line",
        )

    return [
        ("format rules parse and refuse a bad sha", format_rules),
        ("Seat-claim inside the body refused", body_line),
        ("impossible UTC instant refused", bad_instant),
        ("conflict governs earlier, an explicit Supersedes chain moves it", allocation_rules),
        ("a reviewer line never governs over the Lead", reviewer_line_never_governs),
        ("provisional claim lands in 5m and expires with no object", provisional_rules),
        ("a real Reviewer: body resolves to the seat the claim names", real_body_identity),
        ("an object older than the claim never binds it", object_before_claim_is_void),
        ("a second Lead dispatch without Supersedes fails the gate", conflicting_dispatch_fails_gate),
        ("mismatched object is surplus until dismissed", mismatched_object_is_surplus),
        ("undeclared seat still reports one surplus", undeclared_seat_still_reports_one),
        ("an unlanded dispatch is not a surplus seat", unlanded_dispatch_is_not_a_surplus_seat),
        ("two foreign seats count once each, not by object", two_foreign_seats_count_once_each),
        ("a zero requirement still counts the extra seat", zero_requirement_still_counts_extras),
        ("no claim is WARN then FAIL", warn_then_fail),
        ("a comment's by= must be its author", author_must_be_the_comment_author),
        ("a reviewer claim's status reaches check", reviewer_claim_status_reaches_check),
        ("a provisional claim's status reaches check", provisional_claim_status_reaches_check),
        ("a comment with no author is refused, not trusted", unknown_author_is_refused),
        ("an object with no Reviewer: line fails the surplus gate", an_unattributable_object_is_refused),
        ("comment ids are ascii decimal or refused", comment_id_must_be_ascii_decimal),
        ("an object's at must be a string", object_at_must_be_a_string),
        ("an object's reviewer must be a string", object_reviewer_must_be_a_string),
        ("a dismissed object may be unattributable, a live one may not", dismissed_object_may_be_unattributable),
    ]


def selftest() -> int:
    cases = _selftest_cases()
    failures = 0
    for name, case in cases:
        try:
            case()
        except AssertionError as exc:
            failures += 1
            print("FAIL {}{}".format(name, ": {}".format(exc) if str(exc) else ""))
    print("{}/{} fixture tests passed".format(len(cases) - failures, len(cases)))
    return 0 if failures == 0 else 1


def unknown_author_is_refused() -> None:
    body = "Seat-claim: {} seat=1/2 reviewer={} by={} at=2026-12-09T00:00:00Z".format(
        HEAD, REVIEWERS[0], LEAD
    )
    for author in ("", "   "):
        try:
            parse_claim("1", author, body)
        except SeatClaimError as exc:
            assert "author is unknown" in str(exc), exc
        else:
            raise AssertionError("an empty author parsed: {!r}".format(author))
    try:
        load_comments([{"id": "2", "body": body}])
    except SeatClaimError as exc:
        assert "author is missing" in str(exc), exc
    else:
        raise AssertionError("a comment without an author loaded")


def an_unattributable_object_is_refused() -> None:
    try:
        load_objects([{"id": "o1", "at": "2026-12-09T00:05:00Z", "body": "hello"}])
    except SeatClaimError as exc:
        assert "no Reviewer: line" in str(exc), exc
    else:
        raise AssertionError("an object with no Reviewer: line loaded")
    comments = [
        {
            "id": "10",
            "author": LEAD,
            "body": (
                "Seat-claim: {} seat=1/2 reviewer={} by={} "
                "at=2026-12-09T00:00:00Z".format(HEAD, REVIEWERS[0], LEAD)
            ),
        }
    ]
    objects = [
        _object("o1", "2026-12-09T00:05:00Z", REVIEWERS[0]),
        _object("o2", "2026-12-09T00:06:00Z", None),
    ]
    verdict, lines, code = check(comments, HEAD, objects, fail_on_surplus=True)
    assert verdict == "FAIL" and code == 1, (verdict, lines, code)
    assert "o2" in lines[0], lines


def _load_json(path: str) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise SeatClaimError("{} must be a JSON array".format(path))
    return data


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="seatclaim.py")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("selftest")
    check_parser = sub.add_parser("check")
    check_parser.add_argument("--comments", required=True)
    check_parser.add_argument("--head", required=True)
    check_parser.add_argument("--objects")
    check_parser.add_argument("--now")
    check_parser.add_argument("--landed-at", dest="landed_at")
    check_parser.add_argument("--required", type=int, default=0)
    check_parser.add_argument("--fail-on-surplus", action="store_true")
    args = parser.parse_args(list(argv))
    if args.command == "selftest":
        return selftest()
    try:
        if not SHA.match(args.head):
            raise SeatClaimError(
                "--head must be the full 40-hex commit id, got {!r}".format(args.head)
            )
        now = parse_instant(args.now) if args.now else None
        landed_at = parse_instant(args.landed_at) if args.landed_at else None
        comments = _load_json(args.comments)
        objects = load_objects(_load_json(args.objects)) if args.objects else []
        _verdict, lines, code = check(
            comments,
            args.head,
            objects,
            now,
            landed_at,
            args.required,
            args.fail_on_surplus,
        )
    except OSError as exc:
        print("FAIL {}".format(exc), file=sys.stderr)
        return 1
    except SeatClaimError as exc:
        # One clean line, never a traceback: this is the gate's output.
        print("FAIL {}".format(exc), file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

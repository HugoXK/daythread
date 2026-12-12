#!/usr/bin/env python3
"""Seat-claim allocation for daythread PR threads (#399).

One machine-readable comment line decides which reviewer seat may write the
formal object at a head::

    Seat-claim: <40-hex sha> seat=<n>/<m> reviewer=<Daythread Reviewer 1|2> by=<login> at=<UTC>

Rules from the card:

* R1 -- only the dispatching role (``by=<Lead login>``) allocates a seat; a
  reviewer line is a claim and never allocates.
* R2 -- at one head the earliest Lead line governs. A later Lead line at the
  same head governs only when it carries ``Supersedes: <comment-id>`` naming
  the earlier one; otherwise the earlier governs and the later is a surplus
  dispatch.
* R3 -- a reviewer claim is valid when a Lead line at the head names that
  reviewer, or, with no Lead line, when it is the earliest seat line at the
  head. The second case is provisional: it holds until that reviewer's first
  formal object or 15 minutes, whichever comes first.
* R4 -- a formal object counts toward the gate only when its ``Reviewer:``
  line names the governing seat at the head; every other non-dismissed object
  at the head is a surplus object.

The module is pure: callers pass the comments, the formal objects and the
comparison time, so fixtures pin every acceptance shape. ``python3
scripts/seat_claim.py check --comments FILE --head SHA`` prints the decision as
JSON and exits non-zero when the head has no governing allocation.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

SEATS = ("Daythread Reviewer 1", "Daythread Reviewer 2")
DEFAULT_LEAD = "HugoXK"
PROVISIONAL_WINDOW = timedelta(minutes=15)

_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_LOGIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
_CLAIM = re.compile(
    r"^Seat-claim: (?P<sha>\S+) seat=(?P<seat>\S+) "
    r"reviewer=(?P<reviewer>\S+(?: \S+){0,2}) by=(?P<by>\S+) at=(?P<at>\S+)$"
)
_SUPERSEDES = re.compile(r"^Supersedes:\s*(?P<id>\d+)\s*$")
_REVIEWER = re.compile(r"^Reviewer:\s*(?P<who>.+?)\s*$")
_LOGIN_SUFFIX = re.compile(r"\s*\([^()]*\)\s*$")


class SeatClaimError(ValueError):
    """A seat line is malformed; ``reason`` names what is wrong."""

    def __init__(self, reason: str, comment_id: int = 0, line_no: int = 0):
        self.reason = reason
        self.comment_id = comment_id
        self.line_no = line_no
        super().__init__(reason)

    def __str__(self) -> str:
        where = ""
        if self.comment_id:
            where = f" (comment {self.comment_id}"
            where += f", line {self.line_no})" if self.line_no else ")"
        return f"{self.reason}{where}"


@dataclass(frozen=True)
class SeatClaim:
    """One parsed ``Seat-claim:`` comment."""

    comment_id: int
    author: str
    created_at: datetime
    sha: str
    seat: int
    seats: int
    reviewer: str
    by: str
    at: str
    body: str = ""

    def supersedes(self) -> Optional[int]:
        """The comment id this line supersedes, when it carries ``Supersedes:``."""

        return supersedes_of(self.body)


@dataclass
class FormalObject:
    """A formal review object at the head."""

    id: int
    author: str
    submitted_at: datetime
    reviewer: Optional[str]
    dismissed: bool = False


@dataclass
class Decision:
    head: str
    governing: Optional[SeatClaim]
    provisional: bool
    supersessions: List[int] = field(default_factory=list)
    surplus_dispatch: List[Dict[str, Any]] = field(default_factory=list)
    void_claims: List[Dict[str, Any]] = field(default_factory=list)
    dispatched_not_landed: List[int] = field(default_factory=list)
    surplus_objects: List[Dict[str, Any]] = field(default_factory=list)
    counted_objects: List[int] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """A governing line exists and no formal object contradicts it."""

        return self.governing is not None and not self.surplus_objects

    def as_dict(self) -> Dict[str, Any]:
        gov = None
        if self.governing is not None:
            gov = {
                "comment_id": self.governing.comment_id,
                "sha": self.governing.sha,
                "seat": f"{self.governing.seat}/{self.governing.seats}",
                "reviewer": self.governing.reviewer,
                "by": self.governing.by,
                "at": self.governing.at,
                "provisional": self.provisional,
            }
        return {
            "head": self.head,
            "governing": gov,
            "supersessions": self.supersessions,
            "surplus_dispatch": self.surplus_dispatch,
            "void_claims": self.void_claims,
            "dispatched_not_landed": self.dispatched_not_landed,
            "surplus_objects": self.surplus_objects,
            "counted_objects": self.counted_objects,
            "ok": self.ok,
        }


def parse_claim_line(line: str, comment_id: int = 0, line_no: int = 1) -> SeatClaim:
    """Parse and validate one ``Seat-claim:`` line (R2 format)."""

    match = _CLAIM.match(line)
    if match is None:
        raise SeatClaimError(
            "Seat-claim line does not match "
            "`Seat-claim: <40-hex sha> seat=<n>/<m> reviewer=<name> by=<login> at=<UTC>`",
            comment_id,
            line_no,
        )
    sha = match.group("sha")
    if not _SHA40.match(sha):
        raise SeatClaimError(f"sha {sha!r} is not a full 40-hex sha", comment_id, line_no)
    seat = match.group("seat")
    parts = seat.split("/")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        raise SeatClaimError(f"seat {seat!r} is not n/m", comment_id, line_no)
    number, total = int(parts[0]), int(parts[1])
    if total < 1 or number < 1 or number > total:
        raise SeatClaimError(f"seat {seat!r} is not a valid seat", comment_id, line_no)
    reviewer = match.group("reviewer")
    if reviewer not in SEATS:
        raise SeatClaimError(
            f"reviewer {reviewer!r} is not one of {SEATS[0]!r}/{SEATS[1]!r}", comment_id, line_no
        )
    by = match.group("by")
    if not _LOGIN.match(by):
        raise SeatClaimError(f"by={by!r} is not a login", comment_id, line_no)
    at = match.group("at")
    if not _UTC.match(at):
        raise SeatClaimError(f"at={at!r} is not YYYY-MM-DDTHH:MM:SSZ", comment_id, line_no)
    return SeatClaim(comment_id, "", _parse_utc(at), sha, number, total, reviewer, by, at)


def _parse_utc(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _as_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return _parse_utc(str(value))


def parse_comments(
    comments: Iterable[Dict[str, Any]], lead_login: str = DEFAULT_LEAD
) -> List[SeatClaim]:
    """Return the seat lines among ``comments``; reject a misplaced claim line."""

    claims: List[SeatClaim] = []
    for raw in comments:
        body = str(raw.get("body") or "")
        lines = body.splitlines()
        cid = int(raw.get("id") or 0)
        author = str(raw.get("author") or (raw.get("user") or {}).get("login") or "")
        when = _as_utc(raw.get("created_at"))
        if not lines or not lines[0].startswith("Seat-claim:"):
            for index, text in enumerate(lines[1:], start=2):
                if text.strip().startswith("Seat-claim:"):
                    raise SeatClaimError(
                        "Seat-claim must be the first line of its comment", cid, index
                    )
            continue
        claim = parse_claim_line(lines[0], cid, 1)
        claims.append(
            SeatClaim(
                claim.comment_id,
                author,
                when,
                claim.sha,
                claim.seat,
                claim.seats,
                claim.reviewer,
                claim.by,
                claim.at,
                body,
            )
        )
    return claims


def supersedes_of(body: str) -> Optional[int]:
    """The comment id named by a ``Supersedes:`` line right after the claim line."""

    for text in str(body).splitlines()[1:]:
        stripped = text.strip()
        if not stripped:
            continue
        match = _SUPERSEDES.match(stripped)
        return int(match.group("id")) if match else None
    return None


def reviewer_of(body: str) -> Optional[str]:
    """The seat named by an object's ``Reviewer:`` line, if any."""

    for text in str(body).splitlines():
        match = _REVIEWER.match(text.strip())
        if match:
            return _LOGIN_SUFFIX.sub("", match.group("who")).strip()
    return None


def resolve(
    claims: Sequence[SeatClaim],
    objects: Sequence[FormalObject],
    head: str,
    now: datetime,
    lead_login: str = DEFAULT_LEAD,
) -> Decision:
    """Apply R1-R4 at one head and return the governing decision."""

    head = head.lower()
    at_head = [claim for claim in claims if claim.sha == head]
    lead_lines = sorted(
        (claim for claim in at_head if claim.by == lead_login),
        key=lambda claim: (claim.created_at, claim.comment_id),
    )
    reviewer_lines = sorted(
        (claim for claim in at_head if claim.by != lead_login),
        key=lambda claim: (claim.created_at, claim.comment_id),
    )

    governing: Optional[SeatClaim] = None
    provisional = False
    supersessions: List[int] = []
    surplus_dispatch: List[Dict[str, Any]] = []
    void_claims: List[Dict[str, Any]] = []

    if lead_lines:
        governing = lead_lines[0]
        accepted = {governing.comment_id}
        for later in lead_lines[1:]:
            if later.supersedes() in accepted:
                supersessions.append(governing.comment_id)
                accepted.add(later.comment_id)
                governing = later
            else:
                surplus_dispatch.append(
                    {
                        "comment_id": later.comment_id,
                        "reviewer": later.reviewer,
                        "governing": governing.comment_id,
                    }
                )
    elif reviewer_lines:
        # R3(b): the earliest reviewer line is provisional until an object or 15m.
        candidate = reviewer_lines[0]
        landed = next(
            (
                obj
                for obj in objects
                if not obj.dismissed and obj.reviewer == candidate.reviewer
            ),
            None,
        )
        if landed is None and now > candidate.created_at + PROVISIONAL_WINDOW:
            void_claims.append(
                {
                    "comment_id": candidate.comment_id,
                    "reason": "provisional claim expired after 15m with no object",
                }
            )
        else:
            governing = candidate
            provisional = True
        for other in reviewer_lines[1:]:
            void_claims.append(
                {
                    "comment_id": other.comment_id,
                    "reason": "a second seat line at one head is a claim, not an allocation",
                }
            )

    counted: List[int] = []
    surplus: List[Dict[str, Any]] = []
    for obj in objects:
        if obj.dismissed:
            continue
        if governing is not None and obj.reviewer == governing.reviewer:
            counted.append(obj.id)
        else:
            surplus.append(
                {
                    "object_id": obj.id,
                    "reviewer": obj.reviewer,
                    "governing_reviewer": governing.reviewer if governing else None,
                }
            )

    dispatched_not_landed = (
        [governing.comment_id] if governing is not None and not counted else []
    )

    return Decision(
        head=head,
        governing=governing,
        provisional=provisional,
        supersessions=supersessions,
        surplus_dispatch=surplus_dispatch,
        void_claims=void_claims,
        dispatched_not_landed=dispatched_not_landed,
        surplus_objects=surplus,
        counted_objects=counted,
    )


def _load_comments(path: str) -> List[SeatClaim]:
    with open(path, encoding="utf-8") as handle:
        return parse_comments(json.load(handle))


def _load_objects(path: Optional[str]) -> List[FormalObject]:
    if not path:
        return []
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    return [
        FormalObject(
            id=int(item["id"]),
            author=str(item.get("author") or ""),
            submitted_at=_as_utc(item["submitted_at"]),
            reviewer=item.get("reviewer"),
            dismissed=bool(item.get("dismissed")),
        )
        for item in raw
    ]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check the governing Seat-claim line at a head.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check", help="print the governing decision for one head as JSON")
    check.add_argument("--comments", required=True, help="JSON list of PR comments")
    check.add_argument("--head", required=True, help="full 40-hex head sha")
    check.add_argument("--objects", default=None, help="JSON list of formal review objects")
    check.add_argument("--now", default=None, help="comparison time, YYYY-MM-DDTHH:MM:SSZ")
    check.add_argument("--lead", default=DEFAULT_LEAD)
    args = parser.parse_args(argv)

    claims = _load_comments(args.comments)
    objects = _load_objects(args.objects)
    now = _parse_utc(args.now) if args.now else datetime.now(timezone.utc)
    decision = resolve(claims, objects, args.head, now, lead_login=args.lead)
    print(json.dumps(decision.as_dict(), indent=2, sort_keys=True))
    if decision.governing is None:
        print(f"FAIL no governing Seat-claim at {args.head[:12]}", file=sys.stderr)
        return 1
    return 0 if decision.ok else 1


if __name__ == "__main__":
    sys.exit(main())

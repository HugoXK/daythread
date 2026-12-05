#!/usr/bin/env python3
"""Seat counting for the T3 merge gate (daythread #322).

A seat is a DECLARATION, not a label.  The old counter read `Reviewer:` free
text out of every APPROVED review and treated distinct strings as distinct
seats, so one identity could clear a two-seat rule by varying a label
(`#316`) or by posting two bodies with no `Reviewer:` line at all (each got
an `anon-<id>` seat).  Everything here fails CLOSED: a body that cannot be
read positively as a seat does not count, and an ambiguous set returns
non-zero instead of picking the reading that opens the gate.

Rules (daythread #322 acceptance):
  1. A seat counts only when the body has exactly one line starting
     `Seat: <n> of <m>`, ASCII digits, m == 2, n in {1, 2}.  Invalid,
     unparsable or duplicated `Seat:` lines are refused by review id.
  2. A counted seat needs a non-empty `Reviewer:` line.  There is no
     `anon-` fallback.  A `Reviewer:` value that equals the object's own
     `user.login` is the shared account, not a seat, and is refused.
  3. A body matching the negation pattern (says it is not a seat) never
     counts; if it also declares one, the run fails naming that id.
  4. Duplicate seat number: same `Reviewer:` string re-approving seat n
     keeps the newest and counts once; two different strings claiming the
     same n is a contradiction and fails, naming both ids.
  5. Two counted seats must carry distinct `Reviewer:` strings.
  6. The body's own `Verdict: PASS at <sha>` must name the head under test;
     a seat whose verdict names another sha is refused by id.
  7. Enumeration paginates to exhaustion (100/page, 20-page cap) and any
     failed page fails closed with `cannot enumerate reviews`, never `0 seats`.

Usage:
  seatcheck.py seatcount <repo> <pr> <head>   # prints, exit 0 = 2 seats
  seatcheck.py selftest                       # fixture suite, exit 0 = pass
"""

import json
import re
import subprocess
import sys

SEAT_LINE = re.compile(r'^Seat:[ \t]*(.*)$', re.M)
SEAT_DECL = re.compile(r'^[ \t]*([0-9]+)[ \t]+of[ \t]+([0-9]+)(?![0-9])')
NEG = re.compile(r'not (one of|a) [^.\n]{0,20}seat', re.I)
REVIEWER = re.compile(r'^Reviewer:[ \t]*(.*)$', re.M)
VERDICT = re.compile(r'Verdict: PASS at ([0-9a-fA-F]{12,40})')

PER_PAGE = 100
MAX_PAGES = 20


class EnumerationError(Exception):
    pass


def fetch_page_gh(repo, pr, page, per_page):
    url = "repos/HugoXK/%s/pulls/%s/reviews?per_page=%d&page=%d" % (repo, pr, per_page, page)
    p = subprocess.run(["gh", "api", url], capture_output=True, text=True)
    if p.returncode != 0:
        raise EnumerationError("gh api %s exit %d: %s" % (url, p.returncode, p.stderr.strip()[:200]))
    try:
        return json.loads(p.stdout)
    except Exception as exc:
        raise EnumerationError("cannot parse reviews page %d: %s" % (page, exc))


def enumerate_reviews(repo, pr, fetch_page, per_page=PER_PAGE, max_pages=MAX_PAGES):
    out = []
    for page in range(1, max_pages + 1):
        chunk = fetch_page(repo, pr, page, per_page)
        if not isinstance(chunk, list):
            raise EnumerationError("page %d is not a JSON array" % page)
        out.extend(chunk)
        if len(chunk) < per_page:
            return out
    raise EnumerationError("%d-page cap (%d reviews)" % (max_pages, max_pages * per_page))


def _seat_name(body):
    m = REVIEWER.search(body)
    if not m:
        return ""
    name = m.group(1).split("(", 1)[0]
    return re.sub(r'[ \t]+', ' ', name.strip()).lower()


def parse_seats(reviews, head):
    """Pure function: reviews JSON array in, (seats, refused, errors) out.

    seats   = {n: {"reviewer": str, "id": str}}
    refused = [(review_id, reason)]        non-declarations, never counted
    errors  = [(ids, reason)]              contradictions, always fatal
    """
    head = head.lower()
    seats = {}
    refused = []
    errors = []
    for r in reviews:
        if (r.get("state") or "") != "APPROVED":
            continue
        rid = str(r.get("id"))
        body = r.get("body") or ""
        login = ((r.get("user") or {}).get("login") or "").strip().lower()
        decls = SEAT_LINE.findall(body)

        if len(decls) > 1:
            refused.append((rid, "two Seat: lines in one body"))
            continue

        # A `Seat:` line only counts when it parses; anything else is prose.
        n = None
        bad_decl = None
        if len(decls) == 1:
            m = SEAT_DECL.match(decls[0])
            if not m:
                bad_decl = "unparsable Seat: line"
            else:
                n, total = int(m.group(1)), int(m.group(2))
                if total != 2 or n not in (1, 2):
                    bad_decl = ("Seat: %d of %d is not a valid T3 seat "
                                "(needs 1 or 2 of 2)" % (n, total))

        if NEG.search(body):
            if n is not None:
                refused.append((rid, "Seat declaration contradicts "
                                     "\"not ... seat\" in the same body"))
            else:
                # A body that says it is not a seat never counts, whatever
                # prose it carries after `Seat:`.
                refused.append((rid, "gate review does not declare a seat"))
            continue

        if bad_decl:
            refused.append((rid, bad_decl))
            continue

        if n is None:
            refused.append((rid, "gate review does not declare a seat"))
            continue

        vm = VERDICT.search(body)
        if not vm:
            refused.append((rid, "declares a seat but has no 'Verdict: PASS at <sha>' line"))
            continue
        if not head.startswith(vm.group(1).lower()):
            refused.append((rid, "Verdict names %s, not %s" % (vm.group(1)[:12], head[:12])))
            continue

        name = _seat_name(body)
        if not name:
            refused.append((rid, "no Reviewer: line (no anon- fallback)"))
            continue
        if login and name == login:
            refused.append((rid, "Reviewer: is the shared account login, not a seat name"))
            continue

        if n in seats:
            prev = seats[n]
            if prev["reviewer"] == name:
                seats[n] = {"reviewer": name, "id": rid}   # re-review: newest wins, one seat
            else:
                errors.append((prev["id"] + "," + rid,
                               "different Reviewer strings both claim Seat: %d of 2" % n))
        else:
            seats[n] = {"reviewer": name, "id": rid}

    names = sorted({s["reviewer"] for s in seats.values()})
    if len(names) != len(seats):
        errors.append((",".join(s["id"] for s in seats.values()),
                       "two counted seats share the same Reviewer string"))
    return seats, refused, errors


def report(seats, refused, errors, head):
    ok = len(seats) == 2 and not errors
    for rid, reason in refused:
        print("refused %s: %s" % (rid, reason))
    for ids, reason in errors:
        print("FAIL %s: %s" % (ids, reason))
    if ok:
        parts = []
        for n in (1, 2):
            s = seats[n]
            parts.append("%d=%s (%s)" % (n, s["reviewer"], s["id"]))
        print("T3 seats at %s: 2 [%s]" % (head[:12], ", ".join(parts)))
        return 0
    if len(seats) < 2:
        detail = ", ".join("%d=%s (%s)" % (n, s["reviewer"], s["id"]) for n, s in sorted(seats.items())) or "none"
        print("FAIL T3 needs two distinct declared seats at %s (found %d: %s)"
              % (head[:12], len(seats), detail))
    return 1


def cmd_seatcount(argv):
    repo, pr, head = argv
    try:
        reviews = enumerate_reviews(repo, pr, fetch_page_gh)
    except EnumerationError as exc:
        print("FAIL cannot enumerate reviews for %s#%s: %s" % (repo, pr, exc))
        return 2
    seats, refused, errors = parse_seats(reviews, head)
    return report(seats, refused, errors, head)


# ---------------------------------------------------------------- selftest
HEAD = "c909f111a937d73c7e1a29f80803159507261aaf"


def rv(rid, body, state="APPROVED", login="HugoXK-bot"):
    return {"id": rid, "state": state, "body": body, "user": {"login": login}}


def seat(n, reviewer, rid, sha=HEAD[:12]):
    return rv(rid, "Verdict: PASS at %s...\n\nSeat: %d of 2 (T3)\n\nReviewer: %s\n\n"
                   "Diff review:\n x.py:1\n y.py:2\nRan: `make ci`\nNot run: none\n"
                   "Written-by: %s" % (sha, n, reviewer, reviewer))


def fixtures():
    tests = []

    def t(fn):
        tests.append(fn)
        return fn

    @t
    def test_seat_declaration_valid_pair():
        seats, refused, errors = parse_seats(
            [seat(1, "Daythread Reviewer 1", 11), seat(2, "Daythread Reviewer 2", 22)], HEAD)
        assert not errors and not refused, (refused, errors)
        assert sorted(seats) == [1, 2]
        assert report(seats, refused, errors, HEAD) == 0

    @t
    def test_gate_review_is_not_a_seat():
        gate = rv(33, "Verdict: PASS at %s...\nReviewer: Daythread Review Lead (HugoXK-bot)\n\n"
                      "Seat: Review Lead gate review (T3). This is not one of the two declared "
                      "seats on this PR." % HEAD[:12])
        seats, refused, errors = parse_seats([seat(1, "Daythread Reviewer 1", 11), gate], HEAD)
        assert len(seats) == 1 and not errors, (seats, errors)
        assert refused and refused[0][0] == "33"
        assert "does not declare a seat" in refused[0][1]
        assert report(seats, refused, errors, HEAD) == 1

    @t
    def test_duplicate_seat_number_refused():
        seats, refused, errors = parse_seats(
            [seat(1, "Daythread Reviewer 1", 11), seat(1, "Daythread Reviewer 2", 22)], HEAD)
        assert errors and "11,22" == errors[0][0], errors
        assert report(seats, refused, errors, HEAD) == 1

    @t
    def test_out_of_range_and_wrong_total_do_not_count():
        bodies = [
            rv(41, "Verdict: PASS at %s...\nSeat: 3 of 2\nReviewer: A\n" % HEAD[:12]),
            rv(42, "Verdict: PASS at %s...\nSeat: 0 of 2\nReviewer: B\n" % HEAD[:12]),
            rv(43, "Verdict: PASS at %s...\nSeat: 1 of 3\nReviewer: C\n" % HEAD[:12]),
        ]
        seats, refused, errors = parse_seats(bodies, HEAD)
        assert len(seats) == 0 and len(refused) == 3, (seats, refused)
        assert {r[0] for r in refused} == {"41", "42", "43"}
        assert report(seats, refused, errors, HEAD) == 1

    @t
    def test_negation_plus_declaration_refused():
        body = "Verdict: PASS at %s...\nSeat: 1 of 2\nReviewer: Daythread Reviewer 1\n\n" \
               "This is not one of the two declared seats on this PR.\n" % HEAD[:12]
        seats, refused, errors = parse_seats(
            [rv(51, body), seat(2, "Daythread Reviewer 2", 52)], HEAD)
        assert len(seats) == 1 and refused and refused[0][0] == "51"
        assert "contradicts" in refused[0][1]

    @t
    def test_missing_reviewer_line_refused():
        body = "Verdict: PASS at %s...\nSeat: 1 of 2 (T3)\n" % HEAD[:12]
        seats, refused, errors = parse_seats(
            [rv(61, body), rv(62, body.replace("1 of 2", "2 of 2"))], HEAD)
        assert len(seats) == 0, seats
        assert all("no anon- fallback" in r[1] for r in refused), refused

    @t
    def test_label_variant_same_account_refused():
        a = rv(71, "Verdict: PASS at %s...\nSeat: 1 of 2\nReviewer: Daythread Reviewer 1 (HugoXK-bot)\n"
                % HEAD[:12])
        b = rv(72, "Verdict: PASS at %s...\nSeat: 2 of 2\nReviewer: HugoXK-bot\n" % HEAD[:12])
        seats, refused, errors = parse_seats([a, b], HEAD)
        assert len(seats) == 1, seats
        assert any(r[0] == "72" and "account login" in r[1] for r in refused), refused

    @t
    def test_bad_prefix_then_valid_declaration_refused():
        bad = rv(81, "Verdict: PASS at %s...\nJust words, no declaration.\n" % HEAD[:12])
        seats, refused, errors = parse_seats(
            [bad, seat(1, "Daythread Reviewer 1", 82), seat(2, "Daythread Reviewer 2", 83)], HEAD)
        assert sorted(seats) == [1, 2] and refused and refused[0][0] == "81"

    @t
    def test_second_page_seats_counted():
        filler = [rv(9000 + i, "no declaration here", state="COMMENTED") for i in range(99)]
        pages = {
            1: [seat(1, "Daythread Reviewer 1", 91)] + filler,
            2: [seat(2, "Daythread Reviewer 2", 92)],
        }
        calls = []

        def fake(repo, pr, page, per_page):
            calls.append(page)
            return pages.get(page, [])

        reviews = enumerate_reviews("daythread", 1, fake)
        assert len(reviews) == 101 and calls == [1, 2], (len(reviews), calls)
        seats, refused, errors = parse_seats(reviews, HEAD)
        assert sorted(seats) == [1, 2] and not errors

    @t
    def test_review_enumeration_failure_fails_closed():
        def boom(repo, pr, page, per_page):
            raise EnumerationError("HTTP 500")
        try:
            enumerate_reviews("daythread", 1, boom)
        except EnumerationError:
            pass
        else:
            raise AssertionError("failure must raise, never return 0 seats")

        def notalist(repo, pr, page, per_page):
            return {"message": "Not Found"}
        try:
            enumerate_reviews("daythread", 1, notalist)
        except EnumerationError:
            pass
        else:
            raise AssertionError("non-array page must fail closed")

    @t
    def test_same_reviewer_string_twice_fails():
        seats, refused, errors = parse_seats(
            [seat(1, "Daythread Reviewer 1", 101), seat(2, "Daythread Reviewer 1", 102)], HEAD)
        assert errors and "share the same Reviewer string" in errors[0][1], errors

    @t
    def test_seat_declaration_with_other_sha_refused():
        seats, refused, errors = parse_seats(
            [seat(1, "Daythread Reviewer 1", 111),
             seat(2, "Daythread Reviewer 2", 112, sha="deadbeefcafe")], HEAD)
        assert len(seats) == 1 and refused and refused[0][0] == "112"
        assert "not " in refused[0][1]

    return tests


def cmd_selftest():
    tests = fixtures()
    failed = 0
    for fn in tests:
        try:
            fn()
        except AssertionError as exc:
            failed += 1
            print("FAIL %s: %s" % (fn.__name__, exc))
    print("%d/%d fixture tests passed" % (len(tests) - failed, len(tests)))
    return 1 if failed else 0


def main(argv):
    if len(argv) >= 1 and argv[0] == "seatcount" and len(argv) == 4:
        return cmd_seatcount(argv[1:])
    if len(argv) == 1 and argv[0] == "selftest":
        return cmd_selftest()
    print("usage: seatcheck.py seatcount <repo> <pr> <head> | seatcheck.py selftest")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

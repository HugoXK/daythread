# PLAYBOOK §11.17 draft — T3 seat declaration (daythread #322)

> Ready to apply to `/home/xuke/work/teams/PLAYBOOK.md`. Both target paths
> (`PLAYBOOK.md`, `bin/check-verdict.sh`) are outside the sandbox writable root
> for `daythread/wt/lead`; see the 06:30Z card.

## 11.17 A T3 seat is a declaration, not a label

On a `risk:T3` PR two seats must be declared at the head under test. A seat
counts only when the review body carries, at line start, exactly one

    Seat: <n> of 2

with ASCII digits and `n` in {1, 2}, plus a non-empty `Reviewer: <seat name>`
line. The declared seat name is the value up to the first `(`; the parenthetical
account is informational. A `Reviewer:` value equal to the review object's own
`user.login` is the shared account, not a seat.

`check-verdict.sh` fails closed: a body with no valid declaration (including a
gate review that says it is not one of the declared seats), an unparsable or
duplicated `Seat:` line, out-of-range numbers, a declaration contradicted by a
negation, two different `Reviewer:` strings claiming the same `n`, two counted
seats with the same `Reviewer:` string, or a `Verdict: PASS at <sha>` naming a
sha other than the tip is refused and reported by review id. There is no
`anon-<id>` fallback: an anonymous APPROVED body counts for nothing.

Valid:

    Verdict: PASS at c909f111a937...
    Seat: 1 of 2 (T3)
    Reviewer: Daythread Reviewer 1

Refused (`gate review does not declare a seat`):

    Verdict: PASS at c909f111a937...
    Reviewer: Daythread Review Lead (HugoXK-bot)
    Seat: Review Lead gate review (T3). This is not one of the two declared
    seats on this PR.

The merge receipt must quote both seat review ids, e.g.
`T3 seats at c909f111a937: 2 [1=daythread reviewer 1 (6205033351),
2=daythread review lead (6205054595)]`. The checker cannot verify the receipt;
that stays a written rule.

Structural limit, stated so it is not oversold: every reviewer shares the
`HugoXK-bot` login, so no text rule can prove account-level independence. This
section makes each seat an explicit, quotable claim and stops accidental
counting. It does not close the seat half of the problem — `#319` does.

## 11.16 cross-reference (one added line)

The Owner approval line is not a seat. Seat counting is defined in §11.17.

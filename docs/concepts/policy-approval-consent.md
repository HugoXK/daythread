# Policy, approval and consent

[Concepts index](README.md)

**Policy** answers one question per step: is this tool call `allow`, `ask`, or
`deny`? A request carries a risk tier (`read`, `write`, `external`,
`destructive`), tool, resource and context (including the step's taint).
Capability rules are glob-only; precedence is deny, then specificity, then
priority, then the lexicographically smallest rule id. Legacy
`policy.<risk>` settings compile into rules rather than bypassing them. An
evaluable failure refuses; it does not fall through to `allow`.

**Approval** is the user's decision on an `ask`. The approval row binds the
canonical plan text and its sha256 (`diff_hash`); if the plan changes after the
approver saw it, execution refuses and marks the approval stale. An approval is
consumed once.

**Consent** is a standing, scoped, expiring and revocable grant that lets a
capability reach a resource through a connector without asking each time. It
can only turn an `ask` into an `allow`: a `deny` always wins, an untrusted step
is never widened, and glob patterns are narrow (no bare `*`, no regex).

See [POLICY](../POLICY.md) for the full precedence and versioning contract,
and [CONNECTOR-SDK](../CONNECTOR-SDK.md) for OAuth and connector consent.

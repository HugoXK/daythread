## What changed

## Linked issue

Fixes #

## Risk

- [ ] R0 docs / comments
- [ ] R1 local behavior
- [ ] R2 runtime / storage / connectors
- [ ] R3 security / permissions / release

## Security review checklist (risk:T3 or security-path change)

Fill every box when this PR is `risk:T3` or touches `.github/workflows/` or a
security-critical module (`policy.py`, `sandbox.py`, `crypto.py`, `server.py`,
`oauth.py`, `sync.py`, `mcp_server.py`, `dlp.py`, `webhook.py`,
`migrations.py`, `scripts/release.py`). Otherwise write "N/A" and why.
Definitions live in `docs/THREAT-MODEL.md`; the checklist text is in
`docs/REVIEW.md`; CI fails a missing section, an unticked box, a placeholder
answer, or a waiver without owner and expiry.

- [ ] Boundary: B__ crossed; enforced at …
- [ ] Taint: untrusted source reaches … / not reachable, because …
- [ ] Policy and approval: no widened allow path; untrusted steps still need approval
- [ ] Secrets: none in diff/log/audit; `--redact` removes any token the test prints
- [ ] File and path handling: `O_EXCL`(+`O_NOFOLLOW`) at create; paths bounded
- [ ] Failure mode: fails closed on error/missing backend; skipped tests named
- [ ] Logging and audit: event written; ids/config only, no secrets or PII
- [ ] Tests: red at <base sha>, green at head; test id(s) …
- [ ] Supply chain: no new runtime dependency; workflow `uses:` noted if added
- [ ] Residual risk: none, issue #…, or a waiver naming owner and expiry (`docs/REVIEW.md` item 10)

## Evidence

Ran:

Not run:

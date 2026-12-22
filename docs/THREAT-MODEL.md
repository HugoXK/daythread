# Daythread threat model

Living document. Owner: Security seat. Reviewed quarterly and whenever a new
trust boundary is added (MCP sampling, CRDT sync, local model, notifications,
new connector). Assets, boundaries, adversaries, threats, mitigations and
**residual risk** below; gaps are listed as gaps. Not a claim of completeness
(no ISO 27005 certification, no pen-test vendor).

Related: `SECURITY.md` (invariants, reporting), `docs/REVIEW.md` (gates and the
T3 checklist), `docs/DESIGN.md` (architecture), `docs/security/attack-trees/`.

## 1. Assets

| # | Asset | Where | Why |
|---|---|---|---|
| A1 | Facts, memory, notes | `$DAYTHREAD_HOME/daythread.db` | Personal data; exfiltration is the primary impact |
| A2 | Ledger, audit log | `daythread.db` hash-chained tables | Tamper evidence of what ran |
| A3 | Approvals, consent | `daythread.db` | The gate between a plan and a side effect |
| A4 | API bearer token, CSRF secret | `$DAYTHREAD_HOME/api_token` (`0600`) | Local API authentication |
| A5 | Device master key, secret store | `$DAYTHREAD_HOME/keys/…` (`0600`), AES-256-GCM | Decrypts connector/OAuth secrets |
| A6 | OAuth tokens | encrypted under A5 | Account access if stolen |
| A7 | Sync bundles, backups | `$DAYTHREAD_HOME/backups/…`, export paths | AES-GCM authenticated; device-local secrets excluded |
| A8 | Connector/webhook/MCP content | DB rows, planner input, model context | Untrusted text that can carry injection |
| A9 | Workflow credentials, release key | Actions secrets; `.github/workflows/*` | Repo, release and org reach |
| A10 | Maintainer identities | `HugoXK` (write) / `HugoXK-bot` (review) | Author ≠ reviewer; PAT scopes are account-level |

## 2. Trust boundaries

| B | Boundary | Crossing points | Enforcement |
|---|---|---|---|
| B1 | Host/OS ↔ process | `$DAYTHREAD_HOME` (`0700`), `api_token` (`0600`), DB files; `server.py` startup mode check | Fail-closed chmod at startup; files owned by the invoking user |
| B2 | Process ↔ shell/tool | `sandbox.py` (bwrap, docker `--user`/`no-new-privileges`, `sandbox-exec`), `tool_runner.py` | Allowlist, timeout, path restriction; missing backend must refuse |
| B3 | Model output ↔ side effects | `planner.propose_plan` → `runtime.propose_plan` → `policy.evaluate` → approval → `execute` | Taint demotion to `ask`; approval object required; default `ask` |
| B4 | External content ↔ instructions | `connectors.py`, `webhook.py` (HMAC `compare_digest`), `mcp_server.py` (`--allow-write`), `dlp.py`, `net.py`, `outbound.py` (extracts MCP argument recipients: `to`/`cc`/`bcc`/`recipient`) | Taint into `policy.Request.context`; DLP; egress allowlist |
| B5 | Device ↔ relay/cloud | `sync.py` (AES-GCM), `relay.py` (`0600` spool), `oauth.py` (PKCE, loopback) | Authenticated bundles; no device secrets synced |
| B6 | Webview/UI ↔ local API | `server.py` (`127.0.0.1`, bearer + `compare_digest`, rate limit), `ui.py` (nonce CSP, CSRF) | Authenticated API; CSRF double-submit; CSP/frame/nosniff/no-referrer |
| B7 | Repo ↔ CI/runner | `.github/workflows/*` (`run:`, `uses:`, artifacts), PR code in `test` | `permissions:` declared; PR tokens read-only; SHA pinning gap R1 |
| B8 | Backups/exports ↔ at-rest secrecy | `backup.py` (checksum + redaction), `export.py`, `privacy.py` | Redaction before write; checksums; no plaintext device secrets |

## 3. Adversaries

| Adversary | Capability | Scope |
|---|---|---|
| Malicious content author | Controls text reaching model or tool arguments | In |
| Malicious connector/MCP | Controls responses; can propose actions | In |
| Abusive webhook sender | Can POST to the local API if reachable | In |
| Local malware / other user | Same-host files, may race paths | Partly |
| Stolen device or backup | Offline `$DAYTHREAD_HOME` access | In |
| Compromised relay/sync peer | Sees or alters relayed data | In |
| Supply-chain attacker | Alters code run in CI/release | Partly (R1) |
| Maintainer with the wrong token | Pushes/approves as the other identity | In |

## 4. STRIDE by boundary

| B | Spoofing | Tampering | Repudiation | Disclosure | DoS | Elevation |
|---|---|---|---|---|---|---|
| B1 | Local user acts as owner | Direct DB edits | Edits outside the ledger | Read DB/token on wrong modes | Fill disk | Symlink at create |
| B2 | Tool-name confusion | Command mutation by wrappers | Sandbox runs not separately audited | Env leakage | Fork bomb/timeout | Shell escape, root-in-container |
| B3 | Forged step/taint | Plan changed after approval | Approval object is the record | Plan text in logs | Approval flood | Untrusted step lands approved |
| B4 | Spoofed webhook source | Edited content (HMAC covers) | Webhook events stored | Exfil via connector | Payload size/rate | Content read as instruction |
| B5 | Relay impersonates device | Bundle tamper (AES-GCM fails) | Sync audited | Token theft from bundle | Sync loop | Hijack via relayed token |
| B6 | CSRF on `/ui` | Approve request mutation | Access log | Token in page only on opt-in (R2), cross-origin read | Request flood | Unauthenticated call |
| B7 | Action tag swapped | Workflow edited in PR | CI logs | Secrets in logs | Runner exhaustion | PR code with write token |
| B8 | Foreign backup | Checksum mismatch | Export provenance | Secrets in backup | Large export | Restore of attacker bundle |

## 5. Top attack trees

1. `01-connector-exfil.md` — exfiltration through a connector or MCP action
2. `02-approval-bypass.md` — side effect without human approval
3. `03-taint-downgrade.md` — untrusted content losing its label before execution
4. `04-sync-key-theft.md` — device key or OAuth token via sync/backup
5. `05-sandbox-escape.md` — escaping the shell sandbox into the host

## 6. Residual risks and waivers

| R | Risk | Owner | Status | Expiry |
|---|---|---|---|---|
| R1 | Actions by mutable tag (e.g. `actions/checkout@v4`), release key handling | Security | Open (`#236` closed, folded into post-thaw list) | 2027-03-01 |
| R2 | `/ui` hands the bearer token to the page (no HttpOnly session) | Security | Mitigated (`#15`): default `api.ui_embed_token=0`; the explicit opt-in retains the page/history exposure | 2027-03-01 |
| R3 | Runner error can leave a stale gate success | Security | Open (`#218`) | 2027-03-01 |
| R4 | Author admission is a name with a lifetime | Security | Open (`#196`) | 2027-03-01 |
| R5 | `resource` unset until `#54`; canonicalize before `fnmatch` then | Security | Open (`#54`) | 2027-03-01 |
| R6 | Non-string `resource`/`tool`/`capability`/context values leak a bare `TypeError` (fail-closed) | Security | Open (follow-up to `#162`) | 2027-03-01 |
| R7 | Model summary can lose provenance; the step label, not the text, is the control | Security | Open | 2027-03-01 |
| R8 | Device key is only as safe as the device; no hardware keystore | Security | Open | 2027-03-01 |
| R9 | Kernel/runtime sandbox bugs out of scope; `sandbox-exec` tests skip on Linux (named skip, never an allow) | Security | Open | 2027-03-01 |

Every residual entry carries an owner and an expiry date; the expiry is the next
quarterly review unless the risk is closed first. A waiver is valid only with an
owner and an expiry, written as `Waiver: owner=<name> expiry=YYYY-MM-DD` in the
PR checklist. A missing field is a failure, not a waiver.

## 7. Review cadence

- Quarterly: tabletop the five attack trees against `main`; record at least one
  real gap with an issue id; update this file.
- New boundary: the introducing PR updates §2/§4 in the same change, or security
  review blocks it.
- Stale sections are flagged in the quarterly review, not silently kept.

## 8. How reviewers use this

`docs/REVIEW.md` carries the mandatory T3 checklist; a diff touching a
security-critical path must fill it. `scripts/check_security_review.py` fails the
change when the section is missing or partial, and a waiver needs owner + expiry.

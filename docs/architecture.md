# Architecture

This page describes what is in this repository today: one Python 3.9+
standard-library process, a local SQLite home, and three ways to drive it
(`dt`, the local HTTP API/UI, and the MCP stdio server). [DESIGN.md](DESIGN.md)
is the wider product design narrative (Rust daemon, Cedar, hosted control
plane); this page traces one action through the shipped modules and maps each
crossing to the boundaries in [THREAT-MODEL.md](THREAT-MODEL.md).

## One diagram

```text
                          untrusted input                     trusted operator
  webhook / connector / MCP / web page                 CLI (dt) / local UI
        │            │            │                        │
        │ HMAC       │ DLP/egress │ stdio                  │ bearer + CSRF/CSP
        ▼            ▼            ▼                        ▼
 ┌──────────────────────── daythread process ──────────────────────────────┐
 │ connectors.py   webhook.py   mcp_server.py   server.py   (B4, B6)       │
 │        │             │            │               │                     │
 │        └─────────────┴─────┬──────┴───────────────┘                     │
 │                      taint.py: per-entity taint_sources                 │
 │                            │  unknown reference -> untrusted            │
 │                            ▼                                            │
 │  planner -> runtime.propose_plan -> policy.evaluate   (B3)            │
 │                            │ allow | ask | deny                         │
 │                            │ ask -> approvals.request (bind diff hash) │
 │                            │       consent.authorize (ask -> allow)    │
 │                            ▼                                            │
 │  runtime.execute_run -> sandbox.wrap_plan -> tool_runner (B2)          │
 │                            │ outbound.py / net.py egress guard (B4)    │
 │                            ▼                                            │
 │  ledger.append_event (global event chain)                               │
 │  ledger.append_step  (per-run step chain)                               │
 │                            │                                            │
 │  db.py: $DAYTHREAD_HOME/daythread.db, vault, api_token, keys (B1, B8)  │
 └─────────────────────────────────────────────────────────────────────────┘
        │ backups / sync bundles (AES-GCM, no device secrets)   │ egress
        ▼                                                         ▼
   backup.py / export.py / sync.py -> relay.py             net.py -> vetted host
   (B5, B8)                                                 (deny by default)
```

## Request path, step by step

1. **Entry.** Nothing in the core opens a socket unless a connector, webhook,
   MCP server, sync relay or remote model is configured. The local API listens
   on `127.0.0.1` and requires the bearer token in `$DAYTHREAD_HOME/api_token`
   (`0600`, created fail-closed by `server.ensure_token`); the web UI adds a
   nonce CSP and CSRF double-submit. Webhooks verify their HMAC with
   `hmac.compare_digest`; `mcp_server.py` is stdio-only and writes only with
   `--allow-write`.
2. **Taint.** External content is not instructions. `taint.py` records
   `taint_sources` (entity → untrusted → source event) and joins the declared
   run taint with every entity a step names. A reference it cannot resolve
   makes the step `untrusted` rather than trusting a broken row.
3. **Plan.** `runtime.propose_plan` validates and normalises the steps (via
   `planner`), computes per-step policy decisions, and stores the run with its
   plan text.
4. **Policy.** Each step becomes a `policy.Request`
   (`runtime.policy_request`) carrying tier, tool, resource and
   `context={"taint": ...}`. `policy.evaluate` answers `allow`, `ask` or
   `deny`; for capability rules the precedence is deny, then specificity, then
   priority, then the smallest rule id (see [POLICY.md](POLICY.md)). Untrusted
   input cannot carry an `allow` on a non-read step: it is demoted to `ask`.
5. **Approval and consent.** An `ask` records an approval row whose binding is
   the canonical plan text and its sha256 (`approvals.request`,
   `approvals.diff_hash`). A decision names the approver and the time;
   `runtime.execute_run` recomputes the hash and refuses with a stale approval
   when the plan changed after the approver saw it. A standing consent
   (`consent.py`) is scoped, expiring and revocable, and can only turn an
   `ask` into an `allow` — never override a `deny`, and never for an
   untrusted step.
6. **Execution.** `runtime.execute_run` claims the run, enforces timeouts and
   per-step temp directories, and wraps an isolated tool in
   `sandbox.wrap_plan` (bwrap, docker, sandbox-exec or landlock; see
   [SANDBOX.md](security/SANDBOX.md)). A selected backend that cannot enforce
   a declared profile refuses the spawn (`SandboxUnsupported`) instead of
   running wider than declared. Outbound targets are classified and dialled by
   `net.py` after `outbound.py`; egress is deny-by-default.
7. **Ledger.** Every state change appends to the global `events` hash chain
   (`ledger.append_event`) and every step to its run's `run_steps` chain
   (`ledger.append_step`), serialised so concurrent writers cannot fork the
   chain. `ledger.verify_run` (and `verify_run_detailed`, which recomputes
   the step chain and localises the first bad step) checks the links;
   checkpoints and anchors are verified separately through
   `ledger.verify_proof` and `ledger.verify_anchor`. Tampering breaks
   verification, and backups/exports carry the evidence out of the machine.
   The ledger is tamper-evident, not tamper-proof against a host root.

## Components and boundaries

| Layer | Modules | What it holds | Boundary |
| --- | --- | --- | --- |
| Home and storage | `db.py`, `migrations.py`, `crypto.py`, `privacy.py` | SQLite database, vault, `api_token`, keys; forward-only migrations | B1, B8 |
| Agent runtime | `runtime.py`, `planner.py`, `ledger.py`, `approvals.py`, `consent.py`, `policy.py`, `policy_store.py` | plans, runs, steps, decisions, approvals, hashes | B3 |
| Memory and evidence | `memory.py`, `evidence.py`, `extraction.py`, `entities.py`, `reindex.py` | facts, history, provenance, candidates, aliases, embeddings | — |
| Surfaces | `cli.py`, `server.py`, `ui.py`, `mcp_server.py`, `mcp.py` | `dt`, local HTTP API/UI, MCP stdio server | B6, B4 |
| Tools and isolation | `tool_runner.py`, `sandbox.py`, `sandbox_linux.py`, `sandbox_profile.py` | tool allowlist, child process spawning, confinement | B2 |
| External content and egress | `connectors.py`, `webhook.py`, `net.py`, `outbound.py`, `dlp.py`, `oauth.py`, `taint.py` | connector SDK, HMAC webhooks, egress guard, DLP, OAuth PKCE | B4 |
| Sync and backup | `sync.py`, `syncops.py`, `relay.py`, `backup.py`, `export.py` | encrypted bundles/deltas, relay transport, restorable backups | B5, B8 |
| Attention | `brief.py`, `proactivity.py`, `notify.py`, `scheduler.py`, `timers.py` | briefs, candidates, interrupt budget, scheduled work | — |
| Repo and CI | `.github/workflows/`, `scripts/`, `tests/` | test matrix, gates, release verification | B7 |

## Trust boundaries

The threat model numbers the boundaries; this is where each is enforced in the
shipped tree. See [THREAT-MODEL.md](THREAT-MODEL.md) for assets, adversaries
and residual risk.

| Boundary | Enforced by | Reference |
| --- | --- | --- |
| B1 host ↔ process | `server.ensure_token` (0600, fail-closed), `0700` home at server startup | [SECURITY.md](../SECURITY.md) |
| B2 process ↔ shell/tool | `sandbox.wrap_plan`, `runtime._run_isolated`, `SandboxUnsupported` refusals | [SANDBOX.md](security/SANDBOX.md) |
| B3 model output ↔ side effects | `runtime.propose_plan` → `policy.evaluate` → `approvals`/`consent` → `execute_run`; taint demotion | [POLICY.md](POLICY.md) |
| B4 external content ↔ instructions | `taint.py`, `connectors.py`, `webhook.py` HMAC, `dlp.py`, `outbound.py`, `net.py` | [CONNECTOR-SDK.md](CONNECTOR-SDK.md) |
| B5 device ↔ relay | `sync.py` authenticated AES-GCM bundles/deltas, `relay.py`, `oauth.py` PKCE | [SYNC.md](SYNC.md), [SYNC-STATE-MACHINE.md](SYNC-STATE-MACHINE.md) |
| B6 UI ↔ local API | `server.py` bearer + `hmac.compare_digest`, CSRF double-submit, `ui.py` nonce CSP | [API.md](API.md), [UI.md](UI.md) |
| B7 repo ↔ CI | `.github/workflows/*` declared `permissions:`, read-only PR tokens, `scripts/check_*.py` | [REVIEW.md](REVIEW.md) |
| B8 backups/exports ↔ at-rest secrecy | `backup.py` checksums and redaction, `export.py` | [CLI.md](CLI.md), [COMPLIANCE.md](COMPLIANCE.md) |

## Failure posture

- **Nothing silent widens.** An unknown entity reference is `untrusted`; a
  sandbox backend that cannot express a declared profile refuses the spawn;
  a plan that changed after approval is refused as stale; a `deny` always
  wins — standing consent is only consulted for an `ask`.
- **Fail closed on broken policy.** [`POLICY.md`](POLICY.md) §3 names the three
  points where an unevaluable rule refuses instead of falling through to
  `allow`.
- **Reversible by default.** Checkpoints, step retries and resume live in
  `runtime.py`; replay and dry-run rules are in [REPLAY.md](REPLAY.md).
- **The core does not reach the network.** Connectors, webhooks, MCP, sync and
  remote models are opt-in, and every HTTP(S) call goes through `net.py`.

## Where to go next

| You want to | Read |
| --- | --- |
| the vocabulary | [Concepts](concepts/README.md) |
| a working example | [Quickstart](quickstart.md), [Recipes](RECIPES.md) |
| every command and flag | [CLI](CLI.md) |
| failures by error code | [Troubleshooting](TROUBLESHOOTING.md) |

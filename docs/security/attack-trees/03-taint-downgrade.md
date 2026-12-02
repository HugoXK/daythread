# Attack tree — taint downgrade

Boundary B4 (external content ↔ instructions).
Goal: content from a connector, webhook, MCP response or import executes as
trusted, skipping the approval demotion.

```
Untrusted content runs as trusted
├── Lose the label on the way in
│   ├── ingest stores a result untainted                    → single ingest path [M1]
│   └── imported file / synced bundle treated as trusted    → taint on import [M2]
├── Launder through a trusted surface
│   ├── copy text into a user-approved plan step            → taint propagates [M3]
│   ├── model summarises it, summary treated as trusted     → step carries label [M3]
│   └── round-trip through DB/export/reload                 → taint column [M2]
└── Downgrade after the fact
    ├── caller passes taint="trusted" for content           → value check + audit [M4]
    └── unknown taint value accepted                        → ValueError [M4]
```

Mitigations: M1 webhook/connector ingest are the only writers of external rows;
M2 taint stored with the row and carried on import; M3
`runtime.propose_plan` threads taint into `policy.Request.context` and the audit
event, and `execute` re-checks it; M4 only `trusted`/`untrusted` accepted, else
`ValueError`.

Tests: `test_runtime.py` (untrusted → ask, audit carries taint),
`test_webhook.py`, `test_connectors.py`. Residual: R7 (the model can lose
provenance inside a summary; the step label, not the text, is the control);
owner Security, expiry 2027-03-01 — see `THREAT-MODEL.md` §6.

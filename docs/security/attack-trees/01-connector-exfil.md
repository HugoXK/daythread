# Attack tree — exfiltration through a connector or MCP action

Boundary B4 (external content ↔ instructions) / B3 (plan → execution).
Goal: move A1/A8 data to an attacker-controlled host.

```
Exfiltrate
├── Put data in an argument
│   ├── DB facts copied into a tool argument              → request built from spec [M1]
│   ├── connector text copied into a URL/query            → taint + DLP [M2]
│   └── ... into a mail body / upload                     → approval + DLP [M3]
└── Pick the destination
    ├── allowlisted corporate host                        → allowlist [M4]
    ├── attacker host added to the allowlist              → config-write approval [M5]
    └── public host without allowlist                     → plaintext gate [M4]
```

Mitigations: M1 `runtime` builds one `policy.Request` per step from the tool
spec; M2 untrusted content keeps `taint=untrusted` into policy and audit, and
`dlp.py` scans outbound text; M3 external/destructive steps need approval;
M4 `net.py`/`outbound.py` allowlist, plaintext gate, private-address refusal;
M5 allowlist edits are approved configuration writes.

Tests: `test_runtime.py` (taint → ask), `test_dlp.py`, `test_net.py`,
`test_outbound.py`. The outbound/DLP safety bench is `scripts/bench_outbound_dlp.py`.
Residual: R5 (`resource` unset), R6 (non-string dimension fails closed with a bare
`TypeError`) — see `THREAT-MODEL.md` §6.

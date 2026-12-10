# Attack tree — approval bypass

Boundary B3 (model output ↔ side effects).
Goal: run an external or destructive step with no recorded approval.

```
Act without approval
├── Step is not gated
│   ├── risk tier mislabelled on a tool spec              → spec review [M1]
│   ├── untrusted content proposed as trusted             → taint demotion [M2]
│   └── approval state forced true                        → policy tests [M3]
├── Gate answers allow when it should not
│   ├── rule from attacker-controlled data                → legacy-only compile [M4]
│   └── unknown decision treated as allow                 → default `ask` [M5]
└── Reuse a stale approval
    ├── approval bound to another plan hash               → hash check [M6]
    └── expired approval replayed                         → expiry [M7]
```

Mitigations: M1 validated `policy.Rule`/tool spec; M2 taint demotion in
`runtime.propose_plan`; M3 approval gate (`test_runtime.py`); M4
`policy.load_policy()`/`compile_legacy()` only, persisted rule docs not loaded;
M5 `DEFAULT_DECISION` is `ask`; M6 plan/step hash in the approval object;
M7 approval expiry.

Residual: R3 (runner error can leave a stale gate success, `#218`), R4 (author
admission is a name with a lifetime, `#196`).

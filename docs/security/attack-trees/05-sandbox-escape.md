# Attack tree — sandbox escape

Boundary B2 (Daythread process ↔ shell/tool subprocess).
Goal: run unlisted code, as another user, or reach the network when the profile
says local-only.

```
Escape the sandbox
├── Run what is not allowed
│   ├── inject metacharacters into an allowed command     → argv, no shell [M1]
│   ├── path-traverse out of the allowed root             → path restriction [M2]
│   └── allowed binary with attacker-chosen arguments     → spec validation [M3]
├── Weaken the sandbox
│   ├── docker runs as root and writes the home           → --user [M4]
│   ├── extra privileges in the container                 → no-new-privileges [M4]
│   ├── bwrap profile mounts too much                     → profile tests [M5]
│   └── backend missing → fail open                       → refuse, not allow [M6]
└── After execution
    └── setuid/root-owned file, or network from a none-profile  → caller-uid + netns [M4]
```

Mitigations: M1 argv lists, no `shell=True`; M2 paths resolved and restricted to
the run workspace; M3 tool specs validated against the allowlist; M4 docker argv
carries `--user <uid>:<gid>`, `--security-opt no-new-privileges`, isolated
`HOME`, `-e USER`, network namespace; M5 bwrap profile asserted in
`test_sandbox.py`; M6 absent/unknown backend raises `ValidationError`.

Tests: `test_sandbox.py`, including `test_docker_runs_as_the_caller_user`
(`tests/test_sandbox.py:157`) and
`test_docker_wrap_withholds_root_and_privilege_escalation` from `#129`.
Residual: R9 (kernel/runtime bugs out of scope; `sandbox-exec` tests skip on
Linux — skip is named, never an allow); owner Security, expiry 2027-03-01 —
see `THREAT-MODEL.md` §6.

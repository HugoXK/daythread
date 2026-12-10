# Attack tree — sync key theft

Boundary B5 (device ↔ relay/cloud) / B1 (host ↔ process).
Goal: obtain the device master key or an OAuth token, or forge a bundle the peer
accepts.

```
Steal keys or forge bundles
├── Read them from disk
│   ├── loose mode on key/API-token files                → 0600 + startup fix [M1]
│   ├── backup/export carries key or plaintext token     → exclusion + redaction [M2]
│   └── temp/snapshot left behind with looser mode       → O_EXCL/O_NOFOLLOW [M3]
├── Get them through the relay
│   ├── unencrypted token visible in a bundle            → AES-GCM, no device secrets [M4]
│   └── replay or swap a bundle                          → authenticated bundle fails [M4]
└── Forge a bundle the peer accepts
    ├── guessable key material                           → key generation [M5]
    └── token used without PKCE/state                    → PKCE + state + loopback [M6]
```

Mitigations: M1 `server.py` enforces `0700`/`0600` at startup and fails closed;
M2 `backup.py` excludes device-local secrets and redacts env; M3
`migrations.py` snapshots use `O_EXCL`/`O_NOFOLLOW`, inode and mode verified
(`#203` closed); M4 `sync.py` AES-GCM authenticated bundles; M5 `crypto.py`
`0600` + `O_EXCL`; M6 `oauth.py` code + PKCE, `state`, loopback callback.

Tests: `test_backup.py`, `test_sync.py`, `test_crypto.py`, `test_oauth.py`,
`test_migration_engine.py`. Residual: R8 (the key is only as safe as the device;
no hardware keystore); owner Security, expiry 2027-03-01 — see
`THREAT-MODEL.md` §6.

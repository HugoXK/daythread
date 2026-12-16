# Concepts

The vocabulary Daythread uses, in the order a user meets it. Each entry is a
short, checkable summary with a pointer to the reference page that owns the
details.

- [Facts and evidence](facts-and-evidence.md) — typed, timestamped statements with provenance; values are superseded, never overwritten, and deletes are tombstones.
- [Runs and steps](runs-and-steps.md) — validated plans become runs; steps execute one at a time or as a DAG, with checkpoints, retries and a hashed ledger.
- [Policy, approval and consent](policy-approval-consent.md) — every step is allowed, asked or denied; approvals bind the plan hash and consent only narrows `ask` to `allow`.
- [Ledger](ledger.md) — two append-only hash chains, tamper-evident and verified by `dt doctor` and `dt audit`.
- [Memory lifecycle](memory-lifecycle.md) — active, superseded, deleted and archived facts, reclassification, and optional semantic reindexing.
- [Sync, relay and backup](sync-relay-backup.md) — encrypted v2 delta and v1 full sync bundles, an opaque relay, and local checksummed backups.
- [Proactivity and briefs](proactivity-and-briefs.md) — signals become candidates under an interrupt budget; briefs summarise local state and never send.
- [Connectors and MCP](connectors-and-mcp.md) — untrusted connector content, the outbound egress guard, and MCP in both directions.

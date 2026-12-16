# Ledger

[Concepts index](README.md)

The **ledger** is the append-only audit record. It has two hash chains: a global
`events` chain for every state change and a per-run `run_steps` chain for each
step, both serialised so concurrent writers cannot fork a chain. Each row
carries `prev_hash` and `hash`; `ledger.verify_run` recomputes a run's step
chain and `verify_run_detailed` recomputes it and localises the first bad step.
Checkpoints and anchors are verified separately through `ledger.verify_proof`
and `ledger.verify_anchor`. The design goal is
**tamper-evidence** — edits outside the ledger, or a rewritten row, break
verification and are visible in `dt doctor` and `dt audit`. It is not
tamper-proof against a host root, which is the threat model's residual risk.

See [REPLAY](../REPLAY.md) and `docs/DESIGN.md` §5 for the schema.

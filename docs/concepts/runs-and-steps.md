# Runs and steps

[Concepts index](README.md)

A **plan** is an ordered set of tool steps proposed by the planner or by a
caller (`runtime.propose_plan`). Steps are validated and normalised before they
become a **run**; the run stores the canonical plan text and its hash, plus
state, checkpoints and budget. **Steps** execute one at a time (or as a DAG with
parallel branches where independent), with retries, timeouts, per-step temp
directories and resume from a checkpoint. The run ledger records each step's
payload and hash. Execution is separated from proposal: nothing runs as a side
effect of proposing a plan.

See [CLI](../CLI.md) for `dt plan`, `dt show`, `dt runs` and `dt approve`, and
[REPLAY](../REPLAY.md) for inspect/dry-run replay.

# Troubleshooting

What a failure means and what to run next. Every entry is keyed by something
you can copy out of your terminal: a `code:` line, a check named in
`docs/CLI.md`, or a message from the CLI. Each one ends with the command that
resolves it, and the commands live in [`docs/RECIPES.md`](RECIPES.md).

Start with the shape of a failure. It is one `error:` line, a stable `code`, the
category and whether a retry can help, a `next:` sentence, and a `trace:` id —
see [the errors section of `docs/CLI.md`](CLI.md#errors). The exit status names
the family, not merely the fact of failure: `0` success, `1` a handled failure
with no more specific family, and `2`–`8` from the taxonomy — `2` usage, `3` not
found, `4` conflict, `5` policy or auth, `6` budget, `7` external, `8` internal.
[The exit-code table in `docs/CLI.md`](CLI.md#exit-codes) owns that list, so
`if ! dt …; then` tells you *that* it failed, and `$?` or the `code:` line tells
you which branch to take.

Two rules before any of the entries below:

- `code: <something> (… retryable=true)` is worth retrying once. `retryable=false`
  never is: the same call returns the same refusal until the input or the state
  changes.
- `trace:` is the only thing to attach when you report a bug. It identifies the
  audit row, and the same failure in another shell carries a different one.

## `not_found` — the id is not in this home

```
error: sync conflict not found: deadbeefcafe
code: not_found (usage, retryable=false)
next: Check the identifier or path; `dt --help` lists the objects that exist.
```

The command exits `3` — the `not_found` family, not the generic handled-failure
`1` — so a wrapper that lumps every non-zero status together will retry a typo
or report a missing id as an outage.

Every id-taking command resolves against **this** `DAYTHREAD_HOME`. The
commonest cause is a shell pointed at a different data directory than the one
that produced the id (`dt runs` in one terminal, `dt approve` in another with a
`DAYTHREAD_HOME` override). `dt db status` prints the schema version and registry
for whichever home the shell points at, so run it in the same shell; the path
itself is `$DAYTHREAD_HOME` when set, and the default data directory otherwise.
Then re-read the list (`dt runs`, `dt sync conflicts --all`, `dt fact list`)
instead of pasting the id again.

## `validation_error` — an input the tool refuses

```
error: markdown import needs a directory: vault/people.md
code: validation_error (usage, retryable=false)
```

This is the catch-all for shape, not permission: a missing required flag, two
mutually exclusive paths, a path that is not a directory where a directory is
required. The `error:` line names the input and the value. `dt fact import` is
the one that catches people twice — Markdown imports want the **vault root
directory**, while a JSON import wants a **file**, and `--format` picks the mode
explicitly when the suffix is not `.json`. Recipe 3 does both.

## `approval_stale` — the plan changed after you looked

```
code: approval_stale (conflict, retryable=false)
next: Re-read the run and approve the new diff: the plan changed after the approval was recorded.
```

Approving is bound to the `diff_hash` you were shown, not to the run id. If the
run's plan changed between the moment you read it and the moment you approved —
a policy edit, a connector refresh, a different argument — the approval is
refused instead of executing a plan nobody reviewed. That is the feature. Run
`dt show <id>` (or `dt --json runs`) again, read the new `diff_hash`, and
approve that. Never "fix" it by removing the plan and re-proposing: the audit
trail is the product here.

## `sync_conflict_stale` — someone moved the row under you

```
code: sync_conflict_stale (conflict, retryable=false)
next: Re-read the sync conflict and retry with the entity's current version; a stale resolve wrote nothing.
```

`dt sync conflicts resolve` takes `--expected-local-version`, the
`local_version` the row showed when you read it. If the entity changed since
then, the resolve is refused and **writes nothing** — no half-applied side. Re-read
`dt sync conflicts --all --json`, take the new `local_version`, and pass it.
Recipe 4 walks the read side; the error path there (`sync conflict not found`,
exit `3`) is the same fence, one step earlier.

## `sync_conflict_locked` — the value is sensitive

```
code: sync_conflict_locked (policy, retryable=false)
next: Re-read the conflict with the sensitive opt-in (`--include-sensitive`) only if you mean to see and overwrite that value.
```

A conflict whose value is `secret` or `health` is withheld rather than displayed,
and resolving it needs `--include-sensitive` on both the read and the write.
Decide deliberately: the opt-in is per-invocation, nothing remembers it, and the
audit row records that the sensitive form was used.

Two neighbours worth knowing: `sync_conflict_gone` means the entity was erased or
the row was already resolved (`--all` lists both planes, so re-read and pick a
row that is still open), and `sync_conflict_tombstoned` means you asked for
`keep_remote` on a locally deleted row, which would resurrect it — close it with
`--mode keep_local` so the peer converges on the deletion.

## `ledger_corrupt` — a step's chain does not verify

```
code: ledger_corrupt (internal, retryable=false)
next: Restore with `dt backup --out <dir>`, then replace the current ledger with `dt restore <file> --replace`; a corrupted step cannot be replayed.
```

`dt ledger <id> --verify` recomputes the hash chain; it exits non-zero and stops
at the first bad row rather than printing a partial chain. The same check runs
inside `dt audit --verify`, which prints `audit chain OK: <n> row(s), <m>
checkpoint(s)` when the whole chain is intact. Corruption is not repaired by
editing rows — the ledger is the evidence, so you restore the database from the
archive `dt backup --out <dir>` wrote, with `dt restore <file> --replace
--verify`, and accept the loss of the steps after it. If the chain fails on a
file you did not move, stop and report it with the run id and the first bad
row's index; that is a defect, not a user error.

## `recording_error` — a stored response could not be redacted or written

```
code: recording_error (internal, retryable=false)
next: Inspect the run step named in the detail; the response could not be redacted or stored, so replay reports a missing recording instead of using it.
```

Replay reads recordings; a step whose response could not be redacted is stored
as missing instead of storing the unredacted bytes. The run itself may still be
fine. `dt run show <id>` names the step that has no recording, and the
detail on the error names it too. Do not re-run the step to "fill in" the
recording: the point is that the bytes were refused, and a fresh run gets a fresh
recording. The replay contract is in [`docs/REPLAY.md`](REPLAY.md); its CLI
surface (`dt run replay`) is not shipped yet.

## `egress_denied` — the network policy said no

```
code: egress_denied (policy, retryable=false)
next: Add the host to the network policy with `dt net allowlist add <host>` if it is intended.
```

The core is offline; a connector or a tool that reaches a host does it through
the allow-list, and an unlisted host is refused before a socket is opened. The
`error:` line names the host. `dt net allowlist ls` shows what is allowed, and
`dt net allowlist add <host>` is a deliberate, audited edit — check the host is
the one you expect (a redirect can name a different host than the URL you typed)
and do not widen to a wildcard. The `next:` line above is the taxonomy's own
wording, copied verbatim from `daythread/errors.py`.

## `breaker_open` — an upstream failed enough times to be tripped

```
code: breaker_open (network, retryable=true)
next: Wait for the probe window or `dt breaker reset <key>` after the upstream recovers.
```

This is `retryable=true` and the retry is time, not effort: the breaker probes
after its window and closes on its own. Reset it by hand only once the upstream
is known to be healthy — `dt breaker reset <key>` reopens the path immediately and
the key is in the `error:` line, so a reset before the upstream recovered just
trips it again with one more failed request on the audit trail.

## `budget_exceeded` — the run's allowance is spent

```
code: budget_exceeded (budget, retryable=false)
next: Raise the budget for this run or wait for the window to reset, then retry.
```

The charge is measured, not claimed: `tokens`, `cost_usd` and `egress_bytes`
each have a cap, and the refusal names the dimension and the allowance. A
pre-step estimate denial refuses the step before it runs; an in-step kill stops
a step that had already started. Neither is a crash, and both are audit rows. If
the same run keeps hitting the cap at the same step, the estimate is wrong —
raise the cap for that step rather than retrying, and note the step in the
issue: an estimate that is low by a factor is a bug in the estimator, not in
your budget.

## `policy_denied` — a rule refused the action

```
code: policy_denied (policy, retryable=false)
next: Review the policy rule that refused this action and change it deliberately.
```

The `error:` line names the rule. `dt policy explain` shows the active version and
why a given context matched (or did not), and the active policy is whichever
version was last activated with `dt policy import` — editing the file on disk
changes nothing until you activate it. Do not relax a deny to get unblocked: if a
write was refused, the interesting question is why the plan proposed it.

## `notifications` exited 1 — the OS never showed it

`dt notifications send` exits `1` when the delivery failed, and `dt notifications
flush` exits `1` if **any** row failed. The row keeps `attempts` and a redacted
`last_error`, and a third failure moves it to `dead_letter`, which is terminal —
create a new notification after fixing the adapter instead of flushing the old
one. On Linux the native transport tries `notify-send` first and falls back to
`busctl` (user bus, `org.freedesktop.Notifications.Notify`); when neither binary
exists the refusal names both and `--adapter command --command PATH`. `last_error` distinguishes the cases: `adapter exited N` means the adapter
ran and refused (with `--preview` its output is never persisted, so no brief text
can leak into the column), a timeout stores the timeout, and `adapter output
could not be decoded` means the adapter printed bytes that are not text in the
locale's encoding. Set `PYTHONUTF8=1` or fix the adapter's output encoding in
that case. See
[`docs/CLI.md`](CLI.md#proactivity-scheduler-webhooks) for the
claim-before-send and takeover rules.

## Backup chain restore failed — a parent is missing or does not match

```
code: backup_error (internal, retryable=false)
next: Check the backup path and free space, then run `dt backup --out <dir>` again.
```

An incremental backup (`daythread.backup.inc.v1`) carries only changes from the
file in `parent.file`; its parent may also be incremental. `load_backup` walks
the chain from the head and verifies every link before restore or drill, so a
missing or altered file refuses the whole head. Keep the full backup and every
child in the same directory under the basenames recorded in each child; moving
or renaming a chain breaks it.

Chain errors are refused rather than partially restored:
- `invalid parent reference: <name>` — `parent.file` is not a plain basename (`/`, `\`, `.`, `..`); `missing parent backup: <file>` names a parent not beside the child.
- `parent backup checksum mismatch` — the parent's raw payload differs from the checksum bound by the child.
- `invalid parent backup format` or `parent backup schema version mismatch` — the parent is neither full nor incremental, or its schema differs from the child.
- `backup chain is too deep` — the chain has more than 64 files (full plus children).
- `incremental chain is inconsistent: <table>` — a diff does not apply (missing or duplicate pk, mismatched primary keys).
- `backup checksum mismatch`, `backup signature mismatch`, `backup is signed; provide the daythread home to verify`, `encrypted backup requires a passphrase`, `invalid backup payload`, `unsupported backup format` — any link failed the usual envelope checks; verify with the same home and passphrase.
- Creation refuses `backup schema version mismatch: parent v<X>, current v<Y>` or `parent backup must be in the same directory as the incremental backup` (`out_dir` elsewhere).

`create_incremental_backup(..., parent=<missing path>)` is the only fallback: it
writes a full backup and returns `kind: "full"` with a warning naming the missing
parent and the full backup (plus a `backup.created` audit row); `parent=None`
writes a full backup with no warning. An existing but unreadable, tampered or
wrong-schema parent raises and writes nothing.

The CLI `create --kind incremental` form of `dt backup` stays with S6; the library
path creates chains. `dt restore <file>`, `--verify` and `--drill` accept a chain head
unchanged and restore, verify or drill the whole chain from that one file.

## Backup chunks are missing or corrupt

```
code: backup_error (internal, retryable=false)
next: Check the backup path and free space, then run `dt backup --out <dir>` again.
```

A chunked backup (`daythread.backup.chunked.v1`) is a manifest
`daythread-<stamp>-chunked.json` plus content-addressed chunk files under
`<home>/backups/chunks/<hash[:2]>/<hash>`. Keep the manifest and its chunk store
together and run `dt restore <manifest> --verify` from the same home. The
manifest binds the reassembled payload by checksum and every chunk is verified
by name and size, so a missing or damaged chunk refuses the whole load before
any row is restored:

- `invalid chunked backup manifest: <reason>` — the manifest is malformed, has a non-contiguous chunk index or table order, an unknown table, a non-hex hash, or chunk row counts that do not match `counts`.
- `missing backup chunk: <hash>` — the chunk file is absent because the manifest was moved or the chunk store was deleted or trimmed.
- `corrupt backup chunk: <hash>` — the chunk file is unreadable, its length or sha256 differs from the manifest, or its bytes do not decode to the recorded `row_count` row objects.
- `backup checksum mismatch` — the reassembled payload does not match the manifest's `payload_checksum` (tampering or a modified manifest).

`load_backup` without the home refuses a chunked manifest, so copy the whole
store; keeping only the manifest leaves every chunk missing.

`verify_backup_chunks(conn, home)` is the library check in this slice (no new
CLI command): it reads every complete run's chunks and lists missing or corrupt
hashes with the runs that reference them. `prune_backup_runs(conn, home,
keep=...)` removes only chunks whose reference count is zero across the
remaining `backup_chunks` rows, so a chunk shared by another run stays on disk
for that run's restore or drill.

## When none of the above matches

Run `dt doctor` first — it checks the data directory, the schema version, and
the optional pieces, and it prints what it found instead of a bare failure. If
the failure survives that, the report that gets fixed fastest carries: the
command, the full `error:`/`code:`/`trace:` block, `dt db status` output, and
whether a second run reproduces it. Do not attach the database itself; the trace
id points at the audit row.

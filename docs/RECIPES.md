# Recipes

Five things people actually do with Daythread, each with the exact commands and
the output they produce. Every runnable `sh` block below is executed by
`tests/test_docs.py` in a throwaway home with no network — every socket connect
and name lookup in the block's interpreter raises, so the promise is enforced —
and one block is skipped by design; a command that stops working fails CI, not
your terminal.

How the blocks are run:

- the home is a fresh temporary directory; `DAYTHREAD_HOME` points at it, so
  nothing touches your real database;
- `dt` is shimmed to `python3 -m daythread`, so a checkout works without an
  install. If `dt` is not on your `PATH`, use `python3 -m daythread` in its
  place — every other word stays the same;
- `LC_ALL=C` and `TMPDIR` are pinned, and the block runs under
  `bash -euo pipefail`, which means a block only passes when every command
  exits `0`;
- a block whose first line is `# not run: <reason>` is skipped, and printing the
  reason is the whole obligation. Five of the six blocks run; the `#129`
  double-home recipe is skipped by design, not because the command is broken.

For the flag-by-flag reference see [`docs/CLI.md`](CLI.md); for exit codes see
the last section of that file; for failures see
[`docs/TROUBLESHOOTING.md`](TROUBLESHOOTING.md).

## Recipe 1 — a throwaway home, one run start to finish

The fastest way to see the shape of the product: initialize, let the demo write
its four runs, then approve the one that is waiting for a human.

```sh
dt init
dt demo
run=$(dt --json runs | python3 -c 'import json, sys; print([r["id"] for r in json.load(sys.stdin) if r["state"] == "pending_approval"][0])')
dt approve "$run"
dt ledger "$run" --verify
```

`dt init` prints `initialized <path> (schema v<n>)`; the version is the one
your build carries, not a constant in this document. `dt demo` ends with the line
`Approve with: dt approve <id>` and re-running it does not create a second copy
of the demo data. `dt --json runs` returns an array whose objects carry `id`,
`state`, `intent` and `tool` — there is no `status` key, so wait on `state`.

`dt approve` executes the run and prints the step timeline, ending with the
`dt undo <id>` and `dt ledger <id> --verify` lines you can run next. The
approval it records is bound to the run's `diff_hash`: approving a run whose
plan changed in the meantime refuses with `approval_stale` instead of executing
the new plan (see [`docs/TROUBLESHOOTING.md`](TROUBLESHOOTING.md#approval_stale--the-plan-changed-after-you-looked)).

## Recipe 2 — export the audit trail and prove it is intact

```sh
dt init
dt demo > /dev/null
dt audit --verify
dt audit export --format jsonl --out audit.jsonl
dt audit --verify
python3 -c 'import json; rows = [line for line in open("audit.jsonl", encoding="utf-8") if line.strip()]; [json.loads(row) for row in rows]; print(len(rows), "rows parse as JSON")'
```

`dt audit --verify` recomputes the hash chain and stops at the first bad row; a
clean chain prints `audit chain OK: <n> row(s), <m> checkpoint(s) (<t> ms)` and
exits `0`. `dt audit export` writes the JSONL file and prints the row count with
the file's `sha256`, which is what you compare against a copy taken elsewhere —
the export is a file you can hand to an auditor, and the digest is how they know
it is the same file.

`audit.jsonl` is derived data: it is not committed and belongs in `.gitignore`
if you keep it inside a repository.

## Recipe 3 — import a Markdown vault, first as a dry run

```sh
dt init
mkdir -p vault
printf '# People\n\n- Maya prefers email over chat.\n- Sam owns the migration.\n' > vault/people.md
dt fact import vault --format markdown --dry-run
dt fact import vault --format markdown
dt fact list
```

`--dry-run` prints `would import 2 new, 0 updated, 0 skipped, 1 conflict(s) from
1 file(s)` and writes nothing; removing the flag repeats the same line with
`imported` and only then does the count change. Read the conflict count before
you drop the flag: an import that disagrees with a fact you already have records
a cluster for `dt fact conflicts` instead of overwriting, which is the point of
doing it twice.

Two things about `--dry-run` are worth knowing here:

- both import formats honour it. A JSON import prints `would import 1 fact(s)`
  and writes nothing, the same contract as the Markdown line above; only the
  count line differs between the two;
- the path must be a **directory** for Markdown (the vault root). Pointing it at
  a single `.md` file refuses with `markdown import needs a directory`.

## Recipe 4 — read a sync conflict, then resolve it

The read half runs anywhere, including a home that has never synced:

```sh
dt init
dt demo > /dev/null
dt sync status --json
dt sync conflicts --all --json
dt sync conflicts resolve deadbeefcafe --mode keep_local --expected-local-version 1 || true
```

`dt sync status --json` reports the per-entity version and the push cursor
alongside `conflicts` and `erased`. `dt sync conflicts --all --json` returns an
array — `[]` on a home with nothing to reconcile, which is the common case.

The last line is the error path on purpose: resolving an id that does not exist
exits `3` — `not_found` is its own family, not the generic handled-failure `1` —
and prints

```
error: sync conflict not found: deadbeefcafe
code: not_found (usage, retryable=false)
```

The `|| true` is there so the block keeps going under `bash -e`; do not copy it
into a script that needs to notice the failure — branch on the `3` (or on the
`code:` line) instead.

The write half cannot run on a fresh home, because it needs a conflict row that
only two divergent devices can produce:

```sh
# not run: a conflict row exists only after two homes edited the same fact
# concurrently, so a single throwaway home has no id or local_version to pass.
# Reproduce it with two homes: `dt sync export --out DIR` on one and
# `dt sync import DIR/*.json` on the other after each has edited the same fact.
dt sync conflicts --all --show-payload --json
dt sync conflicts resolve <conflict-id> --mode keep_local --expected-local-version <local_version>
```

`--expected-local-version` is the `local_version` the row showed when you read
it, and it is a fence, not a formality: if the entity moved since, the resolve is
refused with `sync_conflict_stale` and **writes nothing**, so you re-read and
retry rather than guessing. `--mode keep_local` keeps your side and pushes the
deletion or value to the peer; `--mode keep_remote` takes theirs. A conflict
whose value is `secret` or `health` is locked until you pass
`--include-sensitive`, and `keep_remote` on a locally deleted row is refused with
`sync_conflict_tombstoned` because it would resurrect it.

## Recipe 5 — import structured facts and search them

```sh
dt init
cat > facts.json <<'EOF'
{"facts": [{"subject_type": "person", "subject_id": "maya", "predicate": "prefers", "object": "email over chat", "confidence": 0.9, "tags": ["comms"]}]}
EOF
dt fact import facts.json --format json
dt fact search email
```

The JSON shape is `{"facts": [...]}` with `subject_type`, `subject_id`,
`predicate` and `object` required per item; `confidence` defaults to `0.8`,
`sensitivity` to `normal`, and `created_by` to `import`. Import prints
`imported 1 fact(s)`.

`dt fact search` is a deterministic ranker, not a language model: the same query
against the same home returns the same order, which is what makes it safe to put
in a script. Add `--explain --json` to see the score breakdown, and
`--include-sensitive` if you mean to see `secret`/`health` facts — they are
hidden otherwise.

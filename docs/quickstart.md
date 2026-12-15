# Quickstart

Ten minutes from an empty machine to a brief you can read, entirely offline:
the `echo` model, a throwaway data directory, no account and no key. Blocks
marked `docs:run` are executed by CI against a fresh home
(`python3 scripts/check_docs.py`), so a command that stops working here fails
the build instead of misleading you.

## 1. Install

Daythread is pure Python 3.9+ with no required third-party dependency: from a
checkout `python3 -m pip install -e .`, or `pipx install daythread` for a
command you keep. Both give you `dt`; `python3 -m daythread` is the same
program when you would rather not install anything.

## 2. Give it a home

The data directory defaults to `~/.daythread` and is chosen per shell with
`DAYTHREAD_HOME`, so a throwaway directory keeps a tutorial away from real
data:

```sh docs:run
export DAYTHREAD_HOME="${DAYTHREAD_HOME:-$PWD/quickstart-home}"
dt init
dt db status
```

`dt init` creates the SQLite database and applies every schema migration,
printing the schema version it reached; `dt db status` must print the same
version, or you are in a different home than you think (see
[Troubleshooting](TROUBLESHOOTING.md)).

## 3. Remember one fact

Facts are typed, timestamped, and every write is audited:

```sh docs:run
dt fact add --type project --subject daythread \
  --predicate stage --value "first run" --source quickstart
dt fact list
id=$(dt --json fact list | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["id"])')
dt fact show "$id"
```

`dt fact list` prints each row with the short id (the first eight characters of
the fact id); `dt fact show` takes the full id, so the block reads it from
`dt --json fact list` before showing the fact. `--type` is one of `self`,
`person`, `project`, `org`, `routine`, `goal` (schema in
[Entities](ENTITIES.md)).

## 4. Read a brief, check the install

The demo seeds a small synthetic day (calendar, tasks, one commitment, two
messages) into **this** home and prints the morning brief; `doctor` then
verifies the database, schema version, audit chain and disk, and exits
non-zero when something is wrong — which is what makes it usable from a
script (field list in [CLI](CLI.md)):

```sh docs:run
dt demo
dt brief
dt doctor --json
```

The brief is the product's front door: what needs you now, what is scheduled,
which runs are waiting. `dt --json brief` returns the same thing as an
envelope: the flag goes before the subcommand and applies to every subcommand.

## 5. Where next

| You want to | Read |
| --- | --- |
| the vocabulary in one page | [Concepts](concepts/README.md) |
| how the pieces fit and where trust changes hands | [Architecture](architecture.md) |
| every command and flag | [CLI](CLI.md) |
| a task-shaped recipe (brief, triage, backup) | [Recipes](RECIPES.md) |
| what a failure means | [Troubleshooting](TROUBLESHOOTING.md) |
| the guarantees and the threat model | [Design](DESIGN.md), [Threat model](THREAT-MODEL.md) |
| the HTTP surface | [API](API.md) |

The data directory holds `daythread.db` (SQLite, WAL) plus the vault and
exports once used: back it up with `dt backup --out DIR`, restore from the file
it writes with `dt restore FILE --verify`, never by copying the database from
under a running process:

```sh docs:run
dt backup --out quickstart-backup
dt restore quickstart-backup/daythread-*.json --verify
```

Nothing here touches the network — connectors, webhooks, MCP servers and
remote models are opt-in, and `dt safe-mode` refuses them ([Policy](POLICY.md),
[Connector SDK](CONNECTOR-SDK.md)).

# Deprecation index

A register of every deprecated surface: what replaces it and in which release
it is removed. The authoritative policy is
[docs/CLI.md § Deprecation policy](../CLI.md#deprecation-policy).

## Policy summary

- What counts: a command, subcommand, or flag; a setting key; a schema field;
  a wire format or API route.
- Required fields: surface, item, deprecated since, replacement, removal
  release, evidence.
- Minimum window: two minor releases and never less than 30 days.
- The deprecated surface keeps working and prints one warning on stderr per
  invocation naming the replacement and the removal version.
- A removal is announced in `CHANGELOG.md` with the same version; after removal
  the command exits `2` (`usage`) and suggests its replacement.

## Open deprecations

| Surface | Item | Deprecated since | Replacement | Removal release | Evidence |
| --- | --- | --- | --- | --- | --- |
| command | `dt migrate` | Unreleased (next release; #123 S4) | `dt db migrate` | 0.30 | `docs/CLI.md:66-80`; `daythread/cli.py:127-150,175`; `tests/test_cli_deprecation.py:26-39` |

Every `_deprecate(...)` call in `daythread/cli.py` has one Open row whose
replacement and removal release match the call.

## Completed removals

| Surface | Item | Deprecated since | Replacement | Removal release | Evidence |
| --- | --- | --- | --- | --- | --- |
| — | *none* | — | — | — | — |

A row without a `_deprecate(...)` call is stale: when the command is removed it
moves from Open deprecations to Completed removals.

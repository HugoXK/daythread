Part of #123.

Base: main@15f0c612786111655f4af832c8be2208643a15b2

## What changed

A CLI failure now names its family in the process exit status, derived from the
same `daythread/errors.py` entry that owns the HTTP status.

- `daythread/errors.py`
  - `EXIT_CODES` maps a category: `usage` 2, `conflict` 4, `auth`/`policy` 5,
    `budget` 6, `network` 7, `internal` 8.
  - `not_found` is `3`: it is a `usage` entry but a distinct failure, because a
    script that retries a typo is not one that retries a denied action.
  - An unknown category falls back to the historical `1`, so a future code
    cannot silently acquire a wrong family.
  - `CatalogEntry.exit_code` and `DaythreadError.exit_code` expose the number.
  - `bench_error` is a verdict (a regression or a red-team corpus failure is
    the command's answer), so it keeps `1`; callers branch on the JSON report.
- `daythread/cli.py`
  - `_fail` returns `exc.exit_code` in both the human and `--json` paths.
  - A symlinked `--home` is a usage refusal and exits `2`.
- `docs/CLI.md`: a dedicated **Exit codes** table, including examples, and a
  note that `dt dlp scan --fail-on` (3 findings) and `dt outbound check`
  (3 ask, 4 deny) publish verdicts rather than taxonomy errors, so the numbers
  are not a collision inside either command family.
- `CHANGELOG.md`: the contract change.
- Tests: the catalogue maps every code into `1..8`, representatives of each
  family, a domain error's `exit_code`, a CLI not-found command, the
  unknown-category fallback, and every existing CLI assertion moved from `1` to
  the family its error now names.

## Scope

- Exit codes only. The `{"ok": true, "data": …}` success envelope, man pages,
  the CI drift check, and the packaging/deprecation items remain on #123 as
  separate slices.
- Verification verdicts that still raise a bare `ValueError` (a corrupt proof
  file, a mismatched run id) follow the catalogue's `usage` family; giving each
  a dedicated code is follow-up, not a behaviour change in this slice.
- `dt dlp scan` and `dt outbound check` are unchanged; their documented verdict
  codes are called out in the new table.

## Security notes

- **Boundary.** A pure mapping in `errors.py`; no socket, subprocess, provider,
  or new file access.
- **Secrets.** The exit code carries no message; the existing redaction and the
  `trace` id are unchanged.
- **Failure mode.** An unknown code/category falls back to `1` (never a
  traceback); `--json` still prints exactly one problem document to stderr.
- **Scripts.** A caller can now distinguish a retryable provider failure from a
  policy refusal without parsing English, which is the point of the contract.
- **Supply chain.** Standard library only; no package.

## Security review checklist

- [x] Boundary: local mapping; no network, subprocess, or provider.
- [x] Taint: no user text reaches the exit status.
- [x] Policy and approval: no approval or policy decision changes; only its
  exit code.
- [x] Secrets: no token, keychain, or path is printed by the new code.
- [x] File and path handling: unchanged.
- [x] Failure mode: unknown category → `1`; no new exception escapes.
- [x] Logging and audit: unchanged.
- [x] Tests: `tests/test_error_contract.py::ExitCodeTest` and the updated CLI
  suites.
- [x] Supply chain: standard library only.
- [x] Residual risk: bare `ValueError` verdict paths report `usage` until they
  become typed errors; recorded on #123.

## Ran

```
python3 -m pytest tests/test_error_contract.py tests/test_cli.py \
  tests/test_cli_v3.py tests/test_connector_schema.py tests/test_receipt.py \
  tests/test_migration_engine.py tests/test_net.py tests/test_ledger.py \
  tests/test_consent.py tests/test_controls.py tests/test_memory_cli.py \
  tests/test_policy_cli.py tests/test_budgets.py tests/test_reindex.py \
  tests/test_connectors.py -q
586 passed, 1 skipped, 3 failed
# the 3 failures are pre-existing and platform-specific on this host:
#   test_cli_v3.py::*::test_serve_fail_closed_chmod_error_has_no_traceback (2)
#   test_net.py::AddressPolicyTest::test_sixtofour_decode_does_not_change_the_default_policy

python3 -m pytest tests -q \
  --ignore=tests/test_attest.py --ignore=tests/test_release.py \
  --ignore=tests/test_verify_release.py
27 failed, 2510 passed, 37 skipped in 420.88s
# all 27 are pre-existing on this host and none is an exit-code assertion:
# sandbox/landlock (4), release workflow (9), memory_search (6), crypto pin (1),
# bench scenario (1), circuit-breaker path (2), cli serve chmod (2),
# net IPv6-to-4 policy (1), red-team errno (1)

python3 -m ruff check daythread tests
All checks passed!

make typecheck
type gate: OK (matches 8 baseline entr(y/ies))
```

Undo is `git revert c0ae88d`; it is a mapping plus test updates, with no
migration and no change to any error message.

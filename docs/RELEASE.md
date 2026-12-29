# Release and supply chain

## Artifacts

```bash
python3 -m pip install -e ".[crypto,dev]"
make release        # wheel + SHA256SUMS + sbom.json + release-manifest.json
make attest         # signed DSSE/in-toto attestation (requires release.pem)
```

Generate an Ed25519 release key once:

```bash
python3 scripts/release.py --generate-key release.pem
python3 scripts/release.py --build --signing-key release.pem
python3 scripts/attest.py --dist dist --signing-key release.pem
```

`release.pem` is git-ignored and must stay offline. The manifest embeds the
public key; the attestation covers every artifact digest plus the SBOM hash.

## Verifying artifacts

Verify a complete signed `dist/` (checksums, manifest file entries and
Ed25519 signature, DSSE attestation signature and subject digests):

```bash
python3 scripts/verify_release.py --dist dist
```

Exit code is `0` only when every required layer verifies. `--allow-unsigned` is
the only exception (unsigned or HMAC manifests and missing attestations, for
CI dry runs); the success line names every layer it waived.

Export the Ed25519 public key as a PEM SubjectPublicKeyInfo for
interoperable tooling (Sigstore/cosign key handling, JOSE libraries):

```bash
python3 scripts/release.py --export-public-key release.pem --out release-public.pem
```

The attestation is a standard DSSE envelope over an in-toto/SLSA statement
signed with the same Ed25519 key, so any DSSE verifier can check it against
the exported public key.

## What each artifact proves

| artifact | proves |
|---|---|
| `SHA256SUMS` | every listed artifact matches the recorded SHA-256 |
| `release-manifest.json` | artifact digests and sizes, the `sbom.json` hash, and when signed an Ed25519 signature over that manifest (public key embedded) |
| `attestation.json` | a DSSE-signed in-toto statement (`predicateType` `https://slsa.dev/provenance/v1`) whose subjects cover every other file in `dist/` |
| `daythread.intoto.jsonl` | GitHub-hosted SLSA v1 provenance produced by the pinned `slsa-framework/slsa-github-generator` generic generator; its subjects are exactly the files in `dist/` at build time |
| `SHA256SUMS.sigstore.json` | cosign keyless signature bundle over `SHA256SUMS`, bound to the release workflow identity through GitHub OIDC, Fulcio and Rekor |
| `daythread.intoto.jsonl.sigstore.json` | cosign keyless signature bundle over the generator provenance |
| `sbom.json` | a CycloneDX SBOM whose `daythread:files` list covers every release artifact with digest and size; `release-manifest.json` fixes its hash |

`scripts/verify_release.py` verifies all four layers locally with no network
access or external account: checksums, manifest entries and signature, the
provenance signature and predicate type, full provenance subject coverage of
every file in `dist/` except the attestation itself, and SBOM coverage of every
release artifact. A missing signature, signature over only part of the
distribution, or uncovered artifact fails the gate. The key-based Ed25519 path
is always valid offline; no cosign or Sigstore account is required.
The generator provenance and cosign bundles are additive: the existing
self-signed Ed25519 manifest and DSSE attestation stay in place and
`scripts/verify_release.py` keeps verifying them offline. It does not make
network or Sigstore calls and does not verify the additive generator signature
or the cosign bundles; verify those keylessly with the commands below (and a
SLSA provenance verifier for the generator's own signature).

### Verifying generator provenance and cosign bundles

The release workflow creates two additive layers beside the Ed25519 artifacts:

* **SLSA generator provenance.** A job in `.github/workflows/release.yml`
  calls the pinned `slsa-framework/slsa-github-generator` generic generator with
  the base64-encoded `sha256sum` list of every file in `dist/`. It produces
  `daythread.intoto.jsonl` with an OIDC-backed signature; the existing
  `attestation.json` (self-signed with the release Ed25519 key) is unchanged.
* **cosign keyless signatures.** The `sign` job uses GitHub OIDC and
  `cosign sign-blob --yes --bundle` to sign both `SHA256SUMS` and
  `daythread.intoto.jsonl`, attaching `SHA256SUMS.sigstore.json` and
  `daythread.intoto.jsonl.sigstore.json` to the draft Release before undraft.
  A missing provenance asset or bundle keeps the Release a draft.

The layers prove different things: `attestation.json` is self-signed with the
release Ed25519 key and proves the release key signed the subject list;
`daythread.intoto.jsonl` adds OIDC-backed build provenance from the pinned
GitHub generator; the cosign bundles bind `SHA256SUMS` and the provenance to
the release workflow identity through GitHub OIDC, Fulcio and Rekor.

Verify the keyless signatures against the release workflow identity. Replace
`<TAG>` with the version number, i.e. the tag without its leading `v`: for
release tag `v0.26.0`, set `TAG=0.26.0` so the identity ends in
`refs/tags/v0.26.0`:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/HugoXK/daythread/.github/workflows/release.yml@refs/tags/v<TAG>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS

cosign verify-blob \
  --bundle daythread.intoto.jsonl.sigstore.json \
  --certificate-identity "https://github.com/HugoXK/daythread/.github/workflows/release.yml@refs/tags/v<TAG>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  daythread.intoto.jsonl
```

Keyless cosign verification needs network access to Sigstore (Fulcio for the
certificate identity and Rekor for the transparency log). The key-based
Ed25519 path (`python3 scripts/verify_release.py --dist dist`) remains the
default, works offline, and needs no cosign binary or Sigstore account. Local
builds and `python -m daythread demo` do not require cosign or Sigstore.

### Reproducible wheels

CI builds the wheel a second time into a fresh output directory after the
first build and compares the two:

```bash
python3 scripts/verify_release.py --repro-compare dist "$RUNNER_TEMP/repro-dist"
```

The comparison normalizes zip entry order and header timestamps, then requires
every member name and its bytes to match exactly; a content difference
(including an embedded timestamp) fails before the artifact is uploaded or any
Release exists. `dist/` holds one first wheel and `$RUNNER_TEMP/repro-dist` the
second.

### Dependency audit allowlist

`.github/audit-allowlist.json` records reviewed dependency-audit exceptions:

```json
{
  "schema": 1,
  "exceptions": [
    {
      "id": "GHSA-xxxx-xxxx-xxxx",
      "package": "example",
      "owner": "HugoXK",
      "expires": "2027-01-31",
      "reason": "fixed upstream, upgrade tracked in #123"
    }
  ]
}
```

Every entry requires `id`, `owner`, `expires` (`YYYY-MM-DD`) and `reason`;
`package` is optional. An entry is valid through its `expires` date and fails
verification from the next day on (`today > expires`), so exceptions expire
instead of becoming permanent. Duplicate ids, unknown keys, missing owners and
unparseable dates all fail. `scripts/verify_release.py` validates the allowlist
on every gate run (`--audit-allowlist PATH` to point elsewhere, `--today` to
check a specific date).

## Tauri sidecar

Build a standalone `dt` binary (PyInstaller) and place it where Tauri expects
it. `externalBin` is already enabled in `tauri.conf.json`, so bundling builds
the sidecar first automatically:

```bash
python3 -m pip install -e ".[crypto,sidecar]"
make tauri-bundle
```

Build the sidecar with an interpreter whose architecture matches the Rust
target triple. The app still honors `DAYTHREAD_BIN` for development.

## CI

`.github/workflows/release.yml` is split into read-only `build`,
`provenance` and `sign` jobs and a `publish` job holding `contents: write`, so
the 1700-odd tests and `pip install -e` never run under a token that can push.
`build` validates the ref, runs lint and tests, clears `dist/`, builds and
signs, runs `scripts/verify_release.py`, prepares the base64 subjects of every
file in `dist/`, and uploads the artifact. `provenance` calls the pinned SLSA
generic generator with job-scoped `id-token: write` and `upload-assets: false`
(the job grant includes `contents: write` only because GitHub validates a
reusable call against every nested job's *declared* permissions, including the
`upload-assets` job this input leaves skipped; `upload-assets` stays false, so
no generator job ever writes a Release); it uploads
`daythread.intoto.jsonl` as its workflow artifact. `sign` downloads the build
and provenance artifacts, installs pinned cosign, signs `SHA256SUMS` and the
provenance with GitHub OIDC, and uploads the complete signed tree. `publish`
downloads that tree, creates the Release, refuses to undraft unless
`SHA256SUMS`, `daythread.intoto.jsonl` and both signature bundles are present
and the asset count matches `dist/`, and only then clears `draft`. `publish`
waits for `provenance` and `sign` but runs whenever `build` succeeded, even if
either failed: it downloads the signed tree when signing succeeded, otherwise
the available build and provenance artifacts, creates the draft, and the
required-asset gate keeps that draft unpublished until the missing asset is
recovered.

A ref that is not a `v*` tag, or a tree whose `pyproject.toml` /
`daythread/__init__.py` version disagrees with the tag, fails before any Release
exists.

**Dependency audit (`dependency-audit`).** `requirements-dev.txt` is the
hashed dev/release-tooling lock: the same `cryptography`, `coverage`, `mypy` and
`ruff` pins as `pyproject.toml` plus `pip-audit` and every transitive
dependency. The `dependency-audit` CI job installs it with
`--require-hashes` and runs:

```bash
python scripts/audit_dependencies.py
```

The runner audits `requirements-dev.txt` and `requirements-release.txt`,
validates `.github/audit-allowlist.json` through
`scripts/verify_release.py`'s `verify_audit_allowlist` (one parser for the gate
and the audit), and passes only valid, unexpired allowlist ids to `pip-audit`
as `--ignore-vuln`. Malformed, unknown-keyed, duplicate or expired allowlist
entries fail before `pip-audit` runs; any remaining advisory or pip-audit
failure exits non-zero. `pip-audit` is installed in CI only and is not a
`daythread` runtime dependency. `dependency-audit` is a `ci-ok` need, while the
required contexts remain `ci-ok` and `review-gate-runner`. To refresh the lock
when a pinned tool changes, update `pyproject.toml` (and
`scripts/crypto_pin.py` for cryptography), read the new version's hashes from
`https://pypi.org/pypi/<name>/<version>/json`, update `requirements-dev.txt`,
and run the hashed install plus `python scripts/audit_dependencies.py` in a
throwaway environment.

**Pinned signing environment (#362).** The job that decrypts the key does not
use the test environment. `Build and sign` builds the wheel with the test
interpreter, then signs with a fresh `$RUNNER_TEMP/daythread-signing` venv
installed from `requirements-release.txt`:

```bash
python -m venv "$RUNNER_TEMP/daythread-signing"
"$RUNNER_TEMP/daythread-signing/bin/python" -m pip install \
  --require-hashes -r requirements-release.txt
```

`requirements-release.txt` pins and hashes `cryptography`, `cffi` and `pycparser`,
so dev tools never share a site-packages tree with the signing process;
`scripts/crypto_pin.py` also refuses to sign when the imported version is not the pin.
To bump the signing dependency, in one change:

1. Read the new hashes from `https://pypi.org/pypi/cryptography/<version>/json`
   (plus `cffi`/`pycparser` if the release changes them).
2. Update `PINNED_CRYPTOGRAPHY` in `scripts/crypto_pin.py`, the `crypto` extra
   in `pyproject.toml`, and the pins/hashes in `requirements-release.txt`.
3. Run `python -m unittest tests.test_crypto_pin` and a dry hashed install in a
   throwaway venv, then dispatch a tag run; the signature must still verify.

**Draft first.** `publish` creates the Release as a draft
(`gh release create "${GITHUB_REF_NAME}" --draft --verify-tag --generate-notes dist/*`),
then asserts that the number of assets equals the number of regular files in
`dist/`, and only then makes it public with
`gh api -X PATCH .../releases/<id> -F draft=false`. A failure at any point
leaves a draft, never a public Release with missing or partial assets.

**The draft id comes from the release list, not from the tag.** `publish` asks
`gh api --paginate .../releases?per_page=100 --jq '.[] | [.id, .tag_name, .draft] | @tsv'`
and `.github/scripts/release_draft_id.py` picks the one entry whose `tag_name` is
the tag **and** whose `draft` is `true`, refusing on zero or two matches. The
obvious endpoint, `GET /releases/tags/<tag>`, resolves published releases only,
so it returns 404 for the draft the step created one line earlier: that 404 was
the whole reason a `v*` tag could never publish (#332). `--paginate` is
load-bearing (past 100 releases a single page misses the draft) and the parser
is unit-tested in `tests/test_release_draft_id.py`, because a mocked endpoint
cannot prove what the real API does.

**Three states, fail closed.** The existence check refuses rather than
self-heals:

| state | outcome |
|---|---|
| no Release for the tag | publish |
| published, non-draft, with a `SHA256SUMS` asset | exit 0, publish nothing |
| exists but is a draft | `::error::` naming the tag, exit 1 |
| published but no `SHA256SUMS` asset | `::error::` naming the tag, exit 1 |

The workflow never deletes a Release object itself. Remove the bad one and
re-run the tag:

```bash
gh release delete v0.25.0 --yes     # deletes the Release, keeps the git tag
gh release delete v0.25.0 --yes --cleanup-tag   # also deletes the git tag
```

`--cleanup-tag` is a separate decision: without it the tag stays and the
workflow can be re-run for it; with it the tag itself is gone and has to be
recreated before any run can publish again.

**Unsigned builds.** Set the `DAYTHREAD_SIGNING_KEY` secret to a base64-encoded
`release.pem` to enable Ed25519 signing and attestation in CI. Without it the
build is unsigned: `scripts/verify_release.py` runs with `--allow-unsigned`, the
job emits a `::warning::`, and the Release is still published, because failing
here would leave the tag unpublished — the condition this workflow exists to
prevent. Such artifacts carry no cryptographic provenance and
`verify_release.py` reports `FAIL manifest: unsigned` plus `FAIL attestation:
missing` for them unless the waiver is passed.

## Weekly release schedule timing decision (2026-12-29)

**Decision:** keep the weekly-release schedule fallback as it is. LaunchPad's
Actions Schedule Guard is already enabled for this repository and is the
on-time fallback, so the workflow itself needs no change. Do not build the
optional `guard` job, and do not touch `.github/workflows/weekly-release.yml` or
`deploy/weekly-release.cron.example` for this decision. This section records the
evidence and the decision; no workflow change is being shipped. The first live
verification remains on 2026-01-02.

**Measured evidence.** GitHub started every scheduled run of the four Fridays
ending 2026-12-25 hours after its slot. Against the later of the two Friday
slots (13:00 UTC), all eight runs were late by 4 h 34 m to 17 h 18 m. Both runs
of a Friday arrive within about 45 minutes of each other, so the run itself does
not identify which cron slot fired it.

| Friday | run | started (UTC) | late vs. 13:00 UTC | result |
| --- | --- | --- | --- | --- |
| 2026-12-25 | [#84](https://github.com/HugoXK/daythread/actions/runs/51829940729) | 18:33:47 | 5 h 34 m | success |
| 2026-12-25 | [#85](https://github.com/HugoXK/daythread/actions/runs/51834232220) | 19:09:30 | 6 h 10 m | success |
| 2026-12-18 | [#81](https://github.com/HugoXK/daythread/actions/runs/50350801372) | 17:34:13 | 4 h 34 m | failure |
| 2026-12-18 | [#82](https://github.com/HugoXK/daythread/actions/runs/50355010577) | 17:57:10 | 4 h 57 m | failure |
| 2026-12-11 | [#65](https://github.com/HugoXK/daythread/actions/runs/48937109499) | 2026-12-12 05:36:29 | 16 h 36 m | success |
| 2026-12-11 | [#66](https://github.com/HugoXK/daythread/actions/runs/48940819967) | 2026-12-12 06:18:19 | 17 h 18 m | success |
| 2026-12-04 | [#9](https://github.com/HugoXK/daythread/actions/runs/47419973053) | 20:34:33 | 7 h 35 m | success |
| 2026-12-04 | [#11](https://github.com/HugoXK/daythread/actions/runs/47427395819) | 21:19:02 | 8 h 19 m | success |

The two failures on 2026-12-18 are not diagnosed here; this record is about
start time. `#831` opened at 18:48 UTC on 2026-12-25 rather than about 12:15 UTC.

**Recommendation.**

1. Keep LaunchPad's built-in delayed-Actions fallback (Actions Schedule Guard)
   enabled with its 15-minute grace window and late-duplicate cancellation. It
   discovers trusted default-branch `on.schedule` workflows and, when a cron
   cycle has not started inside the grace window, dispatches an empty-input
   `workflow_dispatch` run. This repository's configuration already has the
   required `actions: write` grant and project capability ceiling.
2. Keep `schedule` as the fallback and keep `weekly-release` compatible with
   both triggers: `workflow_dispatch` takes no inputs, jobs are not gated on
   `github.event_name == 'schedule'`, and the existing concurrency group with
   `cancel-in-progress: false` remains appropriate. The optional `guard` job
   described in `#842` is explicitly not built.

No separate external scheduled task is needed for this: the built-in guard
already covers standard `on.schedule` workflows. `deploy/weekly-release.cron.example`
(the external Friday dispatch added for this case) is redundant while the guard
stays on, but remains untouched by this decision.

**Owner-level items, outside this slice.** The fallback's scope and the first
live weekly-release verification on 2026-01-02 stay with the Owner. This record
does not decide either one.

**Risk and undo.** The recommendation changes nothing in the repository. The
optional guard would have touched `.github/workflows/weekly-release.yml`; that
change is not made. Reverting this documentation commit removes only this
record.

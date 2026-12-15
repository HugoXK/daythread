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
| `sbom.json` | a CycloneDX SBOM whose `daythread:files` list covers every release artifact with digest and size; `release-manifest.json` fixes its hash |

`scripts/verify_release.py` verifies all four layers locally with no network
access or external account: checksums, manifest entries and signature, the
provenance signature and predicate type, full provenance subject coverage of
every file in `dist/` except the attestation itself, and SBOM coverage of every
release artifact. A missing signature, signature over only part of the
distribution, or uncovered artifact fails the gate. The key-based Ed25519 path
is always valid offline; no cosign or Sigstore account is required.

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

`.github/workflows/release.yml` is split into a read-only `build` job and a
`publish` job holding `contents: write`, so the 1700-odd tests and
`pip install -e` never run under a token that can push. `build` validates the
ref, runs lint and tests, clears `dist/`, builds and signs, runs
`scripts/verify_release.py`, and uploads the artifact; `publish` downloads it
and creates the Release.

A ref that is not a `v*` tag, or a tree whose `pyproject.toml` /
`daythread/__init__.py` version disagrees with the tag, fails before any Release
exists.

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

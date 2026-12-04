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

`.github/workflows/release.yml` builds, tests, packages, uploads `dist/`, and
publishes the GitHub Release for the dispatched tag
(`gh release create "${GITHUB_REF_NAME}" --verify-tag --generate-notes dist/*`).
A ref that is not a `v*` tag, or a tree whose `pyproject.toml` /
`daythread/__init__.py` version disagrees with the tag, fails before any Release
exists; a re-run on a tag that already has a Release exits 0 and publishes
nothing, so the weekly planner always sees a published tag. Set the
`DAYTHREAD_SIGNING_KEY` secret to a base64-encoded `release.pem` to enable
Ed25519 signing and attestation in CI.

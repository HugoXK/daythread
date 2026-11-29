"""Verify a dist/ directory: checksums, signed manifest, DSSE attestation."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.attest import HAVE_ED25519, PAYLOAD_TYPE, verify_envelope
from scripts.release import verify_manifest_ed25519

ROOT = Path(__file__).resolve().parent.parent


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_sums(dist: Path) -> List[str]:
    problems = []
    sums = dist / "SHA256SUMS"
    if not sums.exists():
        return ["SHA256SUMS: missing"]
    checked = 0
    for line in sums.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            problems.append("SHA256SUMS: malformed line: {!r}".format(line))
            continue
        expected, name = parts
        path = dist / name
        if not path.is_file():
            problems.append("SHA256SUMS: missing file: {}".format(name))
            continue
        actual = _digest(path)
        if actual != expected:
            problems.append("SHA256SUMS: digest mismatch for {}".format(name))
        checked += 1
    if not problems and checked == 0:
        problems.append("SHA256SUMS: no entries")
    return problems


def verify_manifest_files(dist: Path, manifest: Dict[str, Any]) -> List[str]:
    problems = []
    for item in manifest.get("files") or []:
        name = item.get("name")
        path = dist / str(name)
        if not path.is_file():
            problems.append("manifest: missing file: {}".format(name))
            continue
        data = path.read_bytes()
        if item.get("sha256") != hashlib.sha256(data).hexdigest():
            problems.append("manifest: digest mismatch for {}".format(name))
        if item.get("size") is not None and int(item["size"]) != len(data):
            problems.append("manifest: size mismatch for {}".format(name))
    sbom_sha = manifest.get("sbom_sha256")
    sbom = dist / "sbom.json"
    if sbom_sha:
        if not sbom.is_file():
            problems.append("manifest: sbom.json missing")
        elif sbom_sha != _digest(sbom):
            problems.append("manifest: sbom digest mismatch")
    return problems


def verify_manifest_signature(
    manifest: Dict[str, Any], allow_unsigned: bool
) -> List[str]:
    algorithm = manifest.get("signature_alg")
    if algorithm == "ed25519":
        if not HAVE_ED25519:
            return ["manifest: cryptography is required to verify ed25519"]
        if not verify_manifest_ed25519(manifest):
            return ["manifest: ed25519 signature invalid"]
        return []
    if algorithm == "hmac-sha256":
        return ["manifest: hmac signature cannot be verified without the release key"]
    if allow_unsigned:
        return []
    return ["manifest: unsigned"]


def verify_attestation(dist: Path, allow_unsigned: bool) -> List[str]:
    path = dist / "attestation.json"
    if not path.exists():
        return [] if allow_unsigned else ["attestation: missing"]
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return ["attestation: invalid JSON"]
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        return ["attestation: unexpected payloadType"]
    if not HAVE_ED25519:
        return ["attestation: cryptography is required to verify DSSE"]
    if not verify_envelope(envelope):
        return ["attestation: DSSE signature invalid"]
    try:
        statement = json.loads(base64.b64decode(envelope["payload"]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ["attestation: statement is not valid JSON"]
    problems = []
    # An empty subject list is accepted: the DSSE signature still covers the
    # statement, so there is simply no artifact digest to compare here.
    for subject in statement.get("subject") or []:
        name = str(subject.get("name") or "")
        digest = ((subject.get("digest") or {}).get("sha256")) or ""
        artifact = dist / name
        if not artifact.is_file():
            problems.append("attestation: missing artifact: {}".format(name))
        elif digest != _digest(artifact):
            problems.append("attestation: digest mismatch for {}".format(name))
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", default=str(ROOT / "dist"))
    parser.add_argument("--allow-unsigned", action="store_true")
    args = parser.parse_args(argv)
    dist = Path(args.dist)

    problems: List[str] = []
    sums = verify_sums(dist)
    problems.extend(sums)
    manifest_path = dist / "release-manifest.json"
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError:
            problems.append("manifest: invalid JSON")
        else:
            problems.extend(verify_manifest_files(dist, manifest))
            problems.extend(verify_manifest_signature(manifest, args.allow_unsigned))
    else:
        problems.append("manifest: missing")
    problems.extend(verify_attestation(dist, args.allow_unsigned))

    if problems:
        for problem in problems:
            print("FAIL {}".format(problem))
        return 1

    parts = ["checksums", "{} manifest file entries".format(len(manifest.get("files") or []))]
    manifest_signed = manifest.get("signature_alg") == "ed25519"
    attestation_present = (dist / "attestation.json").exists()
    if manifest_signed:
        parts.append("manifest signature")
    else:
        parts.append("manifest signature NOT verified (unsigned, waived by --allow-unsigned)")
    if attestation_present:
        parts.append("attestation signature and subjects")
    else:
        parts.append("attestation NOT verified (missing, waived by --allow-unsigned)")
    print("verified {}: {}".format(dist, ", ".join(parts)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

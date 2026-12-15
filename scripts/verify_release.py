"""Verify a dist/ directory: checksums, manifest, provenance, SBOM, wheels, allowlist."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zipfile
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.attest import HAVE_ED25519, PAYLOAD_TYPE, verify_envelope
from scripts.release import verify_manifest_ed25519

ROOT = Path(__file__).resolve().parent.parent
SLSA_PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"
# Release metadata is covered by SHA256SUMS/manifest rather than by the SBOM
# file list; every other file in dist/ is a release artifact.
METADATA_FILES = frozenset(
    {"SHA256SUMS", "release-manifest.json", "sbom.json", "attestation.json"}
)
DEFAULT_ALLOWLIST = ROOT / ".github" / "audit-allowlist.json"
ALLOWLIST_KEYS = frozenset({"id", "package", "owner", "expires", "reason"})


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
    """Verify the signed DSSE/SLSA provenance and its coverage of every artifact."""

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
    problems: List[str] = []
    predicate_type = statement.get("predicateType")
    if predicate_type != SLSA_PROVENANCE_TYPE:
        problems.append(
            "provenance: unexpected predicateType {!r}".format(predicate_type)
        )
    covered = set()
    for subject in statement.get("subject") or []:
        name = str(subject.get("name") or "")
        digest = ((subject.get("digest") or {}).get("sha256")) or ""
        covered.add(name)
        artifact = dist / name
        if not artifact.is_file():
            problems.append("attestation: missing artifact: {}".format(name))
        elif digest != _digest(artifact):
            problems.append("attestation: digest mismatch for {}".format(name))
    # A provenance statement that signs only part of the distribution leaves the
    # rest replaceable; every artifact file (everything except the statement
    # itself) must be a subject.
    for item in sorted(dist.iterdir()):
        if not item.is_file() or item.name == "attestation.json":
            continue
        if item.name not in covered:
            problems.append("provenance: artifact not covered: {}".format(item.name))
    return problems


def verify_sbom(dist: Path, manifest: Optional[Dict[str, Any]]) -> List[str]:
    """Verify the SBOM exists, matches its manifest hash, and covers every artifact."""

    path = dist / "sbom.json"
    if not path.is_file():
        return ["sbom: missing"]
    try:
        sbom = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return ["sbom: invalid JSON"]
    if not isinstance(sbom, dict):
        return ["sbom: document must be a JSON object"]
    problems: List[str] = []
    if manifest is not None:
        manifest_sbom = manifest.get("sbom_sha256")
        if not manifest_sbom:
            problems.append("sbom: manifest does not record sbom_sha256")
        elif manifest_sbom != _digest(path):
            problems.append("sbom: digest does not match manifest")
    raw_files = None
    for prop in sbom.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "daythread:files":
            raw_files = prop.get("value")
    if not isinstance(raw_files, str):
        problems.append("sbom: daythread:files property missing")
        return problems
    try:
        entries = json.loads(raw_files)
    except ValueError:
        problems.append("sbom: daythread:files is not valid JSON")
        return problems
    if not isinstance(entries, list):
        problems.append("sbom: daythread:files is not a list")
        return problems
    covered = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            problems.append("sbom: malformed file entry")
            continue
        name = entry["name"]
        covered.add(name)
        artifact = dist / name
        if not artifact.is_file():
            problems.append("sbom: missing artifact: {}".format(name))
            continue
        if entry.get("sha256") != _digest(artifact):
            problems.append("sbom: digest mismatch for {}".format(name))
        try:
            size_matches = int(entry.get("size")) == artifact.stat().st_size
        except (TypeError, ValueError):
            size_matches = False
        if entry.get("size") is not None and not size_matches:
            problems.append("sbom: size mismatch for {}".format(name))
    for item in sorted(dist.iterdir()):
        if not item.is_file() or item.name in METADATA_FILES:
            continue
        if item.name not in covered:
            problems.append("sbom: artifact not covered: {}".format(item.name))
    return problems


def _wheel_entries(path: Path) -> Dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {
            info.filename: archive.read(info)
            for info in archive.infolist()
            if not info.is_dir()
        }


def verify_reproducible(first: Path, second: Path) -> List[str]:
    """Compare wheels from two builds by normalized content.

    Zip entry order and header timestamps are normalized away (the mapping is
    keyed by member name); member names and bytes must match exactly, so a
    content change that embeds a timestamp still fails.
    """

    def wheels(directory: Path) -> List[Path]:
        return sorted(Path(directory).glob("*.whl"))

    first_wheels = wheels(first)
    second_wheels = wheels(second)
    if not first_wheels or not second_wheels:
        return ["reproducible: no wheel in {} or {}".format(first, second)]
    first_names = [path.name for path in first_wheels]
    second_names = [path.name for path in second_wheels]
    if first_names != second_names:
        return [
            "reproducible: wheel sets differ: {} vs {}".format(
                first_names, second_names
            )
        ]
    problems: List[str] = []
    for left, right in zip(first_wheels, second_wheels):
        try:
            left_entries = _wheel_entries(left)
            right_entries = _wheel_entries(right)
        except (OSError, zipfile.BadZipFile) as exc:
            problems.append("reproducible: unreadable wheel: {}".format(exc))
            continue
        for name in sorted(set(left_entries) - set(right_entries)):
            problems.append("reproducible: {} missing from {}".format(name, right.name))
        for name in sorted(set(right_entries) - set(left_entries)):
            problems.append("reproducible: {} extra in {}".format(name, right.name))
        for name in sorted(set(left_entries) & set(right_entries)):
            if left_entries[name] != right_entries[name]:
                problems.append("reproducible: content differs for {}".format(name))
    return problems


def verify_audit_allowlist(path: Path, today: Optional[date] = None) -> List[str]:
    """Validate dependency-audit exceptions: owner, expiry, and shape."""

    path = Path(path)
    if not path.is_file():
        return ["audit allowlist: missing {}".format(path)]
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return ["audit allowlist: invalid JSON"]
    if not isinstance(document, dict):
        return ["audit allowlist: document must be a JSON object"]
    if document.get("schema") != 1:
        return ["audit allowlist: schema must be 1"]
    entries = document.get("exceptions")
    if not isinstance(entries, list):
        return ["audit allowlist: exceptions must be a list"]
    current = today or date.today()
    problems: List[str] = []
    seen = set()
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            problems.append("audit allowlist: entry {} is not an object".format(index))
            continue
        unknown = sorted(set(entry) - ALLOWLIST_KEYS)
        if unknown:
            problems.append(
                "audit allowlist: entry {} carries unknown key {!r}".format(
                    index, unknown[0]
                )
            )
            continue
        missing = [
            key
            for key in ("id", "owner", "expires", "reason")
            if not isinstance(entry.get(key), str) or not entry[key].strip()
        ]
        if missing:
            problems.append(
                "audit allowlist: entry {} missing {}".format(
                    index, ", ".join(missing)
                )
            )
            continue
        identifier = entry["id"].strip()
        if identifier in seen:
            problems.append("audit allowlist: duplicate entry {}".format(identifier))
        seen.add(identifier)
        try:
            expires = date.fromisoformat(entry["expires"])
        except ValueError:
            expires = None
        if expires is None or entry["expires"] != expires.isoformat():
            problems.append(
                "audit allowlist: entry {} has unparseable expires {!r}".format(
                    identifier, entry["expires"]
                )
            )
            continue
        if current > expires:
            problems.append(
                "audit allowlist: exception {} expired on {}".format(
                    identifier, entry["expires"]
                )
            )
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", default=str(ROOT / "dist"))
    parser.add_argument("--allow-unsigned", action="store_true")
    parser.add_argument(
        "--repro-compare",
        nargs=2,
        metavar=("FIRST", "SECOND"),
        default=None,
        help="compare wheels from two dist directories and exit",
    )
    parser.add_argument("--audit-allowlist", default=str(DEFAULT_ALLOWLIST))
    parser.add_argument(
        "--today", default=None, help="YYYY-MM-DD override for allowlist expiry"
    )
    args = parser.parse_args(argv)

    if args.repro_compare:
        problems = verify_reproducible(
            Path(args.repro_compare[0]), Path(args.repro_compare[1])
        )
        if problems:
            for problem in problems:
                print("FAIL {}".format(problem))
            return 1
        print(
            "reproducible: normalized wheel contents match ({} vs {})".format(
                args.repro_compare[0], args.repro_compare[1]
            )
        )
        return 0

    today = None
    if args.today:
        try:
            today = date.fromisoformat(args.today)
        except ValueError:
            print("FAIL audit allowlist: --today is not YYYY-MM-DD: {}".format(args.today))
            return 1

    dist = Path(args.dist)
    problems: List[str] = []
    sums = verify_sums(dist)
    problems.extend(sums)
    manifest_path = dist / "release-manifest.json"
    manifest: Optional[Dict[str, Any]] = None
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
    problems.extend(verify_sbom(dist, manifest))
    problems.extend(verify_audit_allowlist(Path(args.audit_allowlist), today))

    if problems:
        for problem in problems:
            print("FAIL {}".format(problem))
        return 1

    parts = [
        "checksums",
        "{} manifest file entries".format(len((manifest or {}).get("files") or [])),
    ]
    manifest_signed = (manifest or {}).get("signature_alg") == "ed25519"
    attestation_present = (dist / "attestation.json").exists()
    if manifest_signed:
        parts.append("manifest signature")
    else:
        parts.append(
            "manifest signature NOT verified (unsigned, waived by --allow-unsigned)"
        )
    if attestation_present:
        parts.append("provenance signature, predicate type and full artifact coverage")
    else:
        parts.append("attestation NOT verified (missing, waived by --allow-unsigned)")
    parts.append("SBOM coverage")
    parts.append("audit allowlist")
    print("verified {}: {}".format(dist, ", ".join(parts)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

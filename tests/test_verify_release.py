import base64
import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path

from scripts.attest import HAVE_ED25519, sign_statement, write_attestation
from scripts.release import (
    HAVE_ED25519 as RELEASE_HAVE_ED25519,
)
from scripts.release import (
    generate_signing_key,
    write_release,
)
from scripts.verify_release import (
    main as verify,
)
from scripts.verify_release import (
    verify_audit_allowlist,
    verify_reproducible,
    verify_sbom,
)


def _make_dist(tmp: str, sign: bool = True) -> Path:
    dist = Path(tmp) / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "daythread.whl").write_bytes(b"wheel-bytes")
    (dist / "notes.txt").write_bytes(b"notes")
    if sign:
        key = generate_signing_key(Path(tmp) / "release.pem")
        write_release(dist, version="0.0.0-test", signing_key=key)
        write_attestation(dist, key, "abc1234")
    else:
        write_release(dist, version="0.0.0-test")
    return dist


def _write_wheel(
    directory: Path,
    entries: dict,
    order=None,
    stamp=(2020, 1, 1, 0, 0, 0),
) -> Path:
    path = directory / "daythread-0.0.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        for name in order or list(entries):
            archive.writestr(zipfile.ZipInfo(name, date_time=stamp), entries[name])
    return path


@unittest.skipUnless(
    HAVE_ED25519 and RELEASE_HAVE_ED25519, "cryptography is not installed"
)
class VerifyReleaseTest(unittest.TestCase):
    def test_verifies_signed_dist(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            self.assertEqual(verify(["--dist", str(dist)]), 0)

    def test_detects_tampered_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            (dist / "daythread.whl").write_bytes(b"wheel-tampered")
            self.assertEqual(verify(["--dist", str(dist)]), 1)

    def test_detects_removed_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            (dist / "notes.txt").unlink()
            self.assertEqual(verify(["--dist", str(dist)]), 1)

    def test_detects_bad_manifest_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            manifest = json.loads(
                (dist / "release-manifest.json").read_text(encoding="utf-8")
            )
            manifest["signature"] = "AAAA" + manifest["signature"][4:]
            (dist / "release-manifest.json").write_text(
                json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
            )
            self.assertEqual(verify(["--dist", str(dist)]), 1)

    def test_detects_bad_attestation_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            envelope = json.loads(
                (dist / "attestation.json").read_text(encoding="utf-8")
            )
            envelope["signatures"][0]["sig"] = (
                "AAAA" + envelope["signatures"][0]["sig"][4:]
            )
            (dist / "attestation.json").write_text(
                json.dumps(envelope, indent=2, sort_keys=True), encoding="utf-8"
            )
            self.assertEqual(verify(["--dist", str(dist)]), 1)

    def test_unsigned_dist_requires_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp, sign=False)
            self.assertEqual(verify(["--dist", str(dist)]), 1)
            self.assertEqual(
                verify(["--dist", str(dist), "--allow-unsigned"]), 0
            )

    def test_missing_sums_alone_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            (dist / "SHA256SUMS").unlink()
            self.assertEqual(verify(["--dist", str(dist)]), 1)

    def test_malformed_attestation_envelope_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            (dist / "attestation.json").write_text("{not json", encoding="utf-8")
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                rc = verify(["--dist", str(dist)])
            self.assertEqual(rc, 1)
            self.assertIn("attestation: invalid JSON", buffer.getvalue())

    def test_allow_unsigned_names_waived_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp, sign=False)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                rc = verify(["--dist", str(dist), "--allow-unsigned"])
            out = buffer.getvalue()
            self.assertEqual(rc, 0)
            self.assertIn("manifest signature NOT verified", out)
            self.assertIn("attestation NOT verified", out)

    def test_missing_manifest_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            (dist / "release-manifest.json").unlink()
            (dist / "SHA256SUMS").unlink()
            (dist / "attestation.json").unlink()
            self.assertEqual(verify(["--dist", str(dist)]), 1)

    def test_missing_provenance_fails_when_signed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            (dist / "attestation.json").unlink()
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                rc = verify(["--dist", str(dist)])
            self.assertEqual(rc, 1)
            self.assertIn("attestation: missing", buffer.getvalue())

    def test_provenance_must_cover_every_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            key = Path(tmp) / "release.pem"
            envelope = json.loads(
                (dist / "attestation.json").read_text(encoding="utf-8")
            )
            statement = json.loads(base64.b64decode(envelope["payload"]))
            statement["subject"] = [
                subject
                for subject in statement["subject"]
                if subject["name"] != "notes.txt"
            ]
            (dist / "attestation.json").write_text(
                json.dumps(sign_statement(statement, key)), encoding="utf-8"
            )
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                rc = verify(["--dist", str(dist)])
            self.assertEqual(rc, 1)
            self.assertIn(
                "provenance: artifact not covered: notes.txt", buffer.getvalue()
            )

    def test_provenance_requires_the_slsa_predicate_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            key = Path(tmp) / "release.pem"
            envelope = json.loads(
                (dist / "attestation.json").read_text(encoding="utf-8")
            )
            statement = json.loads(base64.b64decode(envelope["payload"]))
            statement["predicateType"] = "https://example.invalid/not-slsa"
            (dist / "attestation.json").write_text(
                json.dumps(sign_statement(statement, key)), encoding="utf-8"
            )
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                rc = verify(["--dist", str(dist)])
            self.assertEqual(rc, 1)
            self.assertIn("provenance: unexpected predicateType", buffer.getvalue())

    def test_expired_allowlist_blocks_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp)
            allowlist = Path(tmp) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "exceptions": [
                            {
                                "id": "GHSA-0000-0000-0000",
                                "owner": "HugoXK",
                                "expires": "2020-01-01",
                                "reason": "test",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                rc = verify(
                    [
                        "--dist",
                        str(dist),
                        "--audit-allowlist",
                        str(allowlist),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("expired on 2020-01-01", buffer.getvalue())


class SbomCoverageTest(unittest.TestCase):
    def test_missing_sbom_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp, sign=False)
            (dist / "sbom.json").unlink()
            manifest = json.loads(
                (dist / "release-manifest.json").read_text(encoding="utf-8")
            )
            problems = verify_sbom(dist, manifest)
            self.assertIn("sbom: missing", problems)

    def test_uncovered_artifact_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp, sign=False)
            sbom = json.loads((dist / "sbom.json").read_text(encoding="utf-8"))
            properties = sbom["properties"]
            files_property = next(
                item for item in properties if item["name"] == "daythread:files"
            )
            entries = json.loads(files_property["value"])
            files_property["value"] = json.dumps(
                [entry for entry in entries if entry["name"] != "notes.txt"]
            )
            (dist / "sbom.json").write_text(
                json.dumps(sbom, indent=2, sort_keys=True), encoding="utf-8"
            )
            problems = verify_sbom(dist, None)
            self.assertIn("sbom: artifact not covered: notes.txt", problems)

    def test_tampered_artifact_digest_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = _make_dist(tmp, sign=False)
            (dist / "notes.txt").write_bytes(b"other notes")
            problems = verify_sbom(dist, None)
            self.assertIn("sbom: digest mismatch for notes.txt", problems)


class ReproducibleTest(unittest.TestCase):
    def test_timestamps_and_order_are_normalized(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "first", Path(tmp) / "second"
            first.mkdir()
            second.mkdir()
            entries = {
                "pkg/__init__.py": b"x = 1\n",
                "pkg/METADATA": b"Name: daythread\n",
            }
            _write_wheel(
                first, entries, order=list(entries), stamp=(2020, 1, 1, 0, 0, 0)
            )
            _write_wheel(
                second,
                entries,
                order=list(reversed(entries)),
                stamp=(2026, 12, 15, 12, 0, 0),
            )
            self.assertEqual(verify_reproducible(first, second), [])

    def test_content_change_including_embedded_timestamp_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "first", Path(tmp) / "second"
            first.mkdir()
            second.mkdir()
            _write_wheel(first, {"pkg/__init__.py": b"x = 1\n"})
            _write_wheel(second, {"pkg/__init__.py": b"# built 2026-12-15\n"})
            problems = verify_reproducible(first, second)
            self.assertIn(
                "reproducible: content differs for pkg/__init__.py", problems
            )

    def test_missing_wheel_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "first", Path(tmp) / "second"
            first.mkdir()
            second.mkdir()
            _write_wheel(first, {"pkg/__init__.py": b"x = 1\n"})
            problems = verify_reproducible(first, second)
            self.assertIn("reproducible: no wheel in", problems[0])

    def test_repro_compare_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "first", Path(tmp) / "second"
            first.mkdir()
            second.mkdir()
            _write_wheel(first, {"pkg/__init__.py": b"x = 1\n"})
            _write_wheel(second, {"pkg/__init__.py": b"x = 1\n"})
            self.assertEqual(
                verify(["--repro-compare", str(first), str(second)]), 0
            )
            _write_wheel(second, {"pkg/__init__.py": b"x = 2\n"})
            self.assertEqual(
                verify(["--repro-compare", str(first), str(second)]), 1
            )


class AuditAllowlistTest(unittest.TestCase):
    def _document(self, tmp: str, exceptions: list) -> Path:
        path = Path(tmp) / "allowlist.json"
        path.write_text(
            json.dumps({"schema": 1, "exceptions": exceptions}), encoding="utf-8"
        )
        return path

    def _entry(self, **overrides):
        entry = {
            "id": "GHSA-1111-2222-3333",
            "owner": "HugoXK",
            "expires": "2026-12-31",
            "reason": "upstream fix tracked",
        }
        entry.update(overrides)
        return entry

    def test_valid_entry_passes_on_the_expiry_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._document(tmp, [self._entry()])
            self.assertEqual(
                verify_audit_allowlist(path, date(2026, 12, 31)), []
            )

    def test_expiry_fails_the_next_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._document(tmp, [self._entry()])
            problems = verify_audit_allowlist(path, date(2027, 1, 1))
            self.assertIn(
                "audit allowlist: exception GHSA-1111-2222-3333 expired on 2026-12-31",
                problems,
            )

    def test_owner_and_expiry_are_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._document(
                tmp, [self._entry(owner=""), self._entry(id="GHSA-2", expires="")]
            )
            problems = verify_audit_allowlist(path, date(2026, 12, 15))
            self.assertIn("audit allowlist: entry 1 missing owner", problems)
            self.assertIn("audit allowlist: entry 2 missing expires", problems)

    def test_duplicate_id_and_unknown_key_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._document(
                tmp,
                [
                    self._entry(),
                    self._entry(),
                    self._entry(id="GHSA-3", extra="value"),
                ],
            )
            problems = verify_audit_allowlist(path, date(2026, 12, 15))
            self.assertIn(
                "audit allowlist: duplicate entry GHSA-1111-2222-3333", problems
            )
            self.assertIn(
                "audit allowlist: entry 3 carries unknown key 'extra'", problems
            )

    def test_malformed_document_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allowlist.json"
            path.write_text("{not json", encoding="utf-8")
            self.assertEqual(
                verify_audit_allowlist(path, date(2026, 12, 15)),
                ["audit allowlist: invalid JSON"],
            )


if __name__ == "__main__":
    unittest.main()

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from scripts.attest import HAVE_ED25519, write_attestation
from scripts.release import (
    HAVE_ED25519 as RELEASE_HAVE_ED25519,
)
from scripts.release import (
    generate_signing_key,
    write_release,
)
from scripts.verify_release import main as verify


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


if __name__ == "__main__":
    unittest.main()

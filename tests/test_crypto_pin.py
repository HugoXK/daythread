"""The signing dependency is pinned, hashed, and the imported copy is checked (#362)."""

import importlib.metadata
import re
import types
import unittest
from pathlib import Path

from scripts import crypto_pin

ROOT = Path(__file__).resolve().parents[1]


def _pin(text):
    match = re.search(r'crypto\s*=\s*\["cryptography==([^"]+)"\]', text)
    return match.group(1) if match else None


def _requirements(text):
    pins = {}
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line == "--require-hashes":
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)==([^;\s]+)", line.split("--hash")[0].strip())
        if match:
            pins[match.group(1).lower()] = match.group(2)
    return pins


class CryptoPinTest(unittest.TestCase):
    def test_pyproject_pins_the_release_crypto_exactly(self):
        version = _pin((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(version, crypto_pin.PINNED_CRYPTOGRAPHY)

    def test_requirements_release_carries_the_same_pin_and_hashes(self):
        text = (ROOT / "requirements-release.txt").read_text(encoding="utf-8")
        self.assertIn("--require-hashes", text)
        pins = _requirements(text)
        self.assertEqual(pins.get("cryptography"), crypto_pin.PINNED_CRYPTOGRAPHY)
        self.assertIn("cffi", pins)
        self.assertIn("pycparser", pins)
        self.assertGreaterEqual(text.count("--hash=sha256:"), 5)

    def test_the_imported_cryptography_is_the_pinned_one(self):
        try:
            imported = importlib.metadata.version("cryptography")
        except importlib.metadata.PackageNotFoundError:
            self.skipTest("cryptography is not installed")
        self.assertEqual(imported, crypto_pin.PINNED_CRYPTOGRAPHY)
        crypto_pin.require_pinned_cryptography()

    def test_a_different_imported_version_is_refused(self):
        with self.assertRaises(crypto_pin.CryptoPinError):
            crypto_pin.require_pinned_cryptography(
                types.SimpleNamespace(__version__="0.0.0")
            )

    def test_the_signing_scripts_call_the_guard(self):
        for name in ("release.py", "attest.py"):
            text = (ROOT / "scripts" / name).read_text(encoding="utf-8")
            self.assertIn("require_pinned_cryptography", text, name)

    def test_release_workflow_uses_the_hashed_signing_environment(self):
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("--require-hashes -r requirements-release.txt", text)
        self.assertIn("SIGNING_PYTHON", text)
        self.assertIn("Prepare the signing environment", text)
        self.assertIn("RUNNER_TEMP", text)
        signing = text.split("name: Build and sign", 1)[1].split("name: Verify", 1)[0]
        self.assertNotIn('pip install -e ".[crypto,dev]"', signing)


if __name__ == "__main__":
    unittest.main()

"""Dependency-audit runner, lock parity, and CI wiring (#117 slice 2).

The runner reuses ``verify_release.verify_audit_allowlist`` so an expired,
malformed, or unknown-keyed allowlist fails before pip-audit is invoked.
Every pip-audit call here uses a local shell shim, so the tests exercise the
runner's exit codes, argv and ordering without touching the network.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.test_workflows import parse_workflow

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "audit_dependencies.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
DEV_LOCK = ROOT / "requirements-dev.txt"
RELEASE_LOCK = ROOT / "requirements-release.txt"
PYPROJECT = ROOT / "pyproject.toml"

PIP_AUDIT_SHIM = """#!/usr/bin/env bash
set -u
printf '%s\\n' "$*" >> "$AUDIT_LOG"
if [ "${AUDIT_EXIT:-1}" != "0" ]; then
  echo "Found 1 known vulnerability in 1 package"
  echo "GHSA-1111-2222-3333"
fi
exit "${AUDIT_EXIT:-1}"
"""


def _parse_lock(path):
    """Return ``{lowercase_name: (version, hashes, leftover)}`` from a lock."""

    text = path.read_text(encoding="utf-8")
    has_require_hashes = False
    logical = []
    current = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "--require-hashes":
            has_require_hashes = True
            continue
        if line.endswith("\\"):
            current.append(line[:-1].strip())
            continue
        current.append(line)
        logical.append(" ".join(current))
        current = []
    if current:
        raise AssertionError("unterminated line continuation in %s" % path)

    packages = {}
    for entry in logical:
        match = re.match(
            r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)\s+(.*)$", entry
        )
        if not match:
            raise AssertionError("not a pinned entry: %r" % entry)
        name, version, rest = match.groups()
        key = name.lower()
        if key in packages:
            raise AssertionError("duplicate package in %s: %s" % (path, name))
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", rest)
        leftover = re.sub(r"--hash=sha256:[0-9a-f]{64}", "", rest).strip()
        packages[key] = (version, hashes, leftover)
    return has_require_hashes, packages


def _pyproject_extra(text, name):
    match = re.search(
        r"^%s = \[(.*?)\]" % re.escape(name), text, re.M | re.S
    )
    if not match:
        raise AssertionError("missing [project.optional-dependencies] %s" % name)
    return {
        package.lower(): version
        for package, version in re.findall(
            r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", match.group(1)
        )
    }


class LockParityTest(unittest.TestCase):
    """The dev lock matches pyproject pins and the release lock's shared pins."""

    def test_every_entry_is_pinned_and_hashed(self):
        has_require_hashes, packages = _parse_lock(DEV_LOCK)
        self.assertTrue(has_require_hashes)
        self.assertGreater(len(packages), 5)
        self.assertEqual(packages.get("pip-audit", (None,))[0], "2.9.0")
        for name, (version, hashes, leftover) in packages.items():
            self.assertTrue(version, name)
            self.assertTrue(hashes, "%s has no sha256 hash" % name)
            self.assertEqual(leftover, "", "%s has non-hash tokens" % name)

    def test_crypto_and_dev_extras_match_the_lock(self):
        pyproject = PYPROJECT.read_text(encoding="utf-8")
        _, packages = _parse_lock(DEV_LOCK)
        for extra in ("crypto", "dev"):
            pins = _pyproject_extra(pyproject, extra)
            self.assertTrue(pins, extra)
            for name, version in pins.items():
                self.assertIn(name, packages, "%s missing from dev lock" % name)
                self.assertEqual(
                    packages[name][0],
                    version,
                    "%s dev-lock pin differs from pyproject %s" % (name, extra),
                )

    def test_release_lock_pins_agree_with_the_dev_lock(self):
        _, release = _parse_lock(RELEASE_LOCK)
        _, dev = _parse_lock(DEV_LOCK)
        for name, (version, _, _) in release.items():
            self.assertIn(name, dev, "%s from release lock missing in dev lock" % name)
            self.assertEqual(
                dev[name][0],
                version,
                "%s differs between release and dev locks" % name,
            )


class AuditRunnerTest(unittest.TestCase):
    """AC3: allowlist semantics and pip-audit exit codes through the CLI."""

    def _setup(self, tmp, allowlist_document=None, allowlist_raw=None):
        root = Path(tmp)
        requirements = root / "requirements.txt"
        requirements.write_text("demo==1.0\n", encoding="utf-8")
        allowlist = root / "allowlist.json"
        if allowlist_raw is not None:
            allowlist.write_text(allowlist_raw, encoding="utf-8")
        elif allowlist_document is None:
            allowlist_document = {"schema": 1, "exceptions": []}
        if allowlist_document is not None:
            allowlist.write_text(
                json.dumps(allowlist_document), encoding="utf-8"
            )
        shim = root / "pip-audit"
        shim.write_text(PIP_AUDIT_SHIM, encoding="utf-8")
        shim.chmod(0o755)
        log = root / "pip-audit.log"
        return requirements, allowlist, shim, log

    def _run(self, requirements, allowlist, shim, log, **kwargs):
        argv = [
            sys.executable,
            str(SCRIPT),
            "--requirements",
            str(requirements),
            "--allowlist",
            str(allowlist),
            "--today",
            kwargs.get("today", "2026-12-15"),
            "--pip-audit",
            str(shim),
        ]
        argv.extend(kwargs.get("extra", []))
        env = os.environ.copy()
        env["AUDIT_LOG"] = str(log)
        env["AUDIT_EXIT"] = str(kwargs.get("audit_exit", 1))
        return subprocess.run(argv, capture_output=True, text=True, env=env)

    def _entry(self, **overrides):
        entry = {
            "id": "GHSA-1111-2222-3333",
            "owner": "HugoXK",
            "expires": "2026-12-31",
            "reason": "upstream fix tracked",
        }
        entry.update(overrides)
        return entry

    def test_unallowlisted_advisory_fails_and_names_the_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, shim, log = self._setup(tmp)
            result = self._run(
                requirements, allowlist, shim, log, audit_exit=1
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("GHSA-1111-2222-3333", result.stderr)
            logged = log.read_text(encoding="utf-8")
            self.assertIn("--requirement %s" % requirements, logged)
            self.assertNotIn("--ignore-vuln", logged)
            self.assertNotIn("dependency audit: clean", result.stdout)

    def test_valid_unexpired_allowlist_passes_ignore_vuln_and_cleans(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, shim, log = self._setup(
                tmp, {"schema": 1, "exceptions": [self._entry()]}
            )
            result = self._run(
                requirements, allowlist, shim, log, audit_exit=0
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            logged = log.read_text(encoding="utf-8")
            self.assertIn("--ignore-vuln GHSA-1111-2222-3333", logged)
            self.assertIn(
                "dependency audit: clean (1 requirement file(s), 1 active allowlist id(s))",
                result.stdout,
            )

    def test_allowlist_entry_is_active_on_its_expiry_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, shim, log = self._setup(
                tmp,
                {"schema": 1, "exceptions": [self._entry(expires="2026-12-15")]},
            )
            result = self._run(
                requirements,
                allowlist,
                shim,
                log,
                today="2026-12-15",
                audit_exit=0,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "--ignore-vuln GHSA-1111-2222-3333",
                log.read_text(encoding="utf-8"),
            )

    def test_expired_allowlist_fails_before_pip_audit_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, shim, log = self._setup(
                tmp,
                {"schema": 1, "exceptions": [self._entry(expires="2026-12-01")]},
            )
            result = self._run(
                requirements, allowlist, shim, log, audit_exit=0
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("expired on 2026-12-01", result.stderr)
            self.assertFalse(log.exists(), "pip-audit must not run")

    def test_malformed_allowlist_fails_before_pip_audit_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, shim, log = self._setup(
                tmp, allowlist_raw="{not json"
            )
            result = self._run(
                requirements, allowlist, shim, log, audit_exit=0
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("invalid JSON", result.stderr)
            self.assertFalse(log.exists(), "pip-audit must not run")

    def test_unknown_key_and_missing_owner_fail_before_pip_audit_runs(self):
        for entry, expected in (
            (self._entry(extra="x"), "unknown key 'extra'"),
            (self._entry(owner=""), "missing owner"),
        ):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                requirements, allowlist, shim, log = self._setup(
                    tmp, {"schema": 1, "exceptions": [entry]}
                )
                result = self._run(
                    requirements, allowlist, shim, log, audit_exit=0
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertFalse(log.exists(), "pip-audit must not run")

    def test_pip_audit_nonzero_exit_fails_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, shim, log = self._setup(tmp)
            result = self._run(
                requirements, allowlist, shim, log, audit_exit=2
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("Found 1 known vulnerability", result.stderr)
            self.assertIn("GHSA-1111-2222-3333", result.stderr)
            self.assertNotIn("dependency audit: clean", result.stdout)

    def test_missing_requirements_file_fails_without_running_pip_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, allowlist, shim, log = self._setup(tmp)
            missing = Path(tmp) / "does-not-exist.txt"
            result = self._run(missing, allowlist, shim, log, audit_exit=0)
            self.assertEqual(result.returncode, 1)
            self.assertIn("does not exist", result.stderr)
            self.assertFalse(log.exists(), "pip-audit must not run")

    def test_missing_pip_audit_executable_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, _, log = self._setup(tmp)
            result = self._run(
                requirements,
                allowlist,
                Path(tmp) / "no-such-pip-audit",
                log,
                audit_exit=0,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("could not run", result.stderr)

    def test_invalid_today_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            requirements, allowlist, shim, log = self._setup(tmp)
            result = self._run(
                requirements,
                allowlist,
                shim,
                log,
                today="2026-13-40",
                audit_exit=0,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("not YYYY-MM-DD", result.stderr)

    def test_default_run_audits_both_requirement_locks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowlist = root / "allowlist.json"
            allowlist.write_text(
                json.dumps({"schema": 1, "exceptions": []}), encoding="utf-8"
            )
            shim = root / "pip-audit"
            shim.write_text(PIP_AUDIT_SHIM, encoding="utf-8")
            shim.chmod(0o755)
            log = root / "pip-audit.log"
            env = os.environ.copy()
            env["AUDIT_LOG"] = str(log)
            env["AUDIT_EXIT"] = "0"
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--allowlist",
                    str(allowlist),
                    "--today",
                    "2026-12-15",
                    "--pip-audit",
                    str(shim),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("requirements-dev.txt", lines[0])
            self.assertIn("requirements-release.txt", lines[1])
            self.assertIn(
                "dependency audit: clean (2 requirement file(s), 0 active allowlist id(s))",
                result.stdout,
            )


class AuditCiWiringTest(unittest.TestCase):
    """AC4: CI installs the hashed dev lock and runs this exact runner."""

    def test_dependency_audit_job_installs_lock_and_runs_runner(self):
        workflow = parse_workflow(CI.read_text(encoding="utf-8"))
        job = workflow["jobs"]["dependency-audit"]
        steps = [step for step in (job.get("steps") or []) if isinstance(step, dict)]
        runs = [str(step.get("run", "")) for step in steps]
        self.assertTrue(
            any(
                "python -m pip install --disable-pip-version-check --require-hashes -r requirements-dev.txt"
                in run
                for run in runs
            ),
            runs,
        )
        self.assertTrue(
            any("python scripts/audit_dependencies.py" in run for run in runs),
            runs,
        )
        setup = [
            step
            for step in steps
            if str(step.get("uses", "")).startswith("actions/setup-python@")
        ]
        self.assertEqual(len(setup), 1)
        self.assertEqual((setup[0].get("with") or {}).get("python-version"), "3.12")
        self.assertEqual(job.get("if"), "github.event_name != 'pull_request' || github.event.action != 'edited'")

    def test_ci_ok_aggregates_the_dependency_audit(self):
        workflow = parse_workflow(CI.read_text(encoding="utf-8"))
        self.assertIn("dependency-audit", workflow["jobs"]["ci-ok"]["needs"])


if __name__ == "__main__":
    unittest.main()

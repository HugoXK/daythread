"""The type gate must fail on new errors and stale baseline entries.

These tests run the real helper as a subprocess against temporary fixtures, so
the repository's own baseline is never touched.  They use the same pinned mypy
as `make typecheck`; only the fixture source and baseline change.
"""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
GATE = REPO_ROOT / "scripts" / "type_gate.py"

MYPY_INI = """[mypy]
files = pkg/mod.py
follow_imports = silent
check_untyped_defs = True
show_error_codes = True
pretty = False
show_column_numbers = False
"""

CLEAN_SOURCE = """\
def add(x: int) -> int:
    return x + 1
"""

BROKEN_SOURCE = """\
def broken() -> int:
    return "not an int"
"""


def _fixture(case, source, baseline):
    temp = tempfile.TemporaryDirectory()
    case.addCleanup(temp.cleanup)
    root = Path(temp.name)
    (root / "pkg").mkdir()
    (root / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (root / "pkg" / "mod.py").write_text(source, encoding="utf-8")
    (root / "mypy.ini").write_text(MYPY_INI, encoding="utf-8")
    baseline_path = root / "baseline.txt"
    baseline_path.write_text(baseline, encoding="utf-8")
    return root, baseline_path


def _run_gate(root, baseline_path):
    return subprocess.run(
        [
            sys.executable,
            str(GATE),
            "--root",
            str(root),
            "--baseline",
            str(baseline_path),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )


@unittest.skipUnless(
    importlib.util.find_spec("mypy") is not None,
    "mypy is not installed; install the dev extra for the type-gate tests",
)
class TypeGateTest(unittest.TestCase):
    def _fixture(self, source, baseline):
        return _fixture(self, source, baseline)

    def _run_gate(self, root, baseline_path):
        return _run_gate(root, baseline_path)

    def test_clean_tree_passes(self):
        root, baseline = self._fixture(CLEAN_SOURCE, "")
        result = self._run_gate(root, baseline)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("type gate: OK", result.stdout)

    def test_new_error_and_stale_entry_fail(self):
        stale = "pkg/mod.py:99:arg-type  # owner=test issue=#66\n"
        root, baseline = self._fixture(BROKEN_SOURCE, stale)
        result = self._run_gate(root, baseline)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("NEW type errors", result.stdout)
        self.assertIn("pkg/mod.py:2:return-value", result.stdout)
        self.assertIn("STALE baseline entries", result.stdout)
        self.assertIn("pkg/mod.py:99:arg-type", result.stdout)
        self.assertIn("type gate: FAIL (1 new, 1 stale)", result.stdout)


class BaselineContractTest(unittest.TestCase):
    """The gate's fail-closed configuration paths, without needing mypy."""

    def _config_failure(self, baseline):
        root, baseline_path = _fixture(self, CLEAN_SOURCE, baseline)
        return _run_gate(root, baseline_path)

    def test_missing_baseline_file_is_exit_2(self):
        root, _ = _fixture(self, CLEAN_SOURCE, "")
        result = _run_gate(root, root / "absent.txt")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("baseline file not found", result.stdout + result.stderr)

    def test_entry_without_owner_is_exit_2(self):
        result = self._config_failure("pkg/mod.py:6:arg-type\n")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("owner", result.stdout + result.stderr)

    def test_malformed_entry_is_exit_2(self):
        result = self._config_failure("oops\n")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("expected", result.stdout + result.stderr)

    def test_duplicate_entry_is_exit_2(self):
        entry = "pkg/mod.py:6:arg-type  # owner=test issue=#66\n"
        result = self._config_failure(entry + entry)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("duplicate baseline entry", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

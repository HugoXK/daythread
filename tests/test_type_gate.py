"""The type gate must fail on new errors and stale baseline entries.

These tests run the real helper as a subprocess against temporary fixtures, so
the repository's own baseline is never touched.  They use the same pinned mypy
as `make typecheck`; only the fixture source and baseline change.
"""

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


class TypeGateTest(unittest.TestCase):
    def _fixture(self, source, baseline):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "pkg").mkdir()
        (root / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (root / "pkg" / "mod.py").write_text(source, encoding="utf-8")
        (root / "mypy.ini").write_text(MYPY_INI, encoding="utf-8")
        baseline_path = root / "baseline.txt"
        baseline_path.write_text(baseline, encoding="utf-8")
        return root, baseline_path

    def _run_gate(self, root, baseline_path):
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


if __name__ == "__main__":
    unittest.main()

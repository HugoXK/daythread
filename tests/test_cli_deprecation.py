import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread.cli import main


class DeprecationPolicyTest(unittest.TestCase):
    """S4 of #123: a deprecated command names its removal version once."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--home", str(self.home)] + argv)
        return code, out.getvalue(), err.getvalue()

    def test_deprecated_command_warns_once(self):
        code, out, err = self._run(["migrate"])
        self.assertEqual(code, 0, err)
        self.assertEqual(err.count("deprecated"), 1)
        self.assertIn("'dt migrate' is deprecated", err)
        self.assertIn("will be removed in 0.30", err)
        self.assertIn("use 'dt db migrate' instead", err)
        self.assertNotIn("deprecated", out)

    def test_replacement_does_not_warn(self):
        code, out, err = self._run(["db", "migrate"])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertNotIn("deprecated", out)


if __name__ == "__main__":
    unittest.main()

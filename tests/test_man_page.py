"""#123 S2: the dt(1) man page is rendered from the argparse parser."""

import unittest
from pathlib import Path

from daythread import manpage
from daythread.cli import build_parser


class ManPageTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def setUp(self):
        self.parser = build_parser()
        self.text = manpage.render_man(self.parser)

    def test_man_names_every_command_and_option(self):
        self.assertIn(".TH DT 1", self.text)
        for name, _ in manpage.commands(self.parser):
            self.assertIn(name.replace("-", "\\-"), self.text)
        for flags, _ in manpage.options(self.parser):
            first = flags.split(",")[0].strip()
            self.assertIn(first.replace("-", "\\-"), self.text)

    def test_man_has_the_required_sections(self):
        for section in (".SH NAME", ".SH SYNOPSIS", ".SH DESCRIPTION", ".SH COMMANDS", ".SH OPTIONS"):
            self.assertIn(section, self.text)

    def test_generation_is_deterministic(self):
        self.assertEqual(self.text, manpage.render_man(build_parser()))

    def test_committed_man_page_is_current(self):
        committed = (self.ROOT / "docs" / "man" / "dt.1").read_text(encoding="utf-8")
        self.assertEqual(committed, self.text)


if __name__ == "__main__":
    unittest.main()

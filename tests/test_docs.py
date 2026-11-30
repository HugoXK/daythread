import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CliReferenceTableTest(unittest.TestCase):
    def test_every_row_of_every_table_has_the_header_cell_count(self):
        """An unescaped pipe inside a cell splits it into extra cells.

        `dt db status|verify|migrate` used to render as three cells because the
        pipe was not escaped; GFM honours `\\|` inside code spans, so the
        reference may keep the pipes but must escape them.
        """
        lines = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8").splitlines()
        header_cells = None
        offenders = []
        for number, line in enumerate(lines, 1):
            if not line.startswith("|"):
                header_cells = None
                continue
            cells = re.split(r"(?<!\\)\|", line)[1:-1]
            if header_cells is None:
                header_cells = len(cells)
            elif len(cells) != header_cells:
                offenders.append((number, len(cells), header_cells, line.strip()))
        self.assertEqual(offenders, [])


class ChangelogTest(unittest.TestCase):
    def test_unreleased_section_names_the_dt_net_surface(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        unreleased = text.split("## Unreleased", 1)[1].split("\n## ", 1)[0]
        self.assertIn("dt net", unreleased)


if __name__ == "__main__":
    unittest.main()

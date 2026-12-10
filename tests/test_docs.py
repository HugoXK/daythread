import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Every reference table in the repo is guarded, not only `docs/CLI.md`: the
# splitting defect is a property of the Markdown, so a new table in any doc is
# in scope from the day it is written.
REFERENCE_TABLES = [
    ROOT / "README.md",
    ROOT / "CHANGELOG.md",
    *sorted((ROOT / "docs").rglob("*.md")),
]


def table_cell_offenders(lines):
    """Rows whose cell count disagrees with their header's, given table lines.

    GFM splits a row on every pipe that is not escaped as `\\|`, so an
    unescaped pipe inside a code span renders as extra columns. Returned rows
    carry the 1-based line number so a failure names the file position.
    """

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
    return offenders


def _review_security_section():
    """The `risk:T3` Security section of `docs/REVIEW.md`, for the pins below."""
    text = (ROOT / "docs" / "REVIEW.md").read_text(encoding="utf-8")
    section = text.split("## Security evidence on `risk:T3` pull requests", 1)[1]
    return " ".join(section.split("\n## ", 1)[0].split())


class ReferenceTableTest(unittest.TestCase):
    def test_every_row_of_every_table_has_the_header_cell_count(self):
        """An unescaped pipe inside a cell splits it into extra cells.

        `dt db status|verify|migrate` used to render as three cells because the
        pipe was not escaped; GFM honours `\\|` inside code spans, so the
        reference may keep the pipes but must escape them.
        """
        failures = []
        for path in REFERENCE_TABLES:
            offenders = table_cell_offenders(
                path.read_text(encoding="utf-8").splitlines()
            )
            for number, cells, expected, line in offenders:
                failures.append(
                    "{}:{}: {} cells, header has {}: {}".format(
                        path.relative_to(ROOT), number, cells, expected, line
                    )
                )
        self.assertEqual(failures, [])

    def test_the_guard_reports_an_unescaped_pipe_and_skips_the_escaped_form(self):
        """The guard has teeth: a synthetic table pins both outcomes."""
        unescaped = [
            "| action | detail |",
            "| --- | --- |",
            "| `a|b` | one row |",
        ]
        escaped = [
            "| action | detail |",
            "| --- | --- |",
            "| `a\\|b` | one row |",
        ]
        self.assertEqual(len(table_cell_offenders(unescaped)), 1)
        self.assertEqual(table_cell_offenders(escaped), [])


class ReviewDocTest(unittest.TestCase):
    def test_the_doc_says_the_gate_never_fails_open_on_an_exception(self):
        """`#218` AC5: the fail-closed rule is prose a reader can find, and pinned."""
        text = (ROOT / "docs" / "REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("## The gate never fails open", text)
        section = " ".join(text.split("## The gate never fails open", 1)[1].split())
        self.assertIn(
            "a re-run that errors publishes `failure` instead of inheriting a "
            "previous `success`",
            section,
        )
        self.assertIn("gate could not evaluate", section)
        self.assertIn("no check was published", section)

    def test_the_t3_security_section_states_the_rule_and_its_limit(self):
        text = (ROOT / "docs" / "REVIEW.md").read_text(encoding="utf-8")
        self.assertIn("## Security evidence on `risk:T3` pull requests", text)
        section = text.split("## Security evidence on `risk:T3` pull requests", 1)[1]
        section = section.split("\n## ", 1)[0]
        self.assertIn("Security: <40-hex sha> — CLEAR|BLOCK", section)
        self.assertIn("Security-clear:", section)
        self.assertIn("relayed", section)
        self.assertIn("proxied", section)
        self.assertIn("fenced or indented lines are void", section)
        self.assertIn("four or more leading spaces render it as a", section)
        self.assertIn(
            "A body that carries a void form anywhere is rejected even when a",
            section,
        )
        flat = " ".join(section.split())
        self.assertIn("does not prove that the Security seat wrote it", flat)
        self.assertIn("the authorship half of `#202` is routed", flat)

    def test_the_t3_security_section_states_the_poster_allowlist(self):
        """`#318` AC: who may post the line, fail-closed, and what stays open."""
        section = _review_security_section()
        self.assertIn("securityPosters", section)
        self.assertIn("`.github/agent/review-policy.json`", section)
        self.assertIn("failure that names the key", section)
        self.assertIn("Every comment page is read", section)
        self.assertIn("after the hundredth comment", section)
        self.assertIn("`#319`", section)

    def test_the_doc_states_the_opens_with_rule_after_any_leading_prefix(self):
        """`#219` AC5a/5d: one prose predicate, prefixed; the general sentence."""
        section = _review_security_section()
        self.assertIn("once any leading non-letter characters are ignored", section)
        self.assertIn("Plain prose counts", section)
        self.assertIn("the same rule with nothing in front of the word", section)

    def test_the_doc_states_the_carries_a_claim_rule_and_names_the_shapes(self):
        """`#219` AC5b: claims void "anywhere", with the eight shapes named."""
        section = _review_security_section()
        self.assertIn(
            "carries a decision-shaped `Security:` claim anywhere, whatever precedes it",
            section,
        )
        for shape in (
            "relayed",
            "list item",
            "emphasis",
            "table row",
            "tilde",
            "underscore",
            "heading",
            "ordered list",
        ):
            with self.subTest(shape=shape):
                self.assertIn(shape, section)

    def test_the_doc_records_the_inline_code_span_exemption(self):
        """`#219` AC5c: quotations are dropped before the two rules run."""
        section = _review_security_section()
        self.assertIn("Single-line inline code spans are dropped before", section)
        self.assertIn("a quotation is not a claim", section)
        self.assertIn("Fenced blocks get no exemption of their own", section)

    def test_the_doc_tells_seats_not_to_paste_a_claim(self):
        """`#219` AC5: the seat-facing line, so the exemption is usable."""
        section = _review_security_section()
        self.assertIn("do not paste a", section)
        self.assertIn("put it in backticks", section)

    def test_the_four_statements_appear_in_order(self):
        section = _review_security_section()
        anchors = (
            "once any leading non-letter characters are ignored",
            "carries a decision-shaped `Security:` claim anywhere",
            "Single-line inline code spans are dropped before",
            "do not paste a",
        )
        positions = [section.find(item) for item in anchors]
        self.assertTrue(all(position >= 0 for position in positions), positions)
        self.assertEqual(positions, sorted(positions), positions)


class CliMigrationDocTest(unittest.TestCase):
    def test_the_migration_section_states_the_snapshot_collision_name(self):
        """#222 AC4: `docs/CLI.md` names the `-N` collision form and its bound."""
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        self.assertIn("## Schema migrations", text)
        section = text.split("## Schema migrations", 1)[1].split("\n## ", 1)[0]
        section = " ".join(section.split())
        self.assertIn("pre-migrate-v<from>-to-v<to>-<utc>-<pid>.db", section)
        self.assertIn("-<pid>-<N>.db", section)
        self.assertIn("`N` from 1 to 15", section)
        self.assertIn("created exclusively at mode `0600`", section)
        self.assertIn("never reusing the existing file", section)


class BudgetSecondsDocTest(unittest.TestCase):
    def test_the_two_seconds_branches_are_both_documented(self):
        """#282 AC5: a denial and an in-step kill read differently, both recorded."""
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        section = text.split("Charges are measured, not claimed by the tool", 1)[1]
        section = " ".join(section.split("\n## ", 1)[0].split())
        self.assertIn(
            "a pre-step estimate denial refuses the step before it runs", section
        )
        self.assertIn(
            "an in-step cap kill stops a step that had already started", section
        )
        self.assertIn("names the allowance and the elapsed time", section)
        self.assertIn(
            "A plain step timeout with no cap in play stays a `TimeoutError`",
            section,
        )


class BudgetEgressDocTest(unittest.TestCase):
    def test_the_egress_dimension_is_documented_as_estimated_until_measured(self):
        """#279 AC4: per-dimension measured vs estimated, and the bytes channel."""
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        section = text.split("Charges are measured, not claimed by the tool", 1)[1]
        section = " ".join(section.split("\n## ", 1)[0].split())
        self.assertIn("`tokens` and `cost_usd` are measured", section)
        self.assertIn("`egress_bytes` is the value a tool reports", section)
        self.assertIn('data["bytes_out"]', section)
        self.assertIn("otherwise the `TOOL_ESTIMATES` figure", section)
        self.assertIn("recorded as an estimate rather than a measurement", section)
        self.assertIn("`measured` and `estimated` totals", section)


class SandboxDocAgreementTest(unittest.TestCase):
    """#341 F3: the field table must not contradict the backend table."""

    def _sandbox(self):
        return (ROOT / "docs" / "security" / "SANDBOX.md").read_text(encoding="utf-8")

    def test_the_field_table_does_not_revive_the_blanket_refusal(self):
        """Only `bwrap` refuses a declared `fs_read`; the old row said all three.

        `sandbox-exec` turns it into `(allow file-read*)` subpaths, `docker`
        into read-only mounts, and `landlock` into read rules, which is what the
        backend table below already said. The field row is the stale one.
        """
        text = self._sandbox()
        self.assertNotIn(
            "refused by name on `sandbox-exec`/`docker`/`bwrap`, whose legacy "
            "surface",
            text,
        )
        self.assertIn("`bwrap` keeps one whole-home surface", text)

    def test_the_narrowed_write_paragraph_names_the_read_write_asymmetry(self):
        """A read grant is not a write grant (#341 F1), and the doc must say so."""
        section = " ".join(self._sandbox().split())
        self.assertIn("a read grant is readable but **not** writable", section)
        self.assertIn("decided from `fs_write` alone", section)

    def test_the_docker_section_documents_the_single_mount(self):
        """#341 F2: the read root equal to a write root is mounted once."""
        section = " ".join(self._sandbox().split())
        self.assertIn("Duplicate mount point", section)
        self.assertIn("is mounted once, read-write", section)


class ChangelogTest(unittest.TestCase):
    def test_unreleased_section_names_the_dt_net_surface(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        unreleased = text.split("## Unreleased", 1)[1].split("\n## ", 1)[0]
        self.assertIn("dt net", unreleased)


class ConnectorSyncDocsTest(unittest.TestCase):
    """#296: the connector sync state and `cap_hit` are in the CLI reference."""

    def _connector_section(self):
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        return text.split("## Connectors and skills", 1)[1].split("\n## ", 1)[0]

    def test_connector_section_documents_the_task_sync_state(self):
        section = self._connector_section()
        for token in ("task_sync_token", "task_sync_page", "task_sync_floor"):
            self.assertIn(token, section)

    def test_connector_section_defines_cap_hit(self):
        self.assertIn("cap_hit", self._connector_section())

    def test_connector_section_says_reset_clears_the_whole_sync_state(self):
        self.assertIn("clears the whole stored sync state", self._connector_section())


class SyncConflictResolutionDocsTest(unittest.TestCase):
    """#82: the resolution surface is documented where it is used."""

    def _cli_sync_section(self):
        text = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
        return text.split("## Sync, relay, backup", 1)[1].split("\n## ", 1)[0]

    def test_the_cli_reference_names_the_resolve_command(self):
        section = self._cli_sync_section()
        for token in (
            "sync conflicts resolve",
            "--expected-local-version",
            "--include-sensitive",
            "sync_conflict_stale",
            "withheld (entity erased)",
        ):
            self.assertIn(token, section)

    def test_the_sync_contract_separates_the_two_conflict_planes(self):
        text = (ROOT / "docs" / "SYNC.md").read_text(encoding="utf-8")
        section = text.split("## Resolving a recorded divergence", 1)[1]
        section = " ".join(section.split("\n## ", 1)[0].split())
        self.assertIn("resolving either does not close the other", section)
        self.assertIn("no new core table", section)
        self.assertIn("losing_payload_hash", section)


class PerformanceDocumentShapeTest(unittest.TestCase):
    """#526: the profile page states the shape the code actually returns.

    `dt profile run --repeat N --json` keeps the last run's samples in the
    top-level `durations_ms` and only metrics in `runs`. The sentence is the
    contract a reader (and the p95 discussion below it) relies on, so a reword
    that flips it back to "one list per run" has to fail here rather than pass
    silently.
    """

    def _profile_section(self):
        text = (ROOT / "docs" / "PERFORMANCE.md").read_text(encoding="utf-8")
        section = text.split("## Baselines and thresholds", 1)[1]
        return " ".join(section.split("\n## ", 1)[0].split())

    def test_the_page_puts_the_samples_on_the_last_run_only(self):
        section = self._profile_section()
        self.assertIn("`durations_ms`", section)
        self.assertIn("the list from the last run", section)
        self.assertIn("`runs` keeps metrics, not samples", section)

    def test_the_page_does_not_claim_one_list_of_every_run(self):
        section = self._profile_section()
        self.assertNotIn("one list per run", section)
        self.assertNotIn("every run's samples", section)


if __name__ == "__main__":
    unittest.main()

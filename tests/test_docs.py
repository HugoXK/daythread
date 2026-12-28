import contextlib
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from daythread import cli, errors, migrations

ROOT = Path(__file__).resolve().parents[1]

CODE_PATTERN = re.compile(r"^code: ([a-z_]+) ", re.MULTILINE)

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

    def test_the_seat_section_names_the_marker_and_the_reader_behaviour(self):
        """#562 AC5: the marker is a literal, and the reader's behaviour is prose.

        Line numbers drift, so the doc states what the reader does — an explicit
        count used as-is, an absent key floored at two, `need > nadm` refused —
        and the test pins those sentences rather than the shell's line numbers.
        """
        text = (ROOT / "docs" / "REVIEW.md").read_text(encoding="utf-8")
        marker = "### Seats on a `risk:T3` pull request"
        self.assertIn(marker, text)
        section = text.split(marker, 1)[1].split("\n## ", 1)[0]
        flat = " ".join(section.split())
        self.assertIn("`t3Exemption`", flat)
        self.assertIn("`ruling-c`", flat)
        self.assertIn("`teams/bin/check-verdict.sh`", flat)
        self.assertIn("an explicit positive integer `t3Seats` is used as-is", flat)
        self.assertIn("an absent key falls back to the floor of two", flat)
        self.assertIn(
            "a policy whose `need` exceeds the logins it admits (`need > nadm`) is "
            "refused rather than satisfied by counting one login twice",
            flat,
        )
        # The in-repo gate must stay described as reading no seat key.
        self.assertIn("ignores `t3Seats` and `seatLogins`", flat)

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

    def test_connector_section_defines_the_cap_reason_and_its_remedy(self):
        section = self._connector_section()
        for token in ("cap_reason", "cap_resumes", "cap_limit", "connector.max_items"):
            self.assertIn(token, section)

    def test_connector_section_names_every_cap_reason_and_its_own_bound(self):
        # A reason that is documented without its bound lets a consumer offer a
        # remedy that cannot work: GitHub's page constant is not the window.
        section = self._connector_section()
        for reason in ("page", "window", "scan_budget", "document_cap", "pages",
                       "messages", "provider"):
            self.assertIn("`{}`".format(reason), section)
        for bound in ("GITHUB_MAX_PAGES", "5000", "500", "10",
                      "connector.max_items"):
            self.assertIn(bound, section)
        # A message budget is named as the budget that stopped the pass, not as
        # a window a later sync would drain.
        self.assertIn("detail budget", section)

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


RECIPE_DOCS = (ROOT / "docs" / "RECIPES.md", ROOT / "docs" / "TROUBLESHOOTING.md")


def fenced_sh_blocks(path):
    """Return `(line_number, body)` for every ```sh block in `path`.

    The line number is the first line *inside* the fence, so a failure points at
    the command a reader would have copy-pasted rather than at the fence.
    """
    blocks = []
    body = None
    opened_at = 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if body is None:
            if stripped == "```sh":
                body = []
                opened_at = number + 1
            continue
        if stripped == "```":
            blocks.append((opened_at, "\n".join(body)))
            body = None
            continue
        body.append(line)
    if body is not None:
        raise AssertionError(
            "{}: unterminated ```sh block opened at line {}".format(
                path.relative_to(ROOT), opened_at
            )
        )
    return blocks


def not_run_reason(body):
    """The declared reason a block is skipped, or None when it must execute.

    The marker is the block's first non-blank line, so a block cannot be
    half-skipped: either the whole block runs or the reason is printed.
    """
    for line in body.splitlines():
        if not line.strip():
            continue
        if line.lstrip().startswith("# not run:"):
            return line.split(":", 1)[1].strip()
        return None
    return None


PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

# `docs/RECIPES.md` promises every runnable block works with no network. That is
# enforced, not assumed: the block's interpreter imports this shim first, and an
# outbound connect or name lookup raises, so a block that grows a network
# dependency fails here instead of on a user's machine.
NETWORK_SHIM = '''\
"""Deny outbound network calls while the documented recipe blocks run."""

import socket


def _deny(*args, **kwargs):
    raise OSError("network access is disabled while running the documented recipes")


socket.socket.connect = _deny
socket.socket.connect_ex = _deny
socket.create_connection = _deny
socket.getaddrinfo = _deny
'''


class RecipeBlocksRunTest(unittest.TestCase):
    """#474/#457: a documented command that no longer works fails here, not for a user.

    Each block runs in a fresh temporary `DAYTHREAD_HOME` with a fresh working
    directory, `LC_ALL=C` and a pinned `TMPDIR`, under `bash -euo pipefail` — so
    a command that starts exiting non-zero is a test failure instead of a
    runtime surprise. Every socket connect and name lookup in that interpreter
    is denied by the `sitecustomize` shim this class writes, so "no network" is
    enforced rather than assumed. `dt` and `python3` are shimmed to the
    interpreter running the suite, which is what lets a checkout run the blocks
    before anything is installed.
    """

    def _bash(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not on PATH; the documented blocks are sh scripts")
        return bash

    def _run(self, bash, body):
        workdir = tempfile.mkdtemp(prefix="dt-recipe-cwd.")
        home = tempfile.mkdtemp(prefix="dt-recipe-home.")
        shim = tempfile.mkdtemp(prefix="dt-recipe-net.")
        try:
            Path(shim, "sitecustomize.py").write_text(NETWORK_SHIM, encoding="utf-8")
            preamble = (
                "set -euo pipefail\n"
                "dt() {{ {py} -m daythread \"$@\"; }}\n"
                "python3() {{ {py} \"$@\"; }}\n".format(py=shlex.quote(sys.executable))
            )
            env = dict(os.environ)
            # A proxy would make a network call look like a local one; drop the
            # whole family so a block cannot route through the host's proxy.
            for key in PROXY_VARS:
                env.pop(key, None)
            env.update(
                {
                    "PYTHONPATH": os.pathsep.join((shim, str(ROOT))),
                    "DAYTHREAD_HOME": home,
                    "TMPDIR": tempfile.gettempdir(),
                    "LC_ALL": "C",
                    "LANG": "C",
                    "NO_COLOR": "1",
                }
            )
            for key in ("DAYTHREAD_PASSPHRASE", "DAYTHREAD_BACKUP_PASSPHRASE"):
                env.pop(key, None)
            completed = subprocess.run(
                [bash, "-c", preamble + body],
                cwd=workdir,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=120,
            )
            return completed.returncode, completed.stdout.decode("utf-8", "replace")
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            shutil.rmtree(home, ignore_errors=True)
            shutil.rmtree(shim, ignore_errors=True)

    def test_every_documented_shell_block_runs_end_to_end(self):
        bash = self._bash()
        executed = 0
        skipped = []
        for path in RECIPE_DOCS:
            for line, body in fenced_sh_blocks(path):
                reason = not_run_reason(body)
                if reason is not None:
                    self.assertTrue(
                        reason,
                        "{}:{}: a `# not run:` block must carry its reason".format(
                            path.relative_to(ROOT), line
                        ),
                    )
                    skipped.append((path.name, line, reason))
                    continue
                with self.subTest(doc=path.name, line=line):
                    code, output = self._run(bash, body)
                    executed += 1
                    tail = "\n".join(output.splitlines()[-25:])
                    self.assertEqual(
                        code,
                        0,
                        "{}:{}: block exited {}\n{}".format(
                            path.relative_to(ROOT), line, code, tail
                        ),
                    )
        # Exact counts, not `>= 5`: the prose in `docs/RECIPES.md`, `README.md`
        # and `CHANGELOG.md` says five of the six blocks run and one is skipped
        # by design, so a block added, removed or newly skipped must break this.
        self.assertEqual(
            executed, 5, "the recipe docs should keep exactly five runnable blocks"
        )
        self.assertEqual(
            [name for name, _line, _reason in skipped],
            ["RECIPES.md"],
            "exactly one block is skipped; got {}".format(skipped),
        )
        self.assertIn(
            "a conflict row exists only after two homes",
            skipped[0][2],
            "the skipped block is the double-home conflict recipe",
        )

    def test_the_runner_reports_the_line_of_a_failing_command(self):
        """The guard has teeth: a block that exits non-zero is located by line."""
        bash = self._bash()
        code, output = self._run(bash, "echo one\nexit 7\n")
        self.assertEqual(code, 7)
        self.assertIn("one", output)

    def test_the_documented_not_found_recipe_exits_three(self):
        """#474/#457: the prose claims exit 3, and the block's `|| true` hides it."""
        bash = self._bash()
        path = ROOT / "docs" / "RECIPES.md"
        text = path.read_text(encoding="utf-8")
        self.assertIn(
            "exits `3`",
            text,
            "docs/RECIPES.md must name the not_found exit status as 3",
        )
        documented = [
            row
            for row in text.splitlines()
            if "dt sync conflicts resolve deadbeefcafe" in row
        ]
        self.assertEqual(
            len(documented), 1, "recipe 4 should keep exactly one not-found command"
        )
        command = documented[0].replace("|| true", "").strip()
        self.assertTrue(command.startswith("dt sync conflicts resolve "), command)
        body = "\n".join(
            [
                "dt init",
                "dt demo > /dev/null",
                "set +e",
                command,
                "status=$?",
                "set -e",
                'echo "not_found_status=$status"',
                'test "$status" -eq 3',
            ]
        )
        code, output = self._run(bash, body)
        self.assertEqual(code, 0, output[-2000:])
        self.assertIn("code: not_found", output)
        self.assertIn("not_found_status=3", output)

    def test_a_not_run_block_is_skipped_and_its_reason_is_readable(self):
        reason = not_run_reason(
            "# not run: needs two devices\n\ndt sync conflicts resolve <id>\n"
        )
        self.assertEqual(reason, "needs two devices")
        self.assertIsNone(not_run_reason("\ndt init\n"))

    def test_the_runner_denies_network_access(self):
        """#474/#457: "no network" is enforced by the shim, not merely asserted.

        A block that reaches out has to fail here, with the denial readable, so
        a recipe cannot quietly start depending on a reachable host.
        """
        bash = self._bash()
        body = (
            "python3 -c \"import socket; "
            "socket.create_connection(('example.invalid', 80), timeout=2)\""
        )
        code, output = self._run(bash, body)
        self.assertNotEqual(code, 0, "a network call must fail inside a recipe block")
        self.assertIn("network access is disabled", output)

    def test_the_json_dry_run_claim_is_what_the_cli_does(self):
        """Recipe 3 used to say a JSON `--dry-run` still writes; the CLI says otherwise."""
        text = (ROOT / "docs" / "RECIPES.md").read_text(encoding="utf-8")
        self.assertNotIn("still writes", text, "recipe 3 must not claim the flag is ignored")
        bash = self._bash()
        body = "\n".join(
            [
                "dt init",
                "cat > facts.json <<'JSON'",
                '{"facts": [{"subject_type": "person", "subject_id": "maya",',
                '             "predicate": "role", "object": "founder"}]}',
                "JSON",
                "dt fact import facts.json --format json --dry-run",
                'echo "after_dry_run:"',
                "dt fact list",
                "dt fact import facts.json --format json > /dev/null",
                'echo "after_real:"',
                "dt fact list",
            ]
        )
        code, output = self._run(bash, body)
        self.assertEqual(code, 0, output[-2000:])
        self.assertIn("would import 1 fact(s)", output)
        dry_run_part, real_part = output.split("after_real:", 1)
        self.assertIn("no facts", dry_run_part.split("after_dry_run:", 1)[1])
        self.assertNotIn("no facts", real_part)
        self.assertIn("maya", real_part)


class RecipeDocShapeTest(unittest.TestCase):
    """The two documents have to keep the shape the recipes were written for."""

    def _headings(self, name):
        text = (ROOT / "docs" / name).read_text(encoding="utf-8")
        return [
            line[3:].strip() for line in text.splitlines() if line.startswith("## ")
        ]

    def test_the_recipes_document_keeps_five_numbered_recipes(self):
        headings = [h for h in self._headings("RECIPES.md") if h.startswith("Recipe ")]
        self.assertEqual(len(headings), 5, headings)
        self.assertEqual(
            [h.split(" ", 2)[1] for h in headings], ["1", "2", "3", "4", "5"]
        )

    def test_the_troubleshooting_document_keeps_at_least_eight_entries(self):
        entries = self._headings("TROUBLESHOOTING.md")
        self.assertGreaterEqual(len(entries), 8, entries)

    def test_every_troubleshooting_entry_cites_a_real_code_or_an_exit_code(self):
        """A symptom without a `code:` or an exit status is prose, not a lookup."""
        text = (ROOT / "docs" / "TROUBLESHOOTING.md").read_text(encoding="utf-8")
        sections = text.split("\n## ")[1:]
        self.assertTrue(sections)
        # The final section is the "none of the above" catch-all: it points at
        # `dt doctor` rather than naming a code, by design.
        closing = sections[-1]
        self.assertIn("dt doctor", closing)
        cited = 0
        for section in sections[:-1]:
            title = section.splitlines()[0].strip()
            codes = set(CODE_PATTERN.findall(section))
            with self.subTest(entry=title):
                self.assertTrue(
                    codes or "exits" in section,
                    "{}: no `code:` and no exit status mentioned".format(title),
                )
            for code in codes:
                with self.subTest(entry=title, code=code):
                    self.assertIn(
                        code,
                        errors.CATALOG,
                        "{}: {} is not a documented taxonomy code".format(title, code),
                    )
            cited += 1 if codes else 0
        self.assertGreaterEqual(cited, 8, "at least eight entries should name a code")


class TroubleshootingRemediationTest(unittest.TestCase):
    """The quoted `next:` lines have to be the strings the product emits.

    A reader in the middle of a failure copies that line. When the doc's copy
    drifts from `errors.py` — a renamed subcommand, a dropped clause — the copy
    is worse than no doc at all, because it looks authoritative and fails. This
    pins every quoted block to `CatalogEntry.remediation` exactly.
    """

    def _blocks(self):
        text = (ROOT / "docs" / "TROUBLESHOOTING.md").read_text(encoding="utf-8")
        return re.findall(r"```[a-z]*\n(.*?)```", text, re.S)

    def test_every_quoted_next_line_matches_the_taxonomy(self):
        checked = 0
        for block in self._blocks():
            code = re.search(r"^code: ([a-z_]+) ", block, re.MULTILINE)
            if code is None:
                continue
            entry = errors.CATALOG[code.group(1)]
            quoted = re.search(r"^next: (.+)$", block, re.MULTILINE)
            if quoted is None:
                continue
            with self.subTest(code=entry.code):
                self.assertEqual(quoted.group(1).strip(), entry.remediation.strip())
            checked += 1
        self.assertGreaterEqual(checked, 8, "the quoted-block guard found no blocks")


class DocumentedCommandParsesTest(unittest.TestCase):
    """Every backticked `dt …` in the two new pages must name a real command.

    The defect this catches is a documented invocation whose subcommand does
    not exist (`dt db backup`, `dt net allow <host>`): argparse answers an
    `invalid choice` on stderr. A synopsis that stops for a required operand is
    expected — the page cannot supply a live run id — so only rejections that
    name an unknown command, an unknown flag, or an invalid choice count.
    """

    #: Documented as not shipped yet, so naming it is deliberate, not a defect.
    UNSHIPPED = {"dt run replay"}

    def _commands(self, name):
        text = (ROOT / "docs" / name).read_text(encoding="utf-8")
        seen = []
        for match in re.finditer(r"`(dt [^`\n]+)`", text):
            command = match.group(1).strip()
            if command not in seen:
                seen.append(command)
        return seen

    def _rejection(self, command):
        """Parse one documented line; return its stderr, or "" when it parses."""
        argv = shlex.split(re.sub(r"<[^<>]*>", "ARG", command))
        if argv and argv[0] == "dt":
            argv = argv[1:]
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
            stderr
        ):
            try:
                cli.build_parser().parse_args(argv)
            except SystemExit:
                return stderr.getvalue()
        return ""

    def test_every_documented_command_names_a_real_subcommand(self):
        offenders = []
        for name in ("RECIPES.md", "TROUBLESHOOTING.md"):
            for command in self._commands(name):
                if command in self.UNSHIPPED:
                    continue
                rejected = self._rejection(command)
                if "invalid choice" in rejected or "unrecognized arguments" in rejected:
                    offenders.append(
                        "{}: {}".format(name, rejected.strip().splitlines()[-1])
                    )
        self.assertEqual(offenders, [], "\n".join(offenders))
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


RELEASES = ROOT / "docs" / "releases"
MIGRATION_LEDGER_COLUMNS = (
    "| Release | Date (UTC) | From | To | Added | Destructive |"
)
UNRELEASED_TABLE_HEADER = "| Version | Name | Destructive |"
DEPRECATION_COLUMNS = (
    "| Surface | Item | Deprecated since | Replacement | Removal release | "
    "Evidence |"
)
DEPRECATE_CALL = re.compile(
    r'_deprecate\(\s*\w+\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)'
)


def _table_cells(line):
    return [cell.strip() for cell in re.split(r"(?<!\\)\|", line.strip())[1:-1]]


def markdown_table_rows(text, header):
    """Body rows of the first table whose header line is `header`."""
    wanted = _table_cells(header)
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip().startswith("|") and _table_cells(line) == wanted:
            rows = []
            for body in lines[index + 2:]:
                if not body.strip().startswith("|"):
                    break
                rows.append(_table_cells(body))
            return rows
    raise AssertionError("no table with header {!r}".format(header))


def _release_rows():
    text = (RELEASES / "MIGRATIONS.md").read_text(encoding="utf-8")
    columns = _table_cells(MIGRATION_LEDGER_COLUMNS)
    return [
        dict(zip(columns, row))
        for row in markdown_table_rows(text, MIGRATION_LEDGER_COLUMNS)
    ]


def _version_span(cell):
    match = re.match(r"\s*(\d+)\s*[–-]\s*(\d+)", cell)
    assert match, "not a version range: {!r}".format(cell)
    return int(match.group(1)), int(match.group(2))


def parse_version_list(cell):
    """Versions from a cell like `32, 34, 37–55` (single numbers and ranges)."""
    versions = set()
    for part in (part.strip() for part in cell.split(",")):
        if not part or part == "—":
            continue
        span = re.fullmatch(r"(\d+)\s*[–-]\s*(\d+)", part)
        if span:
            versions.update(range(int(span.group(1)), int(span.group(2)) + 1))
        else:
            versions.add(int(part))
    return versions


def deprecation_calls(source):
    """(command, replacement, removal) for every `_deprecate(...)` call."""
    return [match.groups() for match in DEPRECATE_CALL.finditer(source)]


def deprecation_index_problems(calls, rows):
    """Mismatches between `_deprecate(...)` calls and Open index rows."""
    problems = []
    unmatched = list(rows)
    for call in calls:
        matching = [row for row in unmatched if row == call]
        if len(matching) != 1:
            problems.append(
                "call {} has {} matching Open rows".format(call, len(matching))
            )
            continue
        unmatched.remove(matching[0])
    for row in unmatched:
        problems.append("Open row has no matching call: {}".format(row))
    return problems


class MigrationNotesTest(unittest.TestCase):
    """`#128` slice 2: the migration ledger stays tied to the registry."""

    def _text(self):
        return (RELEASES / "MIGRATIONS.md").read_text(encoding="utf-8")

    def test_release_ledger_chain_matches_the_registry(self):
        rows = _release_rows()
        self.assertEqual(
            [row["Release"] for row in rows],
            ["v0.24.0", "v0.25.0", "Unreleased"],
        )
        for previous, current in zip(rows, rows[1:]):
            self.assertEqual(previous["To"], current["From"])
        unreleased = rows[-1]
        previous_to = int(rows[-2]["To"])
        self.assertEqual(int(unreleased["To"]), migrations.LATEST_VERSION)
        start, end = _version_span(unreleased["Added"])
        self.assertEqual(start, previous_to + 1)
        self.assertEqual(end, migrations.LATEST_VERSION)
        expected = {
            m.version
            for m in migrations.MIGRATIONS
            if m.version > previous_to and m.destructive
        }
        self.assertEqual(parse_version_list(unreleased["Destructive"]), expected)

    def test_unreleased_table_matches_the_migration_registry(self):
        rows = markdown_table_rows(self._text(), UNRELEASED_TABLE_HEADER)
        expected = [
            [str(m.version), m.name, "yes" if m.destructive else "no"]
            for m in migrations.MIGRATIONS
            if m.version > 27
        ]
        self.assertEqual(rows, expected)
        self.assertEqual(len(rows), len(migrations.MIGRATIONS) - 27)

    def test_operator_checklist_names_commands_and_snapshot_rule(self):
        text = " ".join(self._text().split())
        for phrase in (
            "dt backup --out DIR",
            "dt db status",
            "dt db migrate --dry-run",
            "dt db migrate",
            "dt db verify",
            "--no-snapshot",
            "forward-only",
            "$HOME/backups/pre-migrate-v<from>-to-v<to>-<utc>-<pid>.db",
            "mode `0600`",
            "reverting needs a restored copy (`dt restore`), not a downgrade",
        ):
            self.assertIn(phrase, text)
        self.assertIn("docs/CLI.md", text)
        self.assertIn("../CLI.md#schema-migrations", text)

    def test_published_ledger_pins_the_tag_facts(self):
        rows = {row["Release"]: row for row in _release_rows()}
        self.assertEqual(rows["v0.24.0"]["To"], "8")
        self.assertEqual(rows["v0.25.0"]["From"], "8")
        self.assertEqual(rows["v0.25.0"]["To"], "27")


class DeprecationIndexTest(unittest.TestCase):
    """`#128` slice 2: the deprecation index mirrors the `_deprecate()` calls."""

    def _text(self):
        return (RELEASES / "DEPRECATIONS.md").read_text(encoding="utf-8")

    def _open_rows(self):
        section = self._text().split("## Open deprecations", 1)[1]
        section = section.split("\n## ", 1)[0]
        rows = markdown_table_rows(section, DEPRECATION_COLUMNS)
        return [
            (row[1].strip("`"), row[3].strip("`"), row[4])
            for row in rows
            if row[1] not in ("*none*", "—")
        ]

    def test_every_deprecate_call_has_a_matching_index_row(self):
        source = (ROOT / "daythread" / "cli.py").read_text(encoding="utf-8")
        calls = deprecation_calls(source)
        self.assertEqual(calls, [("dt migrate", "dt db migrate", "0.30")])
        rows = self._open_rows()
        self.assertEqual(deprecation_index_problems(calls, rows), [])
        self.assertEqual(len(rows), 1)

    def test_index_sections_and_columns_exist(self):
        text = self._text()
        self.assertIn("## Open deprecations", text)
        self.assertIn("## Completed removals", text)
        self.assertIn(DEPRECATION_COLUMNS, text)
        completed = text.split("## Completed removals", 1)[1]
        rows = markdown_table_rows(completed, DEPRECATION_COLUMNS)
        self.assertEqual(rows, [["—", "*none*", "—", "—", "—", "—"]])
        self.assertIn("docs/CLI.md", text)
        self.assertIn("../CLI.md#deprecation-policy", text)

    def test_the_guard_reports_an_unindexed_deprecation(self):
        calls = [("dt old", "dt new", "0.31")]
        rows = [("dt migrate", "dt db migrate", "0.30")]
        problems = deprecation_index_problems(calls, rows)
        self.assertEqual(len(problems), 2)
        self.assertTrue(any("dt old" in problem for problem in problems))
        self.assertTrue(any("dt migrate" in problem for problem in problems))
        self.assertEqual(
            deprecation_index_problems(
                [("dt migrate", "dt db migrate", "0.30")], rows
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()

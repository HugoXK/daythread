"""CLI contract for memory lifecycle, conflicts, and Markdown import."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import memory
from daythread.cli import main
from daythread.db import connect


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class MemoryCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db = self.home / "daythread.db"

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *argv):
        return run_cli(["--home", str(self.home), *argv])

    def add(self, predicate="role", value="founder", *extra):
        code, out, err = self.cli(
            "fact", "add", "--type", "person", "--subject", "maya",
            "--predicate", predicate, "--value", value, *extra,
        )
        self.assertEqual(code, 0, err)
        return json.loads(out) if out.lstrip().startswith("{") else None

    def add_json(self, predicate="role", value="founder", *extra):
        code, out, err = self.cli(
            "--json", "fact", "add", "--type", "person", "--subject", "maya",
            "--predicate", predicate, "--value", value, *extra,
        )
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def test_add_persists_importance_pin_and_decay_exempt(self):
        fact = self.add_json(
            "role", "founder", "--importance", "0.9", "--pin", "--decay-exempt"
        )
        self.assertEqual(fact["importance"], 0.9)
        self.assertTrue(fact["pinned"])
        self.assertTrue(fact["decay_exempt"])
        code, out, err = self.cli("--json", "fact", "show", fact["id"])
        self.assertEqual(code, 0, err)
        shown = json.loads(out)
        self.assertEqual(shown["importance"], 0.9)
        self.assertTrue(shown["pinned"])
        self.assertTrue(shown["decay_exempt"])

    def test_add_rejects_invalid_importance(self):
        code, out, err = self.cli(
            "fact", "add", "--type", "person", "--subject", "maya",
            "--predicate", "role", "--value", "founder", "--importance", "2",
        )
        self.assertEqual(code, 2)
        self.assertIn("validation_error", err)
        self.assertIn("importance", err)

    def test_pin_unpin_archive_restore_and_list_visibility(self):
        fact = self.add_json()
        code, out, err = self.cli("--json", "fact", "pin", fact["id"])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["pinned"])
        code, out, err = self.cli("--json", "fact", "unpin", fact["id"])
        self.assertEqual(code, 0, err)
        self.assertFalse(json.loads(out)["pinned"])
        code, out, err = self.cli(
            "--json", "fact", "archive", fact["id"], "--reason", "stale"
        )
        self.assertEqual(code, 0, err)
        self.assertIsNotNone(json.loads(out)["archived_at"])
        code, out, err = self.cli("--json", "fact", "list")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])
        code, out, err = self.cli("--json", "fact", "list", "--include-archived")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(json.loads(out)), 1)
        code, out, err = self.cli("--json", "fact", "search", "founder")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])
        code, out, err = self.cli(
            "--json", "fact", "search", "founder", "--include-archived"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(len(json.loads(out)), 1)
        code, out, err = self.cli("--json", "fact", "restore", fact["id"])
        self.assertEqual(code, 0, err)
        self.assertIsNone(json.loads(out)["archived_at"])
        code, out, err = self.cli("--json", "fact", "list")
        self.assertEqual(len(json.loads(out)), 1)

    def test_importance_explain_decay_and_archive_stale(self):
        fact = self.add_json()
        code, out, err = self.cli(
            "--json", "fact", "importance", fact["id"], "0.75"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["importance"], 0.75)
        code, out, err = self.cli(
            "--json", "fact", "explain-score", fact["id"], "--half-life", "10"
        )
        self.assertEqual(code, 0, err)
        explanation = json.loads(out)
        self.assertEqual(explanation["half_life_days"], 10)
        self.assertIn("formula", explanation)
        self.assertNotIn("founder", out)
        code, out, err = self.cli(
            "--json", "fact", "decay", "--half-life", "10"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["decayed"], 1)
        code, out, err = self.cli(
            "--json", "fact", "archive-stale", "--threshold", "0", "--min-age-days", "0"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["archived"], 0)
        code, out, err = self.cli("fact", "importance", fact["id"], "3")
        self.assertEqual(code, 2)
        self.assertIn("validation_error", err)
        code, out, err = self.cli("--json", "fact", "explain-score", "missing")
        self.assertEqual(code, 3)
        self.assertIn("not_found", err)

    def test_conflicts_json_and_resolve(self):
        first = self.add_json("timezone", "Asia/Shanghai")
        self.add_json("timezone", "Europe/Berlin")
        code, out, err = self.cli("--json", "fact", "conflicts")
        self.assertEqual(code, 0, err)
        clusters = json.loads(out)
        self.assertEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["status"], "open")
        code, out, err = self.cli("fact", "conflicts")
        self.assertEqual(code, 0, err)
        self.assertIn("Asia/Shanghai", out)
        self.assertIn("Europe/Berlin", out)
        self.assertIn("object:", out)
        code, out, err = self.cli(
            "--json", "fact", "resolve", cluster["id"], "--merge", ""
        )
        self.assertEqual(code, 2)
        self.assertIn("validation_error", err)
        code, out, err = self.cli(
            "--json", "fact", "resolve", cluster["id"],
            "--keep", first["id"], "--reason", "current",
        )
        self.assertEqual(code, 0, err)
        resolved = json.loads(out)
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["resolution"]["mode"], "keep")
        code, out, err = self.cli("--json", "fact", "conflicts")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])
        code, out, err = self.cli("--json", "fact", "conflicts", "--include-resolved")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(json.loads(out)), 1)
        code, out, err = self.cli(
            "--json", "fact", "resolve", cluster["id"],
            "--merge", "UTC",
        )
        self.assertEqual(code, 2)
        self.assertIn("validation_error", err)

    def test_conflict_text_output_shows_taint(self):
        fact = self.add_json("timezone", "Asia/Shanghai")
        conn = self._conn()
        try:
            metadata = dict(fact["metadata"])
            metadata["taint"] = "untrusted"
            memory.edit_fact(conn, fact["id"], metadata=metadata)
        finally:
            conn.close()
        self.add_json("timezone", "Europe/Berlin")
        code, out, err = self.cli("fact", "conflicts")
        self.assertEqual(code, 0, err)
        self.assertIn("taint untrusted", out)
        self.assertIn("taint trusted", out)

    def test_markdown_import_dry_run_apply_and_strict(self):
        vault = self.home / "vault"
        vault.mkdir()
        (vault / "maya.md").write_text(
            "---\nsubject: Maya\nsubject_type: person\n---\n# Maya\n"
            "- role: founder\n- timezone: Asia/Shanghai\n",
            encoding="utf-8",
        )
        code, out, err = self.cli(
            "--json", "fact", "import", str(vault), "--dry-run"
        )
        self.assertEqual(code, 0, err)
        dry = json.loads(out)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["counts"]["new"], 2)
        self.assertEqual(memory.list_facts(self._conn()), [])
        code, out, err = self.cli("--json", "fact", "import", str(vault))
        self.assertEqual(code, 0, err)
        applied = json.loads(out)
        self.assertFalse(applied["dry_run"])
        self.assertEqual(applied["counts"]["new"], 2)
        self.assertEqual(len(memory.list_facts(self._conn())), 2)
        code, out, err = self.cli("--json", "fact", "import", str(vault))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["counts"]["skipped"], 2)
        (vault / "trusted.md").write_text(
            "# Trusted\n- role: founder\n", encoding="utf-8"
        )
        code, out, err = self.cli(
            "--json", "fact", "import", str(vault), "--trusted"
        )
        self.assertEqual(code, 0, err)
        trusted = next(
            item
            for item in memory.list_facts(self._conn())
            if item["subject_id"] == "trusted"
        )
        self.assertEqual(trusted["metadata"]["taint"], "trusted")
        (vault / "bad.md").write_text("---\nsubject: Broken\n- role: x\n", encoding="utf-8")
        code, out, err = self.cli(
            "--json", "fact", "import", str(vault), "--strict"
        )
        self.assertEqual(code, 2)
        self.assertIn("validation_error", err)
        code, out, err = self.cli("fact", "import", str(self.home / "missing"))
        self.assertEqual(code, 2)
        self.assertIn("not exist", err)

    def test_markdown_import_accepts_format_and_path_option(self):
        vault = self.home / "vault"
        vault.mkdir()
        (vault / "note.md").write_text("# Note\n- role: founder\n", encoding="utf-8")
        code, out, err = self.cli(
            "--json", "fact", "import", "--format", "markdown",
            "--path", str(vault), "--vault-name", "notes",
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["vault"], "notes")
        self.assertEqual(result["counts"]["new"], 1)
        code, out, err = self.cli("fact", "import")
        self.assertEqual(code, 2)
        self.assertIn("needs a path", err)

    def test_json_import_remains_compatible(self):
        path = self.home / "facts.json"
        path.write_text(
            json.dumps(
                {
                    "facts": [
                        {
                            "subject_type": "person",
                            "subject_id": "maya",
                            "predicate": "role",
                            "object": "founder",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        code, out, err = self.cli("--json", "fact", "import", str(path))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["imported"], 1)
        self.assertEqual(len(memory.list_facts(self._conn())), 1)

    def test_json_import_dry_run_writes_nothing(self):
        path = self.home / "facts.json"
        path.write_text(
            json.dumps(
                {
                    "facts": [
                        {
                            "subject_type": "person",
                            "subject_id": "maya",
                            "predicate": "role",
                            "object": "founder",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        # Explicit and inferred JSON both honour --dry-run.
        for extra in (("--format", "json"), ()):
            code, out, err = self.cli(
                "--json", "fact", "import", str(path), "--dry-run", *extra
            )
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            self.assertTrue(result["dry_run"])
            self.assertEqual(result["imported"], 1)
            self.assertEqual(memory.list_facts(self._conn()), [])
        code, out, err = self.cli("fact", "import", str(path), "--dry-run")
        self.assertEqual(code, 0, err)
        self.assertIn("would import 1 fact(s)", out)
        self.assertEqual(memory.list_facts(self._conn()), [])
        # A real import still writes and does not claim to be a dry run.
        code, out, err = self.cli("--json", "fact", "import", str(path))
        self.assertEqual(code, 0, err)
        self.assertFalse(json.loads(out)["dry_run"])
        self.assertEqual(len(memory.list_facts(self._conn())), 1)

    def _conn(self):
        return connect(self.db)


if __name__ == "__main__":
    unittest.main()

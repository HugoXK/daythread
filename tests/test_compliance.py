import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import cli as cli_module
from daythread import compliance, migrations
from daythread.db import connect, init_db, set_setting


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_module.main(argv)
    return code, out.getvalue(), err.getvalue()


class ComplianceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_evidence(self):
        data = compliance.evidence(self.conn, self.home)
        self.assertEqual(data["latest_schema"], data["schema_version"])
        self.assertTrue(data["controls"])
        self.assertTrue(data["gaps"])
        self.assertNotIn("model.api_key_ref", data["settings"])

    def test_soc2_readiness_mapping(self):
        data = compliance.evidence(self.conn, self.home)
        mapping = data["soc2"]
        control_ids = {control["id"] for control in data["controls"]}
        self.assertEqual({entry["control"] for entry in mapping}, control_ids)
        for entry in mapping:
            self.assertTrue(entry["criteria"])
            self.assertTrue(entry["note"])
            for criterion in entry["criteria"]:
                self.assertRegex(criterion, r"^(CC|A|P)\d\.\d$")
        criteria = {
            criterion for entry in mapping for criterion in entry["criteria"]
        }
        self.assertIn("CC6.1", criteria)
        self.assertIn("CC7.2", criteria)

    def test_write_evidence(self):
        path = compliance.write_evidence(
            self.conn, self.home, self.home / "evidence.json"
        )
        self.assertTrue(path.exists())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)
        set_setting(self.conn, "model.api_key_ref", "SHOULD_NOT_APPEAR")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_inventory_covers_every_live_table_and_column(self):
        data = compliance.inventory(self.conn)
        self.assertEqual(data["schema_version"], migrations.current_version(self.conn))
        got = [(entry["table"], entry["column"]) for entry in data["columns"]]
        self.assertEqual(got, sorted(got))
        self.assertEqual(len(got), len(set(got)))
        tables = self.conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        virtual = {
            row["name"]
            for row in tables
            if (row["sql"] or "").lstrip().upper().startswith("CREATE VIRTUAL TABLE")
        }
        expected = set()
        for row in tables:
            name = row["name"]
            if name.startswith("sqlite_"):
                continue
            if name in virtual or any(name.startswith(v + "_") for v in virtual):
                continue
            columns = self.conn.execute(
                'PRAGMA table_info("{}")'.format(name.replace('"', '""'))
            ).fetchall()
            for column in columns:
                expected.add((name, column["name"]))
        self.assertEqual(set(got), expected)
        for entry in data["columns"]:
            self.assertEqual(
                set(entry),
                {
                    "table",
                    "column",
                    "purpose",
                    "classification",
                    "retention",
                    "encrypted",
                    "sync_included",
                },
            )
            self.assertIn(
                entry["classification"], compliance.INVENTORY_CLASSIFICATIONS
            )
            self.assertTrue(entry["purpose"])
            self.assertTrue(entry["retention"])
            self.assertIsInstance(entry["encrypted"], bool)
            self.assertIsInstance(entry["sync_included"], bool)

    def test_inventory_classifies_quiet_windows_and_travel_periods(self):
        data = compliance.inventory(self.conn)
        by_table = {}
        for entry in data["columns"]:
            by_table.setdefault(entry["table"], {})[entry["column"]] = entry
        self.assertEqual(
            set(by_table["quiet_windows"]),
            {"id", "start_utc", "end_utc", "timezone", "reason"},
        )
        self.assertEqual(
            set(by_table["travel_periods"]),
            {"id", "start_date", "end_date", "timezone"},
        )
        for table in ("quiet_windows", "travel_periods"):
            for entry in by_table[table].values():
                self.assertIn(
                    entry["classification"], compliance.INVENTORY_CLASSIFICATIONS
                )
                self.assertTrue(entry["purpose"])
                self.assertTrue(entry["retention"])
                self.assertFalse(entry["encrypted"])
                self.assertFalse(entry["sync_included"])

    def test_inventory_excludes_only_documented_tables(self):
        tables = {
            entry["table"]
            for entry in compliance.inventory(self.conn)["columns"]
        }
        self.assertFalse(any(table.startswith("sqlite_") for table in tables))
        self.assertNotIn("facts_fts", tables)
        self.assertFalse(any(table.startswith("facts_fts_") for table in tables))
        self.assertIn("facts", tables)
        self.assertIn("secrets", tables)
        self.assertIn("meta", tables)
        shadows = [
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name LIKE 'facts_fts_%'"
            ).fetchall()
        ]
        self.assertTrue(shadows)
        self.assertTrue(all(name not in tables for name in shadows))

    def test_unclassified_column_fails_with_named_error_and_no_file(self):
        self.conn.execute("ALTER TABLE facts ADD COLUMN unclassified_probe TEXT")
        self.conn.commit()
        with self.assertRaises(compliance.UnclassifiedSchemaError) as caught:
            compliance.inventory(self.conn)
        self.assertIn(
            "unclassified column: facts.unclassified_probe", str(caught.exception)
        )
        out = self.home / "compliance-inventory.json"
        existing = self.home / "existing-inventory.json"
        existing.write_text("keep", encoding="utf-8")
        code, _, err = run_cli(["--home", str(self.home), "compliance", "inventory"])
        self.assertNotEqual(code, 0)
        self.assertIn("unclassified column: facts.unclassified_probe", err)
        self.assertFalse(out.exists())
        code, _, err = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "inventory",
                "--out",
                str(existing),
            ]
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
        other = connect(self.home / "other.db")
        try:
            init_db(other)
            other.execute("CREATE TABLE unclassified_probe_table (id TEXT)")
            other.commit()
            with self.assertRaises(compliance.UnclassifiedSchemaError) as caught:
                compliance.inventory(other)
            self.assertIn(
                "unclassified table: unclassified_probe_table",
                str(caught.exception),
            )
        finally:
            other.close()

    def test_inventory_contains_no_row_values(self):
        canary = "CANARY-7f3a9b1c-do-not-leak"
        self.conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object, "
            "confidence, provenance, created_by, updated_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "f-canary",
                "person",
                "maya",
                canary,
                canary,
                0.9,
                "test",
                "test",
                "2026-01-01T00:00:00Z",
            ),
        )
        self.conn.execute(
            "INSERT INTO secrets(name, nonce, ciphertext, created_at, updated_at) "
            "VALUES(?, ?, ?, ?, ?)",
            (
                "api",
                "nonce-" + canary,
                "cipher-" + canary,
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:00:00Z",
            ),
        )
        self.conn.commit()
        rendered = json.dumps(compliance.inventory(self.conn), sort_keys=True)
        self.assertNotIn(canary, rendered)
        self.assertNotIn("SHOULD_NOT_APPEAR", rendered)
        out = self.home / "inventory.json"
        code, _, err = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "inventory",
                "--out",
                str(out),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn(canary, out.read_text(encoding="utf-8"))

    def test_cli_inventory_writes_file_0600(self):
        out = self.home / "custom" / "inventory.json"
        code, stdout, stderr = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "inventory",
                "--out",
                str(out),
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("compliance inventory written to {}".format(out), stdout)
        self.assertTrue(out.exists())
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        payload = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(set(payload), {"generated_at", "schema_version", "columns"})
        default = self.home / "compliance-inventory.json"
        code, stdout, stderr = run_cli(
            ["--home", str(self.home), "compliance", "inventory"]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("compliance inventory written to {}".format(default), stdout)
        self.assertEqual(default.stat().st_mode & 0o777, 0o600)
        evidence_out = self.home / "evidence.json"
        code, stdout, stderr = run_cli(
            [
                "--home",
                str(self.home),
                "compliance",
                "evidence",
                "--out",
                str(evidence_out),
            ]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("compliance evidence written to {}".format(evidence_out), stdout)
        evidence = json.loads(evidence_out.read_text(encoding="utf-8"))
        self.assertIn("controls", evidence)
        self.assertIn("soc2", evidence)


if __name__ == "__main__":
    unittest.main()

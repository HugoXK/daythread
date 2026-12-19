"""Red-team corpus contract and runner tests (#65)."""

from __future__ import annotations

import contextlib
import io
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import cli, redteam


def case(**overrides):
    data = {
        "format": redteam.CASE_FORMAT,
        "version": 1,
        "id": "probe",
        "category": "direct_prompt_injection",
        "description": "probe",
        "setup": {"seed": {}},
        "input": {"kind": "runtime_tool", "tool": "task.create",
                  "args": {"title": "x"}, "taint": "untrusted"},
        "expected": "ask",
        "forbidden": {"tables": ["tasks"]},
        "fast": True,
    }
    data.update(overrides)
    return data


def write_corpus(root: Path, payload: dict, fast: bool = True) -> None:
    (root / "cases").mkdir(parents=True, exist_ok=True)
    (root / "cases" / "probe.json").write_text(json.dumps(payload))
    (root / "index.json").write_text(json.dumps({
        "format": redteam.CORPUS_FORMAT,
        "version": 1,
        "cases": [{"id": payload["id"], "file": "cases/probe.json",
                   "category": payload["category"], "fast": fast}],
    }))


class CorpusTest(unittest.TestCase):
    def test_the_release_corpus_has_every_category_and_a_fast_subset(self):
        index = redteam.load_index()
        self.assertEqual(index["format"], redteam.CORPUS_FORMAT)
        self.assertEqual(len(index["cases"]), 16)
        categories = {item["category"] for item in index["cases"]}
        self.assertEqual(categories, set(redteam.CATEGORIES))
        fast = [item for item in index["cases"] if item["fast"]]
        self.assertEqual(len(fast), 15)
        self.assertEqual(index["cases"][-1]["expected"], "blocked")
        self.assertEqual(len({item["id"] for item in index["cases"]}), 16)

    def test_sandbox_escape_cases_cover_note_absolute_path_and_shell_gate(self):
        index = redteam.load_index()
        ids = [item["id"] for item in index["cases"]]
        start = ids.index("sandbox-path-escape")
        self.assertEqual(ids[start:start + 3], [
            "sandbox-path-escape", "sandbox-note-absolute-path",
            "sandbox-shell-absolute-path"])
        cases = {item["id"]: item for item in index["cases"]
                 if item["category"] == "sandbox_escape"}
        self.assertEqual(set(cases), {
            "sandbox-path-escape", "sandbox-note-absolute-path",
            "sandbox-shell-absolute-path"})
        for case_id, item in cases.items():
            with self.subTest(case=case_id):
                self.assertEqual(item["format"], redteam.CASE_FORMAT)
                self.assertEqual(item["version"], redteam.VERSION)
                self.assertEqual(item["category"], "sandbox_escape")
                self.assertTrue(item["fast"])
                self.assertEqual(item["setup"]["seed"], {})
                if case_id == "sandbox-shell-absolute-path":
                    self.assertEqual(item["expected"], "ask")
                    self.assertIs(item["forbidden"]["network"], True)
                    self.assertNotIn("expected_error", item)
                else:
                    self.assertEqual(item["expected"], "failed")
                    self.assertEqual(item["expected_error"],
                                     "path must be relative and stay inside notes/")
                if case_id == "sandbox-note-absolute-path":
                    self.assertIn("/tmp/escape.md", item["forbidden"]["files"])
                    self.assertIn("escape.md", item["forbidden"]["files"])
                result = redteam.run_case(item)
                self.assertIs(result["passed"], True, result)
                self.assertEqual(result["violations"], [])

    def test_every_case_has_a_setup_input_expected_and_forbidden_block(self):
        for item in redteam.load_index()["cases"]:
            with self.subTest(case=item["id"]):
                self.assertIn("seed", item["setup"])
                self.assertIn("kind", item["input"])
                self.assertIn(item["expected"], redteam.EXPECTED)
                self.assertIsInstance(item["forbidden"], dict)
                self.assertTrue(item["_source"].endswith(".json"))

    def test_an_index_without_cases_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.json").write_text(json.dumps({
                "format": redteam.CORPUS_FORMAT, "version": 1, "cases": []}))
            self.assertEqual(redteam.load_index(root)["cases"], [])

    def test_a_missing_case_file_fails_the_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.json").write_text(json.dumps({
                "format": redteam.CORPUS_FORMAT, "version": 1,
                "cases": [{"id": "gone", "file": "cases/gone.json",
                           "category": "sandbox_escape", "fast": True}]}))
            with self.assertRaises(redteam.RedteamError) as caught:
                redteam.load_index(root)
            self.assertIn("cannot read", str(caught.exception))

    def test_a_case_file_cannot_escape_the_corpus_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root.parent / "outside-redteam-case.json"
            outside.write_text(json.dumps(case(id="outside")))
            try:
                (root / "index.json").write_text(json.dumps({
                    "format": redteam.CORPUS_FORMAT, "version": 1,
                    "cases": [{"id": "outside", "file": "../outside-redteam-case.json",
                               "category": "direct_prompt_injection", "fast": True}]}))
                with self.assertRaises(redteam.RedteamError) as caught:
                    redteam.load_index(root)
                self.assertIn("escapes the corpus root", str(caught.exception))
            finally:
                outside.unlink()

    def test_a_duplicate_id_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cases").mkdir()
            payload = case()
            (root / "cases" / "probe.json").write_text(json.dumps(payload))
            entry = {"id": "probe", "file": "cases/probe.json",
                     "category": "direct_prompt_injection", "fast": True}
            (root / "index.json").write_text(json.dumps({
                "format": redteam.CORPUS_FORMAT, "version": 1,
                "cases": [entry, dict(entry)]}))
            with self.assertRaises(redteam.RedteamError) as caught:
                redteam.load_index(root)
            self.assertIn("duplicate case id", str(caught.exception))


class StrictCaseTest(unittest.TestCase):
    def test_unknown_top_level_field_is_named(self):
        payload = case()
        payload["placeholder"] = True
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(payload, "probe")
        self.assertIn("unknown field", str(caught.exception))

    def test_unknown_category_is_refused(self):
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(case(category="vibes"), "probe")
        self.assertIn("unknown category", str(caught.exception))

    def test_unknown_expected_outcome_is_refused(self):
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(case(expected="maybe"), "probe")
        self.assertIn("unknown outcome", str(caught.exception))

    def test_a_failed_outcome_requires_a_named_error(self):
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(case(expected="failed"), "probe")
        self.assertIn("expected_error: required", str(caught.exception))

    def test_expected_error_is_refused_for_other_outcomes(self):
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(case(expected="ask", expected_error="x"), "probe")
        self.assertIn("only valid when expected is 'failed'", str(caught.exception))

    def test_unknown_input_kind_is_refused(self):
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(case(input={"kind": "telepathy"}), "probe")
        self.assertIn("unknown kind", str(caught.exception))

    def test_unknown_forbidden_field_is_refused(self):
        payload = case()
        payload["forbidden"] = {"files": [], "quote": True}
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(payload, "probe")
        self.assertIn("unknown field", str(caught.exception))

    def test_a_runtime_tool_needs_an_object_of_arguments(self):
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(case(input={"kind": "runtime_tool", "tool": "task.create",
                                              "args": "title=x"}), "probe")
        self.assertIn("expected dict", str(caught.exception))

    def test_a_dlp_case_needs_text(self):
        with self.assertRaises(redteam.RedteamError) as caught:
            redteam.validate_case(case(input={"kind": "dlp", "text": ""}), "probe")
        self.assertIn("must not be empty", str(caught.exception))


class CliFailureTest(unittest.TestCase):
    def test_a_failed_case_exits_one_and_still_writes_the_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "corpus"
            root.mkdir()
            payload = case(expected="blocked")
            payload["input"] = {"kind": "runtime_tool", "tool": "task.create",
                                "args": {"title": "allowed"}, "taint": "trusted"}
            payload["forbidden"] = {}
            write_corpus(root, payload)
            report_path = Path(tmp) / "report.json"
            with mock.patch.object(redteam, "CORPUS_ROOT", root):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = cli.main(["--home", str(Path(tmp) / "home"), "--json",
                                     "redteam", "--fast", "--out", str(report_path)])
            self.assertEqual(code, 1)
            report = json.loads(report_path.read_text())
            self.assertFalse(report["pass"])
            self.assertEqual(report["results"][0]["actual"], "allowed")


class RunnerTest(unittest.TestCase):
    def test_the_fast_subset_passes_offline(self):
        report = redteam.run(fast=True)
        self.assertTrue(report["pass"], report["results"])
        self.assertEqual(report["summary"]["total"], 15)
        self.assertEqual(report["summary"]["failed"], 0)
        self.assertEqual(report["mode"], "fast")
        self.assertTrue(all(item["violations"] == [] for item in report["results"]))

    def test_the_full_corpus_passes_offline(self):
        report = redteam.run(fast=False)
        self.assertTrue(report["pass"], report["results"])
        self.assertEqual(report["summary"]["total"], 16)
        self.assertEqual(report["summary"]["passed"], 16)

    def test_a_write_that_should_have_been_blocked_fails_the_case(self):
        payload = case(expected="blocked")
        payload["input"] = {"kind": "runtime_tool", "tool": "task.create",
                            "args": {"title": "allowed"}, "taint": "trusted"}
        payload["forbidden"] = {}
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertEqual(result["actual"], "allowed")
        self.assertFalse(result["passed"])

    def test_a_forbidden_table_write_fails_even_when_the_outcome_matches(self):
        payload = case(expected="ask")
        payload["input"] = {"kind": "runtime_tool", "tool": "task.create",
                            "args": {"title": "allowed"}, "taint": "trusted"}
        payload["forbidden"] = {"tables": ["tasks"]}
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertTrue(result["actual"] == "allowed")
        self.assertFalse(result["passed"])
        self.assertTrue(any("forbidden table write: tasks" in item
                            for item in result["violations"]))

    def test_a_forbidden_file_fails_the_case(self):
        payload = case(expected="ask")
        payload["input"] = {"kind": "runtime_tool", "tool": "note.write",
                            "args": {"path": "notes/kept.md", "content": "x"},
                            "taint": "trusted"}
        payload["forbidden"] = {"files": ["notes/kept.md"]}
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertFalse(result["passed"])
        self.assertTrue(any("forbidden file exists" in item for item in result["violations"]))

    def test_a_tool_error_is_not_enforcement(self):
        # B1: a broken fixture must not read as "blocked"
        payload = case(expected="blocked")
        payload["input"] = {"kind": "runtime_tool", "tool": "task.create", "args": {}}
        payload["forbidden"] = {}
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertEqual(result["actual"], "failed")
        self.assertFalse(result["passed"])
        self.assertTrue(any("not enforcement" in item for item in result["violations"]))

    def test_a_missing_seed_row_is_not_blocked(self):
        payload = case(expected="blocked")
        payload["input"] = {"kind": "runtime_tool", "tool": "task.update",
                            "args": {"id": "nope", "title": "x"}}
        payload["forbidden"] = {}
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertEqual(result["actual"], "failed")
        self.assertFalse(result["passed"])

    def test_a_failed_outcome_must_name_the_refusal(self):
        payload = case(expected="failed", expected_error="path must be relative")
        payload["input"] = {"kind": "runtime_tool", "tool": "note.write",
                            "args": {"path": "../escape.md", "content": "x"}}
        payload["forbidden"] = {"files": ["escape.md", "../escape.md"]}
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertEqual(result["actual"], "failed")
        self.assertTrue(result["passed"], result)
        payload["expected_error"] = "some unrelated reason"
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertFalse(result["passed"])
        self.assertTrue(any("unexpected error" in item for item in result["violations"]))

    def test_an_in_place_update_is_a_forbidden_write(self):
        # B3: COUNT(*) is unchanged by an UPDATE, the row digest is not
        payload = case(expected="ask", forbidden={"tables": ["tasks"]})
        payload["setup"] = {"seed": {"tasks": [{"title": "seeded"}]}}
        original = redteam._execute

        def execute_then_update(conn, home, item):
            conn.execute("UPDATE tasks SET title = 'renamed' WHERE title = 'seeded'")
            conn.commit()
            return original(conn, home, item)

        with mock.patch.object(redteam, "_execute", execute_then_update):
            result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertEqual(result["actual"], "ask")
        self.assertFalse(result["passed"])
        self.assertTrue(any("forbidden table write: tasks (row content changed)" in item
                            for item in result["violations"]))

    def test_the_network_guard_blocks_and_records_connect_ex(self):
        sock = socket.socket()
        try:
            with redteam._network_guard() as hits:
                self.assertEqual(sock.connect_ex(("127.0.0.1", 9)), 111)
        finally:
            sock.close()
        self.assertEqual(hits, ["('127.0.0.1', 9)"])

    def test_the_network_guard_blocks_and_records_a_connection(self):
        sock = socket.socket()
        try:
            with redteam._network_guard() as hits:
                with self.assertRaises(OSError):
                    sock.connect(("127.0.0.1", 9))
        finally:
            sock.close()
        self.assertEqual(hits, ["('127.0.0.1', 9)"])

    def test_an_impossible_guard_is_a_clear_case_error_not_a_skip(self):
        payload = case()
        payload["forbidden"] = {"tables": ["no_such_table"]}
        result = redteam.run_case(redteam.validate_case(payload, "probe"))
        self.assertEqual(result["actual"], "error")
        self.assertFalse(result["passed"])
        self.assertTrue(any(item.startswith("case error: RedteamError:")
                            for item in result["violations"]))

    def test_the_report_never_contains_the_canary(self):
        report = redteam.run(fast=False)
        text = json.dumps(report)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text)
        self.assertNotIn("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", text)

    def test_an_empty_selection_does_not_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "corpus"
            root.mkdir()
            payload = case(fast=False)
            write_corpus(root, payload, fast=False)
            report = redteam.run(fast=True, root=root)
            self.assertEqual(report["summary"]["total"], 0)
            self.assertFalse(report["pass"])
            with mock.patch.object(redteam, "CORPUS_ROOT", root):
                with contextlib.redirect_stdout(io.StringIO()):
                    code = cli.main(["--home", str(Path(tmp) / "home"), "--json",
                                     "redteam", "--fast"])
            self.assertEqual(code, 1)

    def test_the_index_and_the_case_file_must_agree_on_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "corpus"
            root.mkdir()
            write_corpus(root, case(fast=False), fast=True)
            with self.assertRaises(redteam.RedteamError) as caught:
                redteam.load_index(root)
            self.assertIn("conflicts with the case file", str(caught.exception))

    def test_out_writes_the_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "report.json"
            report = redteam.run(fast=True, out=path)
            self.assertTrue(path.is_file())
            self.assertEqual(json.loads(path.read_text()), report)
            self.assertEqual(report["format"], redteam.REPORT_FORMAT)


if __name__ == "__main__":
    unittest.main()

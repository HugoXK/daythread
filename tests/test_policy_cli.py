import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import policy, policy_store
from daythread.cli import main
from daythread.db import connect, init_db

DOC = {
    "version": 1,
    "rules": [
        {"id": "allow.send", "decision": "allow", "priority": 5,
         "match": {"risk": "external", "tool": "message.*"},
         "reason": "external mail is allowed"},
        {"id": "deny.external", "decision": "deny", "match": {"risk": "external"},
         "reason": "external calls are denied"},
    ],
}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class PolicyCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _write(self, name, payload):
        path = self.home / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_explain_reports_the_winning_rule_and_chain(self):
        policy_store.activate(self.conn, DOC)
        code, out, err = run_cli(["--home", str(self.home), "--json", "policy",
                                  "explain", "--tool", "message.send"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual((result["decision"], result["rule_id"]), ("deny", "deny.external"))
        self.assertEqual(result["policy_version"], 1)
        # The allow rule is more specific, but deny wins the verdict.
        self.assertEqual([item["rule_id"] for item in result["chain"]],
                         ["allow.send", "deny.external"])
        self.assertEqual([item["selected"] for item in result["chain"]], [False, True])
        self.assertEqual(result["request"]["tool"], "message.send")
        self.assertEqual(result["request"]["risk"], "external")

    def test_explain_redacts_secret_arguments(self):
        policy_store.activate(self.conn, DOC)
        argv = ["--home", str(self.home), "--json", "policy", "explain", "--tool",
                "message.send", "--args",
                '{"authorization": "Bearer s3cret-value", "path": "notes/a.md",'
                ' "headers": {"cookie": "sid=abc"}}']
        code, out, err = run_cli(argv)
        self.assertEqual(code, 0, err)
        self.assertNotIn("s3cret-value", out)
        self.assertNotIn("sid=abc", out)
        rendered = json.loads(out)["args"]
        self.assertEqual(rendered["authorization"], "[REDACTED]")
        self.assertEqual(rendered["headers"]["cookie"], "[REDACTED]")
        self.assertEqual(rendered["path"], "notes/a.md")
        code, out, err = run_cli([arg for arg in argv if arg != "--json"])
        self.assertEqual(code, 0, err)
        self.assertNotIn("s3cret-value", out)
        self.assertIn("[REDACTED]", out)

    def test_export_import_round_trip_preserves_digest_and_bumps_version_once(self):
        policy_store.activate(self.conn, DOC)
        path = self.home / "policy.json"
        code, out, err = run_cli(["--home", str(self.home), "policy", "export",
                                  "--out", str(path)])
        self.assertEqual(code, 0, err)
        exported = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(exported["version"], 1)
        self.assertEqual(exported["digest"], policy_store.document_digest(DOC))
        self.assertEqual((exported["rule_count"], exported["document"]), (2, DOC))
        # Importing the active document is a no-op: the history does not fork.
        code, out, err = run_cli(["--home", str(self.home), "policy", "import", str(path)])
        self.assertEqual(code, 0, err)
        self.assertIn("already active", out)
        self.assertEqual([v["version"] for v in policy_store.versions(self.conn)], [1])
        # A second install starts empty: one import creates exactly one version.
        other = Path(self.tmp.name) / "other"
        other.mkdir()
        code, out, err = run_cli(["--home", str(other), "policy", "import", str(path)])
        self.assertEqual(code, 0, err)
        conn = connect(other / "daythread.db")
        try:
            versions = policy_store.versions(conn)
            self.assertEqual([v["version"] for v in versions], [1])
            self.assertEqual(versions[0]["digest"], policy_store.document_digest(DOC))
            self.assertEqual(policy_store.active_version(conn), 1)
        finally:
            conn.close()

    def test_import_of_unknown_dimension_does_not_activate(self):
        policy_store.activate(self.conn, DOC)
        bad = self._write("unknown-dimension.json", {"version": 1, "rules": [
            {"id": "bad.colour", "decision": "deny", "match": {"colour": "red"}}]})
        code, out, err = run_cli(["--home", str(self.home), "policy", "import", str(bad)])
        self.assertEqual(code, 1)
        self.assertIn("unknown match dimension", err)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        self.assertEqual([v["version"] for v in policy_store.versions(self.conn)], [1])

    def test_import_of_digest_mismatch_is_refused(self):
        policy_store.activate(self.conn, DOC)
        tampered = self._write("tampered.json", {
            "format": "daythread.policy-export.v1", "version": 1,
            "digest": "0" * 64, "rule_count": 2, "document": DOC})
        code, out, err = run_cli(["--home", str(self.home), "policy", "import", str(tampered)])
        self.assertEqual(code, 1)
        self.assertIn("digest", err)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        self.assertEqual([v["version"] for v in policy_store.versions(self.conn)], [1])

    def test_legacy_install_explain_uses_compiled_legacy_rules(self):
        policy.set_policy(self.conn, "external", "deny")
        self.assertIsNone(policy_store.active_version(self.conn))
        code, out, err = run_cli(["--home", str(self.home), "--json", "policy",
                                  "explain", "--tool", "message.send"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertIsNone(result["policy_version"])
        self.assertEqual((result["decision"], result["rule_id"]), ("deny", "legacy.external"))
        self.assertEqual([item["rule_id"] for item in result["chain"]], ["legacy.external"])

    def test_cli_exit_codes_for_malformed_import(self):
        missing = self.home / "missing.json"
        code, out, err = run_cli(["--home", str(self.home), "policy", "import", str(missing)])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)
        broken = self.home / "broken.json"
        broken.write_text("{not json", encoding="utf-8")
        code, out, err = run_cli(["--home", str(self.home), "policy", "import", str(broken)])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)
        code, out, err = run_cli(["--home", str(self.home), "--json", "policy", "explain",
                                  "--tool", "note.write", "--args", "[1, 2]"])
        self.assertEqual(code, 2)
        self.assertIn("JSON object", err)
        code, out, err = run_cli(["--home", str(self.home), "policy", "explain",
                                  "--tool", "no.such.tool"])
        self.assertEqual(code, 2)
        self.assertIn("unknown tool", err)

    def test_export_without_an_active_document_is_refused(self):
        path = self.home / "policy.json"
        code, out, err = run_cli(["--home", str(self.home), "policy", "export",
                                  "--out", str(path)])
        self.assertEqual(code, 1)
        self.assertIn("no active policy document", err)
        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()

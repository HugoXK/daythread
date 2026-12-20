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
DOC2 = {"version": 1, "rules": [
    {"id": "allow.notes", "decision": "allow", "match": {"tool": "note.*"}, "reason": "allow notes"}]}
DOC3 = {"version": 1, "rules": [
    {"id": "deny.notes", "decision": "deny", "match": {"tool": "note.*"}, "reason": "deny notes"}]}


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

    def _import(self, name, payload):
        code, out, err = run_cli(["--home", str(self.home), "policy", "import", str(self._write(name, payload))])
        self.assertEqual(code, 0, err)

    def _rollback_rows(self):
        audit = self.conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'policy.rollback'").fetchone()[0]
        events = self.conn.execute("SELECT COUNT(*) FROM events WHERE type = 'policy.rollback'").fetchone()[0]
        return policy_store.active_version(self.conn), audit, events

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
        self.assertEqual(code, 2)
        self.assertIn("unknown match dimension", err)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        self.assertEqual([v["version"] for v in policy_store.versions(self.conn)], [1])

    def test_import_of_digest_mismatch_is_refused(self):
        policy_store.activate(self.conn, DOC)
        tampered = self._write("tampered.json", {
            "format": "daythread.policy-export.v1", "version": 1,
            "digest": "0" * 64, "rule_count": 2, "document": DOC})
        code, out, err = run_cli(["--home", str(self.home), "policy", "import", str(tampered)])
        self.assertEqual(code, 2)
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
        self.assertEqual(code, 2)
        self.assertIn("no active policy document", err)
        self.assertFalse(path.exists())

    def test_policy_versions_lists_stored_versions_and_active(self):
        self._import("v1.json", DOC)
        self._import("v2.json", DOC2)
        rows = policy_store.versions(self.conn)
        code, out, err = run_cli(["--home", str(self.home), "policy", "versions"])
        self.assertEqual(code, 0, err)
        self.assertIn("active: version 2", out)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[1].startswith("  version 1"))
        self.assertTrue(lines[2].startswith("* version 2"))
        for row in rows:
            self.assertIn("created_at={}".format(row["created_at"]), out)
            self.assertIn("created_by={}".format(row["created_by"]), out)
            self.assertIn("digest={}".format(row["digest"][:12]), out)
        code, out, err = run_cli(["--home", str(self.home), "--json", "policy", "versions"])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["active"], 2)
        self.assertEqual(result["versions"], [
            dict(row, active=row["version"] == 2) for row in rows])
        self.assertTrue(all("document" not in row for row in result["versions"]))
        fresh = Path(self.tmp.name) / "fresh"
        fresh.mkdir()
        code, out, err = run_cli(["--home", str(fresh), "policy", "versions"])
        self.assertEqual(code, 0, err)
        self.assertIn("active: legacy settings", out)
        self.assertIn("no stored policy versions", out)
        code, out, err = run_cli(["--home", str(fresh), "--json", "policy", "versions"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {"active": None, "versions": []})

    def test_policy_rollback_defaults_to_previous_version_and_writes_audit(self):
        self._import("v1.json", DOC)
        self._import("v2.json", DOC2)
        before = self.conn.execute(
            "SELECT document_json FROM policy_versions WHERE version = 1").fetchone()["document_json"]
        digest = policy_store.document_digest(DOC)
        code, out, err = run_cli(["--home", str(self.home), "policy", "rollback"])
        self.assertEqual(code, 0, err)
        self.assertIn("2 -> 1", out)
        self.assertIn("2 rule(s)", out)
        self.assertIn(digest[:12], out)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        audit = self.conn.execute(
            "SELECT actor, target, detail FROM audit WHERE action = 'policy.rollback'").fetchall()
        self.assertEqual(len(audit), 1)
        self.assertEqual((audit[0]["actor"], audit[0]["target"]), ("cli", "1"))
        detail = json.loads(audit[0]["detail"])
        self.assertEqual((detail["version"], detail["previous_version"], detail["created_by"]),
                         (1, 2, "cli"))
        events = self.conn.execute(
            "SELECT source, payload FROM events WHERE type = 'policy.rollback'").fetchall()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["source"], "policy")
        payload = json.loads(events[0]["payload"])
        self.assertEqual((payload["version"], payload["previous_version"], payload["created_by"]),
                         (1, 2, "cli"))
        after = self.conn.execute(
            "SELECT document_json FROM policy_versions WHERE version = 1").fetchone()["document_json"]
        self.assertEqual(after, before)
        self.assertEqual([row["version"] for row in policy_store.versions(self.conn)], [1, 2])

    def test_policy_rollback_explicit_version_and_refusals_exit_2(self):
        self._import("v1.json", DOC)
        self._import("v2.json", DOC2)
        self._import("v3.json", DOC3)
        code, out, err = run_cli(["--home", str(self.home), "policy", "rollback", "--version", "1"])
        self.assertEqual(code, 0, err)
        self.assertIn("3 -> 1", out)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        before = self._rollback_rows()
        for argv, message in [
            (["policy", "rollback"], "no earlier version"),
            (["policy", "rollback", "--version", "1"], "already active"),
            (["policy", "rollback", "--version", "99"], "does not exist"),
        ]:
            code, out, err = run_cli(["--home", str(self.home)] + argv)
            self.assertEqual(code, 2, argv)
            self.assertIn(message, err)
            self.assertIn("validation_error", err)
            self.assertEqual(self._rollback_rows(), before, argv)
        fresh = Path(self.tmp.name) / "legacy"
        fresh.mkdir()
        code, out, err = run_cli(["--home", str(fresh), "policy", "rollback"])
        self.assertEqual(code, 2)
        self.assertIn("no active policy version", err)
        with self.assertRaises(SystemExit) as bad:
            run_cli(["--home", str(self.home), "policy", "rollback", "--version", "abc"])
        self.assertEqual(bad.exception.code, 2)

    def test_policy_rollback_json_output_and_failure_problem(self):
        self._import("v1.json", DOC)
        self._import("v2.json", DOC2)
        digest = policy_store.document_digest(DOC)
        code, out, err = run_cli(["--home", str(self.home), "--json", "policy",
                                  "rollback", "--version", "1"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {
            "ok": True, "version": 1, "digest": digest,
            "rule_count": 2, "previous_version": 2})
        self.assertEqual(policy_store.active_version(self.conn), 1)
        before = self._rollback_rows()
        code, out, err = run_cli(["--home", str(self.home), "--json", "policy",
                                  "rollback", "--version", "99"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        lines = err.strip().splitlines()
        self.assertEqual(len(lines), 2)
        problem = json.loads(lines[0])
        self.assertEqual(problem["code"], "validation_error")
        self.assertTrue(lines[1].startswith("error: "))
        self.assertIn("policy version 99 does not exist", lines[1])
        self.assertEqual(self._rollback_rows(), before)


if __name__ == "__main__":
    unittest.main()

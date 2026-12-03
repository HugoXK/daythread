import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import migrations, obs
from daythread.cli import main
from daythread.db import canonical, connect
from daythread.errors import LedgerCorruptError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class AuditChainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        migrations.migrate(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def add(self, count=3, **kwargs):
        ids = []
        for index in range(count):
            ids.append(
                obs.audit(
                    self.conn,
                    "test.action",
                    actor=kwargs.get("actor", "tester"),
                    target="t{}".format(index),
                    detail={"index": index},
                    trace_id=kwargs.get("trace_id"),
                )
            )
        return ids

    def test_new_rows_form_a_chain(self):
        ids = set(self.add(3))
        rows = self.conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        self.assertEqual([row["seq"] for row in rows], list(range(len(rows))))
        self.assertEqual(rows[0]["prev_hash"], "")
        for previous, current in zip(rows, rows[1:]):
            self.assertEqual(current["prev_hash"], previous["hash"])
        others = [row for row in rows if row["id"] not in ids]
        # One chain-audit row per migration that runs after the chain starts,
        # i.e. v21 and every version added on top of it.
        self.assertEqual(
            [row["legacy"] for row in others].count(0),
            migrations.LATEST_VERSION - 20,
        )
        self.assertTrue(all(row["legacy"] == 0 for row in rows if row["id"] in ids))
        verdict = obs.verify_audit(self.conn)
        self.assertTrue(verdict["ok"], verdict)
        self.assertEqual(verdict["rows"], len(rows))

    def test_tamper_detail_is_reported_at_first_bad_row(self):
        self.add(4)
        before = self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        self.conn.execute(
            "UPDATE audit SET detail = ? WHERE seq = 2", (canonical({"index": 99}),)
        )
        self.conn.commit()
        verdict = obs.verify_audit(self.conn)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["first_bad"]["seq"], 2)
        self.assertEqual(verdict["first_bad"]["kind"], "hash")
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0], before
        )

    def test_deleted_row_is_a_seq_gap(self):
        self.add(4)
        self.conn.execute("DELETE FROM audit WHERE seq = 2")
        self.conn.commit()
        verdict = obs.verify_audit(self.conn)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["first_bad"]["kind"], "seq")
        self.assertEqual(verdict["first_bad"]["expected"], 2)
        self.assertEqual(verdict["first_bad"]["actual"], 3)

    def test_redaction_happens_before_hashing(self):
        self.add(1)
        obs.audit(
            self.conn,
            "secret.write",
            detail={"token": "super-secret-value", "note": "hello"},
        )
        row = self.conn.execute(
            "SELECT * FROM audit WHERE action = 'secret.write'"
        ).fetchone()
        self.assertIn("[REDACTED]", row["detail"])
        self.assertEqual(obs.row_hash(dict(row)), row["hash"])
        exported = obs.export_audit(self.conn)
        self.assertNotIn("super-secret-value", exported["text"])
        self.assertIn("[REDACTED]", exported["text"])
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_filters(self):
        self.add(2, actor="alice")
        obs.audit(self.conn, "other.action", actor="bob")
        self.assertEqual(len(obs.audit_history(self.conn, limit=10, actor="alice")), 2)
        self.assertEqual(len(obs.audit_history(self.conn, limit=10, actor="bob")), 1)
        self.assertEqual(
            len(obs.audit_history(self.conn, limit=10, action="other.action")), 1
        )
        exported = obs.export_audit(self.conn, actor="alice")
        self.assertEqual(exported["rows"], 2)
        actions = [
            json.loads(line)["action"]
            for line in exported["text"].splitlines()[1:]
        ]
        self.assertTrue(all(action == "test.action" for action in actions))

    def test_export_schema_and_audit_event(self):
        self.add(2)
        target = self.home / "audit.jsonl"
        result = obs.export_audit(self.conn, out=str(target))
        lines = target.read_text().splitlines()
        self.assertEqual(len(lines), result["rows"] + 1)
        header = json.loads(lines[0])
        self.assertEqual(header["format"], "daythread.audit.v1")
        self.assertIn("exported_at", header)
        row_keys = {
            "seq",
            "ts",
            "actor",
            "action",
            "target",
            "detail",
            "trace_id",
            "prev_hash",
            "hash",
        }
        rows = [json.loads(line) for line in lines[1:]]
        self.assertTrue(all(set(row) == row_keys for row in rows))
        self.assertEqual([row["seq"] for row in rows], sorted(row["seq"] for row in rows))
        self.assertEqual(oct(os.stat(target).st_mode & 0o777), "0o600")
        metrics = obs.snapshot(self.conn)
        self.assertEqual(metrics["audit.export_rows"], float(result["rows"]))
        events = [
            row
            for row in obs.audit_history(self.conn, limit=20)
            if row["action"] == "audit.exported"
        ]
        self.assertEqual(len(events), 1)
        self.assertEqual(json.loads(events[0]["detail"])["rows"], result["rows"])

    def test_export_refuses_broken_chain(self):
        self.add(2)
        self.conn.execute("UPDATE audit SET action = 'tampered' WHERE seq = 0")
        self.conn.commit()
        target = self.home / "audit.jsonl"
        with self.assertRaises(LedgerCorruptError):
            obs.export_audit(self.conn, out=str(target))
        self.assertFalse(target.exists())
        self.assertFalse((self.home / "audit.jsonl.partial").exists())

    def test_partial_export_is_marked(self):
        self.add(1)
        target = self.home / "audit.jsonl"
        with mock.patch.object(obs.os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                obs.export_audit(self.conn, out=str(target))
        self.assertFalse(target.exists())
        partial = self.home / "audit.jsonl.partial"
        self.assertTrue(partial.exists())
        self.assertIn("daythread.audit.v1", partial.read_text())

    def test_signed_checkpoint_is_verified(self):
        with mock.patch.dict(os.environ, {"DAYTHREAD_LEDGER_KEY": "device-key"}):
            self.add(1)
            created = obs.checkpoint_audit(self.conn, every=1, final=True)
            self.assertTrue(created[-1]["signature"])
            self.assertTrue(obs.verify_audit(self.conn)["ok"])
            self.conn.execute(
                "UPDATE audit_checkpoints SET signature = 'hmac-sha256:00' WHERE id = ?",
                (created[-1]["id"],),
            )
            self.conn.commit()
            broken = obs.verify_audit(self.conn)
            self.assertEqual(broken["checkpoint_errors"][0]["kind"], "signature")

    def test_checkpoint_roots_and_links(self):
        self.add(5)
        highest = self.conn.execute("SELECT MAX(seq) FROM audit").fetchone()[0]
        covered = obs.list_checkpoints(self.conn)[-1]["end_seq"]
        start = covered + 1
        checkpoints = obs.checkpoint_audit(self.conn, every=2, final=True)
        # The pending range grows with each migration, so derive the expected
        # roots from it instead of pinning a literal count.
        expected = []
        cursor = start
        while cursor + 1 <= highest:
            expected.append((cursor, cursor + 1))
            cursor += 2
        if cursor <= highest:
            expected.append((cursor, highest))
        self.assertEqual(
            [(c["start_seq"], c["end_seq"]) for c in checkpoints], expected
        )
        verdict = obs.verify_audit(self.conn)
        self.assertTrue(verdict["ok"], verdict)
        self.assertEqual(verdict["checkpoints"], len(obs.list_checkpoints(self.conn)))
        self.conn.execute(
            "UPDATE audit_checkpoints SET root_hash = '00' WHERE end_seq = ?",
            (start + 1,),
        )
        self.conn.commit()
        broken = obs.verify_audit(self.conn)
        self.assertTrue(broken["ok"] is False)
        self.assertEqual(broken["checkpoint_errors"][0]["kind"], "root")


class AuditBackfillTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        migrations.migrate(self.conn, target=19)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_legacy_rows_are_hashed_in_rowid_order(self):
        timestamps = [
            "2026-01-01T00:00:01+00:00",
            "2026-01-01T00:00:02+00:00",
            "2026-01-01T00:00:03+00:00",
        ]
        for index, ts in enumerate(timestamps):
            self.conn.execute(
                "INSERT INTO audit(id, ts, actor, action, detail) VALUES(?,?,?,?,?)",
                ("legacy-{}".format(index), ts, "user", "old.event", '{"n": %d}' % index),
            )
        self.conn.commit()
        self.assertEqual(migrations.migrate(self.conn, target=21), 21)
        rows = self.conn.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        by_id = {row["id"]: row for row in rows}
        self.assertLess(by_id["legacy-0"]["seq"], by_id["legacy-1"]["seq"])
        self.assertLess(by_id["legacy-1"]["seq"], by_id["legacy-2"]["seq"])
        newest = rows[-1]
        self.assertEqual(newest["legacy"], 0)
        self.assertEqual(json.loads(newest["detail"])["version"], 21)
        self.assertTrue(all(row["legacy"] == 1 for row in rows[:-1]))
        self.assertEqual(rows[0]["prev_hash"], "")
        verdict = obs.verify_audit(self.conn)
        self.assertTrue(verdict["ok"], verdict)
        self.assertGreaterEqual(verdict["checkpoints"], 1)
        obs.audit(self.conn, "new.event")
        newest = self.conn.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        self.assertEqual(newest["seq"], len(rows))
        self.assertEqual(newest["legacy"], 0)
        self.assertTrue(obs.verify_audit(self.conn)["ok"])


class AuditCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        code, _, err = run_cli(["--home", str(self.home), "init"])
        self.assertEqual(code, 0, err)
        self.conn = connect(self.home / "daythread.db")
        obs.audit(self.conn, "cli.event", actor="cli-user", detail={"ok": True})
        self.conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_verify_returns_zero_on_a_clean_chain(self):
        code, out, err = run_cli(["--home", str(self.home), "audit", "--verify"])
        self.assertEqual(code, 0, err)
        self.assertIn("audit chain OK", out)

    def test_verify_returns_one_at_the_first_bad_row(self):
        conn = connect(self.home / "daythread.db")
        conn.execute("UPDATE audit SET action = 'tampered' WHERE seq = 1")
        conn.commit()
        conn.close()
        code, out, err = run_cli(
            ["--home", str(self.home), "--json", "audit", "--verify"]
        )
        self.assertEqual(code, 1)
        verdict = json.loads(out)
        self.assertEqual(verdict["first_bad"]["seq"], 1)

    def test_verify_human_output_names_the_first_bad_row(self):
        conn = connect(self.home / "daythread.db")
        conn.execute("DELETE FROM audit WHERE seq = 1")
        conn.commit()
        conn.close()
        code, out, err = run_cli(["--home", str(self.home), "audit", "--verify"])
        self.assertEqual(code, 1)
        self.assertIn("BROKEN", err)
        self.assertIn("expected 1", err)

    def test_filter_before_export_subcommand_survives(self):
        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "audit",
                "--actor",
                "cli-user",
                "export",
                "--format",
                "jsonl",
            ]
        )
        self.assertEqual(code, 0, err)
        rows = [json.loads(line) for line in out.splitlines()[1:]]
        self.assertTrue(rows)
        self.assertTrue(all(row["actor"] == "cli-user" for row in rows))

    def test_export_jsonl_to_file_and_stdout(self):
        target = self.home / "export.jsonl"
        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "audit",
                "export",
                "--format",
                "jsonl",
                "--out",
                str(target),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("exported", out)
        lines = target.read_text().splitlines()
        self.assertEqual(json.loads(lines[0])["format"], "daythread.audit.v1")
        self.assertTrue(all("hash" in json.loads(line) for line in lines[1:]))

        code, out, err = run_cli(
            [
                "--home",
                str(self.home),
                "audit",
                "export",
                "--format",
                "jsonl",
                "--actor",
                "cli-user",
            ]
        )
        self.assertEqual(code, 0, err)
        payload = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(payload[0]["format"], "daythread.audit.v1")
        self.assertTrue(all(row["actor"] == "cli-user" for row in payload[1:]))


class AuditTimeFilterTest(unittest.TestCase):
    """R1 B1: one instant, two spellings, must match the same rows.

    ``db.utc_now`` writes ``+00:00`` and the migration runner writes ``Z``, so
    an upgraded database holds both.  A TEXT comparison against either bound
    drops the other spelling; the boundary rows below are the regression.
    """

    BOUNDARY = "2026-12-03T00:43:37"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        migrations.migrate(self.conn, target=20)
        legacy = [
            ("legacy-before", "2026-12-03T00:43:36Z"),
            ("legacy-z", self.BOUNDARY + "Z"),
            ("legacy-plus", self.BOUNDARY + "+00:00"),
            ("legacy-after", "2026-12-03T00:43:38+00:00"),
        ]
        for row_id, ts in legacy:
            self.conn.execute(
                "INSERT INTO audit(id, ts, actor, action, detail) VALUES(?,?,?,?,?)",
                (row_id, ts, "legacy", "legacy." + row_id, "{}"),
            )
        self.conn.commit()
        self.assertEqual(migrations.migrate(self.conn, target=21), 21)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def actions(self, **filters):
        return sorted(
            row["action"]
            for row in obs.audit_history(self.conn, limit=100, actor="legacy", **filters)
        )

    def exported_actions(self, **filters):
        target = self.home / "filter.jsonl"
        result = obs.export_audit(self.conn, out=str(target), actor="legacy", **filters)
        rows = [json.loads(line) for line in target.read_text().splitlines()[1:]]
        self.assertEqual(result["rows"], len(rows))
        return sorted(row["action"] for row in rows)

    def test_since_matches_the_same_rows_in_both_spellings(self):
        z = self.actions(since=self.BOUNDARY + "Z")
        plus = self.actions(since=self.BOUNDARY + "+00:00")
        self.assertEqual(z, plus)
        self.assertEqual(
            z,
            ["legacy.legacy-after", "legacy.legacy-plus", "legacy.legacy-z"],
        )

    def test_until_matches_the_same_rows_in_both_spellings(self):
        z = self.actions(until=self.BOUNDARY + "Z")
        plus = self.actions(until=self.BOUNDARY + "+00:00")
        self.assertEqual(z, plus)
        self.assertEqual(
            z,
            ["legacy.legacy-before", "legacy.legacy-plus", "legacy.legacy-z"],
        )

    def test_same_instant_window_returns_both_boundary_rows(self):
        self.assertEqual(
            self.actions(since=self.BOUNDARY + "Z", until=self.BOUNDARY + "+00:00"),
            ["legacy.legacy-plus", "legacy.legacy-z"],
        )

    def test_export_path_honours_both_spellings(self):
        z = self.exported_actions(since=self.BOUNDARY + "Z")
        plus = self.exported_actions(since=self.BOUNDARY + "+00:00")
        self.assertEqual(z, plus)
        self.assertEqual(
            z,
            ["legacy.legacy-after", "legacy.legacy-plus", "legacy.legacy-z"],
        )
        self.assertEqual(
            self.exported_actions(until=self.BOUNDARY + "Z"),
            ["legacy.legacy-before", "legacy.legacy-plus", "legacy.legacy-z"],
        )

    def test_cli_export_since_and_until_are_spelling_independent(self):
        def export_rows(*filters):
            code, out, err = run_cli(
                [
                    "--home",
                    str(self.home),
                    "audit",
                    "export",
                    "--format",
                    "jsonl",
                    "--actor",
                    "legacy",
                    *filters,
                ]
            )
            self.assertEqual(code, 0, err)
            return sorted(
                json.loads(line)["action"] for line in out.splitlines()[1:]
            )

        self.assertEqual(
            export_rows("--since", self.BOUNDARY + "Z"),
            export_rows("--since", self.BOUNDARY + "+00:00"),
        )
        self.assertEqual(
            export_rows("--until", self.BOUNDARY + "Z"),
            export_rows("--until", self.BOUNDARY + "+00:00"),
        )
        self.assertEqual(
            export_rows(
                "--since", self.BOUNDARY + "Z",
                "--until", self.BOUNDARY + "+00:00",
            ),
            ["legacy.legacy-plus", "legacy.legacy-z"],
        )


if __name__ == "__main__":
    unittest.main()

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import evidence, extraction, memory
from daythread.cli import main
from daythread.db import connect, init_db, set_setting
from daythread.errors import ValidationError


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class MemoryV2Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_history(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "engineer")
        memory.edit_fact(self.conn, fact["id"], value="co-founder")
        memory.delete_fact(self.conn, fact["id"])
        actions = [entry["action"] for entry in memory.history(self.conn, fact["id"])]
        self.assertEqual(actions, ["add", "update", "delete"])

    def test_supersede(self):
        old = memory.add_fact(self.conn, "project", "daythread", "stage", "prototype")
        new = memory.supersede_fact(self.conn, old["id"], "baseline")
        active = memory.list_facts(self.conn)
        self.assertEqual([fact["id"] for fact in active], [new["id"]])
        old = memory.get_fact(self.conn, old["id"])
        self.assertEqual(old["superseded_by"], new["id"])
        self.assertIsNotNone(old["valid_to"])

    def test_conflicts(self):
        memory.add_fact(self.conn, "person", "maya", "timezone", "Asia/Shanghai")
        memory.add_fact(self.conn, "person", "maya", "timezone", "Europe/Berlin")
        conflicts = memory.conflicts(self.conn)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["variants"], 2)

    def test_extract_and_apply(self):
        text = "Maya is my co-founder. I prefer async updates. deadline 2026-12-01"
        candidates = memory.extract_facts(text)
        predicates = {(item["subject_type"], item["predicate"]) for item in candidates}
        self.assertIn(("person", "role"), predicates)
        self.assertIn(("self", "preference"), predicates)
        self.assertIn(("self", "deadline"), predicates)
        facts = memory.apply_extracted(self.conn, candidates)
        self.assertEqual(len(facts), len(candidates))
        self.assertTrue(memory.search_facts(self.conn, "co-founder"))

    def test_import_json(self):
        data = {
            "facts": [
                {
                    "subject_type": "person",
                    "subject_id": "maya",
                    "predicate": "role",
                    "object": "co-founder",
                    "confidence": 0.9,
                    "tags": ["team"],
                }
            ]
        }
        self.assertEqual(memory.import_json(self.conn, data), 1)
        facts = memory.list_facts(self.conn)
        self.assertEqual(facts[0]["tags"], ["team"])


class ExtractionTest(unittest.TestCase):
    """#72 slice 1: schema, span validator and the review queue."""

    TEXT = "Maya prefers oat milk in her coffee."

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def candidate(self, **overrides):
        text = self.TEXT
        start = text.index("oat milk")
        item = {
            "subject_type": "person",
            "subject_id": "maya",
            "predicate": "preference",
            "value": "oat milk",
            "confidence": 0.82,
            "evidence_span": {"start": start, "end": start + len("oat milk")},
            "reason": "stated preference",
        }
        item.update(overrides)
        return text, item

    def queued(self, **overrides):
        text, item = self.candidate(**overrides)
        return extraction.enqueue(self.conn, text, item, model="local:test")

    def test_schema_rejects_unknown_predicate(self):
        text, item = self.candidate(predicate="favourite_colour", value="blue")
        with self.assertRaises(ValidationError):
            extraction.validate_candidate(item, text)
        with self.assertRaises(ValidationError):
            extraction.enqueue(self.conn, text, item, model="local:test")
        self.assertEqual(extraction.list_candidates(self.conn), [])
        self.assertEqual(memory.list_facts(self.conn), [])

    def test_evidence_span_must_match_source(self):
        text, item = self.candidate()
        wrong_quote = dict(
            item, evidence_span={"start": 5, "end": 13, "quote": "oat milk"}
        )
        with self.assertRaises(ValidationError):
            extraction.validate_candidate(wrong_quote, text)
        fabricated = dict(item, evidence_span="almond milk")
        with self.assertRaises(ValidationError):
            extraction.validate_candidate(fabricated, text)
        resolved = extraction.validate_candidate(item, text)
        self.assertEqual(resolved["evidence_span"]["quote"], "oat milk")
        self.assertEqual(
            resolved["evidence_span"]["start"], text.index("oat milk")
        )

    def test_span_mismatch_never_writes_fact(self):
        text, item = self.candidate(evidence_span="almond milk")
        with self.assertRaises(ValidationError):
            extraction.enqueue(self.conn, text, item, model="local:test")
        self.assertEqual(extraction.list_candidates(self.conn), [])
        self.assertEqual(memory.list_facts(self.conn), [])

    def test_confidence_must_be_in_range(self):
        text, item = self.candidate()
        for confidence in (-0.01, 1.01, True, "0.5"):
            with self.subTest(confidence=confidence):
                with self.assertRaises(ValidationError):
                    extraction.validate_candidate(
                        dict(item, confidence=confidence), text
                    )

    def test_evidence_span_offsets_must_be_within_text(self):
        text, item = self.candidate()
        for span in (
            {"start": -1, "end": 4},
            {"start": 0, "end": len(text) + 1},
            {"start": 4, "end": 4},
            {"start": True, "end": 4},
            {"start": 0, "end": 4, "quote": "Mava"},
            "not in the text",
        ):
            with self.subTest(span=span):
                with self.assertRaises(ValidationError):
                    extraction.validate_candidate(dict(item, evidence_span=span), text)

    def test_whitespace_only_quote_span_is_rejected(self):
        text, item = self.candidate(evidence_span=" ")
        with self.assertRaises(ValidationError):
            extraction.validate_candidate(item, text)
        with self.assertRaises(ValidationError):
            extraction.validate_candidate(
                dict(item, evidence_span={"start": 4, "end": 5}), text
            )
        with self.assertRaises(ValidationError):
            extraction.enqueue(self.conn, text, item, model="local:test")
        self.assertEqual(extraction.list_candidates(self.conn), [])
        self.assertEqual(memory.list_facts(self.conn), [])

    def test_tampered_whitespace_span_cannot_be_accepted(self):
        row = self.queued()
        bad = {"start": 0, "end": 1, "quote": " "}
        payload = dict(row["payload"], evidence_span=bad)
        self.conn.execute(
            "UPDATE extraction_candidates SET payload_json = ?, evidence_span = ? WHERE id = ?",
            (json.dumps(payload), json.dumps(bad), row["id"]),
        )
        self.conn.commit()
        with self.assertRaises(ValidationError):
            extraction.accept(self.conn, row["id"], reviewed_by="dev-1")
        self.assertEqual(
            extraction.get_candidate(self.conn, row["id"])["status"], "pending"
        )
        self.assertEqual(memory.list_facts(self.conn), [])

    def test_deadline_must_be_a_real_calendar_date(self):
        text, item = self.candidate(predicate="deadline", value="2026-12-31")
        self.assertEqual(
            extraction.validate_candidate(item, text)["value"], "2026-12-31"
        )
        for value in ("2026-13-99", "2026-02-30", "2026-00-10", "2026-12-32"):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    extraction.validate_candidate(dict(item, value=value), text)

    def test_candidate_shape_is_validated(self):
        text, item = self.candidate()
        missing = dict(item)
        del missing["value"]
        for bad in (
            missing,
            dict(item, extra="field"),
            dict(item, subject_type="alien"),
            dict(item, subject_id=""),
            dict(item, reason=7),
            dict(item, predicate="note", value=""),
            dict(item, predicate="deadline", value="next week"),
            "not a mapping",
        ):
            with self.subTest(candidate=bad):
                with self.assertRaises(ValidationError):
                    extraction.validate_candidate(bad, text)

    def test_candidate_not_fact_until_accepted(self):
        text, item = self.candidate()
        row = extraction.enqueue(
            self.conn, text, item, model="local:test", source_event_id="evt-1"
        )
        self.assertEqual(row["status"], "pending")
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(len(extraction.list_candidates(self.conn, "pending")), 1)
        fact = extraction.accept(self.conn, row["id"], reviewed_by="dev-1")
        self.assertEqual(fact["predicate"], "preference")
        self.assertEqual(
            [fact_row["id"] for fact_row in memory.list_facts(self.conn)],
            [fact["id"]],
        )
        self.assertEqual(fact["metadata"]["candidate_id"], row["id"])
        accepted = extraction.get_candidate(self.conn, row["id"])
        self.assertEqual(accepted["status"], "accepted")
        self.assertEqual(accepted["fact_id"], fact["id"])
        self.assertEqual(accepted["reviewed_by"], "dev-1")
        documents = [
            link
            for link in evidence.for_fact(self.conn, fact["id"])
            if link["kind"] == "document"
        ]
        self.assertEqual(len(documents), 1)
        self.assertEqual(documents[0]["snippet"], "oat milk")
        self.assertEqual(documents[0]["metadata"]["candidate_id"], row["id"])
        self.assertEqual(documents[0]["metadata"]["source_event_id"], "evt-1")
        self.assertEqual(
            memory.get_fact(self.conn, fact["id"])["primary_evidence_id"],
            documents[0]["id"],
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'extraction.accepted'"
            ).fetchone()[0],
            1,
        )
        with self.assertRaises(ValidationError):
            extraction.accept(self.conn, row["id"], reviewed_by="dev-1")

    def test_auto_accept_only_when_policy_allows(self):
        self.queued()
        self.assertEqual(memory.list_facts(self.conn), [])
        set_setting(self.conn, "extraction.auto_accept", "1")
        below = self.queued(confidence=0.89)
        self.assertEqual(below["status"], "pending")
        risky = self.queued(
            predicate="role",
            value="coffee lover",
            confidence=0.99,
            evidence_span="Maya",
        )
        self.assertEqual(risky["status"], "pending")
        self.assertEqual(memory.list_facts(self.conn), [])
        high = self.queued(confidence=0.9)
        self.assertEqual(high["status"], "accepted")
        self.assertIsNotNone(high["fact_id"])
        self.assertEqual(high["reviewed_by"], "extraction.policy")
        fact = memory.get_fact(self.conn, high["fact_id"])
        self.assertEqual(fact["object"], "oat milk")
        self.assertTrue(fact["metadata"]["auto_accepted"])
        audit_row = self.conn.execute(
            "SELECT actor, detail FROM audit WHERE action = 'extraction.accepted' AND target = ?",
            (high["id"],),
        ).fetchone()
        self.assertEqual(audit_row["actor"], "extraction.policy")
        self.assertTrue(json.loads(audit_row["detail"])["auto"])
        set_setting(self.conn, "extraction.auto_accept", "0")
        disabled = self.queued(
            value="tea", evidence_span="Maya", confidence=0.99
        )
        self.assertEqual(disabled["status"], "pending")
        set_setting(self.conn, "extraction.auto_accept", "maybe")
        malformed = self.queued(
            value="cocoa", evidence_span="Maya", confidence=0.99
        )
        self.assertEqual(malformed["status"], "pending")

    def test_auto_accept_note_is_low_risk(self):
        set_setting(self.conn, "extraction.auto_accept", "1")
        row = self.queued(
            predicate="note",
            value="prefers async",
            evidence_span="Maya",
            confidence=0.95,
        )
        self.assertEqual(row["status"], "accepted")

    def test_failed_auto_accept_leaves_no_candidate_or_fact(self):
        set_setting(self.conn, "extraction.auto_accept", "1")
        text, item = self.candidate()
        item["confidence"] = 0.99
        with mock.patch.object(memory, "add_fact", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                extraction.enqueue(self.conn, text, item)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM extraction_candidates").fetchone()[0],
            0,
        )
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'extraction.accepted'"
            ).fetchone()[0],
            0,
        )

    def test_reject_writes_status_and_no_fact(self):
        row = self.queued()
        rejected = extraction.reject(
            self.conn, row["id"], reviewed_by="dev-1", reason="duplicate"
        )
        self.assertEqual(rejected["status"], "rejected")
        self.assertIsNone(rejected["fact_id"])
        self.assertEqual(rejected["reviewed_by"], "dev-1")
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'extraction.rejected'"
            ).fetchone()[0],
            1,
        )
        with self.assertRaises(ValidationError):
            extraction.accept(self.conn, row["id"], reviewed_by="dev-1")
        with self.assertRaises(ValidationError):
            extraction.reject(self.conn, row["id"], reviewed_by="dev-1")

    def test_failed_accept_leaves_the_candidate_pending(self):
        row = self.queued()
        with mock.patch.object(
            memory, "add_fact", side_effect=RuntimeError("disk full")
        ):
            with self.assertRaises(RuntimeError):
                extraction.accept(self.conn, row["id"], reviewed_by="dev-1")
        self.assertEqual(extraction.get_candidate(self.conn, row["id"])["status"], "pending")
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'extraction.accepted'"
            ).fetchone()[0],
            0,
        )

    def test_failed_reject_leaves_the_candidate_pending(self):
        row = self.queued()
        with mock.patch.object(
            extraction, "audit", side_effect=RuntimeError("disk full")
        ):
            with self.assertRaises(RuntimeError):
                extraction.reject(self.conn, row["id"], reviewed_by="dev-1")
        self.assertEqual(
            extraction.get_candidate(self.conn, row["id"])["status"], "pending"
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'extraction.rejected'"
            ).fetchone()[0],
            0,
        )

    def test_cli_fact_candidates_accept_reject(self):
        text, item = self.candidate()
        first = extraction.enqueue(self.conn, text, item, model="local:test")
        second = extraction.enqueue(
            self.conn,
            text,
            dict(item, predicate="role", value="coffee lover", evidence_span="Maya"),
            model="local:test",
        )
        home = str(self.home)
        code, out, err = run_cli(["--home", home, "fact", "candidates", "--json"])
        self.assertEqual(code, 0, err)
        listed = json.loads(out)
        self.assertEqual(
            {row["id"] for row in listed}, {first["id"], second["id"]}
        )
        self.assertEqual({row["status"] for row in listed}, {"pending"})
        code, out, err = run_cli(
            ["--home", home, "fact", "accept", first["id"], "--json"]
        )
        self.assertEqual(code, 0, err)
        fact = json.loads(out)
        self.assertEqual(fact["predicate"], "preference")
        self.assertEqual(fact["object"], "oat milk")
        code, out, err = run_cli(
            [
                "--home",
                home,
                "fact",
                "reject",
                second["id"],
                "--reason",
                "not a role",
                "--json",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["status"], "rejected")
        self.assertEqual(
            [fact_row["id"] for fact_row in memory.list_facts(self.conn)],
            [fact["id"]],
        )
        code, out, err = run_cli(
            ["--home", home, "fact", "candidates", "--status", "pending", "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), [])


if __name__ == "__main__":
    unittest.main()

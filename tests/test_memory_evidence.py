"""Evidence graph and ``dt fact why`` (#71)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import cli, evidence, memory, migrations, privacy, tools
from daythread.db import connect, init_db


def run_cli(home, *argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(["--home", str(home), *argv])
    return code, out.getvalue(), err.getvalue()


class EvidenceGraphTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _add(self, value="co-founder", **kwargs):
        return memory.add_fact(
            self.conn, "person", "maya", "role", value, **kwargs
        )

    def test_a_new_fact_carries_evidence_and_a_primary_link(self):
        fact = self._add()
        rows = evidence.for_fact(self.conn, fact["id"])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["kind"], "event")
        self.assertEqual(row["source"], "user")
        self.assertIn("role", row["snippet"])
        self.assertIn("co-founder", row["snippet"])
        self.assertEqual(row["relation"], "asserted")
        self.assertEqual(row["taint"], "trusted")
        primary = self.conn.execute(
            "SELECT primary_evidence_id FROM facts WHERE id = ?", (fact["id"],)
        ).fetchone()[0]
        self.assertEqual(primary, row["id"])

    def test_a_secret_fact_never_writes_its_value_into_evidence(self):
        fact = self._add(value="sk-live-abcdef0123456789", sensitivity="secret")
        rows = evidence.for_fact(self.conn, fact["id"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["snippet"], "[redacted: sensitivity=secret]")
        self.assertNotIn("sk-live", rows[0]["snippet"])
        stored = self.conn.execute(
            "SELECT COUNT(*) FROM evidence WHERE snippet LIKE '%sk-live%'"
        ).fetchone()[0]
        self.assertEqual(stored, 0)

    def test_url_credentials_are_stripped_before_storage(self):
        clean = evidence.sanitize_url(
            "https://example.com/page?page=2&access_token=abc123&sig=deadbeef#frag"
        )
        self.assertEqual(clean, "https://example.com/page?page=2")
        opaque = evidence.sanitize_url(
            "https://example.com/page?q=" + "a1b2c3d4e5" * 4
        )
        self.assertNotIn("a1b2c3d4e5", opaque)
        self.assertIsNone(evidence.sanitize_url(""))
        row = evidence.add_evidence(
            self.conn,
            source="web",
            kind="url",
            snippet="doc",
            url="https://example.com/x?token=supersecret&page=1",
        )
        self.assertNotIn("supersecret", row["url"])
        self.assertIn("page=1", row["url"])

    def test_evidence_links_many_to_many_and_relinking_updates_weight(self):
        first = self._add()
        second = memory.add_fact(
            self.conn, "person", "maya", "employer", "acme"
        )
        shared = evidence.add_evidence(
            self.conn, source="doc:notes.md", kind="document", snippet="maya is at acme"
        )
        evidence.link(self.conn, first["id"], shared["id"], relation="supports", weight=0.5)
        evidence.link(self.conn, second["id"], shared["id"])
        self.assertEqual(len(evidence.for_fact(self.conn, first["id"])), 2)
        # the second fact keeps its own creation evidence plus the shared row
        second_rows = evidence.for_fact(self.conn, second["id"])
        self.assertEqual(len(second_rows), 2)
        self.assertEqual(sum(1 for row in second_rows if row["id"] == shared["id"]), 1)
        # strongest link first, and the shared row is one row, not a copy
        rows = evidence.for_fact(self.conn, first["id"])
        self.assertEqual(rows[0]["relation"], "asserted")
        evidence.link(
            self.conn, first["id"], shared["id"], relation="supports", weight=0.9
        )
        again = [row for row in evidence.for_fact(self.conn, first["id"]) if row["id"] == shared["id"]]
        self.assertEqual(len(again), 1)
        self.assertAlmostEqual(again[0]["weight"], 0.9)

    def test_explain_reports_an_unprovenanced_fact_without_fabricating(self):
        fact = self._add()
        self.conn.execute("DELETE FROM fact_evidence WHERE fact_id = ?", (fact["id"],))
        self.conn.execute(
            "UPDATE facts SET primary_evidence_id = NULL WHERE id = ?", (fact["id"],)
        )
        self.conn.commit()
        record = evidence.explain(self.conn, fact["id"])
        self.assertTrue(record["unprovenanced"])
        self.assertEqual(record["evidence"], [])
        # the ledger path is still reported even when the citation was lost
        self.assertEqual(len(record["extraction"]["events"]), 1)
        self.assertFalse(record["extraction"]["events"][0].get("missing"))

    def test_backfill_rebuilds_citations_from_provenance_and_is_idempotent(self):
        fact = self._add()
        # Simulate a v21 database: facts with provenance, no evidence tables rows.
        self.conn.execute("DELETE FROM fact_evidence")
        self.conn.execute("DELETE FROM evidence")
        self.conn.execute("UPDATE facts SET primary_evidence_id = NULL")
        self.conn.commit()
        first = evidence.backfill(self.conn)
        self.assertGreaterEqual(first["created"], 1)
        rows = evidence.for_fact(self.conn, fact["id"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "event")
        self.assertIn("role", rows[0]["snippet"])
        primary = self.conn.execute(
            "SELECT primary_evidence_id FROM facts WHERE id = ?", (fact["id"],)
        ).fetchone()[0]
        self.assertEqual(primary, rows[0]["id"])
        second = evidence.backfill(self.conn)
        self.assertEqual(second["created"], 0)
        self.assertEqual(len(evidence.for_fact(self.conn, fact["id"])), 1)

    def test_deleting_a_fact_redacts_its_snippet_and_keeps_the_hash(self):
        fact = self._add(sensitivity="secret")
        row = evidence.for_fact(self.conn, fact["id"])[0]
        digest = row["content_hash"]
        memory.delete_fact(self.conn, fact["id"])
        after = evidence.get_evidence(self.conn, row["id"])
        self.assertEqual(after["snippet"], evidence.REDACTED_SNIPPET)
        self.assertEqual(after["content_hash"], digest)

    def test_deleting_a_fact_keeps_evidence_shared_with_a_live_fact(self):
        shared = evidence.add_evidence(
            self.conn, source="doc:shared.md", kind="document", snippet="shared fact"
        )
        first = self._add()
        second = memory.add_fact(self.conn, "person", "maya", "city", "lisbon")
        evidence.link(self.conn, first["id"], shared["id"])
        evidence.link(self.conn, second["id"], shared["id"])
        memory.delete_fact(self.conn, first["id"])
        self.assertEqual(evidence.get_evidence(self.conn, shared["id"])["snippet"], "shared fact")

    def test_cli_fact_why_prints_evidence_and_extraction_path(self):
        fact = self._add()
        code, out, err = run_cli(self.home, "fact", "why", fact["id"])
        self.assertEqual(code, 0, err)
        self.assertIn("evidence:", out)
        self.assertIn("extraction path:", out)
        code, out, err = run_cli(self.home, "--json", "fact", "why", fact["id"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["fact"]["id"], fact["id"])
        self.assertEqual(len(payload["evidence"]), 1)
        self.assertFalse(payload["unprovenanced"])

    def test_cli_fact_why_says_unprovenanced(self):
        fact = self._add()
        self.conn.execute("DELETE FROM fact_evidence WHERE fact_id = ?", (fact["id"],))
        self.conn.commit()
        code, out, err = run_cli(self.home, "fact", "why", fact["id"])
        self.assertEqual(code, 0, err)
        self.assertIn("unprovenanced", out)
        self.assertNotIn("evidence:", out)

    def test_sanitize_url_drops_credentials_in_the_authority(self):
        self.assertEqual(
            evidence.sanitize_url("https://dave:s3cret@example.com/x?page=2"),
            "https://example.com/x?page=2",
        )
        self.assertEqual(
            evidence.sanitize_url("https://dave@example.com:8443/x"),
            "https://example.com:8443/x",
        )
        row = evidence.add_evidence(
            self.conn,
            source="import",
            kind="url",
            url="https://dave:s3cret@example.com/x",
        )
        self.assertNotIn("s3cret", row["url"])
        self.assertEqual(row["url"], "https://example.com/x")

    def test_hard_forget_deletes_the_evidence_rows(self):
        fact = self._add()
        evidence_id = evidence.for_fact(self.conn, fact["id"])[0]["id"]
        counts = privacy.forget_subject(self.conn, "maya", hard=True)
        self.assertEqual(counts["facts"], 1)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM fact_evidence WHERE fact_id = ?", (fact["id"],)
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()[0],
            0,
        )

    def test_tombstone_purge_deletes_the_evidence_rows(self):
        fact = self._add()
        evidence_id = evidence.for_fact(self.conn, fact["id"])[0]["id"]
        memory.delete_fact(self.conn, fact["id"])
        # a soft delete keeps the row (redacted); only the purge erases it
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()[0],
            1,
        )
        self.conn.execute(
            "UPDATE facts SET deleted_at = '2020-01-01T00:00:00+00:00' WHERE id = ?",
            (fact["id"],),
        )
        self.conn.commit()
        privacy.purge_tombstones(self.conn, older_than_days=0)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()[0],
            0,
        )

    def test_undoing_a_remember_deletes_the_evidence_rows(self):
        fact = self._add()
        evidence_id = evidence.for_fact(self.conn, fact["id"])[0]["id"]
        ctx = tools.ToolContext(conn=self.conn, home=self.home, run_id="run-undo")
        summary = tools.apply_undo(ctx, {"kind": "facts.delete", "ids": [fact["id"]]})
        self.assertEqual(summary, "deleted 1 facts")
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM fact_evidence WHERE fact_id = ?", (fact["id"],)
            ).fetchone()[0],
            0,
        )

    def test_hard_forget_keeps_evidence_a_live_fact_holds_as_its_primary(self):
        shared = evidence.add_evidence(
            self.conn, source="doc:shared.md", kind="document", snippet="shared doc"
        )
        gone = memory.add_fact(self.conn, "person", "dave", "email", "dave@example.com")
        keeper = memory.add_fact(self.conn, "person", "maya", "city", "lisbon")
        evidence.link(self.conn, gone["id"], shared["id"])
        # keeper's only citation of the shared row is the pointer, no link row
        self.conn.execute(
            "UPDATE facts SET primary_evidence_id = ? WHERE id = ?",
            (shared["id"], keeper["id"]),
        )
        self.conn.execute(
            "DELETE FROM fact_evidence WHERE fact_id = ? AND evidence_id = ?",
            (keeper["id"], shared["id"]),
        )
        self.conn.commit()
        privacy.forget_subject(self.conn, "dave", hard=True)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE id = ?", (shared["id"],)
            ).fetchone()[0],
            1,
        )
        # and the keeper's pointer still resolves
        self.assertEqual(
            self.conn.execute(
                "SELECT primary_evidence_id FROM facts WHERE id = ?", (keeper["id"],)
            ).fetchone()[0],
            shared["id"],
        )

    def test_hard_forget_keeps_evidence_two_facts_linked_and_drops_only_its_link(self):
        shared = evidence.add_evidence(
            self.conn, source="doc:shared.md", kind="document", snippet="shared doc"
        )
        gone = memory.add_fact(self.conn, "person", "dave", "email", "dave@example.com")
        keeper = memory.add_fact(self.conn, "person", "maya", "city", "lisbon")
        evidence.link(self.conn, gone["id"], shared["id"])
        evidence.link(self.conn, keeper["id"], shared["id"])
        privacy.forget_subject(self.conn, "dave", hard=True)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE id = ?", (shared["id"],)
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM fact_evidence WHERE fact_id = ?", (gone["id"],)
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM fact_evidence WHERE fact_id = ? AND evidence_id = ?",
                (keeper["id"], shared["id"]),
            ).fetchone()[0],
            1,
        )

    def test_hard_forget_leaves_no_evidence_carrying_the_value(self):
        memory.add_fact(self.conn, "person", "dave", "email", "dave@example.com")
        privacy.forget_subject(self.conn, "dave", hard=True)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE snippet LIKE '%dave@example.com%'"
            ).fetchone()[0],
            0,
        )


class MigrationRedactionTest(unittest.TestCase):
    """A v21 database that already holds a secret must migrate to a marker.

    Every other test writes through ``add_fact()``, which redacts on the way in; that
    is why the suite was green over the backfill leak. This fixture predates the
    evidence tables, so only the migration can be the thing that redacts.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        migrations.migrate(self.conn, target=21)
        self._carried_fact(
            fact_id="fact-secret",
            event_id="evt-secret",
            value="sk-live-migrated-0123456789",
            sensitivity="secret",
            deleted_at=None,
        )
        self._carried_fact(
            fact_id="fact-tombstone",
            event_id="evt-tombstone",
            value="dave@example.com",
            sensitivity="normal",
            deleted_at="2026-12-02T00:00:00+00:00",
        )

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _carried_fact(self, *, fact_id, event_id, value, sensitivity, deleted_at):
        self.conn.execute(
            "INSERT INTO events(id, ts, source, type, payload, taint, prev_hash, hash)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (
                event_id,
                "2026-12-01T00:00:00+00:00",
                "user",
                "fact.added",
                json.dumps(
                    {
                        "subject_type": "person",
                        "subject_id": "dave",
                        "predicate": "email",
                        "value": value,
                        "sensitivity": sensitivity,
                    }
                ),
                "trusted",
                "",
                "hash-" + event_id,
            ),
        )
        self.conn.execute(
            "INSERT INTO facts(id, subject_type, subject_id, predicate, object,"
            " confidence, provenance, created_by, deleted_at, updated_at, sensitivity)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                fact_id,
                "person",
                "dave",
                "email",
                json.dumps(value),
                0.9,
                json.dumps([event_id]),
                "user",
                deleted_at,
                "2026-12-01T00:00:00+00:00",
                sensitivity,
            ),
        )
        self.conn.commit()

    def _rows(self, fact_id):
        return [
            dict(row)
            for row in self.conn.execute(
                "SELECT e.snippet, e.content_hash FROM fact_evidence AS fe"
                " JOIN evidence AS e ON e.id = fe.evidence_id WHERE fe.fact_id = ?",
                (fact_id,),
            ).fetchall()
        ]

    def test_migrating_a_v21_database_never_copies_a_secret_value(self):
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        rows = self._rows("fact-secret")
        self.assertEqual(
            [row["snippet"] for row in rows], ["[redacted: sensitivity=secret]"]
        )
        self.assertEqual(len(rows[0]["content_hash"]), 64)
        leaked = self.conn.execute(
            "SELECT COUNT(*) FROM evidence WHERE snippet LIKE '%sk-live%'"
        ).fetchone()[0]
        self.assertEqual(leaked, 0)

    def test_migrating_a_tombstone_stores_a_marker_not_the_value(self):
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        rows = self._rows("fact-tombstone")
        self.assertEqual([row["snippet"] for row in rows], ["[redacted: deleted]"])
        leaked = self.conn.execute(
            "SELECT COUNT(*) FROM evidence WHERE snippet LIKE '%dave@example.com%'"
        ).fetchone()[0]
        self.assertEqual(leaked, 0)


class EventPayloadRedactionTest(unittest.TestCase):
    """New ``fact.added`` events redact sensitive values (#714, #114 slice S5).

    The evidence snippet already stores a placeholder for ``health``/``secret``;
    the append-only ``events`` ledger used to keep the raw value.  These tests
    pin the forward-write half: new events carry the placeholder, the fact row
    stays raw, and historical events are not rewritten.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _fact_added(self):
        row = self.conn.execute(
            "SELECT id, source, type, payload, taint, prev_hash, hash FROM events"
            " WHERE type = 'fact.added' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(row)
        return row

    def _payload(self, row):
        return json.loads(row["payload"])

    def _all_event_payloads(self):
        return [
            row["payload"]
            for row in self.conn.execute("SELECT payload FROM events").fetchall()
        ]

    def test_new_secret_event_payload_redacts_value(self):
        raw = "sk-live-CANARY-1234567890"
        fact = memory.add_fact(
            self.conn,
            "person",
            "u1",
            "password",
            raw,
            sensitivity="secret",
            taint="untrusted",
        )
        row = self._fact_added()
        payload = self._payload(row)
        self.assertEqual(payload["value"], "[redacted: sensitivity=secret]")
        self.assertEqual(payload["predicate"], "password")
        self.assertEqual(payload["sensitivity"], "secret")
        self.assertEqual(row["source"], "user")
        self.assertEqual(row["type"], "fact.added")
        self.assertEqual(row["taint"], "untrusted")
        for stored in self._all_event_payloads():
            self.assertNotIn(raw, stored)
        self.assertEqual(fact["object"], raw)
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], raw)

    def test_new_health_event_payload_redacts_value(self):
        raw = "diagnosed with condition X"
        memory.add_fact(
            self.conn, "person", "u1", "diagnosis", raw, sensitivity="health"
        )
        row = self._fact_added()
        payload = self._payload(row)
        self.assertEqual(payload["value"], "[redacted: sensitivity=health]")
        self.assertEqual(payload["sensitivity"], "health")
        for stored in self._all_event_payloads():
            self.assertNotIn(raw, stored)

    def test_normal_and_pii_event_payload_keeps_value(self):
        normal_raw = "co-founder"
        pii_raw = "maya@example.com"
        memory.add_fact(
            self.conn, "person", "u1", "role", normal_raw, sensitivity="normal"
        )
        payload = self._payload(self._fact_added())
        self.assertEqual(payload["value"], normal_raw)
        self.assertEqual(payload["sensitivity"], "normal")
        memory.add_fact(
            self.conn, "person", "u1", "email", pii_raw, sensitivity="pii"
        )
        payload = self._payload(self._fact_added())
        self.assertEqual(payload["value"], pii_raw)
        self.assertEqual(payload["sensitivity"], "pii")
        self.assertTrue(
            any(normal_raw in stored for stored in self._all_event_payloads())
        )
        self.assertTrue(
            any(pii_raw in stored for stored in self._all_event_payloads())
        )

    def test_redaction_does_not_rewrite_existing_ledger_events(self):
        raw_old = "sk-live-historical-1234567890"
        old_payload = json.dumps(
            {
                "subject_type": "person",
                "subject_id": "u0",
                "predicate": "password",
                "value": raw_old,
                "sensitivity": "secret",
                "supersedes": None,
            }
        )
        self.conn.execute(
            "INSERT INTO events(id, ts, source, type, payload, taint, prev_hash, hash)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (
                "evt-history",
                "2026-12-01T00:00:00+00:00",
                "user",
                "fact.added",
                old_payload,
                "trusted",
                "",
                "seed-hash",
            ),
        )
        self.conn.commit()
        before = dict(
            self.conn.execute(
                "SELECT payload, hash, prev_hash FROM events WHERE id = 'evt-history'"
            ).fetchone()
        )
        memory.add_fact(
            self.conn,
            "person",
            "u2",
            "password",
            "sk-live-new-1234567890",
            sensitivity="secret",
        )
        after = dict(
            self.conn.execute(
                "SELECT payload, hash, prev_hash FROM events WHERE id = 'evt-history'"
            ).fetchone()
        )
        self.assertEqual(after, before)
        self.assertEqual(after["payload"], old_payload)
        self.assertEqual(after["hash"], "seed-hash")
        new_row = self._fact_added()
        self.assertNotEqual(new_row["id"], "evt-history")
        self.assertEqual(new_row["prev_hash"], "seed-hash")

    def test_event_snippet_for_redacted_fact_has_no_secret(self):
        secret_raw = "sk-live-CANARY-1234567890"
        memory.add_fact(
            self.conn, "person", "u1", "password", secret_raw, sensitivity="secret"
        )
        snippet = evidence._event_snippet(self._payload(self._fact_added()))
        # ``_event_snippet`` renders ``canonical(value)``; canonical JSON-encodes
        # the placeholder string, hence the existing quotes around it.
        self.assertEqual(snippet, 'password = "[redacted: sensitivity=secret]"')
        self.assertIn("[redacted: sensitivity=secret]", snippet)
        self.assertNotIn(secret_raw, snippet)
        health_raw = "diagnosed with condition Y"
        memory.add_fact(
            self.conn, "person", "u1", "diagnosis", health_raw, sensitivity="health"
        )
        snippet = evidence._event_snippet(self._payload(self._fact_added()))
        self.assertEqual(snippet, 'diagnosis = "[redacted: sensitivity=health]"')
        self.assertIn("[redacted: sensitivity=health]", snippet)
        self.assertNotIn(health_raw, snippet)

    def test_secret_fact_object_and_evidence_unchanged(self):
        raw = "sk-live-CANARY-1234567890"
        fact = memory.add_fact(
            self.conn, "person", "u1", "password", raw, sensitivity="secret"
        )
        self.assertEqual(fact["object"], raw)
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["object"], raw)
        rows = evidence.for_fact(self.conn, fact["id"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["snippet"], "[redacted: sensitivity=secret]")
        self.assertNotIn(raw, rows[0]["snippet"])
        primary = self.conn.execute(
            "SELECT primary_evidence_id FROM facts WHERE id = ?", (fact["id"],)
        ).fetchone()[0]
        self.assertEqual(primary, rows[0]["id"])
        leaked = self.conn.execute(
            "SELECT COUNT(*) FROM evidence WHERE snippet LIKE ?", ("%" + raw + "%",)
        ).fetchone()[0]
        self.assertEqual(leaked, 0)


if __name__ == "__main__":
    unittest.main()

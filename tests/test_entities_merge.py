"""Entity merge and split (#69 slice C, #306).

A merge joins two spellings of one person; a split reverses exactly what the
merge moved and says what it could not. The move log is what makes the
difference: without it a split would have to infer from ``entity_aliases`` and
``facts`` what the merge touched, and an alias the target already owned would
be indistinguishable from one the merge brought over.
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import backup, entities, memory, migrations
from daythread.cli import main
from daythread.db import connect, init_db


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class MergeTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    # -- fixtures -------------------------------------------------------
    def entity(self, name, entity_type="person"):
        return entities.create_entity(self.conn, entity_type, name)

    def fact(self, subject, value="x", sensitivity="normal", predicate="role"):
        return memory.add_fact(
            self.conn,
            subject_type="person",
            subject_id=subject,
            predicate=predicate,
            value=value,
            sensitivity=sensitivity,
        )

    def scalar(self, sql, params=()):
        return self.conn.execute(sql, params).fetchone()[0]

    def counts(self):
        return {
            "merges": self.scalar("SELECT COUNT(*) FROM entity_merges"),
            "moves": self.scalar("SELECT COUNT(*) FROM entity_merge_moves"),
            "splits": self.scalar("SELECT COUNT(*) FROM entity_merge_splits"),
            "audit": self.scalar("SELECT COUNT(*) FROM audit"),
            "events": self.scalar("SELECT COUNT(*) FROM events"),
            "aliases": self.scalar("SELECT COUNT(*) FROM entity_aliases"),
        }


class MergeTest(MergeTestBase):
    def test_merge_repoints_facts_aliases_and_redirects(self):
        maya = self.entity("Maya Chen")
        maya_c = self.entity("Maya C.")
        entities.add_alias(self.conn, maya["id"], "maya from the notes")
        entities.add_alias(self.conn, maya_c["id"], "maya c")
        first = self.fact("maya from the notes", "designer")
        second = self.fact("maya from the notes", "in berlin", predicate="city")

        result = entities.merge(self.conn, maya["id"], maya_c["id"], actor="dev1", reason="same person")

        self.assertEqual(entities.get_entity(self.conn, maya["id"])["merged_into"], maya_c["id"])
        moved = {row["row_id"] for row in self.conn.execute(
            "SELECT row_id FROM entity_merge_moves WHERE kind = 'fact'")}
        self.assertEqual(moved, {first["id"], second["id"]})
        self.assertEqual(result["facts_moved"], sorted(moved))
        for fact_id in (first["id"], second["id"]):
            self.assertEqual(memory.get_fact(self.conn, fact_id)["entity_id"], maya_c["id"])
        # The alias the source owned now resolves to the target.
        hit = entities.resolve_alias(self.conn, "maya from the notes")
        self.assertEqual(hit["id"], maya_c["id"])
        # Both aliases are move-logged; the redirect is what lookups follow.
        kinds = sorted(row["kind"] for row in self.conn.execute(
            "SELECT kind FROM entity_merge_moves"))
        # "Maya Chen" had no alias row (create_entity installs none), so the
        # merge installs that spelling and logs it next to the moved alias.
        self.assertEqual(kinds, ["alias_installed", "alias_moved", "fact", "fact"])
        # One merge row, reversible, with the actor and reason.
        row = self.conn.execute("SELECT * FROM entity_merges WHERE id = ?", (result["id"],)).fetchone()
        self.assertEqual((row["from_entity"], row["to_entity"], row["actor"], row["reason"], row["reversible"]),
                         (maya["id"], maya_c["id"], "dev1", "same person", 1))
        # Provenance: an audit row and a ledger event carrying the counts.
        audit = self.conn.execute(
            "SELECT * FROM audit WHERE action = 'entity.merged'").fetchone()
        self.assertEqual(json.loads(audit["detail"])["facts"], 2)
        event = self.conn.execute(
            "SELECT * FROM events WHERE type = 'entity.merged'").fetchone()
        self.assertIsNotNone(event)
        self.assertEqual(json.loads(event["payload"])["to_entity"], maya_c["id"])

    def test_merge_installs_source_spelling_alias(self):
        # create_entity installs no alias row; this is the `created_without_alias`
        # shape the card calls out.
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        self.assertIsNone(entities.resolve_alias(self.conn, "Maya Chen"))

        result = entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        self.assertEqual(result["alias_installed"], "maya chen")
        installed = self.conn.execute(
            "SELECT * FROM entity_aliases WHERE alias = 'maya chen'").fetchone()
        self.assertEqual(installed["entity_id"], target["id"])
        self.assertEqual(installed["source"], "merge")
        fact = self.fact("Maya Chen", "writes")
        self.assertEqual(fact["entity_id"], target["id"])
        self.assertEqual(fact["resolved_by"], "alias")
        # No second entity is created for the old spelling.
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM entities WHERE type = 'person' AND name_key = 'maya chen'"),
            1,
        )

    def test_merge_when_source_owns_its_spelling_alias(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        entities.add_alias(self.conn, source["id"], "Maya Chen")

        entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        rows = self.conn.execute(
            "SELECT * FROM entity_aliases WHERE alias = 'maya chen'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["entity_id"], target["id"])
        installed = self.scalar(
            "SELECT COUNT(*) FROM entity_merge_moves WHERE kind = 'alias_installed'")
        self.assertEqual(installed, 0)
        self.assertEqual(entities.resolve_alias(self.conn, "Maya Chen")["id"], target["id"])

    def test_merge_refuses_source_spelling_collision(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        third = self.entity("Maya Chen (other)")
        entities.add_alias(self.conn, third["id"], "Maya Chen")

        with self.assertRaises(ValueError) as caught:
            entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        message = str(caught.exception)
        self.assertIn("maya chen", message)
        self.assertIn(third["id"], message)
        owners = {row["alias"]: row["entity_id"] for row in self.conn.execute(
            "SELECT alias, entity_id FROM entity_aliases")}
        self.assertEqual(owners["maya chen"], third["id"])
        self.assertIsNone(entities.get_entity(self.conn, source["id"])["merged_into"])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM entity_merges"), 0)

    def test_merge_is_atomic_on_failure(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        entities.add_alias(self.conn, source["id"], "maya from the notes")
        fact = self.fact("maya from the notes")
        before = self.counts()

        boom = mock.Mock(side_effect=RuntimeError("ledger unavailable"))
        with mock.patch.object(entities.ledger, "append_event", boom):
            with self.assertRaises(RuntimeError):
                entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        self.assertEqual(memory.get_fact(self.conn, fact["id"])["entity_id"], source["id"])
        self.assertIsNone(entities.get_entity(self.conn, source["id"])["merged_into"])
        owners = {row["alias"]: row["entity_id"] for row in self.conn.execute(
            "SELECT alias, entity_id FROM entity_aliases")}
        self.assertEqual(owners["maya from the notes"], source["id"])
        self.assertEqual(self.counts(), before)

    def test_merge_refuses_cycle(self):
        first = self.entity("Maya Chen")
        second = self.entity("Maya C.")
        entities.merge(self.conn, first["id"], second["id"], actor="dev1")

        with self.assertRaises(ValueError) as caught:
            entities.merge(self.conn, second["id"], first["id"], actor="dev1")
        message = str(caught.exception)
        self.assertIn(first["id"], message)
        self.assertIn(second["id"], message)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM entity_merges"), 1)

    def test_merge_refuses_self_and_missing(self):
        source = self.entity("Maya Chen")
        with self.assertRaises(ValueError):
            entities.merge(self.conn, source["id"], source["id"], actor="dev1")
        with self.assertRaises(ValueError) as caught:
            entities.merge(self.conn, "no-such-entity", source["id"], actor="dev1")
        self.assertIn("no-such-entity", str(caught.exception))
        with self.assertRaises(ValueError):
            entities.merge(self.conn, source["id"], "no-such-entity", actor="dev1")
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM entity_merges"), 0)

    def test_merge_requires_consent_for_secret_facts(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        secret = self.fact("Maya Chen", "diagnosis", sensitivity="secret")

        with self.assertRaises(ValueError) as caught:
            entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        self.assertIn("consent", str(caught.exception).lower())
        # Consent without a reason is not consent.
        with self.assertRaises(ValueError):
            entities.merge(self.conn, source["id"], target["id"], actor="dev1", consent=True)

        result = entities.merge(
            self.conn, source["id"], target["id"], actor="dev1",
            consent=True, reason="owner approved the merge")
        self.assertTrue(result["consent"])
        self.assertEqual(memory.get_fact(self.conn, secret["id"])["entity_id"], target["id"])
        audit = self.conn.execute(
            "SELECT detail FROM audit WHERE action = 'entity.merged'").fetchone()
        self.assertTrue(json.loads(audit["detail"])["consent"])

    def test_alias_collision_is_reported_not_reassigned(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        third = self.entity("Maya Chen (other)")
        entities.add_alias(self.conn, third["id"], "Maya Chen")
        entities.add_alias(self.conn, source["id"], "maya from the notes")
        fact = self.fact("maya from the notes")
        before = self.counts()

        with self.assertRaises(ValueError) as caught:
            entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        self.assertIn("already", str(caught.exception).lower())
        # Nothing was reassigned: the third entity keeps its spelling, the
        # source keeps its own alias and its fact, and no merge row exists.
        self.assertEqual(entities.resolve_alias(self.conn, "Maya Chen")["id"], third["id"])
        self.assertEqual(entities.resolve_alias(self.conn, "maya from the notes")["id"], source["id"])
        self.assertEqual(memory.get_fact(self.conn, fact["id"])["entity_id"], source["id"])
        self.assertEqual(self.counts(), before)


class SplitTest(MergeTestBase):
    def test_split_restores_what_the_merge_moved(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        entities.add_alias(self.conn, source["id"], "maya from the notes")
        moved = self.fact("maya from the notes", "designer")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        newer = self.fact("Maya C.", "joined the berlin office")

        result = entities.split(self.conn, merge["id"], actor="dev1")

        self.assertEqual(memory.get_fact(self.conn, moved["id"])["entity_id"], source["id"])
        self.assertEqual(memory.get_fact(self.conn, newer["id"])["entity_id"], target["id"])
        # The later fact was never in the move log; it stays on the target and
        # the split names it, so the report is explicit about what it left.
        self.assertIn(newer["id"], result["kept_facts"])
        self.assertNotIn(newer["id"], result["restored_facts"])
        self.assertEqual(result["restored_facts"], [moved["id"]])
        self.assertIsNone(entities.get_entity(self.conn, source["id"])["merged_into"])
        self.assertEqual(self.scalar(
            "SELECT reversible FROM entity_merges WHERE id = ?", (merge["id"],)), 0)
        record = self.conn.execute(
            "SELECT * FROM entity_merge_splits WHERE merge_id = ?", (merge["id"],)).fetchone()
        self.assertEqual(record["restored_facts"], 1)
        self.assertEqual(record["kept_facts"], 1)
        self.assertIsNotNone(self.conn.execute(
            "SELECT * FROM audit WHERE action = 'entity.split'").fetchone())
        # The spelling the merge installed is gone again; the source entity that
        # owns the name is what resolves it now, and only through its own id.
        self.assertIsNone(entities.resolve_alias(self.conn, "Maya Chen"))
        self.assertEqual(entities.get_entity(self.conn, source["id"])["canonical_name"],
                         "Maya Chen")

    def test_split_twice_is_refused(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        entities.split(self.conn, merge["id"], actor="dev1")

        with self.assertRaises(ValueError) as caught:
            entities.split(self.conn, merge["id"], actor="dev1")
        self.assertIn(merge["id"], str(caught.exception))

    def test_split_leaves_rows_that_moved_since(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        third = self.entity("Someone Else")
        moved = self.fact("Maya Chen", "designer")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        # The fact moved on to a third entity after the merge: the split must not
        # clobber that, and must say it left it alone.
        self.conn.execute("UPDATE facts SET entity_id = ? WHERE id = ?", (third["id"], moved["id"]))
        self.conn.commit()

        result = entities.split(self.conn, merge["id"], actor="dev1")

        self.assertEqual(memory.get_fact(self.conn, moved["id"])["entity_id"], third["id"])
        self.assertIn(moved["id"], result["kept_facts"])
        self.assertEqual(result["restored_facts"], [])

    def test_split_is_refused_when_the_move_log_is_missing(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        self.conn.execute("DELETE FROM entity_merge_moves WHERE merge_id = ?", (merge["id"],))
        self.conn.commit()

        with self.assertRaises(ValueError) as caught:
            entities.split(self.conn, merge["id"], actor="dev1")
        self.assertIn("move log", str(caught.exception).lower())


class ConcurrentWriterTest(MergeTestBase):
    """A second connection stands in for the writer the merge races with."""

    def test_writes_before_and_after_the_merge_land_on_the_target(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        other = connect(self.home / "db.sqlite")
        self.addCleanup(other.close)

        # Written and committed before the merge: the merge repoints it.
        early = memory.add_fact(other, "person", "Maya Chen", "role", "designer")
        self.assertEqual(early["entity_id"], source["id"])

        entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        self.assertEqual(memory.get_fact(self.conn, early["id"])["entity_id"], target["id"])

        # Written after the merge: the installed spelling alias resolves it to
        # the target instead of creating a second entity for the old name.
        late = memory.add_fact(other, "person", "Maya Chen", "city", "berlin")
        self.assertEqual(late["entity_id"], target["id"])
        self.assertEqual(late["resolved_by"], "alias")
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM entities WHERE name_key = 'maya chen'"), 1)
        self.assertIsNone(
            self.conn.execute("SELECT 1 FROM facts WHERE entity_id IS NULL").fetchone())


class DryRunTest(MergeTestBase):
    def test_dry_run_writes_nothing(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        entities.add_alias(self.conn, source["id"], "maya from the notes")
        self.fact("maya from the notes")
        before = self.counts()

        plan = entities.merge(self.conn, source["id"], target["id"], actor="dev1", dry_run=True)

        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["facts"], 1)
        self.assertEqual(plan["aliases"], 1)
        self.assertEqual(self.counts(), before)
        self.assertIsNone(entities.get_entity(self.conn, source["id"])["merged_into"])

    def test_dry_run_split_writes_nothing(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        self.fact("Maya Chen")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")
        before = self.counts()

        plan = entities.split(self.conn, merge["id"], actor="dev1", dry_run=True)

        self.assertTrue(plan["dry_run"])
        self.assertEqual(len(plan["restored_facts"]), 1)
        self.assertEqual(self.counts(), before)


class MigrationTest(MergeTestBase):
    def test_v29_is_registered_and_applies_to_a_v28_database(self):
        self.assertEqual(migrations.LATEST_VERSION, 63)
        self.assertEqual(migrations.current_version(self.conn), migrations.LATEST_VERSION)
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(entity_merge_moves)")}
        self.assertEqual(columns, {"merge_id", "kind", "row_id", "from_entity", "to_entity"})
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(entity_merge_splits)")}
        self.assertEqual(columns, {"merge_id", "split_at", "actor", "restored_facts",
                                   "restored_aliases", "kept_facts", "kept_aliases"})
        # Wind the database back to a v28 shape and migrate forward again: the
        # entry must apply to a database that predates it, not only to a fresh one.
        self.conn.execute("DROP TABLE entity_merge_moves")
        self.conn.execute("DROP TABLE entity_merge_splits")
        # v30 (approvals), v31 (flags/freezes), v32 (saga compensation), v33
        # (taint sources), v34 (embedding store), v35 (webhook dead-letter queue
        # and renewal state), v36 (control counters), v37 (connector quotas),
        # v38 (approval scope columns), v39 (notification delivery attempts),
        # v40 (model cache sensitivity partition), v41 (local event log),
        # v42 (connector token version and last refresh), v43 (durable waits and
        # human tasks), v44 (devices), v45 (extraction candidate review queue)
        # v46 (device pairings), v47 (guardrail findings store), v48 (bitemporal
        # recorded_at columns), v49 (blob sync tables), v50 (sensitivity key
        # ring tables), v51 (connector publisher trust and bundle signatures),
        # v52 (MCP server pins and schema history) and v53 (MCP client sessions)
        # come after this branch's own entry, as do v54-v55 (signal pipeline and
        # proactivity bandit); the wind-back has to remove
        # them too, or the drift guard sees schema_migrations ahead of meta.
        self.conn.execute("DROP TABLE approvals")
        self.conn.execute("DROP TABLE flags")
        self.conn.execute("DROP TABLE freezes")
        self.conn.execute("DROP TABLE compensations")
        self.conn.execute("DROP TABLE taint_sources")
        self.conn.execute("DROP TABLE fact_embeddings")
        self.conn.execute("DROP TABLE embedding_meta")
        self.conn.execute("DROP TABLE webhook_dlq")
        self.conn.execute("DROP TABLE control_counters")
        self.conn.execute("DROP TABLE connector_limits")
        self.conn.execute("DROP TABLE connector_usage")
        self.conn.execute("DROP TABLE human_tasks")
        self.conn.execute("DROP TABLE devices")
        self.conn.execute("DROP TABLE device_pairings")
        self.conn.execute("DROP TABLE extraction_candidates")
        self.conn.execute("DROP TABLE guardrail_findings")
        self.conn.execute("DROP TABLE blob_chunks")
        self.conn.execute("DROP TABLE blobs")
        self.conn.execute("DROP TABLE sensitive_keys")
        self.conn.execute("DROP TABLE sensitive_unlocks")
        self.conn.execute("DROP TABLE connector_publishers")
        self.conn.execute("DROP TABLE connector_signatures")
        self.conn.execute("DROP TABLE mcp_schema_history")
        self.conn.execute("DROP TABLE mcp_sessions")
        # v54 (signal pipeline columns and candidate taint) and v55
        # (proactivity bandit arms, weight versions and decision log) come
        # after this branch's own entry too, as does v56 (per-channel
        # interrupt budgets, which rebuilt budgets with a (date, channel) key);
        # the wind-back has to remove them too, or the drift guard sees
        # schema_migrations ahead of meta.
        self.conn.execute("DROP TABLE proactivity_arms")
        self.conn.execute("DROP TABLE proactivity_weights")
        self.conn.execute("DROP TABLE proactivity_decisions")
        self.conn.execute(
            "CREATE TABLE budgets_v28 ("
            "date TEXT PRIMARY KEY, "
            "sent INTEGER NOT NULL DEFAULT 0, "
            "max_sent INTEGER NOT NULL DEFAULT 3)"
        )
        self.conn.execute(
            "INSERT INTO budgets_v28(date, sent, max_sent) "
            "SELECT date, sent, max_sent FROM budgets WHERE channel = 'desktop'"
        )
        self.conn.execute("DROP TABLE budgets")
        self.conn.execute("ALTER TABLE budgets_v28 RENAME TO budgets")
        self.conn.execute(
            "DELETE FROM schema_migrations WHERE version "
            "IN (29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63)"
        )
        self.conn.execute("UPDATE meta SET value = '28' WHERE key = 'schema_version'")
        self.conn.commit()
        self.assertEqual(migrations.migrate(self.conn), migrations.LATEST_VERSION)
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' "
                        "AND name IN ('entity_merge_moves', 'entity_merge_splits')"),
            2,
        )


class BackupTest(MergeTestBase):
    def test_backup_restore_round_trip_keeps_merge_log(self):
        source = self.entity("Maya Chen")
        target = self.entity("Maya C.")
        moved = self.fact("Maya Chen")
        merge = entities.merge(self.conn, source["id"], target["id"], actor="dev1")

        payload = backup.build_payload(self.conn)
        second = tempfile.TemporaryDirectory()
        self.addCleanup(second.cleanup)
        restored = connect(Path(second.name) / "db.sqlite")
        self.addCleanup(restored.close)
        init_db(restored)
        backup.restore_payload(restored, payload)

        self.assertEqual(
            restored.execute("SELECT COUNT(*) FROM entity_merge_moves").fetchone()[0],
            self.scalar("SELECT COUNT(*) FROM entity_merge_moves"),
        )
        result = entities.split(restored, merge["id"], actor="dev1")
        self.assertEqual(result["restored_facts"], [moved["id"]])
        self.assertEqual(
            restored.execute("SELECT entity_id FROM facts WHERE id = ?", (moved["id"],)).fetchone()[0],
            source["id"],
        )


class CliTest(MergeTestBase):
    def test_cli_entity_roundtrip(self):
        code, _, _ = run_cli(["--home", str(self.home), "init"])
        self.assertEqual(code, 0)
        for spelling in ("Maya Chen", "Maya C."):
            code, _, err = run_cli([
                "--home", str(self.home), "fact", "add",
                "--type", "person", "--subject", spelling,
                "--predicate", "role", "--value", spelling,
            ])
            self.assertEqual(code, 0, err)

        code, out, err = run_cli(["--home", str(self.home), "--json", "entity", "list"])
        self.assertEqual(code, 0, err)
        listed = json.loads(out)
        ids = {row["canonical_name"]: row["id"] for row in listed}
        self.assertEqual(set(ids), {"Maya Chen", "Maya C."})

        code, out, err = run_cli([
            "--home", str(self.home), "--json", "entity", "merge",
            ids["Maya Chen"], ids["Maya C."], "--reason", "same person",
        ])
        self.assertEqual(code, 0, err)
        merge = json.loads(out)
        self.assertEqual(merge["to_entity"], ids["Maya C."])

        code, out, err = run_cli([
            "--home", str(self.home), "--json", "entity", "show", ids["Maya Chen"]])
        self.assertEqual(code, 0, err)
        shown = json.loads(out)
        self.assertEqual(shown["entity"]["merged_into"], ids["Maya C."])

        code, out, err = run_cli(["--home", str(self.home), "--json", "entity", "split", merge["id"]])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["merge_id"], merge["id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

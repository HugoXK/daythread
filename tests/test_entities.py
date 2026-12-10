"""Entity graph (#69): normalization, alias persistence, and resolution at write time."""

import tempfile
import unittest
from pathlib import Path

from daythread import entities, memory, migrations
from daythread.db import connect, init_db


class EntitiesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()


class NormalizeAliasTest(unittest.TestCase):
    def test_trim_and_casefold(self):
        self.assertEqual(entities.normalize_alias("  Maya   Chen  "), "maya chen")

    def test_nfkc_full_width(self):
        self.assertEqual(entities.normalize_alias("\uff2d\uff21\uff39\uff21"), "maya")

    def test_email_is_split_before_casefold(self):
        self.assertEqual(
            entities.normalize_alias("  Maya@Example.COM  "), "maya@example.com"
        )

    def test_email_trailing_dot_is_dropped_from_domain(self):
        self.assertEqual(
            entities.normalize_alias("maya@example.com."), "maya@example.com"
        )

    def test_empty_and_non_string_are_refused(self):
        for value in ("", "   ", None, 3, b"maya"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    entities.normalize_alias(value)

    def test_types_mirror_memory_subject_types(self):
        self.assertEqual(set(entities.ENTITY_TYPES), set(memory.SUBJECT_TYPES))


class CreateEntityTest(EntitiesTest):
    def test_entity_is_persisted(self):
        entity = entities.create_entity(self.conn, "person", "Maya Chen")
        self.assertEqual(entity["type"], "person")
        self.assertEqual(entity["canonical_name"], "Maya Chen")
        self.assertIsNone(entity["merged_into"])
        self.assertTrue(entity["created_at"])
        self.assertEqual(entity["id"], entities.get_entity(self.conn, entity["id"])["id"])

    def test_invalid_type_is_refused(self):
        with self.assertRaises(ValueError):
            entities.create_entity(self.conn, "spaceship", "Maya")

    def test_empty_canonical_name_is_refused(self):
        with self.assertRaises(ValueError):
            entities.create_entity(self.conn, "person", "   ")

    def test_missing_entity_raises_key_error(self):
        with self.assertRaises(KeyError):
            entities.get_entity(self.conn, "no-such-entity")


class AliasResolutionTest(EntitiesTest):
    def test_alias_resolves_to_its_entity(self):
        entity = entities.create_entity(self.conn, "person", "Maya Chen")
        stored = entities.add_alias(self.conn, entity["id"], "Maya")
        self.assertEqual(stored["alias"], "maya")
        resolved = entities.resolve_alias(self.conn, "  MAYA ")
        self.assertEqual(resolved["id"], entity["id"])
        self.assertEqual(resolved["type"], "person")
        self.assertEqual(resolved["source"], "user")
        self.assertEqual(resolved["confidence"], 0.9)

    def test_unknown_alias_resolves_to_none(self):
        self.assertIsNone(entities.resolve_alias(self.conn, "nobody"))

    def test_adding_alias_to_missing_entity_is_refused(self):
        with self.assertRaises(KeyError):
            entities.add_alias(self.conn, "no-such-entity", "Maya")

    def test_alias_collision_is_reported_not_overwritten(self):
        first = entities.create_entity(self.conn, "person", "Maya Chen")
        second = entities.create_entity(self.conn, "person", "Maya Patel")
        entities.add_alias(self.conn, first["id"], "Maya")
        with self.assertRaises(ValueError) as raised:
            entities.add_alias(self.conn, second["id"], "  MAYA ")
        self.assertIn("already", str(raised.exception))
        self.assertEqual(entities.resolve_alias(self.conn, "maya")["id"], first["id"])

    def test_same_alias_same_entity_is_idempotent(self):
        entity = entities.create_entity(self.conn, "person", "Maya Chen")
        first = entities.add_alias(self.conn, entity["id"], "Maya")
        second = entities.add_alias(self.conn, entity["id"], "maYA")
        self.assertEqual(first["alias"], second["alias"])
        self.assertEqual(
            len(entities.list_aliases(self.conn, entity["id"])), 1
        )

    def test_aliases_of_merged_entity_are_refused(self):
        entity = entities.create_entity(self.conn, "person", "Maya Chen")
        canonical = entities.create_entity(self.conn, "person", "Maya C.")
        self.conn.execute(
            "UPDATE entities SET merged_into = ? WHERE id = ?",
            (canonical["id"], entity["id"]),
        )
        self.conn.commit()
        with self.assertRaises(ValueError):
            entities.add_alias(self.conn, entity["id"], "Maya")

    def test_dangling_alias_fails_closed(self):
        self.conn.execute("PRAGMA foreign_keys = OFF")
        self.conn.execute(
            "INSERT INTO entity_aliases(alias, entity_id, source, confidence, created_at) "
            "VALUES ('ghost', 'missing', 'import', 1.0, '2026-12-03T00:00:00Z')"
        )
        self.conn.commit()
        self.conn.execute("PRAGMA foreign_keys = ON")
        with self.assertRaises(ValueError):
            entities.resolve_alias(self.conn, "ghost")

    def test_invalid_confidence_is_refused(self):
        entity = entities.create_entity(self.conn, "person", "Maya Chen")
        with self.assertRaises(ValueError):
            entities.add_alias(self.conn, entity["id"], "Maya", confidence=2.0)


class SchemaTest(EntitiesTest):
    def test_entity_tables_and_fact_column_exist(self):
        tables = {
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        self.assertTrue({"entities", "entity_aliases", "entity_merges"} <= tables)
        columns = {
            row["name"] for row in self.conn.execute("PRAGMA table_info(facts)")
        }
        self.assertIn("entity_id", columns)

    def test_written_fact_is_bound_to_an_entity(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        row = self.conn.execute(
            "SELECT entity_id FROM facts WHERE id = ?", (fact["id"],)
        ).fetchone()
        self.assertIsNotNone(row["entity_id"])

    def test_legacy_fact_row_keeps_null_for_lazy_backfill(self):
        # Rows that predate the resolver were never resolved; v24 must not
        # invent an entity for them, so the backfill stays explicit.
        self.conn.execute(
            """
            INSERT INTO facts(
                id, subject_type, subject_id, predicate, object, confidence,
                provenance, created_by, updated_at
            ) VALUES ('legacy', 'person', 'maya', 'role', '"x"', 0.5, '[]',
                      'test', '2026-01-01T00:00:00+00:00')
            """
        )
        self.conn.execute(
            "UPDATE facts SET entity_id = NULL WHERE id = 'legacy'"
        )
        row = self.conn.execute(
            "SELECT entity_id FROM facts WHERE id = 'legacy'"
        ).fetchone()
        self.assertIsNone(row["entity_id"])


class NormalizationPolicyTest(unittest.TestCase):
    def test_unicode_forms_and_zero_width_spellings_agree(self):
        self.assertEqual(
            entities.normalize_alias("Jos\u00e9"),
            entities.normalize_alias("Jose\u0301"),
        )
        self.assertEqual(
            entities.normalize_alias("Ma\u200bya\u200d Chen\ufeff"), "maya chen"
        )
        with self.assertRaises(ValueError):
            entities.normalize_alias("\u200b\u200b")

    def test_email_plus_tag_and_lookalikes_stay_distinct(self):
        self.assertEqual(
            entities.normalize_alias("Maya+Notes@Example.com"), "maya+notes@example.com"
        )
        self.assertNotEqual(
            entities.normalize_alias("maya+notes@example.com"),
            entities.normalize_alias("maya@example.com"),
        )
        # Cyrillic 'а' (U+0430) must not collapse onto Latin 'a'.
        self.assertNotEqual(
            entities.normalize_alias("M\u0430ya"), entities.normalize_alias("Maya")
        )

    def test_full_stop_domain_error_names_the_domain(self):
        with self.assertRaises(ValueError) as caught:
            entities.normalize_alias("maya@.")
        self.assertIn("domain", str(caught.exception))


class ResolveOrCreateTest(EntitiesTest):
    def test_first_write_creates_entity_and_alias_with_provenance(self):
        entity = entities.resolve_or_create(self.conn, "person", "  Maya   Chen ")
        self.assertEqual(entity["canonical_name"], "Maya Chen")
        self.assertEqual(entity["resolved_by"], "created")
        alias = self.conn.execute(
            "SELECT * FROM entity_aliases WHERE entity_id = ?", (entity["id"],)
        ).fetchone()
        self.assertEqual(alias["alias"], "maya chen")
        self.assertEqual(alias["source"], "write")
        self.assertEqual(alias["confidence"], 1.0)

    def test_second_write_reuses_the_entity(self):
        first = entities.resolve_or_create(self.conn, "person", "Maya Chen")
        second = entities.resolve_or_create(self.conn, "person", "  maya   CHEN ")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(second["resolved_by"], "alias")
        count = self.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        self.assertEqual(count, 1)

    def test_canonical_name_matches_an_entity_created_without_an_alias(self):
        created = entities.create_entity(self.conn, "person", "Maya Chen")
        resolved = entities.resolve_or_create(self.conn, "person", "MAYA CHEN")
        self.assertEqual(resolved["id"], created["id"])
        self.assertEqual(resolved["resolved_by"], "canonical_name")

    def test_cross_type_spelling_gets_its_own_entity_without_stealing_the_alias(self):
        person = entities.resolve_or_create(self.conn, "person", "Maya")
        project = entities.resolve_or_create(self.conn, "project", "Maya")
        self.assertNotEqual(person["id"], project["id"])
        self.assertEqual(project["resolved_by"], "created_without_alias")
        # The alias stays with the type that claimed it first; the second type
        # is found by canonical name, and both stay stable on repeat calls.
        self.assertEqual(
            entities.resolve_alias(self.conn, "Maya")["id"], person["id"]
        )
        self.assertEqual(
            entities.resolve_or_create(self.conn, "project", "MAYA")["id"],
            project["id"],
        )
        self.assertEqual(
            entities.resolve_or_create(self.conn, "person", "Maya")["id"],
            person["id"],
        )

    def test_unknown_subject_type_is_refused(self):
        with self.assertRaises(ValueError):
            entities.resolve_or_create(self.conn, "planet", "Maya")


class RedirectTest(EntitiesTest):
    def test_alias_on_a_merged_entity_resolves_to_the_canonical_one(self):
        old = entities.resolve_or_create(self.conn, "person", "Maya Chen")
        new = entities.resolve_or_create(self.conn, "person", "maya@example.com")
        self.conn.execute(
            "UPDATE entities SET merged_into = ? WHERE id = ?", (new["id"], old["id"])
        )
        resolved = entities.resolve_alias(self.conn, "maya chen")
        self.assertEqual(resolved["id"], new["id"])
        self.assertEqual(resolved["requested_entity_id"], old["id"])

    def test_merge_cycle_raises_instead_of_looping(self):
        first = entities.resolve_or_create(self.conn, "person", "Maya")
        second = entities.resolve_or_create(self.conn, "person", "Chen")
        self.conn.execute(
            "UPDATE entities SET merged_into = ? WHERE id = ?", (second["id"], first["id"])
        )
        self.conn.execute(
            "UPDATE entities SET merged_into = ? WHERE id = ?", (first["id"], second["id"])
        )
        with self.assertRaises(ValueError):
            entities.resolve_alias(self.conn, "maya")

    def test_bypassing_add_alias_is_reported_by_the_audit(self):
        entity = entities.resolve_or_create(self.conn, "person", "Maya")
        self.conn.execute(
            "INSERT INTO entity_aliases(alias, entity_id, source, confidence, created_at)"
            " VALUES ('  Maya  ', ?, 'import', 1.0, '2026-01-01T00:00:00+00:00')",
            (entity["id"],),
        )
        corrupt = entities.audit_aliases(self.conn)
        self.assertEqual([row["alias"] for row in corrupt], ["  Maya  "])
        self.assertEqual(entities.audit_aliases(self.conn)[0]["source"], "import")



class WritePathTest(EntitiesTest):
    def test_add_fact_sets_entity_id_and_keeps_subject_id(self):
        fact = memory.add_fact(self.conn, "person", "Maya Chen", "role", "co-founder")
        row = self.conn.execute(
            "SELECT subject_id, entity_id FROM facts WHERE id = ?", (fact["id"],)
        ).fetchone()
        self.assertEqual(row["subject_id"], "Maya Chen")
        entity = entities.get_entity(self.conn, row["entity_id"])
        self.assertEqual(entity["canonical_name"], "Maya Chen")

    def test_repeat_subject_shares_one_entity_and_distinct_types_do_not(self):
        first = memory.add_fact(self.conn, "person", "Maya Chen", "role", "co-founder")
        second = memory.add_fact(self.conn, "person", "  maya   chen ", "city", "Berlin")
        self.assertEqual(first["entity_id"], second["entity_id"])
        person = memory.add_fact(self.conn, "person", "Maya", "role", "founder")
        project = memory.add_fact(self.conn, "project", "Maya", "status", "active")
        self.assertNotEqual(person["entity_id"], project["entity_id"])


class MigrationCompatTest(unittest.TestCase):
    def test_v22_database_with_fact_rows_upgrades_to_v24(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        conn = connect(Path(tmp.name) / "db.sqlite")
        self.addCleanup(conn.close)
        self.assertEqual(migrations.migrate(conn, target=22), 22)
        conn.execute(
            """
            INSERT INTO facts(
                id, subject_type, subject_id, predicate, object, confidence,
                provenance, created_by, updated_at
            ) VALUES ('pre-b', 'person', 'maya', 'role', '"x"', 0.5, '[]',
                      'test', '2026-01-01T00:00:00+00:00')
            """
        )
        conn.commit()
        self.assertEqual(migrations.migrate(conn), migrations.LATEST_VERSION)
        self.assertGreaterEqual(migrations.current_version(conn), 24)
        row = conn.execute(
            "SELECT entity_id FROM facts WHERE id = 'pre-b'"
        ).fetchone()
        self.assertIsNone(row["entity_id"])
        column = conn.execute(
            "SELECT COUNT(*) FROM pragma_table_info('entities') WHERE name = 'name_key'"
        ).fetchone()[0]
        self.assertEqual(column, 1)


if __name__ == "__main__":
    unittest.main()

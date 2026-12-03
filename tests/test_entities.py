"""Entity graph slice A: schema, normalization, and alias insert/resolve (#69)."""

import tempfile
import unittest
from pathlib import Path

from daythread import entities, memory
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

    def test_existing_fact_stays_entityless_for_lazy_backfill(self):
        fact = memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        row = self.conn.execute(
            "SELECT entity_id FROM facts WHERE id = ?", (fact["id"],)
        ).fetchone()
        self.assertIsNone(row["entity_id"])


if __name__ == "__main__":
    unittest.main()

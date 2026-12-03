import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from daythread import evidence, memory, memory_import, obs
from daythread.db import canonical, connect, init_db
from daythread.errors import ValidationError


class MemoryImportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.vault = self.home / "vault"
        self.vault.mkdir()
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def write(self, relative, text, binary=False):
        path = self.vault / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if binary:
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")
        return path

    def import_vault(self, **kwargs):
        return memory_import.import_markdown(self.conn, str(self.vault), **kwargs)

    def test_frontmatter_headings_bullets_links_tags_and_dates(self):
        self.write("daythread.md", "# Daythread\n- stage: prototype\n")
        path = self.write(
            "maya.md",
            "\n".join(
                [
                    "---",
                    "subject: Maya Chen",
                    "subject_type: person",
                    "tags: [team, founder]",
                    "date: 2026-01-02",
                    "confidence: 0.9",
                    "api_key: ignored-secret",
                    "---",
                    "# Maya",
                    "## Work",
                    "- role: co-founder",
                    "- timezone: Asia/Shanghai #travel",
                    "- 2026-01-03: joined [[Daythread]]",
                ]
            ),
        )
        result = self.import_vault(vault_name="personal")
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["vault"], "personal")
        facts = memory.list_facts(self.conn)
        self.assertEqual(len(facts), 4)
        maya = [fact for fact in facts if fact["subject_id"] == "maya-chen"]
        self.assertEqual(len(maya), 3)
        by_predicate = {fact["predicate"]: fact for fact in maya}
        self.assertEqual(by_predicate["role"]["object"], "co-founder")
        self.assertEqual(by_predicate["role"]["confidence"], 0.9)
        self.assertEqual(by_predicate["role"]["subject_type"], "person")
        self.assertIn("team", by_predicate["role"]["tags"])
        self.assertIn("founder", by_predicate["role"]["tags"])
        self.assertIn("work", by_predicate["role"]["tags"])
        self.assertIn("travel", by_predicate["timezone"]["tags"])
        dated = next(
            fact for fact in maya if fact["object"] == "joined Daythread"
        )
        self.assertEqual(dated["valid_from"], "2026-01-03T00:00:00+00:00")
        metadata = by_predicate["role"]["metadata"]
        self.assertEqual(metadata["source_path"], "maya.md")
        self.assertEqual(metadata["format"], "markdown")
        self.assertEqual(metadata["vault"], "personal")
        self.assertEqual(metadata["line"], 11)
        evidence = metadata["evidence"]
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["path"], "maya.md")
        self.assertEqual(evidence[0]["line"], 11)
        expected = canonical(
            {"path": "maya.md", "line": 11, "text": "- role: co-founder"}
        )
        self.assertEqual(
            evidence[0]["hash"], hashlib.sha256(expected.encode("utf-8")).hexdigest()
        )
        self.assertEqual(metadata["import_id"], result["import_id"])
        self.assertNotIn("api_key", metadata)
        source = path.read_text()
        self.assertIn("api_key", source)
        self.assertEqual(len(memory.list_facts(self.conn)), 4)
        self.assertEqual(result["counts"]["files"], 2)

    def test_toml_frontmatter_is_parsed(self):
        self.write(
            "sam.md",
            '+++\nsubject = "Sam"\ntags = ["work", "projects"]\n+++\n- role: engineer\n',
        )
        result = self.import_vault()
        self.assertEqual(result["errors"], [])
        fact = memory.list_facts(self.conn)[0]
        self.assertEqual(fact["subject_id"], "sam")
        self.assertIn("work", fact["tags"])
        self.assertIn("projects", fact["tags"])

    def test_frontmatter_comments_are_stripped_outside_quotes(self):
        self.write(
            "maya.md",
            "---\nsubject: Maya # person\ntags:\n  - founder # work\n---\n- role: co-founder\n",
        )
        result = self.import_vault()
        self.assertEqual(result["errors"], [])
        fact = memory.list_facts(self.conn)[0]
        self.assertEqual(fact["subject_id"], "maya")
        self.assertIn("founder", fact["tags"])

    def test_yaml_block_lists_are_parsed(self):
        self.write(
            "maya.md",
            "---\nsubject: Maya\ntags:\n  - founder\n  - design\n---\n- role: founder\n",
        )
        result = self.import_vault()
        self.assertEqual(result["errors"], [])
        fact = memory.list_facts(self.conn)[0]
        self.assertIn("founder", fact["tags"])
        self.assertIn("design", fact["tags"])

    def test_first_h1_or_filename_becomes_the_subject(self):
        self.write("notes/alpha.md", "# Alpha Project\n- status: active\n")
        self.write("notes/beta.md", "- status: draft\n")
        self.import_vault()
        subjects = {
            fact["subject_id"]: fact for fact in memory.list_facts(self.conn)
        }
        self.assertEqual(subjects["alpha-project"]["subject_type"], "self")
        self.assertEqual(subjects["beta"]["object"], "draft")

    def test_nested_headings_accumulate_section_tags(self):
        self.write(
            "maya.md",
            "# Maya\n## Work\n### Projects\n- role: founder\n## Personal\n- city: Shanghai\n",
        )
        self.import_vault()
        by_predicate = {
            fact["predicate"]: fact for fact in memory.list_facts(self.conn)
        }
        self.assertEqual(set(by_predicate["role"]["tags"]), {"work", "projects"})
        self.assertEqual(by_predicate["city"]["tags"], ["personal"])

    def test_duplicate_evidence_is_skipped_and_new_evidence_updates(self):
        self.write("one.md", "# Maya\n- role: founder\n")
        self.write("two.md", "# Maya\n- role: founder\n")
        first = self.import_vault()
        self.assertEqual(first["counts"]["new"], 1)
        self.assertEqual(first["counts"]["updated"], 1)
        self.assertEqual(first["counts"]["facts"], 2)
        facts = memory.list_facts(self.conn)
        self.assertEqual(len(facts), 1)
        evidence = facts[0]["metadata"]["evidence"]
        self.assertEqual(len(evidence), 2)
        self.assertEqual({item["path"] for item in evidence}, {"one.md", "two.md"})
        second = self.import_vault()
        self.assertEqual(second["counts"]["new"], 0)
        self.assertEqual(second["counts"]["updated"], 0)
        self.assertEqual(second["counts"]["skipped"], 2)
        self.assertEqual(second["counts"]["facts"], 0)
        self.assertEqual(len(memory.list_facts(self.conn)), 1)
        self.assertEqual(
            [item["status"] for item in second["items"]], ["skipped", "skipped"]
        )

    def test_changed_line_content_updates_evidence_instead_of_skipping(self):
        path = self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault()
        path.write_text("# Maya\n- role:  founder\n", encoding="utf-8")
        result = self.import_vault()
        self.assertEqual(result["counts"]["updated"], 1)
        self.assertEqual(result["counts"]["skipped"], 0)
        facts = memory.list_facts(self.conn)
        self.assertEqual(len(facts), 1)
        changed = facts[0]
        evidence = changed["metadata"]["evidence"]
        self.assertEqual(len(evidence), 2)
        self.assertEqual(evidence[0]["path"], evidence[1]["path"])
        self.assertIn("import_id", evidence[1])
        self.assertNotEqual(
            evidence[0]["hash"],
            evidence[1]["hash"],
            hashlib.sha256(
                canonical(
                    {
                        "path": "maya.md",
                        "line": 2,
                        "text": "- role: founder",
                    }
                ).encode("utf-8")
            ).hexdigest(),
        )
        path.write_text("# Maya\n- role: CEO\n", encoding="utf-8")
        changed = self.import_vault()
        self.assertEqual(changed["counts"]["new"], 0)
        self.assertEqual(changed["counts"]["updated"], 1)
        facts = memory.list_facts(self.conn)
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["object"], "CEO")
        self.assertEqual(len(facts[0]["metadata"]["evidence"]), 3)

    def test_import_writes_an_evidence_graph_row_with_path_and_line(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault(vault_name="personal")
        fact = memory.list_facts(self.conn)[0]
        rows = [
            row
            for row in evidence.for_fact(self.conn, fact["id"])
            if row["kind"] == "import"
        ]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["source"], "personal:maya.md")
        self.assertEqual(row["snippet"], "role: founder")
        self.assertEqual(row["metadata"]["path"], "maya.md")
        self.assertEqual(row["metadata"]["line"], 2)
        self.assertEqual(row["metadata"]["vault"], "personal")
        self.assertEqual(row["metadata"]["format"], "markdown")
        self.assertEqual(row["metadata"]["import_id"], fact["metadata"]["import_id"])
        self.assertEqual(fact["primary_evidence_id"], row["id"])
        explained = evidence.explain(self.conn, fact["id"])
        self.assertEqual(explained["primary_evidence_id"], row["id"])
        self.assertIn("import", {item["kind"] for item in explained["evidence"]})
        self.assertFalse(explained["unprovenanced"])

    def test_reimport_is_idempotent_in_the_evidence_graph(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault(vault_name="personal")
        fact = memory.list_facts(self.conn)[0]
        first = [
            row
            for row in evidence.for_fact(self.conn, fact["id"])
            if row["kind"] == "import"
        ]
        second = memory_import.import_markdown(
            self.conn, str(self.vault), vault_name="personal"
        )
        self.assertEqual(second["counts"]["skipped"], 1)
        rows = [
            row
            for row in evidence.for_fact(self.conn, fact["id"])
            if row["kind"] == "import"
        ]
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual([row["id"] for row in rows], [row["id"] for row in first])
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE kind = 'import'"
            ).fetchone()[0],
            1,
        )

    def test_a_moved_line_points_primary_evidence_at_the_new_line(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault(vault_name="personal")
        fact = memory.list_facts(self.conn)[0]
        (self.vault / "maya.md").write_text(
            "# Maya\n\n- role: founder\n", encoding="utf-8"
        )
        result = self.import_vault(vault_name="personal")
        self.assertEqual(result["counts"]["updated"], 1)
        rows = [
            row
            for row in evidence.for_fact(self.conn, fact["id"])
            if row["kind"] == "import"
        ]
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["metadata"]["line"] for row in rows}, {2, 3})
        refreshed = memory.get_fact(self.conn, fact["id"])
        primary = evidence.get_evidence(
            self.conn, refreshed["primary_evidence_id"]
        )
        self.assertEqual(primary["metadata"]["line"], 3)

    def test_a_health_note_never_puts_its_value_in_evidence(self):
        self.write(
            "maya.md",
            "---\nsensitivity: health\n---\n# Maya\n- condition: diabetes\n",
        )
        self.import_vault()
        fact = memory.list_facts(self.conn, include_sensitive=True)[0]
        rows = [
            row
            for row in evidence.for_fact(self.conn, fact["id"])
            if row["kind"] == "import"
        ]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["snippet"], "[redacted: sensitivity=health]")
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE snippet LIKE '%diabetes%'"
            ).fetchone()[0],
            0,
        )

    def test_dry_run_writes_no_evidence_rows(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault(dry_run=True)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM fact_evidence").fetchone()[0], 0
        )

    def test_reimport_keeps_a_locally_confirmed_value(self):
        path = self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault()
        fact = memory.list_facts(self.conn)[0]
        memory.edit_fact(self.conn, fact["id"], value="CEO")
        path.write_text("# Maya\n- role: CTO\n", encoding="utf-8")
        result = self.import_vault()
        self.assertEqual(result["counts"]["updated"], 0)
        self.assertEqual(result["counts"]["new"], 0)
        self.assertEqual(result["counts"]["conflicts"], 1)
        self.assertEqual([item["status"] for item in result["items"]], ["conflict"])
        self.assertTrue(any("user-confirmed" in warning["warning"] for warning in result["warnings"]))
        facts = memory.list_facts(self.conn)
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["object"], "CEO")
        self.assertEqual(facts[0]["id"], fact["id"])

    def test_reimport_does_not_resurrect_a_deleted_fact(self):
        path = self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault()
        fact = memory.list_facts(self.conn)[0]
        memory.delete_fact(self.conn, fact["id"])
        path.write_text("# Maya\n- role: CTO\n", encoding="utf-8")
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 0)
        self.assertEqual(result["counts"]["skipped"], 1)
        active = memory.list_facts(self.conn)
        self.assertEqual(active, [])
        all_facts = memory.list_facts(self.conn, include_deleted=True)
        self.assertEqual(len(all_facts), 1)
        self.assertEqual(all_facts[0]["id"], fact["id"])
        self.assertEqual(all_facts[0]["object"], "founder")

    def test_reimport_does_not_resurrect_a_deleted_value_at_a_new_line(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault()
        fact = memory.list_facts(self.conn)[0]
        memory.delete_fact(self.conn, fact["id"])

        # Move the line: the old id still owns the value, so the import must
        # not mint a fresh live fact at the new location.
        self.write("maya.md", "# Maya\n\n- role: founder\n")
        second = self.import_vault()
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(second["counts"]["new"], 0)
        self.assertEqual(second["counts"]["skipped"], 1)
        self.assertIn("tombstone", second["items"][0]["reason"])

    def test_reimport_does_not_resurrect_a_superseded_fact(self):
        path = self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault()
        old = memory.list_facts(self.conn)[0]
        replacement = memory.supersede_fact(self.conn, old["id"], "advisor")
        path.write_text("# Maya\n- role: CTO\n", encoding="utf-8")
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 0)
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertIn("history kept", result["items"][0]["reason"])
        old_after = memory.get_fact(self.conn, old["id"])
        self.assertIsNotNone(old_after["superseded_by"])
        self.assertEqual(old_after["superseded_by"], replacement["id"])
        active = memory.list_facts(self.conn)
        self.assertEqual([item["id"] for item in active], [replacement["id"]])
        self.assertEqual(active[0]["object"], "advisor")

    def test_reimport_applies_a_changed_predicate(self):
        path = self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault()
        fact = memory.list_facts(self.conn)[0]
        path.write_text("# Maya\n- title: founder\n", encoding="utf-8")
        result = self.import_vault()
        self.assertEqual(result["counts"]["updated"], 1)
        self.assertEqual(result["counts"]["new"], 0)
        facts = memory.list_facts(self.conn)
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["id"], fact["id"])
        self.assertEqual(facts[0]["predicate"], "title")
        self.assertIsNone(
            self.conn.execute(
                "SELECT 1 FROM facts WHERE id != ? AND predicate = 'role'",
                (fact["id"],),
            ).fetchone()
        )

    def test_untrusted_reimport_demotes_a_changed_trusted_fact(self):
        path = self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault(trusted=True)
        fact = memory.list_facts(self.conn)[0]
        self.assertEqual(fact["metadata"]["taint"], "trusted")
        path.write_text("# Maya\n- role: CTO\n", encoding="utf-8")
        result = self.import_vault()
        self.assertEqual(result["counts"]["updated"], 1)
        updated = memory.list_facts(self.conn)[0]
        self.assertEqual(updated["object"], "CTO")
        self.assertEqual(updated["metadata"]["taint"], "untrusted")
        event = self.conn.execute(
            "SELECT taint FROM events WHERE type = 'fact.updated' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(event["taint"], "untrusted")

    def test_neutral_predicates_do_not_hide_credential_values(self):
        aws = "AKIA" + "IOSFODNN7EXAMPLE"
        github = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        self.write(
            "deploy.md",
            "# Deploy\n- aws: {}\n- deploy: {}\n- role: founder\n".format(
                aws, github
            ),
        )
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(result["counts"]["skipped"], 2)
        self.assertEqual(len(result["warnings"]), 2)
        self.assertEqual(
            {warning["predicate"] for warning in result["warnings"]},
            {"aws", "deploy"},
        )
        self.assertNotIn(aws, repr(result))
        self.assertNotIn(github, repr(result))
        self.assertEqual(
            [fact["object"] for fact in memory.list_facts(self.conn)], ["founder"]
        )

    # -- re-import correctness (#76 review, second seat) --------------------
    def test_credential_shapes_are_skipped_under_a_harmless_predicate(self):
        self.write(
            "ops.md",
            "\n".join(
                [
                    "# Ops",
                    "- deploy: AKIAIOSFODNN7EXAMPLE",
                    "- aws: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                    "- region: us-east-1",
                ]
            ),
        )
        result = self.import_vault()
        values = [fact["object"] for fact in memory.list_facts(self.conn)]
        self.assertIn("us-east-1", values)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", values)
        self.assertNotIn("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", values)
        self.assertEqual(result["counts"]["skipped"], 2)
        self.assertEqual(
            sorted(item["line"] for item in result["warnings"]), [2, 3]
        )

    def test_a_plain_commit_hash_is_not_mistaken_for_a_credential(self):
        commit = "1b370286d63a43e355ed0d944bc335ee8ade9184"
        self.write("release.md", "# Release\n- commit: {}\n".format(commit))
        result = self.import_vault()
        self.assertEqual(result["counts"]["skipped"], 0)
        self.assertEqual([fact["object"] for fact in memory.list_facts(self.conn)], [commit])

    def test_a_40_character_aws_secret_without_punctuation_is_refused(self):
        secret = "je7tf7a7yd4z9wq2m8x3k9c2b5n6p1r0s4u8v3z1"
        self.assertEqual(len(secret), 40)
        self.write(
            "ops.md",
            "\n".join(["# Ops", "- deploy: " + secret, "- aws: " + secret]),
        )
        result = self.import_vault()
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(result["counts"]["skipped"], 2)
        self.assertNotIn(secret, json.dumps(result))

    def test_reimport_leaves_an_archived_fact_archived(self):
        self.write("maya.md", "# Maya\n- role: co-founder\n")
        self.import_vault()
        fact = memory.list_facts(self.conn)[0]
        memory.archive_fact(self.conn, fact["id"], reason="stale")

        second = self.import_vault()
        self.assertEqual(second["counts"]["skipped"], 1)
        self.assertIn("archived", second["items"][0]["reason"])
        self.assertEqual(memory.list_facts(self.conn), [])
        kept = memory.get_fact(self.conn, fact["id"])
        self.assertIsNotNone(kept["archived_at"])
        self.assertEqual(kept["object"], "co-founder")

    def test_reimport_keeps_a_user_confirmed_value_and_reports_it(self):
        self.write("maya.md", "# Maya\n- role: co-founder\n")
        self.import_vault()
        fact = memory.list_facts(self.conn)[0]
        edited = memory.edit_fact(self.conn, fact["id"], value="co-founder & CTO")
        self.assertTrue(edited["metadata"]["user_confirmed"])

        self.write("maya.md", "# Maya\n- role: CEO\n")
        second = self.import_vault()
        self.assertEqual(second["counts"]["conflicts"], 1)
        self.assertEqual(
            [item["status"] for item in second["items"]], ["conflict"]
        )
        kept = memory.list_facts(self.conn)[0]
        self.assertEqual(kept["object"], "co-founder & CTO")
        self.assertTrue(kept["metadata"]["user_confirmed"])
        self.assertTrue(
            any("user-confirmed" in item["warning"] for item in second["warnings"])
        )

    def test_taint_moves_only_toward_untrusted_on_reimport(self):
        self.write("maya.md", "# Maya\n- role: co-founder\n")
        self.import_vault(trusted=True)
        fact = memory.list_facts(self.conn)[0]
        self.assertEqual(fact["metadata"]["taint"], "trusted")

        self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault(trusted=False)
        updated = memory.list_facts(self.conn)[0]
        self.assertEqual(updated["object"], "founder")
        self.assertEqual(updated["metadata"]["taint"], "untrusted")

        self.write("maya.md", "# Maya\n- role: CEO\n")
        self.import_vault(trusted=True)
        still = memory.list_facts(self.conn)[0]
        self.assertEqual(still["metadata"]["taint"], "untrusted")

    def test_imported_content_is_untrusted_by_default(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        self.import_vault()
        fact = memory.list_facts(self.conn)[0]
        self.assertEqual(fact["metadata"]["taint"], "untrusted")
        event = self.conn.execute(
            "SELECT taint FROM events WHERE type = 'fact.added' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(event["taint"], "untrusted")
        path = self.write("trusted.md", "# Trusted\n- role: founder\n")
        memory_import.import_markdown(self.conn, str(path.parent), trusted=True)
        trusted = next(
            item
            for item in memory.list_facts(self.conn)
            if item["subject_id"] == "trusted"
        )
        self.assertEqual(trusted["metadata"]["taint"], "trusted")

    def test_conflicting_values_are_counted_but_both_kept(self):
        self.write("one.md", "# Maya\n- timezone: Asia/Shanghai\n")
        self.write("two.md", "# Maya\n- timezone: Europe/Berlin\n")
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 2)
        self.assertEqual(result["counts"]["conflicts"], 1)
        self.assertEqual(
            sorted(item["status"] for item in result["items"]), ["conflict", "new"]
        )
        self.assertEqual(len(memory.list_facts(self.conn)), 2)
        self.assertEqual(
            len(memory.list_conflict_clusters(self.conn)),
            1,
        )

    def test_dry_run_writes_nothing(self):
        self.write("maya.md", "# Maya\n- role: founder\n- city: Shanghai\n")
        result = self.import_vault(dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertIsNone(result["import_id"])
        self.assertEqual(result["counts"]["new"], 2)
        self.assertEqual(result["counts"]["facts"], 2)
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM import_runs").fetchone()[0], 0
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0
        )
        self.assertEqual(obs.snapshot(self.conn), {})
        self.assertEqual(
            [row["action"] for row in obs.audit_history(self.conn) if row["action"] == "memory.imported"],
            [],
        )

    def test_write_records_import_run_metrics_and_content_free_audit(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        result = self.import_vault()
        run = self.conn.execute("SELECT * FROM import_runs").fetchone()
        self.assertEqual(run["id"], result["import_id"])
        self.assertEqual(run["format"], "markdown")
        self.assertEqual(run["root"], str(self.vault.resolve()))
        counts = json.loads(run["counts_json"])
        self.assertEqual(counts["files"], 1)
        self.assertEqual(counts["facts"], 1)
        self.assertEqual(counts["errors"], 0)
        self.assertEqual(counts["warnings"], 0)
        snapshot = obs.snapshot(self.conn)
        self.assertEqual(snapshot["import.files"], 1.0)
        self.assertEqual(snapshot["import.facts"], 1.0)
        self.assertEqual(snapshot["import.skipped"], 0.0)
        self.assertEqual(snapshot["import.conflicts"], 0.0)
        audit = next(
            row
            for row in obs.audit_history(self.conn, limit=50)
            if row["action"] == "memory.imported"
        )
        self.assertNotIn("founder", audit["detail"])
        self.assertNotIn("Maya", audit["detail"])

    def test_missing_wiki_link_target_keeps_text_and_warns(self):
        self.write("maya.md", "# Maya\n- [[Ghost Note]] is missing\n")
        result = self.import_vault()
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["warnings"]), 1)
        warning = result["warnings"][0]
        self.assertEqual(warning["target"], "Ghost Note")
        self.assertEqual(warning["path"], "maya.md")
        self.assertEqual(warning["line"], 2)
        fact = memory.list_facts(self.conn)[0]
        self.assertEqual(fact["object"], "Ghost Note is missing")
        self.assertEqual(fact["subject_id"], "maya")

    def test_known_wiki_link_becomes_a_person_subject(self):
        self.write("maya.md", "# Maya\n- founder\n")
        self.write(
            "meeting.md", "# Meeting\n- [[Maya]] role: co-founder\n"
        )
        result = self.import_vault()
        self.assertEqual(result["warnings"], [])
        facts = memory.list_facts(self.conn)
        role = next(fact for fact in facts if fact["predicate"] == "role")
        self.assertEqual(role["subject_type"], "person")
        self.assertEqual(role["subject_id"], "maya")
        self.assertEqual(role["object"], "co-founder")

    def test_unsafe_symlink_escape_is_reported_and_strict_aborts(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        outside = self.home / "outside.md"
        outside.write_text("# Outside\n- secret: value\n", encoding="utf-8")
        link = self.vault / "escape.md"
        try:
            os.symlink(outside, link)
        except OSError:
            self.skipTest("symlinks are unavailable")
        result = self.import_vault()
        self.assertEqual(len(result["errors"]), 1)
        self.assertIn("escapes", result["errors"][0]["error"])
        self.assertEqual(result["counts"]["new"], 1)
        before = len(memory.list_facts(self.conn))
        with self.assertRaises(ValidationError) as caught:
            self.import_vault(strict=True)
        self.assertEqual(caught.exception.code, "validation_error")
        self.assertEqual(caught.exception.details["error_count"], 1)
        self.assertEqual(len(memory.list_facts(self.conn)), before)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM import_runs").fetchone()[0], 1
        )

    def test_symlinked_directory_escape_is_rejected(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        outside = self.home / "outside"
        outside.mkdir()
        (outside / "secret.md").write_text("# Secret\n- role: hidden\n", encoding="utf-8")
        link = self.vault / "external"
        try:
            os.symlink(outside, link)
        except OSError:
            self.skipTest("symlinks are unavailable")
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(len(result["errors"]), 1)
        self.assertIn("escapes", result["errors"][0]["error"])
        subjects = {fact["subject_id"] for fact in memory.list_facts(self.conn)}
        self.assertEqual(subjects, {"maya"})

    def test_parse_errors_are_per_file_and_strict_aborts_before_writes(self):
        self.write("good.md", "# Good\n- role: founder\n")
        self.write("bad.md", "---\nsubject: Broken\n- role: x\n")
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(result["errors"][0]["path"], "bad.md")
        self.assertEqual(memory.list_facts(self.conn)[0]["subject_id"], "good")
        self.conn.execute("DELETE FROM facts")
        self.conn.commit()
        with self.assertRaises(ValidationError) as caught:
            self.import_vault(strict=True)
        self.assertIn("strict", str(caught.exception))
        self.assertEqual(memory.list_facts(self.conn), [])
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM import_runs").fetchone()[0], 1
        )

    def test_unknown_frontmatter_keys_and_their_lists_are_ignored(self):
        self.write(
            "maya.md",
            "---\n"
            "subject: Maya\n"
            "obsidian:\n"
            "  - cssclasses\n"
            "  - private\n"
            "---\n"
            "- role: founder\n",
        )
        result = self.import_vault()
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["counts"]["new"], 1)

        self.write(
            "sam.md",
            "---\n"
            "subject: Sam\n"
            "obsidian:\n"
            "  - cssclasses\n"
            "---\n"
            "- role: engineer\n",
        )
        result = self.import_vault()
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(
            {fact["object"] for fact in memory.list_facts(self.conn)},
            {"founder", "engineer"},
        )

    def test_invalid_frontmatter_values_are_errors(self):
        cases = {
            "type.md": "---\nsubject_type: alien\n---\n- role: x\n",
            "sensitivity.md": "---\nsensitivity: public\n---\n- role: x\n",
            "date.md": "---\ndate: someday\n---\n- role: x\n",
            "confidence.md": "---\nconfidence: 2\n---\n- role: x\n",
            "confidence-bool.md": "---\nconfidence: true\n---\n- role: x\n",
            "bullet-date.md": "# Maya\n- 2026-13-01: broken\n",
        }
        for name, text in cases.items():
            self.write(name, text)
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 0)
        self.assertEqual(
            {error["path"] for error in result["errors"]}, set(cases)
        )

    def test_binary_and_oversized_notes_are_ignored_not_errors(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        self.write("binary.md", b"# Binary\x00\x01\n- role: x\n", binary=True)
        self.write("large.md", "# Large\n- " + "x" * 500 + "\n")
        result = memory_import.import_markdown(
            self.conn, str(self.vault), max_file_bytes=100
        )
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["counts"]["files"], 2)
        self.assertEqual(len(memory.list_facts(self.conn)), 1)
        with self.assertRaises(ValidationError):
            memory_import.import_markdown(self.conn, str(self.vault), max_file_bytes=0)

    def test_missing_or_file_root_is_rejected(self):
        with self.assertRaises(ValidationError):
            memory_import.import_markdown(self.conn, str(self.home / "nope"))
        file_path = self.write("note.md", "# Note\n- role: x\n")
        with self.assertRaises(ValidationError):
            memory_import.import_markdown(self.conn, str(file_path))

    def test_same_value_in_two_vaults_merges_provenance_without_duplicating(self):
        one = self.vault
        two = self.home / "vault-two"
        two.mkdir()
        (one / "maya.md").write_text("# Maya\n- role: founder\n", encoding="utf-8")
        (two / "maya.md").write_text("# Maya\n- role: founder\n", encoding="utf-8")
        memory_import.import_markdown(self.conn, str(one), vault_name="one")
        second = memory_import.import_markdown(self.conn, str(two), vault_name="two")
        self.assertEqual(second["counts"]["new"], 0)
        self.assertEqual(second["counts"]["updated"], 1)
        facts = memory.list_facts(self.conn)
        self.assertEqual(len(facts), 1)
        evidence = facts[0]["metadata"]["evidence"]
        self.assertEqual({item["vault"] for item in evidence}, {"one", "two"})

    def test_same_relative_path_in_two_vaults_keeps_separate_provenance(self):
        one = self.vault
        two = self.home / "vault-two"
        two.mkdir()
        (one / "maya.md").write_text("# Maya\n- role: founder\n", encoding="utf-8")
        (two / "maya.md").write_text("# Maya\n- role: engineer\n", encoding="utf-8")
        first = memory_import.import_markdown(self.conn, str(one), vault_name="one")
        second = memory_import.import_markdown(self.conn, str(two), vault_name="two")
        self.assertEqual(first["counts"]["new"], 1)
        self.assertEqual(second["counts"]["new"], 1)
        facts = memory.list_facts(self.conn)
        self.assertEqual(
            {(fact["metadata"].get("vault"), fact["object"]) for fact in facts},
            {("one", "founder"), ("two", "engineer")},
        )
        # Editing the second vault's line updates only that vault's fact.
        (two / "maya.md").write_text("# Maya\n- role: staff\n", encoding="utf-8")
        third = memory_import.import_markdown(self.conn, str(two), vault_name="two")
        self.assertEqual(third["counts"]["updated"], 1)
        self.assertEqual(third["counts"]["new"], 0)
        facts = memory.list_facts(self.conn)
        self.assertEqual(
            {(fact["metadata"].get("vault"), fact["object"]) for fact in facts},
            {("one", "founder"), ("two", "staff")},
        )

    def test_metadata_is_deterministic_for_the_same_note(self):
        self.write("maya.md", "# Maya\n- role: founder\n")
        first = self.import_vault()["items"][0]
        second = self.import_vault()["items"][0]
        def stable(item):
            return {
                key: value
                for key, value in item["metadata"]["evidence"][0].items()
                if key not in ("import_id", "imported_at")
            }
        self.assertEqual(stable(first), stable(second))
        self.assertEqual(first["line"], second["line"])
        self.assertEqual(first["value"], second["value"])

    def test_secret_looking_bullets_are_reported_but_never_imported(self):
        self.write(
            "alex.md",
            "\n".join(
                [
                    "# Alex",
                    "- role: founder",
                    "- password: hunter2",
                    "- password = hunter2",
                    "- api_key: sk-live-123456",
                ]
            ),
        )
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(result["counts"]["skipped"], 3)
        self.assertEqual(len(result["warnings"]), 3)
        self.assertNotIn("hunter2", repr(result))
        self.assertNotIn("sk-live-123456", repr(result))
        values = [fact["object"] for fact in memory.list_facts(self.conn)]
        self.assertEqual(values, ["founder"])

    def test_nested_secret_block_is_suppressed_without_importing_children(self):
        self.write(
            "keys.md",
            "\n".join(
                [
                    "# Keys",
                    "- password:",
                    "  - swordfish",
                    "  - another-secret",
                    "- role: founder",
                ]
            ),
        )
        result = self.import_vault()
        self.assertEqual(result["counts"]["new"], 1)
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertNotIn("swordfish", repr(result))
        self.assertEqual(
            [fact["object"] for fact in memory.list_facts(self.conn)], ["founder"]
        )

    def test_json_import_still_accepts_the_legacy_shape(self):
        count = memory.import_json(self.conn, {"facts": []})
        self.assertEqual(count, 0)
        count = memory.import_json(
            self.conn,
            {
                "facts": [
                    {
                        "subject_type": "person",
                        "subject_id": "maya",
                        "predicate": "role",
                        "object": "founder",
                    }
                ]
            },
        )
        self.assertEqual(count, 1)
        self.assertEqual(memory.list_facts(self.conn)[0]["object"], "founder")


if __name__ == "__main__":
    unittest.main()

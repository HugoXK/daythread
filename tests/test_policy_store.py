import json
import tempfile
import unittest
from pathlib import Path

from daythread import cli, policy, policy_store
from daythread.db import connect, init_db

DOC = {
    "version": 1,
    "rules": [
        {
            "id": "mail.external",
            "decision": "ask",
            "priority": 10,
            "match": {"capability": "mail.*", "recipient_domain": "!corp.example"},
            "reason": "external mail asks",
        },
        {
            "id": "webhook.write",
            "decision": "deny",
            "match": {"principal": "webhook", "risk": "write"},
            "reason": "webhook writes are denied",
        },
    ],
}

DOC_UNSORTED = {
    "version": 1,
    "rules": [
        {
            "id": "webhook.write",
            "decision": "deny",
            "match": {"principal": "webhook", "risk": "write"},
            "reason": "webhook writes are denied",
        },
        {
            "id": "mail.external",
            "decision": "ask",
            "priority": 10,
            "match": {"capability": "mail.*", "recipient_domain": "!corp.example"},
            "reason": "external mail asks",
        },
    ],
}

DOC_V2 = {
    "version": 1,
    "rules": [
        {
            "id": "webhook.write",
            "decision": "deny",
            "match": {"principal": "webhook"},
            "reason": "webhook writes are denied",
        },
    ],
}


class PolicyStoreTest(unittest.TestCase):
    def setUp(self):
        policy_store.clear_cache()
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()
        policy_store.clear_cache()

    def _events(self, kind):
        return self.conn.execute(
            "SELECT payload FROM events WHERE type = ? ORDER BY rowid", (kind,)
        ).fetchall()

    def test_migration_creates_version_tables_and_index(self):
        tables = {
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        self.assertIn("policy_versions", tables)
        self.assertIn("policy_rules", tables)
        index = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
            " AND name = 'idx_policy_rules_version'"
        ).fetchone()
        self.assertIsNotNone(index)
        columns = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(policy_rules)").fetchall()
        }
        self.assertEqual(
            columns,
            {
                "id",
                "version",
                "priority",
                "enabled",
                "match_json",
                "decision",
                "reason",
                "created_at",
                "updated_at",
            },
        )

    def test_v19_database_upgrades_to_latest_and_keeps_legacy_rows(self):
        # Alpha upgrade path, not a fresh install: a v19 database already has
        # `policy.<risk>` rows and must reach the latest version without reading
        # them differently (v20 is the policy document, v21 the audit chain).
        from daythread import migrations

        with tempfile.TemporaryDirectory() as tmp:
            conn = connect(Path(tmp) / "v19.sqlite")
            try:
                migrations.migrate(conn, target=19, snapshot=False)
                conn.execute(
                    "INSERT OR REPLACE INTO settings(key, value) VALUES('policy.external', 'deny')"
                )
                conn.commit()
                self.assertEqual(
                    migrations.migrate(conn, target=migrations.LATEST_VERSION, snapshot=False),
                    migrations.LATEST_VERSION,
                )
                self.assertEqual(migrations.current_version(conn), migrations.LATEST_VERSION)
                self.assertEqual(policy.load_policy(conn)["external"], "deny")
                tables = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                self.assertTrue({"policy_versions", "policy_rules"}.issubset(tables))
                # The legacy path still decides exactly as it did at v19.
                rules = policy.compile_legacy(policy.load_policy(conn))
                self.assertEqual(
                    policy.evaluate(rules, policy.Request(risk="external")).decision, "deny"
                )
                # Forward-only: a second run applies nothing.
                before = conn.total_changes
                migrations.migrate(conn, target=migrations.LATEST_VERSION, snapshot=False)
                self.assertEqual(conn.total_changes, before)
                self.assertEqual(
                    conn.execute("PRAGMA integrity_check").fetchone()[0], "ok"
                )
            finally:
                conn.close()

    def test_no_version_active_keeps_legacy_shape(self):
        self.assertIsNone(policy_store.active_version(self.conn))
        self.assertEqual(policy_store.load_active(self.conn), (None, ()))
        # An install that never activates a document evaluates exactly as before.
        rules = policy.compile_legacy(policy.load_policy(self.conn))
        verdict = policy.evaluate(rules, policy.Request(risk="external"))
        self.assertEqual(verdict.decision, "ask")
        self.assertEqual(verdict.rule_id, "legacy.external")

    def test_activate_stores_rules_document_and_setting(self):
        result = policy_store.activate(self.conn, DOC, created_by="test")
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["rule_count"], 2)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        rows = self.conn.execute(
            "SELECT id, version, decision FROM policy_rules ORDER BY id"
        ).fetchall()
        self.assertEqual([row["id"] for row in rows], ["mail.external", "webhook.write"])
        self.assertTrue(all(row["version"] == 1 for row in rows))
        stored = self.conn.execute(
            "SELECT document_json, digest FROM policy_versions WHERE version = 1"
        ).fetchone()
        self.assertEqual(json.loads(stored["document_json"]), DOC)
        self.assertEqual(stored["digest"], policy_store.document_digest(DOC))

    def test_activation_writes_audit_event(self):
        policy_store.activate(self.conn, DOC, created_by="test")
        events = self._events("policy.activated")
        self.assertEqual(len(events), 1)
        payload = json.loads(events[0]["payload"])
        self.assertEqual(payload["version"], 1)
        self.assertEqual(payload["rule_count"], 2)
        self.assertEqual(payload["created_by"], "test")

    def test_load_active_returns_stored_rules(self):
        policy_store.activate(self.conn, DOC)
        version, rules = policy_store.load_active(self.conn)
        self.assertEqual(version, 1)
        self.assertEqual([rule.id for rule in rules], ["mail.external", "webhook.write"])
        verdict = policy.evaluate(rules, policy.Request(principal="webhook", risk="write"))
        self.assertEqual(verdict.decision, "deny")
        self.assertEqual(verdict.rule_id, "webhook.write")

    def test_activating_new_document_switches_active_version(self):
        policy_store.activate(self.conn, DOC)
        policy_store.activate(self.conn, DOC_V2)
        version, rules = policy_store.load_active(self.conn)
        self.assertEqual(version, 2)
        self.assertEqual([rule.id for rule in rules], ["webhook.write"])
        self.assertEqual(
            [item["version"] for item in policy_store.versions(self.conn)], [1, 2]
        )

    def test_reactivating_the_same_document_reuses_its_version(self):
        policy_store.activate(self.conn, DOC)
        again = policy_store.activate(self.conn, DOC)
        self.assertEqual(again["version"], 1)
        count = self.conn.execute("SELECT COUNT(*) FROM policy_versions").fetchone()[0]
        self.assertEqual(count, 1)
        count = self.conn.execute("SELECT COUNT(*) FROM policy_rules").fetchone()[0]
        self.assertEqual(count, 2)

    def test_invalid_document_leaves_previous_version_active(self):
        policy_store.activate(self.conn, DOC)
        before = policy_store.active_version(self.conn)
        with self.assertRaises(policy.PolicyRuleError):
            policy_store.activate(
                self.conn,
                {
                    "version": 1,
                    "rules": [{"id": "x", "decision": "allow", "match": {"nope": "a"}}],
                },
            )
        self.assertEqual(policy_store.active_version(self.conn), before)
        count = self.conn.execute("SELECT COUNT(*) FROM policy_versions").fetchone()[0]
        self.assertEqual(count, 1)

    def test_rules_document_mismatch_is_refused(self):
        policy_store.activate(self.conn, DOC)
        self.conn.execute(
            "UPDATE policy_rules SET decision = 'allow' WHERE id = 'webhook.write'"
        )
        self.conn.commit()
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.load_active(self.conn)

    def test_out_of_band_document_rewrite_is_refused_by_digest(self):
        # v20 has no immutability trigger: rewrite the document and its rule rows
        # consistently, so only the stored digest can catch the change.
        policy_store.activate(self.conn, DOC)
        rewritten = json.loads(json.dumps(DOC))
        rewritten["rules"][0]["reason"] = "tampered out of band"
        self.conn.execute(
            "UPDATE policy_versions SET document_json = ? WHERE version = 1",
            (policy_store.canonical_document(rewritten),),
        )
        self.conn.execute(
            "UPDATE policy_rules SET reason = 'tampered out of band' WHERE id = 'mail.external'"
        )
        self.conn.commit()
        with self.assertRaises(policy_store.PolicyVersionError) as raised:
            policy_store.load_active(self.conn)
        self.assertIn("stored digest", str(raised.exception))

    def test_failed_activation_leaves_no_partial_rows(self):
        policy_store.activate(self.conn, DOC)
        original = policy_store.ledger.append_event

        def explode(*args, **kwargs):
            raise RuntimeError("crash before commit")

        policy_store.ledger.append_event = explode
        try:
            with self.assertRaises(RuntimeError):
                policy_store.activate(self.conn, DOC_V2)
        finally:
            policy_store.ledger.append_event = original
        self.assertEqual(policy_store.active_version(self.conn), 1)
        rows = self.conn.execute("SELECT version FROM policy_rules").fetchall()
        self.assertEqual({row["version"] for row in rows}, {1})
        count = self.conn.execute("SELECT COUNT(*) FROM policy_versions").fetchone()[0]
        self.assertEqual(count, 1)

    def test_unsorted_rule_ids_survive_activation_and_load(self):
        # The table is read ORDER BY id while a document keeps authored order; a
        # document whose ids are not ascending must still round-trip.
        policy_store.activate(self.conn, DOC_UNSORTED)
        version, rules = policy_store.load_active(self.conn)
        self.assertEqual(version, 1)
        self.assertEqual([rule.id for rule in rules], ["mail.external", "webhook.write"])
        verdict = policy.evaluate(rules, policy.Request(principal="webhook", risk="write"))
        self.assertEqual(verdict.decision, "deny")
        self.assertEqual(verdict.rule_id, "webhook.write")

    def test_per_rule_version_is_refused_rather_than_coerced(self):
        with self.assertRaises(policy.PolicyRuleError) as raised:
            policy.validate_document(
                {
                    "version": 1,
                    "rules": [
                        {
                            "id": "r",
                            "version": 2,
                            "decision": "ask",
                            "match": {"risk": "write"},
                        }
                    ],
                }
            )
        self.assertIn("per-rule version 2 is not persisted", str(raised.exception))
        with self.assertRaises(policy.PolicyRuleError):
            policy_store.activate(
                self.conn,
                {
                    "version": 1,
                    "rules": [
                        {
                            "id": "r",
                            "version": 3,
                            "decision": "ask",
                            "match": {"risk": "write"},
                        }
                    ],
                },
            )
        self.assertIsNone(policy_store.active_version(self.conn))

    def test_document_validation_rejects_empty_match_and_regex(self):
        with self.assertRaises(policy.PolicyRuleError) as empty:
            policy.validate_document(
                {"version": 1, "rules": [{"id": "all", "decision": "allow"}]}
            )
        self.assertIn("at least one dimension", str(empty.exception))
        with self.assertRaises(policy.PolicyRuleError) as regex:
            policy.validate_document(
                {
                    "version": 1,
                    "rules": [{"id": "r", "decision": "ask", "match": {"tool": "a|b"}}],
                }
            )
        self.assertIn("regex-looking", str(regex.exception))

    def test_lint_and_activation_share_one_validator(self):
        summary = cli._lint_policy_document(DOC)
        self.assertEqual(summary["rule_count"], 2)
        with self.assertRaises(policy.PolicyRuleError):
            cli._lint_policy_document(
                {"version": 1, "rules": [{"id": "all", "decision": "allow"}]}
            )

    def test_rollback_reactivates_previous_version_from_stored_bytes(self):
        policy_store.activate(self.conn, DOC)
        first_bytes = self.conn.execute(
            "SELECT document_json FROM policy_versions WHERE version = 1"
        ).fetchone()["document_json"]
        policy_store.activate(self.conn, DOC_V2)
        result = policy_store.rollback(self.conn, created_by="test")
        self.assertEqual(result["previous_version"], 2)
        self.assertEqual(result["version"], 1)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        # Byte-for-byte: rollback restores the stored document, not a new dump.
        after_bytes = self.conn.execute(
            "SELECT document_json FROM policy_versions WHERE version = 1"
        ).fetchone()["document_json"]
        self.assertEqual(after_bytes, first_bytes)
        version, rules = policy_store.load_active(self.conn)
        self.assertEqual(version, 1)
        self.assertEqual([rule.id for rule in rules], ["mail.external", "webhook.write"])

    def test_rollback_writes_audit_event_inside_the_transaction(self):
        policy_store.activate(self.conn, DOC)
        policy_store.activate(self.conn, DOC_V2)
        policy_store.rollback(self.conn, created_by="test")
        events = self._events("policy.rollback")
        self.assertEqual(len(events), 1)
        payload = json.loads(events[0]["payload"])
        self.assertEqual(payload["version"], 1)
        self.assertEqual(payload["previous_version"], 2)
        self.assertEqual(payload["digest"], policy_store.document_digest(DOC))
        self.assertEqual(payload["rule_count"], 2)
        self.assertEqual(payload["created_by"], "test")

    def test_rollback_to_an_explicit_older_version(self):
        policy_store.activate(self.conn, DOC)
        policy_store.activate(self.conn, DOC_V2)
        result = policy_store.rollback(self.conn, version=1)
        self.assertEqual(result["version"], 1)
        self.assertEqual(policy_store.active_version(self.conn), 1)

    def test_rollback_without_a_previous_version_is_refused(self):
        policy_store.activate(self.conn, DOC)
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.rollback(self.conn)
        self.assertEqual(policy_store.active_version(self.conn), 1)
        self.assertEqual(self._events("policy.rollback"), [])

    def test_rollback_to_an_already_active_version_is_refused(self):
        policy_store.activate(self.conn, DOC)
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.rollback(self.conn, version=1)

    def test_rollback_refuses_a_version_that_disagrees_with_its_document(self):
        policy_store.activate(self.conn, DOC)
        policy_store.activate(self.conn, DOC_V2)
        self.conn.execute("DELETE FROM policy_rules WHERE version = 1 AND id = 'webhook.write'")
        self.conn.commit()
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.rollback(self.conn)
        self.assertEqual(policy_store.active_version(self.conn), 2)
        self.assertEqual(self._events("policy.rollback"), [])

    def test_failed_rollback_leaves_the_current_version_active(self):
        policy_store.activate(self.conn, DOC)
        policy_store.activate(self.conn, DOC_V2)
        original = policy_store.ledger.append_event

        def explode(*args, **kwargs):
            raise RuntimeError("crash before commit")

        policy_store.ledger.append_event = explode
        try:
            with self.assertRaises(RuntimeError):
                policy_store.rollback(self.conn)
        finally:
            policy_store.ledger.append_event = original
        self.assertEqual(policy_store.active_version(self.conn), 2)
        self.assertEqual(
            [rule.id for rule in policy_store.load_active(self.conn)[1]], ["webhook.write"]
        )

    def test_cache_never_serves_a_different_active_version(self):
        policy_store.activate(self.conn, DOC)
        self.assertEqual(policy_store.load_active(self.conn)[0], 1)  # populate the cache
        policy_store.activate(self.conn, DOC_V2)
        # Switch behind the API's back, as another process would: the cache entry for
        # version 1 must not be served for the now-current version 2.
        self.conn.execute(
            "UPDATE settings SET value = '1' WHERE key = ?", (policy_store.ACTIVE_VERSION_KEY,)
        )
        self.conn.commit()
        version, rules = policy_store.load_active(self.conn)
        self.assertEqual(version, 1)
        self.assertEqual([rule.id for rule in rules], ["mail.external", "webhook.write"])
        self.conn.execute(
            "UPDATE settings SET value = '2' WHERE key = ?", (policy_store.ACTIVE_VERSION_KEY,)
        )
        self.conn.commit()
        version, rules = policy_store.load_active(self.conn)
        self.assertEqual(version, 2)
        self.assertEqual([rule.id for rule in rules], ["webhook.write"])

    def test_rollback_invalidates_the_cache(self):
        policy_store.activate(self.conn, DOC)
        policy_store.activate(self.conn, DOC_V2)
        self.assertEqual(policy_store.load_active(self.conn)[0], 2)
        policy_store.rollback(self.conn)
        self.assertEqual(policy_store.load_active(self.conn)[0], 1)

    def test_cache_is_scoped_to_one_database(self):
        policy_store.activate(self.conn, DOC)
        self.assertEqual(policy_store.load_active(self.conn)[0], 1)
        with tempfile.TemporaryDirectory() as tmp:
            other = connect(Path(tmp) / "other.sqlite")
            try:
                init_db(other)
                policy_store.activate(other, DOC_V2)
                version, rules = policy_store.load_active(other)
                self.assertEqual(version, 1)
                self.assertEqual([rule.id for rule in rules], ["webhook.write"])
            finally:
                other.close()
        version, rules = policy_store.load_active(self.conn)
        self.assertEqual(version, 1)
        self.assertEqual([rule.id for rule in rules], ["mail.external", "webhook.write"])

    def test_load_document_returns_the_stored_bytes_and_version(self):
        policy_store.activate(self.conn, DOC)
        record = policy_store.load_document(self.conn)
        self.assertEqual(record["version"], 1)
        self.assertEqual(record["digest"], policy_store.document_digest(DOC))
        self.assertEqual(record["document"], DOC)

    def test_load_document_refuses_bytes_that_do_not_match_the_digest(self):
        policy_store.activate(self.conn, DOC)
        self.conn.execute("UPDATE policy_versions SET document_json = ? WHERE version = 1",
                          (json.dumps({"version": 1, "rules": []}),))
        self.conn.commit()
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.load_document(self.conn)

    def test_load_document_with_no_active_version_raises(self):
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.load_document(self.conn)

    def test_unreadable_active_version_raises_instead_of_falling_back(self):
        self.conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
            (policy_store.ACTIVE_VERSION_KEY, "not-a-number"),
        )
        self.conn.commit()
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.load_active(self.conn)

    def test_active_version_pointing_at_a_missing_version_raises(self):
        self.conn.execute(
            "INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)",
            (policy_store.ACTIVE_VERSION_KEY, "99"),
        )
        self.conn.commit()
        with self.assertRaises(policy_store.PolicyVersionError):
            policy_store.load_active(self.conn)


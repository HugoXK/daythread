import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import memory, obs, privacy
from daythread.db import connect, init_db


class MemoryConflictTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _pair(self, *values, **kwargs):
        predicate = kwargs.pop("predicate", "timezone")
        subject = kwargs.pop("subject", "maya")
        facts = [
            memory.add_fact(
                self.conn, "person", subject, predicate, value, **kwargs
            )
            for value in values
        ]
        clusters = memory.list_conflict_clusters(self.conn)
        self.assertEqual(len(clusters), 1)
        return facts, clusters[0]

    def _event_count(self):
        return self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def test_clusters_group_by_subject_and_predicate(self):
        memory.add_fact(self.conn, "person", "maya", "timezone", "Asia/Shanghai")
        memory.add_fact(self.conn, "person", "maya", "timezone", "Europe/Berlin")
        memory.add_fact(self.conn, "person", "maya", "role", "co-founder")
        memory.add_fact(self.conn, "person", "sam", "timezone", "UTC")
        clusters = memory.list_conflict_clusters(self.conn)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["subject_id"], "maya")
        self.assertEqual(clusters[0]["predicate"], "timezone")
        self.assertEqual(len(clusters[0]["variants"]), 2)
        self.assertEqual(clusters[0]["status"], "open")
        self.assertTrue(clusters[0]["diff"])

    def test_identical_values_are_not_a_conflict(self):
        memory.add_fact(self.conn, "person", "maya", "timezone", "UTC")
        memory.add_fact(self.conn, "person", "maya", "timezone", "UTC")
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])

    def test_non_overlapping_validity_ranges_are_not_a_conflict(self):
        first = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        second = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        self.conn.execute(
            "UPDATE facts SET valid_to = ? WHERE id = ?",
            ("2026-02-01T00:00:00+00:00", first["id"]),
        )
        self.conn.commit()
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])
        self.assertEqual(second["object"], "Europe/Berlin")

    def test_adjacent_ranges_do_not_overlap(self):
        first = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        self.conn.execute(
            "UPDATE facts SET valid_to = ? WHERE id = ?",
            ("2026-02-01T00:00:00+00:00", first["id"]),
        )
        self.conn.commit()
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])

    def test_suggestions_are_advisory_and_cover_three_modes(self):
        memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        cluster = memory.list_conflict_clusters(self.conn)[0]
        modes = {item["mode"] for item in cluster["suggestions"]}
        self.assertEqual(modes, {"keep", "merge", "time_range"})
        for suggestion in cluster["suggestions"]:
            self.assertTrue(suggestion["advisory"])
            self.assertTrue(suggestion["requires_confirmation"])

    def test_keep_supersedes_losers_and_records_everything(self):
        facts, cluster = self._pair(
            "Asia/Shanghai", "Europe/Berlin", confidence=0.9
        )
        winner = max(facts, key=lambda fact: fact["confidence"])
        resolved = memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=winner["id"], reason="verified"
        )
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["resolution"]["fact_id"], winner["id"])
        self.assertEqual(
            set(resolved["resolution"]["superseded_ids"]),
            {fact["id"] for fact in facts if fact["id"] != winner["id"]},
        )
        for fact in facts:
            if fact["id"] != winner["id"]:
                loser = memory.get_fact(self.conn, fact["id"])
                self.assertEqual(loser["superseded_by"], winner["id"])
                self.assertIsNotNone(loser["valid_to"])
                actions = [
                    entry["action"] for entry in memory.history(self.conn, fact["id"])
                ]
                self.assertEqual(actions, ["add", "resolve"])
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])
        durable = memory.get_conflict_cluster(self.conn, cluster["id"])
        self.assertEqual(durable["status"], "resolved")
        self.assertNotIn("redacted", durable["resolution"])
        self.assertEqual(durable["resolution"]["fact_id"], winner["id"])
        audits = [row["action"] for row in obs.audit_history(self.conn, limit=20)]
        self.assertIn("conflict.resolved", audits)
        self.assertEqual(obs.snapshot(self.conn)["memory.conflicts_resolved"], 1.0)

    def test_keep_requires_a_live_member_id(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        with self.assertRaises(ValueError):
            memory.resolve_conflict(self.conn, cluster["id"], "keep")
        with self.assertRaises(ValueError):
            memory.resolve_conflict(self.conn, cluster["id"], "keep", fact_id="nope")
        self.assertEqual(len(facts), 2)

    def test_unknown_mode_and_empty_merge_are_rejected(self):
        _, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        with self.assertRaises(ValueError):
            memory.resolve_conflict(self.conn, cluster["id"], "overwrite")
        with self.assertRaises(ValueError):
            memory.resolve_conflict(self.conn, cluster["id"], "merge", value="")
        with self.assertRaises(ValueError):
            memory.resolve_conflict(self.conn, cluster["id"], "merge", value="   ")
        self.assertEqual(len(memory.list_conflict_clusters(self.conn)), 1)

    def test_merge_creates_one_fact_and_supersedes_all_members(self):
        facts, cluster = self._pair(
            "Asia/Shanghai",
            "Europe/Berlin",
            tags=["timezone"],
            metadata={"taint": "untrusted"},
        )
        merged = memory.resolve_conflict(
            self.conn,
            cluster["id"],
            "merge",
            value="Asia/Shanghai (travel: Europe/Berlin)",
            reason="both true",
        )
        chosen = memory.get_fact(self.conn, merged["resolution"]["fact_id"])
        self.assertEqual(chosen["object"], "Asia/Shanghai (travel: Europe/Berlin)")
        self.assertEqual(
            chosen["metadata"]["merged_from"], sorted(fact["id"] for fact in facts)
        )
        self.assertEqual(chosen["metadata"]["taint"], "untrusted")
        event = self.conn.execute(
            "SELECT taint FROM events WHERE id = ?",
            (merged["resolution"]["event_id"],),
        ).fetchone()
        self.assertEqual(event["taint"], "untrusted")
        for fact in facts:
            self.assertEqual(memory.get_fact(self.conn, fact["id"])["superseded_by"], chosen["id"])
        self.assertEqual(
            [fact["id"] for fact in memory.list_facts(self.conn)], [chosen["id"]]
        )
        self.assertEqual(merged["status"], "resolved")
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])

    def test_time_range_assigns_boundaries_in_order(self):
        first = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        second = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        cluster = memory.list_conflict_clusters(self.conn)[0]
        resolved = memory.resolve_conflict(
            self.conn, cluster["id"], "time_range", reason="moved"
        )
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(
            resolved["resolution"]["valid_to"],
            {
                first["id"]: second["valid_from"],
                second["id"]: None,
            },
        )
        self.assertEqual(
            memory.get_fact(self.conn, first["id"])["valid_to"], second["valid_from"]
        )
        self.assertIsNone(memory.get_fact(self.conn, second["id"])["valid_to"])
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])

    def test_time_range_reports_the_boundaries_it_used(self):
        # The contract is "implicit boundaries are the stored valid_from order",
        # so the answer has to say which boundaries it applied; a caller cannot
        # otherwise tell a split from a coincidence of write order.
        first = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        second = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        cluster = memory.list_conflict_clusters(self.conn)[0]
        resolved = memory.resolve_conflict(self.conn, cluster["id"], "time_range")
        resolution = resolved["resolution"]
        self.assertEqual(resolution["order"], [first["id"], second["id"]])
        self.assertEqual(
            resolution["boundaries"],
            {
                first["id"]: {
                    "from": "2026-01-01T00:00:00+00:00",
                    "to": "2026-02-01T00:00:00+00:00",
                },
                second["id"]: {
                    "from": "2026-02-01T00:00:00+00:00",
                    "to": None,
                },
            },
        )

    def test_time_range_refuses_a_tie_and_leaves_the_cluster_open(self):
        # Two variants that start at the same instant cannot be split; the
        # refusal must not half-apply (no valid_to, cluster still open), and the
        # caller must be able to predict it from the stored rows alone.
        common = "2026-01-01T00:00:00+00:00"
        memory.add_fact(
            self.conn, "person", "maya", "timezone", "Asia/Shanghai", valid_from=common
        )
        memory.add_fact(
            self.conn, "person", "maya", "timezone", "Europe/Berlin", valid_from=common
        )
        cluster = memory.list_conflict_clusters(self.conn)[0]
        with self.assertRaises(ValueError) as caught:
            memory.resolve_conflict(self.conn, cluster["id"], "time_range")
        self.assertIn("distinct valid_from", str(caught.exception))
        self.assertEqual(
            [item["id"] for item in memory.list_conflict_clusters(self.conn)],
            [cluster["id"]],
        )
        self.assertEqual(
            [
                fact["valid_to"]
                for fact in memory.list_facts(self.conn)
            ],
            [None, None],
        )

    def test_time_range_preserves_existing_ends_and_the_last_open_end(self):
        first = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        second = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        self.conn.execute(
            "UPDATE facts SET valid_to = ? WHERE id = ?",
            ("2026-06-01T00:00:00+00:00", first["id"]),
        )
        self.conn.commit()
        cluster = memory.list_conflict_clusters(self.conn)[0]
        resolved = memory.resolve_conflict(
            self.conn, cluster["id"], "time_range"
        )
        self.assertEqual(
            resolved["resolution"]["valid_to"][first["id"]],
            "2026-06-01T00:00:00+00:00",
        )
        self.assertEqual(
            memory.get_fact(self.conn, first["id"])["valid_to"],
            "2026-06-01T00:00:00+00:00",
        )
        self.assertIsNone(memory.get_fact(self.conn, second["id"])["valid_to"])

    def test_time_range_never_nulls_a_non_empty_end_on_the_last_member(self):
        first = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Asia/Shanghai",
            valid_from="2026-01-01T00:00:00+00:00",
        )
        second = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "timezone",
            "Europe/Berlin",
            valid_from="2026-02-01T00:00:00+00:00",
        )
        self.conn.execute(
            "UPDATE facts SET valid_to = ? WHERE id = ?",
            ("2026-12-01T00:00:00+00:00", second["id"]),
        )
        self.conn.commit()
        cluster = memory.list_conflict_clusters(self.conn)[0]
        resolved = memory.resolve_conflict(
            self.conn, cluster["id"], "time_range"
        )
        self.assertEqual(
            memory.get_fact(self.conn, second["id"])["valid_to"],
            "2026-12-01T00:00:00+00:00",
        )
        self.assertEqual(
            resolved["resolution"]["valid_to"][second["id"]],
            "2026-12-01T00:00:00+00:00",
        )
        self.assertEqual(
            memory.get_fact(self.conn, first["id"])["valid_to"],
            second["valid_from"],
        )

    def test_a_second_resolution_keeps_the_first_in_history(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        memory.resolve_conflict(
            self.conn,
            cluster["id"],
            "keep",
            fact_id=facts[0]["id"],
            reason="first call",
        )
        third = memory.add_fact(self.conn, "person", "maya", "timezone", "UTC")
        reopened = memory.list_conflict_clusters(self.conn)
        self.assertEqual(len(reopened), 1)
        second = memory.resolve_conflict(
            self.conn,
            cluster["id"],
            "keep",
            fact_id=third["id"],
            reason="second call",
        )
        history = second["resolution"]["history"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["reason"], "first call")
        self.assertEqual(history[0]["fact_id"], facts[0]["id"])
        self.assertEqual(second["resolution"]["reason"], "second call")
        durable = memory.get_conflict_cluster(self.conn, cluster["id"])
        self.assertEqual(durable["resolution"]["history"][0]["reason"], "first call")

    def test_archive_stale_leaves_an_open_conflict_reviewable(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        stamp = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
        for fact in facts:
            self.conn.execute(
                "UPDATE facts SET updated_at = ?, score = ? WHERE id = ?",
                (stamp, 0.01, fact["id"]),
            )
        self.conn.commit()

        self.assertEqual(
            memory.archive_stale(self.conn, score_threshold=0.2, min_age_days=90), 0
        )
        for fact in facts:
            self.assertIsNone(memory.get_fact(self.conn, fact["id"])["archived_at"])
        self.assertEqual(len(memory.list_conflict_clusters(self.conn)), 1)

        # After the decision the loser is superseded and the winner ages out.
        memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=facts[0]["id"]
        )
        self.assertEqual(
            memory.archive_stale(self.conn, score_threshold=0.2, min_age_days=90), 1
        )
        self.assertIsNotNone(memory.get_fact(self.conn, facts[0]["id"])["archived_at"])

    def test_time_range_rejects_missing_or_duplicate_starts(self):
        memory.add_fact(self.conn, "person", "maya", "timezone", "A")
        memory.add_fact(self.conn, "person", "maya", "timezone", "B")
        cluster = memory.list_conflict_clusters(self.conn)[0]
        missing = cluster["member_ids"][0]
        self.conn.execute(
            "UPDATE facts SET valid_from = NULL WHERE id = ?", (missing,)
        )
        self.conn.commit()
        with self.assertRaises(ValueError):
            memory.resolve_conflict(self.conn, cluster["id"], "time_range")
        self.conn.execute(
            "UPDATE facts SET valid_from = '2026-01-01T00:00:00+00:00'"
        )
        self.conn.commit()
        with self.assertRaises(ValueError):
            memory.resolve_conflict(self.conn, cluster["id"], "time_range")

    def test_sensitive_variants_are_redacted_until_explicitly_included(self):
        memory.add_fact(
            self.conn, "person", "maya", "token", "normal-value"
        )
        secret = memory.add_fact(
            self.conn,
            "person",
            "maya",
            "token",
            "super-secret-value",
            sensitivity="secret",
        )
        cluster = memory.list_conflict_clusters(self.conn)[0]
        self.assertTrue(cluster["restricted"])
        rendered = repr(cluster)
        self.assertNotIn("super-secret-value", rendered)
        self.assertIn("normal-value", rendered)
        self.assertEqual(len(cluster["variants"]), 1)
        self.assertNotIn(secret["id"], [variant["fact_id"] for variant in cluster["variants"]])
        self.assertIn(secret["id"], cluster["member_ids"])
        with self.assertRaises(ValueError):
            memory.resolve_conflict(
                self.conn, cluster["id"], "keep", fact_id=secret["id"]
            )
        full = memory.get_conflict_cluster(
            self.conn, cluster["id"], include_sensitive=True
        )
        self.assertIn("super-secret-value", repr(full))
        resolved = memory.resolve_conflict(
            self.conn,
            cluster["id"],
            "keep",
            fact_id=secret["id"],
            include_sensitive=True,
        )
        self.assertEqual(resolved["resolution"]["fact_id"], secret["id"])
        redacted = memory.get_conflict_cluster(self.conn, cluster["id"])
        self.assertTrue(redacted["resolution"]["redacted"])
        self.assertNotIn("super-secret-value", repr(redacted))

    def test_secret_only_clusters_are_hidden_from_default_listing(self):
        memory.add_fact(
            self.conn, "person", "maya", "token", "one", sensitivity="secret"
        )
        memory.add_fact(
            self.conn, "person", "maya", "token", "two", sensitivity="health"
        )
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])
        full = memory.list_conflict_clusters(self.conn, include_sensitive=True)
        self.assertEqual(len(full), 1)
        self.assertFalse(full[0]["restricted"])
        self.assertEqual(len(full[0]["variants"]), 2)

    def test_resolution_is_stale_after_a_member_is_deleted(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=facts[0]["id"]
        )
        memory.delete_fact(self.conn, facts[0]["id"])
        refreshed = memory.get_conflict_cluster(self.conn, cluster["id"])
        self.assertEqual(refreshed["status"], "stale")
        listed = memory.list_conflict_clusters(self.conn)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["status"], "stale")
        with self.assertRaises(ValueError):
            memory.resolve_conflict(
                self.conn, cluster["id"], "keep", fact_id=facts[0]["id"]
            )

    def test_editing_a_member_after_resolution_marks_it_stale(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=facts[0]["id"]
        )
        memory.edit_fact(self.conn, facts[0]["id"], value="Asia/Tokyo")
        refreshed = memory.get_conflict_cluster(self.conn, cluster["id"])
        self.assertEqual(refreshed["status"], "stale")
        with self.assertRaises(ValueError):
            memory.resolve_conflict(
                self.conn, cluster["id"], "keep", fact_id=facts[0]["id"]
            )

    def test_new_variant_reopens_a_resolved_key(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=facts[0]["id"], reason="known"
        )
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])
        third = memory.add_fact(self.conn, "person", "maya", "timezone", "UTC")
        reopened = memory.list_conflict_clusters(self.conn)
        self.assertEqual(len(reopened), 1)
        self.assertEqual(reopened[0]["status"], "open")
        self.assertIn(third["id"], reopened[0]["member_ids"])
        self.assertIsNotNone(reopened[0]["resolution"])
        by_id = memory.get_conflict_cluster(self.conn, reopened[0]["id"])
        self.assertEqual(by_id["status"], "open")
        self.assertIn(third["id"], by_id["member_ids"])

    def test_disjoint_time_ranges_are_separate_clusters(self):
        def add(value, start, end):
            fact = memory.add_fact(
                self.conn,
                "person",
                "maya",
                "timezone",
                "{} {}".format(value, start),
                valid_from=start,
            )
            self.conn.execute(
                "UPDATE facts SET valid_to = ? WHERE id = ?", (end, fact["id"])
            )
            self.conn.commit()
            return memory.get_fact(self.conn, fact["id"])

        first = add("A", "2026-01-01T00:00:00+00:00", "2026-02-01T00:00:00+00:00")
        second = add("B", "2026-01-15T00:00:00+00:00", "2026-02-15T00:00:00+00:00")
        third = add("A", "2026-03-01T00:00:00+00:00", "2026-04-01T00:00:00+00:00")
        fourth = add("B", "2026-03-15T00:00:00+00:00", "2026-04-15T00:00:00+00:00")
        clusters = memory.list_conflict_clusters(self.conn)
        self.assertEqual(len(clusters), 2)
        self.assertEqual(len({cluster["id"] for cluster in clusters}), 2)
        members = [set(cluster["member_ids"]) for cluster in clusters]
        self.assertIn({first["id"], second["id"]}, members)
        self.assertIn({third["id"], fourth["id"]}, members)
        memory.resolve_conflict(self.conn, clusters[0]["id"], "keep", fact_id=first["id"])
        remaining = memory.list_conflict_clusters(self.conn)
        self.assertEqual(len(remaining), 1)
        self.assertEqual(set(remaining[0]["member_ids"]), {third["id"], fourth["id"]})
        memory.resolve_conflict(
            self.conn, remaining[0]["id"], "keep", fact_id=third["id"]
        )
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])
        durable = memory.list_conflict_clusters(
            self.conn, include_resolved=True
        )
        self.assertEqual(len(durable), 2)
        self.assertEqual({item["status"] for item in durable}, {"resolved"})
        self.assertEqual(
            {item["resolution"]["fact_id"] for item in durable},
            {first["id"], third["id"]},
        )

    def test_resolved_clusters_remain_queryable(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=facts[0]["id"]
        )
        self.assertEqual(memory.list_conflict_clusters(self.conn), [])
        durable = memory.list_conflict_clusters(self.conn, include_resolved=True)
        self.assertEqual(len(durable), 1)
        self.assertEqual(durable[0]["status"], "resolved")
        self.assertEqual(durable[0]["resolution"]["fact_id"], facts[0]["id"])

    def test_hard_dsar_forget_removes_conflict_resolution_evidence(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        memory.resolve_conflict(
            self.conn, cluster["id"], "keep", fact_id=facts[0]["id"]
        )
        counts = privacy.forget_subject(self.conn, "maya", hard=True)
        self.assertEqual(counts["facts"], 2)
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM conflict_clusters").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.conn.execute("SELECT COUNT(*) FROM conflict_members").fetchone()[0],
            0,
        )
        payloads = [
            row["payload"] for row in self.conn.execute("SELECT payload FROM events")
        ]
        self.assertFalse(any(facts[0]["id"] in payload for payload in payloads))

    def test_unknown_cluster_is_not_found(self):
        with self.assertRaises(KeyError):
            memory.get_conflict_cluster(self.conn, "0" * 32)
        with self.assertRaises(KeyError):
            memory.resolve_conflict(self.conn, "0" * 32, "keep", fact_id="x")

    def test_failed_resolution_rolls_back_the_ledger_and_facts(self):
        facts, cluster = self._pair("Asia/Shanghai", "Europe/Berlin")
        before = self._event_count()
        with mock.patch.object(memory, "add_fact", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                memory.resolve_conflict(
                    self.conn, cluster["id"], "merge", value="Asia/Shanghai"
                )
        self.assertEqual(self._event_count(), before)
        self.assertEqual(
            len(memory.list_facts(self.conn)),
            len(facts),
        )
        self.assertEqual(memory.list_conflict_clusters(self.conn)[0]["status"], "open")


if __name__ == "__main__":
    unittest.main()

"""Taint evidence recorded by the connector sync path (#697, 53-S6).

A freshly synced ``connector_item`` or ``message`` must join as an untrusted
entity with its provider ``external_id`` as the source event, in the same
transaction as the rows it describes.
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import connectors, taint
from daythread.db import connect, init_db, set_setting


class TaintIngestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _connector_items(self, connector_id):
        return self.conn.execute(
            "SELECT id, kind, external_id FROM connector_items "
            "WHERE connector = ? ORDER BY external_id",
            (connector_id,),
        ).fetchall()

    def _messages(self):
        return self.conn.execute(
            "SELECT id, external_id FROM messages ORDER BY external_id"
        ).fetchall()

    def _taint_rows(self, entity_type=None):
        if entity_type is None:
            return self.conn.execute(
                "SELECT entity_type, entity_id, source_event_id, taint "
                "FROM taint_sources ORDER BY entity_type, entity_id"
            ).fetchall()
        return self.conn.execute(
            "SELECT entity_type, entity_id, source_event_id, taint "
            "FROM taint_sources WHERE entity_type = ? ORDER BY entity_id",
            (entity_type,),
        ).fetchall()

    def _write_forecast(self, days):
        path = self.home / "forecast.json"
        path.write_text(
            json.dumps(
                {
                    "location": "Hangzhou",
                    "forecast": [
                        {"date": day, "high_c": 12, "low_c": 4} for day in days
                    ],
                }
            ),
            encoding="utf-8",
        )
        set_setting(self.conn, "connector.local.weather.path", str(path))
        return path

    def test_sync_records_untrusted_connector_item_with_source_event(self):
        connectors.connect(self.conn, "mock.gmail")
        connectors.sync(self.conn, "mock.gmail")

        rows = self._connector_items("mock.gmail")
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            {row["external_id"] for row in rows},
            {"mock-gmail-deck-feedback", "mock-gmail-investor"},
        )
        for row in rows:
            stored = taint.lookup(self.conn, "connector_item", row["id"])
            self.assertIsNotNone(stored, row["id"])
            self.assertEqual(stored["taint"], "untrusted")
            self.assertEqual(stored["source_event_id"], row["external_id"])

    def test_sync_records_untrusted_message_with_source_event(self):
        connectors.connect(self.conn, "mock.gmail")
        connectors.sync(self.conn, "mock.gmail")

        messages = self._messages()
        self.assertEqual(len(messages), 2)
        self.assertEqual(
            {row["external_id"] for row in messages},
            {"mock-gmail-deck-feedback", "mock-gmail-investor"},
        )
        for row in messages:
            stored = taint.lookup(self.conn, "message", row["id"])
            self.assertIsNotNone(stored, row["id"])
            self.assertEqual(stored["taint"], "untrusted")
            self.assertEqual(stored["source_event_id"], row["external_id"])

    def test_synced_item_join_reports_untrusted_not_missing(self):
        connectors.connect(self.conn, "mock.gmail")
        connectors.sync(self.conn, "mock.gmail")

        item = self._connector_items("mock.gmail")[0]
        message = self._messages()[0]
        for entity_type, row in (("connector_item", item), ("message", message)):
            level, sources, missing = taint.effective(
                self.conn, "trusted", [(entity_type, row["id"])]
            )
            self.assertEqual(level, "untrusted")
            self.assertEqual(missing, [])
            self.assertEqual(len(sources), 1)
            self.assertEqual(sources[0]["source_event_id"], row["external_id"])
        refs = taint.references(
            {
                "args": {
                    "connector_item_id": item["id"],
                    "message_id": message["id"],
                }
            }
        )
        self.assertEqual(
            set(refs), {("connector_item", item["id"]), ("message", message["id"])}
        )
        level, sources, missing = taint.effective(self.conn, "trusted", refs)
        self.assertEqual(level, "untrusted")
        self.assertEqual(missing, [])
        self.assertEqual(len(sources), 2)

    def test_non_message_sync_records_only_connector_item(self):
        self._write_forecast(["2099-12-08"])
        connectors.connect(self.conn, "local.weather")
        connectors.sync(self.conn, "local.weather")

        rows = self._connector_items("local.weather")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "weather")
        stored = taint.lookup(self.conn, "connector_item", rows[0]["id"])
        self.assertIsNotNone(stored)
        self.assertEqual(stored["taint"], "untrusted")
        self.assertEqual(stored["source_event_id"], "forecast:Hangzhou:2099-12-08")
        self.assertEqual(self._messages(), [])
        self.assertEqual(
            self._taint_rows("message"),
            [],
        )
        self.assertEqual(len(self._taint_rows("connector_item")), 1)

    def test_second_sync_does_not_duplicate_or_downgrade(self):
        connectors.connect(self.conn, "mock.gmail")
        self.assertEqual(connectors.sync(self.conn, "mock.gmail")["inserted"], 2)
        before_items = self._connector_items("mock.gmail")
        before_messages = self._messages()
        before_taint = self._taint_rows()
        self.assertEqual(len(before_taint), 4)

        second = connectors.sync(self.conn, "mock.gmail")
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(self._connector_items("mock.gmail"), before_items)
        self.assertEqual(self._messages(), before_messages)
        self.assertEqual(self._taint_rows(), before_taint)
        self.assertTrue(all(row["taint"] == "untrusted" for row in before_taint))

    def test_reconcile_resync_fills_source_event_and_stays_untrusted(self):
        connectors.connect(self.conn, "mock.gmail")
        connectors.sync(self.conn, "mock.gmail")
        items = self._connector_items("mock.gmail")
        messages = self._messages()
        # Simulate a migrated/backfilled row that never recorded its source.
        self.conn.execute(
            "UPDATE taint_sources SET source_event_id = NULL, taint = 'trusted'"
        )
        self.conn.commit()

        with mock.patch.object(connectors.REGISTRY["mock.gmail"], "reconcile", True):
            second = connectors.sync(self.conn, "mock.gmail")
        self.assertEqual(second["updated"], 2)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(self._connector_items("mock.gmail"), items)
        self.assertEqual(self._messages(), messages)
        expected = {row["id"]: row["external_id"] for row in items}
        expected.update({row["id"]: row["external_id"] for row in messages})
        rows = self._taint_rows()
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertEqual(row["taint"], "untrusted")
            self.assertEqual(row["source_event_id"], expected[row["entity_id"]])

    def test_reconcile_removal_keeps_taint_evidence(self):
        self._write_forecast(["2099-12-08", "2099-12-09"])
        connectors.connect(self.conn, "local.weather")
        connectors.sync(self.conn, "local.weather")
        rows = self._connector_items("local.weather")
        self.assertEqual(len(rows), 2)
        by_external = {row["external_id"]: row["id"] for row in rows}
        removed_id = by_external["forecast:Hangzhou:2099-12-09"]

        self._write_forecast(["2099-12-08"])
        second = connectors.sync(self.conn, "local.weather")
        self.assertEqual(second["removed"], 1)
        remaining = self._connector_items("local.weather")
        self.assertEqual(
            [row["external_id"] for row in remaining],
            ["forecast:Hangzhou:2099-12-08"],
        )
        kept = taint.lookup(self.conn, "connector_item", removed_id)
        self.assertIsNotNone(kept)
        self.assertEqual(kept["taint"], "untrusted")
        self.assertEqual(kept["source_event_id"], "forecast:Hangzhou:2099-12-09")
        self.assertEqual(len(self._taint_rows("connector_item")), 2)

    def test_taint_record_failure_aborts_uncommitted_sync(self):
        connectors.connect(self.conn, "mock.gmail")
        before_last_sync = self.conn.execute(
            "SELECT last_sync FROM connectors WHERE id = 'mock.gmail'"
        ).fetchone()["last_sync"]
        before_state = connectors.get_state(self.conn, "mock.gmail")

        with mock.patch(
            "daythread.taint.record",
            side_effect=sqlite3.OperationalError("taint write failed"),
        ):
            with self.assertRaises(sqlite3.OperationalError) as caught:
                connectors.sync(self.conn, "mock.gmail")
        self.assertIn("taint write failed", str(caught.exception))
        self.conn.rollback()

        self.assertEqual(self._connector_items("mock.gmail"), [])
        self.assertEqual(self._messages(), [])
        self.assertEqual(self._taint_rows(), [])
        self.assertEqual(
            self.conn.execute(
                "SELECT last_sync FROM connectors WHERE id = 'mock.gmail'"
            ).fetchone()["last_sync"],
            before_last_sync,
        )
        self.assertEqual(connectors.get_state(self.conn, "mock.gmail"), before_state)

"""Host cap reporting for a bound an adapter declares (#83, slice D).

``connectors.sync`` promoted a listing's declared cap to ``cap_hit`` only for the
feishu task drain or for a reconciling spec, so a page cap or a detail budget an
adapter declared on a non-reconciling connector was dropped on the floor and the
pass read as complete. The cases here are synthetic: a stub adapter on the
protocol declares the bound, so the host rules are pinned without a provider -
the two bounds that must be reported, the two cases that must stay uncapped, the
notice wording for a page cap and for a message budget, and the flash cookie that
carries the reason. The provider-specific host dispatch cases live with their
adapters.
"""

import sqlite3
import unittest
from datetime import datetime, timezone
from unittest import mock

from daythread import connector_adapter, connectors, server
from daythread.db import init_db, set_setting

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
#: A non-reconciling connector that already dispatches through the protocol, so
#: the stub only has to declare the bound the host must report.
CONNECTOR_ID = "mock.gmail"


def _message(index):
    return {
        "kind": "message",
        "external_id": "msg-{}".format(index),
        "payload": {
            "sender": "sender-{}@example.com".format(index),
            "subject": "Subject {}".format(index),
            "snippet": "Snippet {}".format(index),
            "body": "Snippet {}".format(index),
            "ts": NOW.isoformat(),
        },
    }


class _StubAdapter(connector_adapter.ConnectorAdapter):
    """An adapter whose pass is the fixed listing the test declares."""

    connector_id = CONNECTOR_ID

    def __init__(self, listing):
        self.listing = listing
        self.calls = 0

    def manifest(self):
        return connectors.manifest(CONNECTOR_ID)

    def action_names(self):
        return []

    def sync(self, ctx, cursor):
        self.calls += 1
        return self.listing


class HostCapReportingTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        init_db(self.conn)
        self.addCleanup(self.conn.close)
        connectors.connect(self.conn, CONNECTOR_ID)

    def _host_sync(self, listing):
        adapter = _StubAdapter(listing)
        with mock.patch.dict(connector_adapter._ADAPTERS, {CONNECTOR_ID: adapter}):
            result = connectors.sync(self.conn, CONNECTOR_ID, now=NOW)
        self.assertEqual(adapter.calls, 1)
        return result

    def test_a_declared_page_cap_is_reported_for_a_non_reconciling_connector(self):
        # The adapter declares the bound; the host dispatch has to carry it into
        # the result the tool summary, `dt connector sync` and the UI render.
        result = self._host_sync(
            connector_adapter.SyncResult(
                [_message(index) for index in range(5)],
                complete=True,
                capped=True,
                cap_reason="pages",
                cap_limit=5,
                cursor={},
            )
        )
        self.assertEqual(result["items"], 5)
        self.assertEqual(result["inserted"], 5)
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "pages")
        self.assertEqual(result["cap_limit"], 5)
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("5-page cap", notice)
        self.assertNotIn("GITHUB_MAX_PAGES", notice)
        self.assertIn("raising connector.max_items cannot reach", notice)

    def test_a_declared_detail_budget_is_reported_for_a_non_reconciling_connector(self):
        # A detail budget spends one metadata read per message, so the ids past
        # it stay unindexed and the next pass starts at the newest unread one.
        result = self._host_sync(
            connector_adapter.SyncResult(
                [_message(index) for index in range(10)],
                complete=True,
                capped=True,
                cap_reason="messages",
                cap_limit=10,
                cursor={},
            )
        )
        self.assertEqual(result["items"], 10)
        self.assertEqual(result["inserted"], 10)
        self.assertTrue(result["cap_hit"])
        self.assertEqual(result["cap_reason"], "messages")
        self.assertEqual(result["cap_limit"], 10)
        self.assertFalse(result["cap_resumes"])
        notice = connectors.cap_notice(result)
        self.assertIn("10-message detail budget", notice)
        self.assertIn("raising connector.max_items cannot reach", notice)
        self.assertNotIn("the pass was capped", notice)

    def test_a_window_slice_alone_is_not_a_cap_for_a_non_reconciling_connector(self):
        # The engine window slices every listing; only a reconciling connector
        # turns that into a cap, because only its deletions depend on the slice.
        set_setting(self.conn, "connector.max_items", "2")
        result = self._host_sync(
            connector_adapter.SyncResult(
                [_message(index) for index in range(3)], complete=True, cursor={}
            )
        )
        self.assertEqual(result["items"], 2)
        self.assertEqual(result["inserted"], 2)
        self.assertFalse(result["cap_hit"])
        self.assertIsNone(result["cap_reason"])
        self.assertIsNone(result["cap_limit"])

    def test_an_incomplete_pass_that_declares_no_cap_is_not_a_cap(self):
        # A malformed page or an unreadable walk is not a boundary: the host
        # leaves it uncapped, and a declared cap is the only signal that names a
        # bound a consumer could act on.
        result = self._host_sync(
            connector_adapter.SyncResult(
                [_message(index) for index in range(3)],
                complete=False,
                capped=False,
                cursor={},
            )
        )
        self.assertEqual(result["items"], 3)
        self.assertFalse(result["cap_hit"])
        self.assertIsNone(result["cap_reason"])
        self.assertIsNone(result["cap_limit"])

    def test_a_page_cap_notice_names_the_bound_and_no_provider_constant(self):
        notice = connectors.cap_notice({"cap_reason": "pages", "cap_limit": 5})
        self.assertIn("5-page cap", notice)
        self.assertNotIn("GITHUB_MAX_PAGES", notice)
        self.assertIn("raising connector.max_items cannot reach", notice)

    def test_a_message_budget_notice_names_the_budget(self):
        notice = connectors.cap_notice({"cap_reason": "messages", "cap_limit": 10})
        self.assertIn("10-message detail budget", notice)
        self.assertIn("raising connector.max_items cannot reach", notice)
        self.assertNotIn("the pass was capped", notice)

    def test_the_flash_cookie_carries_the_message_budget_reason(self):
        notice = server._connector_notice(
            "sync:{}:10:10:1:0:10:messages".format(CONNECTOR_ID)
        )
        self.assertIsNotNone(notice)
        self.assertTrue(notice["cap_hit"])
        self.assertFalse(notice["cap_resumes"])
        self.assertEqual(notice["cap_reason"], "messages")
        self.assertEqual(notice["cap_limit"], 10)
        # The cookie is parsed from a redirect, so a reason this server never
        # writes must still be dropped instead of rendered.
        self.assertIsNone(
            server._connector_notice("sync:{}:1:1:1:0:1:invented".format(CONNECTOR_ID))
        )

"""The local event stream: a persisted log, replay, and resync (#105).

Before this card the API was polling-only, so a UI had to choose between
aggressive polling and a stale page. These tests pin the four promises the
stream makes: every event gets a monotonic id a reconnect can replay from, an
id the log can no longer serve is answered with ``resync`` instead of a silent
gap, a client that fell behind is resynced rather than replayed without bound,
and the payloads carry ids only — never a fact body, a token, or a plan.
"""

import http.client
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from daythread import crypto, events, identity, notify, runtime, sync, ui
from daythread.db import connect, init_db, set_setting
from daythread.errors import ValidationError
from daythread.relay import RelayServer
from daythread.server import ApiServer

PASSPHRASE = "correct horse battery staple"


def _emit(conn, kind="run", payload=None, **kwargs):
    return events.emit(
        conn,
        kind,
        payload if payload is not None else {"run_id": "r-1", "state": "running"},
        **kwargs
    )


class EventLogTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_emit_assigns_monotonic_ids_and_replay_returns_rows_after_an_id(self):
        first = _emit(self.conn)
        approval = {"run_id": "r-1", "approval_id": "a-1", "decision": "approved"}
        second = _emit(self.conn, "approval", approval)
        third = _emit(self.conn, "notification", {"notification_id": "n-1"})
        self.assertEqual([first, second, third], [first, first + 1, first + 2])
        rows = events.replay(self.conn, first)
        self.assertEqual([row["id"] for row in rows], [second, third])
        self.assertEqual(rows[0]["type"], "approval")
        self.assertEqual(rows[0]["payload"]["decision"], "approved")
        self.assertEqual(events.last_id(self.conn), third)
        self.assertEqual(events.replay(self.conn, third), [])

    def test_an_unknown_event_type_is_refused(self):
        with self.assertRaises(ValidationError):
            events.emit(self.conn, "token", {"secret": "nope"})

    def test_a_payload_above_the_size_bound_is_refused(self):
        with self.assertRaises(ValidationError):
            events.emit(self.conn, "run", {"run_id": "r-1", "body": "x" * 600})

    def test_a_nested_payload_is_refused(self):
        # Ids and scalars only: a nested object is how a plan or a fact body
        # would sneak a secret past the "minimal payload" rule.
        with self.assertRaises(ValidationError):
            events.emit(self.conn, "run", {"run_id": "r-1", "steps": [{}]})

    def test_needs_resync_for_an_id_ahead_of_the_log_and_for_a_trimmed_id(self):
        first = _emit(self.conn)
        self.assertFalse(events.needs_resync(self.conn, first))
        self.assertTrue(events.needs_resync(self.conn, first + 5))
        _emit(self.conn)
        _emit(self.conn)
        events.trim(self.conn, keep_rows=1)
        self.assertTrue(events.needs_resync(self.conn, first))
        self.assertFalse(events.needs_resync(self.conn, events.last_id(self.conn)))

    def test_trim_keeps_the_row_bound_and_reports_what_it_removed(self):
        ids = [_emit(self.conn) for _ in range(5)]
        removed = events.trim(self.conn, keep_rows=2)
        self.assertEqual(removed, 3)
        self.assertEqual(events.first_id(self.conn), ids[-2])
        self.assertEqual(
            [row["id"] for row in events.replay(self.conn, 0)], ids[-2:]
        )

    def test_trim_drops_rows_older_than_the_window(self):
        _emit(self.conn, now="2026-12-01T00:00:00Z")
        fresh = _emit(self.conn)
        removed = events.trim(
            self.conn,
            keep_rows=10,
            keep_seconds=3600,
            now="2026-12-09T00:00:00Z",
        )
        self.assertEqual(removed, 1)
        self.assertEqual(
            [row["id"] for row in events.replay(self.conn, 0)], [fresh]
        )

    def test_a_subscription_is_woken_by_a_new_event_and_closed_at_shutdown(self):
        subscription = events.subscribe()
        try:
            _emit(self.conn)
            self.assertTrue(subscription.wait(2))
            events.close_all()
            self.assertEqual(subscription.wait(0.2), False)
        finally:
            subscription.close()
        self.assertEqual(events.active_clients(), 0)


class EventFanoutTest(unittest.TestCase):
    """The 100-clients/1k-events bound from the card, at the wake primitive."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_a_thousand_events_wake_a_hundred_readers_without_a_missed_gap(self):
        waiters = [events.subscribe() for _ in range(100)]
        self.addCleanup(
            lambda: [events.unsubscribe(waiter) for waiter in waiters]
        )
        latencies = []
        missed = 0
        for _ in range(1000):
            started = time.monotonic()
            events.emit(
                self.conn, "sync", {"direction": "push", "ops": 1}, commit=False
            )
            for waiter in waiters:
                if not waiter.wait(0):
                    missed += 1
            latencies.append(time.monotonic() - started)
        self.conn.commit()
        self.assertEqual(missed, 0)
        self.assertEqual(events.queue_depth(), 0)
        self.assertEqual(events.last_id(self.conn), 1000)
        ordered = sorted(latencies)
        p95 = ordered[int(len(ordered) * 0.95)]
        self.assertLess(p95, 0.1, "p95 fanout was {:.3f}s".format(p95))


class EventStreamApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.db_path = self.home / "db.sqlite"
        seed = connect(self.db_path)
        init_db(seed)
        seed.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def _connection(self, last_event_id=None):
        headers = {
            "Authorization": "Bearer {}".format(self.token),
            "Accept": "text/event-stream",
        }
        if last_event_id is not None:
            headers["Last-Event-ID"] = str(last_event_id)
        client = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        client.request("GET", "/v1/events", headers=headers)
        return client, client.getresponse()

    def _tail(self):
        """The id a fresh stream will resume after."""
        conn = connect(self.db_path)
        try:
            return events.last_id(conn)
        finally:
            conn.close()

    def _emit(self, kind="run", payload=None):
        conn = connect(self.db_path)
        try:
            return _emit(conn, kind, payload)
        finally:
            conn.close()

    def _read_event(self, response, timeout=8):
        event = {"id": None, "event": "message", "data": None}
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = response.readline()
            except (TimeoutError, OSError):
                # The socket timeout is not the budget under test: report the
                # budget, so a starved host reads as "no event", not as a
                # traceback from deep inside http.client.
                break
            if not line:
                raise AssertionError("the stream closed before an event arrived")
            text = line.decode("utf-8").rstrip("\n")
            if text == "":
                if event["data"] is not None or event["id"] is not None:
                    return event
                continue
            if text.startswith(":"):
                continue
            field, _, value = text.partition(": ")
            if field == "data":
                event["data"] = json.loads(value)
            elif field in ("id", "event"):
                event[field] = value
        raise AssertionError("no complete event in {}s".format(timeout))

    def test_a_request_without_a_token_is_refused_with_a_problem_document(self):
        request = urllib.request.Request(
            "http://127.0.0.1:{}/v1/events".format(self.server.port),
            headers={"Accept": "text/event-stream"},
        )
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 401)
        document = json.loads(caught.exception.read())
        self.assertIn("unauthorized", json.dumps(document))

    def test_the_stream_sends_typed_frames_with_monotonic_ids(self):
        # This one keeps the default start position (no Last-Event-ID), so it
        # waits for the handler to pick its cursor before it emits: otherwise
        # the frame can land behind that cursor and the read waits forever.
        cursor_chosen = threading.Event()
        real_last_id = events.last_id

        def signalling_last_id(conn):
            value = real_last_id(conn)
            if threading.current_thread() is not threading.main_thread():
                cursor_chosen.set()
            return value

        with mock.patch.object(events, "last_id", signalling_last_id):
            client, response = self._connection()
            self.addCleanup(client.close)
            self.assertTrue(cursor_chosen.wait(5), "the handler never read its cursor")
        try:
            self.assertEqual(response.status, 200)
            self.assertEqual(
                response.getheader("Content-Type"), "text/event-stream; charset=utf-8"
            )
            run_id = self._emit("run", {"run_id": "r-1", "state": "running"})
            frame = self._read_event(response)
            self.assertEqual(frame["event"], "run")
            self.assertEqual(int(frame["id"]), run_id)
            self.assertEqual(frame["data"]["run_id"], "r-1")
            self.assertEqual(frame["data"]["state"], "running")
            approval_id = self._emit(
                "approval",
                {"run_id": "r-1", "approval_id": "a-1", "decision": "approved"},
            )
            frame = self._read_event(response)
            self.assertEqual(frame["event"], "approval")
            self.assertEqual(int(frame["id"]), approval_id)
        finally:
            client.close()

    def test_a_frame_emitted_while_the_handler_starts_is_not_skipped(self):
        # The handler picks its start cursor after it has written the response
        # headers, so a frame emitted in that gap sits behind the cursor of a
        # stream that connected without Last-Event-ID. The client then waits
        # for a frame that was already skipped, and the wait ends on the socket
        # timeout rather than on any decision the test made. Hold the cursor
        # read until the frame exists and require the frame to arrive.
        emitted = threading.Event()
        real_last_id = events.last_id

        def blocked_last_id(conn):
            if threading.current_thread() is not threading.main_thread():
                emitted.wait(5)
            return real_last_id(conn)

        with mock.patch.object(events, "last_id", blocked_last_id):
            client, response = self._connection(last_event_id=self._tail())
            try:
                self.assertEqual(response.status, 200)
                run_id = self._emit("run", {"run_id": "r-1", "state": "running"})
                emitted.set()
                frame = self._read_event(response)
                self.assertEqual(frame["event"], "run")
                self.assertEqual(int(frame["id"]), run_id)
            finally:
                client.close()

    def test_last_event_id_replays_only_the_events_that_were_missed(self):
        first = self._emit("run", {"run_id": "r-1", "state": "queued"})
        second = self._emit("run", {"run_id": "r-1", "state": "running"})
        third = self._emit("run", {"run_id": "r-1", "state": "completed"})
        client, response = self._connection(last_event_id=first)
        try:
            self.assertEqual(
                [int(self._read_event(response)["id"]) for _ in range(2)],
                [second, third],
            )
        finally:
            client.close()

    def test_an_id_the_log_no_longer_serves_gets_resync(self):
        first = self._emit("run", {"run_id": "r-1", "state": "queued"})
        self._emit("run", {"run_id": "r-1", "state": "running"})
        latest = self._emit("run", {"run_id": "r-1", "state": "completed"})
        conn = connect(self.db_path)
        try:
            events.trim(conn, keep_rows=1)
        finally:
            conn.close()
        client, response = self._connection(last_event_id=first)
        try:
            frame = self._read_event(response)
            self.assertEqual(frame["event"], "resync")
            self.assertEqual(frame["data"]["reason"], "truncated")
            self.assertEqual(int(frame["id"]), latest)
        finally:
            client.close()

    def test_a_client_that_fell_too_far_behind_is_resynced_not_replayed(self):
        conn = connect(self.db_path)
        try:
            set_setting(conn, "api.sse_max_lag", "3")
        finally:
            conn.close()
        first = self._emit("run", {"run_id": "r-1", "state": "queued"})
        for index in range(6):
            latest = self._emit(
                "run", {"run_id": "r-1", "state": "step-{}".format(index)}
            )
        client, response = self._connection(last_event_id=first)
        try:
            frame = self._read_event(response)
            self.assertEqual(frame["event"], "resync")
            self.assertEqual(frame["data"]["reason"], "lag")
            self.assertEqual(int(frame["id"]), latest)
        finally:
            client.close()

    def test_a_heartbeat_arrives_without_an_id(self):
        conn = connect(self.db_path)
        try:
            set_setting(conn, "api.sse_heartbeat_seconds", "0.05")
        finally:
            conn.close()
        client, response = self._connection()
        try:
            frame = self._read_event(response, timeout=8)
            self.assertEqual(frame["event"], "heartbeat")
            self.assertIsNone(frame["id"])
        finally:
            client.close()

    def test_metrics_report_the_live_stream_count(self):
        client, response = self._connection(last_event_id=self._tail())
        try:
            self.assertEqual(response.status, 200)
            self._emit("run", {"run_id": "r-1", "state": "running"})
            self._read_event(response)  # the handler has entered its loop
            request = urllib.request.Request(
                "http://127.0.0.1:{}/metrics".format(self.server.port),
                headers={"Authorization": "Bearer {}".format(self.token)},
            )
            with urllib.request.urlopen(request, timeout=5) as answer:
                body = answer.read().decode("utf-8")
            self.assertIn("daythread_api_sse_clients 1", body)
            self.assertIn("daythread_api_sse_events", body)
            self.assertIn("daythread_api_sse_queue_depth", body)
            self.assertIn("# TYPE daythread_api_sse_connected counter", body)
        finally:
            client.close()

    def test_a_stream_beyond_the_per_token_cap_is_refused_with_retry_after(self):
        seed = connect(self.db_path)
        try:
            set_setting(seed, "api.sse_max_clients", "1")
        finally:
            seed.close()
        held = events.subscribe()  # stands in for the one live stream
        try:
            client, response = self._connection()
            try:
                self.assertEqual(response.status, 429)
                self.assertEqual(response.getheader("Retry-After"), "5")
                document = json.loads(response.read())
                self.assertIn("rate_limited", json.dumps(document))
            finally:
                client.close()
        finally:
            events.unsubscribe(held)

    def test_the_first_stream_writes_one_audit_row(self):
        client, response = self._connection(last_event_id=self._tail())
        try:
            self.assertEqual(response.status, 200)
            self._emit("run", {"run_id": "r-1", "state": "running"})
            self._read_event(response)  # the connect audit lands before the frame
        finally:
            client.close()
        conn = connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT action, actor FROM audit WHERE action = 'api.sse.connected'"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "system")


class EventProducerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _types(self, kind):
        return [row for row in events.replay(self.conn, 0) if row["type"] == kind]

    def test_a_run_state_change_emits_a_run_event(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )
        rows = self._types("run")
        self.assertTrue(rows, "a state transition must reach the event log")
        self.assertIn(run["id"], [row["payload"]["run_id"] for row in rows])
        self.assertIn(
            "pending_approval", [row["payload"]["state"] for row in rows]
        )

    def test_approving_a_run_emits_an_approval_event(self):
        run = runtime.propose(
            self.conn,
            self.home,
            "message.send",
            {"to": "maya@example.com", "subject": "Deck", "body": "hi"},
            intent="send",
        )
        runtime.approve(self.conn, self.home, run["id"], approver="alice")
        rows = self._types("approval")
        approved = [row for row in rows if row["payload"]["decision"] == "approved"]
        self.assertEqual(len(approved), 1)
        self.assertEqual(approved[0]["payload"]["run_id"], run["id"])
        self.assertTrue(approved[0]["payload"]["approval_id"])

    def test_a_notification_delivery_emits_a_notification_event(self):
        script = self.home / "ok.sh"
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        script.chmod(0o755)
        self.conn.execute(
            "INSERT INTO notifications(id, ts, kind, title, body, status)"
            " VALUES('n1', '2026-12-09T00:00:00Z', 'morning', 'Brief', 'ready',"
            " 'queued')"
        )
        self.conn.commit()
        notify.deliver(self.conn, "n1", adapter="command", command=str(script))
        rows = self._types("notification")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["payload"]["notification_id"], "n1")
        self.assertEqual(rows[0]["payload"]["status"], "delivered")
        self.assertNotIn("Brief", json.dumps(rows[0]["payload"]))

    @unittest.skipUnless(crypto.HAVE_CRYPTO, "cryptography is not installed")
    def test_a_sync_push_emits_a_sync_event(self):
        set_setting(self.conn, "net.allow_private", "1")
        set_setting(self.conn, "net.allow_http", "1")
        device = identity.init_identity(self.conn, self.home, name="a")
        relay_server = RelayServer(
            self.home / "relay",
            token="relay-token",
            port=0,
            trusted_devices={device["device_id"]: device["public_key"]},
        ).start()
        self.addCleanup(relay_server.stop)
        sync.push(
            self.conn,
            self.home,
            PASSPHRASE,
            relay_server.url,
            "relay-token",
            remote_device="device-a",
        )
        rows = self._types("sync")
        self.assertEqual([row["payload"]["direction"] for row in rows], ["push"])
        self.assertEqual(rows[0]["payload"]["device"], "device-a")
        self.assertNotIn("relay-token", json.dumps([row["payload"] for row in rows]))


class EventStreamContractTest(unittest.TestCase):
    def test_openapi_documents_the_stream_and_its_event_schema(self):
        from daythread.server import _openapi

        document = _openapi()
        operation = document["paths"]["/v1/events"]["get"]
        self.assertIn("text/event-stream", operation["responses"]["200"]["content"])
        self.assertIn(
            "Last-Event-ID",
            [parameter["name"] for parameter in operation["parameters"]],
        )
        self.assertIn("resync", operation["description"])
        self.assertIn("heartbeat", operation["description"])
        doc = (Path(__file__).resolve().parent.parent / "docs" / "API.md").read_text(
            encoding="utf-8"
        )
        for needle in ("/v1/events", "Last-Event-ID", "resync"):
            self.assertIn(needle, doc)


class EventStreamUiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_the_today_page_ships_the_stream_client_only_with_an_embedded_token(self):
        with_token = ui.today_page(self.conn, "csrf", "nonce", embed_token="token")
        self.assertIn('id="event-stream-status"', with_token)
        self.assertIn("/v1/events", with_token)
        self.assertIn("Last-Event-ID", with_token)
        without = ui.today_page(self.conn, "csrf", "nonce")
        self.assertNotIn('id="event-stream-status"', without)


if __name__ == "__main__":
    unittest.main()

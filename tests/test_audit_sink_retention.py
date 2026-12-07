import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from daythread import audit_sink, controls, maintenance, migrations, obs
from daythread.cli import main
from daythread.db import connect, get_setting, set_setting

OLD = "2000-01-01T00:00:00+00:00"
ENDPOINT = "https://siem.example.test/v1/logs"
HOST = "siem.example.test"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class FakeResponse:
    status = 200

    def read(self):
        return b"{}"

    def close(self):
        return None


class SinkTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        migrations.migrate(self.conn)
        self.seen = []

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def enable(self, *, host=HOST, batch_size=None):
        set_setting(self.conn, "audit.sink.enabled", "1")
        set_setting(self.conn, "audit.sink.endpoint", ENDPOINT)
        set_setting(self.conn, "audit.sink.allow_hosts", host)
        if batch_size is not None:
            set_setting(self.conn, "audit.sink.batch_size", str(batch_size))

    def opener(self):
        def send(request):
            self.seen.append(request)
            return FakeResponse()

        return send

    def count(self):
        return self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    def test_disabled_sink_opens_no_socket_and_never_exposes_the_token(self):
        set_setting(self.conn, "audit.sink.token", "top-secret-token-value")
        result = audit_sink.flush(self.conn, opener=self.opener())
        self.assertFalse(result["enabled"])
        self.assertEqual(self.seen, [])
        status = audit_sink.status(self.conn)
        self.assertFalse(status["enabled"])
        self.assertGreaterEqual(status["pending"], 1)
        self.assertTrue(status["has_token"])
        self.assertNotIn("top-secret-token-value", json.dumps(status))

    def test_enabled_sink_with_background_off_never_delays_audit(self):
        # The endpoint is blackholed and the timeout is deliberately huge: if
        # the append path touched the sink, every write below would stall.
        self.enable()
        set_setting(self.conn, "audit.sink.background", "0")
        set_setting(self.conn, "audit.sink.timeout", "30")
        set_setting(self.conn, "audit.sink.endpoint", "https://192.0.2.1/v1/logs")
        set_setting(self.conn, "audit.sink.allow_hosts", "192.0.2.1")
        opened = []

        def blackholed(request):
            opened.append(request)
            raise AssertionError("audit() must not open the sink")

        before = self.count()
        started = time.perf_counter()
        with mock.patch("daythread.audit_sink.net.open", blackholed):
            for index in range(20):
                obs.audit(self.conn, "sink.nonblocking", detail={"index": index})
        elapsed = time.perf_counter() - started
        self.assertEqual(opened, [])
        self.assertEqual(self.count(), before + 20)
        self.assertLess(elapsed, 5.0)

    def test_explicit_flush_drains_the_queue_and_advances_the_cursor_once(self):
        self.enable(batch_size=1000)
        for index in range(5):
            obs.audit(self.conn, "sink.explicit", detail={"index": index})
        total = self.count()
        high = int(
            self.conn.execute("SELECT MAX(seq) AS seq FROM audit").fetchone()["seq"]
        )
        first = audit_sink.flush(self.conn, opener=self.opener())
        self.assertIsNone(first["error"])
        self.assertEqual(first["sent"], total)
        self.assertEqual(first["last_seq"], high)
        self.assertEqual(
            int(obs.snapshot(self.conn)[audit_sink.LAST_SEQ_METRIC]), high
        )
        second = audit_sink.flush(self.conn, opener=self.opener())
        self.assertEqual(second["sent"], 0)
        self.assertEqual(second["last_seq"], high)
        self.assertEqual(len(self.seen), 1)

    def test_endpoint_outside_the_allowlist_is_refused_and_counted(self):
        self.enable(host="other.example.test")
        before = self.count()
        result = audit_sink.flush(self.conn, opener=self.opener())
        self.assertEqual(result["error"], "EgressDenied")
        self.assertEqual(self.seen, [])
        self.assertEqual(self.count(), before)
        self.assertEqual(obs.snapshot(self.conn)["audit.sink_errors"], 1.0)
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_success_redacts_detail_and_advances_the_cursor_once(self):
        obs.audit(
            self.conn,
            "secret.write",
            detail={"token": "sk-sink-secret-value", "note": "hello"},
        )
        self.enable()
        audit_sink.flush(self.conn, opener=self.opener())
        self.assertEqual(len(self.seen), 1)
        text = self.seen[0].data.decode("utf-8")
        self.assertNotIn("sk-sink-secret-value", text)
        self.assertIn("[REDACTED]", text)
        self.assertEqual(audit_sink.flush(self.conn, opener=self.opener())["sent"], 0)
        self.assertEqual(len(self.seen), 1)

    def test_failure_keeps_rows_and_the_next_flush_replays_them(self):
        obs.audit(self.conn, "sink.retry")
        self.enable()
        before = self.count()

        def refuse(request):
            self.seen.append(request)
            raise OSError("connection refused")

        failed = audit_sink.flush(self.conn, opener=refuse)
        self.assertEqual(failed["error"], "OSError")
        self.assertEqual(self.count(), before)
        self.assertEqual(obs.snapshot(self.conn)["audit.sink_errors"], 1.0)
        self.assertTrue(obs.verify_audit(self.conn)["ok"])
        retried = audit_sink.flush(self.conn, opener=self.opener())
        self.assertIsNone(retried["error"])
        self.assertGreater(retried["sent"], 0)
        self.assertEqual(len(self.seen), 2)

    def test_freeze_external_refuses_flush_and_keeps_the_cursor(self):
        self.enable()
        controls.freeze(self.conn, "external", "incident drill")
        cursor = int(obs.snapshot(self.conn).get(audit_sink.LAST_SEQ_METRIC, -1.0))
        obs.audit(self.conn, "sink.frozen", detail={"note": "queued under freeze"})

        result = audit_sink.flush(self.conn, opener=self.opener())

        self.assertEqual(self.seen, [])
        self.assertEqual(result["sent"], 0)
        self.assertEqual(result["refused"], "frozen")
        self.assertIsNone(result["error"])
        self.assertEqual(result["last_seq"], cursor)
        self.assertEqual(
            int(obs.snapshot(self.conn).get(audit_sink.LAST_SEQ_METRIC, -1.0)), cursor
        )
        self.assertEqual(obs.snapshot(self.conn)[audit_sink.REFUSED_METRIC], 1.0)
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

        controls.unfreeze(self.conn, "external")
        retried = audit_sink.flush(self.conn, opener=self.opener())
        self.assertIsNone(retried["error"])
        self.assertIsNone(retried["refused"])
        self.assertGreater(retried["sent"], 0)
        self.assertEqual(len(self.seen), 1)

    def test_safe_mode_refuses_flush_and_keeps_the_cursor(self):
        self.enable()
        controls.enter_safe_mode(self.conn, actor="tester")
        cursor = int(obs.snapshot(self.conn).get(audit_sink.LAST_SEQ_METRIC, -1.0))
        obs.audit(self.conn, "sink.safe_mode", detail={"note": "queued in safe mode"})

        result = audit_sink.flush(self.conn, opener=self.opener())

        self.assertEqual(self.seen, [])
        self.assertEqual(result["sent"], 0)
        self.assertEqual(result["refused"], "safe_mode")
        self.assertIsNone(result["error"])
        self.assertEqual(result["last_seq"], cursor)
        self.assertEqual(
            int(obs.snapshot(self.conn).get(audit_sink.LAST_SEQ_METRIC, -1.0)), cursor
        )
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

        controls.leave_safe_mode(self.conn, actor="tester", confirm=True)
        retried = audit_sink.flush(self.conn, opener=self.opener())
        self.assertIsNone(retried["error"])
        self.assertIsNone(retried["refused"])
        self.assertGreater(retried["sent"], 0)
        self.assertEqual(len(self.seen), 1)

    def test_freeze_covers_the_flush_all_and_background_worker_paths(self):
        self.enable(batch_size=1)
        controls.freeze(self.conn, "external", "incident drill")
        cursor = int(obs.snapshot(self.conn).get(audit_sink.LAST_SEQ_METRIC, -1.0))
        obs.audit(self.conn, "sink.background.frozen")
        # Enable the worker only after the row is queued, so no real global
        # thread starts; the test drives one loop iteration itself.
        set_setting(self.conn, "audit.sink.background", "1")

        drained = audit_sink.flush_all(self.conn, opener=self.opener())

        self.assertEqual(self.seen, [])
        self.assertEqual(drained["sent"], 0)
        self.assertEqual(drained["batches"], 0)
        self.assertEqual(drained["refused"], "frozen")
        self.assertIsNone(drained["error"])
        self.assertEqual(
            int(obs.snapshot(self.conn).get(audit_sink.LAST_SEQ_METRIC, -1.0)), cursor
        )

        worker = connect(self.home / "daythread.db")
        woke = {"first": True}

        def wait_once():
            if woke["first"]:
                woke["first"] = False
                return True
            raise KeyboardInterrupt

        wake = mock.Mock()
        wake.wait.side_effect = wait_once
        opened = []

        def blackholed(request):
            opened.append(request)
            raise AssertionError("the frozen worker must not open a socket")

        try:
            with mock.patch.object(
                audit_sink, "_BACKGROUND_DB", str(self.home / "daythread.db")
            ), mock.patch.object(audit_sink, "_BACKGROUND_WAKE", wake), mock.patch(
                "daythread.audit_sink.net.open", blackholed
            ), mock.patch("daythread.db.connect", return_value=worker):
                with self.assertRaises(KeyboardInterrupt):
                    audit_sink._background_loop()
        finally:
            worker.close()

        self.assertEqual(opened, [])
        self.assertGreaterEqual(obs.snapshot(self.conn)[audit_sink.REFUSED_METRIC], 2.0)
        self.assertEqual(
            int(obs.snapshot(self.conn).get(audit_sink.LAST_SEQ_METRIC, -1.0)), cursor
        )

    def test_flush_all_drains_more_than_one_batch(self):
        obs.audit(self.conn, "batch.one")
        obs.audit(self.conn, "batch.two")
        self.enable(batch_size=1)
        result = audit_sink.flush_all(self.conn, opener=self.opener())
        self.assertIsNone(result["error"])
        self.assertGreaterEqual(result["sent"], 2)
        self.assertGreaterEqual(result["batches"], 2)
        self.assertEqual(audit_sink.flush_all(self.conn, opener=self.opener())["sent"], 0)

    def test_cli_sink_status_and_check(self):
        code, out, err = run_cli(["--home", str(self.home), "--json", "audit", "sink"])
        self.assertEqual(code, 0, err)
        self.assertFalse(json.loads(out)["enabled"])
        self.enable(host="other.example.test")
        code, out, err = run_cli(["--home", str(self.home), "audit", "sink", "--check"])
        self.assertEqual(code, 1)
        self.assertIn("not in audit.sink.allow_hosts", out + err)


class RetentionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        # Timestamps are hashed, so old rows must be written with the old clock.
        with mock.patch("daythread.obs.utc_now", return_value=OLD), mock.patch(
            "daythread.migrations._utc_now", return_value=OLD
        ):
            migrations.migrate(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def add(self, count=4):
        with mock.patch("daythread.obs.utc_now", return_value=OLD):
            for index in range(count):
                obs.audit(self.conn, "retention.row", detail={"index": index})

    def count(self):
        return self.conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    def test_no_export_or_a_filtered_export_never_prunes(self):
        self.add()
        before = self.count()
        self.assertEqual(obs.prune_audit(self.conn, older_than_days=30), {})
        self.assertEqual(self.count(), before)
        self.assertEqual(obs.export_audit(self.conn, actor="nobody")["rows"], 0)
        before = self.count()
        self.assertEqual(obs.prune_audit(self.conn, older_than_days=30), {})
        self.assertEqual(self.count(), before)
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_prune_keeps_unexported_rows_and_the_newest_checkpoint(self):
        self.add()
        obs.export_audit(self.conn)
        obs.checkpoint_audit(self.conn, every=2, final=True)
        checkpoint = obs.list_checkpoints(self.conn)[-1]
        with mock.patch("daythread.obs.utc_now", return_value=OLD):
            obs.audit(self.conn, "after.export")
        removed = obs.prune_audit(self.conn, older_than_days=30)
        self.assertGreater(removed["audit"], 0)
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'after.export'"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit_checkpoints WHERE id = ?",
                (checkpoint["id"],),
            ).fetchone()[0],
            1,
        )
        floor_seq = int(get_setting(self.conn, obs.FLOOR_SEQ))
        self.assertLess(floor_seq, int(checkpoint["start_seq"]))
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE action = 'audit.retention.pruned'"
            ).fetchone()[0],
            1,
        )
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_rows_before_the_floor_disappear_and_maintenance_reports_them(self):
        self.add(6)
        obs.export_audit(self.conn)
        obs.checkpoint_audit(self.conn, every=3, final=True)
        kept = obs.list_checkpoints(self.conn)[-1]["id"]
        removed = maintenance.prune(self.conn, older_than_days=30, keep_recent_runs=0)
        self.assertGreater(removed["audit"], 0)
        self.assertGreaterEqual(removed["audit_checkpoints"], 1)
        new_floor = int(get_setting(self.conn, obs.FLOOR_SEQ))
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit WHERE seq <= ?", (new_floor,)
            ).fetchone()[0],
            0,
        )
        remaining = self.conn.execute(
            "SELECT seq, prev_hash FROM audit ORDER BY seq ASC LIMIT 1"
        ).fetchone()
        self.assertEqual(int(remaining["seq"]), new_floor + 1)
        self.assertEqual(remaining["prev_hash"], get_setting(self.conn, obs.FLOOR_HASH))
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) FROM audit_checkpoints WHERE id = ?", (kept,)
            ).fetchone()[0],
            1,
        )
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

    def test_retention_never_deletes_rows_an_enabled_sink_has_not_sent(self):
        self.add(6)
        obs.export_audit(self.conn)
        obs.checkpoint_audit(self.conn, every=3, final=True)
        set_setting(self.conn, "audit.sink.enabled", "1")
        before = self.count()
        with mock.patch("daythread.audit_sink.publish"):
            self.assertEqual(obs.prune_audit(self.conn, older_than_days=30), {})
        self.assertEqual(self.count(), before)
        high = self.conn.execute("SELECT MAX(seq) AS seq FROM audit").fetchone()["seq"]
        obs.set_metric(self.conn, "audit.sink.last_seq", float(high))
        with mock.patch("daythread.audit_sink.publish"):
            removed = obs.prune_audit(self.conn, older_than_days=30)
        self.assertGreater(removed["audit"], 0)
        self.assertTrue(obs.verify_audit(self.conn)["ok"])

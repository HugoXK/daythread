"""Clock fault injection: monotonic timeouts and wall-clock leases (#112, slice 4).

Time is the fault here, not the network or a crash: the egress guard bounds a
response body with ``time.monotonic()`` and the run lease is a wall-clock
timestamp compared with ``utc_now``.  Both are faked at their own seam, so the
tests assert the exact boundary instead of sleeping and hoping the machine is
fast:

* a forward jump fires the egress timeout while the response is still being
  read, and closes the connection;
* a backward jump cannot turn a healthy body into a spurious timeout;
* the lease is live *through* its deadline and expires one second after it; a
  forward jump takes the run over and fences the previous owner, a backward
  jump cannot mint a second executor, and a renewal moves the deadline the
  takeover is measured against.

The egress cases run inside ``no_real_network``; the empty recorder is the
proof that the scripted time did not hide a real DNS or TCP call.
"""

import tempfile
import time as real_time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from daythread import net, runtime
from daythread.db import canonical, connect, init_db
from daythread.errors import EgressDenied, FencingRejectedError
from daythread.ledger import append_step, get_steps
from tests.chaos import network
from tests.chaos.clock import (
    ChunkedResponse,
    frozen_egress_clock,
    frozen_runtime_clock,
)

URL = "https://connector.example/v1/items"
T0 = datetime(2026, 12, 7, 3, 0, 0, tzinfo=timezone.utc)


class EgressClockTest(unittest.TestCase):
    def _fetch(self, start, timeout, chunks, advance):
        """Fetch ``URL`` with the injected clock and one scripted response."""
        outcome = {"body": None, "error": None, "dialled": None}
        with network.no_real_network() as dials:
            with network.vetted_addresses(network.PUBLIC_IP):
                with frozen_egress_clock(start) as clock:
                    response = ChunkedResponse(chunks, clock=clock, advance=advance)
                    with network.connection_fault("ok", response=response) as made:
                        try:
                            outcome["body"] = net.fetch(URL, timeout=timeout).body
                        except EgressDenied as exc:
                            outcome["error"] = exc
                    outcome["made"] = made
                    outcome["response"] = response
                    outcome["clock"] = clock
                    outcome["dialled"] = dials.calls
        return outcome

    def test_a_forward_clock_jump_fires_the_egress_timeout(self):
        started = real_time.monotonic()
        outcome = self._fetch(1000.0, 10.0, [b"a", b"b", b"c"], 6.0)
        elapsed = real_time.monotonic() - started

        error = outcome["error"]
        self.assertIsNotNone(error)
        self.assertEqual(error.reason, "timeout")
        self.assertIn("response exceeded the 10.0s egress timeout", str(error))
        # The deadline is crossed while the second chunk is read; the body is
        # abandoned, the connection and the response both closed.
        self.assertEqual(outcome["clock"].value, 1012.0)
        self.assertGreaterEqual(outcome["clock"].calls, 2)
        self.assertTrue(outcome["made"][0].closed)
        self.assertTrue(outcome["response"].closed)
        self.assertEqual(outcome["dialled"], [])
        # Fake time did the waiting: real time must stay far below the 10s cap.
        self.assertLess(elapsed, 0.5)

    def test_the_timeout_boundary_is_exact_at_the_deadline(self):
        # The guard fires on ``now > deadline``, not on ``now >= deadline``: at
        # exactly the deadline the body is still read.  A one-second fudge here
        # would make the timeout untestable at the boundary.
        outcome = self._fetch(1000.0, 10.0, [b"x"], 10.0)

        self.assertIsNone(outcome["error"])
        self.assertEqual(outcome["body"], b"x")
        self.assertEqual(outcome["clock"].value, 1020.0)
        self.assertEqual(outcome["dialled"], [])

    def test_a_backward_clock_jump_does_not_fire_a_healthy_response(self):
        # Wall-clock and monotonic jumps must not fail a body that arrives in
        # time.  A deadline comparison that trusted the jump would deny here.
        outcome = self._fetch(1000.0, 1.0, [b"a", b"b", b"c"], -5.0)

        self.assertIsNone(outcome["error"])
        self.assertEqual(outcome["body"], b"abc")
        self.assertEqual(outcome["clock"].value, 980.0)  # three chunks + the EOF read
        self.assertEqual(outcome["dialled"], [])


class LeaseClockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)
        self.run_id = "run-clock"
        self._seed()

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _seed(self):
        plan = {
            "steps": [
                {
                    "id": "s1",
                    "tool": "note.write",
                    "args": {"path": "a.md", "content": "A"},
                }
            ]
        }
        stamp = T0.isoformat()
        self.conn.execute(
            """
            INSERT INTO runs(
                id, intent, tool, args, state, risk, decision, created_at,
                updated_at, plan, budget, checkpoint, trace_id, fencing_token
            ) VALUES (?, 'clock', 'note.write', ?, 'approved', 'write', 'allow',
                      ?, ?, ?, '{}', '{"completed": []}', 'trace-clock', 0)
            """,
            (
                self.run_id,
                canonical({"path": "a.md", "content": "A"}),
                stamp,
                stamp,
                canonical(plan),
            ),
        )
        self.conn.commit()

    def _row(self):
        return self.conn.execute(
            "SELECT * FROM runs WHERE id = ?", (self.run_id,)
        ).fetchone()

    def _kinds(self):
        return [step["kind"] for step in get_steps(self.conn, self.run_id)]

    def test_a_forward_clock_jump_expires_the_lease_and_fences_the_old_owner(self):
        with frozen_runtime_clock(T0) as clock:
            self.assertEqual(runtime._claim_run(self.conn, self.run_id, "exec-a"), 1)
            self.assertEqual(self._row()["lease_until"], "2026-12-07T03:01:00+00:00")

            clock.advance(61)
            self.assertEqual(runtime._claim_run(self.conn, self.run_id, "exec-b"), 2)

        row = self._row()
        self.assertEqual(row["lease_owner"], "exec-b")
        self.assertEqual(row["fencing_token"], 2)
        self.assertEqual(self._kinds().count("lease.claimed"), 2)
        # The previous owner's in-flight write is rejected, not merged into the
        # new owner's chain.
        with self.assertRaises(FencingRejectedError):
            append_step(
                self.conn,
                self.run_id,
                "step.succeeded",
                {"step_id": "s1", "attempt": 1},
                fencing_token=1,
            )

    def test_a_lease_is_live_through_its_deadline_and_expires_one_second_after(self):
        with frozen_runtime_clock(T0) as clock:
            self.assertEqual(runtime._claim_run(self.conn, self.run_id, "exec-a"), 1)

            clock.advance(60)  # exactly lease_until
            self.assertIsNone(runtime._claim_run(self.conn, self.run_id, "exec-b"))
            self.assertEqual(self._row()["lease_owner"], "exec-a")

            clock.advance(1)  # one second past lease_until
            self.assertEqual(runtime._claim_run(self.conn, self.run_id, "exec-b"), 2)

        self.assertEqual(self._row()["lease_owner"], "exec-b")

    def test_a_backward_clock_jump_does_not_mint_a_second_executor(self):
        # A wall-clock rollback makes the stored deadline look further away, not
        # closer.  The safe direction is to keep refusing: one executor only.
        with frozen_runtime_clock(T0) as clock:
            self.assertEqual(runtime._claim_run(self.conn, self.run_id, "exec-a"), 1)

            clock.advance(-3600)
            self.assertIsNone(runtime._claim_run(self.conn, self.run_id, "exec-b"))

        row = self._row()
        self.assertEqual(row["lease_owner"], "exec-a")
        self.assertEqual(row["fencing_token"], 1)
        self.assertEqual(self._kinds().count("lease.claimed"), 1)

    def test_a_renewal_moves_the_deadline_a_takeover_is_measured_against(self):
        with frozen_runtime_clock(T0) as clock:
            token = runtime._claim_run(self.conn, self.run_id, "exec-a")
            self.assertEqual(token, 1)

            clock.advance(50)
            runtime._heartbeat(self.conn, self.run_id, "exec-a", token)
            self.assertEqual(self._row()["lease_until"], "2026-12-07T03:01:50+00:00")

            clock.advance(10)  # the un-renewed deadline (T0+60) is now past
            self.assertIsNone(runtime._claim_run(self.conn, self.run_id, "exec-b"))

            clock.advance(51)  # one second past the renewed deadline (T0+110)
            self.assertEqual(runtime._claim_run(self.conn, self.run_id, "exec-b"), 2)

        self.assertEqual(self._row()["lease_owner"], "exec-b")

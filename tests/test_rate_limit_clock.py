"""Pins the property behind #383: the rate-limit tests must not read the clock.

Two checks: the mechanism on the smallest surface (two calls 2ms apart across a
minute boundary are two buckets -- the 59.99/60.01 probe the card asks for,
while the same pair under the pinned clock is one bucket), and the property on
the real tests, which are re-run under a clock that jumps a whole minute on every
read. They pass only because they pin `daythread.server.time` themselves, so a
re-introduced real-clock dependency fails here even when the wall clock is kind.
"""

import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from daythread import server
from daythread.db import connect, init_db
from tests.clock import LAST_MILLISECOND, PINNED_EPOCH, WINDOW_SECONDS, freeze_server_clock

BUCKET_START = int(PINNED_EPOCH)

# Every test that asserts a refusal after a fixed number of requests in one window.
PINNED_TESTS = [
    "tests.test_server_v3.ServerV3Test.test_rate_limit",
    "tests.test_server_v3.ServerV3Test.test_rate_limit_persists_across_servers",
    (
        "tests.test_error_contract.HttpProblemTest"
        ".test_every_converted_handler_boundary_speaks_problem_json"
    ),
    (
        "tests.test_error_contract.HttpProblemTest"
        ".test_every_webhook_error_branch_speaks_problem_json"
    ),
]


class SequenceClock:
    """Hands out one canned timestamp per read, then repeats the last one."""

    def __init__(self, *moments):
        self.moments = list(moments)

    def time(self):
        return self.moments.pop(0) if len(self.moments) > 1 else self.moments[0]


class HostileClock:
    """Every read lands 59.999s into a different minute, so no two share a bucket."""

    def __init__(self):
        self.reads = 0

    def time(self):
        self.reads += 1
        return BUCKET_START + self.reads * WINDOW_SECONDS + (WINDOW_SECONDS - 0.001)


class WindowBoundaryProbeTest(unittest.TestCase):
    """The 59.99/60.01 probe: one pair, two clocks, two answers."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = connect(Path(self.tmp.name) / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def test_the_pair_splits_the_window_only_when_the_clock_crosses_the_boundary(self):
        # 59.999s, then 2ms later (60.01s): the server opens a fresh window and
        # the same limit admits the second call -- the flake this card fixes.
        clock = SequenceClock(LAST_MILLISECOND, PINNED_EPOCH + WINDOW_SECONDS + 0.01)
        with mock.patch("daythread.server.time", clock):
            self.assertIs(server._rate_limit(self.conn, "probe-token", 1), True)
            self.assertIs(server._rate_limit(self.conn, "probe-token", 1), True)
        # Pinned just before the boundary, both calls are one bucket. A fresh
        # token, so the first pair's bucket row does not count against this one.
        with freeze_server_clock(LAST_MILLISECOND):
            self.assertIs(server._rate_limit(self.conn, "pinned-token", 1), True)
            self.assertIs(server._rate_limit(self.conn, "pinned-token", 1), False)


class RateLimitClockPinTest(unittest.TestCase):
    def test_the_rate_limit_tests_survive_a_hostile_clock(self):
        suite = unittest.defaultTestLoader.loadTestsFromNames(PINNED_TESTS)
        stream = io.StringIO()
        with mock.patch("daythread.server.time", HostileClock()):
            result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
        self.assertTrue(
            result.wasSuccessful(),
            "a rate-limit test still reads the wall clock:\n{}".format(stream.getvalue()),
        )

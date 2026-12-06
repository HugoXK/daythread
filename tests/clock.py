"""A pinned wall clock for tests that assert a 60-second rate-limit window (#383).

``ApiServer._rate_limit`` buckets by wall-clock minute (``now - now % 60``), so a
test that sends a fixed number of requests and asserts the next is refused is a
boundary flake unless the clock is pinned: crossed a minute and the later
requests open a fresh bucket (CI `test (3.9)` run 47643869007, 11:30:00.003Z).
Nothing here changes production behaviour -- ``daythread.server`` calls
``time.time()`` in exactly one place, and webhook signatures use their own clock.
"""

import unittest.mock

# 1800000000 is 2027-01-15T08:00:00Z, an exact multiple of 60: a frozen clock
# here sits at the first instant of a bucket. LAST_MILLISECOND is the other end.
PINNED_EPOCH = 1800000000.0
WINDOW_SECONDS = 60
LAST_MILLISECOND = PINNED_EPOCH + WINDOW_SECONDS - 0.001


class FrozenClock:
    """Stands in for the ``time`` module inside ``daythread.server``."""

    def __init__(self, epoch=PINNED_EPOCH):
        self.epoch = float(epoch)

    def time(self):
        return self.epoch


def freeze_server_clock(epoch=PINNED_EPOCH):
    """Pin the server's wall clock for one ``with`` block (or ``.start()``)."""
    return unittest.mock.patch("daythread.server.time", FrozenClock(epoch))

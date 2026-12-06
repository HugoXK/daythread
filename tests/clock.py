"""Deterministic control of the wall-clock rate-limit window (#383).

``server._rate_limit`` anchors its bucket on ``int(time.time())``::

    now = int(time.time())
    start = now - (now % window)

Two requests that straddle a minute boundary therefore land in two buckets, and
the second one is *not* limited.  A test that posts a pair and asserts the
second is limited is really asserting that the real clock did not roll between
them -- green almost always, red once in a while.  That is exactly the
``KeyError: 'status'`` flake in CI run 47643869007, where the pair landed at
``11:29:59.997Z`` and ``11:30:00.003Z``.

Freeze ``daythread.server.time`` with :class:`FrozenClock` and the pair cannot
straddle.  Only ``time()`` is frozen; every other attribute is delegated to the
real module, so unrelated server code keeps working unchanged.
"""

import time as _time
from unittest import mock

#: A mid-minute instant (``int(FROZEN_NOW) % 60 == 30``), far from any boundary.
FROZEN_NOW = 1800000030.0


class FrozenClock:
    """A stand-in for the ``time`` module whose ``time()`` never moves."""

    def __init__(self, now=FROZEN_NOW):
        self.now = float(now)

    def time(self):
        return self.now

    def advance(self, seconds):
        """Move the frozen instant; returns the new value."""
        self.now += float(seconds)
        return self.now

    def __getattr__(self, name):
        return getattr(_time, name)


def frozen_server_clock(now=FROZEN_NOW):
    """Patch ``daythread.server.time`` with a :class:`FrozenClock`.

    Use as a context manager around any request sequence whose assertions
    depend on the rate-limit bucket staying the same.
    """
    return mock.patch("daythread.server.time", FrozenClock(now))

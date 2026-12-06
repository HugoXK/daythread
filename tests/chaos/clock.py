"""Clock fault injection for the chaos harness (#112, slice 4).

Two different clocks decide whether a call is late, and each is faked at its
own seam:

* ``net`` bounds the response body with ``time.monotonic()``, so
  :func:`frozen_egress_clock` replaces only ``daythread.net.time``: the fake
  advances when a scripted response hands out a chunk, which makes "the body
  crossed the timeout" a deterministic event instead of a race against ``sleep``.
* the run lease is handed out and compared with wall-clock ISO timestamps, so
  :func:`frozen_runtime_clock` pins ``daythread.runtime.datetime`` and
  ``daythread.runtime.utc_now``.  Jumping that clock forward expires a lease
  exactly at its deadline; jumping it backward must not mint a second executor.

Neither clock touches ``os`` or ``time`` globally, and neither sleeps: a test
that takes real seconds is a bug in the test, not a slow machine.
"""

import contextlib
import time as _time
from datetime import datetime as _datetime
from datetime import timedelta, timezone
from unittest import mock

from daythread import net, runtime


class MonotonicClock:
    """A monotonic clock that only moves when the test moves it."""

    def __init__(self, start=0.0):
        self.value = float(start)
        self.calls = 0

    def monotonic(self):
        self.calls += 1
        return self.value

    def advance(self, seconds):
        self.value += float(seconds)
        return self.value

    def __getattr__(self, name):
        # ``daythread.net`` only reads monotonic today, but a shim that hides
        # every other attribute would turn a future ``time.sleep`` into an
        # AttributeError instead of the real call.
        return getattr(_time, name)


@contextlib.contextmanager
def frozen_egress_clock(start=0.0):
    """Replace ``daythread.net.time`` with a :class:`MonotonicClock`."""
    clock = MonotonicClock(start)
    with mock.patch.object(net, "time", clock):
        yield clock


class WallClock:
    """A wall clock frozen at ``moment`` until the test advances it."""

    def __init__(self, moment=None):
        moment = moment or _datetime.now(timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        self.moment = moment

    def now(self, tz=None):
        if tz is None:
            return self.moment.replace(tzinfo=None)
        return self.moment.astimezone(tz)

    def utc_now(self):
        # Same shape as ``daythread.db.utc_now``: second resolution, UTC offset.
        return self.moment.astimezone(timezone.utc).replace(microsecond=0).isoformat()

    def advance(self, seconds):
        self.moment = self.moment + timedelta(seconds=float(seconds))
        return self.moment


def _frozen_datetime(clock):
    class FrozenDateTime(_datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.now(tz)

    return FrozenDateTime


@contextlib.contextmanager
def frozen_runtime_clock(moment=None):
    """Pin the wall clock the run lease is handed out and compared against.

    ``_claim_run`` writes ``_lease_until`` from ``runtime.datetime.now`` and
    compares the stored ISO string with ``runtime.utc_now``; freezing one
    without the other would leave the comparison on the real clock.
    """
    clock = WallClock(moment)
    with mock.patch.object(runtime, "datetime", _frozen_datetime(clock)):
        with mock.patch.object(runtime, "utc_now", clock.utc_now):
            yield clock


class ChunkedResponse:
    """The slice of ``http.client.HTTPResponse`` the egress guard reads.

    Each ``read`` advances the injected clock, so the guard's next deadline
    check sees the scripted passage of time rather than the machine's.
    """

    def __init__(self, chunks, clock=None, advance=0.0, headers=(), status=200):
        self._chunks = list(chunks)
        self._clock = clock
        self._advance = float(advance)
        self.headers = list(headers)
        self.status = status
        self.closed = False

    def getheaders(self):
        return list(self.headers)

    def getheader(self, name, default=None):
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return default

    def read(self, size=-1):
        if self._clock is not None:
            self._clock.advance(self._advance)
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    def close(self):
        self.closed = True

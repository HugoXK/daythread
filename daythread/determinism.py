"""Injectable identifier and clock sources for deterministic replay (#284).

A run is only replayable when every identifier and timestamp it records came
from a source a caller controls.  The defaults below are the production
sources: fresh UUIDs and the real wall clock.  Passing an ``IdSource`` or a
``Clock`` into :func:`daythread.runtime.propose_plan` replaces them, and
whatever was *not* replaced is recorded on the run as its
``not_replayable`` marker, so ``inspect_run`` can say why a ledger cannot be
replayed byte for byte instead of silently showing fresh ids and times.

The marker is a list of source names, stored as a JSON array in
``runs.not_replayable``.  ``NULL`` means the column was written before this
field existed ("marker absent"), while ``[]`` means every source was injected.
"""

from __future__ import annotations

from typing import List, Optional
from uuid import uuid4

from . import obs
from .db import utc_now

CLOCK = "clock"
ID_SOURCE = "id_source"
SOURCES = (CLOCK, ID_SOURCE)


class IdSource:
    """Mints the identifiers a run records.

    Subclass it (or pass any object with ``run_id()`` and ``trace_id()``) to
    make a run's ids reproducible.  ``trace_id`` defaults to a fresh id so a
    caller that only needs a fixed ``run_id`` can override one method.
    """

    def run_id(self) -> str:
        return uuid4().hex

    def trace_id(self) -> str:
        return obs.new_trace_id()


class Clock:
    """Supplies the wall-clock timestamps a run records at planning time."""

    def now(self) -> str:
        return utc_now()


def uninjected_sources(
    id_source: Optional[IdSource] = None, clock: Optional[Clock] = None
) -> List[str]:
    """The sources a caller did *not* inject, in a stable order.

    ``None`` and the plain default classes both count as not injected: passing
    ``IdSource()`` explicitly is the same production source as omitting it.
    """
    missing: List[str] = []
    if id_source is None or type(id_source) is IdSource:
        missing.append(ID_SOURCE)
    if clock is None or type(clock) is Clock:
        missing.append(CLOCK)
    return missing

"""Environment fault injection for the chaos harness (#112, slice C).

The faults here come from outside the process rather than from a crash or a
duplicate delivery: a clock jump, a full disk, a dropped network retry, an
expired run lease, a 5xx relay and a torn write. Each injector patches the
narrow seam the product already has, so the run meets the same failure it would
meet in the field without touching the machine or the real clock.
"""

import contextlib
import errno
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import approvals, ledger, net, runtime, tools
from daythread.errors import ProviderError
from daythread.tools import TOOLS, ToolResult, ToolSpec
from tests.chaos import clock as clock_mod
from tests.chaos import network

URL = "https://connector.example/v1/items"
RELAY_URL = "https://relay.example"


def _frozen_datetime(wall):
    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return wall.now(tz)

    return FrozenDateTime


@contextlib.contextmanager
def clock_jump(seconds, tool="note.write", call=1):
    """Jump the wall clock by ``seconds`` during the ``call``-th tool call.

    ``ledger.utc_now`` is patched as well as ``runtime``'s clock because the
    committed step rows take their ``created_at`` from the ledger module; a
    forward jump is what can put a row in the future.
    """
    wall = clock_mod.WallClock()
    original = TOOLS[tool].handler
    seen = {"calls": 0, "jumped": False}

    def handler(ctx, args):
        seen["calls"] += 1
        if not seen["jumped"] and seen["calls"] == call:
            wall.advance(seconds)
            seen["jumped"] = True
        return original(ctx, args)

    with mock.patch.object(runtime, "datetime", _frozen_datetime(wall)):
        with mock.patch.object(runtime, "utc_now", wall.utc_now):
            with mock.patch.object(ledger, "utc_now", wall.utc_now):
                with mock.patch.object(TOOLS[tool], "handler", handler):
                    yield {
                        "seconds": seconds,
                        "marker": "clock-jump-{:+d}s".format(int(seconds)),
                        "clock": wall,
                        "seen": seen,
                    }


@contextlib.contextmanager
def write_fault(mode, tool="note.write", call=1):
    """Tear a note write: leave a prefix on disk, then raise an OSError.

    ``mode`` is ``"disk_full"`` (ENOSPC) or ``"partial"`` (EIO after a torn
    write). The handler's own ``Path.write_text`` is replaced for that call, so
    the product's path validation and undo bookkeeping still run.
    """
    spec = TOOLS[tool]
    original_handler = spec.handler
    original_write = Path.write_text
    state = {"calls": 0, "armed": False, "partial_path": None, "partial_text": ""}

    def write_text(self, data, *args, **kwargs):
        if not state["armed"]:
            return original_write(self, data, *args, **kwargs)
        state["armed"] = False
        text = str(data)
        half = text[: max(1, len(text) // 2)]
        self.parent.mkdir(parents=True, exist_ok=True)
        stage = self.with_name(self.name + ".partial")
        original_write(stage, half, encoding="utf-8")
        os.replace(stage, self)
        state["partial_path"] = self
        state["partial_text"] = half
        if mode == "disk_full":
            raise OSError(errno.ENOSPC, "No space left on device")
        raise OSError(errno.EIO, "partial write: simulated torn write")

    def handler(ctx, args):
        state["calls"] += 1
        if state["calls"] == call:
            state["armed"] = True
        try:
            return original_handler(ctx, args)
        finally:
            state["armed"] = False

    with mock.patch.object(Path, "write_text", write_text):
        with mock.patch.object(spec, "handler", handler):
            yield state


def mark_lease_expired(conn, run_id, seconds=60):
    """Give ``run_id`` a dead executor and a lease that expired ``seconds`` ago."""
    moment = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).replace(
        microsecond=0
    )
    conn.execute(
        "UPDATE runs SET state = 'running', lease_owner = 'crashed-executor', "
        "lease_until = ? WHERE id = ?",
        (moment.isoformat(), run_id),
    )
    conn.commit()


@contextlib.contextmanager
def retry_network_tool():
    """Register a temporary idempotent tool that fetches through the guard."""
    name = "chaos.fetch"
    original = TOOLS.get(name)

    def handler(ctx, args):
        response = net.fetch(URL)
        if response.status >= 500:
            raise ProviderError(
                "upstream {}: service unavailable".format(response.status)
            )
        return ToolResult(summary="fetched", data={"status": response.status})

    TOOLS[name] = ToolSpec(name, "write", "chaos network retry probe", handler, "chaos.fetch")
    try:
        yield name
    finally:
        if original is None:
            TOOLS.pop(name, None)
        else:
            TOOLS[name] = original


@contextlib.contextmanager
def relay_5xx(status=503, body=b'{"error":"unavailable"}'):
    """Stage one relay response carrying ``status``."""
    response = network.FakeResponse(
        body=body,
        status=status,
        headers=[("Content-Length", str(len(body)))],
    )
    with network.no_real_network() as dials:
        with network.vetted_addresses(network.PUBLIC_IP):
            with network.connection_fault("ok", response=response) as made:
                yield dials, made


def latest_approval(conn, run_id):
    binding = approvals.latest(conn, run_id)
    approvals.mark_approved(
        conn,
        binding["id"],
        "chaos",
        expires_at="2099-01-01T00:00:00+00:00",
    )
    return binding


def note_path(home, relative="one.md"):
    return tools._safe_path(Path(home), tools._norm_note_path(relative))

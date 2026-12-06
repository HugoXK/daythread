"""Duplicate-delivery injection for the chaos harness (#112, slice 2).

``message.send`` is isolated: the tool runs in a child process, so a crash is
staged around the parent's ``_run_isolated`` call, which brackets the effect.
``kill_before_delivery`` dies before the child starts (nothing left the
machine); ``kill_after_delivery`` dies after it returned and its result was
parsed, but before the runtime records it (the effect landed and the store
cannot see it). Both raise ``DeliveryKilled``, a ``BaseException``:
``execute_run`` only turns ``Exception`` into ``_fail_run``, so the rows stay
exactly as a SIGKILL leaves them and the run still holds its lease.
"""

import contextlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from daythread import runtime


class DeliveryKilled(BaseException):
    """Stands in for the process dying around an irreversible delivery."""


@contextlib.contextmanager
def _kill(tool, call, before):
    original = runtime._run_isolated
    seen = {"calls": 0}

    def run(conn, home, run_id, step, *args, **kwargs):
        if step.get("tool") == tool:
            seen["calls"] += 1
            if seen["calls"] == call:
                if before:
                    raise DeliveryKilled(
                        "process killed before {} call {}".format(tool, call)
                    )
                original(conn, home, run_id, step, *args, **kwargs)
                raise DeliveryKilled(
                    "process killed after {} call {}".format(tool, call)
                )
        return original(conn, home, run_id, step, *args, **kwargs)

    with mock.patch.object(runtime, "_run_isolated", run):
        yield seen


def kill_before_delivery(tool, call=1):
    """Die before the tool's child process runs: nothing was delivered."""
    return _kill(tool, call, True)


def kill_after_delivery(tool, call=1):
    """Die after the child delivered but before the result is recorded."""
    return _kill(tool, call, False)


def sent_records(home):
    """Every simulated delivery on disk, oldest first."""
    outbox = Path(home) / "outbox" / "sent.jsonl"
    if not outbox.exists():
        return []
    return [
        json.loads(line)
        for line in outbox.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def expire_lease(conn, run_id, seconds=60):
    """Move a run's lease into the past, as a real crash plus elapsed time does."""
    moment = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).replace(
        microsecond=0
    )
    conn.execute(
        "UPDATE runs SET lease_until = ? WHERE id = ?", (moment.isoformat(), run_id)
    )
    conn.commit()


def ledger_kinds(conn, run_id):
    """The run's ledger event kinds, in order."""
    return [event["kind"] for event in runtime.get_run(conn, run_id)["steps"]]

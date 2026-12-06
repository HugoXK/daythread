"""Crash injection for the chaos harness (#112, slice 1).

A process death cannot be staged in-process, so ``ProcessKilled`` is a
``BaseException``: ``execute_run`` lets ``BaseException`` out untouched (only
``Exception`` becomes ``_fail_run``), leaving the store as a SIGKILL would --
committed rows stay, the run stays ``running`` holding a lease, and nothing after
the kill point runs. Two points: ``crash_before_step`` (between steps) and
``crash_at_tool_call`` (mid-step, ``step.started`` already committed). Nothing
is reachable from the CLI or API, and the patch is undone by the ``with`` block.
"""

import contextlib
from datetime import datetime, timedelta, timezone
from unittest import mock

from daythread import runtime
from daythread.tools import TOOLS


class ProcessKilled(BaseException):
    """Stands in for the process dying at this point (async like Ctrl-C)."""


@contextlib.contextmanager
def crash_before_step(step_id):
    """Kill the process just before ``step_id`` starts."""
    original = runtime._execute_step

    def execute(conn, home, run, step, *args, **kwargs):
        if step.get("id") == step_id:
            raise ProcessKilled("process killed before step {}".format(step_id))
        return original(conn, home, run, step, *args, **kwargs)

    with mock.patch.object(runtime, "_execute_step", execute):
        yield


@contextlib.contextmanager
def crash_at_tool_call(tool, call=1):
    """Kill the process inside the ``call``-th invocation of ``tool``'s handler.

    ``call`` counts this handler only, so ``call=2`` dies on the second step that
    uses the tool, with that step's ``step.started`` already on the ledger.
    """
    spec = TOOLS[tool]
    original = spec.handler
    seen = {"calls": 0}

    def handler(ctx, args):
        seen["calls"] += 1
        if seen["calls"] == call:
            raise ProcessKilled(
                "process killed inside {} call {}".format(tool, seen["calls"])
            )
        return original(ctx, args)

    with mock.patch.object(spec, "handler", handler):
        yield seen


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

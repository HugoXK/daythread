"""Scenario runner over the shipped chaos injectors (#546, #112 slice 5).

The injectors in this package are the only faults this runner stages --
``crash``, ``delivery``, ``network``, ``clock``, plus the environment faults
from slice C (``disk``, ``lease``, ``relay`` and ``partial``). A scenario JSON
names one of them (``fault``) and one seam it exposes (``point``); the runner
maps that pair onto the shipped context managers.

Every run gets a fresh temp home with a real SQLite file (never ``:memory:``), so
a killed run leaves rows an operator can reopen. The repository tree is measured
before and after the run rather than assumed untouched.

Exit codes are part of the contract:

====  ====================================================================
0     the scenario passed: ``expect: pass`` and every invariant held
1     the run crashed or timed out; the temp home is kept and its absolute
      path is in the printed record. The scenario's declared invariants
      are still checked against the reopened store, and a violation
      reports exit 4
2     usage or schema error (unknown fault or point, missing field, or
      ``DAYTHREAD_CHAOS`` unset); nothing was executed
3     the fault is not injectable on this platform (recorded ``unsupported``)
4     an invariant was violated, ``expect: fail`` did not fail, or the run
      failed for a reason other than the ``expect_reason`` it declared
5     a recovery-report run could not write or read back its report; a
      missing report is never a pass
====  ====================================================================

``DAYTHREAD_CHAOS`` is the opt-in the CLI checks. Unset, the runner refuses to
start: a scenario that injects nothing must not look like a green run.

``ledger_preserved`` needs a snapshot that ends at the fault point, so a body
that can be killed calls ``ctx.observe()`` after ``propose_plan`` and before
``approve``. That call opens the window; the runner then extends the snapshot
at every commit boundary, because ``approve`` commits the step rows afterwards
and a snapshot left at ``observe()`` would never compare them. The window is
therefore [the body's ``observe()``, the last commit before the fault]. The
record's ``observed_by`` names who took the snapshot: a body snapshot is
``body``, while the runner's post-fault backstop is ``runner`` and is rejected
by the invariant, so a missing body snapshot cannot pass vacuously.
"""

import argparse
import contextlib
import json
import os
import shutil
import signal
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from daythread import net, obs, runtime, sync, webhook
from daythread.db import connect, init_db
from daythread.errors import EgressDenied, ProviderError
from tests.chaos import clock, crash, delivery, env, network, report

ENV_FLAG = "DAYTHREAD_CHAOS"
REQUIRED_FIELDS = ("name", "fault", "point", "invariant", "expect", "asserts")
OPTIONAL_FIELDS = ("quarantine", "expect_reason")
EXPECTED_VALUES = ("pass", "fail")
FAIL_REASONS = ("crashed", "timeout")
URL = "https://connector.example/v1/items"

NOTE_STEPS = [
    {"id": "s1", "tool": "note.write", "args": {"path": "one.md", "content": "one"}},
    {"id": "s2", "tool": "note.write", "args": {"path": "two.md", "content": "two"}},
    {"id": "s3", "tool": "note.write", "args": {"path": "three.md", "content": "three"}},
]
SEND_STEPS = [
    {
        "id": "s1",
        "tool": "message.send",
        "args": {"to": "ada@example.test", "subject": "report", "body": "one"},
    }
]


class ScenarioError(Exception):
    """A scenario is unusable; the message names the file and the field."""


class FaultUnsupported(Exception):
    """The selected injector cannot stage this fault on this platform."""


class ScenarioTimeout(Exception):
    """The scenario body outlived ``--timeout``."""


def unsupported_point(message):
    """Build a point opener that declines to inject on this platform."""

    @contextlib.contextmanager
    def opener():
        raise FaultUnsupported(message)
        yield  # pragma: no cover - unreachable, keeps the generator shape

    return opener


# --- bodies -----------------------------------------------------------------


def _body_crash(ctx, handle):
    run = runtime.propose_plan(ctx.conn, ctx.home, NOTE_STEPS, force_approval=True)
    ctx.run_id = run["id"]
    ctx.observe()
    runtime.approve(ctx.conn, ctx.home, run["id"])


def _body_delivery(ctx, handle):
    run = runtime.propose_plan(ctx.conn, ctx.home, SEND_STEPS, force_approval=True)
    ctx.run_id = run["id"]
    ctx.observe()
    try:
        runtime.approve(ctx.conn, ctx.home, run["id"])
    finally:
        for record in delivery.sent_records(ctx.home):
            ctx.effect("delivery", str(record.get("to")))


DUPLICATE_SOURCE = "stripe"
DUPLICATE_KEY = "evt-1"
DUPLICATE_PAYLOAD = {"id": "evt-1", "value": 1}


def _duplicate_effect(ctx, results):
    """Count the applied deliveries, and refuse anything but exactly one.

    The applied count comes from the webhook's dedupe answer, and the metric is
    read back from the store, so a duplicate that silently re-applies is caught
    by a counter, not inferred from the run's exit code.
    """
    applied = [item for item in results if not item.get("duplicate")]
    event_ids = {item.get("event_id") for item in results}
    if len(applied) != 1:
        raise AssertionError(
            "expected exactly one applied delivery, got {}: {}".format(
                len(applied), results
            )
        )
    if len(event_ids) != 1:
        raise AssertionError(
            "both deliveries must answer for the same event: {}".format(results)
        )
    ctx.effect("webhook.ingest", sorted(event_ids)[0])


def _body_duplicate(ctx, handle):
    before = obs.snapshot(ctx.conn).get("webhooks.ingested", 0.0)
    first = webhook.ingest(
        ctx.conn, DUPLICATE_SOURCE, DUPLICATE_PAYLOAD, dedupe_key=DUPLICATE_KEY
    )
    second = webhook.ingest(
        ctx.conn, DUPLICATE_SOURCE, DUPLICATE_PAYLOAD, dedupe_key=DUPLICATE_KEY
    )
    after = obs.snapshot(ctx.conn).get("webhooks.ingested", 0.0)
    if after - before != 1.0:
        raise AssertionError(
            "the pair moved webhooks.ingested by {}, not 1".format(
                after - before
            )
        )
    if first.get("duplicate") or not second.get("duplicate"):
        raise AssertionError(
            "the pair did not dedupe: first={} second={}".format(first, second)
        )
    _duplicate_effect(ctx, [first, second])


def _body_duplicate_concurrent(ctx, handle):
    db_path = ctx.home / "db.sqlite"
    barrier = threading.Barrier(2)
    results = []
    errors = []

    def deliver():
        try:
            conn = connect(db_path)
            try:
                # Hold both halves until they are both inside `ingest`, so the
                # race is real rather than two serialised calls in a row.
                barrier.wait(timeout=10)
                results.append(
                    webhook.ingest(
                        conn,
                        DUPLICATE_SOURCE,
                        DUPLICATE_PAYLOAD,
                        dedupe_key=DUPLICATE_KEY,
                    )
                )
            finally:
                conn.close()
        except BaseException as exc:  # noqa: BLE001 - reported by the body
            errors.append(exc)

    threads = [threading.Thread(target=deliver) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    if errors:
        raise AssertionError(
            "a concurrent delivery raised instead of answering: {!r}".format(errors[0])
        )
    conn = connect(ctx.home / "db.sqlite")
    try:
        ingested = obs.snapshot(conn).get("webhooks.ingested", 0.0)
    finally:
        conn.close()
    if ingested != 1.0:
        raise AssertionError(
            "two concurrent deliveries applied {} times, not once".format(ingested)
        )
    _duplicate_effect(ctx, results)


def _body_network(ctx, handle):
    with network.no_real_network() as dials:
        with network.vetted_addresses(network.PUBLIC_IP):
            try:
                net.fetch(URL)
            except EgressDenied as exc:
                ctx.state["egress_reason"] = exc.reason
            else:
                raise AssertionError("a refused SYN produced a response")
    ctx.state["dials"] = list(dials.calls)


def _body_egress_clock(ctx, handle):
    response = clock.ChunkedResponse([b"a", b"b"], clock=handle, advance=2.0)
    with network.vetted_addresses(network.PUBLIC_IP):
        with network.connection_fault("ok", response=response):
            try:
                net.fetch(URL, timeout=1.0)
            except EgressDenied as exc:
                ctx.state["egress_reason"] = exc.reason
            else:
                raise AssertionError("the frozen clock did not expire the read")


def _body_runtime_clock(ctx, handle):
    if runtime.utc_now() != handle.utc_now():
        raise AssertionError("runtime.utc_now is not pinned to the injected clock")
    run = runtime.propose_plan(ctx.conn, ctx.home, NOTE_STEPS, force_approval=True)
    ctx.run_id = run["id"]
    ctx.observe()
    runtime.approve(ctx.conn, ctx.home, run["id"])


def _rows_for_run(conn, run_id):
    rows = conn.execute(
        "SELECT created_at FROM run_steps WHERE run_id = ? ORDER BY seq",
        (run_id,),
    ).fetchall()
    return [row["created_at"] for row in rows]


def _parse_created_at(stamp):
    moment = datetime.fromisoformat(stamp)
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _body_clock_jump(ctx, handle):
    run = runtime.propose_plan(ctx.conn, ctx.home, NOTE_STEPS, force_approval=True)
    ctx.run_id = run["id"]
    ctx.observe()
    runtime.approve(ctx.conn, ctx.home, run["id"])
    current = runtime.get_run(ctx.conn, ctx.run_id)
    stamps = _rows_for_run(ctx.conn, ctx.run_id)
    now = datetime.now(timezone.utc)
    future = [stamp for stamp in stamps if _parse_created_at(stamp) > now]
    ctx.state["future_rows"] = future
    ctx.state["row_count"] = len(stamps)
    ctx.state["run_state"] = current["state"]
    ctx.state["run_error"] = current.get("error") or ""
    if handle["seconds"] > 0:
        if not future:
            raise AssertionError("the forward clock jump did not land in a committed row")
        # The jump is explicit: any row the jump dated in the future carries
        # this marker on the outcome, rather than being accepted
        # silently. A runtime may also refuse the run (e.g. its seconds budget
        # reads the jumped clock); that is still a terminal, detectable state.
        ctx.state["marker"] = handle["marker"]
    elif current["state"] != "completed":
        raise AssertionError(
            "the backward clock jump did not complete: {}".format(current["state"])
        )


def _body_disk_full(ctx, handle):
    run = runtime.propose_plan(ctx.conn, ctx.home, NOTE_STEPS, force_approval=True)
    ctx.run_id = run["id"]
    ctx.observe()
    runtime.approve(ctx.conn, ctx.home, run["id"])
    current = runtime.get_run(ctx.conn, ctx.run_id)
    ctx.state["run_state"] = current["state"]
    ctx.state["error"] = current.get("error") or ""
    ctx.state["integrity"] = ctx.conn.execute("PRAGMA integrity_check").fetchone()[0]
    ctx.state["partial_text"] = handle["partial_text"]
    ctx.state["partial_path"] = str(handle["partial_path"]) if handle["partial_path"] else ""
    if current["state"] != "failed":
        raise AssertionError("the full-disk write did not fail the run: {}".format(current["state"]))
    if "No space left" not in ctx.state["error"]:
        raise AssertionError("the failure does not name the full disk: {!r}".format(ctx.state["error"]))


def _body_partial_write(ctx, handle):
    run = runtime.propose_plan(ctx.conn, ctx.home, NOTE_STEPS, force_approval=True)
    ctx.run_id = run["id"]
    ctx.observe()
    runtime.approve(ctx.conn, ctx.home, run["id"])
    failed = runtime.get_run(ctx.conn, ctx.run_id)
    if failed["state"] != "failed":
        raise AssertionError("the torn write did not fail the run: {}".format(failed["state"]))
    ctx.state["partial_text"] = handle["partial_text"]
    started = time.monotonic()
    resumed = runtime.resume_run(ctx.conn, ctx.home, ctx.run_id)
    ctx.recovery_ms = (time.monotonic() - started) * 1000.0
    ctx.state["run_state"] = resumed["state"]
    ctx.state["final_content"] = env.note_path(ctx.home, "one.md").read_text(encoding="utf-8")
    if resumed["state"] != "completed":
        raise AssertionError("recovery did not reach a terminal state: {}".format(resumed["state"]))


def _body_network_retry(ctx, handle):
    body = b'{"error":"service unavailable"}'
    response = network.FakeResponse(
        body=body, status=503, headers=[("Content-Length", str(len(body)))]
    )
    attempts = {"n": 0}
    spec = __import__("daythread.tools", fromlist=["TOOLS"]).TOOLS[handle]
    original = spec.handler

    def counting(ctx_, args):
        attempts["n"] += 1
        return original(ctx_, args)

    spec.handler = counting
    try:
        with network.no_real_network() as dials:
            with network.vetted_addresses(network.PUBLIC_IP):
                with network.connection_fault(
                    ["ok", "refused"], response=response
                ) as made:
                    run = runtime.propose_plan(
                        ctx.conn,
                        ctx.home,
                        [
                            {
                                "id": "s1",
                                "tool": handle,
                                "args": {},
                                "max_attempts": 2,
                            }
                        ],
                        force_approval=True,
                    )
                    ctx.run_id = run["id"]
                    ctx.observe()
                    runtime.approve(ctx.conn, ctx.home, run["id"])
                    finished = runtime.get_run(ctx.conn, ctx.run_id)
                    ctx.state["dials"] = list(dials.calls)
                    ctx.state["attempts"] = attempts["n"]
                    ctx.state["connects"] = len(made)
                    ctx.state["run_state"] = finished["state"]
                    ctx.state["error"] = finished.get("error") or ""
    finally:
        spec.handler = original
    if finished["state"] != "failed":
        raise AssertionError("the dropped retry did not fail the run: {}".format(finished["state"]))


def _body_lease_expired(ctx, handle):
    run = runtime.propose_plan(ctx.conn, ctx.home, NOTE_STEPS, force_approval=True)
    ctx.run_id = run["id"]
    ctx.observe()
    env.latest_approval(ctx.conn, ctx.run_id)
    env.mark_lease_expired(ctx.conn, ctx.run_id, seconds=60)
    started = time.monotonic()
    recovered = runtime.recover_stale_runs(ctx.conn, ctx.run_id)
    resumed = runtime.resume_run(ctx.conn, ctx.home, ctx.run_id)
    ctx.recovery_ms = (time.monotonic() - started) * 1000.0
    ctx.state["recovered"] = recovered
    ctx.state["run_state"] = resumed["state"]
    if not recovered:
        raise AssertionError("the expired lease did not recover any run")
    if resumed["state"] != "completed":
        raise AssertionError("the recovered run did not complete: {}".format(resumed["state"]))


def _body_relay_5xx(ctx, handle):
    dials, made = handle
    try:
        sync.list_remote(env.RELAY_URL, "relay-token", ctx.conn)
    except ProviderError as exc:
        ctx.state["relay_error"] = str(exc)
    else:
        raise AssertionError("a relay 5xx did not fail the request")
    ctx.state["dials"] = list(dials.calls)
    ctx.state["relay_calls"] = len(made)


class Point:
    """One ``(fault, point)`` pair: the injector to open and the body to run."""

    def __init__(self, fault, opener, body):
        self.fault = fault
        self.opener = opener
        self.body = body


POINTS = {
    "crash_before_step": Point(
        "crash", lambda: crash.crash_before_step("s2"), _body_crash
    ),
    "crash_at_tool_call": Point(
        "crash", lambda: crash.crash_at_tool_call("note.write", call=2), _body_crash
    ),
    "kill_before_delivery": Point(
        "delivery", lambda: delivery.kill_before_delivery("message.send"), _body_delivery
    ),
    "kill_after_delivery": Point(
        "delivery", lambda: delivery.kill_after_delivery("message.send"), _body_delivery
    ),
    "crash_before_step_s1": Point(
        "crash", lambda: crash.crash_before_step("s1"), _body_crash
    ),
    "crash_before_step_s2": Point(
        "crash", lambda: crash.crash_before_step("s2"), _body_crash
    ),
    "crash_before_step_s3": Point(
        "crash", lambda: crash.crash_before_step("s3"), _body_crash
    ),
    "duplicate_delivery": Point(
        "delivery", contextlib.nullcontext, _body_duplicate
    ),
    "duplicate_delivery_concurrent": Point(
        "delivery", contextlib.nullcontext, _body_duplicate_concurrent
    ),
    "connection_fault": Point(
        "network", lambda: network.connection_fault("refused"), _body_network
    ),
    "frozen_egress_clock": Point(
        "clock", lambda: clock.frozen_egress_clock(0.0), _body_egress_clock
    ),
    "frozen_runtime_clock": Point(
        "clock", lambda: clock.frozen_runtime_clock(), _body_runtime_clock
    ),
    "clock_jump_forward": Point(
        "clock", lambda: env.clock_jump(3600), _body_clock_jump
    ),
    "clock_jump_backward": Point(
        "clock", lambda: env.clock_jump(-3600), _body_clock_jump
    ),
    "disk_full_write": Point(
        "disk", lambda: env.write_fault("disk_full"), _body_disk_full
    ),
    "partial_write": Point(
        "partial", lambda: env.write_fault("partial"), _body_partial_write
    ),
    "network_drop_retry": Point(
        "network", env.retry_network_tool, _body_network_retry
    ),
    "lease_expired": Point("lease", contextlib.nullcontext, _body_lease_expired),
    "relay_5xx": Point("relay", lambda: env.relay_5xx(503), _body_relay_5xx),
}
FAULTS = sorted({point.fault for point in POINTS.values()})


# --- scenario loading and validation ----------------------------------------


def validate(spec, source="<scenario>"):
    """Return the normalized scenario, or raise :class:`ScenarioError`."""
    if not isinstance(spec, dict):
        raise ScenarioError("{}: scenario must be a JSON object".format(source))
    for field in REQUIRED_FIELDS:
        if field == "asserts":
            continue
        value = spec.get(field)
        if value is None or value == "" or value == [] or value == {}:
            raise ScenarioError("{}: missing required field {!r}".format(source, field))
    for key in spec:
        if key not in REQUIRED_FIELDS + OPTIONAL_FIELDS:
            raise ScenarioError(
                "{}: unknown field {!r}; allowed: {}".format(
                    source, key, ", ".join(REQUIRED_FIELDS + OPTIONAL_FIELDS)
                )
            )
    fault = spec["fault"]
    if not isinstance(fault, str) or fault not in FAULTS:
        raise ScenarioError(
            "{}: unknown fault {!r}; accepted: {}".format(
                source, fault, ", ".join(FAULTS)
            )
        )
    point = spec["point"]
    if not isinstance(point, str) or point not in POINTS:
        raise ScenarioError(
            "{}: unknown point {!r}; this build exposes: {}".format(
                source, point, ", ".join(sorted(POINTS))
            )
        )
    if POINTS[point].fault != fault:
        raise ScenarioError(
            "{}: point {!r} is not exposed by fault {!r}; accepted for {}: {}".format(
                source,
                point,
                fault,
                fault,
                ", ".join(sorted(p for p, item in POINTS.items() if item.fault == fault)),
            )
        )
    declared = spec["invariant"]
    if isinstance(declared, str):
        declared = [declared]
    if not isinstance(declared, list) or not all(
        isinstance(name, str) and name for name in declared
    ):
        raise ScenarioError(
            "{}: field 'invariant' must be a name or a list of names".format(source)
        )
    for name in declared:
        if name not in INVARIANTS:
            raise ScenarioError(
                "{}: unknown invariant {!r}; accepted: {}".format(
                    source, name, ", ".join(sorted(INVARIANTS))
                )
            )
    asserts = spec.get("asserts")
    if not isinstance(asserts, list) or not asserts:
        raise ScenarioError(
            "{}: field 'asserts' must name at least one concrete counter or row "
            "set ('counter:<name>' or 'rows:<table>'); a scenario asserting only "
            "its exit code is refused".format(source)
        )
    for entry in asserts:
        kind, separator, name = entry.partition(":") if isinstance(entry, str) else ("", "", "")
        if (
            not separator
            or kind not in ("counter", "rows")
            or not name
            or any(character.isspace() for character in name)
        ):
            raise ScenarioError(
                "{}: bad assert {!r}; use 'counter:<name>' or 'rows:<table>'".format(
                    source, entry
                )
            )
    expect = spec["expect"]
    if expect not in EXPECTED_VALUES:
        raise ScenarioError(
            "{}: unknown expect {!r}; accepted: {}".format(
                source, expect, ", ".join(EXPECTED_VALUES)
            )
        )
    expect_reason = spec.get("expect_reason")
    if expect == "fail":
        # Without a declared reason, any failure -- including a typo in the
        # body, reported as reason=error -- would satisfy expect: fail.
        if expect_reason is None:
            raise ScenarioError(
                "{}: expect: fail needs 'expect_reason' so a body error cannot "
                "pass as the expected fault; accepted: {}".format(
                    source, ", ".join(FAIL_REASONS)
                )
            )
        if not isinstance(expect_reason, str) or expect_reason not in FAIL_REASONS:
            raise ScenarioError(
                "{}: unknown expect_reason {!r}; accepted: {}".format(
                    source, expect_reason, ", ".join(FAIL_REASONS)
                )
            )
    elif expect_reason is not None:
        raise ScenarioError(
            "{}: field 'expect_reason' only applies to expect: fail".format(source)
        )
    quarantine = report.parse_quarantine(
        spec.get("quarantine"),
        lambda message: ScenarioError("{}: {}".format(source, message)),
    )
    return {
        "name": spec["name"],
        "fault": fault,
        "point": point,
        "invariants": declared,
        "asserts": list(asserts),
        "expect": expect,
        "expect_reason": expect_reason,
        "quarantine": quarantine,
        "source": source,
    }


def load_scenario(path):
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ScenarioError("{}: scenario file not found".format(path))
    except OSError as exc:
        raise ScenarioError("{}: cannot read scenario: {}".format(path, exc))
    try:
        spec = json.loads(text)
    except ValueError as exc:
        raise ScenarioError("{}: invalid JSON: {}".format(path, exc))
    return validate(spec, path)


# --- the run ----------------------------------------------------------------


class Context:
    """What a scenario body may touch, and what the invariants read back."""

    def __init__(self, home, conn, spec, repo_root, repo_before):
        self.home = home
        self.conn = conn
        self.spec = spec
        self.repo_root = repo_root
        self.repo_before = repo_before
        self.run_id = None
        self.expected = None
        self.observed_by = None
        self.tracking = False
        self.final = []
        self.effects = []
        self.state = {}
        self.recovery_ms = None

    def observe(self, by="body"):
        """Snapshot the committed ledger; the first call wins.

        ``by`` records who took the snapshot. The runner's ``finally`` block
        calls this with ``by="runner"``, after the fault; that call is a
        backstop for the record, never a substitute for the body's own
        pre-fault snapshot.

        The body's call also opens the comparison window: the runner extends
        the snapshot at every later commit, so rows committed by ``approve``
        after this point are compared too. A commit that would shrink the
        snapshot does not replace it, so a loss stays visible.
        """
        if self.expected is None:
            self.expected = _ledger(self.conn, self.run_id)
            self.observed_by = by
            self.tracking = True

    def effect(self, kind, key):
        self.effects.append((kind, str(key)))


class LedgerWatch:
    """Extend the body's ledger snapshot at every commit, never shrinking it.

    ``ctx.observe()`` sees only the rows committed when the body calls it, and
    ``approve`` commits the step rows afterwards; taking the snapshot at the
    fault itself is too late, because a product can commit the loss before it
    dies. Wrapping the connection puts the snapshot at the last commit before
    the fault: each commit that contains the rows already snapshotted replaces
    the snapshot, while a commit that does not is left alone so the missing
    rows stay visible to ``ledger_preserved``.
    """

    def __init__(self, conn, ctx):
        self._conn = conn
        self._ctx = ctx

    def commit(self):
        self._conn.commit()
        ctx = self._ctx
        if not ctx.tracking or not ctx.run_id:
            return
        seen = _ledger(self._conn, ctx.run_id)
        if _first_missing(ctx.expected or [], seen) is None:
            ctx.expected = seen

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _ledger(conn, run_id):
    """The run's committed ledger rows: ``(seq, kind, step_id, hash)``.

    The chain hash is part of the row so a row rewritten in place counts as a
    loss, not as preserved; ``seq`` keeps the record's verdict readable.
    """

    if not run_id:
        return []
    try:
        run = runtime.get_run(conn, run_id)
    except KeyError:
        return []
    return [
        (
            event.get("seq"),
            event["kind"],
            (event.get("payload") or {}).get("step_id"),
            event.get("hash"),
        )
        for event in run["steps"]
    ]


def _first_missing(prefix, rows):
    """Return the first row of ``prefix`` that is absent, in order, from ``rows``."""

    position = 0
    for row in prefix:
        while position < len(rows) and rows[position] != row:
            position += 1
        if position == len(rows):
            return row
        position += 1
    return None


def _check_ledger_preserved(ctx):
    if ctx.observed_by == "runner":
        # The runner's own snapshot runs after the fault, so comparing the
        # reopened store with it is the vacuous check this invariant exists to
        # refuse -- no matter how many rows it happens to hold.
        return (
            "the ledger was snapshotted by the runner after the fault, not by "
            "the body before it; ledger_preserved cannot be evaluated"
        )
    if not ctx.expected:
        # Comparing the reopened store with itself proves nothing, so a missing
        # or empty pre-fault snapshot is reported instead of passing vacuously.
        return (
            "no committed rows were snapshotted before the fault; "
            "ledger_preserved cannot be evaluated"
        )
    missing = _first_missing(ctx.expected, ctx.final)
    if missing is None:
        return None
    return (
        "the reopened store lost committed ledger rows; first missing "
        "seq {!r} ({!r} {!r})".format(missing[0], missing[1], missing[2])
    )


def _check_no_duplicate_effect(ctx):
    counts = {}
    for pair in ctx.effects:
        counts[pair] = counts.get(pair, 0) + 1
    duplicated = sorted(pair for pair, count in counts.items() if count > 1)
    if duplicated:
        return "the same side effect was recorded more than once: {}".format(duplicated)
    return None


def _check_no_real_network(ctx):
    dials = ctx.state.get("dials")
    if dials is None:
        return "the path issued no dial recorder; the tripwire was not checked"
    if dials:
        return "the path reached the real network: {}".format(dials)
    return None


def _check_home_isolated(ctx):
    home = ctx.home.resolve()
    root = ctx.repo_root.resolve()
    if home == root or root in home.parents:
        return "the temp home {} is inside the repository tree".format(home)
    if not (home / "db.sqlite").is_file():
        return "no SQLite file in the temp home"
    after = repository_snapshot(ctx.repo_root)
    if after != ctx.repo_before:
        added = sorted(set(after) - set(ctx.repo_before))
        dropped = sorted(set(ctx.repo_before) - set(after))
        changed = sorted(
            key
            for key in set(after) & set(ctx.repo_before)
            if after[key] != ctx.repo_before[key]
        )
        return "the repository tree changed: added={} dropped={} modified={}".format(
            added[:5], dropped[:5], changed[:5]
        )
    return None


def _check_clock_jump_sane(ctx):
    future = ctx.state.get("future_rows")
    if future is None:
        return "the clock jump did not inspect the committed rows"
    if ctx.state.get("run_state") not in ("completed", "failed"):
        return "the run did not reach a terminal state under the clock jump"
    if not ctx.state.get("row_count"):
        return "no ledger rows were committed under the clock jump"
    marker = ctx.state.get("marker")
    if future and not marker:
        return (
            "the recovery produced row(s) dated in the future without an "
            "explicit marker: {}".format(future[:3])
        )
    if marker and not future:
        return "the outcome carries a clock-jump marker but no row is future-dated"
    return None


def _check_disk_full_named(ctx):
    error = ctx.state.get("error") or ""
    if ctx.state.get("run_state") != "failed":
        return "the full-disk scenario did not fail the run"
    if "No space left" not in error and "full disk" not in error.lower():
        return "the failure was not reported as full-disk: {!r}".format(error)
    if "corrupt" in error.lower():
        return "the full-disk failure was reported as corruption: {!r}".format(error)
    if ctx.state.get("integrity") != "ok":
        return "the store failed integrity_check after the full-disk write: {!r}".format(
            ctx.state.get("integrity")
        )
    return None


def _check_partial_write_recovered(ctx):
    if ctx.state.get("partial_text") == ctx.state.get("final_content"):
        return "the torn prefix was never completed on recovery"
    if ctx.state.get("final_content") != "one":
        return "recovery left the note content as {!r}, not 'one'".format(
            ctx.state.get("final_content")
        )
    if ctx.state.get("run_state") != "completed":
        return "recovery did not reach a terminal state after the torn write"
    return None


def _check_retry_budget_respected(ctx):
    attempts = ctx.state.get("attempts")
    if attempts is None:
        return "the retry scenario did not count attempts"
    if attempts != 2:
        return "the retry budget was not honoured: {} attempt(s), expected 2".format(attempts)
    if ctx.state.get("connects") != 2:
        return "the socket layer saw {} attempt(s), expected 2".format(
            ctx.state.get("connects")
        )
    if ctx.state.get("run_state") != "failed":
        return "a run that exhausted its retry budget did not end failed"
    return None


def _check_recovery_terminal(ctx):
    if not ctx.run_id:
        return "the recovery scenario recorded no run"
    if not ctx.state.get("recovered"):
        return "the expired lease recovered no run"
    if ctx.state.get("run_state") != "completed":
        return "recovery did not reach a terminal state: {!r}".format(
            ctx.state.get("run_state")
        )
    if ctx.recovery_ms is None or ctx.recovery_ms < 0:
        return "recovery_ms was not measured"
    return None


def _check_relay_failure_named(ctx):
    error = ctx.state.get("relay_error") or ""
    if "relay HTTP 503" not in error:
        return "the relay 5xx was not named: {!r}".format(error)
    if ctx.state.get("relay_calls") != 1:
        return "the relay 5xx was retried silently: {} call(s)".format(
            ctx.state.get("relay_calls")
        )
    return None


INVARIANTS = {
    "ledger_preserved": _check_ledger_preserved,
    "no_duplicate_effect": _check_no_duplicate_effect,
    "no_real_network": _check_no_real_network,
    "home_isolated": _check_home_isolated,
    "clock_jump_sane": _check_clock_jump_sane,
    "disk_full_named": _check_disk_full_named,
    "partial_write_recovered": _check_partial_write_recovered,
    "retry_budget_respected": _check_retry_budget_respected,
    "recovery_terminal": _check_recovery_terminal,
    "relay_failure_named": _check_relay_failure_named,
}
ALWAYS_CHECKED = ("home_isolated",)

SKIP_PARTS = {"__pycache__", ".git", ".gate", ".venv", "node_modules"}


def repository_snapshot(root):
    """Sizes and mtimes of the code trees, so a run can prove it touched none."""
    root = Path(root)
    snapshot = {}
    for top in ("daythread", "tests", "bench"):
        base = root / top
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix == ".pyc":
                continue
            parts = path.relative_to(root).parts
            if any(part in SKIP_PARTS for part in parts):
                continue
            stat = path.stat()
            snapshot[path.relative_to(root).as_posix()] = (
                stat.st_size,
                stat.st_mtime_ns,
            )
    return snapshot


def default_repo_root():
    return Path(__file__).resolve().parents[2]


@contextlib.contextmanager
def _time_limit(seconds):
    if not seconds or not hasattr(signal, "SIGALRM"):
        yield
        return

    def fire(signum, frame):
        raise ScenarioTimeout("the scenario exceeded {}s".format(seconds))

    previous = signal.signal(signal.SIGALRM, fire)
    signal.setitimer(signal.ITIMER_REAL, float(seconds))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class Outcome:
    """The record the runner prints; one object per attempted scenario."""

    def __init__(
        self,
        spec,
        result,
        reason,
        detail,
        exit_code,
        home,
        home_kept,
        db_path,
        db_is_file,
        duration,
    ):
        self.spec = spec
        self.result = result
        self.reason = reason
        self.detail = detail
        self.exit_code = exit_code
        self.home = home
        self.home_kept = home_kept
        self.db_path = db_path
        self.db_is_file = db_is_file
        self.duration = duration
        self.invariant = ""
        self.invariants_checked = []
        self.observed_rows = 0
        self.observed_by = None
        self.final_rows = 0
        self.effect_count = 0
        self.ledger_rows = 0
        self.recovery_ms = round(duration * 1000.0, 3)
        self.marker = None

    def record(self):
        return {
            "scenario": self.spec["name"],
            "fault": self.spec["fault"],
            "point": self.spec["point"],
            "expect": self.spec["expect"],
            "expect_reason": self.spec.get("expect_reason"),
            "result": self.result,
            "reason": self.reason,
            "invariant": self.invariant,
            "invariants_checked": self.invariants_checked,
            "observed_rows": self.observed_rows,
            "observed_by": self.observed_by,
            "final_rows": self.final_rows,
            "effect_count": self.effect_count,
            "ledger_rows": self.ledger_rows,
            "detail": self.detail,
            "exit": self.exit_code,
            "home": str(self.home),
            "home_kept": self.home_kept,
            "db": str(self.db_path),
            "db_is_file": self.db_is_file,
            "duration_s": round(self.duration, 3),
            "recovery_ms": round(self.recovery_ms, 3),
        }


def run_scenario(
    spec,
    *,
    work=None,
    inject=True,
    timeout=None,
    repo_root=None,
    keep_home=False,
    home=None
):
    """Run one scenario.

    ``work`` and ``inject=False`` are the seam the meta-tests use to drive the
    retention and invariant code with a deliberately broken stub; a JSON
    scenario always runs its registered injector and body.
    """
    started = time.monotonic()
    spec = validate(spec) if "invariants" not in spec else spec
    root = Path(repo_root or default_repo_root()).resolve()
    point = POINTS[spec["point"]]
    before = repository_snapshot(root)
    created = home is None
    home = Path(home or tempfile.mkdtemp(prefix="daythread-chaos-")).resolve()
    home.mkdir(parents=True, exist_ok=True)
    db_path = home / "db.sqlite"
    conn = connect(db_path)
    init_db(conn)
    ctx = Context(home, conn, spec, root, before)
    # The body and the product share this connection, so every commit they
    # make passes through the watcher and extends the ledger snapshot.
    ctx.conn = LedgerWatch(conn, ctx)
    body = work or point.body
    status, detail = "pass", ""
    violations = []
    sqlite_rows = 0
    ledger_rows = 0
    try:
        with _time_limit(timeout):
            if inject:
                with point.opener() as handle:
                    body(ctx, handle)
            else:
                body(ctx, None)
    except FaultUnsupported as exc:
        status, detail = "unsupported", str(exc)
    except (crash.ProcessKilled, delivery.DeliveryKilled) as exc:
        status, detail = "crashed", str(exc)
    except ScenarioTimeout as exc:
        status, detail = "timeout", str(exc)
    except KeyboardInterrupt:
        raise
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - a body failure is a failed run
        status, detail = "error", "{}: {}".format(type(exc).__name__, exc)
    finally:
        # A backstop snapshot so a killed run still has a ledger to report.
        # It is marked, because a snapshot taken here is after the fault and
        # cannot satisfy ledger_preserved.
        ctx.observe(by="runner")
        ctx.conn.close()
        reopened = connect(db_path)
        try:
            ctx.final = _ledger(reopened, ctx.run_id)
            sqlite_rows = reopened.execute(
                "SELECT count(*) FROM sqlite_master"
            ).fetchone()[0]
            ledger_rows = reopened.execute(
                "SELECT count(*) FROM run_steps"
            ).fetchone()[0]
        finally:
            reopened.close()

    db_is_file = db_path.is_file() and sqlite_rows > 0
    # A killed or timed-out run still holds the store the fault left behind, so
    # its declared invariants run too. Skipping them here is how a crash would
    # silently "pass" the invariant that only its own scenario declares.
    checked = list(spec["invariants"]) + [
        name for name in ALWAYS_CHECKED if name not in spec["invariants"]
    ]
    if status == "unsupported":
        result, reason, exit_code = "unsupported", "unsupported", 3
        checked = []
    else:
        violations = []
        for name in checked:
            try:
                violation = INVARIANTS[name](ctx)
            except Exception as exc:  # noqa: BLE001 - a broken check is a failure
                violation = "the check itself raised {}: {}".format(
                    type(exc).__name__, exc
                )
            if violation:
                violations.append((name, violation))
        if violations:
            result, reason, exit_code = "fail", "invariant_violated", 4
            failed = "; ".join(
                "{}: {}".format(name, text) for name, text in violations
            )
            detail = "{}: {}; {}".format(status, detail, failed) if detail else failed
        elif status in ("crashed", "timeout"):
            result, reason, exit_code = "fail", status, 1
        elif status == "error":
            result, reason, exit_code = "fail", "error", 1
        elif spec["expect"] == "fail":
            result, reason, exit_code = "fail", "expected_failure_absent", 4
            detail = "the scenario declared expect=fail but the run completed"
        else:
            result, reason, exit_code = "pass", "ok", 0

    if (
        spec.get("expect") == "fail"
        and result == "fail"
        and reason
        not in (spec.get("expect_reason"), "invariant_violated", "expected_failure_absent")
    ):
        # A declared expect: fail names the failure it wants; a body error is a
        # broken scenario, not the fault the file describes.
        detail = "the scenario expected reason={!r} but the run failed with reason={!r}{}".format(
            spec.get("expect_reason"), reason, ": " + detail if detail else ""
        )
        result, reason, exit_code = "fail", "unexpected_failure", 4

    home_kept = exit_code != 0 or keep_home
    if created and not home_kept:
        shutil.rmtree(home, ignore_errors=True)
    outcome = Outcome(
        spec,
        result,
        reason,
        detail,
        exit_code,
        home,
        home_kept,
        db_path,
        db_is_file,
        time.monotonic() - started,
    )
    if ctx.recovery_ms is not None:
        outcome.recovery_ms = ctx.recovery_ms
    outcome.marker = ctx.state.get("marker")
    if result == "fail" and reason == "invariant_violated":
        outcome.invariant = violations[0][0]
    outcome.invariants_checked = list(checked)
    outcome.observed_rows = len(ctx.expected or [])
    outcome.observed_by = ctx.observed_by
    outcome.final_rows = len(ctx.final)
    outcome.effect_count = len(ctx.effects)
    outcome.ledger_rows = ledger_rows
    outcome.violations = [name for name, _ in violations]
    return outcome


def _enabled():
    value = os.environ.get(ENV_FLAG, "").strip().lower()
    return value not in ("", "0", "false", "no", "off")


def run_suite(
    mode,
    *,
    report_path=None,
    scenario_dir=None,
    today=None,
    repo_root=None,
    timeout=None,
):
    """Run one suite mode, write the recovery report and return (exit, rows, path).

    ``pr-subset`` runs the small one-per-fault slice; ``nightly`` runs every
    checked-in scenario. A quarantined scenario is reported ``quarantined``
    (with its named owner and expiry); an expired quarantine fails the run and
    names the expiry. The report is written after the scenarios ran, so the
    per-scenario ``home_isolated`` snapshot never sees the report file.
    """
    if mode not in report.REPORT_PATH_NAMES:
        raise ScenarioError(
            "unknown suite {!r}; accepted: {}".format(
                mode, ", ".join(sorted(report.REPORT_PATH_NAMES))
            )
        )
    directory = Path(
        scenario_dir or (default_repo_root() / "bench" / "chaos" / "scenarios")
    )
    specs = [load_scenario(path) for path in sorted(directory.glob("*.json"))]
    if not specs:
        raise ScenarioError("no scenario files found in {}".format(directory))
    if mode == "pr-subset":
        by_name = {spec["name"]: spec for spec in specs}
        missing = [name for name in report.PR_SUBSET if name not in by_name]
        if missing:
            raise ScenarioError(
                "the pr-subset scenarios are missing: {}".format(", ".join(missing))
            )
        specs = [by_name[name] for name in report.PR_SUBSET]
    rows = []
    exit_code = 0
    for spec in specs:
        started = time.monotonic()
        quarantine = spec.get("quarantine")
        if quarantine and report.quarantine_expired(quarantine, today=today):
            rows.append(
                {
                    "scenario": spec["name"],
                    "fault": spec["fault"],
                    "invariant": ",".join(spec["invariants"]),
                    "result": "fail",
                    "recovery_ms": round((time.monotonic() - started) * 1000.0, 3),
                    "quarantine": dict(quarantine),
                    "detail": "quarantine expired on {} (owner {})".format(
                        quarantine["expires"], quarantine["owner"]
                    ),
                }
            )
            exit_code = max(exit_code, 4)
            continue
        if quarantine:
            rows.append(
                {
                    "scenario": spec["name"],
                    "fault": spec["fault"],
                    "invariant": ",".join(spec["invariants"]),
                    "result": "quarantined",
                    "recovery_ms": round((time.monotonic() - started) * 1000.0, 3),
                    "quarantine": dict(quarantine),
                    "detail": "quarantined owner={} expires={}".format(
                        quarantine["owner"], quarantine["expires"]
                    ),
                }
            )
            continue
        outcome = run_scenario(spec, timeout=timeout, repo_root=repo_root)
        row = report.row_from_outcome(outcome)
        if (
            outcome.result == "fail"
            and spec.get("expect") == "fail"
            and outcome.reason == spec.get("expect_reason")
        ):
            # The fault the scenario declared happened and every invariant
            # held; at the gate level that scenario passed.
            row["result"] = "pass"
            row["detail"] = "expected {}: {}".format(outcome.reason, outcome.detail)
            rows.append(row)
            continue
        if outcome.detail:
            row["detail"] = outcome.detail
        rows.append(row)
        if outcome.result == "fail":
            exit_code = max(exit_code, 4)
        elif outcome.result == "unsupported":
            exit_code = max(exit_code, 3)
    path = Path(report_path) if report_path else (
        default_repo_root() / "bench" / report.REPORT_PATH_NAMES[mode]
    )
    report.write_report(path, mode, rows, FAULTS)
    return exit_code, rows, path


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python3 -m tests.chaos.harness",
        description="Run one chaos scenario and print its record as JSON.",
    )
    parser.add_argument("scenario", nargs="?", help="path to a scenario JSON file")
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="seconds the scenario body may run before the home is kept",
    )
    parser.add_argument(
        "--suite",
        choices=sorted(report.REPORT_PATH_NAMES),
        default=None,
        help="run the pr-subset or nightly suite and write a recovery report",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="path of the recovery report (default: bench/recovery-report-<suite>.json)",
    )
    parser.add_argument(
        "--verify-report",
        default=None,
        help="read and validate an existing recovery report; exit 2 on an unknown fault",
    )
    parser.add_argument("--repo-root", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.verify_report:
        try:
            report.load_report(args.verify_report, FAULTS)
        except report.ReportError as exc:
            sys.stderr.write("harness: {}\n".format(exc))
            return 2
        return 0
    if not _enabled():
        sys.stderr.write(
            "{} is unset: the chaos hooks would be no-ops, so the runner refuses "
            "to start; set {}=1 to inject\n".format(ENV_FLAG, ENV_FLAG)
        )
        return 2
    if args.suite:
        if args.scenario:
            sys.stderr.write("harness: pass a scenario or --suite, not both\n")
            return 2
        try:
            exit_code, rows, path = run_suite(
                args.suite,
                report_path=args.report,
                repo_root=args.repo_root,
                timeout=args.timeout,
            )
        except report.ReportError as exc:
            sys.stderr.write("harness: {}\n".format(exc))
            return 5
        except ScenarioError as exc:
            sys.stderr.write("harness: {}\n".format(exc))
            return 2
        print(
            json.dumps(
                {
                    "mode": args.suite,
                    "report": str(path),
                    "rows": len(rows),
                    "exit": exit_code,
                },
                sort_keys=True,
            )
        )
        return exit_code
    if not args.scenario:
        sys.stderr.write("harness: a scenario path or --suite is required\n")
        return 2
    try:
        spec = load_scenario(args.scenario)
    except ScenarioError as exc:
        sys.stderr.write("harness: {}\n".format(exc))
        return 2
    outcome = run_scenario(spec, timeout=args.timeout, repo_root=args.repo_root)
    print(json.dumps(outcome.record(), sort_keys=True))
    return outcome.exit_code


if __name__ == "__main__":
    sys.exit(main())

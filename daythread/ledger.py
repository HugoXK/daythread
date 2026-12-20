"""Append-only events and a hash-chained run ledger."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, cast
from uuid import uuid4

from .db import canonical, json_load, row_to_dict, utc_now
from .errors import FencingRejectedError

CHECKPOINT_FORMAT = "daythread.ledger.checkpoint.v1"
PROOF_FORMAT = "daythread.ledger.proof.v1"
ANCHOR_FORMAT = "daythread.ledger.anchor.v1"
SENSITIVE_SCAN_FORMAT = "daythread.ledger.sensitive-scan.v1"
_SENSITIVE_SENSITIVITIES = ("health", "secret")
DEFAULT_CHECKPOINT_EVERY = 256
LEDGER_KEY_ENV = "DAYTHREAD_LEDGER_KEY"
SIGNATURE_PREFIX = "hmac-sha256:"
_CAPTURE = threading.local()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _has_checkpoint_table(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='ledger_checkpoints'"
    ).fetchone()
    return row is not None


def _require_checkpoint_table(conn: sqlite3.Connection) -> None:
    """Fail with a structured error on a database that is not at v19 yet."""
    if not _has_checkpoint_table(conn):
        raise LedgerProofError(
            "this database has no ledger_checkpoints table (migration v19 has "
            "not run); run `dt migrate` before using --checkpoint, --proof or "
            "--anchor"
        )


_EVENT_LOCK = threading.RLock()


@contextlib.contextmanager
def event_append_lock() -> Iterator[None]:
    """Serialise the ``events`` chain: read last hash -> insert -> commit.

    ``events`` is a single linked list with no database-level successor guard
    (``audit`` has one, ``events`` does not), so two threads that read the same
    last hash and then insert both forked it: four parallel ``memory.remember``
    steps forked the chain in 17 of 20 runs.  One process-wide lock, held
    across the caller's commit, keeps the chain linear.

    ``append_event(commit=True)`` takes this lock itself.  A caller passing
    ``commit=False`` owns the transaction, so it must hold this lock until its
    own commit (``memory.add_fact`` and the conflict resolver do); otherwise the
    commit lands outside the critical section and another thread can read the
    same last hash in between.
    """
    with _EVENT_LOCK:
        yield


def append_event(
    conn: sqlite3.Connection,
    source: str,
    kind: str,
    payload: Dict[str, Any],
    taint: str = "trusted",
    commit: bool = True,
) -> Dict[str, Any]:
    """Append an event to the global event chain.

    ``commit=False`` lets a caller keep the append inside its own transaction
    (a conflict resolution must not leave a ledger event for a rolled-back
    change); the public default is unchanged.
    """
    with _EVENT_LOCK:
        ts = utc_now()
        last = conn.execute(
            "SELECT hash FROM events ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["hash"] if last else ""
        body = {
            "ts": ts,
            "source": source,
            "type": kind,
            "payload": payload,
            "taint": taint,
            "prev_hash": prev_hash,
        }
        event_hash = _sha256(canonical(body))
        event_id = uuid4().hex
        conn.execute(
            """
            INSERT INTO events(id, ts, source, type, payload, taint, prev_hash, hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                ts,
                source,
                kind,
                canonical(payload),
                taint,
                prev_hash,
                event_hash,
            ),
        )
        if commit:
            conn.commit()
        return {
            "id": event_id,
            "ts": ts,
            "source": source,
            "type": kind,
            "taint": taint,
            "prev_hash": prev_hash,
            "hash": event_hash,
        }


def scan_sensitive_events(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Read-only SELECT scan of ``events`` in ``rowid`` order, returning ids,
    timestamps, sensitivities and counts only; any ``health``/``secret``
    ``fact.added`` value other than the exact redaction placeholder is plaintext."""
    counts = dict(scanned_events=0, fact_added_events=0, sensitive_events=0,
                  redacted_events=0, plaintext_events=0, malformed_events=0)
    findings, malformed_ids = [], []
    for event_id, ts, kind, payload in conn.execute("SELECT id, ts, type, payload FROM events ORDER BY rowid"):
        counts["scanned_events"] += 1
        if kind != "fact.added":
            continue
        counts["fact_added_events"] += 1
        try:
            body = json.loads(payload)
        except (TypeError, ValueError):
            body = None
        if not isinstance(body, dict):
            counts["malformed_events"] += 1
            malformed_ids.append({"event_id": event_id, "ts": ts})
            continue
        sensitivity = body.get("sensitivity")
        if sensitivity not in _SENSITIVE_SENSITIVITIES:
            continue
        counts["sensitive_events"] += 1
        if body.get("value") != "[redacted: sensitivity={}]".format(sensitivity):
            counts["plaintext_events"] += 1
            findings.append({"event_id": event_id, "ts": ts, "sensitivity": sensitivity})
        else:
            counts["redacted_events"] += 1
    return {"format": SENSITIVE_SCAN_FORMAT, **counts, "findings": findings, "malformed_ids": malformed_ids,
            "clean": counts["plaintext_events"] == 0 and counts["malformed_events"] == 0}


@contextlib.contextmanager
def capture_appends() -> Iterator[List[Dict[str, Any]]]:
    """Collect :func:`append_step` calls on this thread instead of writing them.

    The parallel scheduler runs steps on worker connections, but the ledger is
    a single hash chain: a worker must not append to it.  Each worker records
    its events here, and the scheduler replays them on the owning connection in
    canonical step order.  Nested captures restore the outer collector.
    """
    previous = getattr(_CAPTURE, "events", None)
    events: List[Dict[str, Any]] = []
    _CAPTURE.events = events
    try:
        yield events
    finally:
        _CAPTURE.events = previous


def append_step(
    conn: sqlite3.Connection,
    run_id: str,
    kind: str,
    payload: Dict[str, Any],
    fencing_token: Optional[int] = None,
    checkpoint_every: Optional[int] = DEFAULT_CHECKPOINT_EVERY,
) -> Dict[str, Any]:
    """Append a step to a run's hash chain.

    When ``fencing_token`` is given the insert is conditional on the run still
    carrying that token, in the same statement that writes the row.  A claim
    that took the run over has already bumped the token, so a stale executor's
    append inserts nothing and raises :class:`FencingRejectedError` instead of
    forking the chain.

    Once the steps appended since the last checkpoint reach
    ``checkpoint_every``, the append closes a Merkle checkpoint right after its
    own commit, not inside that transaction: the window is recomputed from the
    last covered ``seq``, so a crash between the two leaves the step stored and
    the window open rather than half-folded (``None`` disables the in-band
    checkpoint, and a database without the v19 table skips it).
    """
    captured = getattr(_CAPTURE, "events", None)
    if captured is not None:
        # A worker step under the parallel scheduler: keep its order, write
        # nothing on this connection.  The scheduler replays these events.
        captured.append({"kind": kind, "payload": dict(payload)})
        return {
            "id": "",
            "run_id": run_id,
            "seq": -1,
            "kind": kind,
            "payload": payload,
            "prev_hash": "",
            "hash": "",
            "created_at": "",
            "captured": True,
        }
    created_at = utc_now()
    last = conn.execute(
        "SELECT seq, hash FROM run_steps WHERE run_id = ? ORDER BY seq DESC LIMIT 1",
        (run_id,),
    ).fetchone()
    seq = 0 if last is None else int(last["seq"]) + 1
    prev_hash = "" if last is None else last["hash"]
    body = {
        "run_id": run_id,
        "seq": seq,
        "kind": kind,
        "payload": payload,
        "prev_hash": prev_hash,
        "created_at": created_at,
    }
    step_hash = _sha256(canonical(body))
    step_id = uuid4().hex
    values = (
        step_id,
        run_id,
        seq,
        kind,
        canonical(payload),
        prev_hash,
        step_hash,
        created_at,
    )
    if fencing_token is None:
        conn.execute(
            """
            INSERT INTO run_steps(id, run_id, seq, kind, payload, prev_hash, hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            values,
        )
    else:
        cursor = conn.execute(
            """
            INSERT INTO run_steps(id, run_id, seq, kind, payload, prev_hash, hash, created_at)
            SELECT ?, ?, ?, ?, ?, ?, ?, ?
            WHERE EXISTS (
                SELECT 1 FROM runs WHERE id = ? AND fencing_token = ?
            )
            """,
            values + (run_id, int(fencing_token)),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            raise FencingRejectedError(
                "run {} refused a ledger step from stale fencing token {}".format(
                    run_id, fencing_token
                )
            )
    conn.commit()
    interval = int(checkpoint_every) if checkpoint_every else 0
    if interval > 0 and _has_checkpoint_table(conn):
        # In-band checkpoint: close a window once the steps since the last one
        # reach the interval, so a long run stays provable at every boundary
        # even if the process dies before completion.  Measuring from the last
        # covered seq (not from seq 0) keeps the window full after a resumed or
        # completed-then-extended run, where an absolute multiple would skip it.
        existing = list_checkpoints(conn, run_id)
        covered = int(existing[-1]["end_seq"]) if existing else -1
        if seq - covered >= interval:
            checkpoint_run(conn, run_id, every=interval, final=False)
    return {
        "id": step_id,
        "run_id": run_id,
        "seq": seq,
        "kind": kind,
        "payload": payload,
        "prev_hash": prev_hash,
        "hash": step_hash,
        "created_at": created_at,
    }


def get_steps(conn: sqlite3.Connection, run_id: str) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM run_steps WHERE run_id = ? ORDER BY seq ASC", (run_id,)
    ).fetchall()
    steps = []
    for row in rows:
        item = row_to_dict(row)
        item["payload"] = json_load(item["payload"])
        steps.append(item)
    return steps


def verify_run(conn: sqlite3.Connection, run_id: str) -> Tuple[bool, List[str]]:
    """Recompute the chain; returns (ok, errors)."""
    detailed = verify_run_detailed(conn, run_id)
    return detailed["ok"], detailed["errors"]


def last_executed_step(conn: sqlite3.Connection, run_id: str) -> Dict[str, Any]:
    row = conn.execute(
        """
        SELECT * FROM run_steps
        WHERE run_id = ? AND kind = 'executed'
        ORDER BY seq DESC LIMIT 1
        """,
        (run_id,),
    ).fetchone()
    if row is None:
        return {}
    item = row_to_dict(row)
    item["payload"] = json_load(item["payload"])
    return item


# ---------------------------------------------------------------------------
# Merkle checkpoints (#55)
#
# The linear chain stays authoritative: a leaf hash *is* the step hash the
# `run_steps` row already stores, i.e. sha256 over the canonical step body
# (run_id, seq, kind, payload, prev_hash, created_at).  A checkpoint commits to
# a contiguous seq window with a Merkle root, so one step can be proven without
# shipping the rows in between.  Inner nodes hash the concatenated hex digests
# of their children; an odd node is promoted unchanged (never duplicated).
# ---------------------------------------------------------------------------


class LedgerProofError(ValueError):
    """A checkpoint, proof, or anchor could not be built or verified."""


def step_leaf_body(step: Dict[str, Any]) -> Dict[str, Any]:
    """Canonical step body, identical to the one the chain hashes."""
    payload = step["payload"]
    if isinstance(payload, str):
        payload = json_load(payload)
    return {
        "run_id": step["run_id"],
        "seq": int(step["seq"]),
        "kind": step["kind"],
        "payload": payload,
        "prev_hash": step["prev_hash"],
        "created_at": step["created_at"],
    }


def leaf_hash(step: Dict[str, Any]) -> str:
    """Leaf hash of a step: the chain hash, so chain and tree cannot disagree."""
    stored = step.get("hash")
    if isinstance(stored, str) and stored:
        return stored
    return _sha256(canonical(step_leaf_body(step)))


def recomputed_hash(step: Dict[str, Any]) -> str:
    """Hash of the body as it reads now, ignoring any stored ``hash`` column."""
    return _sha256(canonical(step_leaf_body(step)))


def refuse_tampered_window(
    run_id: str, window: List[Dict[str, Any]]
) -> None:
    """Fail closed when a folded row's body no longer matches its ``hash``.

    The chain's ``hash`` column is only as good as the row it sits in: a
    payload edit that leaves ``hash`` untouched would otherwise fold into a
    fresh, correctly signed root, and a proof over that window would print
    ``OK``.  Recomputing the body closes that gap wherever a window is folded
    or verified.
    """
    for step in window:
        stored = step.get("hash")
        if not isinstance(stored, str) or not stored:
            raise LedgerProofError(
                "step {} of run {} has no stored hash".format(step["seq"], run_id)
            )
        actual = recomputed_hash(step)
        if actual != stored:
            raise LedgerProofError(
                "step {} of run {} does not match its stored hash; refusing to "
                "fold a tampered window".format(step["seq"], run_id)
            )


def inner_hash(left: str, right: str) -> str:
    if not isinstance(left, str) or not isinstance(right, str):
        raise LedgerProofError("merkle nodes must be hex digests")
    return _sha256(left + right)


def merkle_levels(leaves: List[str]) -> List[List[str]]:
    """Build every level; a lone node is promoted instead of being duplicated."""
    if not leaves:
        return []
    levels: List[List[str]] = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        parent: List[str] = []
        for index in range(0, len(current), 2):
            if index + 1 < len(current):
                parent.append(inner_hash(current[index], current[index + 1]))
            else:
                parent.append(current[index])
        levels.append(parent)
    return levels


def merkle_root(leaves: List[str]) -> str:
    levels = merkle_levels(leaves)
    return levels[-1][0] if levels else ""


def merkle_siblings(leaves: List[str], index: int) -> List[Dict[str, str]]:
    if not leaves:
        raise LedgerProofError("cannot prove a leaf of an empty tree")
    if index < 0 or index >= len(leaves):
        raise LedgerProofError(
            "leaf index {} out of range for {} leaves".format(index, len(leaves))
        )
    siblings: List[Dict[str, str]] = []
    position = index
    levels = merkle_levels(leaves)
    for level in levels[:-1]:
        if position % 2 == 1:
            siblings.append({"position": "left", "hash": level[position - 1]})
        elif position + 1 < len(level):
            siblings.append({"position": "right", "hash": level[position + 1]})
        position //= 2
    return siblings


def verify_inclusion(leaf: str, siblings: Any, root: str) -> bool:
    if not isinstance(leaf, str) or not isinstance(root, str):
        return False
    if siblings is None:
        siblings = []
    if not isinstance(siblings, list):
        return False
    current = leaf
    for sibling in siblings:
        if not isinstance(sibling, dict):
            return False
        side = sibling.get("position")
        digest = sibling.get("hash")
        if not isinstance(digest, str):
            return False
        if side == "left":
            current = inner_hash(digest, current)
        elif side == "right":
            current = inner_hash(current, digest)
        else:
            return False
    return current == root


def sibling_path_positions(index: int, leaf_count: int) -> List[str]:
    """Sibling sides on the path of leaf ``index`` under odd-node promotion.

    This is the same walk :func:`merkle_siblings` makes, but from the claimed
    index alone: a verifier that does not hold the window can still rebuild the
    expected path and refuse labels that describe some other leaf.
    """
    if leaf_count < 1:
        raise LedgerProofError("cannot walk the path of an empty tree")
    if index < 0 or index >= leaf_count:
        raise LedgerProofError(
            "leaf index {} out of range for {} leaves".format(index, leaf_count)
        )
    positions: List[str] = []
    position = index
    count = leaf_count
    while count > 1:
        if position % 2 == 1:
            positions.append("left")
        elif position + 1 < count:
            positions.append("right")
        position //= 2
        count = (count + 1) // 2
    return positions


def proof_path_error(
    siblings: Any, index: int, leaf_count: int
) -> Optional[str]:
    """Name the mismatch when the sibling labels are not ``index``'s path."""
    try:
        expected = sibling_path_positions(index, leaf_count)
    except LedgerProofError as exc:
        return str(exc)
    if not isinstance(siblings, list):
        return "proof.siblings must be a list"
    if len(siblings) != len(expected):
        return (
            "proof has {} sibling(s), but index {} of a {}-leaf window has {}"
        ).format(len(siblings), index, leaf_count, len(expected))
    for depth, (want, sibling) in enumerate(zip(expected, siblings)):
        if not isinstance(sibling, dict):
            return "proof sibling {} is not an object".format(depth)
        got = sibling.get("position")
        if got != want:
            return (
                "proof sibling {} is marked {!r}, but index {} of this window "
                "expects {!r}".format(depth, got, index, want)
            )
    return None


def anchor_entry(
    anchor: Any, checkpoint_id: str, root_hash: str
) -> Optional[Dict[str, Any]]:
    """The anchor entry a proof claims, or ``None`` when it is not anchored."""
    if not isinstance(anchor, dict):
        return None
    for entry in anchor.get("checkpoints") or []:
        if not isinstance(entry, dict):
            continue
        if (
            entry.get("checkpoint_id") == checkpoint_id
            and entry.get("root_hash") == root_hash
        ):
            return entry
    return None


def anchored_path_error(
    entry: Optional[Dict[str, Any]], seq: int, siblings: Any
) -> Optional[str]:
    """Check a proof's sibling path against the window of its anchored entry.

    Offline verification has no rows to compare the leaf with, so the leaf's
    position must come from the anchor: ``index = seq - entry.start_seq``.  A
    proof whose ``seq`` was relabelled inside the window would otherwise carry
    a valid root for the wrong step and print ``OK``.
    """
    if not isinstance(entry, dict):
        return "the proof claims an anchor entry that is no longer present"
    start = entry.get("start_seq")
    end = entry.get("end_seq")
    if not isinstance(start, int) or not isinstance(end, int):
        return "anchored entry has no integer start_seq/end_seq window"
    if not start <= seq <= end:
        return "anchor entry window {}-{} does not cover step {}".format(
            start, end, seq
        )
    return proof_path_error(siblings, seq - start, end - start + 1)


def resolve_ledger_key(key: Optional[str] = None) -> Optional[str]:
    """Device key for checkpoint signatures and anchors, never logged."""
    if key:
        return key
    value = os.environ.get(LEDGER_KEY_ENV, "")
    return value or None


def _sign(key: str, message: str) -> str:
    digest = hmac.new(
        key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return SIGNATURE_PREFIX + digest


def sign_checkpoint(checkpoint_digest: str, key: str) -> str:
    return _sign(key, checkpoint_digest)


def verify_checkpoint_signature(
    checkpoint_digest: str, signature: str, key: str
) -> bool:
    if not signature or not key or not signature.startswith(SIGNATURE_PREFIX):
        return False
    return hmac.compare_digest(signature, _sign(key, checkpoint_digest))


def checkpoint_body(
    run_id: str,
    start_seq: int,
    end_seq: int,
    root_hash: str,
    prev_checkpoint_hash: str,
) -> Dict[str, Any]:
    return {
        "format": CHECKPOINT_FORMAT,
        "run_id": run_id,
        "start_seq": int(start_seq),
        "end_seq": int(end_seq),
        "root_hash": root_hash,
        "prev_checkpoint_hash": prev_checkpoint_hash,
    }


def checkpoint_digest(checkpoint: Dict[str, Any]) -> str:
    return _sha256(
        canonical(
            checkpoint_body(
                checkpoint["run_id"],
                checkpoint["start_seq"],
                checkpoint["end_seq"],
                checkpoint["root_hash"],
                checkpoint["prev_checkpoint_hash"],
            )
        )
    )


def list_checkpoints(conn: sqlite3.Connection, run_id: str) -> List[Dict[str, Any]]:
    """Stored checkpoints for a run; empty on a database without the v19 table."""
    if not _has_checkpoint_table(conn):
        return []
    rows = conn.execute(
        "SELECT * FROM ledger_checkpoints WHERE run_id = ? ORDER BY end_seq ASC",
        (run_id,),
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def create_checkpoint(
    conn: sqlite3.Connection,
    run_id: str,
    start_seq: int,
    end_seq: int,
    key: Optional[str] = None,
    steps: Optional[List[Dict[str, Any]]] = None,
    commit: bool = True,
) -> Dict[str, Any]:
    """Checkpoint the contiguous window ``start_seq..end_seq`` of one run."""
    _require_checkpoint_table(conn)
    start_seq = int(start_seq)
    end_seq = int(end_seq)
    if end_seq < start_seq:
        raise LedgerProofError(
            "checkpoint window {}-{} is empty".format(start_seq, end_seq)
        )
    window = [
        step
        for step in (steps if steps is not None else get_steps(conn, run_id))
        if start_seq <= int(step["seq"]) <= end_seq
    ]
    window.sort(key=lambda step: int(step["seq"]))
    if [int(step["seq"]) for step in window] != list(range(start_seq, end_seq + 1)):
        raise LedgerProofError(
            "checkpoint window {}-{} is not a contiguous step range".format(
                start_seq, end_seq
            )
        )
    refuse_tampered_window(run_id, window)
    previous = list_checkpoints(conn, run_id)
    if previous:
        gap = int(previous[-1]["end_seq"])
        if start_seq != gap + 1:
            raise LedgerProofError(
                "checkpoint must continue at seq {}, got {}".format(gap + 1, start_seq)
            )
        prev_checkpoint_hash = checkpoint_digest(previous[-1])
    else:
        if start_seq != 0:
            raise LedgerProofError(
                "first checkpoint must start at seq 0, got {}".format(start_seq)
            )
        prev_checkpoint_hash = ""
    root_hash = merkle_root([leaf_hash(step) for step in window])
    digest = _sha256(
        canonical(
            checkpoint_body(
                run_id, start_seq, end_seq, root_hash, prev_checkpoint_hash
            )
        )
    )
    resolved = resolve_ledger_key(key)
    signature = sign_checkpoint(digest, resolved) if resolved else ""
    checkpoint_id = uuid4().hex
    created_at = utc_now()
    conn.execute(
        """
        INSERT INTO ledger_checkpoints(
            id, run_id, start_seq, end_seq, root_hash,
            prev_checkpoint_hash, signature, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            checkpoint_id,
            run_id,
            start_seq,
            end_seq,
            root_hash,
            prev_checkpoint_hash,
            signature,
            created_at,
        ),
    )
    if commit:
        conn.commit()
    return {
        "id": checkpoint_id,
        "run_id": run_id,
        "start_seq": start_seq,
        "end_seq": end_seq,
        "root_hash": root_hash,
        "prev_checkpoint_hash": prev_checkpoint_hash,
        "signature": signature,
        "created_at": created_at,
    }


def checkpoint_run(
    conn: sqlite3.Connection,
    run_id: str,
    every: int = DEFAULT_CHECKPOINT_EVERY,
    key: Optional[str] = None,
    final: bool = True,
) -> List[Dict[str, Any]]:
    """Create the missing checkpoints, one per ``every`` steps.

    ``final=True`` also checkpoints a trailing partial window (completion);
    ``final=False`` keeps the last partial window open for the next append.
    """
    _require_checkpoint_table(conn)
    if int(every) < 1:
        raise LedgerProofError("checkpoint interval must be >= 1")
    every = int(every)
    steps = get_steps(conn, run_id)
    created: List[Dict[str, Any]] = []
    if not steps:
        return created
    existing = list_checkpoints(conn, run_id)
    covered = int(existing[-1]["end_seq"]) if existing else -1
    pending = [step for step in steps if int(step["seq"]) > covered]
    index = 0
    while index < len(pending):
        chunk = pending[index : index + every]
        if len(chunk) < every and not final:
            break
        created.append(
            create_checkpoint(
                conn,
                run_id,
                int(chunk[0]["seq"]),
                int(chunk[-1]["seq"]),
                key=key,
                steps=chunk,
            )
        )
        index += every
    return created


def checkpoint_for_seq(
    conn: sqlite3.Connection, run_id: str, seq: int
) -> Optional[Dict[str, Any]]:
    """The checkpoint covering ``seq``; ``None`` on a database below v19."""
    if not _has_checkpoint_table(conn):
        return None
    row = conn.execute(
        """
        SELECT * FROM ledger_checkpoints
        WHERE run_id = ? AND start_seq <= ? AND end_seq >= ?
        ORDER BY end_seq ASC LIMIT 1
        """,
        (run_id, int(seq), int(seq)),
    ).fetchone()
    return row_to_dict(row) if row is not None else None


def get_steps_between(
    conn: sqlite3.Connection, run_id: str, start_seq: int, end_seq: int
) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM run_steps WHERE run_id = ? AND seq BETWEEN ? AND ? "
        "ORDER BY seq ASC",
        (run_id, int(start_seq), int(end_seq)),
    ).fetchall()
    steps = []
    for row in rows:
        item = row_to_dict(row)
        item["payload"] = json_load(item["payload"])
        steps.append(item)
    return steps


def build_proof(
    conn: sqlite3.Connection,
    run_id: str,
    seq: int,
    key: Optional[str] = None,
    create: bool = True,
) -> Dict[str, Any]:
    """Portable inclusion proof for one step, format ``...proof.v1``."""
    _require_checkpoint_table(conn)
    seq = int(seq)
    row = conn.execute(
        "SELECT 1 FROM run_steps WHERE run_id = ? AND seq = ?", (run_id, seq)
    ).fetchone()
    if row is None:
        raise LedgerProofError("run {} has no step {}".format(run_id, seq))
    checkpoint = checkpoint_for_seq(conn, run_id, seq)
    if checkpoint is None and create:
        checkpoint_run(conn, run_id, key=key, final=True)
        checkpoint = checkpoint_for_seq(conn, run_id, seq)
    if checkpoint is None:
        raise LedgerProofError(
            "no checkpoint covers run {} step {}".format(run_id, seq)
        )
    start = int(checkpoint["start_seq"])
    end = int(checkpoint["end_seq"])
    window = get_steps_between(conn, run_id, start, end)
    if [int(step["seq"]) for step in window] != list(range(start, end + 1)):
        raise LedgerProofError(
            "checkpoint {} window {}-{} is missing stored steps".format(
                checkpoint["id"], start, end
            )
        )
    refuse_tampered_window(run_id, window)
    leaves = [leaf_hash(step) for step in window]
    index = seq - start
    if merkle_root(leaves) != checkpoint["root_hash"]:
        raise LedgerProofError(
            "checkpoint {} root does not match its stored steps".format(
                checkpoint["id"]
            )
        )
    return {
        "format": PROOF_FORMAT,
        "run_id": run_id,
        "seq": seq,
        "leaf_hash": leaves[index],
        "siblings": merkle_siblings(leaves, index),
        "root_hash": checkpoint["root_hash"],
        "checkpoint_id": checkpoint["id"],
        "signature": checkpoint["signature"],
    }


def verify_proof(
    proof: Any,
    conn: Optional[sqlite3.Connection] = None,
    anchor: Optional[Dict[str, Any]] = None,
    key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify an inclusion proof; never raises on malformed input.

    With ``conn`` the leaf is compared against the stored row and checkpoint.
    Without it, an ``anchor`` file is the only authority: the proof's sibling
    labels must walk the binary path of ``seq - entry.start_seq`` inside the
    anchored window, so a relabelled ``seq`` fails as ``anchor-mismatch``.
    """
    resolved = resolve_ledger_key(key)
    result: Dict[str, Any] = {
        "ok": False,
        "format": None,
        "run_id": None,
        "seq": None,
        "checkpoint_id": None,
        "anchored": "unanchored",
        "signature": "none",
        "errors": [],
    }
    if not isinstance(proof, dict):
        result["errors"].append("proof is not a JSON object")
        return result
    result["format"] = proof.get("format")
    if result["format"] != PROOF_FORMAT:
        result["errors"].append(
            "unsupported proof format: {!r}".format(result["format"])
        )
        return result
    run_id = proof.get("run_id")
    seq = proof.get("seq")
    leaf = proof.get("leaf_hash")
    root = proof.get("root_hash")
    siblings = proof.get("siblings")
    checkpoint_id = proof.get("checkpoint_id")
    result["run_id"] = run_id
    result["seq"] = seq
    result["checkpoint_id"] = checkpoint_id
    if not isinstance(run_id, str) or not run_id:
        result["errors"].append("proof.run_id must be a non-empty string")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        result["errors"].append("proof.seq must be a non-negative integer")
    if not isinstance(leaf, str) or not leaf:
        result["errors"].append("proof.leaf_hash must be a non-empty string")
    if not isinstance(root, str) or not root:
        result["errors"].append("proof.root_hash must be a non-empty string")
    if siblings is not None and not isinstance(siblings, list):
        result["errors"].append("proof.siblings must be a list")
    if not isinstance(checkpoint_id, str) or not checkpoint_id:
        result["errors"].append("proof.checkpoint_id must be a non-empty string")
    if result["errors"]:
        return result
    # The field checks above have already returned for a wrong type; naming the
    # narrowed types here keeps the checks below typed for the static gate.
    leaf = cast(str, leaf)
    root = cast(str, root)
    checkpoint_id = cast(str, checkpoint_id)
    seq = cast(int, seq)
    if not verify_inclusion(leaf, siblings or [], root):
        result["errors"].append(
            "proof root does not reconstruct from leaf and siblings"
        )
        return result
    if conn is not None:
        if not _has_checkpoint_table(conn):
            result["errors"].append(
                "this database has no ledger_checkpoints table (migration v19 "
                "has not run), so the named checkpoint cannot be checked"
            )
            return result
        row = conn.execute(
            "SELECT * FROM ledger_checkpoints WHERE id = ?", (checkpoint_id,)
        ).fetchone()
        if row is None:
            result["errors"].append("unknown checkpoint: {}".format(checkpoint_id))
            return result
        checkpoint = row_to_dict(row)
        if checkpoint["run_id"] != run_id:
            result["errors"].append(
                "proof run_id does not match checkpoint run_id"
            )
        if not (
            int(checkpoint["start_seq"]) <= seq <= int(checkpoint["end_seq"])
        ):
            result["errors"].append("checkpoint does not cover proof seq")
        if checkpoint["root_hash"] != root:
            result["errors"].append("checkpoint root does not match proof root")
        step_row = conn.execute(
            "SELECT * FROM run_steps WHERE run_id = ? AND seq = ?",
            (run_id, seq),
        ).fetchone()
        if step_row is None:
            result["errors"].append("no step is stored at that seq")
        else:
            step = row_to_dict(step_row)
            step["payload"] = json_load(step["payload"])
            if step.get("hash") != leaf:
                result["errors"].append(
                    "proof leaf does not match the step stored at that seq"
                )
            elif recomputed_hash(step) != leaf:
                result["errors"].append(
                    "step body does not match its stored hash at that seq"
                )
        if checkpoint["signature"]:
            if resolved:
                digest = checkpoint_digest(checkpoint)
                if not verify_checkpoint_signature(
                    digest, checkpoint["signature"], resolved
                ):
                    result["errors"].append("checkpoint signature is invalid")
                else:
                    result["signature"] = "valid"
            else:
                result["signature"] = "unverified-no-key"
        if result["errors"]:
            return result
    if anchor is not None:
        state = anchor_status(
            anchor, checkpoint_id, root, resolved, run_id=run_id, seq=seq
        )
        result["anchored"] = state
        if state == "anchor-tampered":
            result["errors"].append("anchor file failed its integrity check")
            return result
        if state == "anchor-mismatch":
            result["errors"].append(
                "anchor entry does not cover run {} step {}".format(run_id, seq)
            )
            return result
        if state == "anchored":
            # Offline there are no rows to compare the leaf with, so the anchor
            # fixes the leaf's index: seq - entry.start_seq.  The sibling labels
            # must reproduce that index's binary path, or a proof relabelled to
            # another step inside the window would still print OK.
            path_error = anchored_path_error(
                anchor_entry(anchor, checkpoint_id, root), seq, siblings or []
            )
            if path_error is not None:
                result["anchored"] = "anchor-mismatch"
                result["errors"].append(path_error)
                return result
    result["ok"] = True
    return result


def verify_run_detailed(
    conn: sqlite3.Connection, run_id: str
) -> Dict[str, Any]:
    """Recompute the chain and localize the first bad step."""
    errors: List[str] = []
    first_bad: Optional[Dict[str, Any]] = None
    steps = get_steps(conn, run_id)
    prev = ""
    for step in steps:
        if step["prev_hash"] != prev:
            errors.append(
                "step {}: prev_hash mismatch (expected {}, got {})".format(
                    step["seq"], prev, step["prev_hash"]
                )
            )
            if first_bad is None:
                first_bad = {
                    "seq": int(step["seq"]),
                    "kind": "prev_hash",
                    "expected": prev,
                    "actual": step["prev_hash"],
                }
        expected = _sha256(canonical(step_leaf_body(step)))
        if expected != step["hash"]:
            errors.append(
                "step {}: hash mismatch (expected {}, got {})".format(
                    step["seq"], expected, step["hash"]
                )
            )
            if first_bad is None:
                first_bad = {
                    "seq": int(step["seq"]),
                    "kind": "hash",
                    "expected": expected,
                    "actual": step["hash"],
                }
        prev = step["hash"]
    if first_bad is not None:
        # #407: this is the single detection point, so every caller (CLI verify,
        # undo, compensate, connector undo, receipt) leaves one durable row and
        # feeds the auto-freeze counter.  The row is deduped per run and first
        # bad step.  A freeze-state fault still refuses the verdict, but as the
        # documented proof error callers already handle, not a bare RuntimeError.
        from . import controls

        try:
            controls.record_ledger_tamper(conn, run_id, first_bad)
        except controls.ControlStateUnavailable as exc:
            raise LedgerProofError(
                "tamper detected at step {} but the auto-freeze state is "
                "unreadable: {}".format(first_bad["seq"], exc)
            ) from exc
    return {
        "ok": not errors,
        "errors": errors,
        "first_bad": first_bad,
        "steps": len(steps),
    }


def anchor_path(home: Any) -> Path:
    return Path(home) / "ledger-anchor.json"


def build_anchor(
    conn: sqlite3.Connection,
    key: Optional[str] = None,
    run_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    _require_checkpoint_table(conn)
    resolved = resolve_ledger_key(key)
    if not resolved:
        raise LedgerProofError(
            "an anchor needs a device key ({} or explicit key)".format(
                LEDGER_KEY_ENV
            )
        )
    if run_ids is None:
        rows = conn.execute(
            "SELECT * FROM ledger_checkpoints ORDER BY run_id, end_seq"
        ).fetchall()
    else:
        rows = []
        for run_id in run_ids:
            rows.extend(
                conn.execute(
                    "SELECT * FROM ledger_checkpoints WHERE run_id = ? "
                    "ORDER BY end_seq",
                    (run_id,),
                ).fetchall()
            )
    checkpoints = [
        {
            "checkpoint_id": row["id"],
            "run_id": row["run_id"],
            "start_seq": row["start_seq"],
            "end_seq": row["end_seq"],
            "root_hash": row["root_hash"],
            "signature": row["signature"],
        }
        for row in rows
    ]
    body = {
        "format": ANCHOR_FORMAT,
        "updated_at": utc_now(),
        "checkpoints": checkpoints,
    }
    anchor = dict(body)
    anchor["hmac"] = _sign(resolved, canonical(body))
    return anchor


def write_anchor(
    path: Any,
    conn: sqlite3.Connection,
    key: Optional[str] = None,
    run_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Write the signed anchor atomically, mode 0600."""
    anchor = build_anchor(conn, key=key, run_ids=run_ids)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=str(target.parent), prefix=".ledger-anchor-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(anchor, handle, sort_keys=True, indent=2)
            handle.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return anchor


def load_anchor(path: Any) -> Dict[str, Any]:
    target = Path(path)
    try:
        with target.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise LedgerProofError("anchor file {}: {}".format(target, exc))
    except ValueError as exc:
        raise LedgerProofError(
            "anchor file {} is not valid JSON: {}".format(target, exc)
        )
    if not isinstance(data, dict):
        raise LedgerProofError("anchor file {} is not a JSON object".format(target))
    return data


def verify_anchor(anchor: Any, key: Optional[str] = None) -> bool:
    resolved = resolve_ledger_key(key)
    if not resolved or not isinstance(anchor, dict):
        return False
    if anchor.get("format") != ANCHOR_FORMAT:
        return False
    body = {
        "format": anchor.get("format"),
        "updated_at": anchor.get("updated_at"),
        "checkpoints": anchor.get("checkpoints"),
    }
    signature = anchor.get("hmac") or ""
    if not isinstance(signature, str):
        return False
    return hmac.compare_digest(signature, _sign(resolved, canonical(body)))


def anchor_status(
    anchor: Any,
    checkpoint_id: str,
    root_hash: str,
    key: Optional[str] = None,
    run_id: Optional[str] = None,
    seq: Optional[int] = None,
) -> str:
    """``anchored`` | ``unanchored`` | ``anchor-tampered`` | ``anchor-unverified``
    | ``anchor-mismatch``.

    ``run_id``/``seq`` bind the proof to the anchor entry, so a proof relabelled
    to another run or to a step outside the anchored window is reported as
    ``anchor-mismatch`` instead of ``anchored``.
    """
    if anchor is None:
        return "unanchored"
    if not isinstance(anchor, dict) or anchor.get("format") != ANCHOR_FORMAT:
        return "anchor-tampered"
    resolved = resolve_ledger_key(key)
    if not resolved:
        return "anchor-unverified"
    if not verify_anchor(anchor, resolved):
        return "anchor-tampered"
    entry = anchor_entry(anchor, checkpoint_id, root_hash)
    if entry is None:
        return "unanchored"
    entry_run = entry.get("run_id")
    if run_id is not None and entry_run != run_id:
        return "anchor-mismatch"
    if seq is not None:
        start = entry.get("start_seq")
        end = entry.get("end_seq")
        if not isinstance(start, int) or not isinstance(end, int):
            return "anchor-mismatch"
        if not start <= int(seq) <= end:
            return "anchor-mismatch"
    return "anchored"

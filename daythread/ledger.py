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


def checkpoint_signature(checkpoint: Dict[str, Any], key: Optional[str] = None) -> str:
    """Sign a checkpoint document; the inverse of the validator below."""
    resolved = resolve_ledger_key(key)
    if not resolved:
        raise LedgerProofError(
            "a checkpoint signature needs a device key ({} or an explicit key)".format(
                LEDGER_KEY_ENV
            )
        )
    if not isinstance(checkpoint, dict):
        raise LedgerProofError("checkpoint must be a JSON object")
    return sign_checkpoint(checkpoint_digest(checkpoint), resolved)


def _checkpoint_document(checkpoint: Any) -> Optional[Dict[str, Any]]:
    """The validated body of a checkpoint document, or ``None``.

    A document is the checkpoint body (``format``, ``run_id``, integer window,
    ``root_hash``, ``prev_checkpoint_hash``) plus its ``signature``. The body
    is rebuilt from exactly those fields and the signature is checked against
    the rebuilt digest, so a stray extra field neither widens nor narrows what
    is signed.
    """
    if not isinstance(checkpoint, dict):
        return None
    if checkpoint.get("format") != CHECKPOINT_FORMAT:
        return None
    run_id = checkpoint.get("run_id")
    root = checkpoint.get("root_hash")
    prev = checkpoint.get("prev_checkpoint_hash")
    if not isinstance(run_id, str) or not run_id:
        return None
    if not isinstance(root, str) or not root:
        return None
    if not isinstance(prev, str):
        return None
    window = []
    for field in ("start_seq", "end_seq"):
        value = checkpoint.get(field)
        if not isinstance(value, int) or isinstance(value, bool):
            return None
        window.append(value)
    if window[1] < window[0]:
        return None
    return {
        "format": CHECKPOINT_FORMAT,
        "run_id": run_id,
        "start_seq": window[0],
        "end_seq": window[1],
        "root_hash": root,
        "prev_checkpoint_hash": prev,
    }


def checkpoint_signature_valid(
    checkpoint: Any, key: Optional[str] = None
) -> bool:
    """True only when the document's own signature verifies; never raises.

    No key, a wrong key, a foreign format, a missing integer window, a missing
    ``prev_checkpoint_hash`` and any malformed value all return ``False`` --
    this function is the "no key, no claim" boundary, so it has no error path.
    """
    try:
        body = _checkpoint_document(checkpoint)
        if body is None:
            return False
        signature = checkpoint.get("signature")
        if not isinstance(signature, str) or not signature:
            return False
        return checkpoint_signature(checkpoint=body, key=key) == signature
    except Exception:  # noqa: BLE001 - a verifier must never raise on input
        return False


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
    document = checkpoint_body(
        run_id,
        start,
        end,
        checkpoint["root_hash"],
        checkpoint["prev_checkpoint_hash"],
    )
    document["signature"] = checkpoint["signature"]
    return {
        "format": PROOF_FORMAT,
        "run_id": run_id,
        "seq": seq,
        "leaf_hash": leaves[index],
        "siblings": merkle_siblings(leaves, index),
        "root_hash": checkpoint["root_hash"],
        "checkpoint_id": checkpoint["id"],
        "signature": checkpoint["signature"],
        # Additive field (#278): the signed body the signature covers, so a
        # proof alone can be signature-checked without the database. Proofs
        # exported before this field existed still verify, as unverified-no-key.
        "checkpoint": document,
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


def _reconstruct_root(leaf: Any, siblings: Any) -> Optional[str]:
    """The root ``leaf`` and ``siblings`` imply, or ``None`` when unusable."""
    if not isinstance(leaf, str):
        return None
    if siblings is None:
        siblings = []
    if not isinstance(siblings, list):
        return None
    current = leaf
    for sibling in siblings:
        if not isinstance(sibling, dict):
            return None
        digest = sibling.get("hash")
        if not isinstance(digest, str):
            return None
        side = sibling.get("position")
        if side == "left":
            current = inner_hash(digest, current)
        elif side == "right":
            current = inner_hash(current, digest)
        else:
            return None
    return current


def _offline_window(
    proof: Dict[str, Any],
    checkpoint: Any,
    anchor: Any,
) -> Optional[tuple]:
    """The window the proof claims to sit in: its checkpoint or its anchor."""
    body = _checkpoint_document(checkpoint) if checkpoint is not None else None
    if body is not None:
        return (body["start_seq"], body["end_seq"])
    if isinstance(anchor, dict):
        checkpoint_id = proof.get("checkpoint_id")
        root_hash = proof.get("root_hash")
        entry = (
            anchor_entry(anchor, checkpoint_id, root_hash)
            if isinstance(checkpoint_id, str) and isinstance(root_hash, str)
            else None
        )
        if isinstance(entry, dict):
            start = entry.get("start_seq")
            end = entry.get("end_seq")
            if (
                isinstance(start, int) and not isinstance(start, bool)
                and isinstance(end, int) and not isinstance(end, bool)
            ):
                return (start, end)
    return None


def _localize_proof_failure(
    proof: Dict[str, Any],
    checkpoint: Any,
    anchor: Any,
    resolved: Optional[str],
    error_summary: List[str],
) -> Optional[Dict[str, Any]]:
    """Name the first defect of a failing proof (#278 AC4)."""
    seq = proof.get("seq")
    window = _offline_window(proof, checkpoint, anchor)
    if window is not None and isinstance(seq, int) and not isinstance(seq, bool):
        start, end = window
        if not start <= seq <= end:
            return {
                "seq": start,
                "kind": "coverage",
                "expected": end,
                "actual": seq,
            }
        path_error = proof_path_error(
            proof.get("siblings") or [], seq - start, end - start + 1
        )
        if path_error is not None:
            expected = ""
            try:
                expected = " ".join(
                    sibling_path_positions(seq - start, end - start + 1)
                )
            except LedgerProofError:
                expected = ""
            siblings = proof.get("siblings")
            actual = " ".join(
                str(sibling.get("position"))
                if isinstance(sibling, dict) else "?"
                for sibling in (siblings if isinstance(siblings, list) else [])
            )
            return {
                "seq": seq,
                "kind": "path",
                "expected": expected,
                "actual": actual,
            }
    root = proof.get("root_hash")
    reconstructed = _reconstruct_root(proof.get("leaf_hash"), proof.get("siblings"))
    if isinstance(root, str) and reconstructed != root:
        return {
            "seq": seq,
            "kind": "leaf",
            "expected": root,
            "actual": reconstructed,
        }
    body = _checkpoint_document(checkpoint) if checkpoint is not None else None
    if body is not None and resolved:
        if not checkpoint_signature_valid(checkpoint, resolved):
            return {
                "seq": seq,
                "kind": "signature",
                "expected": checkpoint_digest(body),
                "actual": checkpoint.get("signature"),
            }
    if error_summary:
        # Nothing in the document names a step, so the first reported error
        # carries the sequence: e.g. an anchor whose own HMAC is broken.
        return {
            "seq": seq,
            "kind": "signature",
            "expected": "a verified anchor",
            "actual": " ".join(error_summary[:1]),
        }
    return None


def _apply_offline_checkpoint(
    proof: Dict[str, Any],
    checkpoint: Any,
    resolved: Optional[str],
    result: Dict[str, Any],
) -> None:
    """Check the embedded checkpoint document against the proof (AC2/AC4)."""
    body = _checkpoint_document(checkpoint)
    if body is None:
        if not isinstance(checkpoint, dict):
            message = "proof.checkpoint must be an object"
        elif checkpoint.get("format") != CHECKPOINT_FORMAT:
            message = "unsupported checkpoint format: {!r}".format(
                checkpoint.get("format")
            )
        else:
            message = (
                "proof.checkpoint needs run_id, an integer window, root_hash "
                "and prev_checkpoint_hash"
            )
        result["errors"].append(message)
        result["signature"] = "invalid"
        result["ok"] = False
        return
    if body["run_id"] != proof.get("run_id"):
        result["errors"].append(
            "proof.checkpoint run_id does not match proof.run_id"
        )
        result["signature"] = "invalid"
        result["ok"] = False
        return
    if body["root_hash"] != proof.get("root_hash"):
        result["errors"].append(
            "proof.checkpoint root_hash does not match proof.root_hash"
        )
        result["signature"] = "invalid"
        result["ok"] = False
        return
    seq = proof.get("seq")
    if not body["start_seq"] <= seq <= body["end_seq"]:
        result["errors"].append(
            "proof.checkpoint window {}-{} does not cover step {}".format(
                body["start_seq"], body["end_seq"], seq
            )
        )
        result["signature"] = "invalid"
        result["ok"] = False
        return
    path_error = proof_path_error(
        proof.get("siblings") or [],
        seq - body["start_seq"],
        body["end_seq"] - body["start_seq"] + 1,
    )
    if path_error is not None:
        result["errors"].append(path_error)
        result["signature"] = "invalid"
        result["ok"] = False
        return
    if not resolved:
        result["signature"] = "unverified-no-key"
        return
    signature = checkpoint.get("signature")
    if not isinstance(signature, str) or not signature:
        # No signature was ever made for this window: a key cannot verify it,
        # and claiming "invalid" would blame the wrong thing.
        result["signature"] = "unverified-no-key"
        return
    if not verify_checkpoint_signature(
        checkpoint_digest(body), signature, resolved
    ):
        result["errors"].append("checkpoint signature is invalid")
        result["signature"] = "invalid"
        result["ok"] = False
        return
    result["signature"] = "valid"


def verify_proof_offline(
    proof: Any,
    key: Optional[str] = None,
    anchor: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify a stored proof with no connection, no database file, no network.

    Every check that ``verify_proof(conn=None)`` makes still applies. A proof
    that carries the additive ``checkpoint`` document also has that document's
    signature checked against ``key`` (or ``$DAYTHREAD_LEDGER_KEY``): only then
    is ``signature == "valid"`` reported. Without a key, or for a proof exported
    before the field existed, the answer is ``unverified-no-key`` -- never
    ``"valid"``. A failure returns ``first_bad = {seq, kind, expected, actual}``
    with ``kind`` in ``{leaf, path, coverage, signature}``; it is ``None`` when
    the document is not a proof at all (not an object or a foreign format), as
    there is no sequence to name.
    """
    resolved = resolve_ledger_key(key)
    result = verify_proof(proof, conn=None, anchor=anchor, key=resolved)
    result["first_bad"] = None
    if not isinstance(proof, dict):
        return result
    checkpoint = proof.get("checkpoint")
    if result["format"] != PROOF_FORMAT:
        # No run/seq to name: verify_proof already refused the format.
        return result
    if checkpoint is not None:
        # Only meaningful once the structural fields are known to be typed;
        # verify_proof has validated run_id/seq/leaf/root by this point.
        if not result["errors"]:
            _apply_offline_checkpoint(proof, checkpoint, resolved, result)
    else:
        # Legacy proofs: inclusion only, and no path may claim the signature.
        result["signature"] = "unverified-no-key"
    if not result["ok"]:
        result["first_bad"] = _localize_proof_failure(
            proof, checkpoint, anchor, resolved, result["errors"]
        )
    return result


def anchor_report(anchor: Any, key: Optional[str] = None) -> List[Dict[str, Any]]:
    """Per-checkpoint status of an anchor file, usable with no connection."""
    if not isinstance(anchor, dict):
        return []
    verified = verify_anchor(anchor, key)
    rows: List[Dict[str, Any]] = []
    for entry in anchor.get("checkpoints") or []:
        if not isinstance(entry, dict):
            rows.append({"checkpoint_id": None, "status": "anchor-tampered"})
            continue
        rows.append(
            {
                "checkpoint_id": entry.get("checkpoint_id"),
                "run_id": entry.get("run_id"),
                "start_seq": entry.get("start_seq"),
                "end_seq": entry.get("end_seq"),
                "status": "anchored" if verified else "anchor-tampered",
            }
        )
    return rows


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

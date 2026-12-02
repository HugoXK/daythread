"""Append-only events and a hash-chained run ledger.

The chain in ``run_steps`` stays the source of truth.  Ledger v2 adds Merkle
checkpoints over consecutive ranges of chain hashes: a checkpoint binds a range
to one root, links to the previous checkpoint, and is signed with a key derived
from the device master key.  Inclusion proofs let a verifier recompute the root
from one leaf and a sibling path without reading the whole run.

Rows are hashed from their stored JSON payload (the same bytes ``append_step``
hashed), never from a re-serialised Python object, so verification cannot drift
with JSON formatting.  Checkpoints are never created from a chain that fails
verification, and tamper localisation never repairs anything.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

from . import crypto, obs
from .db import canonical, json_load, row_to_dict, utc_now
from .errors import FencingRejectedError, LedgerCorruptError, ValidationError

CHECKPOINT_INTERVAL = 256
PROOF_FORMAT = "daythread.ledger.proof.v1"
ANCHOR_FORMAT = "daythread.ledger.anchor.v1"
ANCHOR_FILENAME = "ledger-anchor.json"
TERMINAL_RUN_STATES = frozenset(
    {"completed", "failed", "cancelled", "undone", "rejected", "undo_failed"}
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_hash(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _hash_pair(left: str, right: str) -> str:
    return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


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
    ts = utc_now()
    last = conn.execute("SELECT hash FROM events ORDER BY rowid DESC LIMIT 1").fetchone()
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


def append_step(
    conn: sqlite3.Connection,
    run_id: str,
    kind: str,
    payload: Dict[str, Any],
    fencing_token: Optional[int] = None,
) -> Dict[str, Any]:
    """Append a step to a run's hash chain.

    When ``fencing_token`` is given the insert is conditional on the run still
    carrying that token, in the same statement that writes the row.  A claim
    that took the run over has already bumped the token, so a stale executor's
    append inserts nothing and raises :class:`FencingRejectedError` instead of
    forking the chain.
    """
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
    errors: List[str] = []
    prev = ""
    for row in conn.execute(
        "SELECT * FROM run_steps WHERE run_id = ? ORDER BY seq ASC", (run_id,)
    ).fetchall():
        step = row_to_dict(row)
        if step["prev_hash"] != prev:
            errors.append(
                "step {}: prev_hash mismatch (expected {}, got {})".format(
                    step["seq"], prev, step["prev_hash"]
                )
            )
        body = {
            "run_id": step["run_id"],
            "seq": step["seq"],
            "kind": step["kind"],
            "payload": json_load(step["payload"]),
            "prev_hash": step["prev_hash"],
            "created_at": step["created_at"],
        }
        expected = _sha256(canonical(body))
        if expected != step["hash"]:
            errors.append("step {}: hash mismatch".format(step["seq"]))
        prev = step["hash"]
    return (not errors, errors)


# ---------------------------------------------------------------------------
# Merkle tree
# ---------------------------------------------------------------------------


def merkle_root(leaves: Sequence[str]) -> str:
    """Return the root over ``leaves``; odd nodes are promoted unchanged.

    Internal nodes hash the 32 raw bytes of the left digest followed by the 32
    raw bytes of the right digest.  A level with an odd number of nodes carries
    its final node up without hashing it with itself, which keeps proofs
    unambiguous (a duplicated node is not a distinct sibling).
    """
    level = list(leaves)
    if not level:
        return ""
    for leaf in level:
        if not _is_hash(leaf):
            raise ValueError("merkle leaf is not a 64-character hex digest")
    while len(level) > 1:
        next_level: List[str] = []
        for index in range(0, len(level), 2):
            if index + 1 < len(level):
                next_level.append(_hash_pair(level[index], level[index + 1]))
            else:
                next_level.append(level[index])
        level = next_level
    return level[0]


def merkle_siblings(leaves: Sequence[str], index: int) -> List[Dict[str, str]]:
    """Return the inclusion path for ``leaves[index]``.

    Each entry names the sibling hash and the side it occupies when the parent
    is computed.  A promoted odd node contributes no entry for that level.
    """
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    level = list(leaves)
    for leaf in level:
        if not _is_hash(leaf):
            raise ValueError("merkle leaf is not a 64-character hex digest")
    siblings: List[Dict[str, str]] = []
    cursor = index
    while len(level) > 1:
        if cursor % 2 == 0:
            if cursor + 1 < len(level):
                siblings.append({"hash": level[cursor + 1], "position": "right"})
        else:
            siblings.append({"hash": level[cursor - 1], "position": "left"})
        next_level: List[str] = []
        for position in range(0, len(level), 2):
            if position + 1 < len(level):
                next_level.append(_hash_pair(level[position], level[position + 1]))
            else:
                next_level.append(level[position])
        level = next_level
        cursor //= 2
    return siblings


def root_from_siblings(leaf_hash: str, siblings: Sequence[Dict[str, str]]) -> str:
    """Recompute a root from one leaf and a proof path.

    The caller is responsible for validating shapes; :func:`verify_proof` does
    that before calling here.  ``ValueError`` means the path is unusable.
    """
    if not _is_hash(leaf_hash):
        raise ValueError("leaf hash is not a 64-character hex digest")
    node = leaf_hash
    for sibling in siblings:
        digest = sibling["hash"]
        position = sibling["position"]
        if not _is_hash(digest) or position not in ("left", "right"):
            raise ValueError("invalid sibling")
        if position == "left":
            node = _hash_pair(digest, node)
        else:
            node = _hash_pair(node, digest)
    return node


# ---------------------------------------------------------------------------
# Step and checkpoint records
# ---------------------------------------------------------------------------


def step_leaf_hash(step: Dict[str, Any]) -> str:
    """Hash a decoded step using exactly the chain-body fields."""
    body = {
        "run_id": step["run_id"],
        "seq": int(step["seq"]),
        "kind": step["kind"],
        "payload": step["payload"],
        "prev_hash": step["prev_hash"],
        "created_at": step["created_at"],
    }
    return _sha256(canonical(body))


def _leaf_hash_row(row: sqlite3.Row) -> str:
    body = {
        "run_id": row["run_id"],
        "seq": int(row["seq"]),
        "kind": row["kind"],
        "payload": json_load(row["payload"]),
        "prev_hash": row["prev_hash"],
        "created_at": row["created_at"],
    }
    return _sha256(canonical(body))


def _step_rows(
    conn: sqlite3.Connection,
    run_id: str,
    start_seq: Optional[int] = None,
    end_seq: Optional[int] = None,
) -> List[sqlite3.Row]:
    if start_seq is None and end_seq is None:
        return conn.execute(
            "SELECT * FROM run_steps WHERE run_id = ? ORDER BY seq ASC", (run_id,)
        ).fetchall()
    if start_seq is None:
        start_seq = 0
    if end_seq is None:
        end_seq = 2**63 - 1
    return conn.execute(
        """
        SELECT * FROM run_steps
        WHERE run_id = ? AND seq BETWEEN ? AND ?
        ORDER BY seq ASC
        """,
        (run_id, int(start_seq), int(end_seq)),
    ).fetchall()


def checkpoint_body(checkpoint: Dict[str, Any]) -> Dict[str, Any]:
    """The signed portion of a checkpoint (everything except ``signature``)."""
    return {
        "id": checkpoint["id"],
        "run_id": checkpoint["run_id"],
        "start_seq": int(checkpoint["start_seq"]),
        "end_seq": int(checkpoint["end_seq"]),
        "root_hash": checkpoint["root_hash"],
        "prev_checkpoint_hash": checkpoint.get("prev_checkpoint_hash") or "",
        "created_at": checkpoint["created_at"],
    }


def checkpoint_digest(checkpoint: Dict[str, Any]) -> str:
    return _sha256(canonical(checkpoint_body(checkpoint)))


def checkpoint_signature(checkpoint: Dict[str, Any], key: bytes) -> str:
    body = canonical(checkpoint_body(checkpoint)).encode("utf-8")
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def checkpoint_signature_valid(checkpoint: Dict[str, Any], key: bytes) -> bool:
    supplied = checkpoint.get("signature") or ""
    if not supplied:
        return False
    expected = checkpoint_signature(checkpoint, key)
    return hmac.compare_digest(str(supplied), expected)


def _checkpoint_id(run_id: str, start_seq: int, end_seq: int, root_hash: str) -> str:
    material = {
        "run_id": run_id,
        "start_seq": int(start_seq),
        "end_seq": int(end_seq),
        "root_hash": root_hash,
    }
    return _sha256(canonical(material))[:32]


def get_checkpoints(conn: sqlite3.Connection, run_id: str) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM ledger_checkpoints WHERE run_id = ? ORDER BY end_seq ASC",
        (run_id,),
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def get_checkpoint(
    conn: sqlite3.Connection, checkpoint_id: str
) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT * FROM ledger_checkpoints WHERE id = ?", (checkpoint_id,)
    ).fetchone()
    return None if row is None else row_to_dict(row)


def last_checkpoint(
    conn: sqlite3.Connection, run_id: str
) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        """
        SELECT * FROM ledger_checkpoints
        WHERE run_id = ? ORDER BY end_seq DESC LIMIT 1
        """,
        (run_id,),
    ).fetchone()
    return None if row is None else row_to_dict(row)


def _run_is_terminal(conn: sqlite3.Connection, run_id: str) -> bool:
    row = conn.execute("SELECT state FROM runs WHERE id = ?", (run_id,)).fetchone()
    return bool(row) and row["state"] in TERMINAL_RUN_STATES


def _checkpoint_for_seq(
    checkpoints: Sequence[Dict[str, Any]], seq: int
) -> Optional[Dict[str, Any]]:
    for checkpoint in checkpoints:
        if int(checkpoint["start_seq"]) <= seq <= int(checkpoint["end_seq"]):
            return checkpoint
    return None


def create_checkpoint(
    conn: sqlite3.Connection,
    run_id: str,
    start_seq: int,
    end_seq: int,
    home: Path,
    prev_checkpoint_hash: str = "",
    commit: bool = True,
) -> Dict[str, Any]:
    """Create one checkpoint over the exact range ``[start_seq, end_seq]``.

    The range must be present in the chain.  This is the low-level constructor;
    :func:`checkpoint_run` is the one that chooses ranges.
    """
    rows = _step_rows(conn, run_id, start_seq, end_seq)
    if not rows:
        raise LedgerCorruptError(
            "cannot checkpoint run {}: no steps in range {}..{}".format(
                run_id, start_seq, end_seq
            )
        )
    if int(rows[0]["seq"]) != int(start_seq) or int(rows[-1]["seq"]) != int(end_seq):
        raise LedgerCorruptError(
            "cannot checkpoint run {}: range {}..{} is not fully present".format(
                run_id, start_seq, end_seq
            )
        )
    leaves = [_leaf_hash_row(row) for row in rows]
    root_hash = merkle_root(leaves)
    checkpoint = {
        "id": _checkpoint_id(run_id, start_seq, end_seq, root_hash),
        "run_id": run_id,
        "start_seq": int(start_seq),
        "end_seq": int(end_seq),
        "root_hash": root_hash,
        "prev_checkpoint_hash": prev_checkpoint_hash,
        "created_at": utc_now(),
    }
    key = crypto.load_or_create_ledger_key(Path(home))
    checkpoint["signature"] = checkpoint_signature(checkpoint, key)
    cursor = conn.execute(
        """
        INSERT OR IGNORE INTO ledger_checkpoints(
            id, run_id, start_seq, end_seq, root_hash,
            prev_checkpoint_hash, signature, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            checkpoint["id"],
            checkpoint["run_id"],
            checkpoint["start_seq"],
            checkpoint["end_seq"],
            checkpoint["root_hash"],
            checkpoint["prev_checkpoint_hash"],
            checkpoint["signature"],
            checkpoint["created_at"],
        ),
    )
    if commit:
        conn.commit()
    if cursor.rowcount == 1:
        return checkpoint
    existing = get_checkpoint(conn, checkpoint["id"])
    return existing if existing is not None else checkpoint


def checkpoint_run(
    conn: sqlite3.Connection,
    run_id: str,
    home: Path,
    interval: int = CHECKPOINT_INTERVAL,
    final: Optional[bool] = None,
) -> List[Dict[str, Any]]:
    """Create every missing checkpoint for a run.

    Full ``interval``-sized ranges are sealed for an in-progress run.  A
    terminal run (or ``final=True``) also seals its trailing partial range, so
    completion produces a checkpoint that covers the final step.  An explicit
    proof request uses ``final=True`` because the proof needs a checkpoint that
    contains its seq.
    """
    if int(interval) < 1:
        raise ValueError("checkpoint interval must be at least 1")
    rows = _step_rows(conn, run_id)
    if not rows:
        return []
    if final is None:
        final = _run_is_terminal(conn, run_id)
    existing = get_checkpoints(conn, run_id)
    if existing:
        checked = _checkpoint_checks(conn, run_id, home=Path(home))
        if not checked["ok"]:
            details = "; ".join(
                "{} at seq {}".format(item["code"], item.get("seq"))
                for item in checked["errors"][:3]
            )
            raise LedgerCorruptError(
                "run {} has invalid checkpoints; refusing to extend them: {}".format(
                    run_id, details
                )
            )
    previous = last_checkpoint(conn, run_id)
    last_end = int(previous["end_seq"]) if previous is not None else -1
    remaining = [row for row in rows if int(row["seq"]) > last_end]
    groups: List[List[sqlite3.Row]] = [
        remaining[index : index + interval]
        for index in range(0, len(remaining), interval)
    ]
    if not final and groups and len(groups[-1]) < interval:
        groups.pop()
    if not groups:
        return []
    key = crypto.load_or_create_ledger_key(Path(home))
    prev_hash = checkpoint_digest(previous) if previous is not None else ""
    created: List[Dict[str, Any]] = []
    for group in groups:
        start_seq = int(group[0]["seq"])
        end_seq = int(group[-1]["seq"])
        leaves = [_leaf_hash_row(row) for row in group]
        root_hash = merkle_root(leaves)
        checkpoint = {
            "id": _checkpoint_id(run_id, start_seq, end_seq, root_hash),
            "run_id": run_id,
            "start_seq": start_seq,
            "end_seq": end_seq,
            "root_hash": root_hash,
            "prev_checkpoint_hash": prev_hash,
            "created_at": utc_now(),
        }
        checkpoint["signature"] = checkpoint_signature(checkpoint, key)
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO ledger_checkpoints(
                id, run_id, start_seq, end_seq, root_hash,
                prev_checkpoint_hash, signature, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                checkpoint["id"],
                checkpoint["run_id"],
                checkpoint["start_seq"],
                checkpoint["end_seq"],
                checkpoint["root_hash"],
                checkpoint["prev_checkpoint_hash"],
                checkpoint["signature"],
                checkpoint["created_at"],
            ),
        )
        if cursor.rowcount == 1:
            created.append(checkpoint)
            append_event(
                conn,
                "ledger",
                "ledger.checkpointed",
                {
                    "run_id": run_id,
                    "checkpoint_id": checkpoint["id"],
                    "start_seq": checkpoint["start_seq"],
                    "end_seq": checkpoint["end_seq"],
                    "root_hash": checkpoint["root_hash"],
                    "prev_checkpoint_hash": checkpoint["prev_checkpoint_hash"],
                },
                commit=False,
            )
        prev_hash = checkpoint_digest(checkpoint)
    conn.commit()
    if created:
        obs.incr(conn, "ledger.checkpoints", len(created))
        obs.audit(
            conn,
            "ledger.checkpointed",
            target=run_id,
            detail={
                "count": len(created),
                "end_seq": created[-1]["end_seq"],
                "root_hash": created[-1]["root_hash"],
            },
        )
    return created


# ---------------------------------------------------------------------------
# Anchor file
# ---------------------------------------------------------------------------


def anchor_file(home: Path) -> Path:
    return Path(home) / ANCHOR_FILENAME


def _anchor_payload(runs: Dict[str, Any]) -> Dict[str, Any]:
    return {"format": ANCHOR_FORMAT, "runs": runs}


def _anchor_signature(runs: Dict[str, Any], key: bytes) -> str:
    body = canonical(_anchor_payload(runs)).encode("utf-8")
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def load_anchor(path: Path, home: Path) -> Dict[str, Any]:
    """Load and authenticate ``ledger-anchor.json``.

    A missing file is not an error (the proof is simply unanchored); a malformed
    file or a bad signature raises :class:`LedgerCorruptError` so callers fail
    closed instead of silently trusting an edited anchor.
    """
    location = Path(path)
    key = crypto.load_ledger_key(Path(home))
    if key is None:
        raise LedgerCorruptError(
            "cannot verify {}: no ledger signing key in {}".format(
                location, Path(home)
            )
        )
    try:
        document = json.loads(location.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LedgerCorruptError("cannot read anchor {}: {}".format(location, exc))
    if not isinstance(document, dict) or document.get("format") != ANCHOR_FORMAT:
        raise LedgerCorruptError("anchor {} has an unknown format".format(location))
    supplied = document.get("signature")
    if not isinstance(supplied, str) or not supplied:
        raise LedgerCorruptError("anchor {} is not signed".format(location))
    runs = document.get("runs")
    if not isinstance(runs, dict):
        raise LedgerCorruptError("anchor {} has no runs map".format(location))
    expected = _anchor_signature(runs, key)
    if not hmac.compare_digest(supplied, expected):
        raise LedgerCorruptError("anchor {} signature mismatch".format(location))
    return {"format": ANCHOR_FORMAT, "runs": runs, "signature": supplied}


def write_anchor(
    conn: sqlite3.Connection, run_id: str, home: Path, path: Optional[Path] = None
) -> Path:
    """Write or refresh the signed off-device anchor for ``run_id``.

    Existing entries for other runs are preserved.  An existing anchor that
    fails authentication is not overwritten: that would destroy evidence and
    could launder a tampered trust root.
    """
    location = Path(path) if path is not None else anchor_file(Path(home))
    runs: Dict[str, Any] = {}
    if location.exists():
        runs = dict(load_anchor(location, Path(home))["runs"])
    checkpoints = []
    for checkpoint in get_checkpoints(conn, run_id):
        item = checkpoint_body(checkpoint)
        item["signature"] = checkpoint["signature"]
        checkpoints.append(item)
    runs[run_id] = {"checkpoints": checkpoints}
    key = crypto.load_or_create_ledger_key(Path(home))
    document = _anchor_payload(runs)
    document["signature"] = _anchor_signature(runs, key)
    location.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp uses O_CREAT|O_EXCL with a random name and mode 0600, so a
    # planted symlink or file at a predictable temp path cannot be followed or
    # truncated.  The rename is atomic; a failed write removes its temp file.
    descriptor, temporary = tempfile.mkstemp(
        prefix="." + location.name + ".", suffix=".tmp", dir=str(location.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, sort_keys=True, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, str(location))
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return location


# ---------------------------------------------------------------------------
# Inclusion proofs
# ---------------------------------------------------------------------------


def _proof_result(run_id: Any, seq: Any) -> Dict[str, Any]:
    return {
        "format": PROOF_FORMAT,
        "run_id": run_id,
        "seq": seq,
        "ok": False,
        "anchored": False,
        "verified_against": None,
        "checkpoint_id": None,
        "root_hash": None,
        "errors": [],
        "first_bad_seq": None,
        "expected": None,
        "actual": None,
    }


def _add_proof_error(
    result: Dict[str, Any],
    code: str,
    message: str,
    seq: Optional[int] = None,
    expected: Optional[str] = None,
    actual: Optional[str] = None,
) -> None:
    error: Dict[str, Any] = {"code": code, "message": message}
    if seq is not None:
        error["seq"] = int(seq)
        if result["first_bad_seq"] is None:
            result["first_bad_seq"] = int(seq)
    if expected is not None:
        error["expected"] = expected
        if result["expected"] is None:
            result["expected"] = expected
    if actual is not None:
        error["actual"] = actual
        if result["actual"] is None:
            result["actual"] = actual
    result["errors"].append(error)


def build_proof(
    conn: sqlite3.Connection,
    run_id: str,
    seq: int,
    home: Path,
    interval: int = CHECKPOINT_INTERVAL,
) -> Dict[str, Any]:
    """Build a self-contained inclusion proof for one step.

    If no checkpoint covers ``seq`` yet, the current tail is sealed first.  The
    run's chain is verified before a checkpoint is created; a broken chain never
    gets a fresh signature.
    """
    seq = int(seq)
    row = conn.execute(
        "SELECT * FROM run_steps WHERE run_id = ? AND seq = ?", (run_id, seq)
    ).fetchone()
    if row is None:
        raise ValidationError(
            "run {} has no step at seq {}".format(run_id, seq)
        )
    checkpoints = get_checkpoints(conn, run_id)
    if checkpoints:
        checked = _checkpoint_checks(conn, run_id, home=Path(home))
        if not checked["ok"]:
            details = "; ".join(
                "{} at seq {}".format(item["code"], item.get("seq"))
                for item in checked["errors"][:3]
            )
            raise LedgerCorruptError(
                "run {} has invalid checkpoints; refusing to build a proof: {}".format(
                    run_id, details
                )
            )
    checkpoint = _checkpoint_for_seq(checkpoints, seq)
    if checkpoint is None:
        chain_ok, chain_errors = verify_run(conn, run_id)
        if not chain_ok:
            raise LedgerCorruptError(
                "run {} failed chain verification; refusing to checkpoint: {}".format(
                    run_id, "; ".join(chain_errors)
                )
            )
        checkpoint_run(conn, run_id, Path(home), interval=interval, final=True)
        checkpoints = get_checkpoints(conn, run_id)
        checkpoint = _checkpoint_for_seq(checkpoints, seq)
    if checkpoint is None:
        raise ValidationError(
            "no checkpoint covers run {} seq {}".format(run_id, seq)
        )
    rows = _step_rows(
        conn, run_id, checkpoint["start_seq"], checkpoint["end_seq"]
    )
    leaves = [_leaf_hash_row(item) for item in rows]
    index = None
    for position, item in enumerate(rows):
        if int(item["seq"]) == seq:
            index = position
            break
    if index is None:
        raise LedgerCorruptError(
            "run {} seq {} is outside checkpoint {}".format(
                run_id, seq, checkpoint["id"]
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
        "start_seq": int(checkpoint["start_seq"]),
        "end_seq": int(checkpoint["end_seq"]),
        "leaf_index": index,
    }


def _find_anchor_checkpoint(
    anchor: Dict[str, Any], run_id: str, checkpoint_id: str
) -> Optional[Dict[str, Any]]:
    run = (anchor.get("runs") or {}).get(run_id)
    if not isinstance(run, dict):
        return None
    for checkpoint in run.get("checkpoints") or []:
        if isinstance(checkpoint, dict) and checkpoint.get("id") == checkpoint_id:
            return checkpoint
    return None


def _verify_proof_document(
    conn: Optional[sqlite3.Connection],
    run_id: Optional[str],
    proof: Any,
    home: Optional[Path] = None,
    anchor_path: Optional[Path] = None,
    anchor: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    result = _proof_result(
        proof.get("run_id") if isinstance(proof, dict) else None,
        proof.get("seq") if isinstance(proof, dict) else None,
    )
    if not isinstance(proof, dict):
        _add_proof_error(result, "invalid_proof", "proof is not a JSON object")
        return result
    if proof.get("format") != PROOF_FORMAT:
        _add_proof_error(
            result,
            "unsupported_proof_format",
            "expected format {}".format(PROOF_FORMAT),
            actual=str(proof.get("format")),
        )
        return result
    proof_run = proof.get("run_id")
    if not isinstance(proof_run, str) or not proof_run:
        _add_proof_error(result, "invalid_run", "proof run_id is missing")
        return result
    if run_id is not None and proof_run != run_id:
        _add_proof_error(
            result,
            "run_mismatch",
            "proof is for run {}, not {}".format(proof_run, run_id),
            expected=proof_run,
            actual=run_id,
        )
        return result
    seq = proof.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        _add_proof_error(result, "invalid_seq", "proof seq is not a non-negative integer")
        return result
    leaf_hash = proof.get("leaf_hash")
    root_hash = proof.get("root_hash")
    if not _is_hash(leaf_hash):
        _add_proof_error(result, "invalid_leaf_hash", "proof leaf_hash is not a digest", seq)
        return result
    if not _is_hash(root_hash):
        _add_proof_error(result, "invalid_root_hash", "proof root_hash is not a digest", seq)
        return result
    checkpoint_id = proof.get("checkpoint_id")
    if not isinstance(checkpoint_id, str) or not checkpoint_id:
        _add_proof_error(result, "invalid_checkpoint_id", "proof checkpoint_id is missing", seq)
        return result
    signature = proof.get("signature")
    if not isinstance(signature, str) or not signature:
        _add_proof_error(result, "invalid_signature", "proof signature is missing", seq)
        return result
    siblings = proof.get("siblings")
    if not isinstance(siblings, list):
        _add_proof_error(result, "invalid_siblings", "proof siblings is not a list", seq)
        return result
    parsed_siblings: List[Dict[str, str]] = []
    for item in siblings:
        if not isinstance(item, dict):
            _add_proof_error(
                result, "invalid_sibling", "a sibling is not an object", seq
            )
            return result
        digest = item.get("hash")
        position = item.get("position")
        if not _is_hash(digest):
            _add_proof_error(
                result, "invalid_sibling_hash", "sibling hash is not a digest", seq
            )
            return result
        if position not in ("left", "right"):
            _add_proof_error(
                result,
                "invalid_sibling_position",
                "sibling position must be left or right",
                seq,
            )
            return result
        parsed_siblings.append({"hash": digest, "position": position})
    computed_root = root_from_siblings(leaf_hash, parsed_siblings)
    if computed_root != root_hash:
        _add_proof_error(
            result,
            "proof_root_mismatch",
            "sibling path does not reproduce the claimed root",
            seq,
            expected=computed_root,
            actual=root_hash,
        )
        return result

    loaded_anchor = anchor
    if loaded_anchor is None:
        location = (
            Path(anchor_path)
            if anchor_path is not None
            else anchor_file(Path(home))
            if home is not None
            else None
        )
        if location is not None and location.exists():
            if home is None:
                _add_proof_error(
                    result,
                    "anchor_key_missing",
                    "cannot authenticate the anchor without a device home",
                    seq,
                )
                return result
            try:
                loaded_anchor = load_anchor(location, Path(home))
            except LedgerCorruptError as exc:
                _add_proof_error(result, "anchor_invalid", str(exc), seq)
                return result
    checkpoint: Optional[Dict[str, Any]] = None
    if loaded_anchor is not None:
        checkpoint = _find_anchor_checkpoint(loaded_anchor, proof_run, checkpoint_id)
        if checkpoint is not None:
            result["anchored"] = True
            result["verified_against"] = "anchor"
    if checkpoint is None and conn is not None:
        checkpoint = get_checkpoint(conn, checkpoint_id)
        if checkpoint is not None:
            result["verified_against"] = "database"
    if checkpoint is None:
        _add_proof_error(
            result,
            "checkpoint_missing",
            "checkpoint {} is not present in the anchor or the database".format(
                checkpoint_id
            ),
            seq,
        )
        return result

    result["checkpoint_id"] = checkpoint.get("id")
    result["root_hash"] = checkpoint.get("root_hash")
    if checkpoint.get("id") != checkpoint_id:
        _add_proof_error(
            result,
            "checkpoint_id_mismatch",
            "checkpoint id does not match the proof",
            seq,
            expected=str(checkpoint.get("id")),
            actual=checkpoint_id,
        )
        return result
    if checkpoint.get("run_id") != proof_run:
        _add_proof_error(
            result,
            "checkpoint_run_mismatch",
            "checkpoint belongs to a different run",
            seq,
            expected=str(checkpoint.get("run_id")),
            actual=proof_run,
        )
        return result
    if checkpoint.get("root_hash") != root_hash:
        _add_proof_error(
            result,
            "checkpoint_root_mismatch",
            "proof root does not match the checkpoint root",
            seq,
            expected=str(checkpoint.get("root_hash")),
            actual=root_hash,
        )
        return result
    start_seq = checkpoint.get("start_seq")
    end_seq = checkpoint.get("end_seq")
    if (
        not isinstance(start_seq, int)
        or isinstance(start_seq, bool)
        or start_seq < 0
        or not isinstance(end_seq, int)
        or isinstance(end_seq, bool)
        or end_seq < start_seq
    ):
        _add_proof_error(
            result,
            "invalid_checkpoint_range",
            "checkpoint range is not valid",
            seq,
        )
        return result
    if not start_seq <= seq <= end_seq:
        _add_proof_error(
            result,
            "seq_out_of_range",
            "seq {} is outside checkpoint range {}..{}".format(seq, start_seq, end_seq),
            seq,
            expected="{}..{}".format(start_seq, end_seq),
            actual=str(seq),
        )
        return result
    for field, expected_value in (("start_seq", start_seq), ("end_seq", end_seq)):
        if field not in proof:
            continue
        supplied = proof[field]
        if (
            not isinstance(supplied, int)
            or isinstance(supplied, bool)
            or supplied < 0
        ):
            _add_proof_error(
                result,
                "invalid_checkpoint_range",
                "proof {} is not a non-negative integer".format(field),
                seq,
            )
            return result
        if supplied != expected_value:
            _add_proof_error(
                result,
                "checkpoint_range_mismatch",
                "proof {} does not match the checkpoint".format(field),
                seq,
                expected=str(expected_value),
                actual=str(supplied),
            )
            return result
    if "leaf_index" in proof:
        leaf_index = proof["leaf_index"]
        if (
            not isinstance(leaf_index, int)
            or isinstance(leaf_index, bool)
            or leaf_index < 0
        ):
            _add_proof_error(
                result,
                "invalid_leaf_index",
                "proof leaf_index is not a non-negative integer",
                seq,
            )
            return result
        if leaf_index != seq - start_seq:
            _add_proof_error(
                result,
                "seq_mismatch",
                "seq does not match the proof's leaf position",
                seq,
                expected=str(start_seq + leaf_index),
                actual=str(seq),
            )
            return result
    if proof.get("signature") != checkpoint.get("signature"):
        _add_proof_error(
            result,
            "proof_signature_mismatch",
            "proof signature does not match the checkpoint signature",
            seq,
        )
        return result
    if home is None:
        _add_proof_error(
            result,
            "signing_key_missing",
            "cannot verify the checkpoint signature without a device home",
            seq,
        )
        return result
    key = crypto.load_ledger_key(Path(home))
    if key is None:
        _add_proof_error(
            result,
            "signing_key_missing",
            "no ledger signing key in {}".format(Path(home)),
            seq,
        )
        return result
    if not checkpoint_signature_valid(checkpoint, key):
        _add_proof_error(
            result,
            "signature_invalid",
            "checkpoint signature does not authenticate the checkpoint",
            seq,
        )
        return result

    if conn is not None:
        local_row = conn.execute(
            "SELECT * FROM run_steps WHERE run_id = ? AND seq = ?", (proof_run, seq)
        ).fetchone()
        if local_row is None:
            _add_proof_error(
                result,
                "step_missing",
                "run {} has no local step at seq {}".format(proof_run, seq),
                seq,
            )
            return result
        local_leaf = _leaf_hash_row(local_row)
        if local_leaf != leaf_hash:
            _add_proof_error(
                result,
                "step_tampered",
                "local step hash does not match the proof leaf",
                seq,
                expected=local_leaf,
                actual=leaf_hash,
            )
            return result
    result["ok"] = True
    return result


def verify_proof(
    conn: sqlite3.Connection,
    run_id: str,
    proof: Any,
    home: Optional[Path] = None,
    anchor_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify a proof against the local database and optional signed anchor."""
    return _verify_proof_document(
        conn,
        run_id,
        proof,
        home=home,
        anchor_path=anchor_path,
    )


def verify_proof_offline(
    proof: Any, anchor: Dict[str, Any], home: Path
) -> Dict[str, Any]:
    """Verify a proof with no database, using only a signed anchor document."""
    if not isinstance(anchor, dict):
        result = _proof_result(None, None)
        _add_proof_error(result, "anchor_invalid", "anchor is not an object")
        return result
    supplied = anchor.get("signature")
    runs = anchor.get("runs")
    if anchor.get("format") != ANCHOR_FORMAT or not isinstance(runs, dict):
        result = _proof_result(None, None)
        _add_proof_error(result, "anchor_invalid", "anchor has an unknown format")
        return result
    key = crypto.load_ledger_key(Path(home))
    if key is None or not isinstance(supplied, str):
        result = _proof_result(None, None)
        _add_proof_error(result, "anchor_invalid", "anchor is not signed")
        return result
    if not hmac.compare_digest(supplied, _anchor_signature(runs, key)):
        result = _proof_result(None, None)
        _add_proof_error(result, "anchor_invalid", "anchor signature mismatch")
        return result
    return _verify_proof_document(
        None,
        None,
        proof,
        home=Path(home),
        anchor={"format": ANCHOR_FORMAT, "runs": runs},
    )


# ---------------------------------------------------------------------------
# Tamper localisation and run verification
# ---------------------------------------------------------------------------


def _checkpoint_checks(
    conn: sqlite3.Connection,
    run_id: str,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Check checkpoint roots, links, coverage, and (optionally) signatures."""
    errors: List[Dict[str, Any]] = []
    first_bad_seq: Optional[int] = None
    expected: Optional[str] = None
    actual: Optional[str] = None
    key = crypto.load_ledger_key(Path(home)) if home is not None else None

    def record(
        code: str,
        message: str,
        seq: int,
        expected_value: Optional[str] = None,
        actual_value: Optional[str] = None,
    ) -> None:
        nonlocal first_bad_seq, expected, actual
        error: Dict[str, Any] = {"code": code, "message": message, "seq": int(seq)}
        if expected_value is not None:
            error["expected"] = expected_value
        if actual_value is not None:
            error["actual"] = actual_value
        errors.append(error)
        if first_bad_seq is None:
            first_bad_seq = int(seq)
            expected = expected_value
            actual = actual_value

    previous_digest = ""
    for checkpoint in get_checkpoints(conn, run_id):
        start_seq = int(checkpoint["start_seq"])
        end_seq = int(checkpoint["end_seq"])
        if checkpoint["prev_checkpoint_hash"] != previous_digest:
            record(
                "checkpoint_link_mismatch",
                "checkpoint {} does not link to its predecessor".format(
                    checkpoint["id"]
                ),
                start_seq,
                expected=previous_digest,
                actual=checkpoint["prev_checkpoint_hash"],
            )
        rows = _step_rows(conn, run_id, start_seq, end_seq)
        expected_count = end_seq - start_seq + 1
        if len(rows) != expected_count:
            present = {int(row["seq"]) for row in rows}
            missing = next(
                seq for seq in range(start_seq, end_seq + 1) if seq not in present
            )
            record(
                "checkpoint_step_missing",
                "checkpoint {} covers a step that is missing".format(
                    checkpoint["id"]
                ),
                missing,
                expected="step present",
                actual="missing",
            )
        else:
            root = merkle_root([row["hash"] for row in rows])
            if root != checkpoint["root_hash"]:
                record(
                    "checkpoint_root_mismatch",
                    "checkpoint {} root does not match its steps".format(
                        checkpoint["id"]
                    ),
                    start_seq,
                    expected=root,
                    actual=checkpoint["root_hash"],
                )
        if key is not None and not checkpoint_signature_valid(checkpoint, key):
            record(
                "signature_invalid",
                "checkpoint {} signature does not authenticate it".format(
                    checkpoint["id"]
                ),
                start_seq,
            )
        previous_digest = checkpoint_digest(checkpoint)
    return {
        "ok": not errors,
        "errors": errors,
        "first_bad_seq": first_bad_seq,
        "expected": expected,
        "actual": actual,
    }


def localize_tamper(conn: sqlite3.Connection, run_id: str) -> Dict[str, Any]:
    """Locate the first seq that does not match the chain or its checkpoints.

    The report is read-only: nothing is rewritten, re-signed, or repaired.  A
    gap is reported at the missing seq; a hash mismatch at the step whose stored
    hash is not the hash of its body; a checkpoint commitment mismatch at the
    first seq of that checkpoint when the step hashes themselves are intact.
    """
    errors: List[Dict[str, Any]] = []
    first_bad_seq: Optional[int] = None
    expected: Optional[str] = None
    actual: Optional[str] = None
    code: Optional[str] = None

    def record(
        error_code: str,
        message: str,
        seq: int,
        expected_value: Optional[str] = None,
        actual_value: Optional[str] = None,
    ) -> None:
        nonlocal first_bad_seq, expected, actual, code
        error: Dict[str, Any] = {
            "code": error_code,
            "message": message,
            "seq": int(seq),
        }
        if expected_value is not None:
            error["expected"] = expected_value
        if actual_value is not None:
            error["actual"] = actual_value
        errors.append(error)
        if first_bad_seq is None:
            first_bad_seq = int(seq)
            expected = expected_value
            actual = actual_value
            code = error_code

    previous_hash = ""
    expected_seq = 0
    for row in _step_rows(conn, run_id):
        seq = int(row["seq"])
        if seq != expected_seq:
            record(
                "seq_gap",
                "expected seq {}, found {}".format(expected_seq, seq),
                expected_seq,
                expected_value="step present",
                actual_value="missing",
            )
        if row["prev_hash"] != previous_hash:
            record(
                "prev_hash_mismatch",
                "step {} does not link to its predecessor".format(seq),
                seq,
                expected_value=previous_hash,
                actual_value=row["prev_hash"],
            )
        body_hash = _leaf_hash_row(row)
        if body_hash != row["hash"]:
            record(
                "hash_mismatch",
                "step {} body does not hash to its stored hash".format(seq),
                seq,
                expected_value=body_hash,
                actual_value=row["hash"],
            )
        previous_hash = row["hash"]
        expected_seq = seq + 1

    checkpoints = _checkpoint_checks(conn, run_id)
    errors.extend(checkpoints["errors"])
    if first_bad_seq is None and checkpoints["first_bad_seq"] is not None:
        first_bad_seq = checkpoints["first_bad_seq"]
        expected = checkpoints["expected"]
        actual = checkpoints["actual"]
        code = (
            checkpoints["errors"][0]["code"] if checkpoints["errors"] else None
        )
    return {
        "run_id": run_id,
        "ok": not errors,
        "first_bad_seq": first_bad_seq,
        "expected": expected,
        "actual": actual,
        "code": code,
        "errors": errors,
    }


def verify_ledger(
    conn: sqlite3.Connection,
    run_id: str,
    home: Optional[Path] = None,
    interval: int = CHECKPOINT_INTERVAL,
    create: bool = False,
) -> Dict[str, Any]:
    """Verify the chain and its checkpoints, optionally creating missing ones.

    ``create=False`` is the read-only library path; when no checkpoints exist it
    falls back to the linear chain and says so.  The CLI asks for ``create=True``
    so a completed run gets its final checkpoint on first verification, but a
    broken chain is never checkpointed.
    """
    rows = _step_rows(conn, run_id)
    chain_ok, chain_errors = verify_run(conn, run_id)
    created: List[Dict[str, Any]] = []
    checkpoints = get_checkpoints(conn, run_id)
    can_create = chain_ok and create and home is not None
    if checkpoints:
        checked = _checkpoint_checks(
            conn, run_id, home=Path(home) if home is not None else None
        )
        can_create = can_create and checked["ok"]
    if can_create:
        created = checkpoint_run(conn, run_id, Path(home), interval=interval)
        checkpoints = get_checkpoints(conn, run_id)
    result: Dict[str, Any] = {
        "run_id": run_id,
        "ok": chain_ok,
        "errors": list(chain_errors),
        "steps": len(rows),
        "mode": "checkpoint" if checkpoints else "linear",
        "created_checkpoints": len(created),
    }
    if not checkpoints:
        result["note"] = (
            "no checkpoints for run {}; verified the linear chain".format(run_id)
        )
    else:
        result["checkpoints"] = len(checkpoints)
        checkpoint_result = _checkpoint_checks(
            conn, run_id, home=Path(home) if home is not None else None
        )
        for error in checkpoint_result["errors"]:
            result["errors"].append(
                "checkpoint {}: {}".format(error.get("seq"), error["message"])
            )
        result["checkpoint_errors"] = checkpoint_result["errors"]
        result["ok"] = chain_ok and checkpoint_result["ok"]
    local = (
        localize_tamper(conn, run_id)
        if not result["ok"]
        else {
            "first_bad_seq": None,
            "expected": None,
            "actual": None,
            "code": None,
        }
    )
    result["first_bad_seq"] = local["first_bad_seq"]
    result["expected"] = local["expected"]
    result["actual"] = local["actual"]
    result["code"] = local["code"]
    return result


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

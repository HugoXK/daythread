"""Resumable local reindex of the embedding store (#68 V2).

V1 created ``fact_embeddings`` and left it empty: a migration cannot embed a
large database without turning a schema upgrade into an unbounded job.  This
module fills the table on demand, and it is built for the two things that make
that safe to run on a real store -- it is *resumable* and it is *idempotent*.

One batch of ``--batch`` facts is embedded, the checkpoint is advanced and the
transaction committed as a unit, so an interruption (a crash, a kill, a full
disk) rolls the whole batch back and the next run starts at the same fact.  The
checkpoint lives in the ``meta`` table rather than a new schema version: a
reindex needs no new shape, and forcing a v35 migration on every store just for
a cursor would make this slice destructive.  The ``content_hash`` V1 stores is
the idempotence key: a second pass over unchanged facts embeds them, sees the
same hash, and reports ``unchanged`` without writing.

The run is offline by construction -- it reads the local database and nothing
else -- and ``tests/test_reindex.py`` asserts both the import graph and a real
run with ``socket.socket`` patched.  A corrupt stored vector is discarded and
re-embedded (counted as ``bad_vectors``); a fact erased between the batch
selection and its turn is counted as ``skipped``; a fact that is soft-deleted
is never embedded.  A model whose stored vectors have another dimension is
refused before the first write: two widths cannot be compared by cosine.

V3 reads this store as search's optional semantic source, so a reindex can
change a query result.  A reader ignores a stored vector whose content hash no
longer matches the fact (an edit or reclassification since the embed), so stale
vectors cannot be ranked; the next run refreshes them.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from . import vectors

CHECKPOINT_KEY = "reindex_state"
DEFAULT_BATCH_SIZE = 64
MAX_BATCH_SIZE = 10000

_COUNTERS = ("processed", "stored", "unchanged", "skipped", "bad_vectors", "batches")

Progress = Callable[[Dict[str, Any]], None]


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _check_batch_size(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("batch size must be an integer")
    if value < 1 or value > MAX_BATCH_SIZE:
        raise ValueError(
            "batch size must be between 1 and {}, got {}".format(MAX_BATCH_SIZE, value)
        )
    return value


def _check_limit(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("limit must be an integer")
    if value < 0:
        raise ValueError("limit must not be negative")
    return value


def _new_state(model: str, dim: int) -> Dict[str, Any]:
    now = _utc_now()
    state: Dict[str, Any] = {
        "model": model,
        "dim": dim,
        "cursor": "",
        "started_at": now,
        "updated_at": now,
        "done": False,
    }
    for key in _COUNTERS:
        state[key] = 0
    return state


def _read_checkpoint(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT value FROM meta WHERE key = ?", (CHECKPOINT_KEY,)
    ).fetchone()
    if row is None:
        return None
    try:
        state = json.loads(row["value"])
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "the reindex checkpoint is unreadable ({}); pass --restart to drop it".format(
                exc
            )
        ) from exc
    if (
        not isinstance(state, dict)
        or not isinstance(state.get("model"), str)
        or not isinstance(state.get("dim"), int)
        or not isinstance(state.get("cursor"), str)
    ):
        raise ValueError(
            "the reindex checkpoint is malformed; pass --restart to drop it"
        )
    for key in _COUNTERS:
        if not isinstance(state.get(key), int) or state[key] < 0:
            raise ValueError(
                "the reindex checkpoint is malformed; pass --restart to drop it"
            )
    state["done"] = bool(state.get("done"))
    return state


def _write_checkpoint(conn: sqlite3.Connection, state: Dict[str, Any]) -> None:
    payload = {key: state[key] for key in sorted(state)}
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
        (CHECKPOINT_KEY, json.dumps(payload, sort_keys=True, separators=(",", ":"))),
    )


def read_checkpoint(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
    """The persisted reindex cursor and counters, or ``None`` before the first run."""
    return _read_checkpoint(conn)


def _resolve_dim(
    conn: sqlite3.Connection, model: str, requested: Optional[int]
) -> int:
    """The dimension to reindex at, refusing to mix widths under one model.

    ``embedding_meta`` is the registry V1 writes on the first store; once a model
    is registered its dimension is authoritative, so an explicit request that
    disagrees is an error rather than a silent re-embedding of the store at a
    width nothing else expects.
    """
    registered = conn.execute(
        "SELECT dim FROM embedding_meta WHERE model = ?", (model,)
    ).fetchone()
    if registered is not None:
        registered_dim = vectors._check_dim(int(registered["dim"]))
        if requested is not None and vectors._check_dim(requested) != registered_dim:
            raise ValueError(
                "model {} is registered at dim {}, refusing dim {}".format(
                    model, registered_dim, requested
                )
            )
        dim = registered_dim
    else:
        dim = vectors._check_dim(
            vectors.DEFAULT_DIM if requested is None else requested
        )
    for row in conn.execute(
        "SELECT DISTINCT dim FROM fact_embeddings WHERE model = ?", (model,)
    ):
        stored_dim = int(row["dim"])
        if stored_dim != dim:
            raise ValueError(
                "model {} has a stored vector at dim {} but this reindex uses dim"
                " {}; refusing to mix widths (delete the stray rows, then rerun"
                " with --restart)".format(model, stored_dim, dim)
            )
    return dim


def _discard_corrupt_vector(
    conn: sqlite3.Connection, fact_id: str, model: str, dim: int
) -> bool:
    """Drop a stored blob that cannot be decoded; the fact is re-embedded.

    A blob of the wrong length, a non-finite float or a row at another width is
    not repairable in place, and ``vectors.store`` cannot overwrite it because
    its own read of the row would raise first.  Deleting it and re-embedding in
    the same transaction is the repair; the caller counts it.
    """
    row = conn.execute(
        "SELECT dim, vector FROM fact_embeddings WHERE fact_id = ? AND model = ?",
        (fact_id, model),
    ).fetchone()
    if row is None:
        return False
    try:
        stored_dim = int(row["dim"])
        if stored_dim != dim:
            raise ValueError("stored at dim {}".format(stored_dim))
        vectors.decode(row["vector"], dim=stored_dim)
    except (TypeError, ValueError):
        conn.execute(
            "DELETE FROM fact_embeddings WHERE fact_id = ? AND model = ?",
            (fact_id, model),
        )
        return True
    return False


def _report(
    conn: sqlite3.Connection,
    state: Dict[str, Any],
    run_processed: int,
    resumed: bool,
) -> Dict[str, Any]:
    report = dict(state)
    report["run_processed"] = run_processed
    report["resumed"] = resumed
    report["embeddings"] = vectors.count(conn, model=state["model"])
    return report


def reindex(
    conn: sqlite3.Connection,
    *,
    model: str = vectors.DEFAULT_MODEL,
    dim: Optional[int] = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    limit: Optional[int] = None,
    restart: bool = False,
    progress: Optional[Progress] = None,
) -> Dict[str, Any]:
    """Embed every live fact under ``model``, resuming at the last committed batch.

    ``limit`` stops the run at a batch boundary (never mid-batch): the store then
    holds every fact up to the checkpoint and the next call continues from it.
    ``restart`` drops an unfinished checkpoint and starts from the first fact;
    an unfinished run for another model is an error, not something to overwrite
    silently, because mixing two models' vectors would corrupt the index V3
    reads.
    """
    model = vectors._check_model(model)
    batch_size = _check_batch_size(batch_size)
    limit = _check_limit(limit)
    dim = _resolve_dim(conn, model, dim)

    if restart:
        conn.execute("DELETE FROM meta WHERE key = ?", (CHECKPOINT_KEY,))
        conn.commit()

    state = None if restart else _read_checkpoint(conn)
    resumed = state is not None and not state["done"]
    if resumed:
        assert state is not None
        if state["model"] != model:
            raise ValueError(
                "an unfinished reindex for model {!r} is at fact {}; finish it or"
                " pass --restart".format(
                    state["model"], (state["cursor"] or "the start")[:8]
                )
            )
        if state["dim"] != dim:
            raise ValueError(
                "an unfinished reindex for model {!r} uses dim {}, refusing dim {};"
                " pass --restart".format(model, state["dim"], dim)
            )
        state["updated_at"] = _utc_now()
    else:
        state = _new_state(model, dim)

    cursor = state["cursor"]
    run_processed = 0
    remaining = limit
    while True:
        take = batch_size if remaining is None else min(batch_size, remaining)
        if take <= 0:
            break
        rows = conn.execute(
            "SELECT id FROM facts WHERE deleted_at IS NULL"
            " AND superseded_by IS NULL AND id > ? ORDER BY id LIMIT ?",
            (cursor, take),
        ).fetchall()
        if not rows:
            state["done"] = True
            state["updated_at"] = _utc_now()
            _write_checkpoint(conn, state)
            conn.commit()
            break

        stamp = _utc_now()
        batch_cursor = cursor
        counts = {key: 0 for key in _COUNTERS}
        counts["batches"] = 1
        try:
            for row in rows:
                fact_id = row["id"]
                counts["processed"] += 1
                if _discard_corrupt_vector(conn, fact_id, model, dim):
                    counts["bad_vectors"] += 1
                outcome = vectors.store(
                    conn, fact_id, model=model, dim=dim, now=stamp
                )
                if outcome == "stored":
                    counts["stored"] += 1
                elif outcome == "unchanged":
                    counts["unchanged"] += 1
                else:
                    counts["skipped"] += 1
                batch_cursor = fact_id
        except BaseException:
            # The batch is all-or-nothing: the cursor and the rows it covers
            # must land together, or a resume would skip the facts that were
            # written but not checkpointed.
            conn.rollback()
            raise

        cursor = batch_cursor
        state["cursor"] = batch_cursor
        for key in _COUNTERS:
            state[key] += counts[key]
        state["updated_at"] = stamp
        _write_checkpoint(conn, state)
        conn.commit()
        run_processed += counts["processed"]
        if progress is not None:
            progress(dict(state))
        if remaining is not None:
            remaining -= counts["processed"]
            if remaining <= 0:
                break

    return _report(conn, state, run_processed, resumed)


__all__ = [
    "CHECKPOINT_KEY",
    "DEFAULT_BATCH_SIZE",
    "MAX_BATCH_SIZE",
    "read_checkpoint",
    "reindex",
]

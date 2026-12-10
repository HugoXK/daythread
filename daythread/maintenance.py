"""Retention, pruning, and database housekeeping."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from . import audit_sink, connector_governor, connectors, obs

FINAL_RUN_STATES = (
    "completed",
    "failed",
    "timed_out",
    "rejected",
    "denied",
    "undone",
    "cancelled",
    "undo_failed",
    "compensated",
    "compensation_failed",
)


def stats(conn: sqlite3.Connection) -> Dict[str, Any]:
    tables = (
        "facts",
        "events",
        "runs",
        "run_steps",
        "audit",
        "model_usage",
        "idempotency",
        "connector_items",
        "messages",
        "candidates",
        "signals",
        "notifications",
        "scheduler_runs",
        "webhook_events",
        "webhook_subscriptions",
        "webhook_dlq",
    )
    counts = {}
    for table in tables:
        counts[table] = conn.execute("SELECT COUNT(*) FROM {}".format(table)).fetchone()[0]
    page_count = conn.execute("PRAGMA page_count").fetchone()[0]
    page_size = conn.execute("PRAGMA page_size").fetchone()[0]
    return {
        "counts": counts,
        "db_bytes": int(page_count) * int(page_size),
        "free_pages": conn.execute("PRAGMA freelist_count").fetchone()[0],
        "journal_mode": conn.execute("PRAGMA journal_mode").fetchone()[0],
    }


def prune(
    conn: sqlite3.Connection,
    older_than_days: int = 90,
    keep_recent_runs: int = 200,
    vacuum: bool = False,
    now: Optional[datetime] = None,
) -> Dict[str, int]:
    """Drop rows past retention and return a per-table count of what went.

    ``now`` is the clock the retention cutoffs are measured against.  It exists
    so a caller that injects a clock somewhere else can prune on that same
    clock: the connector governor's usage rows are judged against
    ``USAGE_RETENTION_DAYS``, so a frozen test clock that has aged past that
    window would otherwise have its "current" quota rows trimmed as if they
    were old.  It governs every table pruned below except the audit chain,
    which ``obs.prune_audit`` keeps on wall time and its own export/anchoring
    rules.
    """
    if older_than_days < 0:
        raise ValueError("older_than_days must be >= 0")
    keep_recent_runs = max(int(keep_recent_runs), 0)
    reference = datetime.now(timezone.utc) if now is None else now
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    else:
        # Every retention comparison below is lexicographic against stored UTC
        # timestamps, so an aware clock in another offset has to be converted,
        # not merely accepted: `+08:00` formats to a cutoff that sorts out of
        # order and deletes rows still inside the window.  Same contract as
        # `connector_governor._utc`.
        reference = reference.astimezone(timezone.utc)
    cutoff = (reference - timedelta(days=int(older_than_days))).replace(
        microsecond=0
    ).isoformat()
    removed: Dict[str, int] = {}

    run_filter = "state IN ({}) AND updated_at < ?".format(
        ", ".join("?" for _ in FINAL_RUN_STATES)
    )
    params = list(FINAL_RUN_STATES) + [cutoff]
    run_ids_sql = (
        "SELECT id FROM runs WHERE {} ORDER BY updated_at DESC LIMIT -1 OFFSET ?".format(
            run_filter
        )
    )
    run_params = params + [keep_recent_runs]
    # approvals has no foreign key, so it survives the run delete above and
    # would keep the full plan text (and any secret in it) in backups (#354).
    removed["approvals"] = conn.execute(
        "DELETE FROM approvals WHERE run_id IN ({})".format(run_ids_sql),
        run_params,
    ).rowcount
    removed["run_steps"] = conn.execute(
        "DELETE FROM run_steps WHERE run_id IN ({})".format(run_ids_sql),
        run_params,
    ).rowcount
    removed["runs"] = conn.execute(
        "DELETE FROM runs WHERE id IN ({})".format(run_ids_sql),
        run_params,
    ).rowcount

    # The maintenance tick is an explicit drain path. Doing it before the
    # prune lets a successful sink advance its cursor first; a failed sink
    # leaves the cursor unchanged, so the retention guard below keeps its rows.
    audit_sink.flush_all(conn)

    # Audit rows are only pruned behind a verified export and outside the
    # newest checkpoint window; the helper records the new chain floor so
    # `dt audit --verify` still proves everything that remains.
    removed.update(obs.prune_audit(conn, older_than_days=older_than_days))

    simple = (
        ("events", "ts"),
        ("model_usage", "ts"),
        ("idempotency", "ts"),
        ("messages", "ts"),
        ("candidates", "created_at"),
        ("signals", "ts"),
        ("feedback", "ts"),
        ("briefings", "created_at"),
        ("notifications", "ts"),
        ("scheduler_runs", "started_at"),
        ("model_cache", "expires_at"),
        ("webhook_events", "ts"),
        ("webhook_dlq", "created_at"),
    )
    for table, column in simple:
        removed[table] = conn.execute(
            "DELETE FROM {} WHERE {} < ?".format(table, column), (cutoff,)
        ).rowcount

    # `connector_items` is pruned by storage time, but a task watermark still
    # compares the rows inside its own stamp against this table to decide
    # "already stored" (`connectors._drop_stored_task_rows`). Pruning that
    # stamp makes the next pass re-ingest a row it already had (#295), so the
    # rows the watermark still consults are pinned; a connector without a
    # readable watermark prunes exactly as before.
    pinned = connectors.task_rows_pinned_by_retention(conn, cutoff)
    if pinned:
        # The pinned ids travel in a temp table: `NOT IN (?,?,...)` would hit
        # SQLite's bound-variable limit when one provider second holds a bulk
        # import, and batching that list would delete the rows in every other
        # batch.
        conn.execute("DROP TABLE IF EXISTS temp.pinned_connector_items")
        conn.execute("CREATE TEMP TABLE pinned_connector_items(id TEXT PRIMARY KEY)")
        conn.executemany(
            "INSERT INTO pinned_connector_items(id) VALUES(?)",
            [(item_id,) for item_id in sorted(pinned)],
        )
        removed["connector_items"] = conn.execute(
            "DELETE FROM connector_items WHERE ts < ? AND id NOT IN "
            "(SELECT id FROM pinned_connector_items)",
            (cutoff,),
        ).rowcount
        conn.execute("DROP TABLE pinned_connector_items")
    else:
        removed["connector_items"] = conn.execute(
            "DELETE FROM connector_items WHERE ts < ?", (cutoff,)
        ).rowcount

    # Governor usage keeps its own, much shorter retention: the quota windows
    # are per minute and the table would otherwise grow without bound.  It does
    # not follow `older_than_days`, because keeping two days is what lets a
    # request just after midnight still read the previous UTC day bucket.
    removed["connector_usage"] = connector_governor.trim(
        conn,
        older_than_days=connector_governor.USAGE_RETENTION_DAYS,
        now=reference,
    )

    old_window = int(reference.timestamp()) - 2 * 86400
    removed["api_rate"] = conn.execute(
        "DELETE FROM api_rate WHERE window_start < ?", (old_window,)
    ).rowcount

    conn.execute("PRAGMA optimize")
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.OperationalError:
        pass
    conn.commit()
    if vacuum:
        conn.execute("VACUUM")
    return {key: int(value) for key, value in removed.items() if value}

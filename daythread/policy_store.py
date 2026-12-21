"""Persisted policy versions: atomic activation, rollback, and the version cache.

A *document* (``{"version": 1, "rules": [...]}``) is the unit that is validated,
stored, activated and rolled back to. Two tables back it:

- ``policy_versions`` keeps the immutable document bytes plus their digest, so a
  rollback restores the version that was activated, not a re-parse of today's text.
- ``policy_rules`` is the materialized form (one row per rule, scoped by version) that
  evaluation reads. Rows are keyed by ``(version, id)``: the same rule id may appear in
  several versions, which is what makes keeping old versions possible at all.

Activation is one transaction over the new version's rows, the ``policy_versions``
row and the ``policy.active_version`` setting, so a crash leaves either the old
version or the new one active and never a mixture.

This module also holds slice c2: ``rollback()`` re-activates a stored version from its
stored bytes, ``load_active()`` caches the active version by version id, and an
unreadable active version raises instead of falling back to legacy. Slice d2 wires the
active version into ``runtime._decisions()``, which also treats a missing
``policy.active_version`` pointer next to stored versions as an error rather than a
legacy fallback; there is still no CLI surface (that is b2).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from typing import Any, Dict, Optional, Tuple

from . import ledger, obs, policy

ACTIVE_VERSION_KEY = "policy.active_version"
SETTINGS_TABLE = "settings"

# One entry is enough: evaluation always asks for the active version, and a change of
# ``policy.active_version`` must never be served from this cache. The database
# identity is part of the key because one process can point at several databases
# (tests, and the CLI does exactly that).
_cached_lock = threading.Lock()
_cached: Optional[Tuple[object, int, Tuple[policy.Rule, ...]]] = None


def _database_id(conn: sqlite3.Connection) -> object:
    row = conn.execute("PRAGMA database_list").fetchone()
    path = row[2] if row is not None else ""
    return path or ("connection", id(conn))


def clear_cache() -> None:
    """Drop the process cache. Activation and rollback do this themselves."""
    global _cached
    with _cached_lock:
        _cached = None


class PolicyVersionError(policy.PolicyRuleError):
    """A stored version could not be activated, loaded or rolled back."""


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def canonical_document(document: object) -> str:
    """Stable bytes for one document: the form version digests and exports use."""
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def document_digest(document: object) -> str:
    return hashlib.sha256(canonical_document(document).encode("utf-8")).hexdigest()


def _begin(conn: sqlite3.Connection) -> None:
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as exc:
        raise PolicyVersionError(
            "cannot start activation: {} (another writer holds the database; "
            "retry when it exits)".format(exc)
        ) from exc


def active_version(conn: sqlite3.Connection) -> Optional[int]:
    """The version evaluation should use, or ``None`` when no document is active."""
    row = conn.execute(
        "SELECT value FROM {} WHERE key = ?".format(SETTINGS_TABLE), (ACTIVE_VERSION_KEY,)
    ).fetchone()
    if row is None or row["value"] in (None, ""):
        return None
    try:
        version = int(row["value"])
    except (TypeError, ValueError) as exc:
        raise PolicyVersionError(
            "settings.{}: unreadable version {!r}".format(ACTIVE_VERSION_KEY, row["value"])
        ) from exc
    return version


def load_version(conn: sqlite3.Connection, version: int) -> Tuple[str, Tuple[policy.Rule, ...]]:
    """Return ``(digest, rules)`` for one stored version, or raise."""
    row = conn.execute(
        "SELECT document_json, digest FROM policy_versions WHERE version = ?", (version,)
    ).fetchone()
    if row is None:
        raise PolicyVersionError("policy version {} does not exist".format(version))
    stored = json.loads(row["document_json"])
    # The stored bytes are what the digest attests. Recompute it here so a version id
    # can never vouch for bytes rewritten out of band: migration v20 has no
    # immutability trigger, and rollback, export and the ledger all quote this digest.
    if document_digest(stored) != row["digest"]:
        raise PolicyVersionError(
            "policy version {} does not match its stored digest".format(version)
        )
    rules = _rules_for(conn, version)
    # The rules table must be exactly what the stored document compiles to, in the
    # same canonical order: the table is read ORDER BY id, while a document keeps its
    # authored order, so comparing the two tuples directly would refuse a perfectly
    # valid document whose ids were not written in ascending order.
    _, expected_rules = policy.validate_document(stored)
    if _canonical(expected_rules) != _canonical(rules):
        raise PolicyVersionError(
            "policy version {} does not match its stored document".format(version)
        )
    return row["digest"], rules


def _canonical(rules: Tuple[policy.Rule, ...]) -> Tuple[policy.Rule, ...]:
    """Order-independent identity for a rule set: the order the table stores."""
    return tuple(sorted(rules, key=lambda rule: rule.id))


def _rules_for(conn: sqlite3.Connection, version: int) -> Tuple[policy.Rule, ...]:
    rows = conn.execute(
        "SELECT id, priority, enabled, match_json, decision, reason FROM policy_rules "
        "WHERE version = ? ORDER BY id",
        (version,),
    ).fetchall()
    rules = []
    for row in rows:
        rules.append(
            policy.Rule(
                id=row["id"],
                decision=row["decision"],
                match=json.loads(row["match_json"]),
                priority=int(row["priority"]),
                enabled=bool(row["enabled"]),
                reason=row["reason"],
            )
        )
    return tuple(rules)


def load_active(conn: sqlite3.Connection) -> Tuple[Optional[int], Tuple[policy.Rule, ...]]:
    """``(version, rules)`` for the active document, or ``(None, ())``.

    An unreadable active version raises ``PolicyVersionError``: a caller that cannot
    establish the active document must fail closed, not fall back to legacy settings.
    The cache is keyed by the version read from settings, so a version switch by
    another connection or process can never be served from a stale entry.
    """
    global _cached
    version = active_version(conn)
    if version is None:
        return None, ()
    database = _database_id(conn)
    with _cached_lock:
        cached = _cached
    if cached is not None and cached[0] == database and cached[1] == version:
        return version, cached[2]
    _, rules = load_version(conn, version)
    with _cached_lock:
        _cached = (database, version, rules)
    return version, rules


def load_document(conn: sqlite3.Connection, version: Optional[int] = None) -> Dict[str, Any]:
    """The stored bytes of the active (default) or named version.

    Export needs the authored document, and the digest is recomputed so a
    version number never vouches for bytes rewritten out of band.
    """
    target = active_version(conn) if version is None else int(version)
    if target is None:
        raise PolicyVersionError("no active policy document to export (legacy settings only)")
    row = conn.execute(
        "SELECT document_json, digest FROM policy_versions WHERE version = ?", (target,)
    ).fetchone()
    if row is None:
        raise PolicyVersionError("policy version {} does not exist".format(target))
    document = json.loads(row["document_json"])
    if document_digest(document) != row["digest"]:
        raise PolicyVersionError("policy version {} does not match its stored digest".format(target))
    return {"version": target, "digest": row["digest"], "document": document}


def _next_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT MAX(version) FROM policy_versions").fetchone()
    highest = row[0] if row is not None and row[0] is not None else 0
    return int(highest) + 1


def activate(
    conn: sqlite3.Connection,
    document: object,
    *,
    created_by: str = "cli",
    source: str = "policy.activated",
) -> Dict[str, Any]:
    """Validate, store and activate one document as a single atomic step.

    The document's own ``version`` field is the *format* version; the activation
    version is assigned here as one more than the highest stored one, so a document
    can be re-activated without pretending it is a new format. Activating bytes that
    are already stored reuses that row instead of growing the history.
    """
    _, rules = policy.validate_document(document)
    text = canonical_document(document)
    digest = document_digest(document)
    now = _now()
    _begin(conn)
    try:
        existing = conn.execute(
            "SELECT version FROM policy_versions WHERE digest = ?", (digest,)
        ).fetchone()
        if existing is not None:
            version = int(existing["version"])
        else:
            version = _next_version(conn)
            conn.execute(
                "INSERT INTO policy_versions(version, document_json, digest, created_at, created_by) "
                "VALUES (?, ?, ?, ?, ?)",
                (version, text, digest, now, created_by),
            )
            for rule in rules:
                conn.execute(
                    "INSERT INTO policy_rules"
                    "(id, version, priority, enabled, match_json, decision, reason, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        rule.id,
                        version,
                        rule.priority,
                        1 if rule.enabled else 0,
                        canonical_document(dict(rule.match)),
                        rule.decision,
                        rule.reason,
                        now,
                        now,
                    ),
                )
        conn.execute(
            "INSERT OR REPLACE INTO {} (key, value) VALUES (?, ?)".format(SETTINGS_TABLE),
            (ACTIVE_VERSION_KEY, str(version)),
        )
        ledger.append_event(
            conn,
            "policy",
            source,
            {
                "version": version,
                "digest": digest,
                "rule_count": len(rules),
                "created_by": created_by,
            },
            commit=False,
        )
        obs.audit(
            conn,
            "policy.activated",
            actor=created_by,
            target=str(version),
            detail={
                "version": version,
                "digest": digest,
                "rule_count": len(rules),
                "created_by": created_by,
            },
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        clear_cache()
    return {"version": version, "digest": digest, "rule_count": len(rules)}


def rollback(
    conn: sqlite3.Connection,
    version: Optional[int] = None,
    *,
    created_by: str = "cli",
    source: str = "policy.rollback",
) -> Dict[str, Any]:
    """Re-activate a stored version, by default the one before the active version.

    Rollback never re-parses the currently active document: the target is loaded from
    its own stored ``document_json`` and its materialized rules must agree with it, or
    the rollback is refused and the current active version is left untouched. The
    pointer switch and the audit event happen in one transaction.
    """
    _begin(conn)
    try:
        current = active_version(conn)
        if version is None:
            if current is None:
                raise PolicyVersionError("no active policy version to roll back from")
            row = conn.execute(
                "SELECT MAX(version) FROM policy_versions WHERE version < ?", (current,)
            ).fetchone()
            if row is None or row[0] is None:
                raise PolicyVersionError(
                    "policy version {} has no earlier version to roll back to".format(current)
                )
            target = int(row[0])
        else:
            target = int(version)
        if current is not None and target == current:
            raise PolicyVersionError("policy version {} is already active".format(target))
        digest, rules = load_version(conn, target)
        conn.execute(
            "INSERT OR REPLACE INTO {} (key, value) VALUES (?, ?)".format(SETTINGS_TABLE),
            (ACTIVE_VERSION_KEY, str(target)),
        )
        ledger.append_event(
            conn,
            "policy",
            source,
            {
                "version": target,
                "digest": digest,
                "rule_count": len(rules),
                "created_by": created_by,
                "previous_version": current,
            },
            commit=False,
        )
        obs.audit(
            conn,
            "policy.rollback",
            actor=created_by,
            target=str(target),
            detail={
                "version": target,
                "digest": digest,
                "rule_count": len(rules),
                "created_by": created_by,
                "previous_version": current,
            },
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        clear_cache()
    return {
        "version": target,
        "digest": digest,
        "rule_count": len(rules),
        "previous_version": current,
    }


def versions(conn: sqlite3.Connection) -> Tuple[Dict[str, Any], ...]:
    rows = conn.execute(
        "SELECT version, digest, created_at, created_by FROM policy_versions ORDER BY version"
    ).fetchall()
    return tuple(dict(row) for row in rows)

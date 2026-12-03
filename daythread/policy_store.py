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

This slice does not wire the active version into ``runtime._decisions()`` yet (that is
d2), adds no CLI surface, and has no rollback or process cache (both are c2): the
functions here are the storage contract those callers will use.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from typing import Any, Dict, Optional, Tuple

from . import ledger, policy

ACTIVE_VERSION_KEY = "policy.active_version"
SETTINGS_TABLE = "settings"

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
    """``(version, rules)`` for the active document, or ``(None, ())``."""
    version = active_version(conn)
    if version is None:
        return None, ()
    _, rules = load_version(conn, version)
    return version, rules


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
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"version": version, "digest": digest, "rule_count": len(rules)}


def versions(conn: sqlite3.Connection) -> Tuple[Dict[str, Any], ...]:
    rows = conn.execute(
        "SELECT version, digest, created_at, created_by FROM policy_versions ORDER BY version"
    ).fetchall()
    return tuple(dict(row) for row in rows)

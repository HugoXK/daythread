"""Per-entity taint propagation with a fail-closed join (#355).

A run-level flag is not enough: a webhook payload or a connector item that a
plan consumes has to contaminate the step that reads it.  ``taint_sources`` is
the evidence table (entity -> taint -> source event); ``effective`` joins the
declared run taint with every entity a step names, and any reference it cannot
resolve raises the result to ``untrusted`` rather than trusting a broken row.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Tuple

TRUSTED = "trusted"
UNTRUSTED = "untrusted"
LEVELS = (TRUSTED, UNTRUSTED)

# Step args that name an entity whose taint the step consumes.  A key that is
# present but names nothing is an unknown reference, so the join fails closed.
REFERENCE_KEYS = {
    "message_id": "message",
    "webhook_id": "webhook",
    "event_id": "webhook",
    "connector_item_id": "connector_item",
    "item_id": "connector_item",
    "mcp_result_id": "mcp_result",
    "connector_result_id": "connector_result",
    "model_output_id": "model_output",
}

# Tools whose result crosses an external boundary record an untrusted result
# entity of this type under ``result_id = "<run_id>:<step_id>"`` (#53 S2).
RESULT_ENTITY_TYPES = {
    "mcp.call": "mcp_result",
    "connector.call": "connector_result",
    "connector.sync": "connector_result",
    "brief.generate": "model_output",
}


def normalize(value: Any) -> str:
    """Return a taint level; anything unrecognised is ``untrusted``."""
    return value if value in LEVELS else UNTRUSTED


def _scalar_leaves(value: Any) -> List[str]:
    """Flatten one declared reference to the scalar ids it names."""
    if isinstance(value, dict):
        leaves: List[str] = []
        for item in value.values():
            leaves.extend(_scalar_leaves(item))
        return leaves
    if isinstance(value, (list, tuple)):
        leaves = []
        for item in value:
            leaves.extend(_scalar_leaves(item))
        return leaves
    if value is None:
        return []
    text = str(value).strip()
    return [text] if text else []


# Tools that carry their payload one level down (``mcp.call`` and
# ``connector.call`` read ``args["arguments"]``; ``daythread/tools.py``).  A
# reference inside that mapping names the same entity as a top-level one, so
# the join has to read it too.
NESTED_ARGUMENT_KEYS = ("arguments",)

# ``tools.connector_call`` and ``tools.mcp_call`` accept the payload both as a
# mapping and as a JSON string (they ``json.loads`` a string themselves), and a
# caller may wrap it as ``{"arguments": {...}}``.  A payload the join cannot
# decode is a reference it cannot answer for, so it is reported under this
# entity type with an empty id and the join fails closed on it.
BROKEN_PAYLOAD_ENTITY = "arguments"
MAX_PAYLOAD_DEPTH = 8


def _payload_scopes(args: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], bool]:
    """Return the payload mappings below ``args`` and whether one is broken.

    The payload is accepted exactly as the tool layer accepts it: a mapping, or
    a JSON string that decodes to one, optionally wrapped again as
    ``{"arguments": ...}``.  A string that is not JSON, or that decodes to
    something other than a mapping, is broken -- not absent.
    """
    scopes: List[Dict[str, Any]] = []
    current = args
    for _ in range(MAX_PAYLOAD_DEPTH):
        nested = current.get("arguments")
        if nested is None:
            return scopes, False
        if isinstance(nested, str):
            try:
                nested = json.loads(nested)
            except ValueError:
                return scopes, True
        if not isinstance(nested, dict):
            return scopes, True
        scopes.append(nested)
        current = nested
    return scopes, False


def _scopes(args: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return the mappings a step's references may live in, outermost first."""
    nested, _broken = _payload_scopes(args)
    return [args] + nested


def references(step: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Return the ``(entity_type, entity_id)`` pairs a step's args declare.

    A reference key may carry a scalar or a container of scalars, because a
    plan sometimes wraps an id as ``[id]`` or ``{"id": id}``. Every scalar
    leaf is joined. A container that yields no scalar at all is a present but
    broken reference and is reported with an empty id, so the join fails
    closed instead of the step being treated as trusted. The nested payload
    of an ``arguments``-carrying tool is a scope of its own, so the entity it
    names is joined exactly like a top-level one; a payload that cannot be
    decoded is reported as a broken reference rather than dropped.
    """
    args = step.get("args")
    if not isinstance(args, dict):
        return []
    found: List[Tuple[str, str]] = []
    seen: set = set()
    nested, broken = _payload_scopes(args)
    if broken:
        found.append((BROKEN_PAYLOAD_ENTITY, ""))
        seen.add((BROKEN_PAYLOAD_ENTITY, ""))
    for scope in [args] + nested:
        for key, entity_type in REFERENCE_KEYS.items():
            if key not in scope:
                continue
            value = scope[key]
            if value is None:
                continue
            leaves = _scalar_leaves(value)
            if not leaves:
                pair = (entity_type, "")
                if pair not in seen:
                    seen.add(pair)
                    found.append(pair)
                continue
            for text in leaves:
                pair = (entity_type, text)
                if pair in seen:
                    continue
                seen.add(pair)
                found.append(pair)
    return found


def record(
    conn: sqlite3.Connection,
    entity_type: str,
    entity_id: str,
    taint: str,
    source_event_id: Optional[str] = None,
    created_at: Optional[str] = None,
) -> None:
    """Store one entity's taint; ``untrusted`` is sticky and never downgraded."""
    from .db import utc_now

    level = normalize(taint)
    stamp = created_at or utc_now()
    conn.execute(
        """
        INSERT INTO taint_sources(entity_type, entity_id, source_event_id, taint, created_at)
        VALUES(?, ?, ?, ?, ?)
        ON CONFLICT(entity_type, entity_id) DO UPDATE SET
            source_event_id = COALESCE(excluded.source_event_id, taint_sources.source_event_id),
            taint = CASE
                WHEN taint_sources.taint = 'untrusted' OR excluded.taint = 'untrusted'
                THEN 'untrusted' ELSE 'trusted' END
        """,
        (str(entity_type), str(entity_id), source_event_id, level, stamp),
    )


def lookup(
    conn: sqlite3.Connection, entity_type: str, entity_id: str
) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT entity_type, entity_id, source_event_id, taint, created_at "
        "FROM taint_sources WHERE entity_type = ? AND entity_id = ?",
        (str(entity_type), str(entity_id)),
    ).fetchone()
    if row is None:
        return None
    return {
        "entity_type": row["entity_type"],
        "entity_id": row["entity_id"],
        "source_event_id": row["source_event_id"],
        "taint": normalize(row["taint"]),
        "created_at": row["created_at"],
    }


def effective(
    conn: sqlite3.Connection,
    declared: Any,
    refs: Iterable[Tuple[str, str]],
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Join the declared taint with every referenced entity.

    Returns ``(level, sources, missing)``.  ``missing`` holds every reference
    the store cannot answer for; each one forces ``untrusted``.  A read error
    is not "no taint" either: the join denies by staying untrusted.
    """
    level = normalize(declared)
    sources: List[Dict[str, Any]] = []
    missing: List[Dict[str, Any]] = []
    for entity_type, entity_id in refs:
        try:
            row = lookup(conn, entity_type, entity_id)
        except sqlite3.Error as exc:
            level = UNTRUSTED
            missing.append(
                {
                    "entity_type": entity_type,
                    "entity_id": entity_id,
                    "error": str(exc),
                }
            )
            continue
        if row is None:
            level = UNTRUSTED
            missing.append({"entity_type": entity_type, "entity_id": entity_id})
            continue
        if row["taint"] != TRUSTED:
            level = UNTRUSTED
        sources.append(row)
    return level, sources, missing


def chain(conn: sqlite3.Connection, entity_type: str, entity_id: str) -> List[Dict[str, Any]]:
    """Return one entity's taint row plus the source event that carried it."""
    row = lookup(conn, entity_type, entity_id)
    return [] if row is None else [row]


def source_ids(sources: Iterable[Dict[str, Any]]) -> List[str]:
    """The entity ids a decision rests on, for the ledger payload."""
    ids: List[str] = []
    for item in sources:
        value = "{}:{}".format(item.get("entity_type"), item.get("entity_id"))
        if value not in ids:
            ids.append(value)
    return ids

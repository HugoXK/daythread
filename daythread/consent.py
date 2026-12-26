"""Standing consent: scoped, expiring, revocable grants (#52).

A consent records that the user already said yes to one *capability* reaching
one *resource* through one *connector*. It can only turn an ``ask`` into an
``allow``: a ``deny`` rule always wins, an untrusted device is ignored, and a
stale policy version invalidates the grant. Lookup failures fail closed.

Patterns are glob-only and deliberately narrow: regex metacharacters are
refused, a bare ``*`` is never a resource, and a wildcard needs the explicit
``allow_wildcard`` flag. Destructive capabilities need ``allow_destructive``.
"""

from __future__ import annotations

import fnmatch
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional

from . import obs
from .db import canonical, get_setting, json_load, utc_now
from .errors import ValidationError

POLICY_VERSION = 1
TAINT_DOWNGRADE = "taint.downgrade"

# One-way taint exit resource: an exact "<entity_type>:<entity_id>" entity.
ENTITY_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
WHITESPACE_RE = re.compile(r"\s")

# action -> the argument that names the resource it reaches.
RESOURCE_ARG = {
    "message.send": "to",
    "message.draft": "to",
    "note.write": "path",
    "shell.run": "command",
    "connector.call": "connector",
    "connector.sync": "connector",
    "mcp.call": "name",
    "calendar.add": "title",
    "calendar.move": "title",
    "calendar.cancel": "title",
    "task.create": "title",
    "task.update": "id",
    "task.done": "id",
    "memory.remember": "text",
    "memory.search": "query",
    "brief.generate": "kind",
    "taint.downgrade": "entity",
}
# action -> resource kind, used to validate that a grant has the right shape.
RESOURCE_KIND = {
    "message.send": "email",
    "message.draft": "email",
    "note.write": "path",
    "shell.run": "command",
    "connector.call": "connector",
    "connector.sync": "connector",
    "mcp.call": "name",
    "calendar.add": "name",
    "calendar.move": "name",
    "calendar.cancel": "name",
    "task.create": "name",
    "task.update": "id",
    "task.done": "id",
    "memory.remember": "text",
    "memory.search": "text",
    "brief.generate": "name",
    "taint.downgrade": "entity",
}
CONNECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/ -]*$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SCOPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
# Characters that mean "regular expression", not "file glob".
REGEX_META_RE = re.compile(r"[(){}\[\]\\^$+|]")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
BARE_WILDCARDS = frozenset({"*", "**", "*/*", "**/*"})


class ConsentError(ValidationError):
    """A consent request that would grant more than the user can grant."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_timestamp(value: Any, field: str) -> datetime:
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value or "").strip()
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            raise ConsentError("{}: expected an ISO 8601 timestamp, got {!r}".format(field, value))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def parse_expiry(value: Any) -> datetime:
    """Parse ``7d``/``12h``/``30m`` or an ISO timestamp into an instant."""
    if isinstance(value, datetime):
        return _parse_timestamp(value, "expires_at")
    text = str(value or "").strip()
    match = re.fullmatch(r"(\d+)([mhd])", text)
    if match:
        amount = int(match.group(1))
        if amount <= 0:
            raise ConsentError("expires_in must be a positive duration")
        unit = {"m": "minutes", "h": "hours", "d": "days"}[match.group(2)]
        return _now() + timedelta(**{unit: amount})
    if not text:
        raise ConsentError("expires_in or expires_at is required")
    try:
        moment = _parse_timestamp(text, "expires_at")
    except ConsentError:
        raise ConsentError(
            "expiry must be a duration like 7d, 12h, 30m or an ISO timestamp"
        )
    # A past timestamp is allowed on purpose: the grant is already expired and
    # never matches, but it stays in the ledger as history.
    return moment


def validate_pattern(
    pattern: Any, *, action: str, allow_wildcard: bool = False
) -> str:
    """Validate a glob-only resource pattern for the action's resource kind."""
    if not isinstance(pattern, str):
        raise ConsentError("resource must be a string")
    value = pattern.strip()
    if not value:
        raise ConsentError("resource must not be empty")
    if len(value) > 512:
        raise ConsentError("resource is too long (max 512 characters)")
    if CONTROL_RE.search(value):
        raise ConsentError("resource contains a control character")
    if action == TAINT_DOWNGRADE and (
        allow_wildcard or "*" in value or "?" in value
    ):
        raise ConsentError(
            "taint.downgrade grants require an exact entity; wildcards are not allowed"
        )
    if REGEX_META_RE.search(value):
        raise ConsentError(
            "resource is glob-only: regex metacharacters such as ( ) [ ] \\ ^ $ + | are refused"
        )
    if value in BARE_WILDCARDS or value.strip("*") == "":
        raise ConsentError(
            "a bare wildcard is not a resource; name the target (for example notes/*)"
        )
    wildcard = "*" in value or "?" in value
    if wildcard and not allow_wildcard:
        raise ConsentError(
            "resource wildcards need --allow-wildcard; grant an exact target by default"
        )
    if "://" in value or value.startswith("/"):
        raise ConsentError("resource must be a local path or address, not a URL")
    kind = RESOURCE_KIND.get(action, "text")
    if kind == "entity":
        if ":" not in value:
            raise ConsentError(
                "taint.downgrade resource must be an exact entity <entity_type>:<entity_id>"
            )
        entity_type, entity_id = value.split(":", 1)
        if not ENTITY_TYPE_RE.match(entity_type):
            raise ConsentError(
                "taint.downgrade resource entity type must match ^[a-z][a-z0-9_]*$"
            )
        if not entity_id:
            raise ConsentError(
                "taint.downgrade resource entity id must not be empty"
            )
        if WHITESPACE_RE.search(value):
            raise ConsentError(
                "taint.downgrade resource must not contain whitespace"
            )
        return value
    if kind == "email" and "@" not in value:
        raise ConsentError("resource for {} must look like an address".format(action))
    if kind == "email" and value.count("@") != 1:
        raise ConsentError("resource for {} must be one address".format(action))
    if kind == "path":
        segments = value.split("/")
        if ".." in segments or "." in segments:
            raise ConsentError("resource path must not contain . or .. segments")
    if kind in ("connector", "name", "id") and not NAME_RE.match(value.replace("*", "x").replace("?", "x")):
        raise ConsentError("resource for {} must be a plain name".format(action))
    if kind == "command" and not value.strip():
        raise ConsentError("resource for shell.run must be a command")
    return value


def _normalize_scopes(scopes: Any) -> List[str]:
    if scopes in (None, ""):
        return []
    if isinstance(scopes, str):
        items = [item.strip() for item in scopes.split(",")]
    elif isinstance(scopes, Iterable):
        items = [str(item).strip() for item in scopes]
    else:
        raise ConsentError("scopes must be a list or a comma-separated string")
    cleaned = []
    for item in items:
        if not item:
            continue
        if not SCOPE_RE.match(item):
            raise ConsentError("invalid scope {!r}".format(item))
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


def _connector(conn: sqlite3.Connection, value: Any) -> str:
    connector = str(value or "local").strip()
    if not CONNECTOR_RE.match(connector):
        raise ConsentError("invalid connector {!r}".format(value))
    return connector


def prepare(
    conn: sqlite3.Connection,
    *,
    action: str,
    resource: str,
    principal: str = "user",
    connector: str = "local",
    scopes: Any = None,
    note: Optional[str] = None,
    device_id: Optional[str] = None,
    expires_at: Any = None,
    expires_in: Any = None,
    allow_wildcard: bool = False,
    allow_destructive: bool = False,
    policy_version: int = POLICY_VERSION,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Validate a grant and return the column values, without writing."""
    from .tools import TOOLS

    if action not in TOOLS and action != TAINT_DOWNGRADE:
        raise ConsentError("unknown action {!r}".format(action))
    if (
        action in TOOLS
        and TOOLS[action].risk == "destructive"
        and not allow_destructive
    ):
        raise ConsentError(
            "{} is destructive or irreversible; pass --allow-destructive to grant it".format(action)
        )
    connector = _connector(conn, connector)
    clean_resource = validate_pattern(
        resource, action=action, allow_wildcard=allow_wildcard
    )
    if expires_in is not None and expires_at is not None:
        raise ConsentError("pass expires_in or expires_at, not both")
    if expires_in is None and expires_at is None:
        # A grant that never expires is not "standing", it is permanent; default
        # to a week and require the caller to say so explicitly for longer.
        expires_in = "7d"
    expiry = parse_expiry(expires_in if expires_in is not None else expires_at)
    if not isinstance(policy_version, int) or policy_version < 0:
        raise ConsentError("policy_version must be a positive integer")
    if note is not None and len(str(note)) > 500:
        raise ConsentError("note is too long (max 500 characters)")
    device = str(device_id or get_setting(conn, "device.id", "") or "").strip() or None
    moment = now or _now()
    return {
        "id": "consent-" + obs.new_trace_id()[:24],
        "principal": str(principal or "user"),
        "device_id": device,
        "connector": connector,
        "action": action,
        "resource": clean_resource,
        "scopes": _normalize_scopes(scopes),
        "note": str(note) if note else None,
        "policy_version": int(policy_version),
        "granted_at": moment.astimezone(timezone.utc).isoformat(),
        "expires_at": expiry.isoformat(),
        "revoked_at": None,
        "revoked_by": None,
    }


def insert(conn: sqlite3.Connection, prepared: Mapping[str, Any]) -> None:
    """Write a prepared grant inside the caller's transaction."""
    conn.execute(
        "INSERT INTO consents(id, principal, device_id, connector, action, resource,"
        " scopes, note, policy_version, granted_at, expires_at, revoked_at, revoked_by)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            prepared["id"],
            prepared["principal"],
            prepared["device_id"],
            prepared["connector"],
            prepared["action"],
            prepared["resource"],
            canonical(list(prepared["scopes"])),
            prepared["note"],
            prepared["policy_version"],
            prepared["granted_at"],
            prepared["expires_at"],
            prepared["revoked_at"],
            prepared["revoked_by"],
        ),
    )


def announce(
    conn: sqlite3.Connection, prepared: Mapping[str, Any], actor: str = "user"
) -> None:
    obs.audit(
        conn,
        "consent.granted",
        actor=actor,
        target=prepared["id"],
        detail={
            "connector": prepared["connector"],
            "action": prepared["action"],
            "resource": prepared["resource"],
            "scopes": list(prepared["scopes"]),
            "expires_at": prepared["expires_at"],
        },
    )
    obs.incr(conn, "consents.granted")


def grant(
    conn: sqlite3.Connection, *, actor: str = "user", **kwargs: Any
) -> Dict[str, Any]:
    """Grant a standing consent and audit it."""
    prepared = prepare(conn, **kwargs)
    insert(conn, prepared)
    conn.commit()
    announce(conn, prepared, actor=actor)
    return get(conn, prepared["id"])


def _row(row: sqlite3.Row) -> Dict[str, Any]:
    item = dict(row)
    item["scopes"] = json_load(item.get("scopes") or "[]") or []
    return item


def get(conn: sqlite3.Connection, consent_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM consents WHERE id = ?", (consent_id,)).fetchone()
    if row is None:
        raise ConsentError("unknown consent: {}".format(consent_id))
    item = _row(row)
    item["status"] = status(item)
    return item


def status(row: Mapping[str, Any], now: Optional[datetime] = None) -> str:
    moment = now or _now()
    if row.get("revoked_at"):
        return "revoked"
    if int(row.get("policy_version") or 0) != POLICY_VERSION:
        return "invalidated"
    expires_at = row.get("expires_at")
    if expires_at:
        try:
            if _parse_timestamp(expires_at, "expires_at") <= moment:
                return "expired"
        except ConsentError:
            return "invalid"
    return "active"


def _trusted_devices(conn: sqlite3.Connection) -> List[str]:
    raw = str(get_setting(conn, "consent.trusted_devices", "") or "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def match(
    conn: sqlite3.Connection,
    *,
    connector: str,
    action: str,
    resource: Optional[str],
    device_id: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """The active grant that covers this exact capability and resource."""
    if not resource:
        return None
    if not CONNECTOR_RE.match(str(connector or "")):
        return None
    rows = conn.execute(
        "SELECT * FROM consents WHERE connector = ? AND action = ?"
        " AND revoked_at IS NULL AND policy_version = ?"
        " ORDER BY granted_at DESC",
        (str(connector), str(action), POLICY_VERSION),
    ).fetchall()
    trusted = _trusted_devices(conn)
    device = str(device_id or get_setting(conn, "device.id", "") or "").strip()
    for row in rows:
        item = _row(row)
        if status(item, now=now) != "active":
            continue
        owner_device = item.get("device_id")
        if owner_device and owner_device not in trusted and owner_device != device:
            continue
        if fnmatch.fnmatchcase(str(resource), str(item["resource"])):
            return item
    return None


def extract(step: Mapping[str, Any]) -> Dict[str, Optional[str]]:
    """Derive the (connector, action, resource) a step would reach, or fail closed."""
    tool = str(step.get("tool") or "")
    args = step.get("args") or {}
    if not isinstance(args, Mapping):
        args = {}
    if tool in ("connector.call", "connector.sync"):
        connector = str(args.get("connector") or "")
        resource = connector
    elif tool == "mcp.call":
        connector = "mcp"
        resource = str(args.get("name") or args.get("tool") or "")
    else:
        connector = "local"
        name = RESOURCE_ARG.get(tool)
        value = args.get(name) if name else None
        resource = None if value is None else str(value)
    return {"connector": connector, "action": tool, "resource": resource}


def authorize(
    conn: sqlite3.Connection,
    step: Mapping[str, Any],
    decision: str,
) -> tuple:
    """Turn an ``ask`` into an ``allow`` when a standing consent covers the step."""
    if decision != "ask":
        return decision, None
    try:
        target = extract(step)
        found = match(
            conn,
            connector=target["connector"] or "",
            action=target["action"] or "",
            resource=target["resource"],
        )
    except sqlite3.Error:
        obs.incr(conn, "consents.lookup_failed")
        return decision, None
    if found is None:
        return decision, None
    obs.audit(
        conn,
        "consent.used",
        actor="agent",
        target=found["id"],
        detail={
            "connector": target["connector"],
            "action": target["action"],
            "resource": target["resource"],
            "run": step.get("run_id"),
        },
    )
    obs.incr(conn, "consents.matched")
    return "allow", found["id"]


def revoke(
    conn: sqlite3.Connection, consent_id: str, actor: str = "user"
) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM consents WHERE id = ?", (consent_id,)).fetchone()
    if row is None:
        raise ConsentError("unknown consent: {}".format(consent_id))
    if row["revoked_at"]:
        return get(conn, consent_id)
    moment = utc_now()
    conn.execute(
        "UPDATE consents SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL",
        (moment, str(actor), consent_id),
    )
    conn.commit()
    obs.audit(
        conn, "consent.revoked", actor=actor, target=consent_id,
        detail={"action": row["action"], "resource": row["resource"]},
    )
    obs.incr(conn, "consents.revoked")
    return get(conn, consent_id)


def list_consents(
    conn: sqlite3.Connection, include_inactive: bool = True, limit: int = 200
) -> List[Dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM consents ORDER BY granted_at DESC LIMIT ?",
        (max(int(limit), 1),),
    ).fetchall()
    items = []
    for row in rows:
        item = _row(row)
        item["status"] = status(item)
        if include_inactive or item["status"] == "active":
            items.append(item)
    return items

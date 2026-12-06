"""Signed webhook ingestion with replay protection and dedupe."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets as _secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from . import controls, obs, proactivity, taint
from .crypto import SecretVault
from .db import canonical, json_load, row_to_dict, set_setting, utc_now
from .errors import ValidationError

SIGNATURE_HEADER = "X-Daythread-Signature"
TIMESTAMP_HEADER = "X-Daythread-Timestamp"
DEFAULT_MAX_AGE = 300
SOURCE_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# The management API lives at /v1/webhooks/subscriptions, so no source may
# share that prefix (the routing test in test_webhook_subscriptions pins it).
RESERVED_SOURCE_PREFIX = "subscriptions"
SUBSCRIPTION_PROVIDERS = ("generic", "microsoft", "google", "feishu")


def set_secret(conn, home: Path, source: str, secret: str) -> None:
    if not source or not secret:
        raise ValidationError("source and secret are required")
    SecretVault(conn, Path(home)).set(_secret_name(source), secret)
    obs.audit(conn, "webhook.secret.set", actor="user", target=source)


def get_secret(conn, home: Path, source: str) -> str:
    return SecretVault(conn, Path(home)).get(_secret_name(source))


def delete_secret(conn, home: Path, source: str) -> None:
    SecretVault(conn, Path(home)).delete(_secret_name(source))
    obs.audit(conn, "webhook.secret.deleted", actor="user", target=source)


def sign(secret: str, body: bytes, timestamp: Optional[int] = None) -> Dict[str, str]:
    moment = str(int(timestamp if timestamp is not None else time.time()))
    message = moment.encode("ascii") + b"." + body
    signature = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return {"timestamp": moment, "signature": "sha256=" + signature}


def verify_request(
    secret: str,
    body: bytes,
    headers,
    mode: str = "generic",
    max_age: int = DEFAULT_MAX_AGE,
) -> bool:
    if mode == "generic":
        return verify(
            secret,
            body,
            _header(headers, TIMESTAMP_HEADER),
            _header(headers, SIGNATURE_HEADER),
            max_age=max_age,
        )
    if mode == "microsoft":
        try:
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        return hmac.compare_digest(str(payload.get("clientState", "")), secret)
    if mode == "google":
        return hmac.compare_digest(
            str(_header(headers, "X-Goog-Channel-Token") or ""), secret
        )
    if mode == "feishu":
        timestamp = _header(headers, "X-Lark-Request-Timestamp")
        nonce = _header(headers, "X-Lark-Request-Nonce")
        signature = _header(headers, "X-Lark-Signature")
        if not timestamp or not nonce or not signature:
            return False
        try:
            moment = int(timestamp)
        except (TypeError, ValueError):
            return False
        if abs(int(time.time()) - moment) > max_age:
            return False
        message = (str(timestamp) + str(nonce) + secret).encode("utf-8") + body
        expected = hashlib.sha256(message).hexdigest()
        return hmac.compare_digest(signature, expected)
    return False


def _header(headers, name: str) -> Optional[str]:
    try:
        value = headers.get(name)
        if value is not None:
            return value
        return headers.get(name.lower())
    except AttributeError:
        return None


def verify(
    secret: str,
    body: bytes,
    timestamp: Optional[str],
    signature: Optional[str],
    max_age: int = DEFAULT_MAX_AGE,
) -> bool:
    if not timestamp or not signature:
        return False
    try:
        moment = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(int(time.time()) - moment) > max_age:
        return False
    expected = sign(secret, body, timestamp=moment)["signature"]
    return hmac.compare_digest(signature, expected)


def ingest(
    conn,
    source: str,
    payload: Dict[str, Any],
    dedupe_key: Optional[str] = None,
) -> Dict[str, Any]:
    controls.refuse_if_safe_mode(conn, "webhook ingest")
    controls.refuse_if_frozen(conn, "external", "webhook ingest")
    if not isinstance(payload, dict):
        raise ValidationError("payload must be an object")
    event_id = uuid4().hex
    cursor = conn.execute(
        """
        INSERT OR IGNORE INTO webhook_events(id, source, dedupe_key, payload, ts, status)
        VALUES(?, ?, ?, ?, ?, 'accepted')
        """,
        (event_id, source, dedupe_key, canonical(payload), utc_now()),
    )
    conn.execute(
        "UPDATE webhook_subscriptions SET last_used_at = ? WHERE source = ?",
        (utc_now(), source),
    )
    conn.commit()
    if cursor.rowcount == 0:
        row = conn.execute(
            "SELECT * FROM webhook_events WHERE source = ? AND dedupe_key = ?",
            (source, dedupe_key),
        ).fetchone()
        return {
            "duplicate": True,
            "event_id": row["id"] if row else None,
            "signal_id": None,
        }
    # #355: the event itself is untrusted evidence. Recording it here is what
    # lets a step that names this id join to `untrusted` instead of inheriting
    # a trusted run flag.
    taint.record(conn, "webhook", event_id, "untrusted", source_event_id=event_id)
    conn.commit()
    signal_ids = []
    values = payload.get("value") if isinstance(payload.get("value"), list) else None
    if values:
        for index, item in enumerate(values):
            if not isinstance(item, dict):
                continue
            signal = proactivity.ingest_signal(
                conn,
                source="webhook:{}".format(source),
                kind="event",
                payload=item,
                dedupe_key=str(item.get("id") or "{}-{}".format(dedupe_key, index)),
                taint="untrusted",
            )
            signal_ids.append(signal["id"])
    else:
        signal = proactivity.ingest_signal(
            conn,
            source="webhook:{}".format(source),
            kind="event",
            payload=payload,
            dedupe_key=dedupe_key,
            taint="untrusted",
        )
        signal_ids.append(signal["id"])
    obs.incr(conn, "webhooks.ingested")
    obs.audit(
        conn,
        "webhook.ingested",
        actor="webhook",
        target=source,
        detail={"event_id": event_id, "signal_ids": signal_ids},
    )
    return {
        "duplicate": False,
        "event_id": event_id,
        "signal_id": signal_ids[0] if signal_ids else None,
        "signal_ids": signal_ids,
    }


def list_events(conn, limit: int = 50) -> List[Dict[str, Any]]:
    items = []
    for row in conn.execute(
        "SELECT * FROM webhook_events ORDER BY ts DESC LIMIT ?", (limit,)
    ).fetchall():
        item = row_to_dict(row)
        item["payload"] = json_load(item["payload"])
        items.append(item)
    return items


def _secret_name(source: str) -> str:
    return "webhook.{}".format(source)


def _subscription_row(row) -> Dict[str, Any]:
    item = row_to_dict(row)
    item["events"] = json_load(item["events"])
    return item


def create_subscription(
    conn,
    home: Path,
    source: str,
    provider: str = "generic",
    secret: Optional[str] = None,
    events: Optional[List[str]] = None,
    expires_at: Optional[str] = None,
) -> Dict[str, Any]:
    if not source or not SOURCE_PATTERN.match(source):
        raise ValidationError("invalid webhook source")
    if source.lower().startswith(RESERVED_SOURCE_PREFIX):
        raise ValidationError(
            "webhook source is reserved for the management API: {}".format(source)
        )
    if provider not in SUBSCRIPTION_PROVIDERS:
        raise ValidationError(
            "provider must be one of {}".format(", ".join(SUBSCRIPTION_PROVIDERS))
        )
    if expires_at:
        try:
            expires_at = datetime.fromisoformat(str(expires_at)).isoformat()
        except ValueError:
            raise ValidationError("expires_at must be an ISO date")
    existing = conn.execute(
        "SELECT id FROM webhook_subscriptions WHERE source = ?", (source,)
    ).fetchone()
    if existing:
        raise ValidationError("subscription for source {} already exists".format(source))
    value = str(secret or "").strip() or _secrets.token_urlsafe(32)
    set_secret(conn, Path(home), source, value)
    now = utc_now()
    subscription_id = uuid4().hex
    conn.execute(
        """
        INSERT INTO webhook_subscriptions(
            id, source, provider, events, status, expires_at, created_at, updated_at
        ) VALUES(?, ?, ?, ?, 'active', ?, ?, ?)
        """,
        (
            subscription_id,
            source,
            provider,
            canonical(list(events or [])),
            expires_at,
            now,
            now,
        ),
    )
    conn.commit()
    set_setting(conn, "webhook.{}.mode".format(source), provider)
    obs.audit(
        conn,
        "webhook.subscribed",
        actor="user",
        target=source,
        detail={"provider": provider},
    )
    return {
        "id": subscription_id,
        "source": source,
        "provider": provider,
        "events": list(events or []),
        "status": "active",
        "expires_at": expires_at,
        "created_at": now,
        "secret": value,
    }


def get_subscription(conn, source: str) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM webhook_subscriptions WHERE source = ?", (source,)
    ).fetchone()
    if row is None:
        raise KeyError("subscription not found: {}".format(source))
    return _subscription_row(row)


def list_subscriptions(
    conn,
    include_inactive: bool = True,
    expiring_days: Optional[int] = None,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    query = "SELECT * FROM webhook_subscriptions"
    if not include_inactive:
        query += " WHERE status = 'active'"
    query += " ORDER BY source"
    items = [_subscription_row(row) for row in conn.execute(query).fetchall()]
    if expiring_days is None:
        return items
    anchor = now or datetime.now(timezone.utc)
    if anchor.tzinfo is None:
        anchor = anchor.replace(tzinfo=timezone.utc)
    deadline = anchor + timedelta(days=expiring_days)
    expiring = []
    for item in items:
        if not item.get("expires_at"):
            continue
        try:
            moment = datetime.fromisoformat(str(item["expires_at"]))
        except ValueError:
            continue
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        if moment <= deadline:
            expiring.append(item)
    return expiring


def rotate_secret(conn, home: Path, source: str) -> Dict[str, Any]:
    subscription = get_subscription(conn, source)
    value = _secrets.token_urlsafe(32)
    set_secret(conn, Path(home), source, value)
    conn.execute(
        "UPDATE webhook_subscriptions SET updated_at = ? WHERE source = ?",
        (utc_now(), source),
    )
    conn.commit()
    obs.audit(conn, "webhook.secret.rotated", actor="user", target=source)
    return {**subscription, "secret": value}


def set_subscription_status(conn, source: str, status: str) -> Dict[str, Any]:
    if status not in ("active", "paused"):
        raise ValidationError("status must be active or paused")
    subscription = get_subscription(conn, source)
    conn.execute(
        "UPDATE webhook_subscriptions SET status = ?, updated_at = ? WHERE source = ?",
        (status, utc_now(), source),
    )
    conn.commit()
    action = "webhook.resumed" if status == "active" else "webhook.paused"
    obs.audit(conn, action, actor="user", target=source)
    return {**subscription, "status": status}


def delete_subscription(conn, home: Path, source: str) -> Dict[str, Any]:
    """Remove the row, mode and secret as one unit (#231).

    The secret is deleted first.  If that fails, the row and mode are still
    there, so a retry is meaningful and the ingest path cannot keep accepting
    deliveries for a subscription the management plane already reported gone.
    If the row/mode delete fails after the secret is gone, the secret is put
    back before the error is re-raised.
    """

    vault = SecretVault(conn, Path(home))
    name = _secret_name(source)
    try:
        subscription = get_subscription(conn, source)
    except KeyError:
        # Idempotent removal, and a chance to clear an orphan left by the old
        # half-delete order.  No audit row: nothing was subscribed.
        vault.delete(name)
        conn.execute(
            "DELETE FROM settings WHERE key = ?", ("webhook.{}.mode".format(source),)
        )
        conn.commit()
        return {"source": source, "deleted": False}
    try:
        secret = vault.get(name)
    except KeyError:
        secret = None
    vault.delete(name)
    try:
        conn.execute("DELETE FROM webhook_subscriptions WHERE source = ?", (source,))
        conn.execute(
            "DELETE FROM settings WHERE key = ?", ("webhook.{}.mode".format(source),)
        )
        conn.commit()
    except Exception:
        conn.rollback()
        if secret is not None:
            vault.set(name, secret)
        raise
    obs.audit(conn, "webhook.unsubscribed", actor="user", target=source)
    return {"source": subscription["source"], "deleted": True}

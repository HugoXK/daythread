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

from . import controls, dlp, obs, otel, proactivity, taint
from .crypto import SecretVault
from .db import (
    canonical,
    get_setting,
    json_load,
    row_to_dict,
    set_setting,
    utc_now,
)
from .errors import ValidationError

SIGNATURE_HEADER = "X-Daythread-Signature"
TIMESTAMP_HEADER = "X-Daythread-Timestamp"
DEFAULT_MAX_AGE = 300
SOURCE_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# The management API lives at /v1/webhooks/subscriptions and /v1/webhooks/dlq,
# so no source may share either prefix (the routing tests pin both).
RESERVED_SOURCE_PREFIXES = ("subscriptions", "dlq")
SUBSCRIPTION_PROVIDERS = ("generic", "microsoft", "google", "feishu")
MAX_PAYLOAD_BYTES = 262_144
EVENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
DLQ_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
RENEW_MODES = ("manual", "auto")
DLQ_STATUSES = ("failed", "replayed")
# "auto" means the user already consented to renewal at create time.  Only a
# source whose lifecycle Daythread owns can be renewed locally; provider APIs
# are deliberately out of scope (issue #90 non-goal), so they stay manual.
AUTO_RENEW_PROVIDERS = ("generic",)
RENEW_WARN_DAYS = 14
PROVIDER_MATRIX = {
    "generic": ("hmac_sha256", "timestamp_window", "dedupe"),
    "microsoft": ("client_state", "challenge_handshake", "dedupe"),
    "google": ("channel_token", "dedupe"),
    "feishu": ("sha256_signature", "timestamp_window", "dedupe"),
}


def provider_matrix() -> Dict[str, tuple]:
    """The checks each provider mode must satisfy; tests iterate this."""
    return {provider: tuple(checks) for provider, checks in PROVIDER_MATRIX.items()}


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


def capture_verification(
    mode: str, headers, raw: bytes
) -> Dict[str, Optional[str]]:
    """Return the re-suppliable verification material for a delivery.

    Only the signature token and the non-secret timestamp/nonce are returned.
    The caller stores a digest of the token, never the token itself, so an
    operator can prove the same delivery later without the queue holding a
    bearer secret.
    """
    if mode == "generic":
        return {
            "timestamp": _header(headers, TIMESTAMP_HEADER),
            "nonce": None,
            "signature": _header(headers, SIGNATURE_HEADER),
        }
    if mode == "feishu":
        return {
            "timestamp": _header(headers, "X-Lark-Request-Timestamp"),
            "nonce": _header(headers, "X-Lark-Request-Nonce"),
            "signature": _header(headers, "X-Lark-Signature"),
        }
    if mode == "google":
        return {
            "timestamp": None,
            "nonce": None,
            "signature": _header(headers, "X-Goog-Channel-Token"),
        }
    if mode == "microsoft":
        candidate = None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            parsed = None
        if isinstance(parsed, dict) and isinstance(parsed.get("clientState"), str):
            candidate = parsed["clientState"]
        return {"timestamp": None, "nonce": None, "signature": candidate}
    return {"timestamp": None, "nonce": None, "signature": None}


def _verify_replay_material(
    secret: str,
    body: bytes,
    mode: str,
    timestamp: Optional[str],
    nonce: Optional[str],
    signature: Optional[str],
) -> bool:
    """Verify a re-supplied delivery without enforcing its freshness window.

    A dead-letter row is by definition older than the live window; the
    timestamp is part of the signed message, so replay still proves the body
    was signed by the source secret even though it is no longer recent.
    """
    if not signature:
        return False
    if mode == "generic":
        if not timestamp:
            return False
        try:
            moment = int(timestamp)
        except (TypeError, ValueError):
            return False
        expected = sign(secret, body, timestamp=moment)["signature"]
        return hmac.compare_digest(signature, expected)
    if mode == "microsoft":
        try:
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        return hmac.compare_digest(str(payload.get("clientState", "")), secret)
    if mode == "google":
        return hmac.compare_digest(str(signature), secret)
    if mode == "feishu":
        if not timestamp or not nonce:
            return False
        message = (str(timestamp) + str(nonce) + secret).encode("utf-8") + body
        expected = hashlib.sha256(message).hexdigest()
        return hmac.compare_digest(signature, expected)
    return False


def ingest(
    conn,
    source: str,
    payload: Dict[str, Any],
    dedupe_key: Optional[str] = None,
) -> Dict[str, Any]:
    controls.refuse_if_safe_mode(conn, "webhook ingest")
    controls.refuse_if_frozen(conn, "external", "webhook ingest")
    if not source or not SOURCE_PATTERN.match(str(source)):
        raise ValidationError("invalid webhook source")
    return _ingest(conn, source, payload, dedupe_key=dedupe_key)


def _ingest(
    conn,
    source: str,
    payload: Dict[str, Any],
    dedupe_key: Optional[str] = None,
) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationError("payload must be an object")
    if dedupe_key is not None:
        dedupe_key = str(dedupe_key)
        if not EVENT_ID_PATTERN.match(dedupe_key):
            raise ValidationError("invalid webhook event id")
    encoded = canonical(payload)
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValidationError("webhook payload is too large")
    event_id = uuid4().hex
    if dedupe_key is not None:
        existing = conn.execute(
            "SELECT * FROM webhook_events WHERE source = ? AND dedupe_key = ?",
            (source, dedupe_key),
        ).fetchone()
        if existing is not None:
            return {
                "duplicate": True,
                "event_id": existing["id"],
                "signal_id": None,
            }
    with otel.family_span(
        conn, "webhook.ingest", {"webhook.source": source}
    ):
        return _accept_ingest(
            conn, source, payload, dedupe_key, encoded, event_id
        )


def _accept_ingest(
    conn,
    source: str,
    payload: Dict[str, Any],
    dedupe_key: Optional[str],
    encoded: str,
    event_id: str,
) -> Dict[str, Any]:
    values = payload.get("value") if isinstance(payload.get("value"), list) else None
    if values:
        items = [item for item in values if isinstance(item, dict)]
    else:
        items = [payload]
    proactivity.ensure_signal_capacity(conn, len(items))
    cursor = conn.execute(
        """
        INSERT OR IGNORE INTO webhook_events(id, source, dedupe_key, payload, ts, status)
        VALUES(?, ?, ?, ?, ?, 'accepted')
        """,
        (event_id, source, dedupe_key, encoded, utc_now()),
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
    created_ids = []
    signal_source = "webhook:{}".format(source)

    def _signal_existed(dedupe):
        window = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        return conn.execute(
            "SELECT 1 FROM signals WHERE source = ? AND kind = 'event'"
            " AND dedupe_key = ? AND taint = 'untrusted' AND ts >= ?",
            (signal_source, dedupe, window),
        ).fetchone() is not None

    try:
        if values:
            for index, item in enumerate(values):
                if not isinstance(item, dict):
                    continue
                item_dedupe = str(item.get("id") or "{}-{}".format(dedupe_key, index))
                existed = _signal_existed(item_dedupe)
                signal = proactivity.ingest_signal(
                    conn,
                    source=signal_source,
                    kind="event",
                    payload=item,
                    dedupe_key=item_dedupe,
                    taint="untrusted",
                )
                signal_ids.append(signal["id"])
                if not existed:
                    created_ids.append(signal["id"])
        else:
            existed = _signal_existed(dedupe_key)
            signal = proactivity.ingest_signal(
                conn,
                source=signal_source,
                kind="event",
                payload=payload,
                dedupe_key=dedupe_key,
                taint="untrusted",
            )
            signal_ids.append(signal["id"])
            if not existed:
                created_ids.append(signal["id"])
    except Exception:
        # Any failure while materialising the batch (per-item validation,
        # queue-full race, unexpected error) must undo the event, taint row
        # and any signals already committed for the items processed so far.
        conn.rollback()
        created_ids = list(dict.fromkeys(created_ids))
        for signal_id in created_ids:
            conn.execute("DELETE FROM signals WHERE id = ?", (signal_id,))
        if created_ids:
            obs.incr(conn, "signals.ingested", -len(created_ids))
        conn.execute(
            "DELETE FROM taint_sources WHERE entity_type = 'webhook' AND entity_id = ?",
            (event_id,),
        )
        conn.execute("DELETE FROM webhook_events WHERE id = ?", (event_id,))
        conn.commit()
        raise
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


def _event_id_from_payload(payload: Any) -> Optional[str]:
    if not isinstance(payload, dict):
        return None
    candidate = payload.get("id") or payload.get("event_id") or payload.get("dedupe_key")
    if isinstance(candidate, str) and EVENT_ID_PATTERN.match(candidate):
        return candidate
    return None


def _redacted_payload(raw: bytes) -> Dict[str, Any]:
    """Return a JSON-safe, secret-free view of a rejected delivery.

    The hash is over the original bytes; only this redacted object is stored.
    Redaction runs before parsing so a secret inside a malformed body is still
    removed.  There is deliberately no second encrypted copy: anything
    sensitive is already gone from what we keep.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", "replace")
    cleaned = dlp.redact(text)
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        parsed = {"raw": cleaned}
    if not isinstance(parsed, dict):
        parsed = {"raw": cleaned}
    return parsed


def record_failure(
    conn,
    source: str,
    raw: bytes,
    reason: str,
    event_id: Optional[str] = None,
    *,
    provider: str = "generic",
    signature: Optional[str] = None,
    signature_verified: bool = False,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist one rejected delivery in the dead-letter queue.

    A rejection is only acknowledged after this write commits.  Callers must
    turn an exception from here into a 5xx so the provider retries instead of
    seeing a silent success.

    The raw body is never retained.  We keep a redacted copy for diagnostics,
    the digest of the original bytes, the provider mode, the claimed event id,
    a digest of the signature header (or equivalent token), the verification
    result, and the non-secret timestamp/nonce needed to re-check a re-supplied
    delivery.  Neither payload copy is ever dispatched from here: replay needs
    the operator to supply the original body and signature again.
    """
    if not source or not SOURCE_PATTERN.match(str(source)):
        raise ValidationError("invalid webhook source")
    if not reason or not str(reason).strip():
        raise ValidationError("dead-letter reason is required")
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValidationError("webhook payload is too large")
    if event_id is not None:
        event_id = str(event_id)
        if not EVENT_ID_PATTERN.match(event_id):
            raise ValidationError("invalid webhook event id")
    payload = _redacted_payload(raw)
    if event_id is None:
        event_id = _event_id_from_payload(payload)
    payload_hash = hashlib.sha256(raw).hexdigest()
    signature_hash = None
    if signature:
        signature_hash = hashlib.sha256(str(signature).encode("utf-8")).hexdigest()
    existing = conn.execute(
        """
        SELECT * FROM webhook_dlq
        WHERE source = ? AND payload_hash = ? AND reason = ? AND status = 'failed'
        """,
        (source, payload_hash, reason),
    ).fetchone()
    if existing is not None:
        return _dlq_row(existing)
    dlq_id = uuid4().hex
    now = utc_now()
    conn.execute(
        """
        INSERT INTO webhook_dlq(
            id, source, provider, event_id, reason, payload_hash, payload_json,
            signature_hash, signature_verified, verify_timestamp, verify_nonce,
            attempts, status, created_at, last_attempt_at
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'failed', ?, NULL)
        """,
        (
            dlq_id,
            source,
            str(provider or "generic"),
            event_id,
            str(reason),
            payload_hash,
            canonical(payload),
            signature_hash,
            1 if signature_verified else 0,
            timestamp,
            nonce,
            now,
        ),
    )
    obs.incr(conn, "webhooks.dlq")
    obs.incr(conn, "webhooks.rejected")
    obs.audit(
        conn,
        "webhook.dlq",
        actor="webhook",
        target=source,
        detail={"dlq_id": dlq_id, "reason": str(reason)},
    )
    conn.commit()
    return get_dlq(conn, dlq_id)


def _dlq_row(row) -> Dict[str, Any]:
    item = row_to_dict(row)
    item["payload"] = json_load(item.pop("payload_json"))
    return item


def get_dlq(conn, dlq_id: str) -> Dict[str, Any]:
    if not DLQ_ID_PATTERN.match(str(dlq_id)):
        raise ValidationError("invalid dead-letter id")
    row = conn.execute("SELECT * FROM webhook_dlq WHERE id = ?", (dlq_id,)).fetchone()
    if row is None:
        raise KeyError("dead-letter event not found: {}".format(dlq_id))
    return _dlq_row(row)


def list_dlq(
    conn, limit: int = 50, status: Optional[str] = None
) -> List[Dict[str, Any]]:
    if limit < 1 or limit > 500:
        raise ValidationError("limit must be between 1 and 500")
    query = "SELECT * FROM webhook_dlq"
    params: List[Any] = []
    if status is not None:
        if status not in ("failed", "replayed"):
            raise ValidationError("status must be failed or replayed")
        query += " WHERE status = ?"
        params.append(status)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    return [_dlq_row(row) for row in conn.execute(query, tuple(params)).fetchall()]


def _update_dlq_attempt(conn, dlq_id: str, status: str) -> None:
    conn.execute(
        "UPDATE webhook_dlq SET attempts = attempts + 1, last_attempt_at = ?,"
        " status = ? WHERE id = ?",
        (utc_now(), status, dlq_id),
    )
    conn.commit()


def _replay_signature_ok(
    conn, home, item: Dict[str, Any], body: bytes, signature: str
) -> bool:
    if home is None:
        return False
    source = item["source"]
    try:
        secret = get_secret(conn, home, source)
    except Exception:
        # A rotated or deleted secret cannot authenticate the old delivery.
        return False
    mode = item.get("provider") or get_setting(
        conn, "webhook.{}.mode".format(source), "generic"
    )
    return _verify_replay_material(
        secret,
        body,
        str(mode or "generic"),
        item.get("verify_timestamp"),
        item.get("verify_nonce"),
        signature,
    )


def _replay_refusal(
    item: Dict[str, Any], body: Optional[bytes], signature: Optional[str]
) -> Optional[str]:
    """Return a stable refusal code when the row cannot be replayed safely."""
    if body is None or not signature:
        return "payload_not_retained"
    expected = str(item.get("payload_hash") or "")
    if hashlib.sha256(body).hexdigest() != expected:
        return "body_hash_mismatch"
    stored = item.get("signature_hash")
    if stored:
        supplied = hashlib.sha256(str(signature).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(str(stored), supplied):
            return "invalid_signature"
    return None


def replay_dlq(
    conn,
    dlq_id: Optional[str] = None,
    all_failed: bool = False,
    *,
    home=None,
    body: Optional[bytes] = None,
    signature: Optional[str] = None,
) -> Dict[str, Any]:
    """Replay a dead-letter row from re-supplied, re-verified bytes.

    The queue deliberately holds no plaintext body: it has a redacted copy for
    diagnostics, a digest of the original bytes, and a digest of the signature
    header.  Replay therefore requires ``body`` and ``signature`` from the
    operator.  The body digest and signature are checked against the row and
    the signature is verified cryptographically with the source secret before
    ``ingest`` sees anything.  Without that material the row is skipped with
    ``payload_not_retained``; the redacted payload is never dispatched.

    Replay never bypasses dedupe: a second replay finds the first accepted
    event and reports ``duplicate`` instead of applying it again.  A row whose
    original signature was not verified uses its server-generated DLQ id as
    the dedupe key, so an unauthenticated body cannot choose or poison a
    provider event id.  Every dispatch and every refusal is audited.
    """
    if not all_failed and not dlq_id:
        raise ValidationError("a dead-letter id or --all-failed is required")
    if all_failed and dlq_id:
        raise ValidationError("pass a dead-letter id or --all-failed, not both")
    if isinstance(body, str):
        body = body.encode("utf-8")
    if signature is not None:
        signature = str(signature)
    if all_failed:
        rows = conn.execute(
            "SELECT * FROM webhook_dlq WHERE status = 'failed' ORDER BY created_at"
        ).fetchall()
    else:
        if not DLQ_ID_PATTERN.match(str(dlq_id)):
            raise ValidationError("invalid dead-letter id")
        row = conn.execute(
            "SELECT * FROM webhook_dlq WHERE id = ?", (dlq_id,)
        ).fetchone()
        if row is None:
            raise KeyError("dead-letter event not found: {}".format(dlq_id))
        rows = [row]
    results = []
    for row in rows:
        item = _dlq_row(row)
        source = item["source"]
        result: Dict[str, Any] = {
            "id": item["id"],
            "source": source,
            "event_id": item.get("event_id"),
            "applied": False,
            "duplicate": False,
        }
        refusal = _replay_refusal(item, body, signature)
        if refusal is not None:
            result["refused"] = refusal
            result["error"] = "{}: replay requires the original body and signature".format(
                refusal
            )
            obs.audit(
                conn,
                "webhook.replay_refused",
                actor="user",
                target=source,
                detail={"dlq_id": item["id"], "reason": refusal},
            )
            results.append(result)
            continue
        try:
            # Verification above proved these are the original bytes; parse
            # them here rather than using the redacted diagnostic copy.
            payload = json.loads(body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValidationError("replayed body is not a JSON object")
            if not _replay_signature_ok(conn, home, item, body, signature):
                result["refused"] = "invalid_signature"
                result["error"] = (
                    "invalid_signature: the supplied signature does not verify "
                    "for this source"
                )
                obs.audit(
                    conn,
                    "webhook.replay_refused",
                    actor="user",
                    target=source,
                    detail={"dlq_id": item["id"], "reason": "invalid_signature"},
                )
                results.append(result)
                continue
            verified = bool(int(item.get("signature_verified") or 0))
            claimed = item.get("event_id")
            dedupe_key = claimed if verified and claimed else item["id"]
            ingest_result = ingest(conn, source, payload, dedupe_key=dedupe_key)
            result["duplicate"] = bool(ingest_result.get("duplicate"))
            result["applied"] = not result["duplicate"]
            result["ingested_event_id"] = ingest_result.get("event_id")
            result["dedupe_key"] = dedupe_key
            _update_dlq_attempt(conn, item["id"], "replayed")
            obs.incr(conn, "webhooks.replayed")
            obs.audit(
                conn,
                "webhook.replayed",
                actor="user",
                target=source,
                detail={
                    "dlq_id": item["id"],
                    "applied": result["applied"],
                    "duplicate": result["duplicate"],
                },
            )
        except Exception as exc:  # keep the row and make the failure auditable
            _update_dlq_attempt(conn, item["id"], "failed")
            result["error"] = str(exc)
            obs.audit(
                conn,
                "webhook.replay_failed",
                actor="user",
                target=source,
                detail={"dlq_id": item["id"], "error": str(exc)},
            )
        results.append(result)
    return {"results": results}


def _renew_state(item: Dict[str, Any], now: Optional[datetime] = None) -> str:
    expires_at = item.get("expires_at")
    if not expires_at:
        return "not_applicable"
    try:
        moment = datetime.fromisoformat(str(expires_at))
    except ValueError:
        return "invalid"
    anchor = now or datetime.now(timezone.utc)
    if anchor.tzinfo is None:
        anchor = anchor.replace(tzinfo=timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    if moment <= anchor:
        return "expired"
    if moment <= anchor + timedelta(days=RENEW_WARN_DAYS):
        return "renew_required"
    return "ok"


def _subscription_row(row) -> Dict[str, Any]:
    item = row_to_dict(row)
    item["events"] = json_load(item["events"])
    item["renew_mode"] = item.get("renew_mode") or "manual"
    item["renew_state"] = _renew_state(item)
    item["renew_required"] = item["renew_state"] in ("expired", "renew_required")
    return item


def create_subscription(
    conn,
    home: Path,
    source: str,
    provider: str = "generic",
    secret: Optional[str] = None,
    events: Optional[List[str]] = None,
    expires_at: Optional[str] = None,
    renew_mode: str = "manual",
) -> Dict[str, Any]:
    if not source or not SOURCE_PATTERN.match(source):
        raise ValidationError("invalid webhook source")
    lowered = source.lower()
    if any(lowered.startswith(prefix) for prefix in RESERVED_SOURCE_PREFIXES):
        raise ValidationError(
            "webhook source is reserved for the management API: {}".format(source)
        )
    if provider not in SUBSCRIPTION_PROVIDERS:
        raise ValidationError(
            "provider must be one of {}".format(", ".join(SUBSCRIPTION_PROVIDERS))
        )
    if renew_mode not in RENEW_MODES:
        raise ValidationError(
            "renew_mode must be one of {}".format(", ".join(RENEW_MODES))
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
            id, source, provider, events, status, expires_at, created_at, updated_at,
            renew_mode
        ) VALUES(?, ?, ?, ?, 'active', ?, ?, ?, ?)
        """,
        (
            subscription_id,
            source,
            provider,
            canonical(list(events or [])),
            expires_at,
            now,
            now,
            renew_mode,
        ),
    )
    conn.commit()
    set_setting(conn, "webhook.{}.mode".format(source), provider)
    obs.audit(
        conn,
        "webhook.subscribed",
        actor="user",
        target=source,
        detail={"provider": provider, "renew_mode": renew_mode},
    )
    renew_state = _renew_state({"expires_at": expires_at})
    return {
        "id": subscription_id,
        "source": source,
        "provider": provider,
        "events": list(events or []),
        "status": "active",
        "expires_at": expires_at,
        "renew_mode": renew_mode,
        "renew_state": renew_state,
        "renew_required": renew_state in ("expired", "renew_required"),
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


def renew_subscription(
    conn,
    home: Path,
    source: str,
    days: int = 30,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Record a user-consented renewal by extending the stored expiry.

    This never calls a provider: issue #90 keeps remote provisioning out of
    scope.  ``renew_mode='auto'`` is the consent captured at create time and
    only applies to sources Daythread itself manages.
    """
    if days < 1 or days > 3650:
        raise ValidationError("renewal days must be between 1 and 3650")
    subscription = get_subscription(conn, source)
    anchor = now or datetime.now(timezone.utc)
    if anchor.tzinfo is None:
        anchor = anchor.replace(tzinfo=timezone.utc)
    current: Optional[datetime] = None
    if subscription.get("expires_at"):
        try:
            current = datetime.fromisoformat(str(subscription["expires_at"]))
        except ValueError:
            current = None
        if current is not None and current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
    base = current if current is not None and current > anchor else anchor
    expires_at = (base + timedelta(days=days)).isoformat()
    moment = utc_now()
    conn.execute(
        """
        UPDATE webhook_subscriptions
        SET expires_at = ?, last_renew_at = ?, renew_error = NULL, updated_at = ?
        WHERE source = ?
        """,
        (expires_at, moment, moment, source),
    )
    conn.commit()
    obs.audit(
        conn,
        "webhook.renewed",
        actor="user",
        target=source,
        detail={"expires_at": expires_at, "days": days},
    )
    return get_subscription(conn, source)


def scan_renewals(
    conn,
    home: Path,
    now: Optional[datetime] = None,
    warn_days: int = RENEW_WARN_DAYS,
) -> List[Dict[str, Any]]:
    """Renew consented local sources and queue one reminder for the rest.

    The reminder key is the exact ``expires_at`` value, so a source gets one
    notification per expiry window even when the scheduler runs every minute.
    """
    if warn_days < 0 or warn_days > 365:
        raise ValidationError("warn_days must be between 0 and 365")
    anchor = now or datetime.now(timezone.utc)
    if anchor.tzinfo is None:
        anchor = anchor.replace(tzinfo=timezone.utc)
    deadline = anchor + timedelta(days=warn_days)
    results: List[Dict[str, Any]] = []
    for item in list_subscriptions(conn, include_inactive=False):
        expires_at = item.get("expires_at")
        if not expires_at:
            continue
        try:
            moment = datetime.fromisoformat(str(expires_at))
        except ValueError:
            continue
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        if moment > deadline:
            continue
        source = item["source"]
        if item.get("renew_mode") == "auto" and item.get("provider") in AUTO_RENEW_PROVIDERS:
            renewed = renew_subscription(conn, home, source, now=anchor)
            results.append(
                {
                    "source": source,
                    "action": "renewed",
                    "expires_at": renewed.get("expires_at"),
                }
            )
            continue
        renew_error = None
        if item.get("renew_mode") == "auto":
            renew_error = "provider-side renewal is not configured"
            conn.execute(
                "UPDATE webhook_subscriptions SET renew_error = ?, updated_at = ? WHERE source = ?",
                (renew_error, utc_now(), source),
            )
            conn.commit()
            obs.audit(
                conn,
                "webhook.renew_failed",
                actor="system",
                target=source,
                detail={"reason": renew_error, "expires_at": expires_at},
            )
        key = "webhook.{}.renew_reminded_for".format(source)
        existing = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
        queued = conn.execute(
            """
            SELECT 1 FROM notifications
            WHERE kind = 'webhook_expiry' AND title = ? AND status = 'queued'
            LIMIT 1
            """,
            ("Webhook subscription expiring: {}".format(source),),
        ).fetchone()
        if (existing is not None and existing["value"] == expires_at) or queued:
            results.append({"source": source, "action": "already_reminded"})
            continue
        title = "Webhook subscription expiring: {}".format(source)
        body = "source {} expires at {}; renew it with `dt webhook renew {}`.".format(
            source, expires_at, source
        )
        conn.execute(
            """
            INSERT INTO notifications(id, ts, kind, title, body, status, delivered_at)
            VALUES(?, ?, 'webhook_expiry', ?, ?, 'queued', NULL)
            """,
            (uuid4().hex, utc_now(), title, body),
        )
        set_setting(conn, key, str(expires_at))
        obs.incr(conn, "webhooks.expiring")
        results.append(
            {
                "source": source,
                "action": "reminded",
                "expires_at": expires_at,
                "renew_error": renew_error,
            }
        )
    return results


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

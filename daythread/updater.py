"""Offline Ed25519 verification of signed update manifests (#108 slice 1)."""

from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime, timedelta
from typing import Any, Dict, Tuple
from urllib.parse import urlsplit

from . import crypto
from .errors import ValidationError

FORMAT = "daythread.update.v1"
_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_NOT_SIGNED = ("signature", "signature_alg", "public_key")


def parse_version(text: Any) -> Tuple[int, int, int]:
    if not isinstance(text, str) or not _VERSION.fullmatch(text):
        raise ValidationError("invalid version {!r}: expected MAJOR.MINOR.PATCH".format(text))
    try:
        return tuple(int(part) for part in text.split("."))
    except ValueError:
        raise ValidationError("invalid version {!r}: component too large".format(text)) from None


def compare_versions(left: Any, right: Any) -> int:
    return (parse_version(left) > parse_version(right)) - (parse_version(left) < parse_version(right))


def canonical_manifest_bytes(manifest: Any) -> bytes:
    if not isinstance(manifest, dict):
        raise ValidationError("update manifest must be a JSON object")
    payload = {key: value for key, value in manifest.items() if key not in _NOT_SIGNED}
    try:
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError("update manifest is not JSON-serializable: {}".format(exc)) from None
    return text.encode("utf-8")


def _decode_b64(text: Any, what: str, length: int) -> bytes:
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("invalid {}: expected base64 text".format(what))
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise ValidationError("invalid {}: malformed base64".format(what)) from None
    if len(raw) != length:
        raise ValidationError("invalid {}: expected {} bytes, got {}".format(what, length, len(raw)))
    return raw


def _public_key_bytes(public_key: Any) -> bytes:
    if isinstance(public_key, (bytes, bytearray)) and len(public_key) == 32:
        return bytes(public_key)
    if isinstance(public_key, str):
        return _decode_b64(public_key, "public key", 32)
    raise ValidationError("invalid public key: expected 32 raw bytes or base64 text")


def _artifacts(manifest: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValidationError("invalid artifacts: expected a non-empty object")
    normalized: Dict[str, Dict[str, Any]] = {}
    for platform in sorted(artifacts):
        entry = artifacts[platform]
        if not isinstance(platform, str) or not platform.strip() or not isinstance(entry, dict):
            raise ValidationError("invalid artifact platform or entry: {!r}".format(platform))
        url, digest, size = entry.get("url"), entry.get("sha256"), entry.get("size_bytes")
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts is None or not url.startswith("https://") or parts.scheme != "https" or not parts.netloc:
            raise ValidationError("invalid artifact url for {}: expected an absolute https:// URL".format(platform))
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ValidationError("invalid artifact sha256 for {}: expected 64 lowercase hex characters".format(platform))
        if type(size) is not int or size <= 0:
            raise ValidationError("invalid artifact size_bytes for {}: expected a positive integer".format(platform))
        normalized[platform] = {"url": url, "sha256": digest, "size_bytes": size}
    return normalized


def _published_at(value: Any) -> Any:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError("invalid published_at: expected a UTC ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        raise ValidationError("invalid published_at: expected a UTC ISO-8601 string") from None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValidationError("invalid published_at: expected a timezone-aware UTC ISO-8601 string")
    return value


def verify_manifest(manifest: Any, public_key: Any) -> Dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ValidationError("update manifest must be a JSON object")
    for field in ("format", "signature_alg", "signature"):
        if field not in manifest:
            raise ValidationError("update manifest is missing field {}".format(field))
    if manifest["signature_alg"] != "ed25519":
        raise ValidationError("update manifest signature_alg must be ed25519")
    key = _public_key_bytes(public_key)
    signature = _decode_b64(manifest["signature"], "signature", 64)
    if not crypto.verify(key, canonical_manifest_bytes(manifest), signature):
        raise ValidationError("update manifest signature mismatch")
    if manifest["format"] != FORMAT:
        raise ValidationError("invalid format: expected {}".format(FORMAT))
    parse_version(manifest.get("version"))
    artifacts = _artifacts(manifest)
    published_at = _published_at(manifest.get("published_at"))
    notes = manifest.get("notes")
    if notes is not None and not isinstance(notes, str):
        raise ValidationError("invalid notes: expected a string")
    return {"format": FORMAT, "version": manifest["version"], "artifacts": artifacts,
            "published_at": published_at, "notes": notes, "signature_ok": True}


def check_update(current_version: Any, manifest: Any, platform: Any, public_key: Any) -> Dict[str, Any]:
    verified = verify_manifest(manifest, public_key)
    if not isinstance(current_version, str):
        raise ValidationError("invalid current version: expected a string")
    try:
        parse_version(current_version)
    except ValidationError as exc:
        raise ValidationError("invalid current version: {}".format(exc.message)) from None
    if not isinstance(platform, str) or not platform.strip():
        raise ValidationError("invalid platform: expected a non-empty string")
    decision: Dict[str, Any] = {"update_available": False, "current": current_version, "version": verified["version"], "platform": platform, "artifact": None}
    if compare_versions(current_version, verified["version"]) < 0:
        artifact = verified["artifacts"].get(platform)
        if artifact is None:
            available = ", ".join(sorted(verified["artifacts"]))
            raise ValidationError("update manifest has no artifact for platform {} (available: {})".format(platform, available))
        decision["update_available"] = True
        decision["artifact"] = dict(artifact)
    return decision

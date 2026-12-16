"""Self-hosted relay for opaque, E2EE sync bundles.

Relay v2 hardening (#81):

* per-device quotas (bytes, bundle slots, request rate) answer ``429`` with a
  ``Retry-After`` header;
* writes carry a signed request (device id, nonce, timestamp, body SHA-256);
  nonces are single-use inside a window and an older bundle never replaces a
  newer one;
* ``daythread.sync.v2`` bundles and chunk PUTs require a signature from a key
  on the relay trust list, verified through ``crypto.verify`` (fail closed when
  ``cryptography`` is unavailable);
* an acknowledgement stores the latest acknowledged snapshot per device and GC
  never deletes that copy; bytes freed are reported;
* Prometheus metrics at ``/metrics`` and structured JSON logs never contain
  bearer tokens, nonces, bundle payloads or plaintext.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple
from uuid import uuid4

from . import crypto
from .db import utc_now

MAX_BODY = 8 * 1024 * 1024
MAX_CHUNK_BODY = 9 * 1024 * 1024
DEVICE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
# A bundle slot is stored as ``<relay dir>/<slot>.json``; the slot name
# ``devices`` would collide with the relay's own ``devices.json`` metadata.
RESERVED_BUNDLE_SLOTS = frozenset({"devices"})
CHUNK_RE = re.compile(r"^[0-9a-f]{64}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
BUNDLE_FORMAT = "daythread.sync.v1"
# v2 delta bundles are the same opaque envelope: header plus encrypted payload,
# so the relay keeps seeing ciphertext only (#77).
BUNDLE_FORMATS = (BUNDLE_FORMAT, "daythread.sync.v2")
SIGNED_FORMATS = ("daythread.sync.v2",)
STATE_DIRNAME = ".relay_state"
ACKED_DIRNAME = "acked"
STATE_FILE = "state.json"
LOG_FILE = "relay.log"
SIGN_PREFIX = "daythread.relay.v1"
SIGN_HEADERS = (
    "X-Daythread-Device",
    "X-Daythread-Nonce",
    "X-Daythread-Timestamp",
    "X-Daythread-Signature",
)
MAX_NONCE_WINDOW = 3600
DEFAULT_NONCE_WINDOW = 300
DEFAULT_RATE_WINDOW = 60


class RelayConfigError(ValueError):
    """A ``devices.json`` entry is corrupt; the relay denies writes."""


def _b64u_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64u_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def signing_message(
    method: str,
    path: str,
    device_id: str,
    nonce: str,
    timestamp: str,
    body_sha256: str,
) -> bytes:
    return "\n".join(
        (
            SIGN_PREFIX,
            method.upper(),
            path,
            device_id,
            nonce,
            timestamp,
            body_sha256,
        )
    ).encode("utf-8")


def sign_relay_request(
    seed: bytes,
    device_id: str,
    method: str,
    path: str,
    body: bytes = b"",
    nonce: Optional[str] = None,
    timestamp: Optional[int] = None,
) -> Dict[str, str]:
    """Build the signed request headers a relay write carries."""
    stamp = str(int(time.time()) if timestamp is None else int(timestamp))
    chosen_nonce = nonce or secrets.token_urlsafe(24)
    body_hash = hashlib.sha256(body).hexdigest()
    message = signing_message(
        method, path, device_id, chosen_nonce, stamp, body_hash
    )
    signature = crypto.sign(seed, message)
    return {
        "X-Daythread-Device": device_id,
        "X-Daythread-Nonce": chosen_nonce,
        "X-Daythread-Timestamp": stamp,
        "X-Daythread-Body-SHA256": body_hash,
        "X-Daythread-Signature": _b64u_encode(signature),
    }


def _decode_public_key(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        try:
            raw = base64.b64decode(value.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            try:
                raw = _b64u_decode(value)
            except Exception:  # noqa: BLE001 - malformed key is a config error
                raise RelayConfigError("device public key is not valid base64")
    else:
        raise RelayConfigError("device public key is malformed")
    if len(raw) != 32:
        raise RelayConfigError("device public key is not 32 bytes")
    return raw


def _valid_bundle_slot(device: Any) -> bool:
    return (
        isinstance(device, str)
        and bool(DEVICE_RE.match(device))
        and device not in RESERVED_BUNDLE_SLOTS
    )


def _quota_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RelayConfigError("{} must be a non-negative integer".format(label))
    return int(value)


def _parse_device_entry(device_id: str, entry: Any) -> Dict[str, Any]:
    """Normalise one ``devices.json`` entry without trusting its shape."""
    parsed: Dict[str, Any] = {
        "token": None,
        "expires_at": None,
        "status": "trusted",
        "public_key": None,
        "quota": {},
    }
    if isinstance(entry, str):
        parsed["token"] = entry
        return parsed
    if not isinstance(entry, dict):
        raise RelayConfigError("device entry {} must be a string or object".format(device_id))
    token = entry.get("token")
    if token is not None and not isinstance(token, str):
        raise RelayConfigError("device {} token must be a string".format(device_id))
    parsed["token"] = token
    expires_at = entry.get("expires_at")
    if expires_at is not None and not isinstance(expires_at, str):
        raise RelayConfigError("device {} expires_at must be a string".format(device_id))
    parsed["expires_at"] = expires_at
    status = entry.get("status", "trusted")
    if status not in ("trusted", "pending", "revoked"):
        raise RelayConfigError("device {} status is not recognised".format(device_id))
    parsed["status"] = status
    if entry.get("public_key") is not None:
        parsed["public_key"] = _decode_public_key(entry["public_key"])
    quota: Dict[str, int] = {}
    raw_quota = entry.get("quota")
    if raw_quota is not None:
        if not isinstance(raw_quota, dict):
            raise RelayConfigError("device {} quota must be an object".format(device_id))
        for key in ("bytes", "bundles", "rate", "requests_per_minute"):
            if key in raw_quota:
                quota["rate" if key == "requests_per_minute" else key] = _quota_int(
                    raw_quota[key], "quota.{}".format(key)
                )
    for flat, key in (
        ("quota_bytes", "bytes"),
        ("quota_bundles", "bundles"),
        ("rate_limit", "rate"),
        ("requests_per_minute", "rate"),
    ):
        if flat in entry:
            quota[key] = _quota_int(entry[flat], flat)
    parsed["quota"] = quota
    return parsed


def parse_devices_config(entries: Dict[str, Any]) -> Dict[str, Any]:
    """Split devices JSON into tokens, trust keys, quotas, and revoked ids."""
    config: Dict[str, Any] = {
        "tokens": {},
        "trusted": {},
        "quotas": {},
        "revoked": set(),
        "corrupt": False,
    }
    if not isinstance(entries, dict):
        config["corrupt"] = True
        return config
    for device_id, entry in entries.items():
        if not isinstance(device_id, str) or not DEVICE_RE.match(device_id):
            config["corrupt"] = True
            continue
        try:
            parsed = _parse_device_entry(device_id, entry)
        except RelayConfigError:
            config["corrupt"] = True
            continue
        if parsed["token"]:
            if parsed["expires_at"] is not None:
                # Keep the expiry with the token so both authorization paths
                # enforce it uniformly, including tokens loaded from a file.
                config["tokens"][device_id] = {
                    "token": parsed["token"],
                    "expires_at": parsed["expires_at"],
                }
            else:
                config["tokens"][device_id] = parsed["token"]
        if parsed["status"] == "revoked":
            config["revoked"].add(device_id)
            if parsed["token"]:
                config["revoked"].add(parsed["token"])
        elif parsed["public_key"] is not None and parsed["status"] == "trusted":
            config["trusted"][device_id] = parsed["public_key"]
        if parsed["quota"]:
            config["quotas"][device_id] = parsed["quota"]
    return config


def load_devices_config(path: Path) -> Dict[str, Any]:
    """Read ``devices.json``; a bad file is corrupt, never silently empty."""
    path = Path(path)
    if not path.exists():
        return parse_devices_config({})
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"tokens": {}, "trusted": {}, "quotas": {}, "revoked": set(), "corrupt": True}
    return parse_devices_config(data)


def _device_token_matches(entry: Any, supplied: str) -> bool:
    """Return True when a device token entry matches and has not expired.

    Shared by bundle and chunk authorization and by both the explicit
    ``device_tokens`` map and tokens loaded from ``devices.json``. A malformed
    or naive expiry fails closed (the token is treated as expired), never
    raising while comparing naive and aware datetimes.
    """
    if isinstance(entry, dict):
        token = entry.get("token")
        expires_at = entry.get("expires_at")
    elif isinstance(entry, str):
        token = entry
        expires_at = None
    else:
        return False
    if not isinstance(token, str) or not token:
        return False
    if expires_at is not None:
        parsed = _parse_aware_timestamp(expires_at)
        if parsed is None or parsed <= datetime.now(timezone.utc):
            return False
    try:
        return hmac.compare_digest(supplied, token)
    except TypeError:
        return False


class RelayServer:
    def __init__(
        self,
        directory: Path,
        token: Optional[str] = None,
        host: str = "127.0.0.1",
        port: int = 8788,
        certfile: Optional[str] = None,
        keyfile: Optional[str] = None,
        retention_days: int = 0,
        device_tokens: Optional[Dict[str, Any]] = None,
        blob_quota_bytes: int = 0,
        revoked_tokens: Optional[Iterable[str]] = None,
        trusted_devices: Optional[Dict[str, Any]] = None,
        device_quotas: Optional[Dict[str, Dict[str, Any]]] = None,
        devices_file: Optional[Path] = None,
        nonce_window_seconds: int = DEFAULT_NONCE_WINDOW,
        rate_window_seconds: int = DEFAULT_RATE_WINDOW,
    ) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        self.token = token or secrets.token_urlsafe(32)
        self.retention_days = max(int(retention_days), 0)
        # ``device_tokens`` stays the explicit mutable map tests and the CLI
        # pass; a devices file is layered on top per request.
        self.device_tokens = dict(device_tokens or {})
        self.blob_quota_bytes = max(int(blob_quota_bytes or 0), 0)
        self.revoked_tokens = {str(item) for item in (revoked_tokens or ())}
        self._corrupt_at_init = False
        self.trusted_devices: Dict[str, bytes] = {}
        for device_id, value in (trusted_devices or {}).items():
            try:
                self.trusted_devices[str(device_id)] = _decode_public_key(value)
            except RelayConfigError:
                self._corrupt_at_init = True
        self.device_quotas: Dict[str, Dict[str, int]] = {}
        for device_id, quota in (device_quotas or {}).items():
            parsed: Dict[str, int] = {}
            try:
                if not isinstance(quota, dict):
                    raise RelayConfigError("quota must be an object")
                for key in ("bytes", "bundles", "rate", "requests_per_minute"):
                    if key in quota:
                        parsed["rate" if key == "requests_per_minute" else key] = (
                            _quota_int(quota[key], "quota.{}".format(key))
                        )
            except RelayConfigError:
                self._corrupt_at_init = True
                continue
            self.device_quotas[str(device_id)] = parsed
        self.devices_file = Path(devices_file) if devices_file else None
        self._file_config: Optional[Dict[str, Any]] = None
        self._file_mtime: Optional[float] = None
        self.nonce_window = min(max(int(nonce_window_seconds), 1), MAX_NONCE_WINDOW)
        self.rate_window = max(int(rate_window_seconds), 1)
        self._metadata_corrupt = bool(self._corrupt_at_init)
        self._lock = threading.RLock()
        self._state = self._load_state()
        self._rate: Dict[str, list] = {}
        self._metrics_state = self._state.setdefault("metrics", {})
        self._metrics_state.setdefault("requests", {})
        self._metrics_state.setdefault("quota_rejections", 0)
        self._metrics_state.setdefault("gc_freed_bytes", 0)
        self._metrics_state.setdefault("signature_failures", 0)
        self._metrics_state.setdefault("replay_rejections", 0)
        self._metrics_state.setdefault("gc_runs", 0)
        handler = _make_handler(self)
        self.httpd = ThreadingHTTPServer((host, port), handler)
        if certfile and keyfile:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile, keyfile)
            self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self._thread: Optional[threading.Thread] = None

    # -- state ---------------------------------------------------------
    def _state_dir(self) -> Path:
        return self.directory / STATE_DIRNAME

    def _acked_dir(self) -> Path:
        return self.directory / ACKED_DIRNAME

    def _load_state(self) -> Dict[str, Any]:
        path = self._state_dir() / STATE_FILE
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"nonces": {}, "acks": {}, "metrics": {}}
        if not isinstance(data, dict):
            return {"nonces": {}, "acks": {}, "metrics": {}}
        if not isinstance(data.get("nonces"), dict):
            data["nonces"] = {}
        if not isinstance(data.get("acks"), dict):
            data["acks"] = {}
        if not isinstance(data.get("metrics"), dict):
            data["metrics"] = {}
        return data

    def _save_state(self) -> None:
        state_dir = self._state_dir()
        state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(state_dir, 0o700)
        except OSError:
            pass
        path = state_dir / STATE_FILE
        temp = state_dir / ".state.{}.tmp".format(uuid4().hex)
        payload = json.dumps(self._state, ensure_ascii=False, sort_keys=True).encode("utf-8")
        try:
            fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
            os.replace(str(temp), str(path))
        except OSError:
            try:
                temp.unlink()
            except OSError:
                pass
            raise

    def _log(self, event: str, **fields: Any) -> None:
        try:
            state_dir = self._state_dir()
            state_dir.mkdir(parents=True, exist_ok=True)
            record = {"ts": utc_now(), "event": event}
            record.update(fields)
            with (state_dir / LOG_FILE).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        except OSError:
            pass

    @staticmethod
    def _device_hash(device_id: Optional[str]) -> Optional[str]:
        if not device_id:
            return None
        return hashlib.sha256(str(device_id).encode("utf-8")).hexdigest()[:16]

    def _record_request(
        self, method: str, status: int, device_id: Optional[str] = None
    ) -> None:
        key = "{}:{}".format(method, status)
        with self._lock:
            requests = self._metrics_state["requests"]
            requests[key] = int(requests.get(key, 0)) + 1
            try:
                self._save_state()
            except OSError:
                pass
        self._log(
            "request",
            method=method,
            status=int(status),
            device_hash=self._device_hash(device_id),
        )

    def _bump(self, counter: str, amount: int = 1) -> None:
        with self._lock:
            self._metrics_state[counter] = int(self._metrics_state.get(counter, 0)) + amount
            try:
                self._save_state()
            except OSError:
                pass

    # -- configuration -------------------------------------------------
    def _refresh_file_config(self) -> None:
        if self.devices_file is None:
            return
        try:
            stat = self.devices_file.stat()
        except OSError:
            if self._file_mtime is None:
                self._file_mtime = -1.0
                self._file_config = parse_devices_config({})
                self._metadata_corrupt = bool(self._corrupt_at_init)
            elif self._file_mtime != -1.0:
                # The file was loaded before and has now vanished (or cannot be
                # stat'ed): keep the last good snapshot for reads, but fail
                # writes closed instead of silently reverting to an empty map.
                self._file_mtime = -2.0
                self._metadata_corrupt = True
            return
        if self._file_mtime == stat.st_mtime and self._file_config is not None:
            return
        loaded = load_devices_config(self.devices_file)
        if loaded.get("corrupt"):
            # Keep the last good snapshot for reads; every write is denied.
            self._metadata_corrupt = True
            self._file_mtime = stat.st_mtime
            if self._file_config is None:
                self._file_config = {
                    "tokens": {},
                    "trusted": {},
                    "quotas": {},
                    "revoked": set(),
                }
            return
        self._file_config = loaded
        self._file_mtime = stat.st_mtime
        self._metadata_corrupt = bool(self._corrupt_at_init)

    def config(self) -> Dict[str, Any]:
        with self._lock:
            self._refresh_file_config()
            file_config = self._file_config or {
                "tokens": {},
                "trusted": {},
                "quotas": {},
                "revoked": set(),
            }
            tokens = dict(self.device_tokens)
            for device_id, token in file_config["tokens"].items():
                tokens.setdefault(device_id, token)
            trusted = dict(self.trusted_devices)
            trusted.update(file_config["trusted"])
            quotas = dict(self.device_quotas)
            for device_id, quota in file_config["quotas"].items():
                quotas.setdefault(device_id, quota)
            revoked = set(self.revoked_tokens) | set(file_config["revoked"])
            return {
                "tokens": tokens,
                "trusted": trusted,
                "quotas": quotas,
                "revoked": revoked,
                "corrupt": bool(self._metadata_corrupt),
            }

    def _check_rate(self, config: Dict[str, Any], device_id: Optional[str]) -> Optional[int]:
        """Return Retry-After seconds when the device rate quota is spent."""
        if not device_id:
            return None
        quota = config["quotas"].get(device_id) or {}
        limit = quota.get("rate")
        if not limit:
            return None
        now = time.time()
        window_start = now - self.rate_window
        with self._lock:
            hits = [stamp for stamp in self._rate.get(device_id, []) if stamp > window_start]
            if len(hits) >= limit:
                retry = max(1, int((hits[0] + self.rate_window) - now) + 1)
                self._rate[device_id] = hits
                return retry
            hits.append(now)
            self._rate[device_id] = hits
        return None

    def _quota_for(self, config: Dict[str, Any], device_id: str) -> Dict[str, int]:
        return config["quotas"].get(device_id) or {}

    # -- lifecycle -----------------------------------------------------
    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return "http://{}:{}".format(host, port)

    def start(self) -> "RelayServer":
        self.cleanup()
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def cleanup(self) -> int:
        if self.retention_days <= 0:
            return 0
        result = self.gc()
        return int(result["bundles_deleted"]) + int(result["chunks_deleted"])

    def gc(self) -> Dict[str, Any]:
        """Delete expired bundles/chunks, keeping the latest acked snapshot."""
        if self.retention_days <= 0:
            return {
                "bundles_deleted": 0,
                "chunks_deleted": 0,
                "bytes_freed": 0,
                "kept_acked": [],
                "errors": [],
            }
        result = collect_gc(self.directory, self.retention_days)
        with self._lock:
            self._metrics_state["gc_runs"] = int(self._metrics_state.get("gc_runs", 0)) + 1
            self._metrics_state["gc_freed_bytes"] = int(
                self._metrics_state.get("gc_freed_bytes", 0)
            ) + int(result["bytes_freed"])
            try:
                self._save_state()
            except OSError:
                pass
        self._log(
            "gc",
            bundles=int(result["bundles_deleted"]),
            chunks=int(result["chunks_deleted"]),
            bytes_freed=int(result["bytes_freed"]),
        )
        return result

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread:
            self._thread.join(timeout=2)

    def serve_forever(self) -> None:
        self.httpd.serve_forever()


def _make_handler(owner: RelayServer):
    class Handler(BaseHTTPRequestHandler):
        server_version = "daythread-relay/0.3"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _path(self) -> str:
            return self.path.split("?", 1)[0]

        def _route(self) -> str:
            return self._path().rstrip("/") or "/"

        # -- signature verification -----------------------------------
        def _verify_signature(
            self,
            config: Dict[str, Any],
            method: str,
            path: str,
            body: bytes,
            *,
            consume_nonce: bool,
            required: bool,
        ) -> Tuple[Optional[str], Optional[Tuple[int, str]]]:
            """Return ``(device_id, error)`` for a signed request.

            A missing signature returns ``(None, None)`` when not required so a
            legacy v1 bundle can stay unsigned; every other failure is a typed
            refusal.
            """
            headers = {name: self.headers.get(name) for name in SIGN_HEADERS}
            device_id = headers.get("X-Daythread-Device")
            nonce = headers.get("X-Daythread-Nonce")
            stamp = headers.get("X-Daythread-Timestamp")
            signature = headers.get("X-Daythread-Signature")
            if not any((device_id, nonce, stamp, signature)):
                if required:
                    self._signature_failure("signature required")
                    return None, (401, "signature_required")
                return None, None
            if not device_id or not nonce or not stamp or not signature:
                self._signature_failure("incomplete signature headers")
                return None, (401, "invalid_signature")
            if not DEVICE_RE.match(device_id):
                self._signature_failure("invalid device id in signature")
                return None, (400, "validation_error")
            if not NONCE_RE.match(nonce):
                self._signature_failure("malformed nonce")
                return None, (400, "validation_error")
            if device_id in config["revoked"]:
                self._signature_failure("revoked device")
                return None, (403, "device_revoked")
            public_key = config["trusted"].get(device_id)
            if public_key is None:
                self._signature_failure("device is not on the trust list")
                return None, (403, "untrusted_device")
            try:
                timestamp = int(stamp)
            except (TypeError, ValueError):
                self._signature_failure("malformed timestamp")
                return None, (400, "validation_error")
            now = time.time()
            if abs(now - timestamp) > owner.nonce_window:
                self._signature_failure("stale timestamp")
                return None, (401, "stale_request")
            body_hash = hashlib.sha256(body).hexdigest()
            advertised = self.headers.get("X-Daythread-Body-SHA256")
            if advertised is not None and not hmac.compare_digest(advertised, body_hash):
                self._signature_failure("body hash mismatch")
                return None, (400, "body_hash_mismatch")
            try:
                raw_signature = _b64u_decode(signature)
            except Exception:  # noqa: BLE001 - malformed signature is a refusal
                self._signature_failure("malformed signature")
                return None, (401, "invalid_signature")
            message = signing_message(
                method, path, device_id, nonce, str(timestamp), body_hash
            )
            try:
                valid = crypto.verify(public_key, message, raw_signature)
            except crypto.CryptoUnavailable:
                return None, (503, "verifier_unavailable")
            if not valid:
                self._signature_failure("signature did not verify")
                return None, (401, "invalid_signature")
            if consume_nonce:
                with owner._lock:
                    device_nonces = owner._state["nonces"].setdefault(device_id, {})
                    for key, expires in list(device_nonces.items()):
                        if float(expires) <= now:
                            device_nonces.pop(key, None)
                    if nonce in device_nonces:
                        owner._metrics_state["replay_rejections"] = (
                            int(owner._metrics_state.get("replay_rejections", 0)) + 1
                        )
                        try:
                            owner._save_state()
                        except OSError:
                            pass
                        owner._log("replay", device_hash=owner._device_hash(device_id))
                        return None, (409, "replay_detected")
                    # Expiry is anchored to the signed timestamp, not the moment
                    # the request was received: a timestamp ahead of the clock
                    # must not let its nonce expire while it is still fresh.
                    device_nonces[nonce] = max(now, float(timestamp)) + owner.nonce_window
                    try:
                        owner._save_state()
                    except OSError:
                        pass
                owner._log("signed", device_hash=owner._device_hash(device_id))
            return device_id, None

        def _signature_failure(self, reason: str) -> None:
            with owner._lock:
                owner._metrics_state["signature_failures"] = (
                    int(owner._metrics_state.get("signature_failures", 0)) + 1
                )
                try:
                    owner._save_state()
                except OSError:
                    pass
            owner._log("signature_failure", reason=reason)

        # -- auth -----------------------------------------------------
        def _token_authorized(
            self, config: Dict[str, Any]
        ) -> Tuple[bool, Optional[str]]:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return False, None
            supplied = header[len("Bearer "):]
            if supplied in config["revoked"]:
                return False, "revoked"
            if hmac.compare_digest(supplied, owner.token):
                return True, "admin"
            for device_id, entry in config["tokens"].items():
                if _device_token_matches(entry, supplied):
                    return True, device_id
            return False, None

        def _authorized(self, config: Dict[str, Any], device: Optional[str] = None) -> bool:
            ok, identity = self._token_authorized(config)
            if not ok:
                return False
            if device is None:
                return identity == "admin"
            if identity == "admin":
                return True
            return identity == device

        def _blob_authorized(self, config: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return False, None
            supplied = header[len("Bearer "):]
            if supplied in config["revoked"]:
                return False, "revoked"
            if hmac.compare_digest(supplied, owner.token):
                return True, None
            for device_id, entry in config["tokens"].items():
                if _device_token_matches(entry, supplied):
                    return True, device_id
            return False, None

        def _check_quota_gate(
            self, config: Dict[str, Any], device_id: Optional[str]
        ) -> bool:
            """Rate limit a request; answer 429 and return False when spent."""
            retry = owner._check_rate(config, device_id)
            if retry is None:
                return True
            owner._bump("quota_rejections")
            owner._log("rate_limited", device_hash=owner._device_hash(device_id), retry_after=retry)
            self._json(
                429,
                {"error": "quota_exceeded", "retry_after": retry},
                extra_headers={"Retry-After": str(retry)},
                device_id=device_id,
            )
            return False

        def _metadata_write_gate(self, config: Dict[str, Any], device_id: Optional[str]) -> bool:
            if not config["corrupt"]:
                return True
            owner._log("metadata_corrupt", device_hash=owner._device_hash(device_id))
            self._json(503, {"error": "metadata_corrupt"}, device_id=device_id)
            return False

        # -- HTTP -----------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            path = self._route()
            config = owner.config()
            if path == "/v1/health":
                self._json(200, {"ok": True})
                return
            if path == "/metrics":
                self._metrics()
                return
            if path.startswith("/v1/blobs/chunks/"):
                ok, identity = self._blob_authorized(config)
                if not ok:
                    self._json(403 if identity == "revoked" else 401, {"error": "unauthorized"})
                    return
                digest = path[len("/v1/blobs/chunks/"):]
                if not CHUNK_RE.match(digest):
                    self._json(400, {"error": "validation_error"})
                    return
                chunk = _chunk_path(owner.directory, digest)
                if not chunk.is_file():
                    self._json(404, {"error": "not_found"})
                    return
                try:
                    data = chunk.read_bytes()
                except OSError:
                    self._json(404, {"error": "not_found"})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)
                owner._record_request("GET", 200, identity)
                return
            if path == "/v1/bundles":
                if not self._authorized(config):
                    self._json(401, {"error": "unauthorized"})
                    return
                self._json(200, _list_bundles(owner.directory))
                return
            if path.startswith("/v1/bundles/"):
                parts = path.split("/")
                device = parts[3]
                if not _valid_bundle_slot(device):
                    self._json(400, {"error": "invalid device id"})
                    return
                if not self._authorized(config, device):
                    self._json(401, {"error": "unauthorized"})
                    return
                if not self._check_quota_gate(config, device):
                    return
                if len(parts) > 4 and parts[4] == "meta":
                    meta = _bundle_meta(owner.directory, device)
                    if meta is None:
                        self._json(404, {"error": "not found"})
                        return
                    self._json(200, meta)
                    return
                bundle = _read_bundle(owner.directory, device)
                if bundle is None:
                    self._json(404, {"error": "not found"})
                    return
                digest = _bundle_digest(owner.directory, device)
                self._json(
                    200,
                    bundle,
                    extra_headers={"ETag": '"{}"'.format(digest)} if digest else None,
                )
                return
            self._json(404, {"error": "not found"})

        def do_HEAD(self) -> None:  # noqa: N802
            path = self._route()
            config = owner.config()
            if not path.startswith("/v1/blobs/chunks/"):
                self._json(404, {"error": "not found"})
                return
            ok, identity = self._blob_authorized(config)
            if not ok:
                self._json(403 if identity == "revoked" else 401, {"error": "unauthorized"})
                return
            digest = path[len("/v1/blobs/chunks/"):]
            if not CHUNK_RE.match(digest):
                self._json(400, {"error": "validation_error"})
                return
            chunk = _chunk_path(owner.directory, digest)
            if not chunk.is_file():
                self._json(404, {"error": "not_found"})
                return
            size = chunk.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            owner._record_request("HEAD", 200, identity)

        def do_PUT(self) -> None:  # noqa: N802
            path = self._route()
            config = owner.config()
            if path.startswith("/v1/blobs/chunks/"):
                self._put_chunk(path[len("/v1/blobs/chunks/"):], config)
                return
            if not path.startswith("/v1/bundles/"):
                self._json(404, {"error": "not found"})
                return
            parts = path.split("/")
            device = parts[3] if len(parts) > 3 else ""
            if not _valid_bundle_slot(device):
                self._json(400, {"error": "invalid device id"})
                return
            if not self._authorized(config, device):
                self._json(401, {"error": "unauthorized"})
                return
            if not self._metadata_write_gate(config, device):
                return
            if not self._check_quota_gate(config, device):
                return
            if_match = self.headers.get("If-Match")
            if if_match:
                current = _bundle_digest(owner.directory, device)
                expected = if_match.strip('"')
                if current is None or current != expected:
                    self._json(409, {"error": "version_conflict"})
                    return
            try:
                raw = self._read_raw_body(MAX_BODY)
                bundle = self._parse_json_object(raw)
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            if bundle.get("format") not in BUNDLE_FORMATS:
                self._json(400, {"error": "unsupported bundle format"})
                return
            signer: Optional[str] = None
            if bundle.get("format") in SIGNED_FORMATS:
                signer, error = self._verify_signature(
                    config,
                    "PUT",
                    self._path(),
                    raw,
                    consume_nonce=True,
                    required=True,
                )
                if error is not None:
                    status, code = error
                    self._json(status, {"error": code})
                    return
                claimed = bundle.get("device_id")
                if not isinstance(claimed, str) or claimed != signer:
                    self._signature_failure("bundle claims another device id")
                    self._json(403, {"error": "device_mismatch"})
                    return
            else:
                _unused, error = self._verify_signature(
                    config,
                    "PUT",
                    self._path(),
                    raw,
                    consume_nonce=True,
                    required=False,
                )
                if error is not None:
                    status, code = error
                    self._json(status, {"error": code})
                    return
            # Every bundle format (v1 and v2) must carry a comparable,
            # timezone-aware created_at before it can be stored or ordered.
            if not _valid_iso_timestamp(bundle.get("created_at")):
                self._json(400, {"error": "validation_error"})
                return
            for key in ("salt", "nonce", "ciphertext"):
                if key not in bundle:
                    self._json(400, {"error": "missing field: {}".format(key)})
                    return
            # A replayed or stale bundle may never replace a newer one, even
            # when the request carries a fresh nonce.
            existing = _read_bundle(owner.directory, device)
            if existing is not None:
                older = _is_older_bundle(bundle, existing)
                if older is None:
                    self._json(400, {"error": "validation_error"})
                    return
                if older:
                    self._json(409, {"error": "stale_bundle"})
                    return
            quota = owner._quota_for(config, device)
            if quota.get("bytes") is not None and len(raw) > quota["bytes"]:
                owner._bump("quota_rejections")
                retry = max(1, owner.rate_window)
                owner._log(
                    "quota_rejected",
                    device_hash=owner._device_hash(device),
                    kind="bytes",
                )
                self._json(
                    429,
                    {"error": "quota_exceeded", "retry_after": retry},
                    extra_headers={"Retry-After": str(retry)},
                    device_id=device,
                )
                return
            if quota.get("bundles") is not None:
                new_count = 1 + (
                    1 if (owner._acked_dir() / "{}.json".format(device)).is_file() else 0
                )
                if new_count > quota["bundles"]:
                    owner._bump("quota_rejections")
                    retry = max(1, owner.rate_window)
                    owner._log(
                        "quota_rejected",
                        device_hash=owner._device_hash(device),
                        kind="bundles",
                    )
                    self._json(
                        429,
                        {"error": "quota_exceeded", "retry_after": retry},
                        extra_headers={"Retry-After": str(retry)},
                        device_id=device,
                    )
                    return
            size = _write_bundle(owner.directory, device, bundle)
            owner.cleanup()
            digest = _bundle_digest(owner.directory, device)
            owner._log(
                "bundle_put",
                device_hash=owner._device_hash(device),
                signer_hash=owner._device_hash(signer),
                size=int(size),
                sha256=digest,
            )
            self._json(
                200,
                {
                    "device_id": device,
                    "size": size,
                    "updated_at": utc_now(),
                    "sha256": digest,
                },
                extra_headers={"ETag": '"{}"'.format(digest)} if digest else None,
                device_id=device,
            )

        def do_POST(self) -> None:  # noqa: N802
            path = self._route()
            config = owner.config()
            if not path.startswith("/v1/bundles/"):
                self._json(404, {"error": "not found"})
                return
            parts = path.split("/")
            device = parts[3] if len(parts) > 3 else ""
            if len(parts) < 5 or parts[4] != "ack":
                self._json(404, {"error": "not found"})
                return
            if not _valid_bundle_slot(device):
                self._json(400, {"error": "invalid device id"})
                return
            if not self._authorized(config, device):
                self._json(401, {"error": "unauthorized"})
                return
            if not self._metadata_write_gate(config, device):
                return
            if not self._check_quota_gate(config, device):
                return
            try:
                raw = self._read_raw_body(MAX_BODY) if self.headers.get("Content-Length") else b""
                payload = self._parse_json_object(raw) if raw else {}
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            signer, error = self._verify_signature(
                config,
                "POST",
                self._path(),
                raw,
                consume_nonce=True,
                required=False,
            )
            if error is not None:
                status, code = error
                self._json(status, {"error": code})
                return
            if signer is not None and signer != device:
                self._json(403, {"error": "device_mismatch"})
                return
            current = _bundle_digest(owner.directory, device)
            if current is None:
                self._json(404, {"error": "not found"})
                return
            requested = payload.get("sha256")
            if not isinstance(requested, str) or not requested:
                self._json(400, {"error": "validation_error"})
                return
            if requested != current:
                self._json(409, {"error": "version_conflict"})
                return
            quota = owner._quota_for(config, device)
            if quota.get("bundles") is not None and 2 > quota["bundles"]:
                owner._bump("quota_rejections")
                retry = max(1, owner.rate_window)
                self._json(
                    429,
                    {"error": "quota_exceeded", "retry_after": retry},
                    extra_headers={"Retry-After": str(retry)},
                    device_id=device,
                )
                return
            try:
                _write_acked(owner._acked_dir(), device, owner.directory)
            except OSError:
                self._json(500, {"error": "ack_failed"})
                return
            with owner._lock:
                owner._state["acks"][device] = {
                    "sha256": current,
                    "acked_at": utc_now(),
                    "bytes": _bundle_size(owner.directory, device),
                }
                try:
                    owner._save_state()
                except OSError:
                    pass
            owner._log(
                "bundle_ack",
                device_hash=owner._device_hash(device),
                sha256=current,
            )
            self._json(
                200,
                {"device_id": device, "acked": True, "sha256": current},
                device_id=device,
            )

        def do_DELETE(self) -> None:  # noqa: N802
            path = self._route()
            config = owner.config()
            if path.startswith("/v1/blobs/chunks/"):
                ok, identity = self._blob_authorized(config)
                if not ok:
                    self._json(403 if identity == "revoked" else 401, {"error": "unauthorized"})
                    return
                if not self._metadata_write_gate(config, identity):
                    return
                digest = path[len("/v1/blobs/chunks/"):]
                if not CHUNK_RE.match(digest):
                    self._json(400, {"error": "validation_error"})
                    return
                chunk = _chunk_path(owner.directory, digest)
                existed = chunk.is_file()
                if existed:
                    try:
                        chunk.unlink()
                    except OSError:
                        pass
                self._json(200, {"hash": digest, "deleted": existed})
                return
            if not path.startswith("/v1/bundles/"):
                self._json(404, {"error": "not found"})
                return
            parts = path.split("/")
            device = parts[3] if len(parts) > 3 else ""
            if not _valid_bundle_slot(device):
                self._json(400, {"error": "invalid device id"})
                return
            if not self._authorized(config, device):
                self._json(401, {"error": "unauthorized"})
                return
            if not self._metadata_write_gate(config, device):
                return
            if not self._check_quota_gate(config, device):
                return
            _unused, error = self._verify_signature(
                config,
                "DELETE",
                self._path(),
                b"",
                consume_nonce=True,
                required=False,
            )
            if error is not None:
                status, code = error
                self._json(status, {"error": code})
                return
            path_obj = _bundle_path(owner.directory, device)
            if path_obj.exists():
                path_obj.unlink()
            self._json(200, {"device_id": device, "deleted": True})

        # -- chunks ---------------------------------------------------
        def _put_chunk(self, digest: str, config: Dict[str, Any]) -> None:
            ok, identity = self._blob_authorized(config)
            if not ok:
                self._json(403 if identity == "revoked" else 401, {"error": "unauthorized"})
                return
            token_device = identity
            if not self._metadata_write_gate(config, identity):
                return
            if not self._check_quota_gate(config, identity):
                return
            if not CHUNK_RE.match(digest):
                self._json(400, {"error": "validation_error"})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > MAX_CHUNK_BODY:
                self._json(400, {"error": "validation_error"})
                return
            body = self.rfile.read(length)
            if hashlib.sha256(body).hexdigest() != digest:
                self._json(400, {"error": "validation_error"})
                return
            signer, error = self._verify_signature(
                config,
                "PUT",
                self._path(),
                body,
                consume_nonce=True,
                required=True,
            )
            if error is not None:
                status, code = error
                self._json(status, {"error": code})
                return
            if signer is None:
                self._json(401, {"error": "signature_required"})
                return
            if token_device is not None and signer != token_device:
                self._signature_failure("chunk signed by a different device than the token")
                self._json(403, {"error": "device_mismatch"})
                return
            chunk = _chunk_path(owner.directory, digest)
            if not chunk.is_file():
                if owner.blob_quota_bytes and _chunk_bytes(owner.directory) + len(body) > owner.blob_quota_bytes:
                    self._json(429, {"error": "budget_exceeded"})
                    return
                _write_chunk_file(owner.directory, digest, body)
            owner._log(
                "chunk_put",
                signer_hash=owner._device_hash(signer),
                sha256=digest,
                size=len(body),
            )
            self._json(200, {"hash": digest, "size": len(body)})

        # -- helpers --------------------------------------------------
        def _read_raw_body(self, limit: int) -> bytes:
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError:
                raise ValueError("invalid body length")
            if length <= 0 or length > limit:
                raise ValueError("invalid body length")
            return self.rfile.read(length)

        def _parse_json_object(self, raw: bytes) -> Dict[str, Any]:
            try:
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise ValueError("invalid JSON body")
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def _metrics(self) -> None:
            body = _render_metrics(owner).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            owner._record_request("GET", 200)

        def _json(
            self,
            status: int,
            payload: Any,
            extra_headers: Optional[Dict[str, str]] = None,
            device_id: Optional[str] = None,
        ) -> None:
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(encoded)
            owner._record_request(self.command, status, device_id)

    return Handler


def _parse_aware_timestamp(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp that carries an explicit timezone.

    A naive timestamp is ambiguous (it could mean any offset), so it is not
    accepted for v2 bundles and not compared against aware timestamps.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _valid_iso_timestamp(value: Any) -> bool:
    return _parse_aware_timestamp(value) is not None


def _is_older_bundle(
    incoming: Dict[str, Any], existing: Dict[str, Any]
) -> Optional[bool]:
    """Return whether ``incoming`` is older, or ``None`` if not comparable.

    Total function: callers answer ``400 validation_error`` on ``None`` rather
    than letting a ``TypeError`` from mixing naive and aware timestamps close
    the connection.
    """
    incoming_ts = incoming.get("created_at")
    existing_ts = existing.get("created_at")
    if not isinstance(incoming_ts, str) or not isinstance(existing_ts, str):
        return None
    new = _parse_aware_timestamp(incoming_ts)
    old = _parse_aware_timestamp(existing_ts)
    if new is None or old is None:
        return None
    try:
        return new < old
    except TypeError:
        return None


def _bundle_size(directory: Path, device: str) -> int:
    path = _bundle_path(directory, device)
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _write_acked(acked_dir: Path, device: str, directory: Path) -> None:
    acked_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(acked_dir, 0o700)
    except OSError:
        pass
    source = _bundle_path(directory, device)
    data = source.read_bytes()
    target = acked_dir / "{}.json".format(device)
    temp = acked_dir / ".{}.{}.tmp".format(device, uuid4().hex)
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(str(temp), str(target))
    except OSError:
        try:
            temp.unlink()
        except OSError:
            pass
        raise


def _bundle_digest(directory: Path, device: str) -> Optional[str]:
    path = _bundle_path(directory, device)
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _bundle_meta(directory: Path, device: str) -> Optional[Dict[str, Any]]:
    path = _bundle_path(directory, device)
    if not path.exists():
        return None
    stat = path.stat()
    return {
        "device_id": device,
        "size": stat.st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "updated_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }


def load_devices(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(key): value for key, value in data.items()}


def save_devices(path: Path, devices: Dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(devices, ensure_ascii=False, indent=2, sort_keys=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)


def _bundle_path(directory: Path, device: str) -> Path:
    return Path(directory) / "{}.json".format(device)


def _write_bundle(directory: Path, device: str, bundle: Dict[str, Any]) -> int:
    path = _bundle_path(directory, device)
    temp = path.with_name("{}.{}.tmp".format(device, uuid4().hex))
    data = json.dumps(bundle, ensure_ascii=False, sort_keys=True).encode("utf-8")
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.replace(str(temp), str(path))
    return len(data)


def _read_bundle(directory: Path, device: str) -> Optional[Dict[str, Any]]:
    path = _bundle_path(directory, device)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _is_bundle_file(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("format") in BUNDLE_FORMATS


def _list_bundles(directory: Path) -> Dict[str, Any]:
    items = []
    for path in sorted(Path(directory).glob("*.json")):
        if not _is_bundle_file(path):
            continue
        stat = path.stat()
        items.append(
            {
                "device_id": path.stem,
                "size": stat.st_size,
                "updated_at": datetime.fromtimestamp(
                    stat.st_mtime, tz=timezone.utc
                ).replace(microsecond=0).isoformat(),
            }
        )
    return {"bundles": items}


def _chunk_dir(directory: Path) -> Path:
    return Path(directory) / "blobs" / "chunks"


def _chunk_path(directory: Path, digest: str) -> Path:
    return _chunk_dir(directory) / digest


def _chunk_bytes(directory: Path) -> int:
    chunks = _chunk_dir(directory)
    if not chunks.is_dir():
        return 0
    total = 0
    for path in chunks.iterdir():
        try:
            if path.is_file():
                total += path.stat().st_size
        except OSError:
            continue
    return total


def _write_chunk_file(directory: Path, digest: str, data: bytes) -> None:
    chunks = _chunk_dir(directory)
    chunks.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(chunks, 0o700)
    except OSError:
        pass
    path = chunks / digest
    temp = chunks / ".{}.{}.tmp".format(digest, uuid4().hex)
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(str(temp), str(path))
    except OSError:
        try:
            temp.unlink()
        except OSError:
            pass
        raise


# -- GC and operations ------------------------------------------------
def collect_gc(directory: Path, retention_days: int) -> Dict[str, Any]:
    """Delete expired unacked bundles and stale chunks.

    The latest acknowledged snapshot per device is kept twice: the ``acked``
    copy is never touched, and an active bundle whose digest matches its acked
    snapshot is also retained so a reader still sees the acknowledged state.
    """
    directory = Path(directory)
    result: Dict[str, Any] = {
        "bundles_deleted": 0,
        "chunks_deleted": 0,
        "bytes_freed": 0,
        "kept_acked": [],
        "errors": [],
    }
    if retention_days <= 0:
        return result
    cutoff = time.time() - int(retention_days) * 86400
    acked_dir = directory / ACKED_DIRNAME
    acked_digests: Dict[str, str] = {}
    if acked_dir.is_dir():
        for path in acked_dir.glob("*.json"):
            try:
                acked_digests[path.stem] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
    for path in sorted(directory.glob("*.json")):
        if path.name == "devices.json" or not _is_bundle_file(path):
            continue
        try:
            stat = path.stat()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            result["errors"].append("{}: {}".format(path.name, exc))
            continue
        if stat.st_mtime >= cutoff:
            continue
        if acked_digests.get(path.stem) == digest:
            result["kept_acked"].append(path.stem)
            continue
        try:
            path.unlink()
            result["bundles_deleted"] += 1
            result["bytes_freed"] += stat.st_size
        except OSError as exc:
            result["errors"].append("{}: {}".format(path.name, exc))
    chunks = _chunk_dir(directory)
    if chunks.is_dir():
        for path in sorted(chunks.iterdir()):
            try:
                if not path.is_file():
                    continue
                stat = path.stat()
                if stat.st_mtime >= cutoff:
                    continue
                size = stat.st_size
                path.unlink()
                result["chunks_deleted"] += 1
                result["bytes_freed"] += size
            except OSError as exc:
                result["errors"].append("{}: {}".format(path.name, exc))
    return result


def _load_state_readonly(directory: Path) -> Dict[str, Any]:
    path = Path(directory) / STATE_DIRNAME / STATE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _relay_bytes(directory: Path) -> int:
    directory = Path(directory)
    total = 0
    for path in directory.glob("*.json"):
        if _is_bundle_file(path):
            try:
                total += path.stat().st_size
            except OSError:
                pass
    acked = directory / ACKED_DIRNAME
    if acked.is_dir():
        for path in acked.glob("*.json"):
            try:
                total += path.stat().st_size
            except OSError:
                pass
    total += _chunk_bytes(directory)
    return total


def relay_status(directory: Path) -> Dict[str, Any]:
    directory = Path(directory)
    state = _load_state_readonly(directory)
    metrics = state.get("metrics", {}) if isinstance(state.get("metrics"), dict) else {}
    bundles = _list_bundles(directory)["bundles"]
    acked = []
    acked_dir = directory / ACKED_DIRNAME
    if acked_dir.is_dir():
        acked = sorted(path.stem for path in acked_dir.glob("*.json"))
    chunks = 0
    chunks_dir = _chunk_dir(directory)
    if chunks_dir.is_dir():
        chunks = sum(1 for path in chunks_dir.iterdir() if path.is_file())
    requests = metrics.get("requests", {}) if isinstance(metrics.get("requests"), dict) else {}
    return {
        "directory": str(directory),
        "bundles": bundles,
        "bundles_count": len(bundles),
        "acked": acked,
        "chunks_count": chunks,
        "bytes_stored": _relay_bytes(directory),
        "metrics": {
            "requests": {key: int(value) for key, value in sorted(requests.items())},
            "quota_rejections": int(metrics.get("quota_rejections", 0)),
            "gc_freed_bytes": int(metrics.get("gc_freed_bytes", 0)),
            "signature_failures": int(metrics.get("signature_failures", 0)),
            "replay_rejections": int(metrics.get("replay_rejections", 0)),
            "gc_runs": int(metrics.get("gc_runs", 0)),
        },
    }


def relay_gc(directory: Path, retention_days: int) -> Dict[str, Any]:
    result = collect_gc(directory, retention_days)
    state_path = Path(directory) / STATE_DIRNAME / STATE_FILE
    try:
        state = _load_state_readonly(directory)
        metrics = state.setdefault("metrics", {})
        metrics["gc_runs"] = int(metrics.get("gc_runs", 0)) + 1
        metrics["gc_freed_bytes"] = int(metrics.get("gc_freed_bytes", 0)) + int(
            result["bytes_freed"]
        )
        state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = state_path.with_name(".state.{}.tmp".format(uuid4().hex))
        temp.write_text(json.dumps(state, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        os.replace(str(temp), str(state_path))
    except OSError:
        pass
    return result


def _render_metrics(owner: RelayServer) -> str:
    with owner._lock:
        metrics = dict(owner._metrics_state)
    lines = [
        "# HELP relay_requests_total HTTP requests handled, by method and status.",
        "# TYPE relay_requests_total counter",
    ]
    requests = metrics.get("requests", {})
    for key in sorted(requests):
        method, _, status = key.partition(":")
        lines.append(
            'relay_requests_total{{method="{}",status="{}"}} {}'.format(
                method, status, int(requests[key])
            )
        )
    lines.extend(
        [
            "# HELP relay_bytes_stored Opaque bytes currently stored by the relay.",
            "# TYPE relay_bytes_stored gauge",
            "relay_bytes_stored {}".format(_relay_bytes(owner.directory)),
            "# HELP relay_quota_rejections_total Requests rejected by a quota.",
            "# TYPE relay_quota_rejections_total counter",
            "relay_quota_rejections_total {}".format(
                int(metrics.get("quota_rejections", 0))
            ),
            "# HELP relay_gc_freed_bytes_total Bytes freed by relay GC.",
            "# TYPE relay_gc_freed_bytes_total counter",
            "relay_gc_freed_bytes_total {}".format(
                int(metrics.get("gc_freed_bytes", 0))
            ),
            "# HELP relay_signature_failures_total Signature checks that failed.",
            "# TYPE relay_signature_failures_total counter",
            "relay_signature_failures_total {}".format(
                int(metrics.get("signature_failures", 0))
            ),
            "# HELP relay_replay_rejections_total Replayed nonces rejected.",
            "# TYPE relay_replay_rejections_total counter",
            "relay_replay_rejections_total {}".format(
                int(metrics.get("replay_rejections", 0))
            ),
        ]
    )
    return "\n".join(lines) + "\n"

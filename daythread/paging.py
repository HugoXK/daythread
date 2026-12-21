"""Opaque, authenticated keyset cursors for the local API (#106).

A cursor is a capability to read the next page of one endpoint and one filter
set.  It carries the last row's sort key, never an offset, so a concurrent
insert or delete cannot make a walk repeat or skip a row.

The payload is base64url text signed with the home's master key — the same
material approval receipts use, so there is one rotation surface.  It is
authenticated, not confidential: tampering and a foreign home fail closed, and
the row id is not rendered as readable text.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

from . import crypto
from .errors import KeyUnavailable, error_for_code

CURSOR_VERSION = 1
_CONTEXT = b"daythread.cursor.v1"
_MAX_TOKEN = 4096
_RESYNC = (
    "resync from the first page: drop `cursor` and walk `limit` from the start; "
    "a cursor is bound to one endpoint, filter set and home"
)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(home: Path, body: str, conn: Any = None) -> str:
    key = hmac.new(
        crypto.load_master_key_material(home, conn), _CONTEXT, hashlib.sha256
    ).digest()
    return _b64(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())


def filter_fingerprint(filters: Mapping[str, Any]) -> str:
    """A stable digest of the filter set a cursor is allowed to continue."""
    canonical = json.dumps(
        dict(filters), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def invalid_cursor() -> Exception:
    return error_for_code("invalid_cursor", _RESYNC)


def encode(
    home: Path,
    endpoint: str,
    filters: Mapping[str, Any],
    key: Any,
    as_of: Optional[str] = None,
    conn: Any = None,
) -> str:
    payload: Dict[str, Any] = {
        "v": CURSOR_VERSION,
        "e": endpoint,
        "f": filter_fingerprint(filters),
        "k": key,
    }
    if as_of is not None:
        payload["n"] = as_of
    body = _b64(
        json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
    )
    return "{}.{}".format(body, _sign(home, body, conn))


def decode(
    home: Path,
    endpoint: str,
    filters: Mapping[str, Any],
    token: str,
    key_arity: Optional[int] = None,
    conn: Any = None,
) -> Dict[str, Any]:
    """Verify a cursor, or raise ``400 invalid_cursor`` without echoing it.

    ``key_arity`` is the number of elements the endpoint's own key carries. A
    cursor minted for another shape (the plain fact list versus the ranked
    search) verifies under the same filter set, so the arity is checked here
    rather than left to the page builder that would index into it.
    """
    try:
        if not isinstance(token, str) or not token or len(token) > _MAX_TOKEN:
            raise ValueError("bad cursor")
        body, signature = token.split(".", 1)
        if not hmac.compare_digest(signature, _sign(home, body, conn)):
            raise ValueError("bad signature")
        payload = json.loads(_unb64(body).decode("utf-8"))
        if (
            not isinstance(payload, dict)
            or payload.get("v") != CURSOR_VERSION
            or payload.get("e") != endpoint
            or payload.get("f") != filter_fingerprint(filters)
            or "k" not in payload
        ):
            raise ValueError("bad claims")
        key = payload["k"]
        if not isinstance(key, list):
            raise ValueError("bad claims")
        if key_arity is not None and len(key) != key_arity:
            raise ValueError("bad key arity")
    except KeyUnavailable:
        raise
    except Exception:  # noqa: BLE001 - every failure is the same refusal
        raise invalid_cursor()
    return payload

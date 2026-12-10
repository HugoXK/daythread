"""Recorded external adapter responses for deterministic replay (T07.1).

Replay cannot invent an external result, so this module stores what a
cross-boundary adapter call returned: one redacted, bounded row per
``(run_id, step_id, adapter)``. Local-only steps are re-executed by the dry-run
and need no recording; a file/SQLite call is stored only when its step is
external-facing. Connector, MCP and model-mediated calls are always recorded:
``brief.generate`` routes to the ``model`` adapter, so replay reads the brief
the model helped frame instead of calling the provider (#249). ``clock`` stays a
storage-only value: time is a determinism source recorded on the run, not a
step boundary, so no tool routes to it.

Redaction happens before the row exists. A value that still looks like a
credential after key-based redaction cannot be stored safely, so the writer
refuses the row with :class:`~daythread.errors.RecordingError`; the caller marks
the step and replay reports ``missing_recording`` instead of using it.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from typing import Any, Dict, Optional

from .db import canonical, utc_now
from .errors import RecordingError
from .obs import redact

#: The adapter set is a constant, never a free-string column.
ADAPTERS = ("file", "sqlite", "connector", "mcp", "model", "clock")
#: Adapters whose effects cross the run's boundary: always recorded whenever a
#: tool routes to them. ``model`` is reachable through ``brief.generate``
#: (#249), so its rows are real; ``clock`` has no step boundary to record and
#: stays a storage-only value.
ALWAYS_RECORDED = ("connector", "mcp", "model")
#: Adapters the replay home reproduces: recorded only for an external-facing step.
LOCAL_ADAPTERS = ("file", "sqlite")
TOOL_ADAPTERS: Dict[str, str] = {
    "message.send": "file",
    "connector.call": "connector",
    "connector.sync": "connector",
    "mcp.call": "mcp",
    # The only tool that reaches models.ask (#249): replay reads the composed
    # brief from the recording instead of calling a provider.
    "brief.generate": "model",
}
MAX_RUN_ID_LENGTH = 128
MAX_STEP_ID_LENGTH = 128
MAX_RESPONSE_BYTES = 256 * 1024
#: Bytes of UTF-8 kept inside a truncated envelope's ``preview`` (not characters).
PREVIEW_BYTES = 1024

# Credential shapes key-based redaction cannot reach. A match after redaction
# means the value cannot be stored safely, so the writer fails closed instead of
# guessing how much of it to mask.
_SECRET_SHAPES = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bsk-[A-Za-z0-9_\-]{16,}",
        r"\bxox[abposr]-[A-Za-z0-9\-]{10,}",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}",
    )
)


def adapter_for_tool(tool: str, risk: str) -> Optional[str]:
    """The adapter a step speaks to, or ``None`` when the step is not recorded."""
    adapter = TOOL_ADAPTERS.get(tool)
    if adapter is None:
        return None
    if adapter in ALWAYS_RECORDED:
        return adapter
    return adapter if risk == "external" else None


def record_step(
    conn: sqlite3.Connection,
    run_id: str,
    step_id: str,
    tool: str,
    risk: str,
    request: Any,
    response: Any,
) -> Optional[Dict[str, Any]]:
    """Record one step's response, or return why it could not be recorded.

    ``None`` means no recording was needed or the row was written. A
    :class:`RecordingError` is returned as a typed marker so the run continues:
    losing evidence must not abort the step it describes.
    """
    adapter = adapter_for_tool(tool, risk)
    if adapter is None:
        return None
    try:
        text = canonical(response)
    except (TypeError, ValueError):
        return {"code": "recording_error", "message": "response is not JSON-serialisable"}
    try:
        record(conn, run_id, step_id, adapter, request=request or {}, response_json=text)
    except RecordingError as exc:
        return {"code": exc.code, "message": exc.message}
    return None


def record(
    conn: sqlite3.Connection,
    run_id: str,
    step_id: str,
    adapter: str,
    *,
    request: Any,
    response_json: str,
) -> Dict[str, Any]:
    """Write (or upsert) one redacted, bounded recording."""
    run_id = _checked(run_id, "run_id", MAX_RUN_ID_LENGTH)
    step_id = _checked(step_id, "step_id", MAX_STEP_ID_LENGTH)
    if adapter not in ADAPTERS:
        raise RecordingError(
            "unknown adapter {!r}; expected one of {}".format(adapter, ", ".join(ADAPTERS))
        )
    if not isinstance(response_json, str):
        raise RecordingError("response_json must be a string")
    try:
        parsed = json.loads(response_json)
    except ValueError:
        raise RecordingError("response_json is not valid JSON") from None

    redacted = redact(parsed)
    if _secret_found(redacted):
        raise RecordingError(
            "response contains a value that cannot be redacted",
            details={"run_id": run_id, "step_id": step_id, "adapter": adapter},
        )

    text = canonical(redacted)
    size = len(text.encode("utf-8"))
    truncated = size > MAX_RESPONSE_BYTES
    if truncated:
        # Slice bytes, not characters: 1024 non-ASCII characters used to keep
        # up to ~4 KiB in a field documented as 1 KiB (#247 review).
        preview = text.encode("utf-8")[:PREVIEW_BYTES].decode("utf-8", "ignore")
        text = canonical(
            {"truncated": True, "original_bytes": size, "preview": preview}
        )
    created_at = utc_now()
    try:
        request_hash = hashlib.sha256(
            canonical(request if request is not None else {}).encode("utf-8")
        ).hexdigest()
        conn.execute(
            """
            INSERT INTO run_recordings(run_id, step_id, adapter, request_hash,
                                       response_json, created_at)
            VALUES(?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id, step_id, adapter) DO UPDATE SET
                request_hash = excluded.request_hash,
                response_json = excluded.response_json,
                created_at = excluded.created_at
            """,
            (run_id, step_id, adapter, request_hash, text, created_at),
        )
        conn.commit()
    except (TypeError, ValueError) as exc:
        # Same class of escape as a DB failure: an unhashable or non-JSON request
        # must come back as the marker, not as a TypeError out of the hook.
        raise RecordingError(
            "request is not JSON-serialisable",
            details={"run_id": run_id, "step_id": step_id, "adapter": adapter},
        ) from exc
    except sqlite3.Error as exc:
        # A full disk, a locked DB or a missing table must not abort the step the
        # recording describes: the evidence is lost, the run is not.
        raise RecordingError(
            "recording could not be stored",
            details={"run_id": run_id, "step_id": step_id, "adapter": adapter},
        ) from exc
    return {
        "run_id": run_id,
        "step_id": step_id,
        "adapter": adapter,
        "request_hash": request_hash,
        "response": json.loads(text),
        "truncated": truncated,
        "created_at": created_at,
    }


def get_recording(
    conn: sqlite3.Connection, run_id: str, step_id: str, adapter: str
) -> Optional[Dict[str, Any]]:
    """Read one recording; ``None`` when absent. Never raises for a missing row.

    A row whose JSON no longer parses comes back with ``corrupt=True`` and
    ``response=None`` so replay can report ``missing_recording`` with reason
    ``corrupt`` instead of crashing.
    """
    if adapter not in ADAPTERS or not isinstance(run_id, str) or not isinstance(step_id, str):
        return None
    row = conn.execute(
        "SELECT * FROM run_recordings WHERE run_id = ? AND step_id = ? AND adapter = ?",
        (run_id, step_id, adapter),
    ).fetchone()
    if row is None:
        return None
    try:
        response = json.loads(row["response_json"])
        corrupt = False
    except (TypeError, ValueError):
        response, corrupt = None, True
    return {
        "run_id": row["run_id"],
        "step_id": row["step_id"],
        "adapter": row["adapter"],
        "request_hash": row["request_hash"],
        "response": response,
        "corrupt": corrupt,
        "created_at": row["created_at"],
    }


def _checked(value: Any, name: str, limit: int) -> str:
    if not isinstance(value, str):
        raise RecordingError("{} must be a string".format(name))
    text = value.strip()
    if not text:
        raise RecordingError("{} must not be empty".format(name))
    if len(text) > limit:
        raise RecordingError("{} is longer than {} characters".format(name, limit))
    return text


def _secret_found(value: Any) -> bool:
    if isinstance(value, str):
        return any(shape.search(value) for shape in _SECRET_SHAPES)
    if isinstance(value, dict):
        # Keys too: a response keyed by a credential (per-tenant API keys are a
        # plausible connector shape) would otherwise be stored verbatim, since
        # ``redact`` only masks values under sensitive keys (#247 review).
        return any(
            _secret_found(key) or _secret_found(item) for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_secret_found(item) for item in value)
    return False

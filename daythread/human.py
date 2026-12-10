"""Human-in-the-loop tasks: a durable question a run waits on (#60).

A human task is written before the run suspends, so a restart cannot lose the
question.  The answer is untrusted input: it validates against the JSON schema
the plan declared, and only then does the waiting run wake.  A response never
approves a run — it can only let a run that is already approved continue from
its wait step, so a human answer cannot bypass the approval gate.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from . import events, ledger, obs
from .approvals import ttl_seconds
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import ValidationError, error_for_code

PENDING = "pending"
ANSWERED = "answered"
TIMED_OUT = "timed_out"
STATUSES = (PENDING, ANSWERED, TIMED_OUT)

DEFAULT_EXPIRES = "24h"
MAX_RESPONSE_BYTES = 64 * 1024
MAX_SCHEMA_DEPTH = 8

_TYPES = {
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "object": dict,
    "array": list,
}
_SCHEMA_KEYS = {
    "type",
    "properties",
    "required",
    "enum",
    "items",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "additionalProperties",
}


def _det_id(seed: str) -> str:
    # An id, not a security primitive: the value only has to be stable and
    # collision-resistant enough to name one step of one run.
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:32]


def task_id_for(run_id: str, step_id: str) -> str:
    """Deterministic id: re-reaching the same wait step reuses its task."""
    return _det_id("human:{}:{}".format(run_id, step_id))


def _as_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _moment(value: Optional[datetime] = None) -> datetime:
    if value is None:
        return datetime.fromisoformat(utc_now()).astimezone(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _serialize(row: sqlite3.Row) -> Dict[str, Any]:
    task = row_to_dict(row)
    task["schema"] = json_load(task.get("schema_json") or "{}")
    task["response"] = json_load(task.get("response_json") or "null")
    return task


def _schema_depth(schema: Any, depth: int = 0) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        raise ValidationError(
            "human.input schema nests deeper than {} levels".format(MAX_SCHEMA_DEPTH)
        )
    if not isinstance(schema, dict):
        raise ValidationError("human.input schema must be a JSON object")
    unknown = sorted(set(schema) - _SCHEMA_KEYS)
    if unknown:
        raise ValidationError(
            "human.input schema uses unsupported keyword(s): {}".format(
                ", ".join(unknown)
            )
        )
    kind = schema.get("type")
    if kind is not None and kind not in _TYPES:
        raise ValidationError(
            "human.input schema type must be one of {}, got {!r}".format(
                ", ".join(sorted(_TYPES)), kind
            )
        )
    properties = schema.get("properties")
    if properties is not None:
        if not isinstance(properties, dict):
            raise ValidationError("human.input schema properties must be an object")
        for value in properties.values():
            _schema_depth(value, depth + 1)
    required = schema.get("required")
    if required is not None and (
        not isinstance(required, list) or not all(isinstance(i, str) for i in required)
    ):
        raise ValidationError("human.input schema required must be a list of names")
    if "enum" in schema and not isinstance(schema["enum"], list):
        raise ValidationError("human.input schema enum must be a list")
    if "items" in schema:
        _schema_depth(schema["items"], depth + 1)


def _fail(path: str, message: str) -> None:
    raise ValidationError("response{} {}".format(path or "", message).strip())


def _check(schema: Dict[str, Any], value: Any, path: str, depth: int = 0) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        _fail(path, "nests too deeply")
    if not schema:
        # A step that declares no schema accepts a free-form object; only a
        # schema that names keys constrains them (and then unknown keys are
        # refused unless it sets `additionalProperties: true`).
        return
    kind = schema.get("type")
    if kind is not None:
        expected = _TYPES[kind]
        if kind in ("integer", "number") and isinstance(value, bool):
            _fail(path, "must be a {}".format(kind))
        if not isinstance(value, expected):
            _fail(path, "must be a {}".format(kind))
    enum = schema.get("enum")
    if enum is not None and value not in enum:
        _fail(path, "must be one of {}".format(json.dumps(enum)))
    if isinstance(value, str):
        if "minLength" in schema and len(value) < int(schema["minLength"]):
            _fail(path, "is shorter than {} characters".format(schema["minLength"]))
        if "maxLength" in schema and len(value) > int(schema["maxLength"]):
            _fail(path, "is longer than {} characters".format(schema["maxLength"]))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            _fail(path, "is below the minimum of {}".format(schema["minimum"]))
        if "maximum" in schema and value > schema["maximum"]:
            _fail(path, "is above the maximum of {}".format(schema["maximum"]))
    if isinstance(value, dict):
        properties = schema.get("properties") or {}
        required = schema.get("required") or []
        missing = [name for name in required if name not in value]
        if missing:
            _fail(path, "is missing required key(s): {}".format(", ".join(sorted(missing))))
        for name, item in value.items():
            if name in properties:
                _check(properties[name], item, "{}[{}]".format(path, name), depth + 1)
            elif schema.get("additionalProperties") is not True:
                # Secure default: a schema that does not name a key does not
                # accept it, so a response cannot smuggle extra fields.
                _fail(path, "has an unexpected key: {}".format(name))
    if isinstance(value, list):
        items = schema.get("items")
        if items is not None:
            for index, item in enumerate(value):
                _check(items, item, "{}[{}]".format(path, index), depth + 1)


def validate_response(schema: Optional[Dict[str, Any]], response: Any) -> Dict[str, Any]:
    """Validate ``response`` against ``schema`` and return it unchanged.

    Every failure is a ``ValidationError`` with a path, so a caller (CLI or API)
    can show exactly which field was refused and why.
    """
    if response is None:
        response = {}
    if not isinstance(response, dict):
        raise ValidationError("response must be a JSON object")
    schema = schema or {}
    _schema_depth(schema)
    _check(schema, response, "")
    encoded = canonical(response)
    if len(encoded.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise ValidationError(
            "response exceeds {} bytes".format(MAX_RESPONSE_BYTES)
        )
    return response


def create(
    conn: sqlite3.Connection,
    run_id: str,
    step_id: str,
    args: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Create (or return) the durable task for one ``human.input`` step."""
    moment = _moment(now)
    prompt = str(args.get("prompt") or "").strip()
    if not prompt:
        raise ValidationError(
            "human.input step {} needs a prompt".format(step_id)
        )
    schema = args.get("schema") or {}
    _schema_depth(schema)
    assignee = str(args.get("assignee") or "user").strip() or "user"
    expires_in = args.get("expires_in")
    expires_at = args.get("expires_at")
    if expires_at is not None:
        parsed = _as_datetime(str(expires_at))
        if parsed is None:
            raise ValidationError(
                "human.input expires_at must be an ISO timestamp with an offset"
            )
        expires = parsed
    else:
        text = str(expires_in or get_setting(conn, "human.default_expires", DEFAULT_EXPIRES) or DEFAULT_EXPIRES)
        try:
            expires = moment + timedelta(seconds=ttl_seconds("write", text))
        except ValueError as exc:
            raise ValidationError(str(exc))
    task_id = task_id_for(run_id, step_id)
    conn.execute(
        """
        INSERT OR IGNORE INTO human_tasks(
            id, run_id, step_id, prompt, schema_json, assignee, status,
            response_json, expires_at, created_at, decided_at
        ) VALUES(?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, NULL)
        """,
        (
            task_id,
            run_id,
            step_id,
            prompt,
            canonical(schema),
            assignee,
            PENDING,
            expires.isoformat(),
            moment.isoformat(),
        ),
    )
    conn.commit()
    task = get(conn, task_id)
    obs.set_metric(conn, "human_tasks.pending", float(count_pending(conn)))
    return task


def get(conn: sqlite3.Connection, task_id: str) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM human_tasks WHERE id = ?", (task_id,)
    ).fetchone()
    if row is None:
        raise error_for_code("not_found", "human task {} does not exist".format(task_id))
    return _serialize(row)


def list_tasks(
    conn: sqlite3.Connection,
    status: Optional[str] = None,
    limit: int = 50,
    run_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    clauses = []
    params: List[Any] = []
    if status:
        if status not in STATUSES:
            raise ValidationError(
                "unknown task status {!r}; use one of {}".format(
                    status, ", ".join(STATUSES)
                )
            )
        clauses.append("status = ?")
        params.append(status)
    if run_id:
        clauses.append("run_id = ?")
        params.append(run_id)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    params.append(max(0, min(int(limit), 500)))
    rows = conn.execute(
        "SELECT * FROM human_tasks{} ORDER BY created_at DESC, id LIMIT ?".format(where),
        tuple(params),
    ).fetchall()
    return [_serialize(row) for row in rows]


def pending(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    return list_tasks(conn, status=PENDING, limit=limit)


def count_pending(conn: sqlite3.Connection) -> int:
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM human_tasks WHERE status = ?", (PENDING,)
        ).fetchone()
    except sqlite3.OperationalError:
        return 0
    return int(row["n"] if row else 0)


def response_for(
    conn: sqlite3.Connection, run_id: str, step_id: str
) -> Optional[Dict[str, Any]]:
    """The validated response a step is waiting for, or ``None``."""
    task = get(conn, task_id_for(run_id, step_id))
    if task["status"] != ANSWERED:
        return None
    return task.get("response") or {}


def _run_waiting_on(conn: sqlite3.Connection, run_id: str, task_id: str) -> bool:
    row = conn.execute(
        "SELECT waiting_on FROM runs WHERE id = ?", (run_id,)
    ).fetchone()
    if row is None:
        return False
    waiting_on = json_load(row["waiting_on"] or "{}")
    return str((waiting_on or {}).get("human_task") or "") == task_id


def answer(
    conn: sqlite3.Connection,
    task_id: str,
    response: Any,
    actor: str = "user",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Record a validated answer and make the waiting run due again.

    The run is *not* executed here: it becomes due (``wake_at = now``) and the
    normal wake path picks it up, so a slow HTTP handler cannot hold a run and a
    repeated answer cannot execute the same steps twice.
    """
    moment = _moment(now)
    task = get(conn, task_id)
    if task["status"] != PENDING:
        raise error_for_code(
            "conflict",
            "human task {} is {}; only a pending task accepts an answer".format(
                task_id, task["status"]
            ),
        )
    assignee = str(task.get("assignee") or "user")
    if assignee != "any" and str(actor) != assignee:
        raise error_for_code(
            "policy_denied",
            "human task {} is assigned to {!r}; {!r} cannot answer it".format(
                task_id, assignee, actor
            ),
        )
    expires = _as_datetime(task.get("expires_at"))
    if expires is not None and moment >= expires:
        expire(conn, now=moment, task_id=task_id)
        raise error_for_code(
            "conflict",
            "human task {} expired at {}; it no longer accepts an answer".format(
                task_id, task["expires_at"]
            ),
        )
    payload = validate_response(task.get("schema"), response)
    encoded = canonical(payload)
    now_iso = moment.isoformat()
    cursor = conn.execute(
        """
        UPDATE human_tasks
           SET status = ?, response_json = ?, decided_at = ?
         WHERE id = ? AND status = ?
        """,
        (ANSWERED, encoded, now_iso, task_id, PENDING),
    )
    if cursor.rowcount != 1:
        raise error_for_code(
            "conflict", "human task {} changed while it was being answered".format(task_id)
        )
    run_id = str(task["run_id"])
    keys = sorted(payload)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    ledger.append_step(
        conn,
        run_id,
        "human_task.answered",
        {
            "task_id": task_id,
            "keys": keys,
            "response_sha256": digest,
            "bytes": len(encoded.encode("utf-8")),
        },
    )
    obs.audit(
        conn,
        "human_task.answered",
        actor=str(actor),
        target=task_id,
        detail={"run_id": run_id, "keys": keys, "response_sha256": digest},
    )
    events.emit_safely(
        conn,
        "run",
        {"run_id": run_id, "state": "answered", "task_id": task_id},
    )
    due = False
    if _run_waiting_on(conn, run_id, task_id):
        # Let the wake path resume the run on its own clock; a run that is not
        # waiting on this task (a retried answer, a cancelled run) stays as is.
        cursor = conn.execute(
            """
            UPDATE runs SET wake_at = ?, updated_at = ?
             WHERE id = ? AND state = 'waiting'
            """,
            (now_iso, now_iso, run_id),
        )
        due = cursor.rowcount == 1
    conn.commit()
    obs.set_metric(conn, "human_tasks.pending", float(count_pending(conn)))
    result = get(conn, task_id)
    result["run_id"] = run_id
    result["due"] = due
    return result


def _time_out_run(conn: sqlite3.Connection, run_id: str, task_id: str, moment: datetime) -> bool:
    now_iso = moment.isoformat()
    cursor = conn.execute(
        """
        UPDATE runs
           SET state = 'timed_out', error = ?, wake_at = NULL, waiting_on = NULL,
               wait_reason = NULL, updated_at = ?
         WHERE id = ? AND state = 'waiting'
        """,
        (
            "human_task_timed_out: task {} expired".format(task_id),
            now_iso,
            run_id,
        ),
    )
    if cursor.rowcount != 1:
        return False
    ledger.append_step(
        conn, run_id, "run.timed_out", {"task_id": task_id, "at": now_iso}
    )
    obs.audit(
        conn,
        "run.timed_out",
        actor="runtime",
        target=run_id,
        detail={"task_id": task_id},
    )
    events.emit_safely(
        conn, "run", {"run_id": run_id, "state": "timed_out", "task_id": task_id}
    )
    return True


def expire(
    conn: sqlite3.Connection,
    now: Optional[datetime] = None,
    task_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Time out pending tasks whose expiry passed, and their waiting runs."""
    moment = _moment(now)
    now_iso = moment.isoformat()
    sql = (
        "SELECT * FROM human_tasks WHERE status = ? AND expires_at IS NOT NULL"
        " AND expires_at <= ?"
    )
    params: List[Any] = [PENDING, now_iso]
    if task_id:
        sql += " AND id = ?"
        params.append(task_id)
    rows = conn.execute(sql + " ORDER BY expires_at", tuple(params)).fetchall()
    expired: List[Dict[str, Any]] = []
    for row in rows:
        task = _serialize(row)
        cursor = conn.execute(
            """
            UPDATE human_tasks SET status = ?, decided_at = ?
             WHERE id = ? AND status = ? AND expires_at IS NOT NULL AND expires_at <= ?
            """,
            (TIMED_OUT, now_iso, task["id"], PENDING, now_iso),
        )
        if cursor.rowcount != 1:
            continue
        ledger.append_step(
            conn,
            str(task["run_id"]),
            "human_task.timed_out",
            {"task_id": task["id"], "expires_at": task.get("expires_at")},
        )
        obs.audit(
            conn,
            "human_task.expired",
            actor="runtime",
            target=str(task["id"]),
            detail={"run_id": task["run_id"], "expires_at": task.get("expires_at")},
        )
        events.emit_safely(
            conn,
            "run",
            {
                "run_id": str(task["run_id"]),
                "state": "timed_out",
                "task_id": str(task["id"]),
            },
        )
        obs.incr(conn, "human_tasks.expired")
        run_stopped = _time_out_run(conn, str(task["run_id"]), str(task["id"]), moment)
        expired.append({"task": task["id"], "run": str(task["run_id"]), "run_timed_out": run_stopped})
    conn.commit()
    obs.set_metric(conn, "human_tasks.pending", float(count_pending(conn)))
    return expired


def describe(task: Dict[str, Any]) -> Dict[str, Any]:
    """A task as a caller sees it: no response values unless it was answered."""
    shown = {
        "id": task.get("id"),
        "run_id": task.get("run_id"),
        "step_id": task.get("step_id"),
        "prompt": task.get("prompt"),
        "schema": task.get("schema") or {},
        "assignee": task.get("assignee"),
        "status": task.get("status"),
        "expires_at": task.get("expires_at"),
        "created_at": task.get("created_at"),
        "decided_at": task.get("decided_at"),
    }
    if task.get("status") == ANSWERED:
        shown["response"] = task.get("response")
    return shown

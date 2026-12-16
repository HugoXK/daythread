"""Minimal MCP stdio client and server registry."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import select
import shutil
import signal
import subprocess
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from . import __version__, controls, obs
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import McpError, PolicyDeniedError, ValidationError

DEFAULT_TIMEOUT = 10.0
DEFAULT_ALLOWED_COMMANDS = "python,python3,node,npx,uvx"
BASE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT", "COMSPEC", "PATHEXT")
DEFAULT_VERSION_PROBE_TIMEOUT = 5.0
DEFAULT_MAX_CONCURRENCY = 4
PIN_PAYLOAD_PREFIX = b"daythread-mcp-pin-v1\n"
LIMIT_KEYS = ("timeout_seconds", "max_concurrency")

# Per-server, per-process call slots.  A slot is acquired before a client is
# spawned and released when the client closes.
_SEMAPHORES: Dict[Tuple[str, int], threading.Semaphore] = {}
_SEMAPHORE_LOCK = threading.Lock()


def _kill_process_group(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:  # pragma: no cover - Windows
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:  # pragma: no cover - already gone
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:  # pragma: no cover
        pass


class McpStdioClient:
    def __init__(
        self,
        command: List[str],
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[Path] = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if not command:
            raise ValidationError("MCP command is empty")
        self.command = command
        self.env = env or {}
        self.cwd = str(cwd) if cwd else None
        self.timeout = timeout
        self.proc: Optional[subprocess.Popen] = None
        self._id = 0

    def __enter__(self) -> "McpStdioClient":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def start(self) -> None:
        if self.proc is not None:
            return
        env = _base_env()
        env.update(self.env)
        self.proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            cwd=self.cwd,
            env=env,
            start_new_session=(os.name == "posix"),
        )

    def close(self) -> None:
        if self.proc is None:
            return
        proc = self.proc
        try:
            if proc.stdin:
                proc.stdin.close()
            if os.name == "posix":
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except OSError:
                    proc.terminate()
            else:  # pragma: no cover - Windows
                proc.terminate()
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001 - best-effort cleanup
            _kill_process_group(proc)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if stream:
                        stream.close()
                except Exception:  # noqa: BLE001 - best-effort cleanup
                    pass
            self.proc = None

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        if self.proc is None or self.proc.stdin is None or self.proc.stdout is None:
            raise McpError("MCP client is not running")
        self._id += 1
        request_id = self._id
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}}
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self._read_line()
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("id") != request_id:
                continue
            if "error" in message:
                raise McpError("MCP error: {}".format(message["error"]))
            return message.get("result")

    def initialize(self) -> Dict[str, Any]:
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "daythread", "version": __version__},
            },
        )
        self.notify("notifications/initialized")
        return result or {}

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        if self.proc is None or self.proc.stdin is None:
            raise McpError("MCP client is not running")
        self.proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": method, "params": params or {}}) + "\n"
        )
        self.proc.stdin.flush()

    def list_tools(self) -> List[Dict[str, Any]]:
        result = self.request("tools/list", {}) or {}
        return list(result.get("tools", []))

    def list_resources(self) -> List[Dict[str, Any]]:
        result = self.request("resources/list", {}) or {}
        return list(result.get("resources", []))

    def read_resource(self, uri: str) -> Dict[str, Any]:
        return self.request("resources/read", {"uri": uri}) or {}

    def list_prompts(self) -> List[Dict[str, Any]]:
        result = self.request("prompts/list", {}) or {}
        return list(result.get("prompts", []))

    def get_prompt(self, name: str, arguments: Dict[str, str] = None) -> Dict[str, Any]:
        return self.request(
            "prompts/get", {"name": name, "arguments": arguments or {}}
        ) or {}

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        return result or {}

    def _read_line(self) -> str:
        assert self.proc is not None and self.proc.stdout is not None
        try:
            ready, _, _ = select.select([self.proc.stdout], [], [], self.timeout)
            if not ready:
                raise McpError("MCP request timed out after {:.1f}s".format(self.timeout))
        except (OSError, ValueError):
            pass
        line = self.proc.stdout.readline()
        if not line:
            raise McpError("MCP server closed the stream")
        return line


def _resolve_command(command: str) -> str:
    resolved = shutil.which(command) or command
    if Path(resolved).exists():
        resolved = str(Path(resolved).resolve())
    return resolved


def _resolve_args(args: Optional[List[Any]]) -> List[str]:
    resolved_args: List[str] = []
    for arg in args or []:
        text = str(arg)
        if not Path(text).is_absolute() and Path(text).exists():
            text = str(Path(text).resolve())
        resolved_args.append(text)
    return resolved_args


def _executable_bytes(path: str) -> bytes:
    target = Path(path)
    if not target.is_file():
        raise ValidationError("MCP executable is missing: {}".format(path))
    try:
        return target.read_bytes()
    except OSError as exc:
        raise ValidationError("MCP executable cannot be read: {} ({})".format(path, exc)) from exc


def _pin_hash(
    command: str, args: Optional[List[Any]], env: Optional[Dict[str, Any]]
) -> Tuple[str, List[str], str]:
    """Return ``(resolved_command, resolved_args, binary_hash)``.

    The hash binds the resolved executable bytes plus the command, resolved
    args and the sorted env **key names**; env values never enter the hash.
    """
    resolved_command = _resolve_command(command)
    binary = _executable_bytes(resolved_command)
    resolved_args = _resolve_args(args)
    meta = {
        "command": resolved_command,
        "args": resolved_args,
        "env_keys": sorted(str(key) for key in (env or {})),
    }
    digest = hashlib.sha256()
    digest.update(PIN_PAYLOAD_PREFIX)
    digest.update(hashlib.sha256(binary).digest())
    digest.update(b"\n")
    digest.update(canonical(meta).encode("utf-8"))
    return resolved_command, resolved_args, digest.hexdigest()


def _probe_version(
    command: str,
    args: List[str],
    env: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    argv = [command] + list(args) + ["--version"]
    probe_env = dict(_base_env() if env is None else env)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=probe_env,
            start_new_session=(os.name == "posix"),
        )
    except OSError:
        return None
    try:
        stdout, stderr = proc.communicate(timeout=DEFAULT_VERSION_PROBE_TIMEOUT)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        return None
    if proc.returncode != 0:
        return None
    text = (stdout or "").strip() or (stderr or "").strip()
    if not text:
        return None
    line = text.splitlines()[0].strip()
    if not line or len(line) > 120 or any(ord(char) < 0x20 for char in line):
        return None
    return line


def _validate_limits(limits: Any) -> Dict[str, Any]:
    if limits is None:
        return {}
    if not isinstance(limits, dict):
        raise ValidationError("MCP limits must be a JSON object")
    cleaned: Dict[str, Any] = {}
    for key, value in limits.items():
        if key not in LIMIT_KEYS:
            raise ValidationError("unknown MCP limit: {}".format(key))
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValidationError("MCP limit {} must be a number".format(key))
        if isinstance(value, float) and not math.isfinite(value):
            raise ValidationError("MCP limit {} must be finite".format(key))
        if key == "max_concurrency":
            if isinstance(value, float) and not value.is_integer():
                raise ValidationError("MCP limit max_concurrency must be an integer")
            if int(value) < 1:
                raise ValidationError("MCP limit max_concurrency must be >= 1")
            cleaned[key] = int(value)
        else:
            if float(value) <= 0:
                raise ValidationError("MCP limit timeout_seconds must be > 0")
            cleaned[key] = float(value)
    return cleaned


def _server_limits(server: Dict[str, Any]) -> Dict[str, Any]:
    raw = server.get("limits_json")
    if raw in (None, ""):
        return {}
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise ValidationError(
                "MCP server {} has invalid stored limits".format(server.get("id", "?"))
            ) from exc
    else:
        parsed = raw
    return _validate_limits(parsed)


def _allowed_tools(server: Dict[str, Any]) -> Optional[List[str]]:
    raw = server.get("allowed_tools_json")
    if raw in (None, ""):
        return None
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise ValidationError(
                "MCP server {} has an invalid allowed tools list".format(server.get("id", "?"))
            ) from exc
    else:
        parsed = raw
    if not isinstance(parsed, list) or any(
        not isinstance(item, str) or not item.strip() for item in parsed
    ):
        raise ValidationError(
            "MCP server {} allowed tools must be a list of non-empty names".format(
                server.get("id", "?")
            )
        )
    return list(parsed)


def _canonical_tools(tools: Any) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        normalized.append(
            {
                "name": str(tool.get("name", "")),
                "description": tool.get("description"),
                "inputSchema": tool.get("inputSchema"),
            }
        )
    normalized.sort(key=lambda item: (item["name"], canonical(item)))
    return normalized


def _schema_hash(tools: Any) -> str:
    return hashlib.sha256(canonical(_canonical_tools(tools)).encode("utf-8")).hexdigest()


def _decorate_server(item: Dict[str, Any]) -> Dict[str, Any]:
    item["args"] = json_load(item.get("args"))
    item["env"] = json_load(item.get("env"))
    raw_allowed = item.get("allowed_tools_json")
    item["allowed_tools"] = json_load(raw_allowed) if raw_allowed not in (None, "") else None
    raw_limits = item.get("limits_json")
    item["limits"] = json_load(raw_limits) if raw_limits not in (None, "") else {}
    item["pinned"] = bool(item.get("pinned_at"))
    item["pin_state"] = "pinned" if item.get("pinned_at") else "unpinned"
    return item


def add_server(
    conn,
    server_id: str,
    command: str,
    args: Optional[List[str]] = None,
    env: Optional[Dict[str, str]] = None,
    allowed_tools: Optional[List[str]] = None,
    limits: Optional[Dict[str, Any]] = None,
    version: Optional[str] = None,
    probe_version: bool = True,
) -> Dict[str, Any]:
    if not server_id or not all(char.isalnum() or char in "_.-" for char in server_id):
        raise ValidationError("server id must be alphanumeric with _.-")
    if not command:
        raise ValidationError("command is required")
    validate_command(conn, command)
    if conn.execute("SELECT 1 FROM mcp_servers WHERE id = ?", (server_id,)).fetchone():
        raise ValidationError(
            "MCP server {} is already registered; remove it first with `dt mcp remove {}`".format(
                server_id, server_id
            )
        )
    if allowed_tools is not None:
        if not isinstance(allowed_tools, (list, tuple)) or any(
            not isinstance(item, str) or not item.strip() for item in allowed_tools
        ):
            raise ValidationError("allowed tools must be a list of non-empty names")
        allowed_tools = sorted({item.strip() for item in allowed_tools})
    cleaned_limits = _validate_limits(limits) if limits is not None else {}
    resolved_command, resolved_args, binary_hash = _pin_hash(command, args, env or {})
    if version is not None:
        probed_version = str(version).strip() or None
    elif probe_version:
        probed_version = _probe_version(resolved_command, resolved_args, _base_env())
    else:
        probed_version = None
    pinned_at = utc_now()
    conn.execute(
        """
        INSERT INTO mcp_servers(
            id, command, args, env, status, created_at, last_error,
            version, binary_hash, schema_hash, allowed_tools_json, limits_json, pinned_at
        )
        VALUES(?, ?, ?, ?, 'configured', ?, NULL, ?, ?, NULL, ?, ?, ?)
        """,
        (
            server_id,
            resolved_command,
            canonical(resolved_args),
            canonical(dict(env or {})),
            pinned_at,
            probed_version,
            binary_hash,
            canonical(allowed_tools) if allowed_tools is not None else None,
            canonical(cleaned_limits) if cleaned_limits else None,
            pinned_at,
        ),
    )
    conn.commit()
    obs.audit(conn, "mcp.server.added", actor="user", target=server_id)
    obs.audit(
        conn,
        "mcp.pinned",
        actor="user",
        target=server_id,
        detail={
            "binary_hash": binary_hash,
            "version": probed_version,
            "pinned_at": pinned_at,
        },
    )
    return get_server(conn, server_id)


def get_server(conn, server_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone()
    if row is None:
        raise KeyError("MCP server not found: {}".format(server_id))
    return _decorate_server(row_to_dict(row))


def list_servers(conn) -> List[Dict[str, Any]]:
    rows = conn.execute("SELECT * FROM mcp_servers ORDER BY id").fetchall()
    return [_decorate_server(row_to_dict(row)) for row in rows]


def remove_server(conn, server_id: str) -> None:
    get_server(conn, server_id)
    conn.execute("DELETE FROM mcp_servers WHERE id = ?", (server_id,))
    conn.commit()
    obs.audit(conn, "mcp.server.removed", actor="user", target=server_id)


def pin_server(
    conn,
    server_id: str,
    version: Optional[str] = None,
    timeout_seconds: Optional[float] = None,
    max_concurrency: Optional[int] = None,
    probe_version: bool = True,
) -> Dict[str, Any]:
    server = get_server(conn, server_id)
    command = str(server["command"])
    validate_command(conn, command)
    limits = dict(server.get("limits") or {})
    if timeout_seconds is not None:
        limits["timeout_seconds"] = timeout_seconds
    if max_concurrency is not None:
        limits["max_concurrency"] = max_concurrency
    cleaned_limits = _validate_limits(limits) if limits else {}
    resolved_command, resolved_args, binary_hash = _pin_hash(
        command, server.get("args") or [], server.get("env") or {}
    )
    if version is not None:
        probed_version = str(version).strip() or None
    elif probe_version:
        probed_version = _probe_version(resolved_command, resolved_args, _base_env())
    else:
        probed_version = server.get("version")
    pinned_at = utc_now()
    conn.execute(
        """
        UPDATE mcp_servers
           SET command = ?, args = ?, version = ?, binary_hash = ?, pinned_at = ?,
               limits_json = ?
         WHERE id = ?
        """,
        (
            resolved_command,
            canonical(resolved_args),
            probed_version,
            binary_hash,
            pinned_at,
            canonical(cleaned_limits) if cleaned_limits else None,
            server_id,
        ),
    )
    conn.commit()
    obs.audit(
        conn,
        "mcp.pinned",
        actor="user",
        target=server_id,
        detail={
            "binary_hash": binary_hash,
            "version": probed_version,
            "pinned_at": pinned_at,
        },
    )
    return get_server(conn, server_id)


def _require_pinned_verified(conn, server: Dict[str, Any]) -> None:
    server_id = str(server["id"])
    if not server.get("pinned_at"):
        obs.audit(
            conn,
            "mcp.pin_refused",
            actor="user",
            target=server_id,
            detail={"reason": "unpinned"},
        )
        raise PolicyDeniedError(
            "MCP server {} is unpinned; run `dt mcp pin {}`".format(server_id, server_id)
        )
    try:
        _, _, current_hash = _pin_hash(
            str(server["command"]), server.get("args") or [], server.get("env") or {}
        )
    except ValidationError as exc:
        obs.audit(
            conn,
            "mcp.pin_refused",
            actor="user",
            target=server_id,
            detail={"reason": "missing_binary", "error": str(exc)},
        )
        raise PolicyDeniedError(
            "MCP server {} pin cannot be verified: {}; run `dt mcp verify {}`".format(
                server_id, exc, server_id
            )
        ) from exc
    stored = str(server.get("binary_hash") or "")
    if not stored or stored != current_hash:
        obs.audit(
            conn,
            "mcp.pin_refused",
            actor="user",
            target=server_id,
            detail={"reason": "hash_mismatch", "old_hash": stored, "new_hash": current_hash},
        )
        raise PolicyDeniedError(
            "MCP server {} binary/command changed since pin: {} -> {}; "
            "run `dt mcp verify {} --update-pin`".format(
                server_id, stored or "<none>", current_hash, server_id
            )
        )


def verify_server(conn, server_id: str, update_pin: bool = False) -> Dict[str, Any]:
    server = get_server(conn, server_id)
    result: Dict[str, Any] = {
        "server_id": server_id,
        "pinned": bool(server.get("pinned_at")),
        "binary_hash": server.get("binary_hash"),
        "schema_hash": server.get("schema_hash"),
        "version": server.get("version"),
        "allowed_tools": server.get("allowed_tools"),
        "limits": server.get("limits") or {},
    }
    current_hash: Optional[str] = None
    error: Optional[str] = None
    try:
        _, _, current_hash = _pin_hash(
            str(server["command"]), server.get("args") or [], server.get("env") or {}
        )
    except ValidationError as exc:
        error = str(exc)
    result["current_hash"] = current_hash
    if not server.get("pinned_at") and not update_pin:
        obs.audit(
            conn,
            "mcp.pin_refused",
            actor="user",
            target=server_id,
            detail={"reason": "unpinned"},
        )
        raise PolicyDeniedError(
            "MCP server {} is unpinned; run `dt mcp pin {}`".format(server_id, server_id)
        )
    if current_hash is None:
        if update_pin:
            raise ValidationError(
                "cannot update pin for {}: {}".format(server_id, error or "executable missing")
            )
        obs.audit(
            conn,
            "mcp.pin_refused",
            actor="user",
            target=server_id,
            detail={"reason": "missing_binary", "error": error},
        )
        raise PolicyDeniedError(
            "MCP server {} binary is missing or unreadable: {}; run `dt mcp remove {}`".format(
                server_id, error, server_id
            )
        )
    old_hash = server.get("binary_hash")
    if not server.get("pinned_at") or old_hash != current_hash:
        if update_pin:
            pinned_at = utc_now()
            conn.execute(
                "UPDATE mcp_servers SET binary_hash = ?, pinned_at = ? WHERE id = ?",
                (current_hash, pinned_at, server_id),
            )
            conn.commit()
            obs.audit(
                conn,
                "mcp.pin_updated",
                actor="user",
                target=server_id,
                detail={
                    "old_hash": old_hash,
                    "new_hash": current_hash,
                    "pinned_at": pinned_at,
                },
            )
            result.update(
                {
                    "ok": True,
                    "status": "updated",
                    "pinned": True,
                    "binary_hash": current_hash,
                    "previous_hash": old_hash,
                    "pinned_at": pinned_at,
                }
            )
            return result
        obs.audit(
            conn,
            "mcp.pin_refused",
            actor="user",
            target=server_id,
            detail={"reason": "hash_mismatch", "old_hash": old_hash, "new_hash": current_hash},
        )
        raise PolicyDeniedError(
            "MCP server {} pin mismatch: {} -> {}; run `dt mcp verify {} --update-pin`".format(
                server_id, old_hash, current_hash, server_id
            )
        )
    result.update({"ok": True, "status": "ok"})
    return result


def _latest_history(conn, server_id: str):
    return conn.execute(
        """
        SELECT * FROM mcp_schema_history
         WHERE server_id = ?
         ORDER BY created_at DESC, rowid DESC
         LIMIT 1
        """,
        (server_id,),
    ).fetchone()


def _approved_history(conn, server_id: str):
    return conn.execute(
        """
        SELECT * FROM mcp_schema_history
         WHERE server_id = ? AND approved = 1
         ORDER BY created_at DESC, rowid DESC
         LIMIT 1
        """,
        (server_id,),
    ).fetchone()


def _history_tools(conn, server_id: str) -> List[Dict[str, Any]]:
    row = _approved_history(conn, server_id)
    if row is None:
        return []
    try:
        payload = json.loads(row["diff_json"])
    except (TypeError, ValueError):
        return []
    tools = payload.get("tools") if isinstance(payload, dict) else None
    return _canonical_tools(tools) if isinstance(tools, list) else []


def _diff_tools(
    old_tools: List[Dict[str, Any]], new_tools: List[Dict[str, Any]]
) -> Dict[str, List[str]]:
    old = {str(tool.get("name", "")): tool for tool in old_tools}
    new = {str(tool.get("name", "")): tool for tool in new_tools}
    return {
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "changed": sorted(
            name for name in set(old) & set(new) if canonical(old[name]) != canonical(new[name])
        ),
    }


def _drift_message(server_id: str, diff: Dict[str, List[str]]) -> str:
    parts = []
    for key in ("added", "removed", "changed"):
        names = diff.get(key) or []
        if names:
            parts.append("{}: {}".format(key, ", ".join(names)))
    summary = "; ".join(parts) or "schema changed"
    return (
        "MCP server {} tool schema drifted ({}); run `dt mcp diff {}` and "
        "`dt mcp diff {} --accept`".format(server_id, summary, server_id, server_id)
    )


def _observe_schema(conn, server: Dict[str, Any], tools: Any) -> str:
    server_id = str(server["id"])
    normalized = _canonical_tools(tools)
    observed_hash = _schema_hash(normalized)
    pinned_hash = server.get("schema_hash")
    if not pinned_hash:
        created = utc_now()
        conn.execute(
            "UPDATE mcp_servers SET schema_hash = ? WHERE id = ?",
            (observed_hash, server_id),
        )
        conn.execute(
            """
            INSERT INTO mcp_schema_history(
                id, server_id, schema_hash, diff_json, approved, created_at
            ) VALUES(?, ?, ?, ?, 1, ?)
            """,
            (
                uuid4().hex,
                server_id,
                observed_hash,
                canonical({"tools": normalized}),
                created,
            ),
        )
        conn.commit()
        return observed_hash
    if pinned_hash == observed_hash:
        return observed_hash
    latest = _latest_history(conn, server_id)
    if (
        latest is not None
        and not int(latest["approved"])
        and latest["schema_hash"] == observed_hash
    ):
        try:
            diff = json.loads(latest["diff_json"])
        except (TypeError, ValueError):
            diff = {}
        if not isinstance(diff, dict):
            diff = {}
        raise PolicyDeniedError(_drift_message(server_id, diff))
    baseline = _history_tools(conn, server_id)
    diff = _diff_tools(baseline, normalized)
    payload = dict(diff)
    payload["tools"] = normalized
    conn.execute(
        """
        INSERT INTO mcp_schema_history(
            id, server_id, schema_hash, diff_json, approved, created_at
        ) VALUES(?, ?, ?, ?, 0, ?)
        """,
        (uuid4().hex, server_id, observed_hash, canonical(payload), utc_now()),
    )
    conn.commit()
    raise PolicyDeniedError(_drift_message(server_id, diff))


def diff_schema(
    conn,
    server_id: str,
    accept: bool = False,
    cwd: Optional[Path] = None,
) -> Dict[str, Any]:
    server = get_server(conn, server_id)
    # Probe the live server so drift is detected even before the next tool
    # call; only the drift refusal itself is expected here.
    try:
        server_tools(conn, server_id, cwd=cwd)
    except PolicyDeniedError as exc:
        if "tool schema drifted" not in str(exc):
            raise
    latest = _latest_history(conn, server_id)
    if latest is None or int(latest["approved"]):
        if accept:
            raise ValidationError(
                "MCP server {} has no pending schema drift to accept".format(server_id)
            )
        return {
            "server_id": server_id,
            "drift": False,
            "approved": True,
            "schema_hash": server.get("schema_hash"),
            "added": [],
            "removed": [],
            "changed": [],
        }
    try:
        payload = json.loads(latest["diff_json"])
    except (TypeError, ValueError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    result: Dict[str, Any] = {
        "server_id": server_id,
        "drift": True,
        "approved": False,
        "history_id": latest["id"],
        "schema_hash": latest["schema_hash"],
        "previous_schema_hash": server.get("schema_hash"),
        "created_at": latest["created_at"],
        "added": payload.get("added") or [],
        "removed": payload.get("removed") or [],
        "changed": payload.get("changed") or [],
    }
    if accept:
        conn.execute(
            "UPDATE mcp_servers SET schema_hash = ? WHERE id = ?",
            (latest["schema_hash"], server_id),
        )
        conn.execute(
            "UPDATE mcp_schema_history SET approved = 1 WHERE id = ?",
            (latest["id"],),
        )
        conn.commit()
        obs.incr(conn, "mcp.schema_drifts")
        obs.audit(
            conn,
            "mcp.schema_accepted",
            actor="user",
            target=server_id,
            detail={
                "schema_hash": latest["schema_hash"],
                "previous_schema_hash": server.get("schema_hash"),
                "added": result["added"],
                "removed": result["removed"],
                "changed": result["changed"],
            },
        )
        result.update({"approved": True, "accepted": True})
    return result


def allow_tool(conn, server_id: str, tool: str, remove: bool = False) -> Dict[str, Any]:
    server = get_server(conn, server_id)
    name = str(tool or "").strip()
    if not name:
        raise ValidationError("tool name is required")
    _server_limits(server)
    current = _allowed_tools(server)
    if remove:
        if current is None:
            names = [str(item.get("name", "")) for item in _history_tools(conn, server_id)]
            current = [item for item in names if item and item != name]
        else:
            current = [item for item in current if item != name]
    else:
        base = list(current or [])
        if name not in base:
            base.append(name)
        current = sorted(base)
    conn.execute(
        "UPDATE mcp_servers SET allowed_tools_json = ? WHERE id = ?",
        (canonical(current), server_id),
    )
    conn.commit()
    return get_server(conn, server_id)


def _acquire_slot(server_id: str, limit: int) -> Optional[threading.Semaphore]:
    capacity = max(int(limit or DEFAULT_MAX_CONCURRENCY), 1)
    key = (server_id, capacity)
    with _SEMAPHORE_LOCK:
        semaphore = _SEMAPHORES.get(key)
        if semaphore is None:
            semaphore = threading.Semaphore(capacity)
            _SEMAPHORES[key] = semaphore
    if semaphore.acquire(blocking=False):
        return semaphore
    return None


def _concurrency_refusal(server_id: str, limit: int) -> PolicyDeniedError:
    return PolicyDeniedError(
        "MCP server {} is at its max_concurrency limit ({})".format(server_id, limit)
    )


def trust_report(conn) -> List[Dict[str, Any]]:
    report: List[Dict[str, Any]] = []
    for server in list_servers(conn):
        server_id = str(server["id"])
        state = "unpinned"
        if server.get("pinned_at"):
            try:
                _, _, current_hash = _pin_hash(
                    str(server["command"]), server.get("args") or [], server.get("env") or {}
                )
                state = "pinned" if current_hash == server.get("binary_hash") else "mismatch"
            except ValidationError:
                state = "missing"
        latest = _latest_history(conn, server_id)
        last_drift = None
        if latest is not None and not int(latest["approved"]):
            try:
                payload = json.loads(latest["diff_json"])
            except (TypeError, ValueError):
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            last_drift = {
                "schema_hash": latest["schema_hash"],
                "created_at": latest["created_at"],
                "added": payload.get("added") or [],
                "removed": payload.get("removed") or [],
                "changed": payload.get("changed") or [],
            }
        report.append(
            {
                "id": server_id,
                "pin_state": state,
                "pinned": bool(server.get("pinned_at")),
                "binary_hash": server.get("binary_hash"),
                "schema_hash": server.get("schema_hash"),
                "version": server.get("version"),
                "allowed_tools": server.get("allowed_tools"),
                "limits": server.get("limits") or {},
                "last_drift": last_drift,
            }
        )
    return report


def server_tools(conn, server_id: str, cwd: Optional[Path] = None) -> List[Dict[str, Any]]:
    controls.refuse_if_safe_mode(conn, "mcp call")
    controls.refuse_if_frozen(conn, "external", "mcp call")
    server = get_server(conn, server_id)
    _require_pinned_verified(conn, server)
    allowed = _allowed_tools(server)
    limits = _server_limits(server)
    concurrency = int(limits.get("max_concurrency", DEFAULT_MAX_CONCURRENCY))
    semaphore = _acquire_slot(server_id, concurrency)
    if semaphore is None:
        raise _concurrency_refusal(server_id, concurrency)
    try:
        client = _client(conn, server, cwd)
        with client:
            client.initialize()
            tools = client.list_tools()
        _observe_schema(conn, server, tools)
    finally:
        semaphore.release()
    if allowed is not None:
        tools = [
            tool
            for tool in tools
            if isinstance(tool, dict) and str(tool.get("name", "")) in allowed
        ]
    obs.incr(conn, "mcp.tools.listed", len(tools))
    return tools


def call(
    conn,
    server_id: str,
    tool: str,
    arguments: Dict[str, Any],
    cwd: Optional[Path] = None,
) -> Dict[str, Any]:
    controls.refuse_if_safe_mode(conn, "mcp call")
    controls.refuse_if_frozen(conn, "external", "mcp call")
    server = get_server(conn, server_id)
    _require_pinned_verified(conn, server)
    server_id = str(server["id"])
    tool_name = str(tool)
    allowed = _allowed_tools(server)
    if allowed is not None and tool_name not in allowed:
        obs.audit(
            conn,
            "mcp.tool_refused",
            actor="agent",
            target=server_id,
            detail={"tool": tool_name, "reason": "not_allowed"},
        )
        raise PolicyDeniedError(
            "MCP tool {} is not allowed for server {}; run `dt mcp allow {} --tool {}`".format(
                tool_name, server_id, server_id, tool_name
            )
        )
    limits = _server_limits(server)
    concurrency = int(limits.get("max_concurrency", DEFAULT_MAX_CONCURRENCY))
    semaphore = _acquire_slot(server_id, concurrency)
    if semaphore is None:
        raise _concurrency_refusal(server_id, concurrency)
    try:
        client = _client(conn, server, cwd)
        with client:
            client.initialize()
            tools = client.list_tools()
            _observe_schema(conn, server, tools)
            live_names = {
                str(item.get("name", "")) for item in tools if isinstance(item, dict)
            }
            if tool_name not in live_names:
                obs.audit(
                    conn,
                    "mcp.tool_refused",
                    actor="agent",
                    target=server_id,
                    detail={"tool": tool_name, "reason": "not_in_schema"},
                )
                raise PolicyDeniedError(
                    "MCP tool {} is not exposed by server {}".format(tool_name, server_id)
                )
            result = client.call_tool(tool_name, arguments)
    finally:
        semaphore.release()
    obs.incr(conn, "mcp.calls")
    obs.audit(
        conn, "mcp.called", actor="agent", target=server_id, detail={"tool": tool_name}
    )
    return result


def validate_command(conn, command: str) -> None:
    allowed = (
        get_setting(conn, "mcp.allowed_commands", DEFAULT_ALLOWED_COMMANDS)
        or DEFAULT_ALLOWED_COMMANDS
    )
    names = {item.strip() for item in allowed.split(",") if item.strip()}
    name = Path(command).name
    if name not in names and not re.match(r"^python\d+(\.\d+)?$", name):
        raise ValidationError(
            "MCP command {} is not allowed (allowed: {})".format(name, ", ".join(sorted(names)))
        )


def _base_env() -> Dict[str, str]:
    return {key: os.environ[key] for key in BASE_ENV_KEYS if key in os.environ}


def _client(conn, server: Dict[str, Any], cwd: Optional[Path]) -> McpStdioClient:
    default_timeout = float(
        get_setting(conn, "mcp.timeout_seconds", str(DEFAULT_TIMEOUT)) or DEFAULT_TIMEOUT
    )
    limits = _server_limits(server)
    timeout = float(limits.get("timeout_seconds", default_timeout))
    validate_command(conn, str(server["command"]))
    env = _resolve_env(conn, server.get("env") or {}, cwd)
    command = [str(server["command"])] + [str(item) for item in server.get("args", [])]
    return McpStdioClient(command, env=env, cwd=cwd, timeout=timeout)


def _resolve_env(
    conn,
    env: Dict[str, str],
    cwd: Optional[Path],
) -> Dict[str, str]:
    resolved: Dict[str, str] = {}
    for key, value in env.items():
        if isinstance(value, str) and value.startswith("env:"):
            variable = value[len("env:"):]
            if variable not in os.environ:
                raise McpError(
                    "environment variable {} is not set for MCP server".format(variable)
                )
            resolved[str(key)] = os.environ[variable]
        elif isinstance(value, str) and value.startswith("secret:"):
            from .crypto import SecretVault

            home = Path(cwd) if cwd else Path.home()
            resolved[str(key)] = SecretVault(conn, home).get(value[len("secret:"):])
        else:
            resolved[str(key)] = str(value)
    return resolved

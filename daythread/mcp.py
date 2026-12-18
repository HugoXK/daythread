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
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from uuid import uuid4

from . import __version__, controls, obs
from .db import canonical, get_setting, json_load, row_to_dict, utc_now
from .errors import McpError, PolicyDeniedError, ValidationError

DEFAULT_TIMEOUT = 10.0
DEFAULT_ALLOWED_COMMANDS = "python,python3,node,npx,uvx"
BASE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT", "COMSPEC", "PATHEXT")
DEFAULT_VERSION_PROBE_TIMEOUT = 5.0
DEFAULT_MAX_CONCURRENCY = 4
DEFAULT_MAX_MESSAGE_BYTES = 1048576
DEFAULT_SAMPLING_MAX_TOKENS = 512
DEFAULT_SESSION_LEASE_SECONDS = 300
PROGRESS_LIMIT = 100
PROGRESS_MESSAGE_LIMIT = 200
SERVER_REQUEST_METHODS = ("sampling/createMessage", "elicitation/create")
PIN_PAYLOAD_PREFIX = b"daythread-mcp-pin-v1\n"
LIMIT_KEYS = ("timeout_seconds", "max_concurrency")

# Per-server, per-process call slots.  A slot is acquired before a client is
# spawned and released when the client closes.
_SEMAPHORES: Dict[Tuple[str, int], threading.Semaphore] = {}
_SEMAPHORE_LOCK = threading.Lock()


def _load_prctl():
    """Return libc prctl on Linux so an MCP child dies with its parent."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        libc.prctl.restype = ctypes.c_int
        return libc.prctl
    except Exception:  # noqa: BLE001 - best effort without Linux prctl
        return None


_PRCTL = _load_prctl()


def _preexec_death_signal(parent_pid: int) -> None:
    if _PRCTL is not None:
        try:
            _PRCTL(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG
        except Exception:  # noqa: BLE001 - best effort
            pass
    if os.getppid() != parent_pid:
        os.kill(os.getpid(), signal.SIGKILL)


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


def _terminate_process_group(proc: subprocess.Popen, grace: float = 1.0) -> None:
    """SIGTERM the process group, wait a bounded time, then SIGKILL and reap."""
    try:
        if os.name == "posix":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except OSError:
                try:
                    proc.terminate()
                except OSError:
                    pass
        else:  # pragma: no cover - Windows
            try:
                proc.terminate()
            except OSError:
                pass
    except Exception:  # noqa: BLE001 - best effort cleanup
        pass
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
    except Exception:  # noqa: BLE001 - already gone
        pass
    try:
        proc.wait(timeout=2)
    except Exception:  # noqa: BLE001 - best effort
        pass


class _RequestTimeout(Exception):
    pass


class _SchemaRefusal(ValueError):
    """A server request or response failed the bounded schema."""


class McpStdioClient:
    def __init__(
        self,
        command: List[str],
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[Path] = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        allow_server_requests: bool = False,
        sampling_max_tokens: int = DEFAULT_SAMPLING_MAX_TOKENS,
        server_requests: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
        audit: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    ) -> None:
        if not command:
            raise ValidationError("MCP command is empty")
        self.command = command
        self.env = env or {}
        self.cwd = str(cwd) if cwd else None
        self.timeout = timeout
        self.max_message_bytes = int(max_message_bytes)
        self.allow_server_requests = bool(allow_server_requests)
        self.sampling_max_tokens = int(sampling_max_tokens)
        self.server_requests = server_requests
        self.audit = audit
        self.proc: Optional[subprocess.Popen] = None
        self._id = 0
        self._buf = bytearray()
        self._cancelled_ids: set = set()
        self._active_request_id: Optional[int] = None
        self._active_progress_token: Any = None
        self._progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None
        self._progress_seq = 0
        self.last_request_id: Optional[int] = None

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
        parent_pid = os.getpid()
        preexec = None
        if _PRCTL is not None:
            preexec = lambda: _preexec_death_signal(parent_pid)  # noqa: E731
        self._buf = bytearray()
        self.proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=False,
            bufsize=0,
            cwd=self.cwd,
            env=env,
            start_new_session=(os.name == "posix"),
            preexec_fn=preexec,
        )

    def close(self) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            if proc.stdin:
                try:
                    proc.stdin.close()
                except Exception:  # noqa: BLE001 - best effort cleanup
                    pass
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                _terminate_process_group(proc)
            except Exception:  # noqa: BLE001 - best effort cleanup
                _kill_process_group(proc)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if stream:
                        stream.close()
                except Exception:  # noqa: BLE001 - best-effort cleanup
                    pass
            try:
                proc.wait(timeout=2)
            except Exception:  # noqa: BLE001 - best effort
                pass
            self.proc = None
            self._buf = bytearray()
            self._active_request_id = None
            self._active_progress_token = None
            self._progress_callback = None

    def _write(self, payload: Dict[str, Any]) -> None:
        if self.proc is None or self.proc.stdin is None:
            raise McpError("MCP client is not running")
        try:
            self.proc.stdin.write(
                (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            )
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise McpError("MCP server closed the stream") from exc

    def _audit_event(self, action: str, detail: Dict[str, Any]) -> None:
        if self.audit is None:
            return
        try:
            self.audit(action, detail)
        except Exception:  # noqa: BLE001 - audit failure must not mask the outcome
            pass

    def _send_server_error(self, request_id: Any, code: int, message: str) -> None:
        try:
            self._write(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": int(code), "message": message},
                }
            )
        except Exception:  # noqa: BLE001 - the in-flight call is already failing
            pass

    @property
    def active_request_id(self) -> Optional[int]:
        return self._active_request_id

    def cancel(self, request_id: int, reason: Optional[str] = None) -> None:
        """Cancel a pending request once: notify, kill the group, reap."""
        try:
            key = int(request_id)
        except (TypeError, ValueError):
            key = request_id
        if key in self._cancelled_ids:
            return
        self._cancelled_ids.add(key)
        proc = self.proc
        if proc is None:
            return
        if proc.stdin is not None:
            try:
                params: Dict[str, Any] = {"requestId": key}
                if reason is not None:
                    params["reason"] = str(reason)[:200]
                proc.stdin.write(
                    (
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "method": "notifications/cancelled",
                                "params": params,
                            }
                        )
                        + "\n"
                    ).encode("utf-8")
                )
                proc.stdin.flush()
            except Exception:  # noqa: BLE001 - best effort
                pass
            try:
                proc.stdin.close()
            except Exception:  # noqa: BLE001 - best effort
                pass
        self._terminate_proc(proc)
        self.proc = None
        self._buf = bytearray()
        self._active_request_id = None

    def _terminate_proc(self, proc: subprocess.Popen) -> None:
        _terminate_process_group(proc, grace=1.0)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream:
                    stream.close()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass

    def _handle_progress(self, message: Dict[str, Any]) -> None:
        params = message.get("params")
        if not isinstance(params, dict):
            return
        token = params.get("progressToken")
        if token is None or self._active_progress_token is None:
            return
        if token != self._active_progress_token:
            return
        value = params.get("progress")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return
        if isinstance(value, float) and not math.isfinite(value):
            return
        total = params.get("total")
        if isinstance(total, bool) or not isinstance(total, (int, float)):
            total = None
        elif isinstance(total, float) and not math.isfinite(total):
            total = None
        text = params.get("message")
        if text is not None:
            text = str(text)[:PROGRESS_MESSAGE_LIMIT]
        self._progress_seq += 1
        entry = {
            "seq": self._progress_seq,
            "progress": value,
            "total": total,
            "message": text,
        }
        callback = self._progress_callback
        if callback is not None:
            callback(entry)

    def _handle_server_request(self, message: Dict[str, Any]) -> None:
        request_id = message.get("id")
        method = str(message.get("method") or "")
        params = message.get("params")
        if not isinstance(params, dict):
            params = {}
        if method not in SERVER_REQUEST_METHODS:
            self._send_server_error(request_id, -32601, "Method not found")
            self._audit_event(
                "mcp.server_request_refused",
                {"method": method[:80], "reason": "unknown_method", "error_code": -32601},
            )
            raise PolicyDeniedError(
                "MCP server request {} is not supported".format(method[:80])
            )
        handler = self.server_requests
        if not self.allow_server_requests or handler is None:
            self._send_server_error(request_id, -32601, "Server requests are not allowed")
            self._audit_event(
                "mcp.server_request_refused",
                {"method": method, "reason": "not_allowed", "error_code": -32601},
            )
            raise PolicyDeniedError(
                "MCP server request {} refused: server requests are not allowed".format(
                    method
                )
            )
        try:
            if method == "sampling/createMessage":
                _validate_sampling_request(params, self.sampling_max_tokens)
            else:
                _validate_elicitation_request(params)
        except _SchemaRefusal as exc:
            self._send_server_error(request_id, -32602, "Invalid params")
            self._audit_event(
                "mcp.server_request_refused",
                {"method": method, "reason": str(exc)[:80], "error_code": -32602},
            )
            raise PolicyDeniedError(
                "MCP server request {} refused: invalid request ({})".format(
                    method, str(exc)[:80]
                )
            )
        try:
            response = handler(method, params)
        except Exception as exc:  # noqa: BLE001 - refused, never kills the parent
            self._send_server_error(request_id, -32603, "Handler failed")
            self._audit_event(
                "mcp.server_request_refused",
                {"method": method, "reason": "handler_error", "error_code": -32603},
            )
            raise McpError(
                "MCP server request {} failed in handler".format(method)
            ) from exc
        try:
            if method == "sampling/createMessage":
                _validate_sampling_response(response)
            else:
                _validate_elicitation_response(response, params.get("requestedSchema") or {})
        except _SchemaRefusal as exc:
            self._send_server_error(request_id, -32602, "Invalid response")
            self._audit_event(
                "mcp.server_request_refused",
                {"method": method, "reason": "invalid_response", "error_code": -32602},
            )
            raise PolicyDeniedError(
                "MCP server request {} response refused: invalid ({})".format(
                    method, str(exc)[:80]
                )
            )
        try:
            self._write(
                {"jsonrpc": "2.0", "id": request_id, "result": response}
            )
        except McpError:
            raise
        self._audit_event("mcp.server_request_accepted", {"method": method})

    def request(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        if self.proc is None or self.proc.stdin is None or self.proc.stdout is None:
            raise McpError("MCP client is not running")
        effective_timeout = self.timeout if timeout is None else float(timeout)
        self._id += 1
        request_id = self._id
        self.last_request_id = request_id
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}}
        try:
            self._write(payload)
        except BaseException:
            self._active_request_id = None
            if request_id in self._cancelled_ids:
                raise McpError("MCP call cancelled") from None
            raise
        if request_id not in self._cancelled_ids:
            self._active_request_id = request_id
        deadline = time.monotonic() + effective_timeout
        try:
            while True:
                if request_id in self._cancelled_ids:
                    raise McpError("MCP call cancelled")
                try:
                    line = self._read_line(request_id, deadline)
                except _RequestTimeout:
                    self.cancel(request_id, reason="timeout")
                    raise McpError(
                        "MCP call timed out after {:.1f}s".format(effective_timeout)
                    )
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(message, dict):
                    continue
                msg_id = message.get("id")
                has_method = "method" in message and isinstance(message.get("method"), str)
                if has_method and msg_id is not None and "result" not in message and "error" not in message:
                    try:
                        self._handle_server_request(message)
                    except BaseException:
                        raise
                    continue
                if has_method and msg_id is None:
                    if message.get("method") == "notifications/progress":
                        self._handle_progress(message)
                    continue
                if msg_id != request_id:
                    continue
                if "error" in message:
                    raise McpError("MCP error: {}".format(message["error"]))
                return message.get("result")
        except _RequestTimeout:
            self.cancel(request_id, reason="timeout")
            raise McpError("MCP call timed out after {:.1f}s".format(effective_timeout))
        except McpError:
            raise
        except BaseException:
            if request_id not in self._cancelled_ids:
                try:
                    self.cancel(request_id, reason="cancelled")
                except Exception:  # noqa: BLE001 - preserve the interrupting error
                    pass
            raise
        finally:
            if self._active_request_id == request_id:
                self._active_request_id = None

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
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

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

    def call_tool(
        self,
        name: str,
        arguments: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
        progress: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        token = "call-{}".format(self._id + 1)
        self._progress_seq = 0
        self._active_progress_token = token
        self._progress_callback = progress
        try:
            result = self.request(
                "tools/call",
                {
                    "name": name,
                    "arguments": arguments,
                    "_meta": {"progressToken": token},
                },
                timeout=timeout,
            )
            return result or {}
        finally:
            self._active_progress_token = None
            self._progress_callback = None

    def _oversized(self) -> None:
        self._abort_process()
        raise McpError("MCP message too large")

    def _abort_process(self) -> None:
        proc = self.proc
        self.proc = None
        self._buf = bytearray()
        self._active_request_id = None
        if proc is None:
            return
        _kill_process_group(proc)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream:
                    stream.close()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass

    def _read_line(self, request_id: int, deadline: float) -> str:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while True:
            newline = self._buf.find(b"\n")
            if newline >= 0:
                line = self._buf[:newline]
                del self._buf[:newline + 1]
                if len(line) > self.max_message_bytes:
                    self._oversized()
                return line.decode("utf-8", "replace")
            if len(self._buf) > self.max_message_bytes:
                self._oversized()
            if request_id in self._cancelled_ids:
                raise McpError("MCP call cancelled")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _RequestTimeout()
            try:
                ready, _, _ = select.select([fd], [], [], remaining)
            except (OSError, ValueError):
                if request_id in self._cancelled_ids:
                    raise McpError("MCP call cancelled")
                raise McpError("MCP server closed the stream")
            if not ready:
                raise _RequestTimeout()
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                if request_id in self._cancelled_ids:
                    raise McpError("MCP call cancelled")
                raise McpError("MCP server closed the stream")
            if not chunk:
                if request_id in self._cancelled_ids:
                    raise McpError("MCP call cancelled")
                raise McpError("MCP server closed the stream")
            self._buf += chunk


# ---------------------------------------------------------------------------
# Bounded validation for server-initiated requests and responses (slice 1).


def _bounded_len(value: str, limit: int, field: str) -> None:
    if len(value) > limit:
        raise _SchemaRefusal("{} too long".format(field))


def _validate_text_content(content: Any, field: str) -> None:
    if isinstance(content, str):
        _bounded_len(content, 32768, field)
        return
    if isinstance(content, dict):
        if content.get("type") != "text" or not isinstance(content.get("text"), str):
            raise _SchemaRefusal("{} must be a text block".format(field))
        _bounded_len(content["text"], 32768, field)
        return
    if isinstance(content, list):
        if not 1 <= len(content) <= 32:
            raise _SchemaRefusal("{} has an invalid block count".format(field))
        for block in content:
            if (
                not isinstance(block, dict)
                or block.get("type") != "text"
                or not isinstance(block.get("text"), str)
            ):
                raise _SchemaRefusal("{} must contain text blocks".format(field))
            _bounded_len(block["text"], 32768, field)
        return
    raise _SchemaRefusal("{} has an invalid content type".format(field))


def _bounded_json(value: Any, limit: int, field: str) -> None:
    try:
        encoded = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        raise _SchemaRefusal("{} is not JSON".format(field))
    if len(encoded) > limit:
        raise _SchemaRefusal("{} too large".format(field))


def _validate_sampling_request(params: Dict[str, Any], max_tokens_limit: int) -> None:
    allowed = {
        "messages",
        "maxTokens",
        "systemPrompt",
        "modelPreferences",
        "includeContext",
        "stopSequences",
        "temperature",
        "metadata",
        "_meta",
    }
    if set(params) - allowed:
        raise _SchemaRefusal("unknown sampling parameter")
    messages = params.get("messages")
    if not isinstance(messages, list) or not 1 <= len(messages) <= 100:
        raise _SchemaRefusal("messages must be a bounded list")
    for item in messages:
        if not isinstance(item, dict) or set(item) - {"role", "content"}:
            raise _SchemaRefusal("message has an invalid shape")
        if item.get("role") not in ("user", "assistant"):
            raise _SchemaRefusal("message role is invalid")
        _validate_text_content(item.get("content"), "content")
    max_tokens = params.get("maxTokens")
    if (
        isinstance(max_tokens, bool)
        or not isinstance(max_tokens, int)
        or max_tokens < 1
        or max_tokens > int(max_tokens_limit)
    ):
        raise _SchemaRefusal("maxTokens is out of bounds")
    if "systemPrompt" in params:
        prompt = params["systemPrompt"]
        if not isinstance(prompt, str):
            raise _SchemaRefusal("systemPrompt must be a string")
        _bounded_len(prompt, 8192, "systemPrompt")
    if "temperature" in params:
        temperature = params["temperature"]
        if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
            raise _SchemaRefusal("temperature must be a number")
        if not math.isfinite(float(temperature)):
            raise _SchemaRefusal("temperature must be finite")
    if "stopSequences" in params:
        stops = params["stopSequences"]
        if not isinstance(stops, list) or len(stops) > 16 or any(
            not isinstance(item, str) or len(item) > 512 for item in stops
        ):
            raise _SchemaRefusal("stopSequences is invalid")
    for key in ("modelPreferences", "metadata", "_meta"):
        if key in params:
            if not isinstance(params[key], dict):
                raise _SchemaRefusal("{} must be an object".format(key))
            _bounded_json(params[key], 4096, key)
    if "includeContext" in params and not isinstance(params["includeContext"], str):
        raise _SchemaRefusal("includeContext must be a string")


def _validate_sampling_response(response: Any) -> None:
    if not isinstance(response, dict):
        raise _SchemaRefusal("response must be an object")
    if set(response) - {"role", "content", "model", "stopReason", "_meta"}:
        raise _SchemaRefusal("response has unknown fields")
    if response.get("role") != "assistant":
        raise _SchemaRefusal("response role must be assistant")
    _validate_text_content(response.get("content"), "content")
    for key, limit in (("model", 200), ("stopReason", 64)):
        if key in response:
            if not isinstance(response[key], str):
                raise _SchemaRefusal("response {} must be a string".format(key))
            _bounded_len(response[key], limit, key)
    if "_meta" in response:
        if not isinstance(response["_meta"], dict):
            raise _SchemaRefusal("response _meta must be an object")
        _bounded_json(response["_meta"], 4096, "_meta")


def _schema_property_type(schema: Any) -> str:
    if not isinstance(schema, dict):
        raise _SchemaRefusal("property schema must be an object")
    if set(schema) - {"type", "title", "description"}:
        raise _SchemaRefusal("property schema has unsupported keywords")
    kind = schema.get("type")
    if kind not in ("string", "number", "integer", "boolean"):
        raise _SchemaRefusal("property type must be primitive")
    for key in ("title", "description"):
        if key in schema and (
            not isinstance(schema[key], str) or len(schema[key]) > 512
        ):
            raise _SchemaRefusal("property {} is invalid".format(key))
    return kind


def _validate_elicitation_request(params: Dict[str, Any]) -> None:
    if set(params) - {"message", "requestedSchema", "_meta"}:
        raise _SchemaRefusal("unknown elicitation parameter")
    message = params.get("message")
    if not isinstance(message, str):
        raise _SchemaRefusal("message must be a string")
    _bounded_len(message, 4096, "message")
    schema = params.get("requestedSchema")
    if not isinstance(schema, dict):
        raise _SchemaRefusal("requestedSchema must be an object")
    if set(schema) - {"type", "properties", "required"}:
        raise _SchemaRefusal("requestedSchema has unsupported keywords")
    if schema.get("type") != "object":
        raise _SchemaRefusal("requestedSchema type must be object")
    properties = schema.get("properties")
    if not isinstance(properties, dict) or len(properties) > 20:
        raise _SchemaRefusal("properties must be a bounded object")
    for name, prop in properties.items():
        if not isinstance(name, str) or not name or len(name) > 64:
            raise _SchemaRefusal("property name is invalid")
        _schema_property_type(prop)
    required = schema.get("required", [])
    if not isinstance(required, list) or len(required) > 20:
        raise _SchemaRefusal("required must be a bounded list")
    if any(not isinstance(item, str) for item in required):
        raise _SchemaRefusal("required entries must be strings")
    if len(set(required)) != len(required) or set(required) - set(properties):
        raise _SchemaRefusal("required must be a subset of properties")
    if "_meta" in params:
        if not isinstance(params["_meta"], dict):
            raise _SchemaRefusal("_meta must be an object")
        _bounded_json(params["_meta"], 4096, "_meta")


def _value_matches_type(value: Any, kind: str) -> bool:
    if kind == "string":
        return isinstance(value, str) and len(value) <= 32768
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        return math.isfinite(float(value))
    return False


def _validate_elicitation_response(response: Any, schema: Dict[str, Any]) -> None:
    if not isinstance(response, dict):
        raise _SchemaRefusal("response must be an object")
    if set(response) - {"action", "content"}:
        raise _SchemaRefusal("response has unknown fields")
    action = response.get("action")
    if action not in ("accept", "decline", "cancel"):
        raise _SchemaRefusal("action is invalid")
    if action != "accept":
        if response.get("content") is not None:
            raise _SchemaRefusal("content must be omitted unless accepted")
        return
    content = response.get("content")
    if not isinstance(content, dict):
        raise _SchemaRefusal("content must be an object")
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        raise _SchemaRefusal("schema properties are missing")
    if set(content) - set(properties):
        raise _SchemaRefusal("content has unknown fields")
    required = schema.get("required") or []
    for name in required:
        if name not in content:
            raise _SchemaRefusal("content is missing a required field")
    for name, value in content.items():
        kind = _schema_property_type(properties.get(name))
        if not _value_matches_type(value, kind):
            raise _SchemaRefusal("content field has the wrong type")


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


def _positive_int_setting(conn, key: str, default: int) -> int:
    raw = get_setting(conn, key, None)
    if raw is None or str(raw).strip() == "":
        return int(default)
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValidationError("{} must be a positive integer".format(key))
    if value <= 0:
        raise ValidationError("{} must be >= 1".format(key))
    return value


def _bool_setting(conn, key: str, default: bool = False) -> bool:
    raw = get_setting(conn, key, None)
    if raw is None or str(raw).strip() == "":
        return default
    text = str(raw).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    raise ValidationError("{} must be a boolean".format(key))


def _effective_concurrency(conn, limits: Dict[str, Any]) -> int:
    if "max_concurrency" in limits:
        return int(limits["max_concurrency"])
    return _positive_int_setting(
        conn, "mcp.max_concurrent_calls", DEFAULT_MAX_CONCURRENCY
    )


def _sweep_sessions(conn, server_id: str, lease_seconds: int) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cutoff = (now - timedelta(seconds=int(lease_seconds))).isoformat()
    rows = conn.execute(
        "SELECT id FROM mcp_sessions WHERE server_id = ? AND state = 'running'"
        " AND started_at < ?",
        (server_id, cutoff),
    ).fetchall()
    for row in rows:
        cursor = conn.execute(
            "UPDATE mcp_sessions SET state = 'interrupted', closed_at = ?, error = ?"
            " WHERE id = ? AND state = 'running'",
            (now.isoformat(), "interrupted", row["id"]),
        )
        if cursor.rowcount:
            obs.audit(
                conn,
                "mcp.session_interrupted",
                actor="agent",
                target=server_id,
                detail={"session_id": row["id"]},
            )
    if rows:
        conn.commit()


def _open_session(conn, server_id: str) -> str:
    session_id = uuid4().hex
    conn.execute(
        "INSERT INTO mcp_sessions(id, server_id, request_id, state, progress_json,"
        " started_at, closed_at, error) VALUES(?, ?, NULL, 'running', NULL, ?, NULL, NULL)",
        (session_id, server_id, utc_now()),
    )
    conn.commit()
    return session_id


def _session_terminal(exc: Optional[BaseException]) -> str:
    if exc is None:
        return "completed"
    text = str(exc).lower()
    if "cancelled" in text or "canceled" in text:
        return "cancelled"
    if "timed out" in text or "timeout" in text:
        return "timed_out"
    return "failed"


def _close_session(
    conn,
    session_id: str,
    exc: Optional[BaseException] = None,
    *,
    progress: Optional[Dict[str, Any]] = None,
    request_id: Optional[int] = None,
) -> None:
    state = _session_terminal(exc)
    error = None
    if exc is not None:
        text = str(exc).replace("\n", " ").strip()
        error = (type(exc).__name__ + ": " + text)[:200] if text else type(exc).__name__
    progress_json = canonical(progress) if progress else None
    try:
        conn.execute(
            "UPDATE mcp_sessions SET state = ?, closed_at = ?, progress_json = ?,"
            " error = ?, request_id = ? WHERE id = ? AND state = 'running'",
            (
                state,
                utc_now(),
                progress_json,
                error,
                None if request_id is None else str(request_id),
                session_id,
            ),
        )
        conn.commit()
    except Exception:  # noqa: BLE001 - session bookkeeping must not mask outcome
        pass


def server_tools(conn, server_id: str, cwd: Optional[Path] = None) -> List[Dict[str, Any]]:
    controls.refuse_if_safe_mode(conn, "mcp call")
    controls.refuse_if_frozen(conn, "external", "mcp call")
    server = get_server(conn, server_id)
    server_id = str(server["id"])
    lease_seconds = _positive_int_setting(
        conn, "mcp.session_lease_seconds", DEFAULT_SESSION_LEASE_SECONDS
    )
    _sweep_sessions(conn, server_id, lease_seconds)
    _require_pinned_verified(conn, server)
    allowed = _allowed_tools(server)
    limits = _server_limits(server)
    concurrency = _effective_concurrency(conn, limits)
    max_message_bytes = _positive_int_setting(
        conn, "mcp.max_message_bytes", DEFAULT_MAX_MESSAGE_BYTES
    )
    semaphore = _acquire_slot(server_id, concurrency)
    if semaphore is None:
        raise _concurrency_refusal(server_id, concurrency)
    session_id = _open_session(conn, server_id)
    client: Optional[McpStdioClient] = None
    failure: Optional[BaseException] = None
    try:
        client = _client(conn, server, cwd, max_message_bytes=max_message_bytes)
        with client:
            client.initialize()
            tools = client.list_tools()
        _observe_schema(conn, server, tools)
    except BaseException as exc:
        failure = exc
        raise
    finally:
        semaphore.release()
        _close_session(
            conn,
            session_id,
            failure,
            request_id=(client.last_request_id if client is not None else None),
        )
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
    timeout: Optional[float] = None,
    progress: Optional[Callable[[Dict[str, Any]], None]] = None,
    server_requests: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
) -> Dict[str, Any]:
    controls.refuse_if_safe_mode(conn, "mcp call")
    controls.refuse_if_frozen(conn, "external", "mcp call")
    server = get_server(conn, server_id)
    server_id = str(server["id"])
    lease_seconds = _positive_int_setting(
        conn, "mcp.session_lease_seconds", DEFAULT_SESSION_LEASE_SECONDS
    )
    _sweep_sessions(conn, server_id, lease_seconds)
    _require_pinned_verified(conn, server)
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
    concurrency = _effective_concurrency(conn, limits)
    max_message_bytes = _positive_int_setting(
        conn, "mcp.max_message_bytes", DEFAULT_MAX_MESSAGE_BYTES
    )
    sampling_max_tokens = _positive_int_setting(
        conn, "mcp.sampling_max_tokens", DEFAULT_SAMPLING_MAX_TOKENS
    )
    allow_server_requests = _bool_setting(conn, "mcp.allow_server_requests", False)
    if timeout is not None:
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or float(timeout) <= 0
        ):
            raise ValidationError("MCP timeout must be a positive number")
        timeout = float(timeout)
    semaphore = _acquire_slot(server_id, concurrency)
    if semaphore is None:
        raise _concurrency_refusal(server_id, concurrency)
    session_id = _open_session(conn, server_id)
    progress_entries: List[Dict[str, Any]] = []
    progress_dropped = 0

    def _on_progress(entry: Dict[str, Any]) -> None:
        nonlocal progress_dropped
        if len(progress_entries) >= PROGRESS_LIMIT:
            progress_entries.pop(0)
            progress_dropped += 1
        progress_entries.append(entry)
        if progress is not None:
            progress(entry)

    def _audit_server_request(action: str, detail: Dict[str, Any]) -> None:
        obs.audit(conn, action, actor="agent", target=server_id, detail=detail)

    client: Optional[McpStdioClient] = None
    failure: Optional[BaseException] = None
    try:
        client = _client(
            conn,
            server,
            cwd,
            timeout=timeout,
            max_message_bytes=max_message_bytes,
            allow_server_requests=allow_server_requests,
            sampling_max_tokens=sampling_max_tokens,
            server_requests=server_requests,
            audit=_audit_server_request,
        )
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
            result = client.call_tool(tool_name, arguments, progress=_on_progress)
    except BaseException as exc:
        failure = exc
        raise
    finally:
        semaphore.release()
        progress_payload: Optional[Dict[str, Any]] = None
        if progress_entries:
            progress_payload = {
                "entries": list(progress_entries),
                "dropped": progress_dropped,
            }
        _close_session(
            conn,
            session_id,
            failure,
            progress=progress_payload,
            request_id=(client.last_request_id if client is not None else None),
        )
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


def _client(
    conn,
    server: Dict[str, Any],
    cwd: Optional[Path],
    *,
    timeout: Optional[float] = None,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    allow_server_requests: bool = False,
    sampling_max_tokens: int = DEFAULT_SAMPLING_MAX_TOKENS,
    server_requests: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    audit: Optional[Callable[[str, Dict[str, Any]], None]] = None,
) -> McpStdioClient:
    if timeout is None:
        default_timeout = float(
            get_setting(conn, "mcp.timeout_seconds", str(DEFAULT_TIMEOUT)) or DEFAULT_TIMEOUT
        )
        limits = _server_limits(server)
        timeout = float(limits.get("timeout_seconds", default_timeout))
    validate_command(conn, str(server["command"]))
    env = _resolve_env(conn, server.get("env") or {}, cwd)
    command = [str(server["command"])] + [str(item) for item in server.get("args", [])]
    return McpStdioClient(
        command,
        env=env,
        cwd=cwd,
        timeout=float(timeout),
        max_message_bytes=max_message_bytes,
        allow_server_requests=allow_server_requests,
        sampling_max_tokens=sampling_max_tokens,
        server_requests=server_requests,
        audit=audit,
    )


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

"""Tiny MCP stdio server used by the test suite."""

import json
import os
import select
import signal
import sys
import time

TOOLS = [
    {
        "name": "echo",
        "description": "Echo the provided text.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "slow",
        "description": "Sleep, then return.",
        "inputSchema": {
            "type": "object",
            "properties": {"seconds": {"type": "number"}},
        },
    },
    {
        "name": "progress",
        "description": "Emit progress notifications, then return.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {"type": "integer"},
                "delay": {"type": "number"},
                "message": {"type": "string"},
                "unknown_token": {"type": "boolean"},
            },
        },
    },
    {
        "name": "sampling",
        "description": "Send a sampling/createMessage request to the client.",
        "inputSchema": {
            "type": "object",
            "properties": {"request": {"type": "object"}},
        },
    },
    {
        "name": "elicitation",
        "description": "Send an elicitation/create request to the client.",
        "inputSchema": {
            "type": "object",
            "properties": {"request": {"type": "object"}},
        },
    },
    {
        "name": "huge",
        "description": "Return a very large text result.",
        "inputSchema": {
            "type": "object",
            "properties": {"bytes": {"type": "integer"}},
        },
    },
]

DEFAULT_SAMPLING = {
    "messages": [
        {"role": "user", "content": {"type": "text", "text": "hello"}}
    ],
    "maxTokens": 64,
}
DEFAULT_ELICITATION = {
    "message": "Pick a value",
    "requestedSchema": {
        "type": "object",
        "properties": {"choice": {"type": "string"}},
        "required": ["choice"],
    },
}


def _append(path, payload):
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main():
    pidfile = None
    cancel_log = None
    response_log = None
    ignore_sigterm = False
    args = sys.argv[1:]
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--pidfile" and index + 1 < len(args):
            pidfile = args[index + 1]
            index += 2
            continue
        if arg == "--cancel-log" and index + 1 < len(args):
            cancel_log = args[index + 1]
            index += 2
            continue
        if arg == "--response-log" and index + 1 < len(args):
            response_log = args[index + 1]
            index += 2
            continue
        if arg == "--ignore-sigterm":
            ignore_sigterm = True
            index += 1
            continue
        index += 1
    if pidfile:
        with open(pidfile, "w", encoding="utf-8") as handle:
            handle.write(str(os.getpid()))
    if ignore_sigterm:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    next_server_id = 900000

    def emit(payload):
        print(json.dumps(payload, ensure_ascii=False), flush=True)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        request_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}
        if request_id is None:
            if method == "notifications/cancelled":
                _append(
                    cancel_log,
                    {
                        "requestId": params.get("requestId"),
                        "reason": params.get("reason"),
                    },
                )
            continue
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "echo-server", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if name == "slow":
                deadline = time.monotonic() + float(arguments.get("seconds", 5))
                stdin_open = True
                while time.monotonic() < deadline:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if stdin_open:
                        try:
                            ready, _, _ = select.select(
                                [sys.stdin.fileno()], [], [], min(remaining, 0.2)
                            )
                        except (OSError, ValueError):
                            stdin_open = False
                            time.sleep(min(remaining, 0.2))
                            continue
                        if ready:
                            raw = sys.stdin.readline()
                            if not raw:
                                stdin_open = False
                                continue
                            try:
                                note = json.loads(raw)
                            except ValueError:
                                continue
                            if note.get("method") == "notifications/cancelled":
                                _append(
                                    cancel_log,
                                    {
                                        "requestId": (note.get("params") or {}).get(
                                            "requestId"
                                        ),
                                        "reason": (note.get("params") or {}).get(
                                            "reason"
                                        ),
                                    },
                                )
                    else:
                        time.sleep(min(remaining, 0.2))
                result = {"content": [{"type": "text", "text": "slow done"}], "isError": False}
                emit({"jsonrpc": "2.0", "id": request_id, "result": result})
                continue
            if name == "progress":
                token = (params.get("_meta") or {}).get("progressToken")
                count = int(arguments.get("count", 3))
                delay = float(arguments.get("delay", 0))
                prefix = str(arguments.get("message", "step"))
                if arguments.get("unknown_token"):
                    emit(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": "{}-unknown".format(token),
                                "progress": 999,
                                "total": 1000,
                                "message": "ignored",
                            },
                        }
                    )
                for step in range(1, count + 1):
                    if token is not None:
                        emit(
                            {
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": token,
                                    "progress": step,
                                    "total": count,
                                    "message": "{} {}".format(prefix, step),
                                },
                            }
                        )
                    if delay:
                        time.sleep(delay)
                result = {
                    "content": [{"type": "text", "text": "progress done"}],
                    "isError": False,
                }
            elif name in ("sampling", "elicitation"):
                if name == "sampling":
                    method_name = "sampling/createMessage"
                    request_params = arguments.get("request") or DEFAULT_SAMPLING
                else:
                    method_name = "elicitation/create"
                    request_params = arguments.get("request") or DEFAULT_ELICITATION
                server_id = next_server_id
                next_server_id += 1
                emit(
                    {
                        "jsonrpc": "2.0",
                        "id": server_id,
                        "method": method_name,
                        "params": request_params,
                    }
                )
                response = None
                while True:
                    raw = sys.stdin.readline()
                    if not raw:
                        return
                    try:
                        reply = json.loads(raw)
                    except ValueError:
                        continue
                    if reply.get("id") == server_id and (
                        "result" in reply or "error" in reply
                    ):
                        response = reply
                        break
                    if reply.get("method") == "notifications/cancelled":
                        _append(
                            cancel_log,
                            {
                                "requestId": (reply.get("params") or {}).get("requestId"),
                                "reason": (reply.get("params") or {}).get("reason"),
                            },
                        )
                _append(response_log, response)
                if "error" in response:
                    result = {
                        "content": [{"type": "text", "text": "server request refused"}],
                        "isError": True,
                    }
                else:
                    result = {
                        "content": [{"type": "text", "text": "server request accepted"}],
                        "isError": False,
                    }
            elif name == "huge":
                result = {
                    "content": [
                        {"type": "text", "text": "x" * int(arguments.get("bytes", 2000000))}
                    ],
                    "isError": False,
                }
            elif name == "echo":
                result = {
                    "content": [{"type": "text", "text": str(arguments.get("text", ""))}],
                    "isError": False,
                }
            else:
                emit(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32601, "message": "unknown tool"},
                    }
                )
                continue
        else:
            emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": "unknown method"},
                }
            )
            continue
        emit({"jsonrpc": "2.0", "id": request_id, "result": result})


if __name__ == "__main__":
    main()

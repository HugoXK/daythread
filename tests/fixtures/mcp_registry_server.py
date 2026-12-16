"""Configurable MCP stdio server used by the registry trust tests."""

import json
import os
import sys
import time


def _tools(schema):
    if schema == "v3":
        return _tools("v2") + [
            {
                "name": "third",
                "description": "Added in v3.",
                "inputSchema": {"type": "object", "properties": {}},
            }
        ]
    if schema == "v2":
        return [
            {
                "name": "echo",
                "description": "Echo the provided text (v2).",
                "inputSchema": {
                    "type": "object",
                    "properties": {"text": {"type": "string"}},
                    "required": ["text"],
                },
            },
            {
                "name": "hidden",
                "description": "Hidden tool.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "extra",
                "description": "Added in v2.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]
    return [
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
            "name": "hidden",
            "description": "Hidden tool.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]


def main():
    argv = sys.argv[1:]
    if "--version" in argv:
        if "--probe-fail" in argv:
            sys.exit(2)
        print("registry-server 2.5.0")
        return
    if "--pidfile" in argv:
        index = argv.index("--pidfile")
        if index + 1 < len(argv):
            try:
                with open(argv[index + 1], "w", encoding="utf-8") as handle:
                    handle.write(str(os.getpid()))
            except OSError:
                pass
    tools = _tools(os.environ.get("MCP_TEST_SCHEMA", "v1"))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        request_id = message.get("id")
        if request_id is None:
            continue
        method = message.get("method")
        params = message.get("params") or {}
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "registry-server", "version": "2.5.0"},
            }
        elif method == "tools/list":
            result = {"tools": tools}
        elif method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if name == "slow":
                time.sleep(float(arguments.get("seconds", 5)))
                result = {
                    "content": [{"type": "text", "text": "slow done"}],
                    "isError": False,
                }
                print(
                    json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}),
                    flush=True,
                )
                continue
            if name in ("echo", "hidden", "extra"):
                text = str(arguments.get("text", name))
                result = {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                }
            else:
                print(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": request_id,
                            "error": {"code": -32601, "message": "unknown tool"},
                        }
                    ),
                    flush=True,
                )
                continue
        else:
            print(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": {"code": -32601, "message": "unknown method"},
                    }
                ),
                flush=True,
            )
            continue
        print(
            json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}),
            flush=True,
        )


if __name__ == "__main__":
    main()

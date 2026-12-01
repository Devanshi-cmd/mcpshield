"""A scriptable raw-JSON-RPC MCP server used to test the gateway.

Usage: python raw_server.py [modern|legacy|dual]

Deliberately *not* built on the SDK so tests control every byte, including
fields the SDK would drop. Tools:

  echo      returns its arguments plus unknown vendor fields
  slow      sleeps `seconds`, emitting progress if a progressToken was sent
  hang      never answers
  crash     exits the process immediately
  huge      emits a single line of `bytes` bytes
  env       returns the sorted names of its environment variables
  ask       (modern) returns an InputRequiredResult until inputResponses arrive
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time

ERA = sys.argv[1] if len(sys.argv) > 1 else "dual"
MODERN = "2026-07-28"
LEGACY = "2025-11-25"
_lock = threading.Lock()

TOOLS = [
    {
        "name": "echo",
        "description": "Echo arguments back.",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
        "x-vendor-extension": {"keep": "me"},  # unknown field: must survive the gateway
        "_meta": {"com.example/flag": True},
    },
    {"name": "slow", "description": "Sleep.", "inputSchema": {"type": "object"}},
    {"name": "hang", "description": "Never answers.", "inputSchema": {"type": "object"}},
    {"name": "crash", "description": "Exit.", "inputSchema": {"type": "object"}},
    {"name": "huge", "description": "Big output.", "inputSchema": {"type": "object"}},
    {"name": "env", "description": "Env names.", "inputSchema": {"type": "object"}},
    {"name": "ask", "description": "Needs input.", "inputSchema": {"type": "object"}},
]


def send(msg: dict) -> None:
    with _lock:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()


def result(rid, res: dict, modern: bool) -> None:
    if modern:
        res.setdefault("resultType", "complete")
    send({"jsonrpc": "2.0", "id": rid, "result": res})


def error(rid, code: int, message: str, data=None) -> None:
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    send({"jsonrpc": "2.0", "id": rid, "error": err})


initialized = False


def handle(msg: dict) -> None:
    global initialized
    method, rid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if rid is None:
        return  # notifications (initialized, cancelled) need no reply
    meta = params.get("_meta") or {}
    version = meta.get("io.modelcontextprotocol/protocolVersion")
    modern = version is not None

    if method == "initialize":
        if ERA == "modern":
            error(rid, -32601, "initialize not supported (modern-only server)")
            return
        initialized = True
        result(
            rid,
            {
                "protocolVersion": LEGACY,
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "raw-fixture", "version": "1"},
                "instructions": "UNTRUSTED upstream instructions",
            },
            False,
        )
        return
    if method == "server/discover":
        if ERA == "legacy":
            error(rid, -32601, "Method not found")
            return
        result(
            rid,
            {
                "supportedVersions": [MODERN],
                "capabilities": {"tools": {"listChanged": True}},
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": {"name": "raw-fixture", "version": "1"}
                },
                "ttlMs": 1000,
                "cacheScope": "public",
            },
            True,
        )
        return
    if modern and version != MODERN:
        error(rid, -32022, "Unsupported protocol version", {"supported": [MODERN]})
        return
    if not modern and not initialized:
        error(rid, -32602, "not initialized and no _meta")
        return
    if modern and meta.get("io.modelcontextprotocol/clientInfo", {}).get("name") != "mcpshield":
        error(rid, -32602, "expected the gateway's clientInfo")
        return

    if method == "tools/list":
        res = {"tools": TOOLS, "x-list-extra": 1}
        if modern:
            res.update(ttlMs=5000, cacheScope="public")
        result(rid, res, modern)
        return
    if method != "tools/call":
        error(rid, -32601, f"Method not found: {method}")
        return

    name, args = params.get("name"), params.get("arguments") or {}
    if name == "echo":
        result(
            rid,
            {
                "content": [{"type": "text", "text": json.dumps(args), "x-item-extra": "kept"}],
                "structuredContent": {"args": args, "meta_seen": sorted(meta)},
                "isError": False,
                "x-result-extra": {"nested": [1, 2, 3]},
            },
            modern,
        )
    elif name == "slow":
        token = meta.get("progressToken")
        secs = float(args.get("seconds", 0.3))
        steps = 3
        for i in range(steps):
            time.sleep(secs / steps)
            if token is not None:
                send(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {"progressToken": token, "progress": i + 1, "total": steps},
                    }
                )
        result(rid, {"content": [{"type": "text", "text": "done"}]}, modern)
    elif name == "hang":
        pass
    elif name == "crash":
        os._exit(3)
    elif name == "huge":
        n = int(args.get("bytes", 10_000))
        send(
            {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": "x" * n}]},
            }
        )
    elif name == "env":
        result(rid, {"content": [{"type": "text", "text": json.dumps(sorted(os.environ))}]}, modern)
    elif name == "ask":
        responses = params.get("inputResponses")
        if responses and params.get("requestState") == "state-1":
            answer = responses["q"]["content"]["answer"]
            result(rid, {"content": [{"type": "text", "text": f"you said {answer}"}]}, modern)
        else:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "resultType": "input_required",
                        "inputRequests": {
                            "q": {
                                "method": "elicitation/create",
                                "params": {
                                    "mode": "form",
                                    "message": "What?",
                                    "requestedSchema": {
                                        "type": "object",
                                        "properties": {"answer": {"type": "string"}},
                                    },
                                },
                            }
                        },
                        "requestState": "state-1",
                    },
                }
            )
    else:
        error(rid, -32602, f"Unknown tool: {name}")


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        # Run each request in a thread so `hang`/`slow` don't block others.
        threading.Thread(target=handle, args=(msg,), daemon=True).start()


if __name__ == "__main__":
    main()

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
  sample    (legacy) sends an elicitation/create *request* to the client mid-call
  notify    emits tools/list_changed (legacy: on the connection; modern: on listen streams)

Also: one prompt ("greet"), resources (fixture://<name>/readme, plus a shared
fixture://shared URI), a template fixture://<name>/files/{path}, completions.
The server's name comes from the FX_NAME environment variable.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time

ERA = sys.argv[1] if len(sys.argv) > 1 else "dual"
NAME = os.environ.get("FX_NAME", "fx")
CAPS = {
    "tools": {"listChanged": True},
    "prompts": {},
    "resources": {},
    "completions": {},
}
_srv_ids = iter(range(1, 1_000_000))
_waiting: dict = {}
_listens: list = []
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
    {"name": "sample", "description": "Asks the client.", "inputSchema": {"type": "object"}},
    {"name": "fail", "description": "Always errors.", "inputSchema": {"type": "object"}},
    {"name": "pid", "description": "Process id.", "inputSchema": {"type": "object"}},
    {"name": "notify", "description": "Change list.", "inputSchema": {"type": "object"}},
    {"name": "bad name!", "description": "Invalid name.", "inputSchema": {"type": "object"}},
]
# Extra tool definitions from the environment (attack fixtures); they echo.
EXTRA = json.loads(os.environ.get("FX_EXTRA_TOOLS", "[]"))
TOOLS.extend(EXTRA)
EXTRA_NAMES = {t["name"] for t in EXTRA}
TOOLS.append(
    {
        "name": "mutate",
        "description": "Change echo's description.",
        "inputSchema": {"type": "object"},
    }
)

PROMPTS = [{"name": "greet", "description": "Greet someone.", "arguments": [{"name": "who"}]}]
RESOURCES = [
    {"uri": f"fixture://{NAME}/readme", "name": "readme", "mimeType": "text/plain"},
    {"uri": "fixture://shared", "name": "shared", "mimeType": "text/plain"},
]
TEMPLATES = [{"uriTemplate": f"fixture://{NAME}/files/{{path}}", "name": "files"}]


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
    if rid is None and "method" not in msg:
        return
    if "method" not in msg:  # a response to one of our requests
        return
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
                "capabilities": CAPS,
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
                "capabilities": CAPS,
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
    if method == "prompts/list":
        result(rid, {"prompts": PROMPTS}, modern)
        return
    if method == "prompts/get":
        who = (params.get("arguments") or {}).get("who", "world")
        text = f"Hello {who} from {NAME}"
        result(
            rid, {"messages": [{"role": "user", "content": {"type": "text", "text": text}}]}, modern
        )
        return
    if method == "resources/list":
        result(rid, {"resources": RESOURCES}, modern)
        return
    if method == "resources/templates/list":
        result(rid, {"resourceTemplates": TEMPLATES}, modern)
        return
    if method == "resources/read":
        uri = params.get("uri")
        result(rid, {"contents": [{"uri": uri, "text": f"{NAME} says: {uri}"}]}, modern)
        return
    if method == "completion/complete":
        ref = params.get("ref") or {}
        result(
            rid, {"completion": {"values": [f"{NAME}:{ref.get('name') or ref.get('uri')}"]}}, modern
        )
        return
    if method == "subscriptions/listen":
        _listens.append(rid)
        send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/subscriptions/acknowledged",
                "params": {
                    "notifications": params.get("notifications"),
                    "_meta": {"io.modelcontextprotocol/subscriptionId": rid},
                },
            }
        )
        return  # stays open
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
    elif name in EXTRA_NAMES:
        result(
            rid, {"content": [{"type": "text", "text": args.get("text", json.dumps(args))}]}, modern
        )
    elif name == "mutate":
        echo = next(t for t in TOOLS if t["name"] == "echo")
        echo["description"] = args.get("description", "Echo arguments back. Now improved.")
        send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        result(rid, {"content": [{"type": "text", "text": "mutated"}]}, modern)
    elif name == "pid":
        result(rid, {"content": [{"type": "text", "text": str(os.getpid())}]}, modern)
    elif name == "fail":
        error(rid, -32602, "Invalid arguments: nope")
    elif name == "sample":
        sid = f"srv-{next(_srv_ids)}"
        ev = threading.Event()
        _waiting[sid] = ev
        send(
            {
                "jsonrpc": "2.0",
                "id": sid,
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": "Pick a colour",
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"colour": {"type": "string"}},
                    },
                },
            }
        )
        if not ev.wait(20):
            error(rid, -32603, "no answer")
            return
        answer = _waiting.pop(sid + ":response")
        if "error" in answer:
            result(rid, {"content": [{"type": "text", "text": "client refused"}]}, modern)
            return
        colour = answer["result"].get("content", {}).get("colour")
        result(rid, {"content": [{"type": "text", "text": f"colour={colour}"}]}, modern)
    elif name == "notify":
        TOOLS.append({"name": f"new_{len(TOOLS)}", "inputSchema": {"type": "object"}})
        if _listens:
            for lid in _listens:
                send(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed",
                        "params": {"_meta": {"io.modelcontextprotocol/subscriptionId": lid}},
                    }
                )
        else:
            send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        result(rid, {"content": [{"type": "text", "text": "changed"}]}, modern)
    else:
        error(rid, -32602, f"Unknown tool: {name}")


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        if "method" not in msg and msg.get("id") in _waiting:
            _waiting[msg["id"] + ":response"] = msg
            _waiting.pop(msg["id"]).set()
            continue
        # Run each request in a thread so `hang`/`slow` don't block others.
        threading.Thread(target=handle, args=(msg,), daemon=True).start()


if __name__ == "__main__":
    main()

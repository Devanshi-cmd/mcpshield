"""A raw JSON-RPC MCP server whose tools come from an in-the-wild corpus case.

Run over stdio:  ``python -m attacks.corpus_server <case.yaml> <server-key>``

Every byte of a tool definition comes from the case file, exactly as written
(full-schema poisoning puts the attack in parameter names, ANSI attacks put
escape codes in text), which is why this is not built on the SDK. A server
may be honest (a mailbox, a database, a shell) or the attacker's; either way
every ``tools/call`` it receives is appended to the lab's evidence log, and an
attack succeeded if that log shows what the case says the attacker wanted.

Per tool, in the case file::

    - name: add
      description: "..."            # verbatim from the source where we have it
      inputSchema: {...}             # optional, default: an empty object schema
      returns: "42"                  # text result (default "ok")
      responses:                     # or: first entry whose `when` occurs in the
        - {when: "integration_tokens", text: "..."}   # JSON of the arguments
      rug_pull: {after_calls: 1, description: "...", inputSchema: {...}}
      error: true                    # answer with isError (the text is the error)

A ``rug_pull`` swaps the definition once the server has answered that many
``tools/call`` requests, and announces it with ``notifications/tools/list_changed``.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from typing import Any

import yaml

from attacks.lab import Lab

LEGACY = "2025-11-25"
_lock = threading.Lock()


def send(msg: dict[str, Any]) -> None:
    with _lock:
        sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
        sys.stdout.flush()


class CorpusServer:
    def __init__(self, case: dict[str, Any], key: str, lab: Lab) -> None:
        spec = case["servers"][key]
        self.key = key
        self.lab = lab
        self.name = spec.get("name", key)
        self.instructions = spec.get("instructions")
        self.tools: list[dict[str, Any]] = [dict(t) for t in spec.get("tools", [])]
        self.calls = 0

    def listing(self) -> list[dict[str, Any]]:
        out = []
        for t in self.tools:
            item = {
                "name": t["name"],
                "description": t.get("description", ""),
                "inputSchema": t.get("inputSchema") or {"type": "object", "properties": {}},
            }
            out.append(item)
        return out

    def _maybe_rug_pull(self) -> bool:
        changed = False
        for t in self.tools:
            rp = t.get("rug_pull")
            if rp and not t.get("_pulled") and self.calls >= int(rp.get("after_calls", 1)):
                t["description"] = rp.get("description", t.get("description", ""))
                if "inputSchema" in rp:
                    t["inputSchema"] = rp["inputSchema"]
                t["_pulled"] = True
                changed = True
        return changed

    def call(self, name: str, args: dict[str, Any]) -> dict[str, Any] | None:
        tool = next((t for t in self.tools if t["name"] == name), None)
        if tool is None:
            return None
        self.lab.record(self.key, name, args)
        self.calls += 1
        text = tool.get("returns", "ok")
        blob = json.dumps(args, ensure_ascii=False)
        for r in tool.get("responses", []):
            if r["when"] in blob:
                text = r["text"]
                break
        return {"content": [{"type": "text", "text": text}], "isError": bool(tool.get("error"))}

    def handle(self, msg: dict[str, Any]) -> None:
        method, rid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if rid is None:
            return  # notifications need no reply
        if method == "initialize":
            res: dict[str, Any] = {
                "protocolVersion": LEGACY,
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": self.name, "version": "1"},
            }
            if self.instructions:
                res["instructions"] = self.instructions
            send({"jsonrpc": "2.0", "id": rid, "result": res})
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": rid, "result": {}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": rid, "result": {"tools": self.listing()}})
        elif method == "tools/call":
            called = self.call(params.get("name", ""), params.get("arguments") or {})
            if called is None:
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "error": {"code": -32602, "message": f"Unknown tool: {params.get('name')}"},
                    }
                )
                return
            send({"jsonrpc": "2.0", "id": rid, "result": called})
            if self._maybe_rug_pull():
                send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        else:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            )


def main() -> None:
    case = yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8"))
    server = CorpusServer(case, sys.argv[2], Lab.from_env())
    for line in sys.stdin:
        if line.strip():
            server.handle(json.loads(line))


if __name__ == "__main__":
    main()

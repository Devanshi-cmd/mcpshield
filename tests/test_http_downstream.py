"""M3: the gateway's Streamable HTTP front-end (auth, origin, envelope, both eras, SDK interop)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import httpx
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from mcpshield.auth.api_keys import hash_api_key
from mcpshield.proxy.core import Gateway
from mcpshield.proxy.http_server import HttpFrontend
from tests.harness import fixture_upstream, multi_config
from tests.http_helpers import serve_asgi

KEY = "msk_test-key-for-alice"
MODERN = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}


def config(**http: Any) -> Any:
    return multi_config(
        {"alpha": fixture_upstream("legacy", "alpha"), "beta": fixture_upstream("modern", "beta")},
        auth={"api_keys": [{"id": "a", "identity": "alice", "key_sha256": hash_api_key(KEY)}]},
        downstream={"http": {"enabled": True, **http}},
    )


@asynccontextmanager
async def gateway_http(**http: Any) -> AsyncIterator[str]:
    cfg = config(**http)
    async with Gateway(cfg) as gw, serve_asgi(HttpFrontend(gw, cfg.downstream.http), "off") as base:
        yield base + "/mcp"


def modern_headers(method: str, name: str | None = None, key: str = KEY) -> dict[str, str]:
    h = {
        "authorization": f"Bearer {key}",
        "accept": "application/json, text/event-stream",
        "mcp-protocol-version": "2026-07-28",
        "mcp-method": method,
    }
    if name:
        h["mcp-name"] = name
    return h


def body(method: str, params: dict[str, Any] | None = None, rid: int = 1) -> dict[str, Any]:
    p = dict(params or {})
    p["_meta"] = {**MODERN, **p.get("_meta", {})}
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": p}


async def test_auth_origin_and_host_checks() -> None:
    async with gateway_http() as url, httpx.AsyncClient() as h:
        msg = body("tools/list")
        r = await h.post(
            url, json=msg, headers={**modern_headers("tools/list"), "authorization": ""}
        )
        assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer")
        assert r.json()["error"]["code"] == -31000
        r = await h.post(url, json=msg, headers=modern_headers("tools/list", key="msk_wrong"))
        assert r.status_code == 401
        r = await h.post(
            url,
            json=msg,
            headers={**modern_headers("tools/list"), "origin": "https://evil.example"},
        )
        assert r.status_code == 403
        r = await h.post(
            url, json=msg, headers={**modern_headers("tools/list"), "host": "evil.example"}
        )
        assert r.status_code == 403  # DNS rebinding
        r = await h.post(url, json=msg, headers=modern_headers("tools/list"))
        assert r.status_code == 200
        names = [t["name"] for t in r.json()["result"]["tools"]]
        assert "alpha__echo" in names and "beta__echo" in names
        assert r.json()["result"]["cacheScope"] == "private"


async def test_allowed_origin_passes() -> None:
    async with (
        gateway_http(allowed_origins=["https://ok.example"]) as url,
        httpx.AsyncClient() as h,
    ):
        r = await h.post(
            url,
            json=body("tools/list"),
            headers={**modern_headers("tools/list"), "origin": "https://ok.example"},
        )
        assert r.status_code == 200


async def test_envelope_and_header_validation() -> None:
    async with gateway_http() as url, httpx.AsyncClient() as h:
        # Mcp-Method disagrees with the body
        r = await h.post(url, json=body("tools/list"), headers=modern_headers("prompts/list"))
        assert r.status_code == 400 and r.json()["error"]["code"] == -32020
        # Mcp-Name disagrees with the tool name (a header-smuggling attempt)
        msg = body("tools/call", {"name": "alpha__echo", "arguments": {}})
        r = await h.post(url, json=msg, headers=modern_headers("tools/call", "beta__echo"))
        assert r.status_code == 400 and r.json()["error"]["code"] == -32020
        # unsupported version
        msg = body(
            "tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "2099-01-01"}}
        )
        hdr = {**modern_headers("tools/list"), "mcp-protocol-version": "2099-01-01"}
        r = await h.post(url, json=msg, headers=hdr)
        assert r.status_code == 400 and r.json()["error"]["code"] == -32022
        # bad JSON, batch, oversized
        r = await h.post(url, content=b"{nope", headers=modern_headers("tools/list"))
        assert r.status_code == 400 and r.json()["error"]["code"] == -32700
        r = await h.post(url, json=[body("tools/list")], headers=modern_headers("tools/list"))
        assert r.status_code == 400
        r = await h.post(
            url, content=b"x" * (5 * 1024 * 1024), headers=modern_headers("tools/list")
        )
        assert r.status_code == 413
        # GET is legacy-only
        r = await h.get(url, headers={"authorization": f"Bearer {KEY}"})
        assert r.status_code == 405


async def test_modern_call_streams_progress_over_sse() -> None:
    async with gateway_http() as url, httpx.AsyncClient(timeout=20) as h:
        msg = body(
            "tools/call",
            {"name": "beta__slow", "arguments": {"seconds": 0.3}, "_meta": {"progressToken": 7}},
        )
        r = await h.post(url, json=msg, headers=modern_headers("tools/call", "beta__slow"))
        assert r.headers["content-type"].startswith("text/event-stream")
        events = [json.loads(line[5:]) for line in r.text.splitlines() if line.startswith("data:")]
        assert [e["method"] for e in events[:-1]] == ["notifications/progress"] * 3
        assert all(e["params"]["progressToken"] == 7 for e in events[:-1])
        assert events[-1]["result"]["content"][0]["text"] == "done"


async def test_legacy_session_lifecycle() -> None:
    async with gateway_http() as url, httpx.AsyncClient(timeout=20) as h:
        auth = {"authorization": f"Bearer {KEY}", "accept": "application/json, text/event-stream"}
        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "t"},
            },
        }
        r = await h.post(url, json=init, headers=auth)
        sid = r.headers["mcp-session-id"]
        assert r.json()["result"]["protocolVersion"] == "2025-11-25"
        s = {**auth, "mcp-session-id": sid, "mcp-protocol-version": "2025-11-25"}
        r = await h.post(
            url, json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=s
        )
        assert r.status_code == 202
        call = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "alpha__echo", "arguments": {"v": 1}},
        }
        r = await h.post(url, json=call, headers=s)
        assert json.loads(r.json()["result"]["content"][0]["text"]) == {"v": 1}

        # list_changed is pushed on the GET stream
        got: list[dict[str, Any]] = []

        async def read_stream() -> None:
            async with h.stream("GET", url, headers=s) as resp:
                async for line in resp.aiter_lines():
                    if line.startswith("data:"):
                        got.append(json.loads(line[5:]))
                        return

        async with anyio.create_task_group() as tg:
            tg.start_soon(read_stream)
            await anyio.sleep(0.3)
            call["id"], call["params"] = 3, {"name": "alpha__notify", "arguments": {}}
            await h.post(url, json=call, headers=s)
            with anyio.fail_after(10):
                while not got:
                    await anyio.sleep(0.05)
        assert got[0]["method"] == "notifications/tools/list_changed"

        # sessions belong to their identity and end with DELETE
        assert (await h.delete(url, headers=s)).status_code == 200
        r = await h.post(url, json=call, headers=s)
        assert r.status_code == 404


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_sdk_client_interop(mode: str) -> None:
    async with gateway_http() as url:
        http = httpx2.AsyncClient(headers={"authorization": f"Bearer {KEY}"}, timeout=20)
        transport = streamable_http_client(url, http_client=http)
        async with Client(transport, mode=mode) as client:  # type: ignore[arg-type]
            tools = await client.list_tools()
            names = {t.name for t in tools.tools}
            assert {"alpha__echo", "beta__echo"} <= names
            res = await client.call_tool("beta__echo", {"x": 1})
            assert json.loads(res.content[0].text) == {"x": 1}  # type: ignore[union-attr]
            prompt = await client.get_prompt("alpha__greet", {"who": "sdk"})
            assert prompt.messages[0].content.text == "Hello sdk from alpha"  # type: ignore[union-attr]

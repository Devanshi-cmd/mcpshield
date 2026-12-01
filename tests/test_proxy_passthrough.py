"""M2: transparent proxying through one stdio upstream, both protocol eras."""

from __future__ import annotations

import json

import pytest

from mcpshield.errors import ShieldErrorCode
from tests.harness import fixture_config, running_gateway


@pytest.mark.parametrize("upstream_era", ["legacy", "modern", "dual"])
async def test_legacy_client_roundtrip_preserves_unknown_fields(upstream_era: str) -> None:
    async with running_gateway(fixture_config(upstream_era)) as c:
        init = await c.legacy_init()
        assert init["result"]["serverInfo"]["name"] == "mcpshield"
        assert "instructions" not in init["result"]  # untrusted upstream text is not relayed
        # the gateway emits its own change notifications
        assert init["result"]["capabilities"]["tools"] == {"listChanged": True}

        tools = (await c.request("tools/list"))["result"]
        echo = next(t for t in tools["tools"] if t["name"] == "fx__echo")
        assert echo["x-vendor-extension"] == {"keep": "me"}
        assert echo["_meta"] == {"com.example/flag": True}
        # (list-level extras can't survive merging lists of several upstreams;
        # item-level ones do)
        names = {t["name"] for t in tools["tools"]}
        assert "fx__bad name!" not in names and not any("bad" in n for n in names)
        # legacy client: modern-only protocol fields are stripped
        assert "resultType" not in tools and "ttlMs" not in tools

        res = (await c.request("tools/call", {"name": "fx__echo", "arguments": {"text": "hé 🔒"}}))[
            "result"
        ]
        assert json.loads(res["content"][0]["text"]) == {"text": "hé 🔒"}
        assert res["content"][0]["x-item-extra"] == "kept"
        assert res["x-result-extra"] == {"nested": [1, 2, 3]}


@pytest.mark.parametrize("upstream_era", ["legacy", "modern", "dual"])
async def test_modern_client_roundtrip(upstream_era: str) -> None:
    async with running_gateway(fixture_config(upstream_era)) as c:
        disc = (await c.modern("server/discover"))["result"]
        assert disc["supportedVersions"] == ["2026-07-28"]
        assert disc["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "mcpshield"

        tools = (await c.modern("tools/list"))["result"]
        assert tools["resultType"] == "complete"
        # aggregated/filtered views must never be cached by shared intermediaries
        assert tools["cacheScope"] == "private"
        assert tools["ttlMs"] == 0

        res = (
            await c.modern(
                "tools/call",
                {
                    "name": "fx__echo",
                    "arguments": {"a": 1},
                    "_meta": {"traceparent": "00-ab-cd-01"},
                },
            )
        )["result"]
        seen = res["structuredContent"]["meta_seen"]
        # non-protocol _meta (trace context) passes through; per-hop fields are the
        # gateway's own on a modern upstream and absent on a legacy one
        assert "traceparent" in seen
        if upstream_era == "legacy":
            assert "io.modelcontextprotocol/protocolVersion" not in seen


async def test_request_without_version_or_handshake_is_rejected() -> None:
    async with running_gateway(fixture_config()) as c:
        resp = await c.request("tools/list")
        assert resp["error"]["code"] == -32602


async def test_unsupported_modern_version() -> None:
    async with running_gateway(fixture_config()) as c:
        resp = await c.request(
            "tools/list",
            {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "1900-01-01",
                    "io.modelcontextprotocol/clientCapabilities": {},
                }
            },
        )
        assert resp["error"]["code"] == -32022
        assert resp["error"]["data"]["supported"] == ["2026-07-28"]


async def test_upstream_errors_are_relayed_unchanged() -> None:
    async with running_gateway(fixture_config()) as c:
        await c.legacy_init()
        resp = await c.request("tools/call", {"name": "fx__fail", "arguments": {}})
        assert resp["error"] == {"code": -32602, "message": "Invalid arguments: nope"}
        # a tool the upstream never listed is rejected by the gateway itself
        resp = await c.request("tools/call", {"name": "fx__nope", "arguments": {}})
        assert resp["error"]["code"] == ShieldErrorCode.UNKNOWN_TOOL


async def test_progress_notifications_are_relayed() -> None:
    async with running_gateway(fixture_config()) as c:
        await c.legacy_init()
        resp = await c.request(
            "tools/call",
            {
                "name": "fx__slow",
                "arguments": {"seconds": 0.3},
                "_meta": {"progressToken": "tok-1"},
            },
        )
        assert resp["result"]["content"][0]["text"] == "done"
        progress = [n for n in c.notifications if n["method"] == "notifications/progress"]
        assert [p["params"]["progress"] for p in progress] == [1, 2, 3]
        assert all(p["params"]["progressToken"] == "tok-1" for p in progress)


async def test_concurrent_calls_are_not_serialised() -> None:
    async with running_gateway(fixture_config()) as c:
        await c.legacy_init()
        import anyio

        results: list[str] = []

        async def call(i: int) -> None:
            r = await c.request("tools/call", {"name": "fx__slow", "arguments": {"seconds": 0.5}})
            results.append(r["result"]["content"][0]["text"])

        start = anyio.current_time()
        async with anyio.create_task_group() as tg:
            for i in range(5):
                tg.start_soon(call, i)
        assert results == ["done"] * 5
        assert anyio.current_time() - start < 2.0  # 5 x 0.5s in parallel, not 2.5s


async def test_timeout_returns_error_and_gateway_survives() -> None:
    cfg = fixture_config(timeout_s=0.5)
    async with running_gateway(cfg) as c:
        await c.legacy_init()
        resp = await c.request("tools/call", {"name": "fx__hang", "arguments": {}})
        assert resp["error"]["code"] == ShieldErrorCode.UPSTREAM_TIMEOUT
        ok = await c.request("tools/call", {"name": "fx__echo", "arguments": {}})
        assert "result" in ok


async def test_upstream_crash_fails_call_then_reconnects() -> None:
    async with running_gateway(fixture_config()) as c:
        await c.legacy_init()
        resp = await c.request("tools/call", {"name": "fx__crash", "arguments": {}})
        assert resp["error"]["code"] == ShieldErrorCode.UPSTREAM_UNAVAILABLE
        assert "went away" in resp["error"]["message"]
        # next call transparently restarts the upstream
        ok = await c.request("tools/call", {"name": "fx__echo", "arguments": {"x": 1}})
        assert "result" in ok, ok


async def test_oversized_upstream_message_fails_closed() -> None:
    cfg = fixture_config(limits={"max_message_bytes": 4096})
    async with running_gateway(cfg) as c:
        await c.legacy_init()
        resp = await c.request("tools/call", {"name": "fx__huge", "arguments": {"bytes": 50_000}})
        assert resp["error"]["code"] == ShieldErrorCode.UPSTREAM_UNAVAILABLE
        assert "oversized" in resp["error"]["message"]
        ok = await c.request("tools/call", {"name": "fx__echo", "arguments": {}})
        assert "result" in ok


async def test_cancellation_sends_no_reply() -> None:
    import anyio

    async with running_gateway(fixture_config()) as c:
        await c.legacy_init()
        await c.send(
            {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "fx__hang"}}
        )
        await anyio.sleep(0.3)
        await c.notify("notifications/cancelled", {"requestId": 99})
        await anyio.sleep(0.5)
        assert 99 not in c.responses
        ok = await c.request("tools/call", {"name": "fx__echo", "arguments": {}})
        assert "result" in ok


async def test_upstream_gets_clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-leak")
    async with running_gateway(fixture_config()) as c:
        await c.legacy_init()
        resp = await c.request("tools/call", {"name": "fx__env", "arguments": {}})
        names = json.loads(resp["result"]["content"][0]["text"])
        assert "AWS_SECRET_ACCESS_KEY" not in names
        assert "HOME" not in names  # fixture config only inherits PATH
        assert set(names) <= {"PATH", "FX_NAME", "LC_CTYPE"}  # config-listed + python's LC_CTYPE


async def test_invalid_messages_get_errors() -> None:
    async with running_gateway(fixture_config()) as c:
        await c.send({"jsonrpc": "2.0", "id": None, "method": "x"})
        await c.send({"jsonrpc": "1.0", "id": 5, "method": "x"})
        resp = await c.wait_response(5)
        assert resp["error"]["code"] == -32600


async def test_unstartable_upstream_gives_clear_error() -> None:
    cfg = fixture_config(command="/nonexistent/binary")
    async with running_gateway(cfg) as c:
        init = await c.legacy_init()
        assert "result" in init  # gateway still initialises
        # lists degrade gracefully (other upstreams would still be listed)...
        assert (await c.request("tools/list"))["result"]["tools"] == []
        # ...and calls get an explicit error
        resp = await c.request("tools/call", {"name": "fx__echo", "arguments": {}})
        assert resp["error"]["code"] == ShieldErrorCode.UPSTREAM_UNAVAILABLE


async def test_mrtr_relayed_to_modern_client() -> None:
    async with running_gateway(fixture_config("modern")) as c:
        first = (await c.modern("tools/call", {"name": "fx__ask", "arguments": {}}))["result"]
        assert first["resultType"] == "input_required"
        assert first["requestState"] == "state-1"
        retry = await c.modern(
            "tools/call",
            {
                "name": "fx__ask",
                "arguments": {},
                "inputResponses": {"q": {"action": "accept", "content": {"answer": "42"}}},
                "requestState": first["requestState"],
            },
        )
        assert retry["result"]["content"][0]["text"] == "you said 42"

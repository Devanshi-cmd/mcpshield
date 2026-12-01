"""M3: HTTP upstreams (a real SDK server), both protocol eras."""

from __future__ import annotations

from typing import Any

import pytest

from tests.fixtures.sdk_http_server import build
from tests.harness import multi_config, running_gateway
from tests.http_helpers import serve_asgi


def web_config(url: str, era: str) -> Any:
    return multi_config({"web": {"transport": "http", "url": url + "/mcp", "era": era}})


@pytest.mark.parametrize("era", ["auto", "legacy"])
async def test_http_upstream_list_call_and_progress(era: str) -> None:
    app = build().streamable_http_app(host="127.0.0.1")
    async with serve_asgi(app) as base, running_gateway(web_config(base, era)) as c:
        await c.legacy_init()
        names = [t["name"] for t in (await c.request("tools/list"))["result"]["tools"]]
        assert {"web__shout", "web__count", "web__colour"} <= set(names)
        r = await c.request("tools/call", {"name": "web__shout", "arguments": {"text": "hi"}})
        assert r["result"]["content"][0]["text"] == "HI"
        r = await c.request(
            "tools/call",
            {"name": "web__count", "arguments": {"n": 3}, "_meta": {"progressToken": "p1"}},
        )
        assert r["result"]["content"][0]["text"] == "counted"
        progress = [n for n in c.notifications if n["method"] == "notifications/progress"]
        assert [p["params"]["progress"] for p in progress] == [1, 2, 3]
        assert all(p["params"]["progressToken"] == "p1" for p in progress)


async def test_http_legacy_upstream_elicitation_reaches_legacy_client() -> None:
    app = build().streamable_http_app(host="127.0.0.1")
    async with serve_asgi(app) as base, running_gateway(web_config(base, "legacy")) as c:
        c.answers["elicitation/create"] = {"action": "accept", "content": {"colour": "green"}}
        await c.legacy_init({"elicitation": {}})
        r = await c.request("tools/call", {"name": "web__colour", "arguments": {}})
        assert r["result"]["content"][0]["text"] == "colour=green"


async def test_http_upstream_down_gives_clear_error() -> None:
    cfg = web_config("http://127.0.0.1:9", "auto")
    async with running_gateway(cfg) as c:
        await c.legacy_init()
        assert (await c.request("tools/list"))["result"]["tools"] == []
        r = await c.request("tools/call", {"name": "web__shout", "arguments": {"text": "x"}})
        assert r["error"]["data"]["kind"] == "upstream_unavailable"

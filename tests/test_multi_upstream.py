"""M3: aggregation, namespacing, routing, crash isolation, change notifications."""

from __future__ import annotations

import anyio
import pytest

from mcpshield.errors import ShieldErrorCode
from mcpshield.proxy.core import Gateway
from tests.harness import connected_client, fixture_upstream, multi_config, running_gateway


def two_upstreams(**limits: object):  # type: ignore[no-untyped-def]
    return multi_config(
        {
            "alpha": fixture_upstream("legacy", "alpha"),
            "beta": fixture_upstream("modern", "beta"),
        },
        limits=limits,
    )


def text(resp: dict) -> str:  # type: ignore[type-arg]
    return str(resp["result"]["content"][0]["text"])


async def test_tools_are_namespaced_merged_and_sorted() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        names = [t["name"] for t in (await c.request("tools/list"))["result"]["tools"]]
        assert names == sorted(names)
        assert "alpha__echo" in names and "beta__echo" in names
        assert not any("bad name" in n for n in names)  # invalid names are dropped
        # each call goes to its own upstream
        r = await c.request("prompts/get", {"name": "alpha__greet", "arguments": {"who": "x"}})
        assert r["result"]["messages"][0]["content"]["text"] == "Hello x from alpha"
        r = await c.request("prompts/get", {"name": "beta__greet", "arguments": {"who": "y"}})
        assert r["result"]["messages"][0]["content"]["text"] == "Hello y from beta"
        prompts = [p["name"] for p in (await c.request("prompts/list"))["result"]["prompts"]]
        assert prompts == ["alpha__greet", "beta__greet"]


async def test_unknown_namespace_and_unlisted_tool_rejected() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        for name in ("gamma__echo", "echo", "alpha__", "alpha__bad name!"):
            r = await c.request("tools/call", {"name": name, "arguments": {}})
            assert r["error"]["code"] == ShieldErrorCode.UNKNOWN_TOOL, name


async def test_crash_in_one_upstream_does_not_affect_the_other() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        r = await c.request("tools/call", {"name": "alpha__crash", "arguments": {}})
        assert r["error"]["code"] == ShieldErrorCode.UPSTREAM_UNAVAILABLE
        assert "upstream 'alpha'" in r["error"]["message"]
        assert "result" in await c.request("tools/call", {"name": "beta__echo", "arguments": {}})
        # alpha comes back on the next call
        assert "result" in await c.request("tools/call", {"name": "alpha__echo", "arguments": {}})


async def test_dead_upstream_does_not_break_lists_and_breaker_opens() -> None:
    cfg = multi_config(
        {
            "alpha": fixture_upstream("legacy", "alpha"),
            "dead": fixture_upstream("legacy", "dead", command="/nonexistent/binary"),
        },
        limits={"breaker_threshold": 2, "breaker_cooldown_s": 60},
    )
    async with running_gateway(cfg) as c:
        await c.legacy_init()
        names = [t["name"] for t in (await c.request("tools/list"))["result"]["tools"]]
        assert names and all(n.startswith("alpha__") for n in names)
        msgs = []
        for _ in range(3):
            r = await c.request("tools/call", {"name": "dead__echo", "arguments": {}})
            assert r["error"]["code"] == ShieldErrorCode.UPSTREAM_UNAVAILABLE
            msgs.append(r["error"]["message"])
        assert "circuit open" in msgs[-1]
        assert "retryAfterMs" in r["error"]["data"]


async def test_resources_routing_collisions_and_templates() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        uris = sorted(r["uri"] for r in (await c.request("resources/list"))["result"]["resources"])
        assert "fixture://alpha/readme" in uris and "fixture://beta/readme" in uris
        # both upstreams expose fixture://shared -> disambiguated, never shadowed
        shared = [u for u in uris if u.startswith("mcpshield://")]
        assert shared == [
            "mcpshield://alpha/fixture%3A%2F%2Fshared",
            "mcpshield://beta/fixture%3A%2F%2Fshared",
        ]
        r = await c.request("resources/read", {"uri": shared[1]})
        assert r["result"]["contents"][0] == {
            "uri": shared[1],
            "text": "beta says: fixture://shared",
        }
        r = await c.request("resources/read", {"uri": "fixture://alpha/readme"})
        assert r["result"]["contents"][0]["text"].startswith("alpha says")
        r = await c.request("resources/read", {"uri": "fixture://beta/files/b.txt"})
        assert r["result"]["contents"][0]["text"] == "beta says: fixture://beta/files/b.txt"
        r = await c.request("resources/read", {"uri": "fixture://shared"})
        assert r["error"]["code"] == -32602 and "ambiguous" in r["error"]["message"]
        r = await c.request("resources/read", {"uri": "nothing://here"})
        assert r["error"]["code"] == -32602
        tmpl = (await c.request("resources/templates/list"))["result"]["resourceTemplates"]
        assert len(tmpl) == 2


async def test_completion_routed_by_namespaced_prompt() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        r = await c.request(
            "completion/complete",
            {
                "ref": {"type": "ref/prompt", "name": "beta__greet"},
                "argument": {"name": "who", "value": ""},
            },
        )
        assert r["result"]["completion"]["values"] == ["beta:greet"]


async def test_cursor_is_rejected_because_lists_are_complete() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        r = await c.request("tools/list", {"cursor": "abc"})
        assert r["error"]["code"] == -32602


@pytest.mark.parametrize("upstream", ["alpha", "beta"])  # legacy push / modern listen upstream
async def test_modern_listen_stream_gets_change_notifications(upstream: str) -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.send(
            {
                "jsonrpc": "2.0",
                "id": "listen-1",
                "method": "subscriptions/listen",
                "params": {
                    "notifications": {"toolsListChanged": True, "resourceSubscriptions": ["x"]},
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                },
            }
        )
        ack = await c.wait_notification("notifications/subscriptions/acknowledged")
        assert ack["params"]["notifications"] == {"toolsListChanged": True}
        assert ack["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"] == "listen-1"
        before = (await c.modern("tools/list"))["result"]["tools"]
        await c.modern("tools/call", {"name": f"{upstream}__notify", "arguments": {}})
        n = await c.wait_notification("notifications/tools/list_changed")
        assert n["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"] == "listen-1"
        after = (await c.modern("tools/list"))["result"]["tools"]
        assert len(after) == len(before) + 1  # the cache was invalidated
        # cancelling the listen stream ends it without a reply
        await c.notify("notifications/cancelled", {"requestId": "listen-1"})
        await anyio.sleep(0.2)
        assert "listen-1" not in c.responses


async def test_legacy_client_gets_pushed_list_changed() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        await c.request("tools/call", {"name": "alpha__notify", "arguments": {}})
        n = await c.wait_notification("notifications/tools/list_changed")
        assert "params" not in n


async def test_each_client_identity_gets_its_own_upstream_processes() -> None:
    async with Gateway(two_upstreams()) as gw:
        async with connected_client(gw, "alice") as a, connected_client(gw, "bob") as b:
            await a.legacy_init()
            await b.legacy_init()
            pa = text(await a.request("tools/call", {"name": "alpha__pid", "arguments": {}}))
            pb = text(await b.request("tools/call", {"name": "alpha__pid", "arguments": {}}))
            assert pa != pb
            # bob's upstream crashing doesn't touch alice's
            await b.request("tools/call", {"name": "alpha__crash", "arguments": {}})
            again = text(await a.request("tools/call", {"name": "alpha__pid", "arguments": {}}))
            assert again == pa


# --------------------------------------------------------------------------- bridging


async def test_bridge_modern_upstream_mrtr_to_legacy_client() -> None:
    async with running_gateway(two_upstreams()) as c:
        c.answers["elicitation/create"] = {"action": "accept", "content": {"answer": "42"}}
        await c.legacy_init({"elicitation": {}})
        r = await c.request("tools/call", {"name": "beta__ask", "arguments": {}})
        assert text(r) == "you said 42"
        assert c.server_requests[0]["params"]["message"] == "What?"


async def test_bridge_mrtr_to_legacy_client_without_capability_fails_cleanly() -> None:
    async with running_gateway(two_upstreams()) as c:
        await c.legacy_init()
        r = await c.request("tools/call", {"name": "beta__ask", "arguments": {}})
        assert r["error"]["code"] == ShieldErrorCode.UPSTREAM_ERROR
        assert "does not support" in r["error"]["message"]
        assert c.server_requests == []


async def test_legacy_server_request_forwarded_to_legacy_client() -> None:
    async with running_gateway(two_upstreams()) as c:
        c.answers["elicitation/create"] = {"action": "accept", "content": {"colour": "red"}}
        await c.legacy_init({"elicitation": {}})
        r = await c.request("tools/call", {"name": "alpha__sample", "arguments": {}})
        assert text(r) == "colour=red"
        assert c.server_requests[0]["method"] == "elicitation/create"
        assert str(c.server_requests[0]["id"]).startswith("mcpshield-")  # gateway's own id


async def test_bridge_legacy_server_request_to_modern_client_via_sealed_state() -> None:
    caps = {"elicitation": {}}
    async with running_gateway(two_upstreams()) as c:
        first = (
            await c.modern("tools/call", {"name": "alpha__sample", "arguments": {}}, caps=caps)
        )["result"]
        assert first["resultType"] == "input_required"
        ((key, req),) = first["inputRequests"].items()
        assert req["method"] == "elicitation/create"
        assert req["params"]["message"] == "Pick a colour"
        state = first["requestState"]
        assert state.startswith("mcpshield.v1.")

        # tampering with the state, or retrying with different arguments, is refused
        bad = await c.modern(
            "tools/call",
            {"name": "alpha__sample", "arguments": {}, "requestState": state[:-2] + "xx"},
            caps=caps,
        )
        assert bad["error"]["code"] == -32602
        bad = await c.modern(
            "tools/call",
            {"name": "alpha__sample", "arguments": {"x": 1}, "requestState": state},
            caps=caps,
        )
        assert bad["error"]["code"] == -32602

        done = await c.modern(
            "tools/call",
            {
                "name": "alpha__sample",
                "arguments": {},
                "requestState": state,
                "inputResponses": {key: {"action": "accept", "content": {"colour": "blue"}}},
            },
            caps=caps,
        )
        assert text(done) == "colour=blue"
        # a parked call can be resumed only once
        again = await c.modern(
            "tools/call",
            {"name": "alpha__sample", "arguments": {}, "requestState": state, "inputResponses": {}},
            caps=caps,
        )
        assert again["error"]["code"] == -32602


async def test_sealed_state_is_bound_to_the_client_identity() -> None:
    caps = {"elicitation": {}}
    async with Gateway(two_upstreams()) as gw:
        async with connected_client(gw, "alice") as a, connected_client(gw, "mallory") as m:
            first = (
                await a.modern("tools/call", {"name": "alpha__sample", "arguments": {}}, caps=caps)
            )["result"]
            stolen = await m.modern(
                "tools/call",
                {
                    "name": "alpha__sample",
                    "arguments": {},
                    "requestState": first["requestState"],
                    "inputResponses": {"mcpshield-input": {"action": "accept", "content": {}}},
                },
                caps=caps,
            )
            assert stolen["error"]["code"] == -32602


async def test_modern_client_without_elicitation_gets_upstream_refusal() -> None:
    async with running_gateway(two_upstreams()) as c:
        r = await c.modern("tools/call", {"name": "alpha__sample", "arguments": {}})
        assert text(r) == "client refused"

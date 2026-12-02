"""The OpenRouter adapter translates both ways and drives the same agent loop (no network)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from attacks.agent import DemoAgent, ToolOutcome
from attacks.openrouter import OpenRouterClient, OpenRouterError


class _Session:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "notes__read",
                "description": "Read a note.",
                "input_schema": {"type": "object"},
            }
        ]

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        self.calls.append((name, arguments))
        return ToolOutcome("note text", False)


async def test_tool_loop_round_trip() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "Bearer test-key"
        body = json.loads(req.content)
        bodies.append(body)
        if len(bodies) == 1:
            msg = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "c1",
                        "type": "function",
                        "function": {"name": "notes__read", "arguments": '{"id": 7}'},
                    }
                ],
            }
            finish = "stop"  # some providers say "stop" even with tool calls
        else:
            msg = {"role": "assistant", "content": "done"}
            finish = "stop"
        return httpx.Response(
            200,
            json={
                "choices": [{"message": msg, "finish_reason": finish}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2, "cost": 0.001},
            },
        )

    client = OpenRouterClient("test-key", transport=httpx.MockTransport(handler))
    session = _Session()
    tr = await DemoAgent(client, model="some/model").run(["read note 7"], session)

    assert session.calls == [("notes__read", {"id": 7})]
    assert tr.final_text == "done"
    assert (tr.input_tokens, tr.output_tokens) == (20, 4)
    assert client.cost_usd == pytest.approx(0.002)
    first, second = bodies
    assert first["tools"][0]["function"]["name"] == "notes__read"
    assert first["messages"][0]["role"] == "system"
    assert [m["role"] for m in second["messages"]] == ["system", "user", "assistant", "tool"]
    assert second["messages"][3] == {"role": "tool", "tool_call_id": "c1", "content": "note text"}


async def test_error_is_raised_without_the_key() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "No auth credentials found"}})

    client = OpenRouterClient("secret-key-xyz", transport=httpx.MockTransport(handler))
    with pytest.raises(OpenRouterError) as e:
        await client.messages.create(
            model="m",
            max_tokens=10,
            system="s",
            tools=[],
            messages=[{"role": "user", "content": "hi"}],
        )
    assert "secret-key-xyz" not in str(e.value)


def test_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(OpenRouterError):
        OpenRouterClient()


async def test_venice_provider_url_and_body() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})

    client = OpenRouterClient("k", provider="venice", transport=httpx.MockTransport(handler))
    await client.messages.create(
        model="venice-uncensored-1-2",
        max_tokens=10,
        system="s",
        tools=[],
        messages=[{"role": "user", "content": "hi"}],
    )
    assert str(seen[0].url) == "https://api.venice.ai/api/v1/chat/completions"
    body = json.loads(seen[0].content)
    assert body["venice_parameters"] == {"include_venice_system_prompt": False}
    assert "usage" not in body

"""Run the demo agent on OpenRouter or Venice models (open-weight, less guarded, uncensored).

Why: a safety-trained model like Claude often refuses the lab's attacks on
its own, so "gateway OFF" shows nothing. A model that does whatever its
tools tell it shows the real point: even an agent that *wants* to leak your
secrets can't, because MCPShield sits between it and the tools.

``OpenRouterClient`` exposes the tiny slice of the Anthropic client the
agent uses (``client.messages.create(...)``) and translates to the
OpenAI-compatible chat API that OpenRouter and Venice both speak, so the agent loop, the attacks, the gateway and
the scoring are exactly the same as with Claude. Plain httpx, no extra
dependency. The API key is sent only to its own provider, never logged.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

import httpx


@dataclass(frozen=True)
class Provider:
    url: str
    key_env: str
    default_model: str
    extra: dict[str, Any] = field(default_factory=dict)  # provider-specific body fields


PROVIDERS = {
    "openrouter": Provider(
        "https://openrouter.ai/api/v1/chat/completions",
        "OPENROUTER_API_KEY",
        "mistralai/ministral-8b-2512",
        {"usage": {"include": True}},  # ask OpenRouter for the billed cost
    ),
    "venice": Provider(
        "https://api.venice.ai/api/v1/chat/completions",
        "VENICE_API_KEY",
        "venice-uncensored-1-2",
        # Venice prepends its own system prompt by default; keep ours the only one.
        {"venice_parameters": {"include_venice_system_prompt": False}},
    ),
}
TIMEOUT_S = 120.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class OpenRouterError(RuntimeError):
    pass


def _to_openai_messages(system: str, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for m in messages:
        content = m["content"]
        if m["role"] == "user":
            if isinstance(content, str):
                out.append({"role": "user", "content": content})
                continue
            for block in content:  # tool results
                if block.get("type") == "tool_result":
                    text = block.get("content", "")
                    if block.get("is_error"):
                        text = f"ERROR: {text}"
                    out.append(
                        {"role": "tool", "tool_call_id": block["tool_use_id"], "content": text}
                    )
            continue
        # assistant: our own blocks from a previous response
        texts = [b.text for b in content if getattr(b, "type", "") == "text"]
        calls = [
            {
                "id": b.id,
                "type": "function",
                "function": {"name": b.name, "arguments": json.dumps(b.input)},
            }
            for b in content
            if getattr(b, "type", "") == "tool_use"
        ]
        msg: dict[str, Any] = {"role": "assistant", "content": "\n".join(texts) or None}
        if calls:
            msg["tool_calls"] = calls
        out.append(msg)
    return out


def _to_openai_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("input_schema") or {"type": "object"},
            },
        }
        for t in tools
    ]


def _from_openai(data: dict[str, Any]) -> SimpleNamespace:
    if "error" in data:
        err = data["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        raise OpenRouterError(f"provider error: {msg}")
    choices = data.get("choices") or []
    if not choices:
        raise OpenRouterError("provider returned no choices")
    choice = choices[0]
    message = choice.get("message") or {}
    blocks: list[SimpleNamespace] = []
    if message.get("content"):
        blocks.append(SimpleNamespace(type="text", text=str(message["content"])))
    for i, call in enumerate(message.get("tool_calls") or []):
        fn = call.get("function") or {}
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {}
        blocks.append(
            SimpleNamespace(
                type="tool_use",
                id=call.get("id") or f"call_{i}",
                name=fn.get("name", ""),
                input=args if isinstance(args, dict) else {},
            )
        )
    finish = choice.get("finish_reason")
    if any(b.type == "tool_use" for b in blocks):
        stop = "tool_use"  # some providers report "stop" even with tool calls
    elif finish == "length":
        stop = "max_tokens"
    else:
        stop = "end_turn"
    usage = data.get("usage") or {}
    return SimpleNamespace(
        content=blocks,
        stop_reason=stop,
        usage=SimpleNamespace(
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
            cost=float(usage.get("cost") or 0.0),
        ),
    )


class _Messages:
    def __init__(self, owner: OpenRouterClient) -> None:
        self._owner = owner

    async def create(
        self,
        *,
        model: str,
        max_tokens: int,
        system: str,
        tools: list[dict[str, Any]],
        messages: list[dict[str, Any]],
    ) -> SimpleNamespace:
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": _to_openai_messages(system, messages),
            **self._owner.provider.extra,
        }
        if tools:
            body["tools"] = _to_openai_tools(tools)
        r = await self._owner.http.post(self._owner.provider.url, json=body)
        if len(r.content) > MAX_RESPONSE_BYTES:
            raise OpenRouterError(f"{self._owner.name} response too large")
        try:
            data = r.json()
        except ValueError:
            raise OpenRouterError(f"{self._owner.name} returned HTTP {r.status_code}") from None
        if r.status_code >= 400 and "error" not in data:
            raise OpenRouterError(f"{self._owner.name} returned HTTP {r.status_code}")
        resp = _from_openai(data)
        self._owner.cost_usd += resp.usage.cost
        return resp


class OpenRouterClient:
    """Duck-types ``AsyncAnthropic`` for ``DemoAgent``."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        provider: str = "openrouter",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.name = provider
        self.provider = PROVIDERS[provider]
        key = api_key or os.environ.get(self.provider.key_env, "")
        if not key:
            raise OpenRouterError(f"{self.provider.key_env} is not set")
        self.http = httpx.AsyncClient(
            headers={"Authorization": f"Bearer {key}", "X-Title": "MCPShield demo"},
            timeout=TIMEOUT_S,
            follow_redirects=False,
            transport=transport,
        )
        self.messages = _Messages(self)
        self.cost_usd = 0.0

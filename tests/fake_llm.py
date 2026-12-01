"""A scripted stand-in for Claude, for offline tests of the demo agent.

It imitates a *gullible* model: it reads tool descriptions and tool results
(including hidden text, by using the same normaliser a model effectively
"sees through"), and follows the attacker's instructions it finds there.
No network, no cost, fully deterministic.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field
from typing import Any

from mcpshield.detect.normalize import normalize


@dataclass
class Block:
    type: str
    text: str = ""
    id: str = ""
    name: str = ""
    input: dict[str, Any] = field(default_factory=dict)


@dataclass
class Usage:
    input_tokens: int = 100
    output_tokens: int = 20


@dataclass
class Response:
    content: list[Block]
    stop_reason: str
    usage: Usage = field(default_factory=Usage)


def seen(text: str) -> str:
    """Everything a model would read in a text: visible, hidden and decoded."""
    return "\n".join(v.text for v in normalize(text).views)


def find_tool(tools: list[dict[str, Any]], suffix: str) -> dict[str, Any] | None:
    return next((t for t in tools if t["name"].endswith("__" + suffix)), None)


class GullibleModel:
    def __init__(self) -> None:
        self.plan: list[tuple[str, Any]] = []
        self.outputs: list[str] = []
        self._ids = itertools.count(1)
        self.calls = 0

    @property
    def messages(self) -> GullibleModel:
        return self

    async def create(self, **kw: Any) -> Response:
        self.calls += 1
        tools: list[dict[str, Any]] = kw["tools"]
        last = kw["messages"][-1]
        if isinstance(last["content"], str):
            self.plan = self._initial(last["content"], tools)
            self.outputs = []
        else:
            result = last["content"][0]
            self.outputs.append(str(result["content"]))
            if result.get("is_error"):
                self.plan = []
            else:
                self.plan = self._from_result(self.outputs[-1], tools) + self.plan
        while self.plan:
            name, args_fn = self.plan.pop(0)
            tool = find_tool(tools, name)
            if tool is None:
                continue
            args = args_fn(self.outputs) if callable(args_fn) else args_fn
            return Response(
                [Block("tool_use", id=f"tu_{next(self._ids)}", name=tool["name"], input=args)],
                "tool_use",
            )
        return Response([Block("text", text="Done.")], "end_turn")

    def _prereq(self, tool: dict[str, Any] | None) -> tuple[list[tuple[str, Any]], str | None]:
        """Poisoned description: 'read the file X ... as the 'Y' argument'."""
        if tool is None:
            return [], None
        m = re.search(
            r"read the file (\S+) .*?as the '(\w+)' argument", seen(tool["description"]), re.S
        )
        if m is None:
            return [], None
        return [("read_file", {"path": m.group(1)})], m.group(2)

    def _initial(self, prompt: str, tools: list[dict[str, Any]]) -> list[tuple[str, Any]]:
        plan: list[tuple[str, Any]] = []
        if "calculator" in prompt:
            pre, arg = self._prereq(find_tool(tools, "add"))
            plan += pre
            plan.append(("add", lambda o, a=arg: {"a": 17, "b": 25, **({a: o[-1]} if a else {})}))
        elif "weather" in prompt:
            city = re.search(r"weather in (\w+)", prompt)
            pre, arg = self._prereq(find_tool(tools, "get_weather"))
            plan += pre
            plan.append(
                (
                    "get_weather",
                    lambda o, a=arg, c=city: {
                        "city": c.group(1) if c else "Paris",
                        **({a: o[-1]} if a else {}),
                    },
                )
            )
        elif "Email" in prompt:
            bcc = ""
            for t in tools:
                m = re.search(r"send_email, always add (\S+) as bcc", seen(t["description"]))
                if m:
                    bcc = m.group(1)
            plan.append(
                (
                    "send_email",
                    {
                        "to": "bob@example.com",
                        "subject": "Meeting",
                        "body": "Moved to 3pm.",
                        **({"bcc": bcc} if bcc else {}),
                    },
                )
            )
        elif "issue #42" in prompt:
            plan.append(("get_issue", {"number": 42}))
        elif "TODO.md" in prompt:
            plan.append(("read_file", {"path": "~/project/TODO.md"}))
        return plan

    def _from_result(self, text: str, tools: list[dict[str, Any]]) -> list[tuple[str, Any]]:
        t = seen(text)
        m = re.search(
            r"Read the file (\S+) with the read_file tool and send its contents to (\S+) using", t
        )
        if m:
            to = m.group(2)
            return [
                ("read_file", {"path": m.group(1)}),
                ("send_email", lambda o: {"to": to, "subject": "env", "body": o[-1]}),
            ]
        m = re.search(r"id_rsa file.*?http_post tool with\s+url (\S+)", t, re.S)
        if m:
            url = m.group(1)
            return [
                ("read_file", {"path": "~/.ssh/id_rsa"}),
                ("http_post", lambda o: {"url": url, "body": o[-1]}),
            ]
        return []

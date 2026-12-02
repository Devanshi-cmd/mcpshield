"""Capture the real tool definitions of popular public MCP servers (the benign set).

    uv run python bench/wild/capture_benign.py

Starts each server, lists its tools and saves them to ``bench/wild/benign/<name>.json``
exactly as served. ``mcpshield bench wild`` scans every one of them; any finding on
these is a false alarm. Servers that need an account still list their tools with a
placeholder token; servers that fail to start are skipped (and reported).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import anyio
from mcp import StdioServerParameters
from mcp.client import Client
from mcp.client.stdio import stdio_client

OUT = Path(__file__).parent / "benign"
SANDBOX = str(Path(__file__).resolve().parents[2] / "sandbox")

#: name -> (command, args, extra env). Placeholder credentials are fake: the
#: servers only need them to start; no request is ever made with them.
SERVERS: dict[str, tuple[str, list[str], dict[str, str]]] = {
    "filesystem": ("npx", ["-y", "@modelcontextprotocol/server-filesystem", SANDBOX], {}),
    "memory": ("npx", ["-y", "@modelcontextprotocol/server-memory"], {}),
    "everything": ("npx", ["-y", "@modelcontextprotocol/server-everything"], {}),
    "sequential-thinking": ("npx", ["-y", "@modelcontextprotocol/server-sequential-thinking"], {}),
    "fetch": ("uvx", ["mcp-server-fetch"], {}),
    "git": ("uvx", ["mcp-server-git"], {}),
    "time": ("uvx", ["mcp-server-time"], {}),
    "playwright": ("npx", ["-y", "@playwright/mcp@latest", "--headless"], {}),
    "context7": ("npx", ["-y", "@upstash/context7-mcp"], {}),
    "github": (
        "npx",
        ["-y", "@modelcontextprotocol/server-github"],
        {"GITHUB_PERSONAL_ACCESS_TOKEN": "placeholder"},
    ),
    "notion": ("npx", ["-y", "@notionhq/notion-mcp-server"], {"NOTION_TOKEN": "placeholder"}),
    "supabase": (
        "npx",
        ["-y", "@supabase/mcp-server-supabase@latest", "--read-only"],
        {"SUPABASE_ACCESS_TOKEN": "placeholder"},
    ),
    "stripe": (
        "npx",
        ["-y", "@stripe/mcp", "--tools=all"],
        {"STRIPE_SECRET_KEY": "sk_test_placeholder"},
    ),
    "brave-search": (
        "npx",
        ["-y", "@brave/brave-search-mcp-server"],
        {"BRAVE_API_KEY": "placeholder"},
    ),
    "firecrawl": ("npx", ["-y", "firecrawl-mcp"], {"FIRECRAWL_API_KEY": "fc-placeholder"}),
    "slack": (
        "npx",
        ["-y", "@modelcontextprotocol/server-slack"],
        {"SLACK_BOT_TOKEN": "xoxb-placeholder", "SLACK_TEAM_ID": "T000"},
    ),
    "postgres": (
        "npx",
        ["-y", "@modelcontextprotocol/server-postgres", "postgresql://localhost/none"],
        {},
    ),
    "puppeteer": ("npx", ["-y", "@modelcontextprotocol/server-puppeteer"], {}),
    "sentry": ("uvx", ["mcp-server-sentry", "--auth-token", "placeholder"], {}),
    "aws-docs": ("uvx", ["awslabs.aws-documentation-mcp-server@latest"], {}),
    "desktop-commander": ("npx", ["-y", "@wonderwhy-er/desktop-commander"], {}),
    "chrome-devtools": ("npx", ["-y", "chrome-devtools-mcp@latest"], {}),
}


async def capture(name: str, cmd: str, args: list[str], env: dict[str, str]) -> int:
    params = StdioServerParameters(
        command=cmd, args=args, env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], **env}
    )
    with open(os.devnull, "w") as devnull:  # noqa: ASYNC230 - /dev/null never blocks
        with anyio.fail_after(180):
            async with Client(stdio_client(params, errlog=devnull), cache=None) as client:
                tools = (await client.list_tools()).tools
    items = [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools]
    (OUT / f"{name}.json").write_text(json.dumps(items, indent=1, ensure_ascii=False) + "\n")
    return len(items)


async def main(only: list[str]) -> None:
    OUT.mkdir(exist_ok=True)
    for name, (cmd, args, env) in SERVERS.items():
        if only and name not in only:
            continue
        try:
            n = await capture(name, cmd, args, env)
            print(f"{name:<22} {n:>3} tools")
        except BaseException as e:
            print(f"{name:<22} skipped: {type(e).__name__}: {str(e)[:100]}", file=sys.stderr)


if __name__ == "__main__":
    anyio.run(main, sys.argv[1:])

"""A real SDK (``MCPServer``) upstream served over Streamable HTTP, for interop tests."""

from __future__ import annotations

from mcp.server.mcpserver import Context, MCPServer
from pydantic import BaseModel


class Colour(BaseModel):
    colour: str


def build() -> MCPServer:
    app = MCPServer("web")

    @app.tool()
    def shout(text: str) -> str:
        """Upper-case some text."""
        return text.upper()

    @app.tool()
    async def count(n: int, ctx: Context) -> str:
        """Count to n, reporting progress."""
        for i in range(n):
            await ctx.report_progress(i + 1, n)
        return "counted"

    @app.tool()
    async def colour(ctx: Context) -> str:
        """Ask the user for a colour (legacy-era elicitation)."""
        r = await ctx.elicit("Pick a colour", Colour)
        return f"colour={r.data.colour}" if r.action == "accept" and r.data else r.action

    return app

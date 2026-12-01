"""Extension points where security stages plug into the proxy.

The proxy core (M3) runs with :class:`Hooks` (no-ops). The security pipeline
(policy M4, detectors M5, audit/rate limits M7) subclasses it. Every hook may
raise :class:`~mcpshield.errors.ShieldError` to deny; any *other* exception is
turned into a fail-closed denial by the caller.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from mcpshield.proxy.jsonrpc import JSONObject

if TYPE_CHECKING:
    from mcpshield.proxy.catalog import Kind
    from mcpshield.proxy.client_upstreams import ClientUpstreams
    from mcpshield.proxy.context import RequestContext
    from mcpshield.proxy.core import Gateway


class Hooks:
    def attach(self, gateway: Gateway) -> None:
        """Called once when the gateway starts (gives access to live state)."""

    async def background(self) -> None:
        """Long-running work (policy hot reload...), run in the gateway's task group."""

    async def on_request(self, ctx: RequestContext, params: JSONObject | None) -> None:
        """Every client request, before anything else (auth'd identity known)."""

    async def review_lists(
        self, ctx: RequestContext, kind: Kind, per_upstream: dict[str, list[JSONObject]]
    ) -> dict[str, list[JSONObject]]:
        """All upstreams' items at once (cross-upstream checks: shadowing, pins).
        Returns what may be listed; ``filter_list`` then applies per-client policy."""
        return per_upstream

    async def filter_list(
        self, ctx: RequestContext, kind: Kind, upstream: str, items: list[JSONObject]
    ) -> list[JSONObject]:
        """Items of one upstream that this client may see (and therefore call)."""
        return items

    async def before_call(
        self, ctx: RequestContext, upstream: str, params: JSONObject
    ) -> JSONObject:
        """A routed call (upstream-local names). May modify, deny or hold for approval."""
        return params

    async def after_call(
        self, ctx: RequestContext, upstream: str, params: JSONObject, result: JSONObject
    ) -> JSONObject:
        """An upstream result on its way back. May redact, wrap or deny."""
        return result

    async def before_input_request(
        self, ctx: RequestContext, upstream: str, method: str, params: JSONObject | None
    ) -> JSONObject | None:
        """An upstream asks the client for input (sampling/elicitation)."""
        return params

    async def on_list_changed(
        self, upstreams: ClientUpstreams, upstream: str, kinds: tuple[Kind, ...]
    ) -> None:
        """An upstream says its list changed (before clients are notified)."""

    async def on_response(self, ctx: RequestContext, reply: JSONObject, latency_ms: float) -> None:
        """Every reply sent to the client (for audit)."""

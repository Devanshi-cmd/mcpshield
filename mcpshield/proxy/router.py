"""Routes a downstream request to the right upstream connection.

M2: exactly one upstream, passed through unchanged (apart from the per-hop
protocol ``_meta`` fields, which describe a connection, not the payload).
M3 adds aggregation and namespacing across several upstreams.
"""

from __future__ import annotations

from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy.client_upstreams import ClientUpstreams
from mcpshield.proxy.context import RequestContext
from mcpshield.proxy.jsonrpc import JSONObject
from mcpshield.proxy.protocol import for_downstream, for_upstream

#: Removed in 2026-07-28 or answered locally; never forwarded.
_NOT_FORWARDED = frozenset({"initialize", "server/discover", "ping", "logging/setLevel"})


class Router:
    def __init__(self, upstreams: ClientUpstreams) -> None:
        self.upstreams = upstreams

    def _single_upstream(self) -> str:
        names = self.upstreams.names
        if len(names) != 1:
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                f"M2 gateway supports exactly one enabled upstream (found {len(names)}); "
                "aggregation arrives in M3",
            )
        return names[0]

    async def forward(self, ctx: RequestContext, params: JSONObject | None) -> JSONObject:
        if ctx.method in _NOT_FORWARDED:  # pragma: no cover - session handles these
            raise ShieldError(ShieldErrorCode.INTERNAL_FAIL_CLOSED, f"{ctx.method} is local")
        conn = await self.upstreams.get(self._single_upstream())
        upstream_params = for_upstream(
            params,
            upstream_era=conn.era,
            upstream_version=conn.protocol_version,
            client_capabilities=self.upstreams.client_capabilities,
        )
        result = await conn.request(ctx.method, upstream_params)
        if result.get("resultType") == "input_required" and ctx.era == "legacy":
            # Modern upstream asked for input via MRTR, legacy client can't
            # do MRTR: the cross-era bridge arrives in M3.
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_ERROR,
                "upstream requested user input (MRTR); bridging to legacy clients arrives in M3",
            )
        return for_downstream(result, method=ctx.method, downstream_era=ctx.era)

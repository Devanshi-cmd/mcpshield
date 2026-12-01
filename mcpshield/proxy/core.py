"""The gateway: protocol termination and request dispatch, transport-agnostic.

The gateway *terminates* MCP on both sides. It answers lifecycle messages
(``initialize`` / ``server/discover`` / ``subscriptions/listen``) itself and
forwards everything else through the :class:`Router`, with the security
:class:`Hooks` around it. stdio and HTTP front-ends only move messages.
"""

from __future__ import annotations

import logging
import time
from types import TracebackType
from typing import Self

import anyio
from anyio.abc import TaskGroup

from mcpshield import LEGACY_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS
from mcpshield.config import ShieldConfig
from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.calls import Sealer
from mcpshield.proxy.client_upstreams import ClientUpstreams, Listener, UpstreamPool
from mcpshield.proxy.context import Notify, RequestContext
from mcpshield.proxy.downstream import Downstream
from mcpshield.proxy.hooks import Hooks
from mcpshield.proxy.jsonrpc import JSONObject, JsonRpcError
from mcpshield.proxy.protocol import (
    CLIENT_CAPABILITIES_KEY,
    GATEWAY_INFO,
    SERVER_INFO_KEY,
    SUBSCRIPTION_ID_KEY,
    SUPPORTED_VERSIONS,
    era_of_version,
    gateway_capabilities,
    request_meta,
    requested_version,
)
from mcpshield.proxy.router import Router

log = logging.getLogger(__name__)

#: Answered by the gateway itself; never forwarded.
LOCAL_METHODS = frozenset(
    {"initialize", "server/discover", "ping", "logging/setLevel", "subscriptions/listen"}
)

_LISTEN_KEYS = (
    ("toolsListChanged", "tools"),
    ("promptsListChanged", "prompts"),
    ("resourcesListChanged", "resources"),
)


class Gateway:
    def __init__(self, config: ShieldConfig, hooks: Hooks | None = None) -> None:
        self.config = config
        self.hooks = hooks or Hooks()
        self.sealer = Sealer()
        self.router = Router(self.sealer, self.hooks)
        self._tg: TaskGroup | None = None
        self._pool: UpstreamPool | None = None

    # ------------------------------------------------------------------ lifecycle

    async def __aenter__(self) -> Self:
        self._tg = anyio.create_task_group()
        await self._tg.__aenter__()
        self._pool = UpstreamPool(self.config, self._tg, on_change=self.hooks.on_list_changed)
        self._tg.start_soon(self._pool.reaper)
        self.hooks.attach(self)
        self._tg.start_soon(self.hooks.background)
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> bool | None:
        assert self._tg is not None
        assert self._pool is not None
        self._pool.close_all()
        self._tg.cancel_scope.cancel()
        return await self._tg.__aexit__(exc_type, exc, tb)

    @property
    def task_group(self) -> TaskGroup:
        assert self._tg is not None, "use 'async with Gateway(...)'"
        return self._tg

    @property
    def pool(self) -> UpstreamPool:
        assert self._pool is not None, "use 'async with Gateway(...)'"
        return self._pool

    def upstreams_for(self, identity: str) -> ClientUpstreams:
        return self.pool.for_identity(identity)

    # ------------------------------------------------------------------ requests

    async def handle_request(
        self, down: Downstream, msg: JSONObject, notify: Notify
    ) -> JSONObject | None:
        """Handle one client request; returns the reply, or ``None`` if cancelled."""
        rid = msg["id"]
        method: str = msg["method"]
        params: JSONObject | None = msg.get("params")
        if rid in down.inflight:
            return jsonrpc.error(rid, jsonrpc.INVALID_REQUEST, "duplicate request id in flight")
        started = time.perf_counter()
        ctx: RequestContext | None = None
        reply: JSONObject | None = None
        with anyio.CancelScope() as scope:
            down.inflight[rid] = scope
            try:
                ctx_or_reply = self._context(down, rid, method, params, notify)
                if isinstance(ctx_or_reply, dict):
                    reply = ctx_or_reply
                else:
                    ctx = ctx_or_reply
                    reply = jsonrpc.result(rid, await self._dispatch(ctx, params))
            except ShieldError as e:
                reply = jsonrpc.shield_error(rid, e)
            except JsonRpcError as e:
                reply = {"jsonrpc": "2.0", "id": rid, "error": e.error}
            except Exception:
                # Fail closed: an internal error never turns into a silent allow.
                log.exception("internal error handling %s", method)
                reply = jsonrpc.shield_error(
                    rid, ShieldError(ShieldErrorCode.INTERNAL_FAIL_CLOSED, "internal gateway error")
                )
            finally:
                down.inflight.pop(rid, None)
        if scope.cancelled_caught:
            return None  # cancelled by the client: send nothing further
        assert reply is not None
        if ctx is not None:
            try:
                await self.hooks.on_response(ctx, reply, (time.perf_counter() - started) * 1000)
            except Exception:
                log.exception("response hook failed")
        return reply

    def _context(
        self,
        down: Downstream,
        rid: jsonrpc.RequestId,
        method: str,
        params: JSONObject | None,
        notify: Notify,
    ) -> RequestContext | JSONObject:
        """Work out which era this request is in; return an error reply if invalid."""

        def ctx(era: str, version: str, caps: JSONObject) -> RequestContext:
            return RequestContext(
                identity=down.identity,
                era="modern" if era == "modern" else "legacy",
                protocol_version=version,
                client_capabilities=caps,
                request_id=rid,
                method=method,
                downstream=down,
                upstreams=self.upstreams_for(down.identity),
                notify=notify,
                conversation=down.conversation,
                transport=down.transport,
            )

        if method == "initialize":
            return ctx("legacy", "", {})
        version = requested_version(params)
        if version is not None:
            if era_of_version(version) != "modern":
                # legacy versions are negotiated via initialize, not _meta
                return jsonrpc.error(
                    rid,
                    jsonrpc.UNSUPPORTED_PROTOCOL_VERSION,
                    "Unsupported protocol version",
                    {"supported": list(MODERN_PROTOCOL_VERSIONS), "requested": version},
                )
            caps = request_meta(params).get(CLIENT_CAPABILITIES_KEY)
            if not isinstance(caps, dict):
                return jsonrpc.error(
                    rid, jsonrpc.INVALID_PARAMS, f"missing _meta['{CLIENT_CAPABILITIES_KEY}']"
                )
            return ctx("modern", version, caps)
        if down.legacy_version is not None:
            return ctx("legacy", down.legacy_version, down.legacy_capabilities)
        if method == "ping":
            return ctx("legacy", "", {})
        return jsonrpc.error(
            rid,
            jsonrpc.INVALID_PARAMS,
            "missing _meta protocol version (and no initialize handshake on this connection)",
            {"supported": list(SUPPORTED_VERSIONS)},
        )

    async def _dispatch(self, ctx: RequestContext, params: JSONObject | None) -> JSONObject:
        method = ctx.method
        if method == "initialize":
            return await self._initialize(ctx, params or {})
        if method == "server/discover":
            return await self._discover(ctx)
        if method in ("ping", "logging/setLevel"):
            return {}  # logging is deprecated; upstream logs go to the audit log
        if method == "subscriptions/listen":
            if ctx.era != "modern":
                raise JsonRpcError.of(jsonrpc.METHOD_NOT_FOUND, "Method not found: " + method)
            return await self._listen(ctx, params or {})

        await self.hooks.on_request(ctx, params)
        if ctx.downstream.slots.value == 0:
            raise ShieldError(
                ShieldErrorCode.RATE_LIMITED,
                "too many concurrent requests "
                f"(limit {self.config.limits.max_in_flight_per_client})",
                data={"retryAfterMs": 100},
            )
        async with ctx.downstream.slots:
            return await self.router.forward(ctx, params)

    async def _capabilities(self, ctx: RequestContext) -> JSONObject:
        conns = await ctx.upstreams.connect_all()
        caps = [c.server_capabilities for c in conns.values() if not isinstance(c, ShieldError)]
        return gateway_capabilities(caps)

    async def _initialize(self, ctx: RequestContext, params: JSONObject) -> JSONObject:
        down = ctx.downstream
        requested = params.get("protocolVersion")
        if requested in LEGACY_PROTOCOL_VERSIONS:
            version = str(requested)
        else:
            # Spec: answer with a version we support; the client decides if it can use it.
            version = LEGACY_PROTOCOL_VERSIONS[0]
        caps = params.get("capabilities")
        down.legacy_capabilities = caps if isinstance(caps, dict) else {}
        down.legacy_version = version
        down.initialized_legacy()
        return {
            "protocolVersion": version,
            "capabilities": await self._capabilities(ctx),
            "serverInfo": GATEWAY_INFO,
            # Upstream `instructions` are untrusted text that would go straight
            # into the model's context; the gateway never relays them.
        }

    async def _discover(self, ctx: RequestContext) -> JSONObject:
        return {
            "resultType": "complete",
            "supportedVersions": list(MODERN_PROTOCOL_VERSIONS),
            "capabilities": await self._capabilities(ctx),
            "_meta": {SERVER_INFO_KEY: GATEWAY_INFO},
            "ttlMs": 0,
            "cacheScope": "private",
        }

    async def _listen(self, ctx: RequestContext, params: JSONObject) -> JSONObject:
        """Serve a modern client's ``subscriptions/listen`` stream until it is cancelled."""
        requested = params.get("notifications")
        if not isinstance(requested, dict):
            raise JsonRpcError.of(jsonrpc.INVALID_PARAMS, "params.notifications must be an object")
        honored = {key: True for key, _ in _LISTEN_KEYS if requested.get(key) is True}
        kinds = frozenset(kind for key, kind in _LISTEN_KEYS if key in honored)
        meta = {SUBSCRIPTION_ID_KEY: ctx.request_id}
        # resourceSubscriptions are not offered (resources.subscribe is not advertised).
        await ctx.notify(
            jsonrpc.notification(
                "notifications/subscriptions/acknowledged",
                {"notifications": honored, "_meta": meta},
            )
        )

        async def deliver(kind: str) -> None:
            await ctx.notify(
                jsonrpc.notification(f"notifications/{kind}/list_changed", {"_meta": meta})
            )

        listener = Listener(kinds, deliver)
        ctx.upstreams.listeners.add(listener)
        try:
            await ctx.upstreams.connect_all()  # so upstream change notifications flow
            await anyio.sleep_forever()
        finally:
            ctx.upstreams.listeners.discard(listener)
        raise AssertionError("unreachable")  # pragma: no cover

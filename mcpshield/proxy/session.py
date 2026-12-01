"""The gateway as seen by one downstream client connection.

The gateway *terminates* MCP on both sides: it answers lifecycle messages
(``initialize``/``server/discover``/``ping``) itself, and forwards everything
else through the :class:`Router`. Every downstream request runs in its own
task so slow tool calls don't block others, and can be cancelled.
"""

from __future__ import annotations

import logging

import anyio
from anyio.abc import TaskGroup

from mcpshield import LEGACY_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS
from mcpshield.config import ShieldConfig
from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.client_upstreams import ClientUpstreams
from mcpshield.proxy.context import RequestContext
from mcpshield.proxy.jsonrpc import JSONObject, MessageTooLarge, RequestId
from mcpshield.proxy.protocol import (
    CLIENT_CAPABILITIES_KEY,
    GATEWAY_INFO,
    SERVER_INFO_KEY,
    SUPPORTED_VERSIONS,
    era_of_version,
    merge_capabilities,
    request_meta,
    requested_version,
)
from mcpshield.proxy.router import Router
from mcpshield.proxy.transports import MessageTransport, ProtocolViolation, TransportClosed
from mcpshield.proxy.upstream import UpstreamRPCError

log = logging.getLogger(__name__)


class DownstreamSession:
    def __init__(
        self,
        transport: MessageTransport,
        identity: str,
        config: ShieldConfig,
    ) -> None:
        self.transport = transport
        self.identity = identity
        self.config = config
        # Legacy handshake state for this connection (modern requests ignore it).
        self.legacy_version: str | None = None
        self.legacy_capabilities: JSONObject = {}
        self._inflight: dict[RequestId, anyio.CancelScope] = {}
        self._slots = anyio.Semaphore(config.limits.max_in_flight_per_client)
        self.upstreams: ClientUpstreams | None = None
        self.router: Router | None = None

    # ------------------------------------------------------------------ main loop

    async def run(self) -> None:
        async with anyio.create_task_group() as tg:
            self.upstreams = ClientUpstreams(
                self.identity,
                self.config,
                tg,
                on_notification=self._on_upstream_notification,
            )
            self.router = Router(self.upstreams)
            try:
                await self._serve(tg)
            finally:
                self.upstreams.close_all()
                tg.cancel_scope.cancel()

    async def _serve(self, tg: TaskGroup) -> None:
        while True:
            try:
                msg = await self.transport.receive()
            except TransportClosed:
                log.info("downstream %s disconnected", self.identity)
                return
            except MessageTooLarge as e:
                await self._send(
                    jsonrpc.shield_error(
                        None, ShieldError(ShieldErrorCode.MESSAGE_TOO_LARGE, str(e))
                    )
                )
                continue
            except ProtocolViolation as e:
                await self._send(jsonrpc.error(None, jsonrpc.PARSE_ERROR, str(e)))
                continue

            kind = jsonrpc.classify(msg)
            if kind == "request":
                assert isinstance(msg, dict)
                tg.start_soon(self._handle_request, msg)
            elif kind == "notification":
                assert isinstance(msg, dict)
                await self._handle_notification(msg)
            elif kind == "response":
                # Replies to server-initiated requests: relayed from M3 on.
                log.debug("downstream response %r ignored (no relayed request)", msg)
            else:
                rid = msg.get("id") if isinstance(msg, dict) else None
                if isinstance(rid, bool) or not isinstance(rid, str | int):
                    rid = None
                await self._send(
                    jsonrpc.error(rid, jsonrpc.INVALID_REQUEST, "invalid JSON-RPC message")
                )

    async def _send(self, msg: JSONObject) -> None:
        try:
            await self.transport.send(msg)
        except MessageTooLarge as e:
            rid = msg.get("id")
            if rid is not None:
                await self.transport.send(
                    jsonrpc.shield_error(
                        rid, ShieldError(ShieldErrorCode.MESSAGE_TOO_LARGE, str(e))
                    )
                )
        except TransportClosed:
            pass

    # ------------------------------------------------------------------ requests

    async def _handle_request(self, msg: JSONObject) -> None:
        rid: RequestId = msg["id"]
        method: str = msg["method"]
        params: JSONObject | None = msg.get("params")
        if rid in self._inflight:
            await self._send(
                jsonrpc.error(rid, jsonrpc.INVALID_REQUEST, "duplicate request id in flight")
            )
            return
        reply: JSONObject | None = None
        with anyio.CancelScope() as scope:
            self._inflight[rid] = scope
            try:
                reply = await self._dispatch(rid, method, params)
            except ShieldError as e:
                reply = jsonrpc.shield_error(rid, e)
            except UpstreamRPCError as e:
                reply = {"jsonrpc": "2.0", "id": rid, "error": e.error}  # relayed as-is
            except Exception:
                # Fail closed: an internal error never turns into a silent allow.
                log.exception("internal error handling %s", method)
                reply = jsonrpc.shield_error(
                    rid, ShieldError(ShieldErrorCode.INTERNAL_FAIL_CLOSED, "internal gateway error")
                )
            finally:
                self._inflight.pop(rid, None)
        if scope.cancelled_caught:
            return  # cancelled by the client: spec says send nothing further
        if reply is not None:
            await self._send(reply)

    async def _dispatch(
        self, rid: RequestId, method: str, params: JSONObject | None
    ) -> JSONObject | None:
        ctx_or_error = self._context(rid, method, params)
        if isinstance(ctx_or_error, dict):
            return ctx_or_error
        ctx = ctx_or_error

        if method == "initialize":
            return jsonrpc.result(rid, await self._initialize(params or {}))
        if method == "server/discover":
            return jsonrpc.result(rid, await self._discover())
        if method == "ping":
            return jsonrpc.result(rid, {})
        if method == "logging/setLevel":
            return jsonrpc.result(rid, {})  # deprecated; upstream logs go to the audit log

        if self._slots.value == 0:
            raise ShieldError(
                ShieldErrorCode.RATE_LIMITED,
                "too many concurrent requests "
                f"(limit {self.config.limits.max_in_flight_per_client})",
                data={"retryAfterMs": 100},
            )
        async with self._slots:
            assert self.router is not None
            res = await self.router.forward(ctx, params)
        return jsonrpc.result(rid, res)

    def _context(
        self, rid: RequestId, method: str, params: JSONObject | None
    ) -> RequestContext | JSONObject:
        """Work out which era this request is in; return an error reply if invalid."""
        if method == "initialize":
            return RequestContext(self.identity, "legacy", "", {}, rid, method)
        version = requested_version(params)
        if version is not None:
            era = era_of_version(version)
            if era != "modern":  # legacy versions are negotiated via initialize, not _meta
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
            return RequestContext(self.identity, "modern", version, caps, rid, method)
        if self.legacy_version is not None:
            return RequestContext(
                self.identity, "legacy", self.legacy_version, self.legacy_capabilities, rid, method
            )
        if method == "ping":
            return RequestContext(self.identity, "legacy", "", {}, rid, method)
        return jsonrpc.error(
            rid,
            jsonrpc.INVALID_PARAMS,
            "missing _meta protocol version (and no initialize handshake on this connection)",
            {"supported": list(SUPPORTED_VERSIONS)},
        )

    async def _upstream_capabilities(self) -> JSONObject:
        assert self.upstreams is not None
        conns = await self.upstreams.connect_all()
        caps = [c.server_capabilities for c in conns.values() if not isinstance(c, ShieldError)]
        merged = merge_capabilities(caps)
        # Even if every upstream is down right now, advertise tools so the client
        # keeps the gateway registered and gets explicit errors per call.
        merged.setdefault("tools", {})
        return merged

    async def _initialize(self, params: JSONObject) -> JSONObject:
        requested = params.get("protocolVersion")
        if requested in LEGACY_PROTOCOL_VERSIONS:
            version = str(requested)
        else:
            # Spec: answer with a version we support; the client decides if it can use it.
            version = LEGACY_PROTOCOL_VERSIONS[0]
        caps = params.get("capabilities")
        self.legacy_capabilities = caps if isinstance(caps, dict) else {}
        self.legacy_version = version
        return {
            "protocolVersion": version,
            "capabilities": await self._upstream_capabilities(),
            "serverInfo": GATEWAY_INFO,
            # Upstream `instructions` are untrusted text that would go straight
            # into the model's context; they are dropped until the detectors
            # (M5) can vet them.
        }

    async def _discover(self) -> JSONObject:
        return {
            "resultType": "complete",
            "supportedVersions": list(MODERN_PROTOCOL_VERSIONS),
            "capabilities": await self._upstream_capabilities(),
            "_meta": {SERVER_INFO_KEY: GATEWAY_INFO},
            "ttlMs": 0,
            "cacheScope": "private",
        }

    # ------------------------------------------------------------------ notifications

    async def _handle_notification(self, msg: JSONObject) -> None:
        method = msg["method"]
        params = msg.get("params") or {}
        if method == "notifications/cancelled":
            rid = params.get("requestId")
            scope = self._inflight.get(rid) if isinstance(rid, str | int) else None
            if scope is not None:
                scope.cancel()  # the router's finally-block cancels upstream too
        elif method == "notifications/initialized":
            pass
        else:
            log.debug("downstream notification %s ignored", method)

    async def _on_upstream_notification(self, msg: JSONObject) -> None:
        """Relay request-scoped upstream notifications to this client.

        Upstream connections are per-client, so progress tokens can't collide
        between clients and are forwarded unchanged.
        """
        method = msg["method"]
        if method in ("notifications/progress", "notifications/message"):
            await self._send(msg)
        elif method.endswith("/list_changed") or method == "notifications/resources/updated":
            # Legacy clients receive pushes directly; modern clients need a
            # subscriptions/listen stream (M3). Re-checking for rug pulls: M5.
            if self.legacy_version is not None:
                await self._send(msg)
        else:
            log.debug("upstream notification %s not relayed", method)

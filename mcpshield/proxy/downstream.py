"""A client-facing endpoint: a stdio connection, a legacy HTTP session, or
a single modern HTTP exchange."""

from __future__ import annotations

import itertools
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import anyio

from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.jsonrpc import JSONObject, JsonRpcError, RequestId

if TYPE_CHECKING:
    from mcpshield.proxy.client_upstreams import Listener
    from mcpshield.proxy.core import Gateway

Send = Callable[[JSONObject], Awaitable[None]]


@dataclass
class _Waiter:
    done: anyio.Event = field(default_factory=anyio.Event)
    response: JSONObject | None = None


class Downstream:
    #: "stdio" | "http"
    transport = "stdio"
    #: Can the gateway send this client unsolicited messages (legacy
    #: list_changed pushes)? stdio: yes; legacy HTTP: via the GET stream.
    can_push = False

    def __init__(self, gateway: Gateway, identity: str, conversation: str) -> None:
        self.gateway = gateway
        self.identity = identity
        self.conversation = conversation
        # Legacy handshake state (modern requests ignore it).
        self.legacy_version: str | None = None
        self.legacy_capabilities: JSONObject = {}
        self.inflight: dict[RequestId, anyio.CancelScope] = {}
        self.slots = anyio.Semaphore(gateway.config.limits.max_in_flight_per_client)
        self._waiters: dict[str, _Waiter] = {}
        self._ids = itertools.count(1)
        self._listener: Listener | None = None

    async def push(self, msg: JSONObject) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    async def client_request(
        self, method: str, params: JSONObject | None, send: Send
    ) -> JSONObject:
        """Send a request to a *legacy* client (via ``send``) and await its result."""
        rid = f"mcpshield-{next(self._ids)}"
        waiter = _Waiter()
        self._waiters[rid] = waiter
        timeout = self.gateway.config.limits.request_timeout_s
        try:
            await send(jsonrpc.request(rid, method, params))
            with anyio.move_on_after(timeout):
                await waiter.done.wait()
        finally:
            self._waiters.pop(rid, None)
        resp = waiter.response
        if resp is None:
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_TIMEOUT,
                f"client did not answer {method} within {timeout:g}s",
            )
        if "error" in resp:
            err = resp["error"]
            raise JsonRpcError(
                err if isinstance(err, dict) else {"code": -32603, "message": "error"}
            )
        result = resp.get("result")
        if not isinstance(result, dict):
            raise JsonRpcError.of(jsonrpc.INVALID_REQUEST, "client returned a non-object result")
        return result

    def deliver_response(self, msg: JSONObject) -> bool:
        waiter = self._waiters.get(str(msg.get("id")))
        if waiter is None:
            return False
        waiter.response = msg
        waiter.done.set()
        return True

    def cancel(self, rid: object) -> None:
        scope = self.inflight.get(rid) if isinstance(rid, str | int) else None
        if scope is not None:
            scope.cancel()  # the router cancels the upstream call too

    def initialized_legacy(self) -> None:
        """A legacy client finished ``initialize``: push list_changed to it."""
        if not self.can_push or self._listener is not None:
            return
        from mcpshield.proxy.client_upstreams import Listener

        async def deliver(kind: str) -> None:
            await self.push(jsonrpc.notification(f"notifications/{kind}/list_changed"))

        self._listener = Listener(frozenset({"tools", "prompts", "resources"}), deliver)
        self.gateway.upstreams_for(self.identity).listeners.add(self._listener)

    def close(self) -> None:
        if self._listener is not None:
            self.gateway.upstreams_for(self.identity).listeners.discard(self._listener)
            self._listener = None
        for scope in self.inflight.values():
            scope.cancel()

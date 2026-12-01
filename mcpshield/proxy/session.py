"""A downstream client connected over stdio (or any message transport).

Reads messages, runs each request in its own task (so slow calls don't block
others and can be cancelled), and writes replies. Both protocol eras may use
the same connection.
"""

from __future__ import annotations

import logging

import anyio
from anyio.abc import TaskGroup

from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.core import Gateway
from mcpshield.proxy.downstream import Downstream
from mcpshield.proxy.jsonrpc import JSONObject, MessageTooLarge
from mcpshield.proxy.transports import MessageTransport, ProtocolViolation, TransportClosed

log = logging.getLogger(__name__)


class StdioConnection(Downstream):
    transport = "stdio"
    can_push = True

    def __init__(self, gateway: Gateway, transport: MessageTransport, identity: str) -> None:
        super().__init__(gateway, identity, conversation=f"stdio:{identity}:{id(self):x}")
        self._transport = transport

    async def push(self, msg: JSONObject) -> None:
        await self._send(msg)

    async def run(self) -> None:
        try:
            async with anyio.create_task_group() as tg:
                await self._serve(tg)
                tg.cancel_scope.cancel()
        finally:
            self.close()

    async def _serve(self, tg: TaskGroup) -> None:
        while True:
            try:
                msg = await self._transport.receive()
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
                self._handle_notification(msg)
            elif kind == "response":
                assert isinstance(msg, dict)
                if not self.deliver_response(msg):
                    log.debug("downstream response for unknown id %r ignored", msg.get("id"))
            else:
                rid = msg.get("id") if isinstance(msg, dict) else None
                if isinstance(rid, bool) or not isinstance(rid, str | int):
                    rid = None
                await self._send(
                    jsonrpc.error(rid, jsonrpc.INVALID_REQUEST, "invalid JSON-RPC message")
                )

    async def _handle_request(self, msg: JSONObject) -> None:
        reply = await self.gateway.handle_request(self, msg, self._send)
        if reply is not None:
            await self._send(reply)

    def _handle_notification(self, msg: JSONObject) -> None:
        method = msg["method"]
        params = msg.get("params") or {}
        if method == "notifications/cancelled":
            self.cancel(params.get("requestId"))
        elif method != "notifications/initialized":
            log.debug("downstream notification %s ignored", method)

    async def _send(self, msg: JSONObject) -> None:
        try:
            await self._transport.send(msg)
        except MessageTooLarge as e:
            rid = msg.get("id")
            if rid is not None and ("result" in msg or "error" in msg):
                await self._transport.send(
                    jsonrpc.shield_error(
                        rid, ShieldError(ShieldErrorCode.MESSAGE_TOO_LARGE, str(e))
                    )
                )
        except TransportClosed:
            pass

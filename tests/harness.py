"""Test harness: drive a DownstreamSession through in-memory streams."""

from __future__ import annotations

import itertools
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream

from mcpshield.config import ShieldConfig, parse_config
from mcpshield.proxy.jsonrpc import JSONObject
from mcpshield.proxy.session import DownstreamSession
from mcpshield.proxy.transports import TransportClosed

FIXTURES = Path(__file__).parent / "fixtures"
MODERN_META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}


class MemoryTransport:
    def __init__(
        self, rx: MemoryObjectReceiveStream[object], tx: MemoryObjectSendStream[JSONObject]
    ) -> None:
        self._rx, self._tx = rx, tx

    async def send(self, msg: JSONObject) -> None:
        await self._tx.send(msg)

    async def receive(self) -> object:
        try:
            return await self._rx.receive()
        except (anyio.EndOfStream, anyio.ClosedResourceError):
            raise TransportClosed("closed") from None

    async def aclose(self) -> None:
        await self._tx.aclose()


class TestClient:
    """A minimal JSON-RPC client talking to the session under test."""

    def __init__(
        self, tx: MemoryObjectSendStream[object], rx: MemoryObjectReceiveStream[JSONObject]
    ) -> None:
        self._tx, self._rx = tx, rx
        self._ids = itertools.count(1)
        self.responses: dict[Any, JSONObject] = {}
        self.notifications: list[JSONObject] = []
        self._arrived = anyio.Event()

    async def pump(self) -> None:
        async for msg in self._rx:
            if "id" in msg and "method" not in msg:
                self.responses[msg.get("id")] = msg
            else:
                self.notifications.append(msg)
            self._arrived.set()
            self._arrived = anyio.Event()

    async def send(self, msg: object) -> None:
        await self._tx.send(msg)

    async def wait_response(self, rid: Any, timeout: float = 15) -> JSONObject:
        with anyio.fail_after(timeout):
            while rid not in self.responses:
                await self._arrived.wait()
        return self.responses.pop(rid)

    async def request(
        self, method: str, params: JSONObject | None = None, *, rid: Any = None, timeout: float = 15
    ) -> JSONObject:
        rid = next(self._ids) if rid is None else rid
        msg: JSONObject = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        await self.send(msg)
        return await self.wait_response(rid, timeout)

    async def notify(self, method: str, params: JSONObject | None = None) -> None:
        msg: JSONObject = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        await self.send(msg)

    async def legacy_init(self) -> JSONObject:
        resp = await self.request(
            "initialize",
            {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t"}},
        )
        await self.notify("notifications/initialized")
        return resp

    async def modern(self, method: str, params: JSONObject | None = None, **kw: Any) -> JSONObject:
        p = dict(params or {})
        p["_meta"] = {**MODERN_META, **p.get("_meta", {})}
        return await self.request(method, p, **kw)


def fixture_config(era: str = "dual", **overrides: Any) -> ShieldConfig:
    up: dict[str, Any] = {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(FIXTURES / "raw_server.py"), era],
        "inherit_env": ["PATH"],
    }
    limits = overrides.pop("limits", {})
    up.update(overrides)
    return parse_config({"upstreams": {"fx": up}, "limits": limits}, environ={})


@asynccontextmanager
async def running_gateway(config: ShieldConfig) -> AsyncIterator[TestClient]:
    to_gw_tx, to_gw_rx = anyio.create_memory_object_stream[object](100)
    from_gw_tx, from_gw_rx = anyio.create_memory_object_stream[JSONObject](100)
    session = DownstreamSession(MemoryTransport(to_gw_rx, from_gw_tx), "tester", config)
    client = TestClient(to_gw_tx, from_gw_rx)
    session_done = anyio.Event()

    async def run_session() -> None:
        try:
            await session.run()
        finally:
            session_done.set()

    async with anyio.create_task_group() as tg:
        tg.start_soon(run_session)
        tg.start_soon(client.pump)
        try:
            yield client
        finally:
            # Client disconnects -> session ends -> its upstream processes are closed.
            await to_gw_tx.aclose()
            with anyio.fail_after(15):
                await session_done.wait()
            tg.cancel_scope.cancel()

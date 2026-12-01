"""The set of upstream connections belonging to one client identity.

Decision (see docs/DESIGN.md): connections are **never shared between
clients**. Each identity gets its own processes/connections, created lazily on
first use and restarted lazily after a crash, so one client can't observe or
disturb another's upstream state, and a crash only affects its owner.
"""

from __future__ import annotations

import logging

import anyio
from anyio.abc import TaskGroup

from mcpshield.config import ShieldConfig
from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy.jsonrpc import JSONObject
from mcpshield.proxy.upstream import NotificationHandler, ServerRequestHandler, UpstreamConnection

log = logging.getLogger(__name__)


class ClientUpstreams:
    def __init__(
        self,
        identity: str,
        config: ShieldConfig,
        tg: TaskGroup,
        *,
        on_notification: NotificationHandler | None = None,
        on_server_request: ServerRequestHandler | None = None,
    ) -> None:
        self.identity = identity
        self.config = config
        self._tg = tg
        self._on_notification = on_notification
        self._on_server_request = on_server_request
        self._conns: dict[str, UpstreamConnection] = {}
        self._locks: dict[str, anyio.Lock] = {}
        #: Capabilities we declare to upstreams. Server-initiated requests are
        #: relayed from M3, so until then we declare none.
        self.client_capabilities: JSONObject = {}

    @property
    def names(self) -> list[str]:
        return sorted(n for n, u in self.config.upstreams.items() if u.enabled)

    async def get(self, name: str) -> UpstreamConnection:
        """Return a live connection to ``name``, connecting (or reconnecting) if needed."""
        cfg = self.config.upstreams.get(name)
        if cfg is None or not cfg.enabled:
            raise ShieldError(ShieldErrorCode.UNKNOWN_TOOL, f"unknown upstream '{name}'")
        lock = self._locks.setdefault(name, anyio.Lock())
        async with lock:  # one connect attempt at a time per upstream
            conn = self._conns.get(name)
            if conn is not None and conn.alive:
                return conn
            conn = UpstreamConnection(
                name,
                cfg,
                self.config.limits,
                client_capabilities=self.client_capabilities,
                on_notification=self._on_notification,
                on_server_request=self._on_server_request,
            )
            log.info("client %s: connecting upstream %s", self.identity, name)
            await self._tg.start(conn.run)  # raises ShieldError if it can't start
            log.info(
                "client %s: upstream %s connected (%s era, protocol %s)",
                self.identity,
                name,
                conn.era,
                conn.protocol_version,
            )
            self._conns[name] = conn
            return conn

    async def connect_all(self) -> dict[str, UpstreamConnection | ShieldError]:
        """Connect every enabled upstream concurrently; failures are returned, not raised."""
        results: dict[str, UpstreamConnection | ShieldError] = {}

        async def one(name: str) -> None:
            try:
                results[name] = await self.get(name)
            except ShieldError as e:
                log.warning("client %s: upstream %s unavailable: %s", self.identity, name, e.reason)
                results[name] = e

        async with anyio.create_task_group() as tg:
            for name in self.names:
                tg.start_soon(one, name)
        return results

    def close_all(self) -> None:
        for conn in self._conns.values():
            conn.close("client disconnected")

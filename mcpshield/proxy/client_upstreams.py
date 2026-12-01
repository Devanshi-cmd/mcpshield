"""Upstream connections, catalogs and listeners belonging to one client identity.

Decision (see docs/DESIGN.md): connections are **never shared between
clients**. Each identity gets its own processes/connections, created lazily on
first use, restarted lazily after a crash (behind a circuit breaker), and
closed when idle, so one client can't observe or disturb another's upstream
state, and a crash only affects its owner.
"""

from __future__ import annotations

import functools
import itertools
import logging
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import anyio
from anyio.abc import TaskGroup

from mcpshield.config import ShieldConfig
from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.calls import Parked, UpstreamCall
from mcpshield.proxy.catalog import (
    CHANGE_NOTIFICATIONS,
    LIST_METHODS,
    Catalog,
    Kind,
)
from mcpshield.proxy.jsonrpc import JSONObject
from mcpshield.proxy.protocol import for_upstream
from mcpshield.proxy.upstream import UpstreamConnection

log = logging.getLogger(__name__)

#: Capabilities the gateway declares to upstreams on behalf of its clients.
#: ``roots`` is deliberately absent: answering ``roots/list`` with a client's
#: workspace roots can silently *widen* what a server lets itself touch (the
#: reference filesystem server replaces its allowed directories with them).
BRIDGEABLE_CAPABILITIES = ("elicitation", "sampling")
LEGACY_DECLARED_CAPABILITIES: JSONObject = {"elicitation": {"form": {}, "url": {}}, "sampling": {}}

ChangeKind = str  # "tools" | "prompts" | "resources"


@dataclass(eq=False)
class Listener:
    """Someone to tell when an aggregated list changes."""

    kinds: frozenset[ChangeKind]
    deliver: Callable[[ChangeKind], Awaitable[None]]


@dataclass
class Breaker:
    threshold: int
    cooldown_s: float
    failures: int = 0
    open_until: float = 0.0

    def check(self, name: str) -> None:
        wait = self.open_until - time.monotonic()
        if wait > 0:
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                f"upstream '{name}' is failing repeatedly; circuit open, retry in {wait:.0f}s",
                data={"retryAfterMs": int(wait * 1000)},
            )

    def failure(self) -> None:
        self.failures += 1
        if self.failures >= self.threshold:
            backoff = self.cooldown_s * 2 ** (self.failures - self.threshold)
            self.open_until = time.monotonic() + min(backoff, 600.0)

    def success(self) -> None:
        self.failures = 0
        self.open_until = 0.0


@dataclass
class _Progress:
    original_token: str | int
    notify: Callable[[JSONObject], Awaitable[None]]


@dataclass
class _UpstreamState:
    conn: UpstreamConnection | None = None
    lock: anyio.Lock = field(default_factory=anyio.Lock)
    catalog: Catalog = field(default_factory=Catalog)
    last_used: float = field(default_factory=time.monotonic)
    calls: list[UpstreamCall] = field(default_factory=list)


#: Hook run when an upstream's list changed, *before* clients are told
#: (rug-pull re-check in M5). ``(client upstreams, upstream name, kinds)``.
ChangeHook = Callable[["ClientUpstreams", str, tuple[Kind, ...]], Awaitable[None]]


class ClientUpstreams:
    def __init__(
        self,
        identity: str,
        config: ShieldConfig,
        tg: TaskGroup,
        *,
        on_change: ChangeHook | None = None,
    ) -> None:
        self.identity = identity
        self.config = config
        self._tg = tg
        self._on_change = on_change
        self._state: dict[str, _UpstreamState] = {
            n: _UpstreamState() for n, u in config.upstreams.items() if u.enabled
        }
        self._breakers: dict[str, Breaker] = {
            n: Breaker(config.limits.breaker_threshold, config.limits.breaker_cooldown_s)
            for n in self._state
        }
        self.listeners: set[Listener] = set()
        self.parked: dict[str, Parked] = {}
        self._progress: dict[str, _Progress] = {}
        self._progress_ids = itertools.count(1)

    @property
    def names(self) -> list[str]:
        return sorted(self._state)

    def has(self, name: str) -> bool:
        return name in self._state

    def catalog(self, name: str) -> Catalog:
        return self._state[name].catalog

    # ------------------------------------------------------------------ connections

    async def get(self, name: str) -> UpstreamConnection:
        """Return a live connection to ``name``, connecting (or reconnecting) if needed."""
        st = self._state.get(name)
        if st is None:
            raise ShieldError(ShieldErrorCode.UNKNOWN_TOOL, f"unknown upstream '{name}'")
        breaker = self._breakers[name]
        async with st.lock:  # one connect attempt at a time per upstream
            st.last_used = time.monotonic()
            conn = st.conn
            if conn is not None and conn.alive:
                return conn
            if conn is not None and conn.close_reason not in _EXPECTED_CLOSES:
                breaker.failure()  # it crashed since we last looked
            st.conn = None
            st.catalog.invalidate()
            breaker.check(name)
            cfg = self.config.upstreams[name]
            conn = UpstreamConnection(
                name,
                cfg,
                self.config.limits,
                client_capabilities=LEGACY_DECLARED_CAPABILITIES,
                on_notification=functools.partial(self._upstream_notification, name),
                on_server_request=functools.partial(self._upstream_server_request, name),
            )
            log.info("client %s: connecting upstream %s", self.identity, name)
            try:
                await self._tg.start(conn.run)
            except ShieldError:
                breaker.failure()
                raise
            log.info(
                "client %s: upstream %s connected (%s era, protocol %s)",
                self.identity,
                name,
                conn.era,
                conn.protocol_version,
            )
            st.conn = conn
            if conn.era == "modern":
                self._tg.start_soon(self._upstream_listen, name, conn)
            return conn

    def health(self) -> list[dict[str, object]]:
        """A snapshot for the dashboard (one entry per configured upstream)."""
        now = time.monotonic()
        out: list[dict[str, object]] = []
        for name, st in sorted(self._state.items()):
            conn = st.conn
            b = self._breakers[name]
            if b.open_until > now:
                status = "circuit-open"
            elif conn is not None and conn.alive:
                status = "up"
            elif conn is None:
                status = "idle"
            else:
                status = "down"
            out.append(
                {
                    "upstream": name,
                    "status": status,
                    "era": conn.era if conn is not None else None,
                    "protocol": conn.protocol_version if conn is not None else None,
                    "transport": self.config.upstreams[name].transport,
                    "failures": b.failures,
                    "last_error": conn.close_reason
                    if conn is not None and not conn.alive
                    else None,
                    "in_flight": len([c for c in st.calls if not c.finished]),
                    "tools": len(st.catalog.lists["tools"] or []),
                }
            )
        return out

    def record_success(self, name: str) -> None:
        self._breakers[name].success()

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

    def close_all(self, reason: str = "client disconnected") -> None:
        for st in self._state.values():
            if st.conn is not None:
                st.conn.close(reason)
        for p in self.parked.values():
            p.call.cancel()
        self.parked.clear()

    def reap_idle(self, now: float) -> None:
        for name, st in self._state.items():
            idle = self.config.upstreams[name].idle_timeout_s
            if (
                st.conn is not None
                and st.conn.alive
                and not st.calls
                and not self.listeners  # someone is waiting for change notifications
                and now - st.last_used > idle
            ):
                log.info("client %s: closing idle upstream %s", self.identity, name)
                st.conn.close("idle")
        for pid, p in list(self.parked.items()):
            if p.expires < now:
                log.info("client %s: parked call on %s expired", self.identity, p.upstream)
                p.slot.answer(
                    jsonrpc.error(
                        p.slot.request["id"], -32603, "client did not provide input in time"
                    )
                )
                del self.parked[pid]

    # ------------------------------------------------------------------ lists

    async def fetch_list(self, name: str, kind: Kind, *, refresh: bool = False) -> list[JSONObject]:
        """Collect an upstream's complete list (all pages), cached until it changes."""
        st = self._state[name]
        cached = st.catalog.lists[kind]
        if cached is not None and not refresh:
            return cached
        conn = await self.get(name)
        method, key, capability = LIST_METHODS[kind]
        if capability not in conn.server_capabilities:
            st.catalog.lists[kind] = []
            return []
        limits = self.config.limits
        items: list[JSONObject] = []
        cursor: str | None = None
        for _ in range(limits.max_list_pages):
            params: JSONObject = {"cursor": cursor} if cursor else {}
            res = await self.request(conn, method, params or None, {})
            page = res.get(key)
            if isinstance(page, list):
                items.extend(i for i in page if isinstance(i, dict))
            nxt = res.get("nextCursor")
            if not isinstance(nxt, str) or not nxt or len(items) >= limits.max_list_items:
                break
            cursor = nxt
        items = items[: limits.max_list_items]
        st.catalog.lists[kind] = items
        if kind == "tools" and conn.http is not None:
            from mcp.shared.inbound import x_mcp_header_map

            conn.http.tool_header_maps = {
                str(t.get("name")): x_mcp_header_map(t.get("inputSchema")) for t in items
            }
        return items

    async def request(
        self,
        conn: UpstreamConnection,
        method: str,
        params: JSONObject | None,
        client_capabilities: JSONObject,
        *,
        timeout_s: float | None = None,
    ) -> JSONObject:
        """One plain request/response to an upstream, with per-hop ``_meta`` applied."""
        up = for_upstream(
            params,
            upstream_era=conn.era,
            upstream_version=conn.protocol_version,
            client_capabilities=bridgeable(client_capabilities),
        )
        self._state[conn.name].last_used = time.monotonic()
        res = await conn.request(method, up, timeout_s=timeout_s)
        self.record_success(conn.name)
        return res

    # ------------------------------------------------------------------ calls

    def start_call(
        self, conn: UpstreamConnection, method: str, params: JSONObject | None
    ) -> UpstreamCall:
        call = UpstreamCall(conn, method, params)
        st = self._state[conn.name]
        st.calls.append(call)
        st.last_used = time.monotonic()

        async def run() -> None:
            try:
                await call.run()
            finally:
                if call in st.calls:
                    st.calls.remove(call)
                st.last_used = time.monotonic()

        self._tg.start_soon(run)
        return call

    def register_progress(
        self, token: str | int, notify: Callable[[JSONObject], Awaitable[None]]
    ) -> str:
        """Swap a client's progress token for a gateway-unique one (tokens from
        different HTTP requests of the same client could otherwise collide)."""
        gw_token = f"mcpshield-progress-{next(self._progress_ids)}"
        self._progress[gw_token] = _Progress(token, notify)
        return gw_token

    def unregister_progress(self, gw_token: str) -> None:
        self._progress.pop(gw_token, None)

    # ------------------------------------------------------------------ upstream → gateway

    async def _upstream_notification(self, name: str, msg: JSONObject) -> None:
        method = msg["method"]
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        assert isinstance(params, dict)
        if method == "notifications/progress":
            p = self._progress.get(str(params.get("progressToken")))
            if p is not None:
                out = dict(params)
                out["progressToken"] = p.original_token
                out.pop("_meta", None)
                await p.notify(jsonrpc.notification(method, out))
        elif method in CHANGE_NOTIFICATIONS:
            kinds = CHANGE_NOTIFICATIONS[method]
            st = self._state.get(name)
            if st is None:
                return
            st.catalog.invalidate(*kinds)
            log.info("client %s: upstream %s changed its %s", self.identity, name, "/".join(kinds))
            if self._on_change is not None:
                await self._on_change(self, name, kinds)
            await self.notify_listeners(
                kinds[0] if kinds[0] != "resourceTemplates" else "resources"
            )
        else:
            # notifications/message (deprecated logging), resources/updated
            # (subscriptions not offered), and anything unknown: not relayed.
            log.debug("client %s: upstream %s notification %s dropped", self.identity, name, method)

    async def notify_listeners(self, kind: ChangeKind) -> None:
        for listener in list(self.listeners):
            if kind in listener.kinds:
                try:
                    await listener.deliver(kind)
                except Exception:  # a dead listener must not break the others
                    log.debug("listener delivery failed", exc_info=True)
                    self.listeners.discard(listener)

    async def _upstream_server_request(
        self, name: str, msg: JSONObject, tag: object | None
    ) -> JSONObject:
        """A (legacy) upstream sent us a request (sampling/elicitation/roots)."""
        rid = msg["id"]
        call = tag if isinstance(tag, UpstreamCall) else None
        if call is None:
            # stdio carries no association between a server request and the
            # call it belongs to; use the oldest unfinished call on that upstream.
            active = [c for c in self._state[name].calls if not c.finished]
            call = active[0] if active else None
        if call is None:
            return jsonrpc.error(
                rid, jsonrpc.METHOD_NOT_FOUND, "MCPShield: no client call is waiting on this server"
            )
        response = await call.server_request(msg, self.config.limits.parked_call_ttl_s)
        if response is None:
            return jsonrpc.error(rid, -32603, "MCPShield: client did not answer in time")
        return response

    async def _upstream_listen(self, name: str, conn: UpstreamConnection) -> None:
        """Keep a ``subscriptions/listen`` stream open to a modern upstream."""
        caps = conn.server_capabilities
        wanted = {
            "toolsListChanged": _has_list_changed(caps, "tools"),
            "promptsListChanged": _has_list_changed(caps, "prompts"),
            "resourcesListChanged": _has_list_changed(caps, "resources"),
        }
        wanted = {k: v for k, v in wanted.items() if v}
        if not wanted:
            return
        try:
            await self.request(
                conn, "subscriptions/listen", {"notifications": wanted}, {}, timeout_s=math.inf
            )
        except Exception as e:  # ends when the connection closes; nothing else to do
            log.debug("client %s: listen stream to %s ended: %s", self.identity, name, e)


_EXPECTED_CLOSES = {None, "client disconnected", "idle", "gateway shutdown"}


def bridgeable(caps: JSONObject) -> JSONObject:
    """The subset of a client's capabilities the gateway passes on upstream."""
    return {k: v for k, v in caps.items() if k in BRIDGEABLE_CAPABILITIES}


def _has_list_changed(caps: JSONObject, feature: str) -> bool:
    f = caps.get(feature)
    return isinstance(f, dict) and f.get("listChanged") is True


class UpstreamPool:
    """All clients' upstream sets, owned by the gateway's long-lived task group."""

    def __init__(self, config: ShieldConfig, tg: TaskGroup, *, on_change: ChangeHook | None = None):
        self.config = config
        self._tg = tg
        self._on_change = on_change
        self._clients: dict[str, ClientUpstreams] = {}

    def for_identity(self, identity: str) -> ClientUpstreams:
        cu = self._clients.get(identity)
        if cu is None:
            cu = ClientUpstreams(identity, self.config, self._tg, on_change=self._on_change)
            self._clients[identity] = cu
        return cu

    @property
    def clients(self) -> dict[str, ClientUpstreams]:
        return self._clients

    async def reaper(self, interval_s: float = 10.0) -> None:
        while True:
            await anyio.sleep(interval_s)
            now = time.monotonic()
            for cu in list(self._clients.values()):
                cu.reap_idle(now)

    def close_all(self) -> None:
        for cu in self._clients.values():
            cu.close_all("gateway shutdown")

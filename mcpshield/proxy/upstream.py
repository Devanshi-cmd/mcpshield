"""One gateway→upstream MCP connection (owned by exactly one client identity).

Responsibilities: spawn/connect, detect the upstream's protocol era, correlate
responses with requests, enforce timeouts, propagate cancellation, and turn
every failure into a :class:`ShieldError` for *that call only*.
"""

from __future__ import annotations

import contextlib
import itertools
import logging
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

import anyio
from anyio.abc import TaskGroup, TaskStatus

from mcpshield import LEGACY_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS
from mcpshield.config import HttpUpstream, Limits, StdioUpstream, UpstreamConfig
from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.http_client import RELATED_REQUEST_KEY, HttpClientTransport
from mcpshield.proxy.jsonrpc import JSONObject, MessageTooLarge, RequestId
from mcpshield.proxy.protocol import (
    CLIENT_CAPABILITIES_KEY,
    CLIENT_INFO_KEY,
    GATEWAY_INFO,
    PROTOCOL_VERSION_KEY,
    Era,
)
from mcpshield.proxy.transports import (
    MessageTransport,
    ProtocolViolation,
    StdioProcessTransport,
    TransportClosed,
)

log = logging.getLogger(__name__)

#: How long we wait for a ``server/discover`` answer before assuming legacy.
PROBE_TIMEOUT_S = 5.0
#: Recognised "modern" error codes in a probe reply (spec: these mean "modern server").
_MODERN_PROBE_ERRORS = {-32020, -32021, -32022}

NotificationHandler = Callable[[JSONObject], Coroutine[Any, Any, None]]
#: ``(request message, tag of the in-flight call it belongs to, if known) -> response message``
ServerRequestHandler = Callable[[JSONObject, object | None], Coroutine[Any, Any, JSONObject]]

#: Remember each upstream config's era so later per-client connections skip the probe.
_era_cache: dict[str, Era] = {}


@dataclass
class _Pending:
    method: str
    #: Opaque caller tag, handed to the server-request handler so a server
    #: request can be tied to the call it arrived under.
    tag: object | None = None
    done: anyio.Event = field(default_factory=anyio.Event)
    response: JSONObject | None = None


class UpstreamConnection:
    def __init__(
        self,
        name: str,
        config: UpstreamConfig,
        limits: Limits,
        *,
        client_capabilities: JSONObject | None = None,
        on_notification: NotificationHandler | None = None,
        on_server_request: ServerRequestHandler | None = None,
    ) -> None:
        self.name = name
        self.config = config
        self.limits = limits
        self.client_capabilities: JSONObject = dict(client_capabilities or {})
        self._on_notification = on_notification
        self._on_server_request = on_server_request
        self._transport: MessageTransport | None = None
        self._ids = itertools.count(1)
        self._pending: dict[RequestId, _Pending] = {}
        self._tg: TaskGroup | None = None
        self.closed = anyio.Event()
        self.close_reason: str | None = None
        # Filled in by negotiation:
        self.era: Era = "legacy"
        self.protocol_version: str = LEGACY_PROTOCOL_VERSIONS[0]
        self.server_capabilities: JSONObject = {}
        self.server_info: JSONObject = {}
        self.instructions: str | None = None

    @property
    def timeout_s(self) -> float:
        return self.config.timeout_s or self.limits.request_timeout_s

    @property
    def http(self) -> HttpClientTransport | None:
        t = self._transport
        return t if isinstance(t, HttpClientTransport) else None

    @property
    def alive(self) -> bool:
        return self._transport is not None and not self.closed.is_set()

    # ------------------------------------------------------------------ lifecycle

    async def run(self, *, task_status: TaskStatus[None] = anyio.TASK_STATUS_IGNORED) -> None:
        """Connect, negotiate, then serve until the upstream goes away.

        Use with ``await tg.start(conn.run)``: ``start`` returns once the
        connection is usable, or raises ``ShieldError`` if it never was.
        """
        # Startup errors are captured and re-raised *outside* the task group:
        # anyio would otherwise wrap them in an ExceptionGroup.
        startup_error: ShieldError | None = None
        try:
            async with anyio.create_task_group() as tg:
                self._tg = tg
                try:
                    with anyio.fail_after(self.limits.connect_timeout_s):
                        self._transport = await self._open(tg)
                        tg.start_soon(self._reader)
                        await self._negotiate()
                except ShieldError as e:
                    startup_error = e
                except TimeoutError:
                    startup_error = ShieldError(
                        ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                        f"upstream '{self.name}' did not start within "
                        f"{self.limits.connect_timeout_s:g}s",
                    )
                except (OSError, TransportClosed, ProtocolViolation) as e:
                    startup_error = ShieldError(
                        ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                        f"upstream '{self.name}' failed to start: {e}",
                    )
                if startup_error is None:
                    task_status.started()
                    await self.closed.wait()
                tg.cancel_scope.cancel()
        finally:
            self._shutdown_bookkeeping(self.close_reason or "connection closed")
            if self._transport is not None:
                with anyio.CancelScope(shield=True):
                    await self._transport.aclose()
        if startup_error is not None:
            if self.close_reason:  # e.g. the process died mid-handshake: say why
                startup_error.reason += f" ({self.close_reason})"
            raise startup_error

    async def _open(self, tg: TaskGroup) -> MessageTransport:
        cfg = self.config
        if isinstance(cfg, StdioUpstream):
            t = await StdioProcessTransport.spawn(
                self.name,
                cfg.command,
                list(cfg.args),
                cfg.child_environment(),
                cfg.cwd,
                self.limits.max_message_bytes,
            )
            tg.start_soon(t.drain_stderr)
            return t
        assert isinstance(cfg, HttpUpstream)
        h = HttpClientTransport(
            self.name,
            cfg.url,
            {k: v.get_secret_value() for k, v in cfg.headers.items()},
            max_bytes=self.limits.max_message_bytes,
            connect_timeout_s=self.limits.connect_timeout_s,
        )
        h.start(tg)
        return h

    def close(self, reason: str) -> None:
        if not self.closed.is_set():
            self.close_reason = reason
            self._shutdown_bookkeeping(reason)

    def _shutdown_bookkeeping(self, reason: str) -> None:
        """Fail every in-flight request; the gateway keeps running."""
        for rid, p in list(self._pending.items()):
            p.response = jsonrpc.shield_error(
                rid,
                ShieldError(
                    ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                    f"upstream '{self.name}' went away: {reason}",
                ),
            )
            p.done.set()
        self._pending.clear()
        self.closed.set()

    # ------------------------------------------------------------------ negotiation

    async def _negotiate(self) -> None:
        mode = self.config.era
        cache_key = self._cache_key()
        if mode == "auto":
            mode = _era_cache.get(cache_key, "auto")
        if mode in ("auto", "modern") and await self._probe_modern(required=(mode == "modern")):
            _era_cache[cache_key] = "modern"
            return
        await self._initialize_legacy()
        _era_cache[cache_key] = "legacy"

    def _cache_key(self) -> str:
        return f"{self.name}:{self.config.model_dump_json(exclude={'env', 'headers'})}"

    def _modern_meta(self, version: str) -> JSONObject:
        return {
            PROTOCOL_VERSION_KEY: version,
            CLIENT_CAPABILITIES_KEY: self.client_capabilities,
            CLIENT_INFO_KEY: GATEWAY_INFO,
        }

    async def _probe_modern(self, *, required: bool) -> bool:
        version = MODERN_PROTOCOL_VERSIONS[0]
        params = {"_meta": self._modern_meta(version)}
        try:
            resp = await self._roundtrip("server/discover", params, timeout_s=PROBE_TIMEOUT_S)
        except ShieldError:
            if required:
                raise
            return False  # no answer: legacy server that ignores pre-initialize requests
        if "result" in resp and isinstance(resp["result"], dict):
            res = resp["result"]
            supported = res.get("supportedVersions") or []
            chosen = next((v for v in MODERN_PROTOCOL_VERSIONS if v in supported), None)
            if chosen is None:
                if required:
                    raise ShieldError(
                        ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                        f"upstream '{self.name}' supports none of {list(MODERN_PROTOCOL_VERSIONS)}",
                    )
                return False
            self.era, self.protocol_version = "modern", chosen
            self.server_capabilities = _as_dict(res.get("capabilities"))
            self.server_info = _as_dict(
                _as_dict(res.get("_meta")).get("io.modelcontextprotocol/serverInfo")
            )
            instr = res.get("instructions")
            self.instructions = instr if isinstance(instr, str) else None
            return True
        err = _as_dict(resp.get("error"))
        if err.get("code") in _MODERN_PROBE_ERRORS:
            data = _as_dict(err.get("data"))
            supported = data.get("supported") or []
            chosen = next((v for v in MODERN_PROTOCOL_VERSIONS if v in supported), None)
            if chosen is not None:  # pragma: no cover - only one modern version exists today
                self.era, self.protocol_version = "modern", chosen
                return True
            if any(v in LEGACY_PROTOCOL_VERSIONS for v in supported):
                return False  # dual-era server that only speaks legacy versions we know
        if required:
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                f"upstream '{self.name}' is configured as modern but rejected server/discover",
            )
        return False

    async def _initialize_legacy(self) -> None:
        params = {
            "protocolVersion": LEGACY_PROTOCOL_VERSIONS[0],
            "capabilities": self.client_capabilities,
            "clientInfo": GATEWAY_INFO,
        }
        resp = await self._roundtrip("initialize", params, timeout_s=self.limits.connect_timeout_s)
        res = resp.get("result")
        if not isinstance(res, dict):
            msg = _as_dict(resp.get("error")).get("message", "no result")
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                f"upstream '{self.name}' rejected initialize: {str(msg)[:200]}",
            )
        version = res.get("protocolVersion")
        if version not in LEGACY_PROTOCOL_VERSIONS:
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                f"upstream '{self.name}' negotiated unsupported protocol version {version!r}",
            )
        self.era, self.protocol_version = "legacy", str(version)
        self.server_capabilities = _as_dict(res.get("capabilities"))
        self.server_info = _as_dict(res.get("serverInfo"))
        instr = res.get("instructions")
        self.instructions = instr if isinstance(instr, str) else None
        await self.notify("notifications/initialized")

    # ------------------------------------------------------------------ I/O

    async def _reader(self) -> None:
        assert self._transport is not None
        try:
            while True:
                try:
                    msg = await self._transport.receive()
                except MessageTooLarge as e:
                    # We can't know which request it answered; fail closed by
                    # dropping the connection (all pending calls get an error).
                    self.close(f"sent an oversized message ({e})")
                    return
                except ProtocolViolation as e:
                    self.close(f"protocol violation: {e}")
                    return
                await self._dispatch(msg)
        except TransportClosed:
            self.close("process exited or closed its output")

    async def _dispatch(self, msg: object) -> None:
        kind = jsonrpc.classify(msg)
        assert isinstance(msg, dict) or kind == "invalid"
        if kind == "response":
            assert isinstance(msg, dict)
            pending = self._pending.pop(msg["id"], None)
            if pending is None:
                log.debug("upstream %s: response for unknown id %r dropped", self.name, msg["id"])
                return
            pending.response = msg
            pending.done.set()
        elif kind == "notification":
            assert isinstance(msg, dict)
            if self._on_notification is not None and self._tg is not None:
                self._tg.start_soon(self._on_notification, msg)
        elif kind == "request":
            assert isinstance(msg, dict)
            related = msg.pop(RELATED_REQUEST_KEY, None)
            p = self._pending.get(related) if isinstance(related, str | int) else None
            if self._tg is not None:
                self._tg.start_soon(self._answer_server_request, msg, p.tag if p else None)
        else:
            log.warning("upstream %s sent an invalid JSON-RPC message; dropped", self.name)

    async def _answer_server_request(self, msg: JSONObject, tag: object | None) -> None:
        """Legacy upstreams may send requests (sampling, elicitation, roots, ping)."""
        rid = msg["id"]
        if msg["method"] == "ping":
            reply = jsonrpc.result(rid, {})
        elif self._on_server_request is not None:
            try:
                reply = await self._on_server_request(msg, tag)
            except ShieldError as e:
                reply = jsonrpc.shield_error(rid, e)
        else:
            reply = jsonrpc.error(
                rid, jsonrpc.METHOD_NOT_FOUND, f"MCPShield does not relay {msg['method']} here"
            )
        reply["id"] = rid
        with contextlib.suppress(ShieldError):
            await self.send_raw(reply)

    async def send_raw(self, msg: JSONObject) -> None:
        if self._transport is None or self.closed.is_set():
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_UNAVAILABLE, f"upstream '{self.name}' is not connected"
            )
        try:
            await self._transport.send(msg)
        except MessageTooLarge as e:
            raise ShieldError(ShieldErrorCode.MESSAGE_TOO_LARGE, str(e)) from None
        except TransportClosed as e:
            self.close(str(e))
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_UNAVAILABLE, f"upstream '{self.name}' is not connected"
            ) from None

    async def notify(self, method: str, params: JSONObject | None = None) -> None:
        await self.send_raw(jsonrpc.notification(method, params))

    async def _roundtrip(
        self, method: str, params: JSONObject | None, *, timeout_s: float, tag: object | None = None
    ) -> JSONObject:
        """Send a request and wait for its response (result *or* error message)."""
        rid = next(self._ids)
        pending = _Pending(method, tag)
        self._pending[rid] = pending
        try:
            await self.send_raw(jsonrpc.request(rid, method, params))
            with anyio.move_on_after(timeout_s):
                await pending.done.wait()
            if not pending.done.is_set():
                raise ShieldError(
                    ShieldErrorCode.UPSTREAM_TIMEOUT,
                    f"upstream '{self.name}' did not answer {method} within {timeout_s:g}s",
                )
            assert pending.response is not None
            return pending.response
        except BaseException:
            # Timeout, downstream cancellation, or shutdown: tell the upstream
            # to stop working on it (best effort, never blocks the caller).
            if self._pending.pop(rid, None) is not None and self.alive:
                with (
                    anyio.CancelScope(shield=True),
                    anyio.move_on_after(1),
                    contextlib.suppress(ShieldError),
                ):
                    await self.notify(
                        "notifications/cancelled",
                        {"requestId": rid, "reason": "cancelled by MCPShield"},
                    )
            raise

    async def request(
        self,
        method: str,
        params: JSONObject | None,
        *,
        timeout_s: float | None = None,
        tag: object | None = None,
    ) -> JSONObject:
        """Forward a request. Returns the upstream's raw ``result`` object.

        Upstream JSON-RPC errors are re-raised as :class:`UpstreamRPCError` so the
        caller can relay them unchanged.
        """
        resp = await self._roundtrip(
            method, params, timeout_s=self.timeout_s if timeout_s is None else timeout_s, tag=tag
        )
        if "error" in resp:
            raise UpstreamRPCError(_as_dict(resp["error"]))
        res = resp.get("result")
        if not isinstance(res, dict):
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_ERROR,
                f"upstream '{self.name}' returned a non-object result for {method}",
            )
        return res


class UpstreamRPCError(jsonrpc.JsonRpcError):
    """The upstream answered with a JSON-RPC error object (relayed as-is)."""


def _as_dict(v: Any) -> JSONObject:
    return v if isinstance(v, dict) else {}

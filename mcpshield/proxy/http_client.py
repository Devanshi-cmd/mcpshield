"""Streamable HTTP transport to an upstream MCP server (both protocol eras).

Presents the same :class:`MessageTransport` interface as the stdio transport,
so :class:`UpstreamConnection` does not care how the bytes travel:

* ``send(request)`` starts one POST; whatever comes back (a JSON body, or an
  SSE stream of progress notifications / server requests followed by the
  response) is pushed into the receive queue.
* ``send(notifications/cancelled)`` on a modern connection closes that
  request's stream, which *is* cancellation in ``2026-07-28``.
* Legacy (handshake-era) servers get the ``Mcp-Session-Id`` they issued on
  ``initialize`` and a GET stream for server-initiated messages.

Why not the SDK's ``streamable_http_client``: it yields typed messages (which
drop unknown fields, see ``jsonrpc.py``) and has no total size limit on JSON
bodies. We do reuse the SDK's header codec and ``x-mcp-header`` helpers so
header mirroring follows the spec exactly.

Security: upstream credentials (``headers``) are only placed on outgoing
requests to the configured URL. Redirects are never followed, so a hostile
or compromised server cannot bounce our ``Authorization`` header elsewhere.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncIterator, Mapping
from typing import Any

import anyio
import httpx
from anyio.abc import TaskGroup
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
from mcp.shared.inbound import (
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    NAME_BEARING_METHODS,
    encode_header_value,
    mcp_param_headers,
)

from mcpshield.errors import ShieldError, ShieldErrorCode
from mcpshield.proxy import jsonrpc
from mcpshield.proxy.jsonrpc import JSONObject, MessageTooLarge, RequestId
from mcpshield.proxy.protocol import PROTOCOL_VERSION_KEY, request_meta
from mcpshield.proxy.transports import ProtocolViolation, TransportClosed

log = logging.getLogger(__name__)

#: Internal key the transport uses to tell the connection which in-flight
#: request a server-initiated message arrived under (its POST's SSE stream).
#: Any value an upstream puts there itself is removed first.
RELATED_REQUEST_KEY = "__mcpshield_related_request"

SESSION_HEADER = "mcp-session-id"
_ACCEPT = "application/json, text/event-stream"


class HttpClientTransport:
    def __init__(
        self,
        name: str,
        url: str,
        headers: Mapping[str, str],
        *,
        max_bytes: int,
        connect_timeout_s: float,
    ) -> None:
        self.name = name
        self.url = url
        self._max = max_bytes
        self._client = httpx.AsyncClient(
            headers=dict(headers),
            follow_redirects=False,
            timeout=httpx.Timeout(connect=connect_timeout_s, read=None, write=30.0, pool=30.0),
        )
        self._tx: MemoryObjectSendStream[object]
        self._rx: MemoryObjectReceiveStream[object]
        self._tx, self._rx = anyio.create_memory_object_stream[object](1000)
        self._requests: dict[RequestId, anyio.CancelScope] = {}
        self._tg: TaskGroup | None = None
        self._closed = False
        #: Set from the ``initialize`` exchange (legacy servers only).
        self.session_id: str | None = None
        self.legacy_version: str | None = None
        self._get_stream_started = False
        #: tool name -> ``x-mcp-header`` map, filled when tools are listed, so
        #: ``tools/call`` can mirror annotated arguments into ``Mcp-Param-*``.
        self.tool_header_maps: dict[str, dict[tuple[str, ...], str]] = {}

    def start(self, tg: TaskGroup) -> None:
        self._tg = tg

    # ------------------------------------------------------------------ MessageTransport

    async def send(self, msg: JSONObject) -> None:
        if self._closed or self._tg is None:
            raise TransportClosed("transport closed")
        kind = jsonrpc.classify(msg)
        if kind == "request":
            scope = anyio.CancelScope()
            self._requests[msg["id"]] = scope
            self._tg.start_soon(self._post_request, msg, scope)
        elif kind == "notification":
            if msg["method"] == "notifications/cancelled" and self.legacy_version is None:
                # 2026-07-28: cancellation is closing the request's stream.
                rid = (msg.get("params") or {}).get("requestId")
                found = self._requests.pop(rid, None) if isinstance(rid, str | int) else None
                if found is not None:
                    found.cancel()
                return
            await self._post_oneway(msg)
            if msg["method"] == "notifications/initialized" and self.session_id is not None:
                self._start_get_stream()
        else:  # a response to a server-initiated request (legacy)
            await self._post_oneway(msg)

    async def receive(self) -> object:
        try:
            return await self._rx.receive()
        except (anyio.EndOfStream, anyio.ClosedResourceError):
            raise TransportClosed("transport closed") from None

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        for scope in self._requests.values():
            scope.cancel()
        self._requests.clear()
        if self.session_id is not None:
            # Legacy servers: end the session explicitly (best effort).
            with anyio.move_on_after(2), contextlib.suppress(httpx.HTTPError):
                await self._client.delete(self.url, headers=self._base_headers())
        await self._client.aclose()
        self._tx.close()

    # ------------------------------------------------------------------ headers

    def _base_headers(self, msg: JSONObject | None = None) -> dict[str, str]:
        h: dict[str, str] = {"accept": _ACCEPT}
        params = msg.get("params") if msg is not None else None
        version = request_meta(params if isinstance(params, dict) else None).get(
            PROTOCOL_VERSION_KEY
        )
        if isinstance(version, str):
            h[MCP_PROTOCOL_VERSION_HEADER] = version
        elif self.legacy_version is not None:
            h[MCP_PROTOCOL_VERSION_HEADER] = self.legacy_version
        if self.session_id is not None:
            h[SESSION_HEADER] = self.session_id
        return h

    def _request_headers(self, msg: JSONObject) -> dict[str, str]:
        h = self._base_headers(msg)
        h["content-type"] = "application/json"
        method = msg.get("method")
        params = msg.get("params")
        if (
            isinstance(params, dict)
            and MCP_PROTOCOL_VERSION_HEADER in h
            and self.legacy_version is None
        ):
            # Modern routing headers (servers reject requests whose headers and
            # body disagree, so these always mirror the body we send).
            h[MCP_METHOD_HEADER] = str(method)
            name_key = NAME_BEARING_METHODS.get(str(method))
            if name_key is not None and isinstance(params.get(name_key), str):
                h[MCP_NAME_HEADER] = encode_header_value(params[name_key])
            if method == "tools/call":
                hmap = self.tool_header_maps.get(str(params.get("name")))
                args = params.get("arguments")
                if hmap and isinstance(args, dict):
                    h.update(mcp_param_headers(hmap, args))
        return h

    # ------------------------------------------------------------------ requests

    async def _post_request(self, msg: JSONObject, scope: anyio.CancelScope) -> None:
        rid: RequestId = msg["id"]
        try:
            with scope:
                await self._exchange(msg, rid)
        except ShieldError as e:
            await self._put(jsonrpc.shield_error(rid, e))
        except ProtocolViolation as e:
            await self._put(
                jsonrpc.shield_error(
                    rid, ShieldError(ShieldErrorCode.UPSTREAM_ERROR, f"upstream '{self.name}': {e}")
                )
            )
        except httpx.HTTPError as e:
            await self._put(
                jsonrpc.shield_error(
                    rid,
                    ShieldError(
                        ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                        f"upstream '{self.name}' HTTP error: {type(e).__name__}",
                    ),
                )
            )
        finally:
            self._requests.pop(rid, None)

    async def _exchange(self, msg: JSONObject, rid: RequestId) -> None:
        body = jsonrpc.encode(msg)
        async with self._client.stream(
            "POST", self.url, content=body, headers=self._request_headers(msg)
        ) as resp:
            if msg.get("method") == "initialize" and resp.status_code < 300:
                sid = resp.headers.get(SESSION_HEADER)
                if sid and _visible_ascii(sid):
                    self.session_id = sid
            ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
            if ctype == "text/event-stream" and resp.status_code < 300:
                async for event in self._sse_messages(resp):
                    await self._deliver(event, rid)
                    if jsonrpc.classify(event) == "response" and event.get("id") == rid:
                        return
                raise ShieldError(
                    ShieldErrorCode.UPSTREAM_ERROR,
                    f"upstream '{self.name}' closed the stream without a response",
                )
            data = await self._read_capped(resp)
            decoded: Any = None
            if ctype == "application/json" and data:
                try:
                    decoded = jsonrpc.decode(data)
                except ValueError:
                    decoded = None
            if isinstance(decoded, dict) and jsonrpc.classify(decoded) == "response":
                if msg.get("method") == "initialize" and isinstance(decoded.get("result"), dict):
                    v = decoded["result"].get("protocolVersion")
                    self.legacy_version = v if isinstance(v, str) else None
                decoded["id"] = rid  # some servers omit/garble the id on HTTP errors
                await self._put(decoded)
                return
            if resp.status_code == 404 and self.session_id is not None:
                reason = "session expired"
            else:
                reason = f"HTTP {resp.status_code}"
            raise ShieldError(
                ShieldErrorCode.UPSTREAM_ERROR
                if resp.status_code < 500
                else ShieldErrorCode.UPSTREAM_UNAVAILABLE,
                f"upstream '{self.name}' answered {reason} without a JSON-RPC response",
            )

    async def _deliver(self, event: JSONObject, rid: RequestId | None) -> None:
        event.pop(RELATED_REQUEST_KEY, None)  # never trust an upstream-supplied tag
        if rid is not None and jsonrpc.classify(event) == "request":
            event[RELATED_REQUEST_KEY] = rid
        await self._put(event)

    async def _put(self, msg: object) -> None:
        with contextlib.suppress(anyio.ClosedResourceError, anyio.BrokenResourceError):
            await self._tx.send(msg)

    async def _post_oneway(self, msg: JSONObject) -> None:
        try:
            with anyio.fail_after(30):
                resp = await self._client.post(
                    self.url, content=jsonrpc.encode(msg), headers=self._request_headers(msg)
                )
                await resp.aclose()
        except (httpx.HTTPError, TimeoutError) as e:
            log.debug("upstream %s: one-way POST failed: %s", self.name, type(e).__name__)

    def _start_get_stream(self) -> None:
        if self._get_stream_started or self._tg is None:
            return
        self._get_stream_started = True
        self._tg.start_soon(self._get_stream)

    async def _get_stream(self) -> None:
        """Legacy servers push list_changed and server requests on a GET stream."""
        try:
            async with self._client.stream("GET", self.url, headers=self._base_headers()) as resp:
                ctype = resp.headers.get("content-type", "")
                if resp.status_code != 200 or not ctype.startswith("text/event-stream"):
                    return  # optional for servers (405 is normal)
                async for event in self._sse_messages(resp):
                    await self._deliver(event, None)
        except (httpx.HTTPError, ShieldError) as e:
            log.debug("upstream %s: GET stream ended: %s", self.name, e)

    # ------------------------------------------------------------------ body readers

    async def _read_capped(self, resp: httpx.Response) -> bytes:
        buf = bytearray()
        async for chunk in resp.aiter_bytes():
            buf += chunk
            if len(buf) > self._max:
                raise ShieldError(
                    ShieldErrorCode.MESSAGE_TOO_LARGE,
                    str(MessageTooLarge(len(buf), self._max)),
                )
        return bytes(buf)

    async def _sse_messages(self, resp: httpx.Response) -> AsyncIterator[JSONObject]:
        """Minimal SSE parser: yields each event's JSON ``data`` (size-capped)."""
        data: list[str] = []
        size = 0
        async for line in resp.aiter_lines():
            if line == "":
                if data:
                    payload = "\n".join(data)
                    data, size = [], 0
                    try:
                        decoded = jsonrpc.decode(payload)
                    except ValueError as e:
                        raise ProtocolViolation(f"invalid JSON in SSE event: {e}") from None
                    if isinstance(decoded, dict):
                        yield decoded
                continue
            if line.startswith(":"):
                continue  # comment / keep-alive ping
            field, _, value = line.partition(":")
            if field == "data":
                value = value.removeprefix(" ")
                size += len(value) + 1
                if size > self._max:
                    raise ShieldError(
                        ShieldErrorCode.MESSAGE_TOO_LARGE, str(MessageTooLarge(size, self._max))
                    )
                data.append(value)
            # event:, id:, retry: are irrelevant (no resumability in 2026-07-28)


def _visible_ascii(s: str) -> bool:
    return all(0x21 <= ord(c) <= 0x7E for c in s) and len(s) <= 512
